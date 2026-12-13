"""패킷 분석 — tshark(Wireshark 해석 엔진)를 별도 프로세스로 실행한다. 셸을 거치지 않고, 시간과 크기를 제한한다."""
import collections, struct, time, concurrent.futures as cf, contextlib, os, re, resource, shutil, subprocess, tempfile, threading, xml.etree.ElementTree as ET
TS = shutil.which('tshark') or next((p for p in ('/usr/bin/tshark', '/Applications/Wireshark.app/Contents/MacOS/tshark') if os.path.exists(p)), None)
MAXROW = 60000
try: import ff as _ff; _FK = _ff.KEY
except Exception: _FK = ''
SLOTS = {'tiny': 1, 'small': 2}.get(_FK, 3)      # 동시에 실행하는 tshark 수. tshark 하나가 100 MB 캡처에서 최대 약 700 MB를 쓰므로 작은 크기는 줄인다
ASLIM = {'tiny': 1, 'small': 2}.get(_FK, 3) << 30      # tshark 한 개의 주소 공간 상한
CACHE, LOCK, SLOT, COL = collections.OrderedDict(), threading.Lock(), threading.BoundedSemaphore(SLOTS), {}
CROWS = {'tiny': 1, 'small': 2}.get(_FK, 4)      # 결과 캐시에 두는 행 수 상한(× MAXROW). 행 하나 약 1.75 KB: Tiny 약 105 MB, Small 210 MB, 그 밖 420 MB
CTTL = 600      # 마지막으로 쓴 뒤 10분 지난 결과는 reaper(server.py)가 비운다(sweep)
USED = {}      # 캐시 키 → 마지막 사용 시각
HOME = tempfile.mkdtemp(prefix='ts-')


def _lim():
    if os.uname().sysname == 'Linux': resource.setrlimit(resource.RLIMIT_AS, (ASLIM, ASLIM)); resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


import sandbox as SBX      # tshark 격리(Landlock): 캡처 파일 · 자기 임시 폴더만, 데이터 폴더 · 암호 키 · TCP 접속 불가(E4-03)
_SBX_LK = threading.Lock()


def sbx_probe():
    """격리한 tshark 가 작은 캡처를 읽고, 격리 밖 파일은 읽지 못하는지 한 번 확인한다. 결과는 SBX.STATE(보안 상태 카드)"""
    with _SBX_LK:
        if SBX.STATE['on'] is not None: return SBX.STATE['on']
        v = SBX.abi(); SBX.STATE['abi'] = v
        if not v or not TS: SBX.STATE.update(on=False, why='Landlock is not available on this kernel' if TS else 'no tshark'); return False
        d = tempfile.mkdtemp(prefix='sbxp-'); pc = os.path.join(HOME, 'probe.pcap'); sec = os.path.join(d, 'outside.txt')
        try:
            open(pc, 'wb').write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + struct.pack('<IIII', 1, 0, 60, 60) + b'\x00' * 60)
            open(sec, 'w').write('x')
            ok1 = subprocess.run([TS, '-n', '-r', pc, '-c', '1', '-T', 'fields', '-e', 'frame.number'], capture_output=True, timeout=60, stdin=subprocess.DEVNULL,
                                 preexec_fn=_lim_sbx(['-r', pc]), env={'HOME': HOME, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}).stdout.strip() == b'1'
            ok2 = subprocess.run(['/bin/cat', sec], capture_output=True, timeout=10, stdin=subprocess.DEVNULL, preexec_fn=_lim_sbx([])).returncode != 0
            SBX.STATE.update(on=ok1 and ok2, why='' if ok1 and ok2 else 'probe failed (tshark read %s, outside file blocked %s)' % (ok1, ok2))
        except Exception as e: SBX.STATE.update(on=False, why='probe error: %s' % str(e)[:120])
        finally:
            shutil.rmtree(d, ignore_errors=True)
            try: os.remove(pc)
            except OSError: pass
        return SBX.STATE['on']


def _lim_sbx(args):
    rd, wr = SBX.paths_of(list(args))
    def f():
        _lim(); SBX.apply(read=rd, write=[HOME] + wr)
    return f


def _pre(args):
    """tshark 실행 전 처리: 자원 한도 + (확인된 경우) 격리"""
    return _lim_sbx(args) if sbx_probe() else _lim


SLOT_WAIT = 30         # 초. tshark 자리(SLOT) 3개가 모두 차 있으면 이만큼만 기다리고 '바쁨'으로 돌려준다(작업 스레드를 붙잡고 무한정 기다리지 않게)
_VER = {}              # tshark -v 결과(설치된 tshark는 실행 중에 바뀌지 않는다) — /api/about이 부를 때마다 프로세스를 띄우지 않게


class Busy(ValueError):
    """모든 tshark 자리가 SLOT_WAIT초 동안 차 있었다. ValueError의 하위 클래스라 지금 처리 경로에서 그대로 사용자 오류로 보인다"""


def version():
    """tshark -v 첫 줄(캐시)"""
    return run(['-v']).split('\n')[0]


def run(args, timeout=60, cap=64 << 20):
    if not TS: raise ValueError('This appliance has no packet decoder (tshark). Deploy the new OVA')
    if list(args) == ['-v'] and TS in _VER: return _VER[TS]
    if not SLOT.acquire(timeout=SLOT_WAIT): raise Busy('Packet analysis is busy, try again in a minute (all %d analysis slots are in use)' % SLOTS)
    try: t = _run(args, timeout, cap)
    finally: SLOT.release()
    if list(args) == ['-v']: _VER[TS] = t
    return t


def _run(args, timeout, cap):
    with tempfile.TemporaryFile() as o, tempfile.TemporaryFile() as e:
        try: r = subprocess.run([TS] + ([] if args[0] in ('-G', '-v') else ['-n']) + args, stdout=o, stderr=e, stdin=subprocess.DEVNULL, timeout=timeout, preexec_fn=_pre(args), env={'HOME': HOME, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
        except subprocess.TimeoutExpired: raise ValueError('The analysis did not finish within %d seconds. Narrow the range with a filter' % timeout)
        e.seek(0); err = e.read(4000).decode(errors='replace'); o.seek(0); t = o.read(cap).decode(errors='replace')
        if r.returncode and not t:
            m = [l for l in err.splitlines() if l.strip() and 'Running as' not in l]; raise ValueError('Filter or file error: ' + (' '.join(m)[:300] or 'Unknown error'))
        return t


def stream(args, timeout=60):
    """tshark 필드 출력을 한 줄씩(탭으로 나눈 목록) 돌려준다. 출력 전체(최대 수백 MB)를 메모리에 읽지 않고,
    호출자가 필요한 만큼 읽고 멈추면 tshark를 바로 끝낸다. 자리(SLOT) · 시간 제한은 run()과 같다"""
    if not TS: raise ValueError('This appliance has no packet decoder (tshark). Deploy the new OVA')
    if not SLOT.acquire(timeout=SLOT_WAIT): raise Busy('Packet analysis is busy, try again in a minute (all %d analysis slots are in use)' % SLOTS)
    p, n, fired = None, 0, []
    try:
        with tempfile.TemporaryFile() as e:
            p = subprocess.Popen([TS, '-n'] + list(args), stdout=subprocess.PIPE, stderr=e, stdin=subprocess.DEVNULL, preexec_fn=_pre(args), env={'HOME': HOME, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
            tm = threading.Timer(timeout, lambda: (fired.append(1), p.kill())); tm.daemon = True; tm.start()
            try:
                for l in p.stdout:
                    n += 1; yield l.decode(errors='replace').rstrip('\r\n').split('\t')
            finally: tm.cancel()
            rc = p.wait()
            if fired: raise ValueError('The analysis did not finish within %d seconds. Narrow the range with a filter' % timeout)
            if rc and not n:
                e.seek(0); m = [x for x in e.read(4000).decode(errors='replace').splitlines() if x.strip() and 'Running as' not in x]
                raise ValueError('Filter or file error: ' + (' '.join(m)[:300] or 'Unknown error'))
    finally:
        if p:
            if p.poll() is None: p.kill()
            p.wait()
            try: p.stdout.close()
            except Exception: pass
        SLOT.release()


def flt(f):
    f = (f or '').strip()
    if len(f) > 1000 or '\n' in f or '\0' in f: raise ValueError('Invalid display filter')
    return ['-Y', f] if f else []


CHA = 'lynceus.challenge_ack'
_CA = {}


def challenge_acks(path):
    """RFC 5961 Challenge ACK 를 찾는다(Wireshark 에 전용 필드가 없어 Lynceus 가 계산).
    같은 연결로 SYN 을 보냈는데 2초 안에 SYN-ACK 가 아닌 ACK(데이터 없음, ack ≠ SYN+1)가 돌아온 경우,
    RST 를 보냈는데 2초 안에 데이터 없는 ACK 가 돌아온 경우 그 ACK 프레임 번호를 돌려준다."""
    k = (path, os.path.getmtime(path))
    if k in _CA: return _CA[k]
    last, out = {}, []
    with contextlib.closing(stream(['-r', path, '-Y', 'tcp', '-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f'] + [x for e in ('frame.number', 'frame.time_epoch', 'ip.src', 'ipv6.src', 'ip.dst', 'ipv6.dst', 'tcp.srcport', 'tcp.dstport', 'tcp.flags.syn', 'tcp.flags.ack', 'tcp.flags.reset', 'tcp.seq_raw', 'tcp.ack_raw', 'tcp.len') for x in ('-e', e)], 120)) as it:
      for r in it:      # 줄 단위(출력 전체를 메모리에 두지 않는다)
        if len(r) < 14 or not r[0]: continue
        try: n, ts, src, dst, sp, dp = int(r[0]), float(r[1]), r[2] or r[3], r[4] or r[5], r[6], r[7]; syn, ack, rst = r[8] in ('1', 'True'), r[9] in ('1', 'True'), r[10] in ('1', 'True'); seq, an, ln = int(r[11] or 0), int(r[12] or 0), int(r[13] or 0)
        except ValueError: continue
        me, peer = (src, sp, dst, dp), (dst, dp, src, sp)
        p_ = last.pop(peer, None)          # 상대의 첫 응답만 본다
        if p_ and ack and not syn and not rst and ln == 0 and ts - p_[1] <= 2 and (p_[0] == 'rst' or an != (p_[2] + 1) % (1 << 32)): out.append(n)
        if syn and not ack: last[me] = ('syn', ts, seq)
        elif rst: last[me] = ('rst', ts, seq)
        else: last.pop(me, None)
    if len(_CA) > 20: _CA.pop(next(iter(_CA)))
    _CA[k] = out; return out


def xp(path, f):
    """필터 안의 lynceus.challenge_ack를 그 파일의 프레임 번호 목록으로 바꾼다."""
    if not f or CHA not in f or not path: return f
    L = challenge_acks(path); return f.replace(CHA, '(frame.number in {%s})' % ','.join(map(str, L)) if L else 'frame.number == 0')


def check(path, f): run(['-r', path, '-c', '1'] + flt(xp(path, f)), 15)


def cols():
    with LOCK:
        if not COL:
            g = set(re.findall(r'\t(_ws\.col\.\w+)\t', run(['-G', 'fields'], cap=96 << 20)))
            for k, a in (('src', ('_ws.col.def_src', '_ws.col.Source')), ('dst', ('_ws.col.def_dst', '_ws.col.Destination')), ('proto', ('_ws.col.protocol', '_ws.col.Protocol')), ('info', ('_ws.col.info', '_ws.col.Info'))): COL[k] = next((x for x in a if x in g), a[-1])
        return COL


NAMES = ['no', 'time', 'abs', 'src', 'dst', 'proto', 'len', 'info', 'intf', 'stream', 'ustream', 'bad', 'rst', 'syn', 'sport', 'dport']
KEY = {'no': 0, 'time': 1, 'src': 3, 'dst': 4, 'proto': 5, 'len': 6, 'info': 7}


def color(r):
    p = r[5]
    if r[11]: return 'bad'
    if r[12] in ('1', 'True'): return 'rst'
    if p.startswith('HTTP'): return 'http'
    if r[13] in ('1', 'True'): return 'syn'
    if p.startswith('TCP') or p.startswith('TLS') or p.startswith('SSL'): return 'tcp'
    if p in ('DNS', 'UDP', 'DHCP', 'NTP', 'SYSLOG', 'QUIC'): return 'udp'
    if p.startswith('ICMP'): return 'icmp'
    if p == 'ARP': return 'arp'
    if p in ('BGP', 'OSPF', 'BFD Control', 'STP', 'LLDP', 'LACP', 'VRRP'): return 'rt'
    return ''


INF = {}           # 해석 중인 (파일, 수정 시각, 필터) → Event


def rows(path, f):
    """같은 파일 · 필터를 여러 요청이 동시에 부르면(분할 화면의 두 칸, 목록과 IP 끝점 미리 읽기) tshark는 한 번만 돌리고 나머지는 그 결과를 기다린다.
    기다리는 요청은 tshark 자리(SLOT)를 쓰지 않는다. 먼저 시작한 요청이 실패하면 기다리던 요청이 직접 해석한다"""
    k = (path, os.path.getmtime(path), f)
    with LOCK:
        if k in CACHE: CACHE.move_to_end(k); return CACHE[k]
        ev = INF.get(k); own = ev is None
        if own: ev = INF[k] = threading.Event()
    if not own:
        ev.wait(SLOT_WAIT + 150)
        with LOCK:
            if k in CACHE: CACHE.move_to_end(k); return CACHE[k]
    try: return _rows(path, f)
    finally:
        if own:
            with LOCK: INF.pop(k, None)
            ev.set()


def _rows(path, f):
    k = (path, os.path.getmtime(path), f)
    with LOCK:
        if k in CACHE: CACHE.move_to_end(k); USED[k] = time.time(); return CACHE[k]
    c = cols(); a = ['-r', path] + flt(xp(path, f)) + ['-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f', '-E', 'quote=n']
    for e in ('frame.number', 'frame.time_relative', 'frame.time_epoch', c['src'], c['dst'], c['proto'], 'frame.len', c['info'], 'frame.interface_id', 'tcp.stream', 'udp.stream', 'tcp.analysis.flags', 'tcp.flags.reset', 'tcp.flags.syn', 'tcp.srcport', 'tcp.dstport'): a += ['-e', e]
    o = []
    with contextlib.closing(stream(a, 120)) as it:      # 줄 단위로 읽고 MAXROW에서 tshark를 끝낸다(출력 전체 최대 256 MB를 읽지 않는다)
        for r in it:
            if len(r) < 16: continue
            o.append(r[:16] + [color(r)])
            if len(o) >= MAXROW: break
    with LOCK:
        CACHE[k] = o; USED[k] = time.time()
        while len(CACHE) > 8 or sum(map(len, CACHE.values())) > CROWS * MAXROW and len(CACHE) > 1: USED.pop(CACHE.popitem(False)[0], None)
    return o


def sweep(now=None):
    """마지막 사용 뒤 CTTL초 지난 결과 캐시 · 합친 목록을 비운다. 비운 항목 수"""
    now = now or time.time(); n = 0
    with LOCK:
        for k in [k for k in CACHE if now - USED.get(k, 0) > CTTL]: CACHE.pop(k, None); USED.pop(k, None); n += 1
        for k in [k for k in _MR if now - USED.get(('mr',) + k, 0) > CTTL]: _MR.pop(k, None); USED.pop(('mr',) + k, None); n += 1
    return n


def lst(path, q):
    R = mrows(path, q.get('f', '')) if isinstance(path, list) else rows(path, q.get('f', '')); s = q.get('sort', '')
    if s.lstrip('-') in KEY:
        i = KEY[s.lstrip('-')]; num = i in (0, 1, 6)
        if isinstance(R, MRow):      # 합친 목록은 참조를 정렬한다(행을 만들지 않고). 상대 시각(1)은 절대 시각(2) 순서, 지점(8)은 지점 번호
            g = (lambda z: z[0]) if i == 8 else (lambda z, j=(2 if i == 1 else i): float(z[1][j] or 0) if num else z[1][j].lower())
            R = MRow(sorted(list.__iter__(R), key=g, reverse=s.startswith('-')), R.t0)
        else: R = sorted(R, key=lambda r: float(r[i] or 0) if num else r[i].lower(), reverse=s.startswith('-'))
    a = max(0, int(q.get('off', 0))); n = min(1000, int(q.get('lim', 300))); at = -1
    if q.get('find'): at = next((i for i, r in enumerate(R) if r[0] == q['find']), -1)
    return {'total': len(R), 'cut': len(R) >= MAXROW, 'off': a, 'rows': R[a:a + n], 'at': at, 'time': [R[0][2], R[-1][2]] if R else []}


def detail(path, no):
    no = int(no)
    if not 1 <= no <= 10_000_000: raise ValueError('Invalid packet number')
    x = ET.fromstring(run(['-r', path, '-c', str(no), '-Y', 'frame.number==%d' % no, '-T', 'pdml'], 90)); p = x.find('packet')
    if p is None: raise ValueError('Packet not found')
    def node(e):
        s = e.get('showname') or e.get('show') or e.get('name') or ''
        return {'t': s, 'n': e.get('name', ''), 'v': e.get('show', ''), 'p': int(e.get('pos') or 0), 's': int(e.get('size') or 0), 'c': [node(c) for c in e if c.get('hide') != 'yes' and (c.get('name') or c.get('show') or len(c))]}
    hx = run(['-r', path, '-c', str(no), '-Y', 'frame.number==%d' % no, '-x', '-P'], 90); b, done = '', False
    for l in hx.splitlines():
        m = re.match(r'^([0-9a-f]{4,8})  ((?:[0-9a-f]{2} ?){1,16})', l)
        if m:
            if int(m.group(1), 16) == 0 and b: break      # 두 번째 자료(재조립)부터는 쓰지 않는다
            b += m.group(2).replace(' ', '')
    return {'tree': [node(e) for e in p if e.tag == 'proto' and e.get('name') != 'geninfo'], 'hex': b}


def table(t):
    out = []
    for l in t.splitlines():
        m = re.match(r'^(\S+)\s+<->\s+(\S+)\s+(\d+)\s+([\d.,]+ ?\w+)\s+(\d+)\s+([\d.,]+ ?\w+)\s+(\d+)\s+([\d.,]+ ?\w+)\s+([\d.]+)\s+([\d.]+)', l)
        if m: out.append([m.group(1), m.group(2), int(m.group(7)), m.group(8), int(m.group(5)), m.group(6), int(m.group(3)), m.group(4), float(m.group(9)), float(m.group(10))])
    return out


CUTN = 'Counted from the first %d packets only. Conversations count the whole file, so their totals can be larger'


def stats(path, k, f, RR=None):
    f = xp(path, (f or '').strip()); flt(f); z = ',' + f if f else ''
    if k in ('tcp', 'udp', 'ip', 'eth'): return {'cols': ['Address A', 'Address B', 'Packets', 'Size', 'A → B packets', 'A → B size', 'B → A packets', 'B → A size', 'Start (s)', 'Duration (s)'], 'rows': table(run(['-r', path, '-q', '-z', 'conv,%s%s' % (k, z)], 90)), 'num': [2, 4, 6, 8, 9]}
    if k == 'ep':
        d = {}; RR = RR or rows(path, f)
        for r in RR:
            n = int(r[6] or 0)
            for x, s in ((r[3], 1), (r[4], 0)):
                if re.match(r'^[\d.]+$|^[0-9a-f:]+:[0-9a-f:]+$', x):
                    e = d.setdefault(x, [0] * 6); e[0] += 1; e[1] += n; e[2 if s else 4] += 1; e[3 if s else 5] += n
        o = [[k] + v for k, v in d.items()]
        c = len(RR) >= MAXROW      # 패킷 목록과 같은 한도까지만 센다: 대화(Conversations)는 파일 전체라서 합계가 다를 수 있다
        return {'cols': ['Address', 'Packets', 'Bytes', 'Tx packets', 'Tx bytes', 'Rx packets', 'Rx bytes'], 'rows': o, 'num': [1, 2, 3, 4, 5, 6], 'cut': c, 'note': CUTN % MAXROW if c else ''}
    if k == 'phs':
        o = []
        for l in run(['-r', path, '-q', '-z', 'io,phs%s' % z], 90).splitlines():
            m = re.match(r'^(\s*)(\S+)\s+frames:(\d+) bytes:(\d+)', l)
            if m: o.append([m.group(1) + m.group(2), int(m.group(3)), int(m.group(4)), len(m.group(1)) // 2])
        return {'phs': o}
    if k == 'expert':
        o, sev = [], ''
        for l in run(['-r', path, '-q', '-z', 'expert%s' % z], 90).splitlines():
            m = re.match(r'^(Errors|Warns|Notes|Chats)', l); sev = m.group(1) if m else sev
            m = re.match(r'^\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)', l)
            if m: o.append([{'Errors': 'Error', 'Warns': 'Warning', 'Notes': 'Info', 'Chats': 'Chat'}.get(sev, sev), int(m.group(1)), m.group(2), m.group(3), m.group(4)])
        return {'cols': ['Severity', 'Count', 'Group', 'Protocol', 'Details'], 'rows': o, 'num': [1]}
    if k == 'io':
        R = RR or rows(path, f); d, bad = collections.Counter(), collections.Counter(); b = collections.Counter(); w = max([float(r[1] or 0) for r in R] or [1]); st = next(s for s in (.1, .5, 1, 2, 5, 10) if w / s <= 600 or s == 10)
        for r in R:
            t = int(float(r[1] or 0) / st); d[t] += 1; b[t] += int(r[6] or 0); bad[t] += bool(r[11])
        n = int(w / st) + 1; c = len(R) >= MAXROW; return {'step': st, 'pk': [d[i] for i in range(n)], 'by': [b[i] for i in range(n)], 'bad': [bad[i] for i in range(n)], 'cut': c, 'note': CUTN % MAXROW if c else ''}
    raise ValueError('Unknown statistic')


def _iostat(p, w):
    """io,stat 한 번에 필터 45개씩 센다. tshark는 -z 인자를 쉼표로 자르므로(4.2는 따옴표 · 재결합 처리도 없다) w에는 쉼표 없는 필터만 넣는다"""
    a = [0] * len(w)
    for z in range(0, len(w), 45):
        v = w[z:z + 45]; t = run(['-r', p, '-q'] + [x for q in v for x in ('-z', 'io,stat,0,' + q)], 120)
        c = [int(b) for b in re.findall(r'\|\s*[\d.]+\s*<>\s*\S+\s*\|\s*(\d+)\s*\|', t)]; h = re.search(r'Col\s+1:\s*(.{1,14})', t); hd = h.group(1).strip().rstrip('|').strip() if h else ''
        # 모든 패킷의 시각이 같으면(1개짜리 캡처) io,stat이 빈 표를 찍는다 → 필터마다 센다
        if not c and re.search(r'Duration:\s*0(\.0+)?\s', t):
            a[z:z + len(v)] = [_solo(p, q) for q in v]; continue
        if len(c) != len(v): raise ValueError('The counts could not be read')
        # tshark는 판에 따라 등록한 반대 순서로 찍는다. 첫 표의 이름으로 방향을 정한다
        if len(v) > 1 and not v[0].startswith(hd): c.reverse()
        a[z:z + len(v)] = c
    return a


def _solo(p, q):
    """필터 하나를 따로 센다(-Y). 쉼표가 든 필터(집합 {a, b}, 함수 인자, 문자열, challenge_ack 프레임 목록)용"""
    with contextlib.closing(stream(['-r', p, '-Y', q, '-T', 'fields', '-e', 'frame.number'], 120)) as it: return sum(1 for r in it if r and r[0].strip())


def _cha(q): return CHA in q


def counts(paths, lib, f=''):
    """필터마다 걸리는 패킷 수. 쉼표 없는 필터는 io,stat으로 한 번에(파일을 한 번 읽는다), 쉼표가 든 필터는 하나씩 센다.
    사용자 필터 f에 쉼표가 있으면 f로 한 번 걸러 임시 파일을 만든 뒤 그 파일에서 라이브러리 필터를 센다(필터마다 한 번씩 읽지 않게).
    challenge_ack가 든 필터는 원본 파일의 프레임 번호로 바뀌므로 언제나 원본에서 센다(장비 조회 없음)."""
    flt(f); L = [q for _, l in lib for _, q, _ in l]; o = [0] * len(L)
    for p in paths:
        k = (p, os.path.getmtime(p), f)
        if k not in CNT:
            a = [0] * len(L)
            if not run(['-r', p, '-c', '1', '-T', 'fields', '-e', 'frame.number'], 30).strip(): CNT[k] = a; continue
            fx = xp(p, f) if f else ''
            tmp = None
            try:
                if fx and ',' in fx:
                    fd, tmp = tempfile.mkstemp(suffix='.pcapng', dir=HOME); os.close(fd)
                    run(['-r', p, '-Y', fx, '-w', tmp], 120)
                job = []          # (번호, 파일, 필터)
                for i, q in enumerate(L):
                    if tmp and not _cha(q): job.append((i, tmp, q))
                    else: job.append((i, p, xp(p, '(%s) && (%s)' % (f, q) if f else q)))
                for src in dict.fromkeys(j[1] for j in job):
                    bat = [(i, q) for i, s_, q in job if s_ == src and ',' not in q]
                    for (i, _), n in zip(bat, _iostat(src, [q for _, q in bat]) if bat else []): a[i] = n
                    for i, s_, q in job:
                        if s_ == src and ',' in q: a[i] = _solo(src, q)
            finally:
                if tmp:
                    try: os.unlink(tmp)
                    except OSError: pass
            if len(CNT) > 20: CNT.pop(next(iter(CNT)))
            CNT[k] = a
        o = [x + y for x, y in zip(o, CNT[k])]
    return {'n': o}


CNT = {}


def follow(path, proto, sid):
    if proto not in ('tcp', 'udp', 'http', 'tls'): raise ValueError('This protocol cannot be followed')
    t = run(['-r', path, '-q', '-z', 'follow,%s,raw,%d' % (proto, int(sid))], 90); a = re.search(r'Node 0: (\S+)', t); b = re.search(r'Node 1: (\S+)', t); o, n = [], 0
    for l in t.splitlines():
        m = re.match(r'^(\t?)([0-9a-f]{2,})$', l)
        if m and n < 400000:
            x = bytes.fromhex(m.group(2)); n += len(x)
            s = x.decode('utf-8', 'replace'); s = ''.join(c if c in '\r\n\t' or c.isprintable() and c != '\ufffd' else '.' for c in s)
            if o and o[-1][0] == (1 if m.group(1) else 0): o[-1][1] += s; o[-1][2] += len(x)
            else: o.append([1 if m.group(1) else 0, s, len(x)])
    snap = 0; short = 0          # 캡처할 때 패킷마다 앞부분만 저장했으면 내용이 잘린다
    if proto in ('tcp', 'udp'):
        for w in (l.split('\t') for l in run(['-r', path, '-Y', '%s.stream eq %d' % (proto, int(sid)), '-T', 'fields', '-e', 'frame.len', '-e', 'frame.cap_len'], 60).splitlines()):
            if len(w) == 2 and w[0].isdigit() and w[1].isdigit() and int(w[1]) < int(w[0]): short += 1; snap = max(snap, int(w[1]))
    return {'a': a.group(1) if a else '', 'b': b.group(1) if b else '', 'seg': o, 'cut': n >= 400000, 'short': short, 'snap': snap, 'enc': bool(n > 200) and sum(z[1].count('.') for z in o) > 0.3 * sum(len(z[1]) for z in o)}


_MR = collections.OrderedDict()


def mrows(files, f):
    """여러 지점을 합친 목록(캐시). 쪽을 넘길 때마다 수십만 행을 다시 합치고 정렬하지 않게 최근 2개를 둔다. 파일이 바뀌면(mtime) 다시 만든다"""
    k = (tuple((n, p, os.path.getmtime(p)) for n, p in files), f)
    with LOCK:
        if k in _MR: _MR.move_to_end(k); USED[('mr',) + k] = time.time(); return _MR[k]
    o = _mrows(files, f)
    with LOCK:
        _MR[k] = o; USED[('mr',) + k] = time.time()
        while len(_MR) > (1 if CROWS < 4 else 2): USED.pop(('mr',) + _MR.popitem(False)[0], None)
    return o


def _mrows(files, f):
    """여러 지점을 시간순으로 합친다. 해석은 지점마다 따로 한다 — 한 파일로 합쳐 해석하면 같은 패킷이 재전송으로 잘못 보인다."""
    o = []
    with __import__('concurrent.futures').futures.ThreadPoolExecutor(max(1, SLOTS - 1)) as ex:
        for (n, _), R in zip(files, ex.map(lambda x: rows(x[1], f), files)): o += [(n, r) for r in R]      # 원본 행은 참조만(복사하지 않는다)
    o.sort(key=lambda z: float(z[1][2] or 0)); o = o[:MAXROW]; t0 = float(o[0][1][2]) if o else 0
    return MRow(o, t0)


class MRow(list):
    """합친 목록: (지점 번호, 원본 행) 참조를 들고 있다가 꺼낼 때만 지점 번호 · 상대 시각을 넣은 행을 만든다(합친 목록이 원본 행을 통째로 복사해 메모리가 두 배가 되지 않게)"""
    def __init__(self, o, t0): super().__init__(o); self.t0 = t0
    def _mk(self, z): n, r = z; return [r[0], '%.6f' % (float(r[2] or 0) - self.t0)] + r[2:8] + [str(n)] + r[9:]
    def __getitem__(self, i):
        v = list.__getitem__(self, i)
        return [self._mk(z) for z in v] if isinstance(i, slice) else self._mk(v)
    def __iter__(self): return (self._mk(z) for z in list.__iter__(self))


def mstats(files, names, k, f):
    if k == 'io': return stats(None, k, f, mrows(files, f))
    if k == 'phs': return {'phs': [x for n, p in files for x in [['%d. %s' % (n + 1, names[n]), 0, 0, -1]] + stats(p, k, f)['phs']]}
    o = None
    for n, p in files:
        s = stats(p, k, f)
        if not o: o = {'cols': ['Point'] + s['cols'], 'rows': [], 'num': [v + 1 for v in s['num']]}
        o['rows'] += [['%d. %s' % (n + 1, names[n])] + r for r in s['rows']]
        if s.get('cut'): o['cut'] = True; o['note'] = s['note']
    return o
