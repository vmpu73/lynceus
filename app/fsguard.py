"""장비 디스크 보호(Device disk guard, 1.0.0.1).

Lynceus가 장비에서 돌리는 작업(패킷 캡처 · esxtop · 로그 스트림 · ESX 번들 등 작업 대장(Jobs)에 오르는 모든 장비 작업, NSX Manager ·
Edge · vCenter 지원 번들)이 실행되는 동안 대상 장비의 파일 시스템 사용률을 가볍게 읽는다.
- 시작 전: 사용률이 한도 이상이면 시작하지 않는다(Refused).
- 실행 중: 장비마다 한 번씩 주기적으로 읽고(기본 15초, vCenter는 모니터링 값이 5분 단위라 60초), 한도에 닿으면 그 장비의 작업을
  기존 정리 경로로 끝낸다(작업 대장: 표식 프로세스 INT → KILL 뒤 임시 파일 정리, 번들: 취소 경로 = NSX 대기 번들 삭제 · vCenter 번들 삭제).
- 화면 경고(GET /api/fsguard → static/fsguard.js)와 감사 로그(fsguard.refuse · fsguard.stop · fsguard.warn · fsguard.unread)를 남긴다.

읽기 방법(모두 읽기 전용, 장비에 파일을 만들지 않는다. 호출은 devices의 호출 한도(Rate) 안에서 나간다):
- ESX: SSH 한 번 — localcli --formatter=xml system visorfs ramdisk list(ramdisk 공간 · inode) + storage filesystem list(OSDATA).
  hostd에 로그인하는 명령은 쓰지 않는다(다른 ESX 읽기와 같은 원칙). localcli는 ESXi 8.0.3에서 csv · keyvalue 서식이 없고
  xml 서식은 있다(실측: Unable to find requested formatter: csv). 오류 문구가 오면 못 읽음으로 본다
- NSX Manager: GET /api/v1/cluster/nodes/<node>/status → system_status.file_systems(mount · total · used, KB)
- NSX Edge: GET /api/v1/transport-nodes/<node>/status → node_status.system_status.file_systems(같은 형식, SSH 없음)
- vCenter: POST /api/session → GET /api/appliance/monitoring(항목 목록, 한 번) · GET /api/appliance/monitoring/query
  (storage.used.filesystem.* · storage.totalsize.filesystem.*, 최근 10분 MAX) → DELETE /api/session

한도(관리자가 Settings에서 낮출 수만 있다 — CAP보다 느슨하게 못 한다). 근거는 docs/운영활용가이드.md 6-4절 Running Tasks의 '장비 디스크 보호' 표:
- NSX Manager · Edge 80%: NSX 알람 정의 Manager/Edge Disk Usage High의 기본 기준(80%, Very High 90%). NSX에서 기준을 더 낮게 바꿨으면
  그 값(nsxdefs.DEFS, 인벤토리 동기화 때 읽은 값)을 따른다. 장비 자신의 디스크 알람이 울리기 전에 Lynceus가 먼저 멈춘다.
- vCenter 75%: VCF Operations 진단의 vCenter 디스크 경고 기준(75%, 위험 85%)과 KB 313077(/storage/log 75% 노랑 · 85% 빨강, 추론).
  /storage/archive는 설계상 가득 차는 파티션이라 판정하지 않는다(KB 318803, 추론).
- ESX는 Lynceus가 실제로 파일을 쓸 수 있는 곳과 그 밖의 시스템 ramdisk를 나눈다(공식 퍼센트 기준은 찾지 못했다, 추론).
  · 작업 영역 80%(공간) · 80%(inode): tmp ramdisk(/tmp)와 ESX-OSData(/var/tmp = /scratch/var/tmp). 코드로 확인한 쓰기 위치:
    vm-support -s는 /var/tmp · /tmp에 임시 파일을 만들 수 있어 전후를 비교해 지우고(bundles.py TMPDIRS), 표식 임시 파일도
    /tmp · /var/tmp에만 둔다(jobs.py TMPDIRS). 캡처(pktcap-uw -o -) · esxtop · 로그 스트림은 표준 출력으로만 보내 파일을 쓰지 않는다.
    KB 318795(/tmp 90~100%에서 호스트 응답 없음) · KB 429012(/tmp 100%) · KB 342828(inode 표 가득 참) 증상보다 여유를 둔 값.
  · 시스템 ramdisk 95%(공간 · inode): root · etc · opt · var · configstore · hostdstats · nsx-idps 등. Lynceus는 쓰지 않으며 크기가
    고정이라 평상시에도 높다(실측 ESXi 8.0.3: root 32 MiB 중 78.6%). 가득 참(KB 316556 · 394550) 직전에만 멈춘다.
"""
import collections, csv, io, json, re, threading, time

CAP = {'mgr': 80, 'edge': 80, 'vc': 75, 'host': 80, 'inode': 80, 'hostsys': 95}      # 공식 · 안전 상한(이보다 느슨하게 설정할 수 없다)
FLOOR = 50                                                              # 이보다 낮게 정하면 평소 상태로도 작업이 막힌다
SKEY = {k: 'fsg_' + k for k in CAP}                                    # Settings 키(fsg_mgr · fsg_edge · fsg_vc · fsg_host · fsg_inode · fsg_hostsys)
SDEF = dict({SKEY[k]: v for k, v in CAP.items()}, fsg_s=15)
SLIM = dict({SKEY[k]: (FLOOR, v) for k, v in CAP.items()}, fsg_s=(10, 60))
VC_MIN_S = 60          # vCenter 모니터링 값은 5분 간격 표본이라 더 자주 읽어도 새 값이 없다
FRESH_S = 5            # 시작 전 확인이 같은 장비를 이 시간 안에 다시 읽지 않는다(여러 지점 캡처)
KIND = {'host': 'host', 'edgeroot': 'edge', 'edge': 'edge', 'edge2': 'edge', 'mgr': 'mgr', 'vc': 'vc'}
NAME = {'host': 'ESX host', 'edge': 'NSX Edge', 'mgr': 'NSX Manager', 'vc': 'vCenter'}
VC_SKIP = ('archive', 'swap')      # archive: 설계상 가득 참(KB 318803, 추론) · swap: 파일 시스템이 아님
EV_KEEP = 50
IV_MIN, LOOP_S = 10, 1      # 감시 간격 하한(초) · 감시 스레드가 할 일을 보는 간격(시험에서만 줄인다)

REFUSE = 'Not started: %s: partition %s is %s%% used, at or above the Lynceus limit of %s%%. Free up space on that partition first'
STOP = '%s: partition %s reached %s%% used, the Lynceus limit of %s%%. Lynceus stopped %s and cleaned up what it had started on the device'
WARN = '%s: partition %s reached %s%% used, the Lynceus limit of %s%%. The terminal stays open so you can free up space'


class Refused(RuntimeError): pass


def pct_s(v): return ('%.1f' % v).rstrip('0').rstrip('.')


_XS = re.compile(r'<structure\b[^>]*>(.*?)</structure>', re.S)
_XF = re.compile(r'<field\s+name="([^"]*)"\s*>\s*<(integer|string|boolean|long|double)>(.*?)</\2>\s*</field>', re.S)


def _key(z): return re.sub(r'[^a-z0-9]', '', z.lower())


def _rows(txt):
    """localcli --formatter=xml 출력(또는 csv 출력) → [dict]. 이름은 소문자 · 영숫자만 남겨 맞춘다(Ramdisk Name · RamdiskName 모두).
    xml은 정규식으로 structure · field만 읽는다(외부 개체 · DTD를 해석하지 않는다)"""
    import html
    if '<structure' in (txt or ''):
        return [{_key(n): html.unescape(v).strip() for n, _t, v in _XF.findall(b)} for b in _XS.findall(txt)]
    L = [l for l in (txt or '').splitlines() if l.strip()]
    if not L: return []
    r = list(csv.reader(io.StringIO('\n'.join(L))))
    h = [_key(z) for z in r[0]]
    return [{h[i]: z.strip() for i, z in enumerate(row) if i < len(h) and h[i]} for row in r[1:]]


def _n(v):
    m = re.search(r'-?\d+(?:\.\d+)?', str(v or ''))
    return float(m.group(0)) if m else None


ESX_WORK = ('tmp',)      # Lynceus가 파일을 쓸 수 있는 ramdisk(/tmp). /var/tmp는 /scratch/var/tmp = ESX-OSData
ESX_ERR = re.compile(r'Unable to find requested formatter|^\s*Errors?:|command not found|Unknown command', re.I | re.M)


ESX_OSD = {}      # 호스트마다 마지막 OSDATA 측정(시각, 목록)


def esx_parts(txt):
    """ESX 읽기 결과 → 측정 목록 [{part, used, total, metric, cls}]. cls: work(Lynceus가 쓰는 곳: tmp ramdisk · OSDATA) · sys(그 밖의 ramdisk).
    ramdisk: Used / Maximum(KiB), UsedInodes / MaximumInodes. Free 칸은 퍼센트라 쓰지 않는다(실측 ESXi 8.0.3). OSDATA: (Size - Free) / Size(바이트)"""
    m = ESX_ERR.search(txt or '')
    if m:
        L = [l.strip() for l in (txt or '')[m.start():].splitlines() if l.strip() and l.strip() != '@@FSG@@']
        raise RuntimeError('The ESX host could not run the read command: %s' % ' '.join(L[:2])[:160])
    a, _, b = (txt or '').partition('@@FSG@@')
    out = []
    for z in _rows(a):
        nm = z.get('ramdiskname') or z.get('name') or z.get('mountpoint')
        if not nm: continue
        cls = 'work' if nm in ESX_WORK or z.get('mountpoint') == '/tmp' else 'sys'
        mx, us = _n(z.get('maximum')), _n(z.get('used'))
        if mx and mx > 0 and us is not None: out.append({'part': 'ramdisk %s' % nm, 'used': us, 'total': mx, 'metric': 'space', 'cls': cls})
        mi, ui = _n(z.get('maximuminodes')), _n(z.get('usedinodes'))
        if mi and mi > 0 and ui is not None: out.append({'part': 'ramdisk %s' % nm, 'used': ui, 'total': mi, 'metric': 'inode', 'cls': cls})
    if not out: raise RuntimeError('The ESX host did not report its ramdisks')
    for z in _rows(b):
        vn, ty = z.get('volumename') or '', (z.get('type') or '').upper()
        if not (vn.upper().startswith('OSDATA') or ty in ('VMFSOS',)): continue      # ESX-OSData(/scratch · /var/tmp · /var/log가 있는 곳)만. 데이터스토어는 Lynceus가 쓰지 않는다
        sz, fr = _n(z.get('size')), _n(z.get('free'))
        if sz and sz > 0 and fr is not None: out.append({'part': vn or z.get('mountpoint') or 'OSDATA', 'used': sz - fr, 'total': sz, 'metric': 'space', 'cls': 'work'})
    return out


def nsx_parts(sysst):
    """NSX system_status.file_systems(KB) → 측정 목록. tmpfs · devtmpfs · /run · /dev · 1 GB 미만은 판정하지 않는다(Health Check와 같은 기준)"""
    out = []
    for f in (sysst or {}).get('file_systems') or []:
        if not isinstance(f, dict): continue
        m, t = str(f.get('mount') or ''), f.get('total') or 0
        if not m.startswith('/') or t <= 1 << 20 or f.get('type') in ('tmpfs', 'devtmpfs') or m.startswith(('/run', '/dev')): continue
        out.append({'part': m, 'used': float(f.get('used') or 0), 'total': float(t), 'metric': 'space'})
    if not out: raise RuntimeError('NSX did not report the file systems of this node')
    return out


def vc_part(x): return {'root': '/', 'boot': '/boot'}.get(x, '/storage/' + x)


def judge(parts, lim):
    """측정 목록 → 한도 이상인 것(사용률 높은 순). lim: {'space': %, 'inode': %, 'sys': %(ESX 시스템 ramdisk)}"""
    o = []
    for p in parts:
        if not p.get('total'): continue
        p['pct'] = round(100.0 * p['used'] / p['total'], 1)
        p['limit'] = lim['sys'] if p.get('cls') == 'sys' and 'sys' in lim else lim.get(p.get('metric', 'space'), lim['space'])      # ESX 시스템 ramdisk는 공간 · inode 모두 sys 한도
        if p['pct'] >= p['limit']: o.append(p)
    return sorted(o, key=lambda p: p['pct'] - p['limit'], reverse=True)


OSD_STALE_S = 120      # 이보다 오래된 OSDATA 값은 '오래된 값'으로 표시한다(정상 주기 60초)


def osd_tail(dev, c, why=''):
    """이번에 filesystem list 를 보내지 못했을 때 붙일 OSDATA 칸. 캐시가 있으면 그 값(나이 · 오래됨 표시), 없으면 '읽지 못함' 칸 하나(QA: 조용히 빠지면 4상태 규칙 위반)"""
    import hostq
    if why:      # 이번 읽기에서 명령이 실패했다: '읽지 못함' 칸에 그 이유, 캐시가 있으면 그 값도(나이 · 오래됨 표시)
        age = round(time.time() - c[0]) if c else 0
        return [{'part': 'File system list (OSDATA)', 'metric': 'space', 'used': None, 'total': None, 'unk': True, 'why': why, 'todo': 'Run localcli storage filesystem list in an ESX shell to see the full message, then check again'}] + [dict(z, cached=age, stale=age > OSD_STALE_S) for z in (c[1] if c else [])]
    if c:
        age = round(time.time() - c[0])
        return [dict(z, cached=age, stale=age > OSD_STALE_S) for z in c[1]]
    wait = hostq.backoff(dev, 'stor')
    why = ('The last storage command on this host did not finish in time; Lynceus waits %d s before sending it again' % wait) if wait else 'Another storage read is running on this host'
    return [{'part': 'File system list (OSDATA)', 'metric': 'space', 'used': None, 'total': None, 'unk': True, 'why': why, 'todo': 'Check again in a moment'}]


def label(p): return p['part'] + (' (inodes)' if p.get('metric') == 'inode' else '')


class Guard:
    def __init__(self, store, fab, sett, defs=None):
        self.s, self.fab, self.sett, self.defs = store, fab, sett, defs
        self.lk = threading.RLock(); self.w = {}; self.cache = {}; self.inflight = set(); self.due = {}; self.th = None; self.vcitems = {}
        try: self.ev = collections.deque((store.get('fsguard_ev') or [])[-EV_KEEP:], EV_KEEP)
        except Exception: self.ev = collections.deque([], EV_KEEP)

    # ── 한도
    def limits(self):
        st = self.sett() if callable(self.sett) else (self.sett or {})
        out = {}
        for k, cap in CAP.items():
            try: v = int(st.get(SKEY[k], cap))
            except (TypeError, ValueError): v = cap
            out[k] = max(FLOOR, min(cap, v))      # 저장된 값이 어떻든 상한을 넘지 않는다
        try: iv = float(st.get('fsg_s') or 15)
        except (TypeError, ValueError): iv = 15
        out['interval'] = max(IV_MIN, min(60, iv))
        return out

    def lim(self, gk, px=''):
        L = self.limits(); sp = L[gk]; basis = 'Lynceus limit'
        D = self.defs if self.defs is not None else getattr(__import__('nsxdefs'), 'DEFS', None)
        if gk in ('mgr', 'edge') and D:      # NSX에서 디스크 알람 기준을 더 낮게 정했으면 그 값을 따른다(읽어 둔 값만 쓴다, 장비 호출 없음)
            try:
                w = D.lim('%s.disk' % gk, px).get('w')
                if w and w < sp: sp, basis = int(w), 'NSX alarm definition'
            except Exception: pass
        return {'space': sp, 'inode': L['inode'], 'sys': L['hostsys'], 'basis': basis}

    # ── 읽기(조회 전용)
    def _fabs(self, f): return getattr(f, 'fabs', None) or [f]

    def _node(self, gk, dev):
        """dev(IP 또는 NSX 노드 ID) → (Fabric, 인벤토리 항목)"""
        f = self.fab()
        if not f: raise RuntimeError('Register NSX first')
        for g in self._fabs(f):
            for x in list(getattr(g, 'idx', {}).values()):
                if isinstance(x, dict) and x.get('kind') == gk and dev in (x.get('ip'), x.get('node'), x.get('id')): return g, x
        raise RuntimeError('%s %s is not in the inventory. Sync the inventory' % (NAME[gk], dev))

    def read(self, gk, dev):
        """(장비 이름, 측정 목록, NSX 인스턴스 표시)"""
        f = self.fab()
        if gk == 'host':
            nm = dev
            try: nm = self._node('host', dev)[1].get('name') or dev
            except Exception: pass
            # ramdisk 는 15초마다, storage filesystem list(OSDATA)는 60초에 한 번 · 다른 스토리지 조회(스토리지 탭)가 돌지 않을 때만(hostq).
            # APD · 접근 불가 NFS 호스트에서는 filesystem list 가 오래 걸린다: 앞 명령이 끝나지 않았으면 보내지 않고 마지막 OSDATA 값을 다시 쓴다.
            # 명령은 구역마다 종료 코드를 본다(devices.run_sections, QA RK-OPS-05): 못 읽은 구역이 있으면 정상으로 판정하지 않는다
            import hostq
            D = __import__('devices'); sh = f.ssh('host', dev); c = ESX_OSD.get(dev)
            full = not (c and time.time() - c[0] < 60) and not hostq.backoff(dev, 'stor')
            if full:
                try:
                    with hostq.slot(dev, 'stor', 'The disk guard read'): S = D.run_sections(sh, [('rd', 'localcli --formatter=xml system visorfs ramdisk list'), ('fs', 'localcli --formatter=xml storage filesystem list')], timeout=25)      # localcli: hostd 로그인 없음, csv 서식 없음 · xml 있음(실측 8.0.3)
                    if 'rd' in S.bad: raise RuntimeError('The ESX host could not run the read command: %s' % '; '.join('%s: %s' % z for z in S.bad.items())[:200])
                    if 'fs' in S.bad:      # QA EOO-N2: 파일 시스템 목록만 실패하면 읽은 ramdisk(/tmp)는 판정하고 OSDATA 만 '읽지 못함'(예전: 전체 오류 → /tmp 보호 없음)
                        return nm, esx_parts(S['rd']) + osd_tail(dev, c, 'The file system list command failed: %s' % S.bad['fs'][:160]), ''
                    P = esx_parts(S['rd'] + '\n@@FSG@@\n' + S['fs']); ESX_OSD[dev] = (time.time(), [z for z in P if not z['part'].startswith('ramdisk ')]); return nm, P, ''
                except hostq.Busy: pass
            S = D.run_sections(sh, [('rd', 'localcli --formatter=xml system visorfs ramdisk list')], timeout=25)
            if S.bad: raise RuntimeError('The ESX host could not run the read command: %s' % '; '.join('%s: %s' % z for z in S.bad.items())[:200])
            P = esx_parts(S['rd'])
            return nm, P + osd_tail(dev, c), ''
        if gk in ('mgr', 'edge'):
            g, x = self._node(gk, dev); n = (g.pick(x) if hasattr(g, 'pick') else g).nsx
            if gk == 'mgr': s = n.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
            else: s = (n.get('/api/v1/transport-nodes/%s/status' % x['node']).get('node_status') or {}).get('system_status') or {}
            return x.get('name') or dev, nsx_parts(s), getattr(g, 'px', '') or ''
        if gk == 'vc':
            v = (f.vc_owner(dev) if hasattr(f, 'vc_owner') else f).vcs[dev].c
            return v.get('name') or v['addr'], self._vc(v), ''
        raise ValueError(gk)

    def _vc(self, v):
        import base64, urllib.parse, bundles, devices
        c = bundles.Conn(v['addr'], v.get('verify'), v.get('fp')); tok = None
        def req(m, p, body=None, h=None): return bundles.vc_req(c, m, p, body, h or {}, wait=30)      # 429 · 503: 그 vCenter를 멈추고 다시 보낸다(QA OPS-19)
        try:
            c.open(); rs = req('POST', '/api/session', b'', {'Authorization': 'Basic ' + base64.b64encode(('%s:%s' % (v['user'], v['pw'])).encode()).decode()}); t = rs.read()
            if rs.status not in (200, 201): raise RuntimeError('vCenter login HTTP %d' % rs.status)
            tok = json.loads(t); H = {'vmware-api-session-id': tok, 'Accept': 'application/json'}
            items = self.vcitems.get(v['addr'])
            if items is None:      # 이 vCenter가 가진 파티션 항목(한 번만 읽는다): 없는 이름을 물으면 질의 전체가 실패할 수 있다
                rs = req('GET', '/api/appliance/monitoring', None, H); t = rs.read()
                if rs.status != 200: raise RuntimeError('vCenter API HTTP %d /api/appliance/monitoring' % rs.status)
                ids = {z.get('id') for z in json.loads(t) or [] if isinstance(z, dict)}
                items = sorted(i[len('storage.used.filesystem.'):] for i in ids if i and i.startswith('storage.used.filesystem.') and 'storage.totalsize.filesystem.' + i[len('storage.used.filesystem.'):] in ids)
                items = [i for i in items if i not in VC_SKIP]; self.vcitems[v['addr']] = items
            if not items: raise RuntimeError('vCenter did not report any partition')
            now = time.time(); iso = lambda z: time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(z))
            q = [('names', 'storage.%s.filesystem.%s' % (a, i)) for i in items for a in ('used', 'totalsize')] + [('interval', 'MINUTES5'), ('function', 'MAX'), ('start_time', iso(now - 600)), ('end_time', iso(now))]
            rs = req('GET', '/api/appliance/monitoring/query?' + urllib.parse.urlencode(q), None, H); t = rs.read()
            if rs.status != 200: raise RuntimeError('vCenter API HTTP %d /api/appliance/monitoring/query' % rs.status)
            val = {}
            for z in json.loads(t) or []:
                d = [w for w in (z.get('data') or []) if str(w).strip()]
                if d: val[z.get('name')] = float(d[-1])
            out = [{'part': vc_part(i), 'used': val['storage.used.filesystem.' + i], 'total': val['storage.totalsize.filesystem.' + i], 'metric': 'space'}
                   for i in items if val.get('storage.totalsize.filesystem.' + i) and ('storage.used.filesystem.' + i) in val]
            if not out: raise RuntimeError('vCenter did not report partition sizes in the last 10 minutes')
            return out
        finally:
            if tok:
                try: req('DELETE', '/api/session', None, {'vmware-api-session-id': tok}).read()
                except Exception: pass
            c.close()

    def check(self, gk, dev, fresh=0):
        """장비 한 대 판정 → {name, parts, hit(가장 높은 초과 · 없으면 None), err, t}. fresh초 안에 읽은 값이 있으면 다시 읽지 않는다"""
        k = (gk, dev); c = self.cache.get(k)
        if fresh and c and time.time() - c['t'] < fresh: return c
        try:
            nm, P, px = self.read(gk, dev); L = self.lim(gk, px); H = judge(P, L)
            U = [{'part': p['part'], 'why': p.get('why', ''), 'todo': p.get('todo', '')} for p in P if p.get('unk')] + [{'part': p['part'], 'why': 'Value from %d s ago (not refreshed)' % p['cached'], 'todo': 'Check again in a moment'} for p in P if p.get('stale')]
            r = {'name': nm, 'parts': P, 'hit': H[0] if H else None, 'err': '', 't': time.time(), 'basis': L['basis'], 'unread': U, 'state': 'bad' if H else 'unk' if U else 'ok'}
        except Exception as e:
            r = {'name': (c or {}).get('name') or dev, 'parts': [], 'hit': None, 'err': (str(e) or type(e).__name__)[:200], 't': time.time(), 'unread': [], 'state': 'unk'}
        self.cache[k] = r; return r

    # ── 시작 전 확인
    def precheck(self, kind, dev, what, who='', mode='stop'):
        gk = KIND.get(kind)
        if not gk or not dev: return None
        r = self.check(gk, dev, FRESH_S); dn = '%s %s' % (NAME[gk], r['name'])
        if r['err']:      # 못 읽으면 시작은 막지 않는다(작업 중에 다시 읽는다). 감사 로그에 남긴다
            self.s.audit(who or 'system', 'fsguard.unread', device=dn, task=what, error=r['err']); return r
        if r.get('unread'): self.s.audit(who or 'system', 'fsguard.unread', device=dn, task=what, error='; '.join('%s: %s' % (u['part'], u['why']) for u in r['unread'])[:300])
        h = r['hit']
        if h and mode == 'stop':
            msg = REFUSE % (dn, label(h), pct_s(h['pct']), h['limit'])
            self._event('refused', gk, dev, dn, h, what, who, msg); raise Refused(msg)
        return r

    # ── 작업 중 감시
    def watch(self, key, kind, dev, what, who='', stop=None):
        """key: 작업 표식(또는 번들 ID). stop(msg): 한도에 닿으면 한 번 부른다. None이면 경고만(터미널)"""
        gk = KIND.get(kind)
        if not gk or not dev: return
        with self.lk:
            self.w[key] = {'key': key, 'gk': gk, 'dev': dev, 'what': what, 'who': who, 'stop': stop, 't': time.time(), 'done': False, 'warned': False}
            self.due.setdefault((gk, dev), time.time() + self.limits()['interval'])
            if not self.th or not self.th.is_alive():
                self.th = threading.Thread(target=self._loop, daemon=True, name='fsguard'); self.th.start()

    def unwatch(self, key):
        with self.lk:
            w = self.w.pop(key, None)
            if w and not any((z['gk'], z['dev']) == (w['gk'], w['dev']) for z in self.w.values()): self.due.pop((w['gk'], w['dev']), None)

    def _loop(self):
        while True:
            with self.lk:
                if not self.w: self.th = None; return
                now = time.time(); go = [k for k, t in self.due.items() if t <= now and k not in self.inflight]
                for k in go: self.inflight.add(k)
            for k in go: threading.Thread(target=self._tick, args=(k,), daemon=True, name='fsguard-%s' % k[1]).start()
            time.sleep(LOOP_S)

    def _tick(self, k):
        gk, dev = k
        try: r = self.check(gk, dev)
        finally:
            with self.lk:
                self.inflight.discard(k)
                if k in self.due: iv = self.limits()['interval']; self.due[k] = time.time() + (max(iv, VC_MIN_S) if gk == 'vc' else iv)
        h = r.get('hit'); dn = '%s %s' % (NAME[gk], r['name'])
        with self.lk: W = [w for w in self.w.values() if (w['gk'], w['dev']) == k and not w['done']]
        for w in W:
            w['last'] = {'t': r['t'], 'err': r['err'], 'top': max((p.get('pct', 0) for p in r['parts']), default=None), 'state': r.get('state'), 'unread': r.get('unread', [])}
            if r['err']:
                w['fail'] = w.get('fail', 0) + 1
                if w['fail'] == 3: self.s.audit(w['who'] or 'system', 'fsguard.unread', device=dn, task=w['what'], error=r['err'], note='3 reads in a row failed while the task runs; the task continues')
                continue
            w['fail'] = 0
            if not h: continue
            if w['stop']:
                w['done'] = True; msg = STOP % (dn, label(h), pct_s(h['pct']), h['limit'], w['what'])
                self._event('stopped', gk, dev, dn, h, w['what'], w['who'], msg)
                threading.Thread(target=self._halt, args=(w, msg), daemon=True).start()
            elif not w['warned']:
                w['warned'] = True; msg = WARN % (dn, label(h), pct_s(h['pct']), h['limit'])
                self._event('warned', gk, dev, dn, h, w['what'], w['who'], msg)

    def _halt(self, w, msg):
        try: w['stop'](msg)
        except Exception as e: self.s.audit('system', 'fsguard.stop_error', task=w['what'], error=str(e)[:200])
        finally: self.unwatch(w['key'])

    # ── 기록 · 화면
    def _event(self, act, gk, dev, dn, h, what, who, msg):
        e = {'t': time.time(), 'action': act, 'kind': gk, 'dev': dev, 'device': dn, 'part': label(h), 'pct': h['pct'], 'limit': h['limit'], 'task': what, 'who': who, 'msg': msg,
             'id': '%x' % int(time.time() * 1000)}
        with self.lk:
            self.ev.append(e)
            try: self.s.put('fsguard_ev', list(self.ev))
            except Exception: pass
        self.s.audit(who or 'system', {'refused': 'fsguard.refuse', 'stopped': 'fsguard.stop', 'warned': 'fsguard.warn'}[act], device=dn, partition=label(h), used_pct=h['pct'], limit_pct=h['limit'], task=what)

    def events(self, hours=24):
        lo = time.time() - hours * 3600
        return [e for e in list(self.ev) if e['t'] >= lo]

    def state(self):
        L = self.limits()
        with self.lk: W = [{'key': w['key'], 'task': w['what'], 'who': w['who'], 'device': '%s %s' % (NAME[w['gk']], (self.cache.get((w['gk'], w['dev'])) or {}).get('name') or w['dev']), 'since': w['t'], 'stop': bool(w['stop']), 'last': w.get('last')} for w in self.w.values()]
        return {'limits': {k: L[k] for k in CAP}, 'caps': dict(CAP), 'floor': FLOOR, 'interval': L['interval'], 'watching': W, 'events': self.events()}
