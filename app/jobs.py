"""장비에서 띄운 작업의 대장. 시작 전에 적고, 끝난 뒤 장비에 남은 프로세스가 없는지 확인해 지운 다음에만 대장에서 뺀다.
표식: ESX는 셸 명령줄의 'VONE-<tag>', Edge는 환경 변수 'VONE=<tag>'. 표식이 있는 프로세스 묶음만 건드린다.

흔적 없음(zero footprint) 보증 — 2026-12-05 감사로 더한 것:
- touch 표: Lynceus가 SSH로 닿은 장비를 모두 적는다(대장 작업 + 짧은 조회 명령). '깨끗함 확인'은 연결이 열려 있는 장비만이 아니라
  최근 24시간에 닿은 장비 전부를 본다. 확인하지 못한 장비는 이유와 함께 '확인 못 함'으로 남고, 그런 장비가 하나라도 있으면
  화면은 '남은 것 없음'이라고 말하지 않는다.
- boot 표식: 이 프로세스가 짧은 조회 명령에 붙이는 표식(devices.bounded). 다시 시작한 뒤에는 다른 값이 되므로,
  앞선 실행이 죽으며 남긴 조회 명령은 표식으로 찾아 끝낼 수 있고 지금 도는 조회는 건너뛴다.
- 표식 임시 파일: 장비에 파일을 써야 하는 기능은 경로에 'VONE-<tag>'를 넣는다. 확인은 /tmp · /var/tmp 에서 표식이 붙은 것만 지운다."""
import hashlib, os, re, secrets, shlex, subprocess, time, uuid

PS = re.compile(r'^(\d+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s*(.*)')
EDGE = "for f in $(grep -lsa 'VONE=%s' /proc/[0-9]*/environ 2>/dev/null); do p=${f#/proc/}; p=${p%%/environ}; echo $p $(tr '\\0' '\\n' < $f 2>/dev/null | grep -a '^VONE=' | head -1 | cut -c6-30) $(tr '\\0' ' ' < /proc/$p/cmdline 2>/dev/null | cut -c1-80); done"      # pid, 표식, 명령줄
TAG = re.compile(r'VONE-(vo[0-9a-f]+)')
MARK = re.compile(r'^(?:\S*/)?(?:busybox\s+)?(?:a|da|ba)?sh\s+-c\s+: VONE-(vo\w+);')      # QA OPS13-N2: Lynceus가 띄운 ESX 명령줄 모양(sh -c ': VONE-<tag>; …')만 표식으로 인정한다
SUS_KEEP = 24 * 3600      # QA OPS13-N1: 의심 잔존은 터미널을 닫은 시각부터 24시간 대장에 남긴다
SUSPECT = ('%d suspected leftover processes in unmarked groups: %s. Lynceus did not end them: check them on the host (ps -cg) '
           'and end them only if they belong to the closed terminal')      # QA OPS12-N1
TMPDIRS = ('/tmp', '/var/tmp')
FILES = "for d in %s; do for p in $d/*VONE-vo*; do [ -e \"$p\" ] && echo \"$p\"; done; done" % ' '.join(TMPDIRS)      # 표식이 붙은 임시 파일 · 폴더
TOUCH_H = 24      # '깨끗함 확인'이 다시 보는 기간(시간)
TOUCH_KEEP_H = 168      # 확인하지 못한 장비(대기 · 확인 실패 · 오류)는 24시간이 지나도 이 기간까지 화면 · 확인 대상에 남긴다(QA OPS-N5: 확인 없이 24시간 뒤 조용히 사라졌다)
PENDING_S = 1800      # 마지막 사용 뒤 이만큼(초) 확인하지 않은 장비는 '정리 확인 필요'로 보인다


def kind_of(kind):
    """확인에 쓰는 로그인 종류: Edge CLI(admin)로만 닿은 Edge도 프로세스는 root로만 볼 수 있다"""
    return {'edge': 'edgeroot', 'edge2': 'edgeroot'}.get(kind, kind)


def machine_id():
    """이 컴퓨터의 고정 ID. 어플라이언스: /etc/machine-id(봉인(seal.sh) 때 비우므로 배포한 VM마다 첫 부팅에 새로 생긴다).
    개발용 맥: IOPlatformUUID. 둘 다 없으면 MAC 주소. 실행 계정(root · nts)에 따라 달라지지 않는 것만 쓴다"""
    for f in ('/etc/machine-id', '/var/lib/dbus/machine-id'):
        try:
            v = open(f).read().strip()
            if v: return v
        except OSError: pass
    try:
        o = subprocess.run(['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', o)
        if m: return m.group(1)
    except Exception: pass
    return '%012x' % uuid.getnode()


def inst_host(root):
    """표식(job_inst)이 속한 곳: 컴퓨터 ID + 데이터 폴더 위치. 데이터 폴더를 다른 컴퓨터나 다른 폴더(같은 컴퓨터의 두 번째 Lynceus)로
    복사해 열면 값이 달라진다"""
    return hashlib.sha256(('%s\0%s' % (machine_id(), os.path.realpath(root))).encode()).hexdigest()[:16]


class Jobs:
    def __init__(self, store, fab):
        self.store, self.fab, self.live = store, fab, set()      # live: 이 프로세스가 지금 돌리고 있는 작업
        # 표식 앞부분(job_inst): 여러 Lynceus가 같은 장비를 볼 때 남의 작업을 끝내지 않게 한다. 데이터 폴더를 복사한 다른 Lynceus는
        # 같은 값을 물려받으므로, 값을 만든 곳(inst_host)을 함께 적어 두고 다른 곳에서 열리면 새로 만든다(1.0.0.1)
        here = inst_host(getattr(store, 'root', '') or '.'); inst, host = store.get('job_inst'), store.get('job_inst_host')
        if inst and host and host != here:
            old = inst; inst = secrets.token_hex(3)
            while inst == old: inst = secrets.token_hex(3)
            gone = 0
            for t_ in ('job', 'touch', 'jobgrp', 'jobsus'):      # 복사해 온 대장 · 닿은 장비 목록은 원래 Lynceus의 것이다: 이 Lynceus가 그 작업을 확인 · 정리하지 않게 뺀다
                try: gone += len(store.q('select 1 from %s' % t_)) if t_ == 'job' else 0; store.q('delete from %s' % t_)
                except Exception: pass      # 표가 아직 없다
            try: store.audit('system', 'job.inst', reason='The data directory was opened on a different machine or folder', old=old, new=inst, dropped=gone)
            except Exception: pass
        self.inst = inst or secrets.token_hex(3)
        if self.inst != store.get('job_inst'): store.put('job_inst', self.inst)
        if host != here: store.put('job_inst_host', here)
        self.mine = 'vo' + self.inst      # 확인 · 정리는 이 앞부분이 붙은 표식만 본다(실측 2026-12-05: 다른 Lynceus의 tail이 같은 Edge에서 돌고 있었다)
        self.boot = self.mine + secrets.token_hex(4)      # 이 실행이 짧은 조회 명령에 붙이는 표식(다시 시작하면 바뀐다)
        store.q('create table if not exists job(tag text primary key, dev text, kind text, what text, t real, ttl integer, who text, note text)')
        store.q('create table if not exists touch(dev text, kind text, t real, vt real, vstate text, vnote text, primary key(dev, kind))')
        store.q('create table if not exists jobgrp(tag text primary key, gid text)')
        store.q('create table if not exists jobsus(tag text primary key, closed real)')      # QA OPS13-N1: 의심 잔존을 처음 본 시각(터미널을 닫은 시각). 24시간 대장에 남긴다      # QA OPS11-N2: ESX 터미널 셸의 그룹 ID(표식 셸이 먼저 끝나도 남은 프로세스를 찾는다)
        self.tw = {}; self.last_verify = None      # 마지막 '깨끗함 확인' 결과(화면 Verification 칸)
        self.whys = {}      # 표식 → 장비 디스크 보호가 끝낸 이유

    # ── 닿은 장비 ──
    def touch(self, dev, kind):
        """장비에 명령을 보냈다. 확인 상태는 '확인 필요'로 돌아간다(그 뒤에 무엇이 생겼을 수 있다).
        셸 명령을 보낼 수 있는 root 로그인(ESX root · Edge root)만 적는다. Edge CLI(admin) · NSX Manager 경유 CLI는 NSX CLI 명령만 받으므로
        셸 프로세스 · 임시 파일을 남길 수 없다: 확인 대상이 아니다(QA OPS-03 — 예전에는 인벤토리 동기화 한 번으로 모든 Edge가
        '확인 필요'가 되고, 재시작 뒤 자동 확인이 Edge root SSH로 Edge마다 접속했다. root 로그인이 없으면 Verification이 계속 녹색이 되지 않았다)"""
        if not dev or kind not in ('host', 'edgeroot'): return
        k = kind_of(kind); now = time.time()
        if now - self.tw.get((dev, k), 0) < 20: return      # 실시간 읽기는 2초마다 명령을 보낸다: 기록은 20초에 한 번
        self.tw[(dev, k)] = now
        try: self.store.q("insert into touch values(?,?,?,0,'pending','') on conflict(dev, kind) do update set t=excluded.t, vstate=case when touch.vstate='error' then 'error' else 'pending' end", dev, k, time.time())
        except Exception: pass

    def touched(self, hours=TOUCH_H):
        now = time.time()      # 최근 hours 안에 쓴 장비 + 그보다 오래됐어도 깨끗함으로 확인되지 않은 장비(TOUCH_KEEP_H까지)
        return self.store.q("select * from touch where t>? or (t>? and not (vstate='clean' and vt>=t)) order by t desc", now - hours * 3600, now - TOUCH_KEEP_H * 3600)

    def mark(self, dev, kind, state, note=''):
        self.tw.pop((dev, kind_of(kind)), None)
        self.store.q('update touch set vt=?, vstate=?, vnote=? where dev=? and kind=?', time.time(), state, str(note)[:300], dev, kind_of(kind))

    guard = None      # fsguard.Guard(server.py가 넣는다): 장비 디스크 보호

    def begin(self, dev, kind, what, ttl, who='', guard='stop'):
        """guard: 'stop'(기본) = 시작 전 디스크 확인 + 실행 중 감시, 한도에 닿으면 작업을 끝낸다. 'warn' = 감시 · 경고만(터미널). None = 보지 않음"""
        if self.guard and guard: self.guard.precheck(kind, dev, what, who, guard)      # 한도 이상이면 fsguard.Refused(대장에 적기 전)
        tag = self.mine + secrets.token_hex(5); self.store.q('insert into job values(?,?,?,?,?,?,?,?)', tag, dev, kind, what, time.time(), int(ttl), who, ''); self.live.add(tag); self.touch(dev, kind)
        if self.guard and guard:
            try: self.guard.watch(tag, kind, dev, what, who, (lambda m, t=tag: self.halt(t, m)) if guard == 'stop' else None)
            except Exception: pass
        return tag

    def group(self, tag, gid):
        """ESX: 작업 셸이 알린 PID의 그룹 ID(ps -cg GID)를 대장에 적는다(QA OPS11-N2). 탭을 닫으면(SIGHUP) 표식 셸이 먼저 끝나
        표식으로는 그룹을 찾지 못한다. 그 뒤 end()는 이 그룹 ID로 남은 프로세스를 '확인 필요'로 보인다 — 끝내지는 않는다(QA OPS12-N1:
        오래된 ID가 재부팅 뒤 hostd 같은 다른 그룹을 가리킬 수 있다. 끝내는 것은 표식이 붙은 프로세스뿐)"""
        if tag and str(gid).isdigit() and str(gid) != '0' and self.store.q('select 1 from job where tag=?', tag):      # QA OPS12-N9: 작업이 이미 끝났으면(늦게 온 ps -cg) 적지 않는다
            self.store.q('insert into jobgrp values(?,?) on conflict(tag) do update set gid=excluded.gid', tag, str(gid))

    def gids(self, tag):
        try: return {r['gid'] for r in self.store.q('select gid from jobgrp where tag=?', tag)}
        except Exception: return set()

    @staticmethod
    def gid_of(ssh, pid):
        """ESX ps -cg 에서 PID(CID)의 그룹 ID. 읽지 못하면 ''"""
        if not str(pid).isdigit(): return ''
        for l in ssh.run('ps -cg', timeout=20, ok=None).splitlines():
            m = PS.match(l)
            if m and m.group(2) == str(pid) and m.group(4) != '0': return m.group(4)
        return ''

    def halt(self, tag, why):
        """장비 디스크 보호가 작업을 끝낸다: 이유를 남기고(why()) 장비의 표식 프로세스 묶음을 INT → KILL로 끝낸다. 작업 스레드는 채널이
        닫힌 것을 보고 평소 정리 경로(end: 남은 프로세스 확인 · 대장에서 빼기)를 그대로 탄다"""
        self.whys[tag] = why
        while len(self.whys) > 200: self.whys.pop(next(iter(self.whys)))
        r = self.store.q('select * from job where tag=?', tag)
        if not r: return
        j = r[0]; self.clean(self.fab().ssh(kind_of(j['kind']), j['dev']), j['kind'], tag)

    def why(self, tag):
        """장비 디스크 보호가 이 작업을 끝냈으면 그 문구(없으면 '')"""
        return self.whys.get(tag, '') if tag else ''

    @staticmethod
    def wrap(kind, tag, cmd):
        """host: 셸이 남아 명령줄에 표식을 들고 있게 한다. edge: 자식까지 물려받는 환경 변수."""
        return ': VONE-%s; { %s; }; exit $?' % (tag, cmd) if kind == 'host' else 'export VONE=%s; %s' % (tag, cmd)

    HB, LEASE = 15, 45      # 앱이 장기 작업 채널에 heartbeat(1바이트)를 보내는 간격 · 장비 쪽이 기다리는 최대 시간(초)
    # 확인: read -t/-n 을 못 쓰는 셸(옛 busybox 빌드)이면 감시를 붙이지 않고 예전처럼 timeout 상한만 둔다(작업을 잘못 끝내지 않게)
    PROBE = '( read -t 1 -n 1 _ </dev/null ) 2>/dev/null; [ $? = 1 ]'

    @staticmethod
    def lease(kind, tag, cmd, lease=None):
        """장비 쪽 수명(lease). wrap()과 같은 표식에 더해, 표준 입력으로 heartbeat가 lease초 동안 오지 않거나(네트워크 끊김:
        sshd가 상대가 사라진 것을 TCP keepalive로 알기까지 최대 2시간) EOF가 오면(앱이 채널을 닫음) 작업의 프로세스 묶음을 TERM → KILL로 끝낸다.
        장비에 파일을 쓰지 않는다(zero footprint). 기존 timeout 상한은 마지막 안전장치로 그대로 둔다.
        - 감시 셸은 exec 3<&0 으로 복제한 fd 3에서 읽는다: 비대화형 셸의 백그라운드 명령은 표준 입력이 /dev/null로 바뀐다
        - pty 채널(Live Logs)은 heartbeat가 출력으로 되돌아오지 않게 stty -echo, 1바이트가 줄바꿈 없이 전달되게 -icanon min 1
        - 검증: Edge 형식(bash)은 맥 bash로 끊김 · EOF 모두 확인했다. ESX(busybox ash) 형식과 pty 형식은 실제 장비에서 확인하지 못했다(추론).
          ash에 read -t/-n 이 없으면 PROBE가 실패해 감시 없이 돈다. kill -- -PGID 가 안 되면 작업 셸($P)만 끝내고, 남은 것은 대장 정리가 찾는다"""
        lease = int(lease or Jobs.LEASE)
        # TERM → 3초 → KILL. INT가 아니라 TERM: 비대화형 셸의 백그라운드 명령은 SIGINT를 무시한다. 감시 셸은 TERM을 무시해 KILL 단계까지 남는다
        w = ('( trap "" TERM; while read -r -t %d -n 1 _ <&3; do :; done; kill -TERM -- -$$ 2>/dev/null || kill -TERM $P 2>/dev/null; sleep 3; '
             'kill -9 -- -$$ 2>/dev/null || kill -9 $P 2>/dev/null ) </dev/null >/dev/null 2>&1 &') % lease
        body = 'stty -echo -icanon min 1 2>/dev/null; exec 3<&0; { %s; } </dev/null & P=$!; if %s; then %s fi; wait $P' % (cmd, Jobs.PROBE, w)
        return (': VONE-%s; %s' % (tag, body)) if kind == 'host' else ('export VONE=%s; %s' % (tag, body))

    @staticmethod
    def beat(ch, st):
        """장기 작업 채널에 heartbeat를 보낸다(HB초마다 한 번). st: 채널마다 마지막으로 보낸 시각을 담는 dict"""
        now = time.time()
        if now - st.get('hb', 0) < Jobs.HB: return
        st['hb'] = now
        try: ch.send(b'k')
        except Exception: pass      # 보내지 못하면 다음 recv가 끝을 알린다

    def skip(self):
        """확인 · 정리에서 건너뛸 표식: 지금 도는 작업 + 이 실행의 짧은 조회 명령"""
        return set(self.live) | {self.boot}

    @staticmethod
    def left(ssh, kind, tag, skip=()):
        """표식이 붙은 채 장비에 남은 프로세스 [(pid, 이름)]. skip: 지금 이 앱이 돌리고 있는 작업의 표식(건드리지 않는다).
        표식으로 찾은 그룹만 본다. 대장의 그룹 ID로만 찾은 프로세스는 suspects()가 따로 보인다(QA OPS12-N1: 끝내지 않는다)"""
        if kind != 'host':
            o = []
            for l in ssh.run(EDGE % tag, timeout=20, ok=None).splitlines():
                w = l.split(None, 2)
                if not w or not w[0].isdigit(): continue
                if len(w) > 1 and w[1].startswith('vo'):
                    if w[1] in skip: continue
                    o.append((w[0], w[2] if len(w) > 2 else ''))
                # 표식을 못 읽은 줄은 건너뛴다: 그 사이 끝난 프로세스다(확인 명령 자신의 grep · tr 등). 예전에는 남은 것으로 세어
                # '끝내지 못함'이 잘못 나왔다(실측 2026-12-05, 확인 명령에도 표식을 붙인 뒤)
            return o
        # QA OPS13-N2: 명령줄 어딘가에 표식 글자가 있는 것(관리자가 연 less /tmp/VONE-….pcap 등)은 표식이 아니다. 표식 = Lynceus가 띄운 sh -c ': VONE-<tag>; …'
        mk = [m for m in (PS.match(l) for l in ssh.run("ps -cg | grep 'VONE-%s' | grep -v grep" % tag, timeout=20, ok=None).splitlines()) if m and Jobs.marked(m.group(6), tag, skip)]
        if not mk: return []
        out = {(m.group(2), m.group(3)) for m in mk}; g = {m.group(4) for m in mk if m.group(4) != '0'}
        if g:      # 그룹 전체로 넓히는 것은 그룹 리더(CID = GID)가 표식 셸일 때만: 표식 셸이 남의 그룹(관리자 셸 등)에 들어 있으면 그 셸만 끝낸다
            G = [m for m in (PS.match(l) for l in ssh.run("ps -cg | grep -E ' (%s) '" % '|'.join(sorted(g)), timeout=20, ok=None).splitlines()) if m and m.group(4) in g]
            lead = {m.group(4) for m in G if m.group(2) == m.group(4) and Jobs.marked(m.group(6), tag, skip)}
            out |= {(m.group(2), m.group(3)) for m in G if m.group(4) in lead}
        return sorted(out)

    @staticmethod
    def marked(cmd, tag, skip=()):
        """ESX 명령줄이 이 Lynceus가 띄운 표식 셸(sh -c ': VONE-<tag>; …')이면 그 표식, 아니면 None. skip의 표식(지금 도는 작업)도 None"""
        m = MARK.match(str(cmd or '').strip())
        return m.group(1) if m and m.group(1).startswith(tag) and m.group(1) not in skip else None

    @staticmethod
    def suspects(ssh, gids, skip=()):
        """ESX: 대장에 적어 둔 그룹 ID에 지금 있는 프로세스 [(pid, 이름)] — 표식이 없으므로 끝내지 않고 '확인 필요'로만 보인다(QA OPS12-N1).
        skip: 이미 표식으로 찾아 다룬 PID"""
        g = {str(z) for z in gids if str(z).isdigit() and str(z) != '0'}
        if not g: return []
        return sorted({(m.group(2), m.group(3)) for m in (PS.match(l) for l in ssh.run("ps -cg | grep -E ' (%s) '" % '|'.join(sorted(g)), timeout=20, ok=None).splitlines()) if m and m.group(4) in g and m.group(2) not in skip})

    def clean(self, ssh, kind, tag='vo', skip=(), gids=()):
        """표식이 붙은 프로세스가 남았으면 INT → KILL 순서로 끝내고 다시 확인한다. (처음 찾은 것, 끝내 남은 것). skip의 표식은 지금 도는 작업이라 그대로 둔다.
        gids는 쓰지 않는다(QA OPS12-N1: 대장의 그룹 ID로 찾은 것은 끝내지 않는다 — end()가 suspects()로 보인다)"""
        a = self.left(ssh, kind, tag, skip)
        if not a: return [], []
        ids = ' '.join(sorted({p for p, _ in a}))
        ssh.run('kill -INT %s 2>/dev/null; sleep 1' % ids, timeout=20, ok=None); b = self.left(ssh, kind, tag, skip)
        if b: ssh.run('kill -9 %s 2>/dev/null; sleep 1' % ' '.join(sorted({p for p, _ in b})), timeout=20, ok=None); b = self.left(ssh, kind, tag, skip)
        return a, b

    @staticmethod
    def files(ssh, skip=(), mine='vo'):
        """이 어플라이언스의 표식이 붙은 임시 파일을 지운다(지금 도는 작업의 것은 둔다). (찾은 것, 끝내 남은 것)"""
        a = [p for p in ssh.run(FILES, timeout=20, ok=None).split() if TAG.search(p) and TAG.search(p).group(1).startswith(mine) and TAG.search(p).group(1) not in skip and p.startswith(tuple(d + '/' for d in TMPDIRS)) and '..' not in p]
        if not a: return [], []
        ssh.run('rm -rf -- %s' % ' '.join(shlex.quote(p) for p in a), timeout=60, ok=None)
        b = [p for p in ssh.run(FILES, timeout=20, ok=None).split() if p in a]
        return a, b

    def end(self, tag, ssh=None):
        """작업이 끝난 뒤 호출. 확인이 끝나야 대장에서 지운다. 확인하지 못하면 대장에 남겨 화면에 보인다."""
        self.live.discard(tag); r = self.store.q('select * from job where tag=?', tag)
        if self.guard:
            try: self.guard.unwatch(tag)
            except Exception: pass
        if not r: return None
        j = r[0]
        try:
            s = ssh or self.fab().ssh(j['kind'], j['dev'])
            a, b = self.clean(s, j['kind'], tag)
            if b: raise RuntimeError('still running: ' + ', '.join('%s %s' % x for x in b)[:160])
            if a: self.store.audit(j['who'] or 'system', 'cleanup', dev=j['dev'], job=j['what'], ended=[n for _, n in a][:8])
            gs = self.gids(tag); sus = self.suspects(s, gs, {p for p, _ in a}) if gs else []
            if sus:      # QA OPS12-N1: 표식 없는 그룹의 프로세스는 끝내지 않는다. 관리자가 장비에서 확인하도록 대장에 남겨 Verify · Left on devices에 보인다
                why = SUSPECT % (len(sus), ', '.join('%s %s' % z for z in sus[:8]))
                # QA OPS13-N1: 기한은 작업 시작 + ttl이 아니라 닫은 시각(처음 본 시각) + 24시간. 그동안 대장에 남아 Verify가 녹색이 되지 않는다
                self.store.q('insert into jobsus values(?,?) on conflict(tag) do nothing', tag, time.time())
                if time.time() <= self.closed(tag) + SUS_KEEP:
                    self.store.q('update job set note=? where tag=?', why[:200], tag); return {'found': len(a), 'left': 0, 'suspect': sus[:20], 'error': why}
                self.store.audit(j['who'] or 'system', 'cleanup.suspect', dev=j['dev'], job=j['what'], suspect=['%s %s' % z for z in sus[:8]], note='not ended: shown for 24 hours after the terminal closed, the group id is no longer kept')      # 24시간이 지나면 그룹 ID를 더 믿지 않는다: 기록만 남기고 대장에서 뺀다
            self.drop(tag)
            return {'found': len(a), 'left': 0, **({'suspect': sus[:20]} if sus else {})}
        except Exception as e:
            self.store.q('update job set note=? where tag=?', str(e)[:200] or type(e).__name__, tag); return {'error': str(e)}

    def closed(self, tag):
        """의심 잔존을 처음 본 시각(터미널을 닫은 시각). 없으면 None"""
        try: r = self.store.q('select closed from jobsus where tag=?', tag)
        except Exception: return None
        return r[0]['closed'] if r else None

    def drop(self, tag):
        for t_ in ('job', 'jobgrp', 'jobsus'): self.store.q('delete from %s where tag=?' % t_, tag)

    def rows(self):
        now = time.time()
        return [dict(tag=j['tag'], dev=j['dev'], kind=j['kind'], what=j['what'], t=j['t'], who=j['who'], note=j['note'], expires=j['t'] + j['ttl'], expired=now > j['t'] + j['ttl'] + 30, running=j['tag'] in self.live) for j in self.store.q('select * from job order by t')]

    def orphans(self):
        """대장에 남았지만 이 실행이 돌리고 있지 않은 작업(앱이 죽었거나 확인에 실패한 것) — 화면의 'Left on devices'"""
        return [j for j in self.rows() if not j['running']]

    def sweep(self, auto=False, held=None):
        """대장에 남은 작업(앱이 죽었거나 확인에 실패한 것)을 다시 확인한다. 지금 도는 작업은 건드리지 않는다.
        auto: 자동 정리(reaper). 장비마다 한 번만 접속하고, 실패한 장비는 5분 동안 다시 시도하지 않는다.
        로그인이 거부된 장비는 자동으로 다시 시도하지 않는다(ESX root 잠금 방지) — 사용자가 Verify clean state를 누를 때만"""
        out = []; now = time.time(); bad = set(); held = auto if held is None else held
        if not hasattr(self, 'retry'): self.retry = {}
        for j in self.store.q('select * from job order by t'):
            if j['tag'] in self.live: continue
            c = self.closed(j['tag'])
            if held and c is not None:      # QA OPS13-N1: 의심 잔존은 이미 결과를 안다 — 자동 확인(reaper · 재시작)은 다시 접속하지 않는다. 사용자가 Verify를 누를 때만 다시 본다
                if now > c + SUS_KEEP:
                    self.store.audit(j['who'] or 'system', 'cleanup.suspect', dev=j['dev'], job=j['what'], note='not ended: shown for 24 hours after the terminal closed, the group id is no longer kept'); self.drop(j['tag'])
                else: out.append(dict(dev=j['dev'], what=j['what'], error=j['note'] or 'suspected leftover', held=True))
                continue
            if auto and (j['dev'] in bad or self.retry.get(j['dev'], 0) > now): continue
            r = self.end(j['tag']) or {}
            if r.get('error'):
                bad.add(j['dev']); e = r['error'].lower()
                self.retry[j['dev']] = float('inf') if any(z in e for z in ('authentication', 'rejected', 'password', 'login required', 'locked')) else now + 300
            else: self.retry.pop(j['dev'], None)
            out.append(dict(dev=j['dev'], what=j['what'], **r))
        return out

    def verify(self, dev, kind):
        """장비 한 대에 Lynceus 표식이 붙은 프로세스 · 임시 파일이 남지 않았는지 확인(있으면 정리). 지금 도는 작업(live)의 표식은 건너뛴다:
        예전에는 도는 작업이 하나라도 있으면 장비 확인을 통째로 건너뛰어 '0 devices checked'가 되었다"""
        live = self.skip(); kind = kind_of(kind); s = self.fab().ssh(kind, dev)
        a, b = self.clean(s, kind, self.mine, live); fa, fb = self.files(s, live, self.mine)
        run = len([j for j in self.rows() if j['tag'] in self.live and j['dev'] == dev])
        return {'dev': dev, 'kind': kind, 'found': len(a), 'left': len(b), 'files': len(fa), 'files_left': len(fb), 'ended': [n for _, n in a][:8], 'removed': fa[:8], 'running': run}

    def verify_all(self, extra=(), who='system', only_unclean=False):
        """'깨끗함 확인': 최근 24시간에 닿은 장비 전부 + 대장에 남은 작업의 장비 + extra[(dev, kind)].
        장비마다 결과(정리한 것 · 확인 못 한 이유)를 돌려주고 touch 표에 적는다. 'clean'은 확인한 장비가 하나 이상이고
        확인 못 한 장비가 없을 때만 True — 0대를 확인하고 '남은 것 없음'이라고 말하지 않는다."""
        sw = self.sweep(held=only_unclean); want = {}      # 재시작 뒤 자동 확인은 의심 잔존 작업의 장비에 다시 접속하지 않는다(QA OPS13-N1)
        for t in self.touched():
            # only_unclean(재시작 뒤 자동 확인): 마지막으로 쓴 뒤 이미 깨끗함으로 확인된 장비에는 다시 접속하지 않는다(운영 장비 접속 최소화)
            if only_unclean and t.get('vstate') == 'clean' and (t.get('vt') or 0) >= (t.get('t') or 0): continue
            want[(t['dev'], t['kind'])] = 1
        for j in self.store.q('select tag, dev, kind from job'):
            if only_unclean and self.closed(j['tag']) is not None: continue      # QA OPS13-N1: 의심 잔존만 남은 장비는 자동 확인으로 접속하지 않는다
            want[(j['dev'], kind_of(j['kind']))] = 1
        for d, k in extra: want[(d, kind_of(k))] = 1
        devs = []
        for (d, k) in sorted(want):
            if k not in ('host', 'edgeroot'): continue
            try:
                r = self.verify(d, k); r['state'] = 'cleaned' if (r['found'] or r['files']) and not (r['left'] or r['files_left']) else 'left' if (r['left'] or r['files_left']) else 'clean'
                self.mark(d, k, 'clean' if r['state'] in ('clean', 'cleaned') else 'error', 'still running after kill' if r['state'] == 'left' else '')
                if r['found'] or r['files']: self.store.audit(who or 'system', 'cleanup', dev=d, job='Verify clean state', ended=r['ended'], removed=r['removed'])
            except Exception as e:
                why = str(e) or type(e).__name__; r = {'dev': d, 'kind': k, 'state': 'unverified', 'error': why[:200]}; self.mark(d, k, 'unverified', why)
            devs.append(r)
        ok = [r for r in devs if r['state'] in ('clean', 'cleaned')]; bad = [r for r in devs if r['state'] not in ('clean', 'cleaned')]
        orph = [j for j in self.orphans()]
        res = {'t': time.time(), 'who': who, 'devices': devs, 'checked': len(ok), 'unverified': len(bad), 'jobs': sw, 'orphans': len(orph),
               'clean': bool(ok) and not bad and not orph, 'nothing_touched': not want}
        self.last_verify = res
        return res

    def vstate(self):
        """화면 Verification 칸: 24시간 안에 닿은 장비와 확인 상태. green = 닿은 장비 모두 확인 · 깨끗함(닿은 장비가 없으면 그것도 green)"""
        T = self.touched(); rows = [{'dev': t['dev'], 'kind': t['kind'], 'touched': t['t'], 'verified': t['vt'] or None, 'state': t['vstate'] if (t['vt'] or 0) >= t['t'] or t['vstate'] in ('unverified', 'error') else 'pending', 'reason': t['vnote']} for t in T]
        now = time.time()
        for r in rows:      # QA OPS-N5: 확인은 시작할 때와 사용자가 누를 때만 돈다 — 오래 확인하지 않은 장비는 '정리 확인 필요'로 올린다(깨끗함 확인으로 닫는다)
            if r['state'] == 'pending' and now - r['touched'] > PENDING_S: r['state'] = 'check'; r['reason'] = 'Not verified for %d min since it was last used. Select Verify clean state' % ((now - r['touched']) // 60)
        nv = [r for r in rows if r['state'] != 'clean']
        return {'last': self.last_verify and self.last_verify['t'], 'touched': rows, 'verified': len(rows) - len(nv), 'unverified': len(nv), 'green': not nv and not self.orphans()}
