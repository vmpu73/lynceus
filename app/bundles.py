"""지원 번들(Support Bundles) — NSX Manager · Edge · vCenter · ESX의 공식 지원 번들을 Lynceus로 바로 받아 두고, 필요하면 Export Requests로 Broadcom SR에 보낸다.

방법(공식 근거)
- NSX Manager · Edge: NSX API POST /api/v1/administration/support-bundles?action=collect (NSX 4.2 API Reference, CollectSupportBundles).
  remote_file_server를 주지 않으면 응답 본문(application/octet-stream, tar)으로 받는다. 장비 쪽 사본은 기본값
  (require_delete_or_override_async_response=false)대로 내려받은 뒤 NSX가 지운다. 중간에 끊기면 action=delete_async_response로 지운다.
  content_filters: DEFAULT(코어 · 감사 로그 없음) · ALL(코어 덤프와 감사 로그 포함). log_age_limit 1-365일.
  같은 NSX Manager에는 한 번에 한 요청만 보낸다(이미 대기 중인 응답이 있으면 NSX가 409를 준다).
- vCenter: vSphere Automation API POST /api/appliance/support-bundle?vmw-task=true → GET /api/cis/tasks/{task} →
  GET /api/appliance/support-bundle(url · checksum_value) → 내려받기 → DELETE /api/appliance/support-bundle/{id} → 목록에서 사라졌는지 확인.
- ESX: SSH로 vm-support -s(표준 출력으로 흘려보내기, KB 313542: 호스트에 저장하지 않음). 셸 명령줄에 작업 표식(Jobs)을 붙여
  끝난 뒤 남은 프로세스가 없는지 확인하고, /var/tmp · /tmp에 새로 생긴 vm-support 파일이 없는지 전후를 비교한다.

원칙
- 장비 계정은 저장된 것(NSX API 계정 · vCenter 계정 · ESX root의 cred() 순서)만 쓴다. 없으면 시작하지 않고 로그인이 필요하다고 알린다.
- 종류마다 동시에 2개까지, 같은 NSX Manager는 1개씩. 나머지는 대기열에서 기다린다.
- 시작 전에 예상 크기의 1.5배와 어플라이언스 여유 공간 하한(2 GB) · 번들 전체 용량 상한을 확인하고, 받는 동안에도 확인한다.
- 장비에 아무것도 남기지 않는다: 끝나면(성공 · 실패 · 취소 모두) 정리하고 그 결과를 기록(cleanup)한다.
- 장비 디스크 사전 확인(NSX Manager · Edge · vCenter): 이 세 종류는 번들을 장비 자신의 디스크에 먼저 만든다. 그래서 시작 직전에
  조회 전용 API로 그 파티션의 여유를 읽고, 여유가 max(예상 크기 × 2, 5 GB) 이상이고 번들 뒤 사용률이 85% 미만일 때만 시작한다
  (사용률은 번들을 예상의 2배로 보고 계산한다). 못 읽으면 시작하지 않는다. 관리자만 요청마다 "Start without the device disk check"로
  못 읽은 경우에 한해 건너뛸 수 있다(여유가 모자라다고 읽힌 경우는 건너뛰지 못한다). 측정값은 DB 표 bundle.devdisk와 감사 로그 bundle.diskcheck.
  · NSX Manager: GET /api/v1/cluster/nodes/<node>/status → system_status.file_systems[mount, total, used](KB 단위, NSX 4.2 API Reference NodeFileSystemProperties)
  · NSX Edge: GET /api/v1/transport-nodes/<node>/status → node_status.system_status.file_systems(같은 형식)
  · vCenter: GET /api/appliance/monitoring/query storage.used.filesystem.log · storage.totalsize.filesystem.log(KB, 최근 30분 MAX)
  ESX는 vm-support -s로 표준 출력에 흘려보내 호스트에 파일을 만들지 않으므로 확인하지 않는다.
- 저장 위치: <data>/bundles/<작업 ID>/<파일 이름>, 정보는 DB 표 bundle."""
import hashlib, http.client, json, os, re, secrets, select, shutil, socket, ssl, threading, time
from files import clean
import neterr      # 연결 · TLS 실패 이유를 고정 문구로(화면 번역)

MINFREE = 2 << 30          # 어플라이언스 남은 공간 하한(Files와 같다)
MARGIN = 1.5               # 예상 크기에 더하는 여유
IDRE = re.compile(r'b[0-9a-f]{15}')
KINDS = ('mgr', 'edge', 'host', 'vc')
NAME = {'mgr': 'NSX Manager', 'edge': 'NSX Edge', 'host': 'ESX host', 'vc': 'vCenter'}
# 예상(실측 기준, 장비 · 로그 양에 따라 크게 다르다): 기본 크기, 로그 하루당 크기, 걸리는 시간(초)
EST = {'mgr': (490 << 20, 30 << 20, 960), 'edge': (75 << 20, 6 << 20, 900), 'host': (270 << 20, 0, 600), 'vc': (1270 << 20, 0, 1200)}      # 실측 2026-12-05(NSX 4.2.3 · vCenter 8.0.3 · ESXi 8.0.3, 로그 1일, 코어 제외)
MAXS = {'mgr': 3600, 'edge': 2700, 'host': 3600, 'vc': 5400}      # 한 번들의 시간 상한(초)
PER_KIND = 2
ESX_CORES = 'System:CoreDumps VirtualMachines:CoreDumps WCP:core'      # vm-support --listmanifests 에서 기본으로 켜진 코어 덤프 manifest
TMPDIRS = '/var/tmp /tmp'
LOCKMSG = ('%s is in lockdown mode (%s), so it refuses SSH logins as root. Lynceus collects an ESX bundle only by running vm-support over root SSH '
           'and does not collect it through vCenter, so this host cannot be collected now. Options: add root to the Exception Users of the host '
           '(vSphere Client › host › Configure › System › Security Profile › Lockdown Mode) and try again, turn lockdown mode off for the collection, '
           'or export the host logs in vSphere Client (host › Export System Logs) and add the file under Collected Data › Files.')


# 장비 디스크 사전 확인 — 번들이 장비에서 만들어지는 파티션(근거)
# · NSX Manager · Edge: /image. Broadcom KB 435602(NSX Manager: 지원 번들은 /image 아래에 만들어지고 저장된다), KB 402311(UI 번들이
#   Manager의 디스크 부족으로 실패 → df -h /image/ 확인), KB 421102(Bare Metal Edge의 /image 부족으로 번들 생성 실패). 실측에서도 NSX
#   file-store가 /image/vmware/nsx/file-store 인 것을 확인했다. API(action=collect) 경로가 중간에 /var/log를 쓰는지는 공식 문서로 확인하지
#   못했다(확인 필요, 추론) — KB 339391에 /var/log 91% 상태에서 번들이 No space left on device로 실패한 사례가 있어 /var/log도 같은 기준으로
#   함께 확인한다(보수적). /tmp(약 3.7 GB)는 근거가 없어 보지 않는다.
# · Edge 번들은 요청을 받은 NSX Manager가 모아서 내보내므로(확인 필요, 추론) 그 Manager도 같은 파티션을 확인한다. 받은 Manager를
#   주소로 특정하지 못하면(VIP 등) 그 NSX의 Manager 전부를 확인한다. NSX Manager 번들도 받은 Manager가 다른 노드면 함께 확인한다.
# · vCenter: /storage/log. Broadcom KB 418919(vSphere Client로 받는 번들은 /storage/log에 만들어지고, 부족하면 실패), KB 318835 ·
#   KB 323151(8.0: 내보낸 번들이 /storage/log에 남음). 모니터링 항목 이름은 storage.*.filesystem.log.
# · NSX가 주는 used는 df의 Used와 같고 total - used 에는 ext4 예약 블록(약 5%)이 들어 있어 실제 쓸 수 있는 공간보다 조금 크다.
#   그 차이는 5 GB 하한과 85% 상한이 덮는다.
DEV_MIN = 5 << 30          # 장비 파티션 여유 하한
DEV_X = 2                  # 예상 크기의 배수(여유 · 사용률 계산 모두)
DEV_PCT = 85               # 번들 뒤 사용률 상한(%)
DEV_PART = {'mgr': ('/image', '/var/log'), 'edge': ('/image', '/var/log'), 'vc': ('/storage/log',)}
DISKLOW = 'Not started: the device disk check failed. %s has %.1f GB free of %.1f GB (%.0f%% used). The bundle needs at least %.1f GB free there (twice the %.1f GB estimate, and at least 5 GB), and the partition must stay below 85%% used after the bundle (it would be %.0f%%). Free up space on that partition first, or collect this bundle in the product UI or with a remote file server'
DISKUNK = 'Not started: Lynceus could not read the free disk space of %s (%s). The bundle is first written to the disk of the device, so it does not start without this check. Check the account and the connection and try again. An administrator can choose Start without the device disk check in New bundle'


class Denied(Exception): pass
class Cancelled(Exception): pass
class NeedLogin(ValueError): pass      # 서버 guard는 PermissionError를 401(Lynceus 로그아웃)로 바꾸므로 장비 로그인 부족은 400으로 보낸다
class DiskRefused(RuntimeError): pass  # 장비 디스크 사전 확인으로 시작하지 않음


def dev_need(e):
    """예상 크기 e(바이트)일 때 장비 파티션에 있어야 하는 여유(바이트)"""
    return max(DEV_X * int(e), DEV_MIN)


def dev_judge(m, e):
    """측정 한 건 m{device, part, total, used}(바이트)을 판정해 free · need · after(%)를 채운다. 통과하면 None, 아니면 거절 문구"""
    t, u = int(m['total']), int(m['used']); m['free'] = max(0, t - u); m['need'] = dev_need(e)
    m['after'] = round(100.0 * (u + DEV_X * int(e)) / t, 1) if t > 0 else 100.0; m['pct'] = round(100.0 * u / t, 1) if t > 0 else 100.0
    m['ok'] = t > 0 and m['free'] >= m['need'] and m['after'] < DEV_PCT
    if m['ok']: return None
    return DISKLOW % ('%s %s' % (m['device'], m['part']), m['free'] / 2**30, t / 2**30, m['pct'], m['need'] / 2**30, int(e) / 2**30, m['after'])


def nsx_fs(sysst, kind, device):
    """NSX system_status → DEV_PART 파티션 측정 목록(바이트). NSX는 KB 단위로 준다. 대상 파티션이 하나도 없으면 RuntimeError"""
    fs = {f.get('mount'): f for f in (sysst or {}).get('file_systems') or [] if isinstance(f, dict)}
    out = [{'device': device, 'part': p, 'total': int(fs[p]['total']) * 1024, 'used': int(fs[p].get('used') or 0) * 1024} for p in DEV_PART[kind] if p in fs and fs[p].get('total')]
    if not out: raise RuntimeError('NSX did not report the %s file system' % ' or '.join(DEV_PART[kind]))
    return out


def est(kind, o):
    """한 대의 예상 (크기 바이트, 시간 초)"""
    b, d, s = EST[kind]; age = int(o.get('age') or 1) if kind in ('mgr', 'edge') else 0
    n = b + d * max(0, age - 1)
    if o.get('cores'): n += 200 << 20
    return n, s + (age - 1) * (20 if kind == 'mgr' else 5) if age else s


def fp_ok(sock, fp):
    if not fp: return True
    h = hashlib.sha256(sock.getpeercert(True)).hexdigest()
    return h == re.sub(r'[^0-9a-f]', '', fp.lower())


def ours(p, t0, t1=None, slack=600):
    """vm-support가 만든 것으로 볼 수 있는 이름인지. vm-support* 는 이 작업의 것으로 보고, esx-<host>-<YYYY-MM-DD--HH.MM>-* 는
    이름 안 시각(호스트 시각, UTC)이 작업 시간대(앞뒤 10분) 안일 때만 이 작업의 것으로 본다. 다른 관리자가 다른 때 만든 번들은 지우지 않는다"""
    b = p.rsplit('/', 1)[-1]
    if b.startswith('vm-support'): return True
    m = re.match(r'esx-.*?(\d{4})-(\d\d)-(\d\d)--(\d\d)\.(\d\d)', b)
    if not m or not t0: return False
    import calendar
    try: ts = calendar.timegm(tuple(int(z) for z in m.groups()) + (0, 0, 0, 0))
    except (ValueError, OverflowError): return False
    return t0 - slack <= ts <= (t1 or time.time()) + slack

class Conn:
    """취소할 수 있는 HTTPS 요청 하나. cancel()은 다른 스레드에서 소켓을 끊어 기다리는 recv를 바로 깨운다."""
    def __init__(self, addr, verify, fp, timeout=30):
        host, _, port = addr.partition(':'); self.host, self.port, self.addr = host, int(port or 443), addr      # addr: 장비별 호출 한도의 키(vsphere · devapi와 같은 값)
        if verify:
            try: import certs; v = certs.req_verify()
            except Exception: v = True
            ctx = ssl.create_default_context(cafile=v if isinstance(v, str) else None)
        else:
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        self.fp, self.c = (fp or ''), http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=timeout)
        self.dead, self.sent = False, False

    def open(self):
        self.c.connect()
        if not fp_ok(self.c.sock, self.fp):      # 고정한 지문과 다름: 요청 · 암호를 보내기 전에 끊고, vsphere.Pin 과 같은 수락 대기 · 감사 tls.changed
            seen = hashlib.sha256(self.c.sock.getpeercert(True)).hexdigest(); self.c.close()
            import vsphere; raise vsphere.CertChangedConn(vsphere.cert_changed(self.addr, self.fp, seen))

    def req(self, m, path, body=None, headers=None, wait=60):
        if self.c.sock is None: self.open()
        h = dict(headers or {}); h.setdefault('Accept', '*/*')
        if body is not None and not isinstance(body, (bytes, str)): body = json.dumps(body); h['Content-Type'] = 'application/json'
        self.c.request(m, path, body, h); self.sent = True; self.c.sock.settimeout(wait); end = time.time() + wait
        while not select.select([self.c.sock], [], [], 1)[0]:      # 응답 첫 바이트를 기다리는 동안 취소 · 시간 상한을 1초마다 본다(TLS 소켓 shutdown은 macOS에서 recv를 깨우지 못했다, 실측)
            if self.dead: raise ConnectionAbortedError('cancelled')
            if time.time() > end: raise TimeoutError('no answer within %d s' % wait)
        return self.c.getresponse()

    def cancel(self):
        self.dead = True
        try: self.c.sock and self.c.sock.shutdown(socket.SHUT_RDWR)
        except OSError: pass

    def close(self):
        try: self.c.close()
        except Exception: pass


def vc_req(c, m, path, body=None, headers=None, wait=60, slot=True):
    """vCenter REST 요청 하나(Conn): VC_RATE(속도 · 동시 · 멈춤) 안에서 보내고 429 · 503이면 Retry-After(없으면 백오프 + 지터)만큼 그 vCenter를 멈춘 뒤 다시 보낸다.
    503은 GET만 다시 보낸다(만드는 요청은 이미 처리됐을 수 있다). slot=False: 오래 걸리는 내려받기 · 생성 대기는 동시 자리를 잡지 않는다(QA OPS-19)"""
    import devices as D_; k = 0; a_ = getattr(c, 'addr', None) or getattr(c, 'host', None) or 'vCenter'
    while True:
        with D_.VC_RATE(a_, slot): rs = c.req(m, path, body, headers, wait=wait)
        if rs.status not in D_.LIMIT_CODES: return rs
        ra = rs.getheader('Retry-After'); rs.read(); D_.VC_RATE.limit(a_, rs.status, ra, k); k += 1
        if rs.status == 503 and m.upper() not in D_.SAFE or k > D_.LIMIT_TRIES: raise D_.VC_RATE.limited(a_)


class _ConnSess:
    """NSX.send(devices)가 쓰는 세션 자리(requests.Session.request 모양)에 취소할 수 있는 Conn을 끼운다.
    NSX 번들 요청도 화면 · 동기화와 같은 NSX API 세션(세션 인증, 만료 시 다시 로그인, 암호 거부 보호, 호출 한도)을 쓰고,
    기본 인증은 NSX.send가 세션 인증을 쓸 수 없다고 판단한 Manager에서만 쓴다. 응답 본문은 Conn에서 그대로 흘려 받는다"""
    def __init__(self, c, wait): self.c, self.wait = c, wait

    def request(self, m, url, headers=None, auth=None, timeout=None, json=None, data=None, **kw):
        h = dict(headers or {})
        if auth: h['Authorization'] = 'Basic ' + __import__('base64').b64encode(('%s:%s' % tuple(auth)).encode()).decode()
        path = url.split('://', 1)[-1]; path = path[path.find('/'):] if '/' in path else '/'
        return _ConnResp(self.c, self.c.req(m, path, json if json is not None else data, h, wait=self.wait))


class _ConnResp:
    """http.client 응답을 NSX.send가 보는 모양(status_code · text · close)으로. 본문은 rs.read로 그대로 읽는다"""
    def __init__(self, c, rs): self.c, self.rs, self.status_code, self._t = c, rs, rs.status, None

    @property
    def text(self):
        if self._t is None: self._t = self.rs.read(4000).decode(errors='replace')
        return self._t

    def close(self): self.c.close()      # 같은 Conn으로 다시 보낼 때(세션 만료 후 재시도) 새 연결을 연다(Conn.req)


class Bundles:
    def __init__(self, store, sett, fab, jobs):
        self.s, self.sett, self.fab, self.jobs = store, sett, fab, jobs
        self.dir = os.path.join(store.root, 'bundles'); os.makedirs(self.dir, mode=0o700, exist_ok=True)
        store.q('create table if not exists bundle(id text primary key, t real, who text, kind text, tid text, name text, addr text, opts text, state text, t0 real, t1 real, size integer, sha256 text, fname text, err text, cleanup text, est integer, est_s integer, remote text, devdisk text)')
        try: store.q('alter table bundle add column devdisk text')      # 장비 디스크 사전 확인 결과(JSON). 예전 DB에 칸을 더한다
        except Exception: pass
        self.gwhy = {}      # id → 장비 디스크 보호가 끝낸 이유
        self.lock = threading.Lock(); self.prog, self.stop, self.hold = {}, {}, {}      # prog: id → {n, ph, pct}, stop: id → Event, hold: id → 취소 때 끊을 연결
        self.sem = {k: threading.BoundedSemaphore(PER_KIND) for k in KINDS}; self.nsx = {}
        self.recov = [dict(r) for r in store.q("select id, kind, tid, name, addr, remote from bundle where state in ('queued','running') and remote is not null and remote != ''")]      # 재시작 전에 장비에 무엇을 남겼을 수 있는 작업(recover()가 정리)
        for r in store.q("select id, remote from bundle where state in ('queued','running')"):      # 재시작 전에 돌던 작업
            store.q("update bundle set state='interrupted', t1=?, err=? where id=?", time.time(), 'Lynceus restarted while the bundle was being collected', r['id'])
        for x in os.listdir(self.dir):
            if IDRE.fullmatch(x) and not store.q('select 1 from bundle where id=?', x): shutil.rmtree(os.path.join(self.dir, x), ignore_errors=True)
        threading.Thread(target=self._sweeper, daemon=True, name='bundles-sweep').start()

    def recover(self):
        """어플라이언스가 번들 도중에 멈췄다: 장비에 남았을 수 있는 것을 지운다(server.py 시작 복구가 부른다). 결과는 그 작업의 정리 기록에 남긴다"""
        import base64, shlex
        f = self.fab(); out = []
        for r in list(self.recov):
            cl = {'result': 'Not verified'}
            try:
                rm = json.loads(r['remote'] or '{}')
                if r['kind'] == 'host' and 'before' in rm:
                    x = f.idx.get(r['tid']); ssh = f.pick(x).esx(rm.get('host') or r['addr'])
                    try:
                        ls_ = "for d in %s; do ls -1a $d/ 2>/dev/null | sed \"s#^#$d/#\"; done" % TMPDIRS
                        new = sorted(p_ for p_ in set(ssh.run(ls_, timeout=30, ok=None).splitlines()) - set(rm['before']) if ours(p_, r['t'] or 0))
                        for p_ in new: ssh.run('rm -rf -- %s' % shlex.quote(p_), timeout=60, ok=None)
                        cl = {'result': 'Cleaned after the restart', 'deleted': new}
                    finally: ssh.close()
                elif r['kind'] == 'vc' and rm.get('vc'):
                    v = (f.vc_owner(rm['vc']) if hasattr(f, 'vc_owner') else f).vcs[rm['vc']].c; c = Conn(v['addr'], v.get('verify'), v.get('fp'))
                    try:
                        c.open(); rs = vc_req(c, 'POST', '/api/session', b'', {'Authorization': 'Basic ' + base64.b64encode(('%s:%s' % (v['user'], v['pw'])).encode()).decode()}); tok = json.loads(rs.read()); H = {'vmware-api-session-id': tok, 'Accept': 'application/json'}
                        rs = vc_req(c, 'GET', '/api/appliance/support-bundle?size=50', None, H); L = (json.loads(rs.read() or b'{}') or {}).get('supportbundle_operations') or []
                        gone = []
                        for b in L:
                            if b.get('description') == 'Lynceus %s' % r['id'] and b.get('id'): vc_req(c, 'DELETE', '/api/appliance/support-bundle/%s' % b['id'], None, H).read(); gone.append(b['id'])
                        cl = {'result': 'Cleaned after the restart', 'vc_bundles_deleted': gone}
                        try: vc_req(c, 'DELETE', '/api/session', None, H).read()
                        except Exception: pass
                    finally: c.close()
                elif r['kind'] in ('mgr', 'edge') and rm.get('nsx'):
                    x = f.idx.get(r['tid']); n = f.pick(x).nsx; self._nsx_drop(n, n.b[8:], cl)
            except Exception as e: cl = {'result': 'Not verified', 'note': 'Could not clean up after the restart: %s' % (str(e)[:150] or type(e).__name__)}
            self.s.q('update bundle set cleanup=? where id=?', json.dumps(cl, ensure_ascii=False)[:4000], r['id']); out.append((r['id'], cl.get('result'))); self.recov.remove(r)
        return out

    # ── 설정 · 용량 ──
    def limits(self):
        c = self.sett(); q = int(c.get('bundle_quota_gb', 50)) << 30
        if self.budget:
            try: q = self.budget.limit('bundle')      # 저장 공간 예산: 한도 비율과 디스크 여유 중 작은 값
            except Exception: pass
        return {'days': int(c.get('bundle_days', 7)), 'quota': q, 'minfree': MINFREE}

    budget = None      # server.py가 storage_budget.Budget을 넣는다

    def used(self): return self.s.q("select coalesce(sum(size),0) b from bundle where state='done'")[0]['b']

    def reserved(self):
        """돌고 있거나 기다리는 작업이 아직 더 쓸 것으로 보는 공간"""
        return sum(max(0, int(r['est'] * MARGIN) - (self.prog.get(r['id']) or {}).get('n', 0)) for r in self.s.q("select id, est from bundle where state in ('queued','running')"))

    def space(self, need, desc=None):
        if desc is None: desc = getattr(self, '_desc', '')
        if self.budget: self.budget.drop()
        L = self.limits(); fr = shutil.disk_usage(self.s.root).free; rs = self.reserved()
        if self.used() + rs + need > L['quota']: raise ValueError('Not enough room in Support Bundles: the estimate is %.1f GB%s and %.1f GB of the %.1f GB limit is left (the limit is the smaller of the support bundle share and the free disk space above the safety headroom). Delete old bundles in Administration › Storage & Retention, collect fewer devices at once, or enlarge the data disk' % (need / 2**30, desc, max(0, L['quota'] - self.used() - rs) / 2**30, L['quota'] / 2**30))
        if fr - rs - need < MINFREE: raise ValueError('The appliance disk would have less than 2 GB free (estimate %.1f GB, free %.1f GB). Delete old bundles or other stored data in Administration › Storage & Retention' % (need / 2**30, fr / 2**30))

    # ── 대상 ──
    def resolve(self, t):
        """{kind, id} → 장비 정보와 쓸 계정. 계정이 없으면 이유와 함께 예외"""
        f = self.fab(); k, i = t.get('kind'), str(t.get('id') or '')
        if not f: raise ValueError('Register NSX first')
        if k not in KINDS: raise ValueError('Unknown target type')
        if k == 'vc':
            v = f.vcs.get(i)
            if not v: raise ValueError('vCenter %s is not registered' % i)
            c = v.c
            if not c.get('pw'): raise NeedLogin('vCenter account is not saved for %s. An administrator enters it in Administration › Integrations' % c['addr'])
            return {'kind': k, 'tid': i, 'name': c.get('name') or c['addr'], 'addr': c['addr']}
        x = f.idx.get(i)
        if not x or x.get('kind') != k: raise ValueError('%s is not in the inventory. Sync the inventory' % i)
        if k in ('mgr', 'edge'):
            n = f.pick(x).nsx
            if not n.auth[1]: raise NeedLogin('NSX API account is not saved. An administrator enters it in Administration › Integrations')
            if not x.get('node'): raise ValueError('%s has no NSX node ID. Sync the inventory' % x['name'])
            return {'kind': k, 'tid': i, 'name': x['name'], 'addr': x.get('ip') or ''}
        ip = x.get('ip')
        if not ip: raise ValueError('%s has no management IP' % x['name'])
        lk = self.lockdown(f, x)
        if lk: raise ValueError(LOCKMSG % (x['name'], lk))
        src = f.pick(x).cred('host', ip)[0]
        if src in ('none', 'rejected'): raise NeedLogin(('ESX root login required (%s): the saved password was rejected. Log in again' if src == 'rejected' else 'ESX root login required (%s)') % ip)
        return {'kind': k, 'tid': i, 'name': x['name'], 'addr': ip}

    @staticmethod
    def lockdown(f, x):
        """vCenter가 알려 주는 호스트의 Lockdown Mode. 켜져 있으면 'normal' · 'strict', 꺼져 있거나 알 수 없으면 ''"""
        try:
            v = ((f.vc_owner(x['vc']) if hasattr(f, 'vc_owner') else f).vcs or {}).get(x['vc']) if x.get('mo') and x.get('vc') else None
            if not v: return ''
            m = (v.objprops('HostSystem', [x['mo']], ['config.lockdownMode']).get(x['mo']) or {}).get('config.lockdownMode') or ''
            return {'lockdownNormal': 'normal', 'lockdownStrict': 'strict'}.get(m, '')
        except Exception: return ''

    def check(self, targets):
        """화면: 대상마다 쓸 수 있는지와 이유(로그인 버튼을 띄우기 위해)"""
        out = []
        for t in targets[:40]:
            try: r = self.resolve(t); out.append({'kind': r['kind'], 'id': r['tid'], 'ok': 1})
            except Exception as e: out.append({'kind': t.get('kind'), 'id': t.get('id'), 'ok': 0, 'why': str(e)})
        return out

    # ── 요청 ──
    def new(self, who, targets, opts, admin=False):
        if not targets: raise ValueError('Select at least one device')
        skip = bool((opts or {}).get('skipdisk'))      # 장비 디스크를 못 읽어도 시작(관리자 · 요청마다). 여유가 모자라다고 읽힌 경우는 건너뛰지 않는다
        if skip and not admin: raise Denied('Only an administrator can start a bundle without the device disk check')
        if len(targets) > 20: raise ValueError('Up to 20 devices can be selected at once')
        R, bad = [], []
        for t in targets:
            try: R.append(self.resolve(t))
            except Exception as e: bad.append(str(e))
        if bad: raise NeedLogin('Nothing was started. ' + ' · '.join(bad[:6]))
        seen = set(); R = [r for r in R if (r['kind'], r['tid']) not in seen and not seen.add((r['kind'], r['tid']))]
        O = {}
        for k in KINDS:
            o = (opts or {}).get(k) or {}
            O[k] = {'age': max(1, min(365, int(o.get('age') or 1))), 'cores': 1 if o.get('cores') else 0} if k in ('mgr', 'edge') else {'cores': 1 if o.get('cores') else 0}
            if skip and k in DEV_PART: O[k]['skipdisk'] = 1
        E = [est(r['kind'], O[r['kind']]) for r in R]; need = int(sum(e[0] for e in E) * MARGIN)
        cnt = {}
        for r, e in zip(R, E): z = cnt.setdefault(r['kind'], [0, 0]); z[0] += 1; z[1] += e[0]
        desc = ' (%s, × %.1f margin)' % (', '.join('%d %s × %.1f GB' % (n, NAME[k], b / n / 2**30) for k, (n, b) in cnt.items()), MARGIN)
        with self.lock:
            self._desc = desc; self.space(need); out = []      # 내역(종류별 대수 × 예상)은 속성으로 넘긴다: space(need) 모양을 바꾸지 않는다(시험이 대신 넣는 함수와 같게)
            for r, (n, s) in zip(R, E):
                i = 'b' + secrets.token_hex(8)[:15]
                self.s.q('insert into bundle(id,t,who,kind,tid,name,addr,opts,state,t0,t1,size,sha256,fname,err,cleanup,est,est_s,remote) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                         i, time.time(), who, r['kind'], r['tid'], r['name'], r['addr'], json.dumps(O[r['kind']]), 'queued', 0, 0, 0, '', '', '', '', n, s, '')
                self.stop[i] = threading.Event(); self.prog[i] = {'n': 0, 'ph': 'Waiting for a free slot', 'pct': 0}
                self.s.audit(who, 'bundle.start', id=i, kind=NAME[r['kind']], device=r['name'], addr=r['addr'], options=O[r['kind']])
                threading.Thread(target=self._run, args=(i,), daemon=True, name='bundle-' + i).start(); out.append(i)
        return {'ids': out, 'est': sum(e[0] for e in E), 'est_s': max(e[1] for e in E)}

    def rows(self):
        L = self.s.q('select id,t,who,kind,tid,name,addr,opts,state,t0,t1,size,sha256,fname,err,cleanup,est,est_s,devdisk from bundle order by t desc limit 500')
        for r in L:
            r['opts'] = json.loads(r['opts'] or '{}'); r['devdisk'] = json.loads(r['devdisk']) if (r.get('devdisk') or '').startswith('{') else None; r['cleanup'] = json.loads(r['cleanup'] or '{}') if (r['cleanup'] or '').startswith('{') else {'note': r['cleanup']}
            p = self.prog.get(r['id'])
            if p and r['state'] in ('queued', 'running'): r['prog'] = p
        return L

    def list(self):
        L = self.limits(); u = shutil.disk_usage(self.s.root)
        return {'rows': self.rows(), 'used': self.used(), 'quota': L['quota'], 'days': L['days'], 'free': u.free, 'minfree': MINFREE, 'est': {k: list(v) for k, v in EST.items()}, 'max_s': MAXS, 'per_kind': PER_KIND}

    def get(self, i):
        i = str(i or '')
        if not IDRE.fullmatch(i): raise ValueError('Invalid bundle ID')
        r = self.s.q('select * from bundle where id=?', i)
        if not r: raise ValueError('Bundle not found')
        return r[0]

    def path(self, i):
        r = self.get(i)
        if r['state'] != 'done' or not r['fname']: raise ValueError('The bundle is not ready (%s)' % r['state'])
        p = os.path.join(self.dir, i, r['fname'])
        if not os.path.isfile(p): raise ValueError('The bundle file %s is missing on disk' % r['fname'])
        return r, p

    def cancel(self, i, who, admin):
        r = self.get(i)
        if r['state'] not in ('queued', 'running'): raise ValueError('Only a queued or running bundle can be cancelled')
        if not admin and r['who'] != who: raise Denied('Only the user who started this bundle or an administrator can cancel it')
        self.s.audit(who, 'bundle.cancel', id=i, device=r['name'], kind=NAME[r['kind']])
        ev = self.stop.get(i)
        if ev: ev.set()
        h = self.hold.get(i)
        if h:
            try: h.cancel()
            except Exception: pass
        if not ev: self.s.q("update bundle set state='cancelled', t1=? where id=? and state in ('queued','running')", time.time(), i)
        return self.get(i)

    def delete(self, i, who, admin):
        r = self.get(i)
        if r['state'] in ('queued', 'running'): raise ValueError('Cancel the bundle first, then delete it')
        if not admin and r['who'] != who: raise Denied('Only the user who started this bundle or an administrator can delete it')
        self.s.q('delete from bundle where id=?', i); shutil.rmtree(os.path.join(self.dir, i), ignore_errors=True)
        self.s.audit(who, 'bundle.delete', id=i, device=r['name'], kind=NAME[r['kind']], size=r['size'], sha=(r['sha256'] or '')[:16]); return r

    def sweep(self):
        """보관 기간이 지난 번들을 지운다(Storage & Retention 설정)"""
        lim = time.time() - 86400 * self.limits()['days']; n = 0
        for r in self.s.q("select id,name,size,state from bundle where state not in ('queued','running') and coalesce(nullif(t1,0),t)<?", lim):
            self.s.q('delete from bundle where id=?', r['id']); shutil.rmtree(os.path.join(self.dir, r['id']), ignore_errors=True); n += 1
            self.s.audit('system', 'bundle.expire', id=r['id'], device=r['name'], size=r['size'])
        return n

    def _sweeper(self):
        while True:
            time.sleep(300)
            try: self.sweep()
            except Exception: pass

    # ── 실행 ──
    def _ph(self, i, ph, pct=None, n=None):
        p = self.prog.setdefault(i, {'n': 0, 'ph': '', 'pct': 0}); p['ph'] = ph
        if pct is not None: p['pct'] = max(0, min(99, pct))
        if n is not None: p['n'] = n

    def _alive(self, i, dl):
        if self.stop[i].is_set(): raise Cancelled()
        if time.time() > dl: raise TimeoutError('The bundle did not finish within the time limit (%d minutes) and was stopped' % (MAXS[self.get(i)['kind']] // 60))

    def _run(self, i):
        r = self.get(i); k = r['kind']; ev = self.stop[i]; cl = {}; st, er = 'failed', ''
        try:
            while not self.sem[k].acquire(timeout=2):
                if ev.is_set(): raise Cancelled()
            try:
                nl = None
                if k in ('mgr', 'edge'):
                    f = self.fab().pick(self.fab().idx.get(r['tid'])); nl = self.nsx.setdefault(f.nsx.b, threading.Lock()); self._ph(i, 'Waiting for the NSX Manager (one bundle request at a time)')      # Manager마다 1개: 긴 요청 자리(devices.LONG_CONC) 안
                elif k == 'vc':      # QA OPS-N4 후속: vCenter마다 긴 요청 자리(LONG_CONC)보다 많이 보내지 않는다 — 넘친 것은 Busy로 실패하지 않고 여기서 차례를 기다린다
                    a = self.fab().vc_owner(r['tid']).vcs[r['tid']].c['addr']; nl = self.nsx.setdefault('vc:' + a, threading.BoundedSemaphore(__import__('devices').LONG_CONC)); self._ph(i, 'Waiting for the vCenter (at most %d bundle requests at a time)' % __import__('devices').LONG_CONC)
                if nl:
                    while not nl.acquire(timeout=2):
                        if ev.is_set(): raise Cancelled()
                try:
                    if ev.is_set(): raise Cancelled()      # 대기 중에 취소된 작업은 자리를 얻어도 시작하지 않는다
                    if k in DEV_PART: self._ph(i, 'Checking the free disk space on the device'); self.devcheck(i, r, json.loads(r['opts'] or '{}'), cl)      # 장비 디스크 사전 확인(조회 전용 API). 모자라거나 못 읽으면 DiskRefused
                    self._guard(i, r, cl)      # 장비 디스크 보호(fsguard): 사용률이 한도 이상이면 시작하지 않고, 실행 중 한도에 닿으면 취소 경로로 끝낸다
                    t0 = time.time(); self.s.q("update bundle set state='running', t0=? where id=?", t0, i); self.prog[i]['t0'] = t0
                    d = os.path.join(self.dir, i); os.makedirs(d, mode=0o700, exist_ok=True); dl = t0 + MAXS[k]
                    fn, size, sha = {'mgr': self._nsx, 'edge': self._nsx, 'host': self._esx, 'vc': self._vc}[k](i, r, json.loads(r['opts'] or '{}'), d, dl, cl)
                    self.s.q('update bundle set size=?, sha256=?, fname=? where id=?', size, sha, fn, i); st = 'done'
                finally:
                    if nl: nl.release()
            finally: self.sem[k].release()
        except Cancelled: st, er = ('failed', self.gwhy[i]) if self.gwhy.get(i) else ('cancelled', 'Cancelled')
        except Exception as e: er = self.gwhy.get(i) or str(e) or type(e).__name__      # 디스크 보호로 끊은 연결의 오류 대신 그 이유를 남긴다
        finally:
            g = getattr(self.jobs, 'guard', None)
            if g:
                try: g.unwatch('bundle:' + i)
                except Exception: pass
        self.gwhy.pop(i, None)
        if st != 'done': shutil.rmtree(os.path.join(self.dir, i), ignore_errors=True)
        self.s.q('update bundle set state=?, t1=?, err=?, cleanup=? where id=?', st, time.time(), er[:1000], json.dumps(cl, ensure_ascii=False)[:4000], i)
        x = self.get(i); self.hold.pop(i, None); self.prog.pop(i, None); self.stop.pop(i, None)
        self.s.audit(x['who'], 'bundle.finish', id=i, device=x['name'], kind=NAME[k], state=st, size=x['size'], secs=int(x['t1'] - (x['t0'] or x['t'])), sha=(x['sha256'] or '')[:16], cleanup=cl.get('result', ''), error=er[:200])

    def _sink(self, i, d, name, read, dl):
        """read(n) → 바이트를 파일로. 조각마다 SHA-256 · 용량 하한 · 취소 · 시간 상한 확인. (이름, 크기, sha256)"""
        name = clean(name); p = os.path.join(d, '.part'); h = hashlib.sha256(); n = 0; L = self.limits(); t = 0
        with open(p, 'wb') as f:
            os.chmod(p, 0o600)
            while True:
                self._alive(i, dl)
                b = read(1 << 20)
                if not b: self._alive(i, dl); break      # 취소로 연결을 끊어도 빈 조각이 오므로, 끝난 것인지 다시 확인한다
                f.write(b); h.update(b); n += len(b); self.prog[i]['n'] = n
                if time.time() - t > 5:
                    t = time.time()
                    if shutil.disk_usage(self.s.root).free < MINFREE: raise IOError('Stopped: the appliance disk has less than 2 GB free. Delete old data and try again')
                    if self.used() + n > L['quota']: raise IOError('Stopped: Support Bundles reached the %d GB limit' % (L['quota'] >> 30))
        if not n: raise IOError('The device returned an empty bundle')
        os.replace(p, os.path.join(d, name)); return name, n, h.hexdigest()

    # ── 장비 디스크 보호(fsguard) ──
    def _guard(self, i, r, cl):
        """시작 전 사용률 확인(한도 이상이면 DiskRefused) + 실행 중 감시. 한도에 닿으면 사용자 취소와 같은 경로(stop 신호 + 연결 끊기)로 끝내고
        정리(NSX 대기 번들 삭제 · vCenter 번들 삭제 · ESX 프로세스 · 임시 파일 정리)는 각 수집 함수의 finally가 한다"""
        g = getattr(self.jobs, 'guard', None)
        if not g: return
        dev = r['addr'] if r['kind'] == 'host' else r['tid']; what = 'support bundle'
        try: g.precheck(r['kind'], dev, what, self.get(i)['who'])
        except Exception as e:
            if type(e).__name__ != 'Refused': raise
            cl.update(result='Nothing created on the device', note='The bundle was not started because of the device disk guard'); raise DiskRefused(str(e))
        def stop(msg):
            self.gwhy[i] = msg; ev = self.stop.get(i)
            if ev: ev.set()
            h = self.hold.get(i)
            if h:
                try: h.cancel()
                except Exception: pass
        g.watch('bundle:' + i, r['kind'], dev, what, self.get(i)['who'], stop)

    # ── 장비 디스크 사전 확인(조회 전용) ──
    def measure(self, kind, tid):
        """번들이 만들어질 장비 파티션의 측정 목록 [{device, part, total, used}](바이트). 조회 전용 API만 부른다. 못 읽으면 예외"""
        f = self.fab()
        if not f: raise ValueError('Register NSX first')
        if kind == 'vc':
            v = (f.vc_owner(tid) if hasattr(f, 'vc_owner') else f).vcs[tid].c
            return self._vc_disk(v)
        x = f.idx.get(tid)
        if not x or x.get('kind') != kind: raise ValueError('%s is not in the inventory. Sync the inventory' % tid)
        fx = f.pick(x); n = fx.nsx; out = []
        if kind == 'mgr': s = n.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
        else: s = (n.get('/api/v1/transport-nodes/%s/status' % x['node']).get('node_status') or {}).get('system_status') or {}
        out += nsx_fs(s, kind, '%s %s' % (NAME[kind], x.get('name') or x['node']))
        host = n.b[8:].split(':')[0]      # 요청을 받는 NSX Manager: 이 Manager가 노드 번들을 모아 내보낸다
        mg = [y for y in getattr(fx, 'idx', {}).values() if isinstance(y, dict) and y.get('kind') == 'mgr' and y.get('node')]
        recv = [y for y in mg if y.get('ip') == host] or mg
        for y in recv:
            if kind == 'mgr' and y.get('node') == x['node']: continue
            s = n.get('/api/v1/cluster/nodes/%s/status' % y['node']).get('system_status') or {}
            out += nsx_fs(s, 'mgr', 'NSX Manager %s' % (y.get('name') or y['node']))
        return out

    def _vc_disk(self, v):
        """vCenter /storage/log: POST /api/session → GET /api/appliance/monitoring/query(최근 30분 MAX, KB) → DELETE /api/session"""
        import base64, urllib.parse
        c = Conn(v['addr'], v.get('verify'), v.get('fp')); tok = None
        try:
            try: c.open(); rs = vc_req(c, 'POST', '/api/session', b'', {'Authorization': 'Basic ' + base64.b64encode(('%s:%s' % (v['user'], v['pw'])).encode()).decode()}, wait=30); t = rs.read()
            except OSError as e: raise ConnectionError('vCenter %s did not answer (%s)' % (v['addr'], neterr.why(e)))
            if rs.status in (401, 403): raise NeedLogin('vCenter rejected the account %s (HTTP %d)' % (v['user'], rs.status))
            if rs.status not in (200, 201): raise RuntimeError('vCenter login HTTP %d' % rs.status)
            tok = json.loads(t); H = {'vmware-api-session-id': tok, 'Accept': 'application/json'}
            now = time.time(); iso = lambda z: time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(z))
            q = urllib.parse.urlencode([('names', 'storage.used.filesystem.log'), ('names', 'storage.totalsize.filesystem.log'), ('interval', 'MINUTES5'), ('function', 'MAX'), ('start_time', iso(now - 1800)), ('end_time', iso(now))])
            rs = vc_req(c, 'GET', '/api/appliance/monitoring/query?' + q, None, H, wait=30); t = rs.read()
            if rs.status != 200: raise RuntimeError('vCenter API HTTP %d /api/appliance/monitoring/query' % rs.status)
            val = {}
            for z in json.loads(t) or []:
                d = [w for w in (z.get('data') or []) if str(w).strip()]
                if d: val[z.get('name')] = float(d[-1]) * 1024
            if not val.get('storage.totalsize.filesystem.log') or 'storage.used.filesystem.log' not in val: raise RuntimeError('vCenter did not report the /storage/log size')
            return [{'device': 'vCenter %s' % (v.get('name') or v['addr']), 'part': '/storage/log', 'total': int(val['storage.totalsize.filesystem.log']), 'used': int(val['storage.used.filesystem.log'])}]
        finally:
            if tok:
                try: vc_req(c, 'DELETE', '/api/session', None, {'vmware-api-session-id': tok}, wait=20).read()
                except Exception: pass
            c.close()

    def devcheck(self, i, r, o, cl):
        """시작 직전 장비 디스크 확인. 결과를 bundle.devdisk · 감사 로그(bundle.diskcheck)에 남기고, 시작하면 안 되면 DiskRefused"""
        e = int(r['est'] or est(r['kind'], o)[0]); res = {'t': time.time(), 'est': e, 'need': dev_need(e), 'max_pct': DEV_PCT}
        try: M = self.measure(r['kind'], r['tid']); err = None
        except Exception as ex: M, err = [], (str(ex) or type(ex).__name__)[:300]
        why = None
        for m in M:
            w = dev_judge(m, e)
            if w and not why: why = w
        res['parts'] = M
        if err:
            res['result'] = 'skipped' if o.get('skipdisk') else 'unreadable'; res['error'] = err
            if not o.get('skipdisk'): why = DISKUNK % ('%s %s' % (NAME[r['kind']], r['name']), err)
        else: res['result'] = 'low' if why else 'ok'
        self.s.q('update bundle set devdisk=? where id=?', json.dumps(res, ensure_ascii=False)[:4000], i)
        self.s.audit(self.get(i)['who'], 'bundle.diskcheck', id=i, device=r['name'], kind=NAME[r['kind']], result=res['result'], required_gb=round(res['need'] / 2**30, 1),
                     partitions=['%s %s: %s GB free of %.1f GB, %s used' % (m['device'], m['part'], '%.1f' % (m['free'] / 2**30) if m.get('free') is not None else '—', m['total'] / 2**30, '%.0f%%' % m['pct'] if m.get('pct') is not None else '—') for m in M], error=err or '')
        if why:
            cl.update(result='Nothing created on the device', note='The bundle was not started because of the device disk check')
            raise DiskRefused(why)

    # NSX Manager · Edge
    def _nsx(self, i, r, o, d, dl, cl):
        f = self.fab(); x = f.idx.get(r['tid']); fx = f.pick(x); n = fx.nsx; mgr = n.b[8:]
        body = {'nodes': [x['node']], 'log_age_limit': int(o.get('age') or 1), 'content_filters': ['ALL'] if o.get('cores') else ['DEFAULT']}
        hdr = {'Accept': 'application/octet-stream, application/json'}      # 인증은 NSX.send가 붙인다(공유 세션)
        c = Conn(mgr, n.verify, n.fp); self.hold[i] = c; sent = False; cl.update(method='NSX API support-bundles?action=collect', manager=mgr, node=x['node'])
        self.s.q('update bundle set remote=? where id=?', json.dumps({'nsx': r['tid']}), i)      # 재시작 복구: NSX가 들고 있는 번들을 지우라고 한다
        try:
            self._ph(i, 'NSX is collecting the bundle on %s (nothing is received until it finishes)' % r['name'])
            stop_t = threading.Thread(target=self._tick, args=(i, dl, c), daemon=True); stop_t.start()
            try:
                r_ = n.send('POST', '/api/v1/administration/support-bundles?action=collect', sess=_ConnSess(c, max(60, dl - time.time())), json=body, headers=hdr, long=True); rs = r_.rs; sent = True      # long: 수집이 끝날 때까지 NSX 동시 자리를 쥐지 않는다(QA OPS-19)
            except RuntimeError as e:
                sent = c.sent
                if 'incorrect username or password' in str(e) or 'password was rejected' in str(e) or 'authentication failure' in str(e): raise NeedLogin(str(e))
                raise
            except (OSError, http.client.HTTPException) as e:
                sent = c.sent      # 요청이 나가기 전에 끊겼으면 NSX에 지울 것이 없다
                if c.dead: raise Cancelled() if self.stop[i].is_set() else TimeoutError('The bundle did not finish within %d minutes and was stopped' % (MAXS[r['kind']] // 60))
                raise ConnectionError('NSX Manager %s did not answer (%s)' % (mgr, neterr.why(e)))
            ct = rs.getheader('Content-Type') or ''; cl['task'] = rs.getheader('Vmw-Task-Id') or ''
            if rs.status == 409: sent = False; raise RuntimeError('NSX Manager already has a support bundle waiting to be downloaded (HTTP 409), for example one started in the NSX UI. Nothing was collected. Download or delete it in NSX (System › Support Bundle) and try again')
            if rs.status in (401, 403): sent = False; raise NeedLogin('NSX Manager rejected the NSX API account (HTTP %d)' % rs.status)
            if rs.status != 200 or 'json' in ct:
                t = rs.read(4000).decode(errors='replace'); m = re.search(r'"error_message"\s*:\s*"([^"]+)', t)
                raise RuntimeError('NSX API HTTP %d: %s' % (rs.status, m.group(1) if m else t[:300]))
            cd = rs.getheader('Content-Disposition') or ''; nm = (re.search(r'filename="?([^";]+)', cd) or [None, 'nsx_support_archive.tar'])[1]
            self._ph(i, 'Receiving the bundle from NSX Manager', 90)
            name, size, sha = self._sink(i, d, '%s-%s' % (r['name'], nm), rs.read1 if hasattr(rs, 'read1') else rs.read, dl)
            sent = False; cl.update(result='Deleted by NSX after the download', note='Streamed to Lynceus. With require_delete_or_override_async_response=false (default), NSX deletes the bundle after it is downloaded. The NSX API has no call that lists pending bundles, so this cannot be read back')
            return name, size, sha
        finally:
            c.close(); self.hold.pop(i, None)
            if sent: self._nsx_drop(n, mgr, cl)

    def _tick(self, i, dl, c):
        """NSX는 다 모을 때까지 아무것도 보내지 않는다: 그동안 진행률을 시간으로 어림하고 취소 · 시간 상한이면 연결을 끊는다"""
        r = self.get(i); t0 = time.time()
        while not c.dead and i in self.stop:
            if self.stop[i].is_set() or time.time() > dl: c.cancel(); return
            p = self.prog.get(i) or {}
            if not p.get('n'): self._ph(i, p.get('ph', ''), int(85 * min(1, (time.time() - t0) / max(60, r['est_s']))))
            time.sleep(1)

    def _nsx_drop(self, n, mgr, cl):
        """중간에 끊긴 요청: NSX가 받을 사람을 기다리며 들고 있는 번들을 지운다"""
        c = Conn(mgr, n.verify, n.fp)
        try:
            rs = n.send('POST', '/api/v1/administration/support-bundles?action=delete_async_response', sess=_ConnSess(c, 60), data=b'', headers={'Content-Type': 'application/json'}).rs; rs.read()      # 공유 NSX 세션
            cl.update(result='Delete requested on NSX' if rs.status in (200, 204) else 'Check NSX (HTTP %d)' % rs.status,      # 실측: 지울 것이 없어도 200을 준다
                       note='POST support-bundles?action=delete_async_response returned HTTP %d' % rs.status)
        except Exception as e: cl.update(result='Not verified', note='Could not ask NSX to delete the pending bundle: %s' % (str(e)[:150] or type(e).__name__))
        finally: c.close()

    # vCenter
    def _vc(self, i, r, o, d, dl, cl):
        f = self.fab(); v = f.vc_owner(r['tid']).vcs[r['tid']].c; c = Conn(v['addr'], v.get('verify'), v.get('fp')); self.hold[i] = c; tok = None; bid = None
        cl.update(method='vCenter API /api/appliance/support-bundle')
        def J(m, p, body=None, ok=(200, 201, 202, 204), wait=60):
            rs = vc_req(c, m, p, body, dict({'vmware-api-session-id': tok} if tok else {}, Accept='application/json'), wait=wait); t = rs.read()
            if rs.status not in ok:
                try: e = json.loads(t); msg = '; '.join(z.get('default_message', '') for z in e.get('messages', [])) or e.get('error_type', '')
                except Exception: msg = t[:200].decode(errors='replace')
                raise RuntimeError('vCenter API HTTP %d %s: %s' % (rs.status, p.split('?')[0], msg))
            return json.loads(t) if t.strip() else None
        try:
            try:
                c.open(); rs = vc_req(c, 'POST', '/api/session', b'', {'Authorization': 'Basic ' + __import__('base64').b64encode(('%s:%s' % (v['user'], v['pw'])).encode()).decode()}); t = rs.read()
            except OSError as e: raise ConnectionError('vCenter %s did not answer (%s)' % (v['addr'], neterr.why(e)))
            if rs.status in (401, 403): raise NeedLogin('vCenter rejected the account %s (HTTP %d)' % (v['user'], rs.status))
            if rs.status not in (200, 201): raise RuntimeError('vCenter login HTTP %d' % rs.status)
            tok = json.loads(t); desc = 'Lynceus %s' % i
            self._ph(i, 'vCenter is generating the bundle')
            task = J('POST', '/api/appliance/support-bundle?vmw-task=true', {'description': desc, 'content_type': 'ALL' if o.get('cores') else 'LOGS'})
            cl.update(task=task); t0 = time.time(); stopping = False
            while True:
                if self.stop[i].is_set() and not stopping:
                    stopping = True; self._ph(i, 'Cancelling: waiting for vCenter to finish so that the file can be deleted')
                    try: J('POST', '/api/cis/tasks/%s?action=cancel' % task)
                    except Exception: pass
                if time.time() > dl + (900 if stopping else 0): raise TimeoutError('vCenter did not finish the bundle within %d minutes' % (MAXS['vc'] // 60))
                s = J('GET', '/api/cis/tasks/%s' % task) or {}; stt = s.get('status')
                if stt in ('SUCCEEDED', 'FAILED', 'CANCELED', 'CANCELLED') or not s: break
                pg = s.get('progress') or {}
                if not stopping: self._ph(i, 'vCenter is generating the bundle', max(int(85 * pg['completed'] / pg['total']) if pg.get('total') else 0, int(85 * min(1, (time.time() - t0) / r['est_s']))))      # 실측: 작업 진행률이 17%에 머물다 끝나므로 시간 어림과 큰 쪽
                time.sleep(5)
            L = (J('GET', '/api/appliance/support-bundle?size=50') or {}).get('supportbundle_operations') or []
            me_ = [b for b in L if b.get('description') == desc]; b = me_[0] if me_ else None
            if b: bid = b.get('id'); cl['vc_bundle'] = bid
            self.s.q('update bundle set remote=? where id=?', json.dumps({'vc': r['tid'], 'bundle': bid, 'task': task}), i)
            if stopping: raise Cancelled()
            if stt != 'SUCCEEDED': raise RuntimeError('vCenter could not create the bundle: %s' % (((s.get('error') or {}).get('messages') or [{}])[0].get('default_message') or (b or {}).get('failure_reason') or stt))
            if not b or not b.get('url'): raise RuntimeError('vCenter finished the task but did not list a download URL')
            u = b['url']; m = re.match(r'https://([^/:]+)(?::(\d+))?(/.*)', u); path = m.group(3) if m else u; port = int(m.group(2) or 443) if m else 443
            cl['url'] = re.sub(r'^https://[^/]+', 'https://%s:%d' % (v['addr'].split(':')[0], port), u)
            self._ph(i, 'Downloading from vCenter', 88)
            # 실측(vCenter 8.0.3): url은 VAMI 포트 5480의 /diagnostics/vc-support-*.tgz 이고 호스트 이름은 vCenter FQDN이다.
            # 등록한 주소(이름 해석에 기대지 않음)와 url의 포트로 연결하고, API 세션 → 기본 인증 순서로 시도한다
            # 5480(VAMI)도 443과 같은 machine SSL 인증서를 쓰므로 저장한 지문으로 확인한다. 검증도 지문도 없으면 관리자 계정을 보내지 않는다
            if not v.get('verify') and not v.get('fp'): raise RuntimeError('vCenter is saved without CA verification or a certificate thumbprint, so the bundle is not downloaded. Trust the vCenter certificate in Integrations first')
            d_ = Conn('%s:%d' % (v['addr'].split(':')[0], port), v.get('verify'), v.get('fp')); self.hold[i] = d_; rs = None
            try:
                for how, h in (('API session', {'vmware-api-session-id': tok}), ('Basic', {'Authorization': 'Basic ' + __import__('base64').b64encode(('%s:%s' % (v['user'], v['pw'])).encode()).decode()})):
                    try: d_.close(); d_.c.sock = None; rs = vc_req(d_, 'GET', path, None, h, wait=300, slot=False)
                    except OSError as e: raise ConnectionError('Could not connect to vCenter port %d to download the bundle (%s). Allow HTTPS from Lynceus to vCenter port %d' % (port, neterr.why(e), port))
                    if rs.status == 200: cl['download'] = '%s on port %d' % (how, port); break
                    rs.read(); cl['download'] = '%s HTTP %d' % (how, rs.status)
                if rs.status != 200: raise RuntimeError('vCenter refused the download (%s)' % cl['download'])
                nm = os.path.basename(path.split('?')[0]) or 'vc-support.tgz'
                name, size, sha = self._sink(i, d, '%s-%s' % (r['name'], nm), rs.read1 if hasattr(rs, 'read1') else rs.read, dl + 600)
            finally: d_.close()
            if b.get('checksum_value') and b['checksum_value'].lower() != sha: raise IOError('The downloaded file does not match the SHA-256 that vCenter reported')
            cl['checksum'] = 'matches vCenter' if b.get('checksum_value') else 'not reported by vCenter'
            return name, size, sha
        finally:
            if tok and bid:      # 성공 · 실패 · 취소 모두: vCenter에 남은 번들 파일을 지우고 목록에서 사라졌는지 확인
                try:
                    c2 = Conn(v['addr'], v.get('verify'), v.get('fp')); c, c0 = c2, c
                    try:
                        J('DELETE', '/api/appliance/support-bundle/%s' % bid, ok=(200, 204))
                        L = (J('GET', '/api/appliance/support-bundle?size=50') or {}).get('supportbundle_operations') or []
                        left = [b for b in L if b.get('id') == bid and b.get('downloadable')]      # 실측: 지운 뒤에도 기록은 downloadable=false 로 목록에 남는다
                        gone = 'not checked'
                        if not left and cl.get('url'):      # 파일 주소가 더는 열리지 않는지 직접 확인한다
                            m_ = re.match(r'https://([^/:]+):?(\d*)(/.*)', cl['url']); c4 = Conn('%s:%s' % (m_.group(1), m_.group(2) or 443), v.get('verify'), v.get('fp'))
                            try: z = vc_req(c4, 'GET', m_.group(3), None, {'vmware-api-session-id': tok}, wait=30); z.read(256); gone = 'HTTP %d' % z.status
                            except Exception as e: gone = str(e)[:60]
                            finally: c4.close()
                        cl.update(result='Nothing left on vCenter' if not left and not gone.startswith('HTTP 200') else 'Still on vCenter', note='DELETE /api/appliance/support-bundle/%s answered; the list keeps only a record with downloadable=false; the file URL now answers %s' % (bid, gone))
                    finally: c2.close(); c = c0
                except Exception as e: cl.update(result='Not verified', note='Could not delete the bundle on vCenter: %s' % (str(e)[:150] or type(e).__name__))
            elif tok and 'result' not in cl: cl.update(result='Nothing created on vCenter')
            if tok:
                try: c3 = Conn(v['addr'], v.get('verify'), v.get('fp')); c3.req('DELETE', '/api/session', None, {'vmware-api-session-id': tok}, wait=20).read(); c3.close()
                except Exception: pass
            c.close(); self.hold.pop(i, None)

    # ESX
    def _esx(self, i, r, o, d, dl, cl):
        f = self.fab(); x = f.idx.get(r['tid']); fx = f.pick(x); ip = r['addr']; ssh = fx.esx(ip); tag = None; ch = None
        ls_ = "for d in %s; do ls -1a $d/ 2>/dev/null | sed \"s#^#$d/#\"; done" % TMPDIRS      # /var/tmp 는 /scratch/var/tmp 로 가는 링크라 끝에 / 를 붙여 안을 읽는다
        cl.update(method='SSH vm-support -s (stream to standard output)')
        class H:      # 취소: 채널을 닫으면 recv가 끝난다
            def cancel(s):
                try: ch and ch.close()
                except Exception: pass
        self.hold[i] = H(); t_start = time.time()
        try:
            try: before = set(ssh.run(ls_, timeout=30, ok=None).splitlines())
            except RuntimeError as e: raise ConnectionError(str(e) + ('' if not self.lockdown(f, x) else ' · ' + LOCKMSG % (r['name'], self.lockdown(f, x))))
            self.s.q('update bundle set remote=? where id=?', json.dumps({'host': ip, 'before': sorted(before)}), i)      # 어플라이언스가 죽어도 다음 시작 때 새로 생긴 파일만 지울 수 있게
            tag = self.jobs.begin(ip, 'host', 'vm-support bundle', MAXS['host'] + 60, self.get(i)['who'], guard=None)      # 디스크 보호는 번들 단위(_guard)로 본다: 중간에 끊긴 번들을 완료로 저장하지 않게
            cmd = 'T="timeout -t %d"; timeout -t 1 true 2>/dev/null || T="timeout %d"; $T vm-support -s' % (MAXS['host'], MAXS['host']) + ('' if o.get('cores') else ' -e "%s"' % ESX_CORES)      # 장비 쪽 시간 제한: 연결이 끊겨도 vm-support가 남지 않는다
            cl['command'] = cmd
            ch = ssh.channel(); ch.settimeout(15); ch.exec_command(self.jobs.lease('host', tag, cmd + ' 2>/dev/null'))      # lease: 연결이 끊기면 vm-support가 1시간이 아니라 약 48초 안에 끝난다
            self._ph(i, 'The host %s is collecting its support bundle and streaming it to Lynceus' % r['name'])
            t0 = time.time(); hb = {'hb': t0}
            def rd(n):
                while True:
                    self._alive(i, dl); self.jobs.beat(ch, hb)
                    if ch.recv_stderr_ready(): ch.recv_stderr(65536)
                    try: b = ch.recv(n)
                    except socket.timeout: continue
                    except OSError:
                        if self.stop[i].is_set(): raise Cancelled()
                        raise
                    p = self.prog[i]; p['pct'] = int(95 * min(1, max((time.time() - t0) / r['est_s'], p['n'] / max(1, r['est']))))
                    return b
            name, size, sha = self._sink(i, d, '%s-vm-support.tgz' % r['name'], rd, dl)
            rc = ch.recv_exit_status()
            if rc: cl['exit'] = rc
            if size < 1 << 20: raise RuntimeError('The host support bundle ended after %d bytes (exit %s). The bundle is incomplete' % (size, rc))
            return name, size, sha
        finally:
            try: ch and ch.close()
            except Exception: pass
            self._ph(i, 'Checking that nothing is left on the host')
            try:
                e = self.jobs.end(tag, ssh) if tag else {'found': 0, 'left': 0}
                after = set(ssh.run(ls_, timeout=30, ok=None).splitlines()); new = sorted(p for p in after - before if ours(p, t_start))      # 줄 단위(공백이 든 이름), 그리고 이 작업 시간대에 생긴 vm-support 이름만
                gone = []
                for p in new:      # 이 작업 동안 새로 생긴 vm-support 파일만 지운다
                    ssh.run('rm -rf -- %s' % __import__('shlex').quote(p), timeout=60, ok=None); gone.append(p)
                left = sorted(p for p in set(ssh.run(ls_, timeout=30, ok=None).splitlines()) & set(new)) if new else []
                ok = e and not e.get('error') and not e.get('left') and not left
                cl.update(result='Nothing left on the host' if ok else 'Check the host', processes='none left' if ok or not e.get('error') else e.get('error'), stopped=e.get('found', 0) if e else 0, new_files=new, deleted=gone, still=left, dirs=TMPDIRS)
            except Exception as ex: cl.update(result='Not verified', note='Could not check the host: %s' % (str(ex)[:150] or type(ex).__name__))
            try: ssh.close()
            except Exception: pass
            self.hold.pop(i, None)
