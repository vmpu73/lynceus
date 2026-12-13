"""NSX API와 장비 SSH. 실행하는 명령은 전부 이 파일에 고정되어 있고, 인자는 검증한 값만 들어간다."""
import errno, shlex, socket, base64, weakref, collections, concurrent.futures as cf, contextlib, email.utils, hashlib, json, queue, random, re, threading, time
import paramiko, requests, urllib3, urllib.parse
import ff, calllabel
import neterr      # 연결 · TLS 실패 이유를 고정 문구로(화면 번역)
from esxtop import Esxtop
from vsphere import VC, VMC, Pin
urllib3.disable_warnings()
UUID = re.compile(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
NAME = re.compile(r'^[A-Za-z0-9_.()@ -]{1,90}$')


STAT = {'api': 0, 'ssh': 0, 'vc': 0, 'last': 0}      # 장비로 나간 호출 수


def hit(k): STAT[k] += 1; STAT['last'] = time.time()


CALLS, CSEQ, CLK = collections.deque(maxlen=600), [0], threading.Lock()


def rawcmd(via, cmd):
    """오류 문장에 넣을 명령: 평소에는 쉬운 이름, 원문은 ⟪ ⟫ 안에 두어 화면이 기술 정보 스위치를 켰을 때만 보인다."""
    return '%s ⟪%s⟫' % (calllabel.label(via, cmd)[0], cmd)



def cnt_reader(o, core, what, pre=''):
    """vsish 카운터 출력 → 이름으로 값 읽는 함수. 핵심 카운터(core)가 하나도 없으면 예외: 읽지 못한 것을 0(드롭 없음)으로 바꾸지 않는다(QA FO-06).
    핵심이 있으면 나머지 카운터는 없을 때 0(드라이버 · vNIC 종류마다 없는 카운터가 있다)"""
    get = lambda n: re.search(pre + re.escape(n) + r':(\d+)', o or '')
    if not any(get(n) for n in core):
        first = next((l.strip() for l in (o or '').splitlines() if l.strip()), 'no output')
        raise RuntimeError('The counters of %s were not read (%s)' % (what, first[:120]))
    return lambda n: int((get(n) or [0, 0])[1])

class call:
    """장비로 나간 호출 하나. 화면의 진행 표시와 Device Activity가 보여 준다. 암호는 명령에 들어가지 않는다."""
    def __init__(self, dev, via, what):      # label: 화면에 보일 이름(무엇을 읽는지). 원문(what)은 '기술 정보 표시'를 켠 사람만 본다(calllabel.py)
        lb, ob = calllabel.label(via, what)
        with CLK: CSEQ[0] += 1; self.d = {'n': CSEQ[0], 't': time.time(), 'dev': dev, 'via': via, 'what': re.sub(r'\s+', ' ', what)[:160], 'label': lb, 'obj': ob, 'ms': None, 'err': ''}; CALLS.append(self.d)

    def __enter__(self): return self

    def __exit__(self, a, b, c): self.d['ms'] = int(1000 * (time.time() - self.d['t'])); self.d['err'] = str(b)[:120] if b else ''; self.d['v'] = CSEQ[0] = CSEQ[0] + 1


AUTH = collections.defaultdict(threading.Lock)      # 같은 장비에 동시에 로그인하면 인증이 실패할 수 있어 한 번에 하나씩


# 장비 명령의 동시 실행 한도(크기별). 순서: 장비 한 대의 잠금을 먼저 잡고, 그다음 어플라이언스 전체 자리(GATE)를 잡는다.
# 전체 자리를 잡은 채 한 장비의 잠금을 기다리면 느린 Edge 하나가 전체 자리를 다 차지해 다른 장비 명령이 모두 멈췄다(QA H1).
# 모든 대기에는 한도가 있고, 넘으면 'Device busy' 오류로 돌려준다(조용히 무한 대기하지 않는다).
#   크기      GATE(전체 동시 명령)  SYNCPAR(동기화 동시 장비)  CENTRAL_N(NSX Manager 경유 CLI 세션)
#   Tiny      8                     4                          3
#   Small     8                     4                          3
#   Medium    16                    8                          3
#   Large     32                    16                         4
#   X-Large   48                    24                         4
_SZ = {'tiny': (8, 4, 3), 'small': (8, 4, 3), 'medium': (16, 8, 3), 'large': (32, 16, 4), 'xlarge': (48, 24, 4)}.get(ff.KEY, (8, 4, 3))      # X-Large: 32 vCPU 에 맞춰 1.5배(동기화 병렬은 장비 쪽 부담 때문에 그대로 4)
GATE_N, SYNCPAR, CENTRAL_N = _SZ
GATE = threading.BoundedSemaphore(GATE_N)      # 어플라이언스 전체에서 장비로 동시에 나가는 명령 수
DEV_WAIT, GATE_WAIT = 120, 60      # 장비 한 대의 잠금 · 전체 자리를 기다리는 최대 시간(초)


class Busy(RuntimeError):
    """장비 또는 어플라이언스의 명령 자리가 정해진 시간 안에 나지 않았다"""


@contextlib.contextmanager
def held(lock, wait, msg):
    """lock을 wait초까지 기다린다. 못 잡으면 Busy(msg)"""
    if not lock.acquire(timeout=wait): raise Busy(msg)
    try: yield
    finally: lock.release()


def gate(host):
    return held(GATE, GATE_WAIT, 'Device busy: all %d device command slots of this appliance are in use (waited %d s for %s). Try again shortly' % (GATE_N, GATE_WAIT, host))


LIMIT_CODES = (429, 503)      # 장비가 요청 한도에 닿았다고 답하는 코드(NSX: 429 클라이언트당 한도 · 503 전체 동시 한도). 재시도 대상
LIMIT_TRIES = 4      # 한 요청이 한도 응답 뒤 다시 보내는 최대 횟수
LIMIT_MAX = 600      # Retry-After 상한(초): 장비가 터무니없는 값을 주어도 이보다 오래 멈추지 않는다
DEADLINE = threading.local()      # 화면 한 번의 기한(QA UX7-N7 · N3): 이 스레드의 NSX 요청은 t(epoch) 뒤까지 기다리지 않고, t 가 지나면 보내지 않는다. edgesr.Ctl.bind 가 건다


class Late(RuntimeError):
    """화면 기한(DEADLINE)이 지나 보내지 않은 요청. 장비 호출 없음"""


def late_to(t):
    """요청 timeout 을 화면 기한의 남은 시간으로(기한이 없으면 그대로)"""
    dl = getattr(DEADLINE, 't', 0)
    return max(1, min(t, dl - time.time())) if dl else t


def late_check(kw=None):
    """기한이 지났으면 Late. 아니면 요청 timeout(초)을 남은 시간으로 줄인다(QA UX7-N3: 호출마다 25초가 쌓여 275~300초 기다리던 것)"""
    dl = getattr(DEADLINE, 't', 0)
    if not dl: return
    left = dl - time.time()
    if left <= 0: raise late()
    if kw is not None and isinstance(kw.get('timeout'), (int, float)) and kw['timeout'] > left: kw['timeout'] = max(1, left); return True      # True: 기한 때문에 줄였다


def late():
    return Late('No answer within %d s' % (getattr(DEADLINE, 'sec', 0) or 45))


def late_cut(e, cut):
    """QA UX10-N1: 기한 때문에 줄인 timeout 으로 끝난 요청(장비는 연결되어 느리게 답하는 중)은 '연결하지 못함'이 아니라 Late('No answer within N s')"""
    return late() if cut and isinstance(e, requests.Timeout) else None
SAFE = ('GET', 'HEAD', 'OPTIONS')      # 다시 보내도 되는 요청(멱등 · 읽기). 그 밖은 503에서 다시 보내지 않는다(QA RK-OPS-06)
WAIT_MAX = 8      # 한 장비(주소)에서 자리 · 멈춤을 기다리는 스레드 수 상한. 넘으면 기다리지 않고 바로 Busy · Limited(QA RK-OPS-01: 멈춘 장비의 대기가 장비 풀 64개를 다 채워 다른 장비까지 멈췄다)
LONG_CONC = 2      # 장비마다 긴 요청(slot=False: 번들 수집 · 내려받기) 동시 상한(QA OPS-N4)
JITTER = 0.2      # Retry-After에도 붙이는 지터 비율(0 ~ 20%). 멈춤이 끝나는 순간 기다리던 요청이 한꺼번에 다시 나가지 않게(QA RK-OPS-02)


class Limited(Busy):
    """장비가 요청 한도에 닿아(429 · 503) 그 장비로 가는 요청을 멈춘 동안의 요청. 화면 문구: 요청 한도에 닿음 · N초 뒤 다시 시도"""


class Unreachable(RuntimeError):
    """장비(주소)가 연속으로 답하지 않아(연결 실패 · 시간 초과) 회로를 열어 둔 동안의 요청. 보내지 않고 바로 끝난다. 화면 문구: Unreachable · 이유 · N초 뒤 다시.
    다시 여는 시각(until, 절대 시각)을 지니고, 문장을 읽을 때마다 남은 초를 다시 계산한다 — 보관한 실패(edgesr.cached · 경로 진단)가 처음 값을 그대로 보이지 않게"""
    def __init__(self, head, until=0):
        RuntimeError.__init__(self, head, until); self.head, self.until = head, until

    def __str__(self): return '%s · retry in %d s' % (self.head, retry_left(self.until))


def retry_left(until):
    """다시 여는 시각까지 남은 초(1 이상)"""
    return max(1, round(until - time.time()))


# QA PERF10-N4: 주소별 회로 차단. 연결 실패 · 시간 초과가 CB_N번 이어지면 그 주소를 CB_MIN초부터 두 배씩(CB_MAX초까지, 지터 포함) 열어 두고,
# 열린 동안은 보내지 않는다(호출 0, 바로 Unreachable). 시간이 지나면 시험 요청 1건만 보내고, 답하면 닫고 또 실패하면 두 배로 다시 연다.
# 멈춤 표(Rate.hold)에 코드 'unreachable'로 함께 적어 paused()를 보는 기존 건너뛰기(edgefo 상시 감지 · 세션 종료)가 그대로 동작한다. 본보기: hostq.BACKOFF
CB_N, CB_MIN, CB_MAX = 3, 5, 120
NETERR = (requests.RequestException, urllib3.exceptions.HTTPError, socket.timeout, ConnectionError, TimeoutError)
CB_TRIAL_WAIT = 10      # 시험 요청이 나가 있는 동안 다른 요청이 그 결과를 기다리는 최대 초(QA PERF11-N5: 바로 Unreachable로 끝내지 않는다)
_CONN_ERRNO = {getattr(errno, k) for k in ('ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'EHOSTDOWN', 'ENETDOWN') if hasattr(errno, k)}
_CONN_RX = re.compile(r'NewConnectionError|Failed to establish a new connection|Connection refused|No route to host|Network is unreachable|Name or service not known|nodename nor servname|getaddrinfo failed|NameResolution|ConnectTimeout|[Cc]onnect timed out|connect timeout')


def cb_kind(e):
    """회로 차단이 이 예외를 어떻게 셀지(QA PERF11-N2). 'fail': 연결 단계에서 장비가 답하지 않음(연결 시간 초과 · 거부 · 경로 없음 · 이름 풀이 실패).
    'ok': 장비와 연결은 되었다(응답 읽기 시간 초과 · 본문 끊김 · TLS · 인증서 바뀜 · 그 밖의 HTTP 오류). 'none': 우리 쪽이 끊거나 줄인 것(취소 · 대기 상한) — 세지 않는다"""
    seen, todo, reset = set(), [e], False
    while todo:      # requests는 urllib3 · 소켓 예외를 args · __cause__ · __context__ · reason에 감싼다
        x = todo.pop()
        if x is None or id(x) in seen or len(seen) > 30: continue
        seen.add(id(x))
        if isinstance(x, (requests.ConnectTimeout, urllib3.exceptions.ConnectTimeoutError, urllib3.exceptions.NewConnectionError, socket.gaierror)): return 'fail'
        if isinstance(x, OSError) and getattr(x, 'errno', None) in _CONN_ERRNO: return 'fail'
        if isinstance(x, ConnectionResetError): reset = True      # RST · RemoteDisconnected(그 하위 클래스): 답했는지 알 수 없다
        if isinstance(x, BaseException):
            todo += [getattr(x, 'reason', None), x.__cause__, x.__context__] + [a for a in x.args if isinstance(a, BaseException)]
    if isinstance(e, requests.ConnectionError) and not isinstance(e, requests.exceptions.SSLError) and _CONN_RX.search(str(e)): return 'fail'
    if reset: return 'none'      # QA PERF12-N2: 연결 직후 RST · 응답 없이 끊음은 세지도 지우지도 않는다(requests · http.client 같은 판정)
    if isinstance(e, TimeoutError) and str(e) == 'timed out' and not isinstance(e, requests.RequestException): return 'fail'      # http.client(bundles.Conn) 연결 시간 초과: socket.timeout('timed out')
    if isinstance(e, (requests.RequestException, urllib3.exceptions.HTTPError)) or type(e).__name__.startswith('CertChanged'): return 'ok'
    return 'none'      # ConnectionAbortedError('cancelled') · TimeoutError('no answer within N s') 등 우리 쪽 상한


def hostkey(h):
    """호출 한도 · 회로의 주소 키: 소문자, 기본 포트 :443은 뗀다(QA PERF11-N8, vsphere.hostkey와 같은 규칙)"""
    h = str(h or '').strip().lower()
    return h[:-4] if h.endswith(':443') else h


def cb_reset(host):
    """관리자가 연결 설정을 저장하거나 연결을 확인할 때: 그 주소의 회로 · 'unreachable' 멈춤을 지운다(QA PERF11-N3)"""
    for r in (NSX_RATE, VC_RATE): r.reset(host)


def retry_after(v, now=None):
    """Retry-After 헤더 값(초 또는 HTTP 날짜) → 기다릴 초. 없거나 읽지 못하면 None"""
    if v is None: return None
    v = str(v).strip()
    if v.isdigit(): return min(LIMIT_MAX, int(v))
    try: return max(0, min(LIMIT_MAX, email.utils.parsedate_to_datetime(v).timestamp() - (now or time.time())))
    except (TypeError, ValueError, IndexError, OverflowError): return None


def backoff(k):
    """Retry-After가 없을 때: k번째 다시 보내기 전에 기다릴 초 = 지수(1, 2, 4, 8 … 최대 60) + 지터(0 ~ 같은 크기). 여러 기능이 한꺼번에 다시 보내지 않게"""
    b = min(60, 2 ** k); return b + random.uniform(0, b)


class Rate:
    """장비 한 대(주소)로 나가는 호출의 속도 · 동시 수 한도. 어플라이언스의 모든 기능이 함께 쓴다(기능마다 따로 세지 않는다).
    rps: 초당 평균, burst: 잠깐 몰릴 때 허용하는 수, conc: 동시 호출 수(0 = 제한하지 않음). 자리가 wait초 안에 나지 않으면 Busy.
    NSX Manager 기본 한도(GET /api/v1/node/services/http, 4.2.3 실측): 클라이언트당 초당 100건 · 동시 40건, 전체 동시 199건
    장비가 429 · 503(요청 한도)으로 답하면 limit()이 그 주소를 멈춘다: 멈춘 동안에는 이 주소로 가는 모든 요청이 기다리고(동시 자리를 잡기 전),
    남은 시간이 wait보다 길면 바로 Limited('요청 한도에 닿음 · N초 뒤 다시 시도')로 끝난다(QA C05 · OPS-19)"""
    def __init__(self, name, rps, burst, conc=0, wait=60, dev='', cb=False):
        self.name, self.rps, self.burst, self.conc, self.wait, self.dev = name, float(rps), float(burst), conc, wait, dev or name
        self.cb = {} if cb else None      # 회로 차단(QA PERF10-N4): 주소 → {n 연속 실패, trips 연 횟수, until 열림 끝, d 길이, trial 시험 중, why 이유}
        self.b, self.lk = {}, threading.Lock()      # 주소 → [토큰, 마지막 계산 시각, 동시 수 세마포어]
        self.hold = {}      # 주소 → (멈춤이 끝나는 시각, HTTP 코드, 멈춘 길이)
        self.wq = {}      # 주소 → 지금 기다리는 스레드 수(WAIT_MAX 상한)
        self.lg = {}      # 주소 → 긴 요청(slot=False) 동시 자리
        self.cv = threading.Condition(self.lk)      # 시험 요청 결과를 기다리는 요청을 깨운다

    def _checking(self, host):
        """회로 시험 요청이 나가 있으면 자리 · 대기열이 찼을 때의 이유(QA PERF12-N3: 어플라이언스가 바쁜 것이 아니라 장비 응답을 확인 중). 아니면 None"""
        with self.lk:
            s = (self.cb or {}).get(host)
            if not (s and s['trial'] and s['until'] and time.time() >= s['until']): return None
        return 'Checking whether %s %s answers again. Retry in a few seconds' % (self.dev, host)

    def reset(self, host):
        """그 주소의 회로와 'unreachable' 멈춤을 지운다(429 · 503 멈춤은 그대로)"""
        host = hostkey(host)
        with self.lk:
            if self.cb is not None: self.cb.pop(host, None)
            if (self.hold.get(host) or (0, 0))[1] == 'unreachable': self.hold.pop(host, None)
            self.cv.notify_all()

    def limit(self, host, code, ra=None, k=0):
        """장비가 요청 한도로 답했다: Retry-After(없으면 지수 백오프 + 지터)만큼 이 주소로 가는 요청을 모두 멈춘다. 기다릴 초를 돌려준다"""
        d = retry_after(ra); host = hostkey(host)
        d = backoff(k) if d is None else d * (1 + random.uniform(0, JITTER))
        with self.lk:
            u = time.time() + d
            if u > self.hold.get(host, (0, 0, 0))[0]: self.hold[host] = (u, code, d)
        return d

    def paused(self, host):
        """(남은 초, HTTP 코드). 멈추지 않았으면 (0, 0)"""
        host = hostkey(host)
        with self.lk:
            u, c = self.hold.get(host, (0, 0, 0))[:2]
            if u <= time.time(): return 0, 0
            return u - time.time(), c

    def unreach(self, host, rem=None):
        """회로가 열린 동안의 예외(보내지 않음)"""
        host = hostkey(host)
        with self.lk: s = dict((self.cb or {}).get(host) or {})
        if rem is None: rem = max(0, s.get('until', 0) - time.time())
        return Unreachable('Unreachable · %s %s did not answer %d times in a row (%s)' % (self.dev, host, max(CB_N, s.get('n', 0)), s.get('why') or 'no answer'), time.time() + rem)

    def _cb_gate(self, host, claim, end=0):
        """회로 확인. 열려 있으면 Unreachable. claim=True이고 열림 시간이 지났으면 시험 요청 1건 자리를 잡아 True.
        시험 요청이 나가 있으면 그 결과를 기다린다(CB_TRIAL_WAIT · end까지): 닫히면 그대로 보내고, 다시 열리면 Unreachable(QA PERF11-N5).
        claim=False(입구 확인 · 긴 요청)는 열림 시간이 지났으면 시험 자리를 잡지 않고 지나간다 — 긴 요청이 시험 요청이 되어 다른 호출을 막지 않게(QA PERF11-N1)"""
        if self.cb is None: return False
        lim = time.time() + CB_TRIAL_WAIT
        if end: lim = min(lim, end)
        with self.lk:
            while True:
                s = self.cb.get(host)
                if not s or not s['until']: return False
                now = time.time()
                if now < s['until']: rem = s['until'] - now; break
                if not claim: return False
                if not s['trial']: s['trial'] = True; return True
                if now >= lim: rem = 1; break      # 시험 요청이 아직 끝나지 않았다
                self.cv.wait(min(1, lim - now))
        raise self.unreach(host, rem)

    def _cb_done(self, host, ok, why='', trial=False):
        if self.cb is None: return
        with self.lk:
            s = self.cb.get(host)
            if ok is None:      # 세지 않는 결과(우리 쪽 취소 · 대기 상한): 시험 표시만 푼다
                if trial and s: s['trial'] = False
                self.cv.notify_all(); return
            if ok:
                if s and (s['n'] or s['until']):
                    self.cb.pop(host, None)
                    if (self.hold.get(host) or (0, 0))[1] == 'unreachable': self.hold.pop(host, None)
                self.cv.notify_all(); return
            if s is None: s = self.cb[host] = {'n': 0, 'trips': 0, 'until': 0, 'd': 0, 'trial': False, 'why': ''}
            if trial: s['trial'] = False
            s['n'] += 1; s['why'] = why
            if trial or (not s['until'] and s['n'] >= CB_N):      # 처음 CB_N번째 실패 또는 시험 요청 실패: (다시) 연다
                s['trips'] += 1; d = min(CB_MAX, CB_MIN * 2 ** min(s['trips'] - 1, 20) * (1 + random.uniform(0, JITTER))); s['d'] = d; s['until'] = time.time() + d      # 지터 뒤에 상한(QA PERF11-N4)
                if s['until'] > self.hold.get(host, (0, 0, 0))[0]: self.hold[host] = (s['until'], 'unreachable', d)
            self.cv.notify_all()

    def limited(self, host):
        rem, c = self.paused(host)
        if c == 'unreachable': return self.unreach(host, rem)
        return Limited('Rate limit reached on %s (HTTP %s). Requests to it are paused. Try again in %d s' % ('%s %s' % (self.dev, host), c or 429, max(1, round(rem))))

    def _long(self, host):
        """긴 요청(slot=False) 전용 동시 자리: 장비마다 LONG_CONC(QA OPS-N4 — 번들 수집이 Manager 한 대에 mgr 2 + Edge 2 = 4개까지 겹쳤다)"""
        with self.lk:
            if host not in self.lg: self.lg[host] = threading.BoundedSemaphore(LONG_CONC)
            return self.lg[host]

    def _one(self, host):
        with self.lk:
            if host not in self.b: self.b[host] = [self.burst, time.time(), threading.BoundedSemaphore(self.conc) if self.conc else None]
            return self.b[host]

    @contextlib.contextmanager
    def __call__(self, host, slot=True):
        """slot=False: 속도 · 멈춤은 그대로 지키고, 일반 동시 자리 대신 긴 요청 전용 자리(장비마다 LONG_CONC)를 잡는다 — 첫 바이트까지 몇 분 걸리는
        요청(지원 번들 수집 · 내려받기)이 동시 자리를 쥐고 다른 화면 요청을 막지 않게(QA OPS-19 두 번째 항목).
        QA OPS-N4: 예전에는 토큰 버킷 목록을 복사해 속도 한도까지 건너뛰었고(사본에서 토큰을 뺐다), 긴 요청의 동시 상한도 없었다"""
        host = hostkey(host)      # QA PERF11-N8: 같은 장비의 다른 표기('NSX-A:443' · 'nsx-a')가 한도 · 회로를 나눠 갖지 않게
        self._cb_gate(host, False)      # 회로가 열려 있으면 자리 · 멈춤을 기다리지 않고 바로 Unreachable(QA PERF10-N4)
        z = self._one(host); end = time.time() + self.wait
        if getattr(DEADLINE, 't', 0): end = min(end, DEADLINE.t)      # QA UX7-N7: 화면 기한을 넘겨 기다리지 않는다
        sem = z[2] if slot else self._long(host)
        if self.paused(host)[0] > 0 or sem and not sem.acquire(blocking=False):      # 바로 지나갈 수 없다: 기다린다 — 장비마다 WAIT_MAX 스레드까지만(장비 풀은 모든 장비가 같이 쓴다)
            with self.lk:
                if self.wq.get(host, 0) >= WAIT_MAX: full = True
                else: full = False; self.wq[host] = self.wq.get(host, 0) + 1
            if full:
                if self.paused(host)[0] > 0: raise self.limited(host)
                if self._checking(host): raise Busy(self._checking(host))
                raise Busy('Device busy: %s already has %d %s calls in flight and %d waiting from this appliance. Try again shortly' % (host, self.conc if slot else LONG_CONC, self.name, WAIT_MAX))
            try:
                waited = False
                while True:      # 장비가 요청 한도로 답한 뒤 멈춘 동안: 동시 자리를 잡지 않고 기다린다. 남은 시간이 기다릴 수 있는 시간보다 길면 바로 알린다
                    rem, _ = self.paused(host)
                    if rem <= 0: break
                    if time.time() + rem > end: raise self.limited(host)
                    waited = True; time.sleep(min(rem, 1))
                if waited:      # 멈춤이 끝났다: 기다리던 요청마다 조금씩 늦게 보낸다(멈춘 길이의 0 ~ 20%)
                    j = random.uniform(0, JITTER * (self.hold.get(host, (0, 0, 1))[2] or 1))
                    if time.time() + j < end: time.sleep(j)
                if sem and not sem.acquire(timeout=max(0, end - time.time())): raise Busy(self._checking(host) or 'Device busy: %s already has %d %s calls in flight from this appliance (waited %d s). Try again shortly' % (host, self.conc if slot else LONG_CONC, self.name, self.wait))
            finally:
                with self.lk: self.wq[host] -= 1
        try:
            while True:
                with self.lk:
                    now = time.time(); z[0] = min(self.burst, z[0] + (now - z[1]) * self.rps); z[1] = now
                    if z[0] >= 1: z[0] -= 1; break
                    d = (1 - z[0]) / self.rps
                if time.time() + d > end: raise Busy('Device busy: the %s call rate limit for %s (%s per second) was reached (waited %d s). Try again shortly' % (self.name, host, '%g' % self.rps, self.wait))
                time.sleep(d)
            trial = self._cb_gate(host, slot, end)      # 자리를 기다리는 동안 회로가 열렸을 수 있다 · 열림이 끝났으면 짧은 요청 1건만 시험(긴 요청은 시험하지 않는다)
            try: yield
            except NETERR + (OSError,) as e:      # OSError: http.client(bundles.Conn)는 경로 없음 · 이름 풀이 실패를 감싸지 않고 던진다(QA PERF11-N9)
                k = cb_kind(e)      # QA PERF11-N2: 연결 단계 실패만 센다. 연결된 뒤의 오류 · TLS · 인증서 바뀜은 장비가 답한 것(N5), 취소 · 대기 상한은 세지 않는다
                dl = getattr(DEADLINE, 't', 0)
                if k == 'fail' and dl and isinstance(e, (requests.Timeout, TimeoutError)) and time.time() >= dl - 0.5: k = None      # 화면 기한으로 줄인 timeout(late_check)에 걸렸다: 우리가 줄인 것이라 세지 않는다
                self._cb_done(host, {'fail': False, 'ok': True}.get(k), neterr.why(e) if k == 'fail' else '', trial); raise
            except BaseException:
                self._cb_done(host, None, '', trial); raise
            else: self._cb_done(host, True, '', trial)      # 장비가 답했다(HTTP 코드와 관계없이)
        finally:
            if sem: sem.release()


# 장비별 호출 한도(어플라이언스 전체 합계). NSX 기본 한도(초당 100 · 동시 40)의 20% 이하, vCenter · SSH도 같은 생각으로 낮게 둔다
NSX_RATE = Rate('NSX API', 20, 20, 8, dev='NSX Manager', cb=True)
BASIC_RATE = Rate('NSX API (basic authentication)', 2, 3, 2, dev='NSX Manager')      # 기본 인증 동안 더 낮은 한도: NSX가 요청마다 세션을 새로 만든다(QA OPS-18)
BASIC_TTL = 600      # 기본 인증으로 바꾼 뒤 이만큼(초) 지나면 세션 인증을 다시 시도한다(QA OPS-18: 예전에는 다시 돌아가는 경로가 없었다)
VC_RATE = Rate('vCenter API', 10, 10, 4, dev='vCenter', cb=True)
SSH_RATE = Rate('SSH command', 4, 8)      # 동시 수는 장비 연결의 자리(slots · CLI 세션)가 이미 정한다


def bounded(kind, cmd, n):
    """장비에서 n초 안에 반드시 끝나게 한다. 연결이 끊기거나 어플라이언스가 죽어도 남지 않는다.
    ESX의 timeout은 자식 프로세스를 남기므로(실측) 프로세스 묶음 전체를 끝내는 감시를 붙인다. Edge의 timeout은 묶음을 끝낸다."""
    # 표식(BOOT): '깨끗함 확인'이 앞선 실행이 남긴 조회 명령을 찾을 수 있게 한다. 감시는 2초마다 부모 셸이 살아 있는지 보고,
    # 부모가 비정상으로 끝났으면(연결 끊김 · 어플라이언스 종료) 그 자리에서 묶음을 끝낸다 — 예전 감시는 n초 동안 sleep으로 남았다(실측 2026-12-05)
    m = BOOT or 'vo0'
    # 연결 끊김 감지(실측 2026-12-06, ESX 호스트 · Edge): 앱이 죽거나 연결이 끊기면 sshd가 채널을 닫아 셸의 표준 입력이 EOF가 된다.
    # 감시는 복제한 표준 입력(fd 3)을 읽어 EOF면 그 자리에서 묶음을 끝낸다. 부모 셸만 보던 예전 감시는 부모가 살아 있어 n초까지 남았다.
    # ESX(busybox ash)는 read의 시간 초과와 EOF가 모두 1을 돌려준다(실측) → 곧바로(1초 이내) 돌아오면 EOF로 본다. Edge(bash)는 EOF 1 · 시간 초과 142
    if kind == 'host': return (": VONE-%s; exec 3<&0; ( trap 'exit' TERM; s=$(date +%%s); while kill -0 $$ 2>/dev/null; do a=$(date +%%s); [ $((a-s)) -ge %d ] && break; "
                               "read -t 3 -n 1 _ <&3; r=$?; b=$(date +%%s); [ $r = 1 ] && [ $((b-a)) -le 1 ] && break; [ $r = 0 ] && sleep 3; done; kill -9 -- -$$ ) >/dev/null 2>&1 </dev/null & W=$!; "
                               "{ %s\n} </dev/null; R=$?; kill $W 2>/dev/null; exit $R") % (m, n, cmd)
    if kind == 'edgeroot': return ('export VONE=%s; exec 3<&0; timeout -k 5 %d bash -c %s </dev/null & P=$!; '
                                   '( while kill -0 $P 2>/dev/null; do read -t 2 -n 1 _ <&3; [ $? = 1 ] && { kill -TERM $P 2>/dev/null; sleep 2; kill -9 $P 2>/dev/null; break; }; done ) </dev/null >/dev/null 2>&1 & W=$!; '
                                   'wait $P; R=$?; kill $W 2>/dev/null; exit $R') % (m, n, shlex.quote(cmd))
    return cmd


EDGELOAD_MAX = 100      # Edge Cores › Refresh utilization이 한 번에 NSX에서 읽는 Edge 수(넘으면 total · limit · cap으로 알린다)
BOOT = ''      # 이 실행이 짧은 조회 명령에 붙이는 표식. server.py가 JOBS.boot로 정한다
TOUCH = None   # server.py가 JOBS.touch를 넣는다: 장비에 셸 명령을 보낼 때마다 '닿은 장비'로 적는다(깨끗함 확인 대상, root 로그인만 — jobs.touch)


KEEP_LOGIN = 24 * 3600      # 화면에서 한 장비 로그인을 유지하는 기본 기간(보안 정책 dev_keep_h 가 없을 때). 1.0.0.0 보안 강화: 30일 → 24시간


def keep_s(store):
    """보안 정책의 장비 로그인 보관 시간(초)"""
    try: return max(3600, int((store.policy() or {}).get('dev_keep_h') or 24) * 3600)
    except Exception: return KEEP_LOGIN
REJECT_S = 900      # 장비가 거부한 암호는 이 시간 동안 그 장비에 자동으로 다시 쓰지 않는다(ESX root 잠금 방지)
REJECT, RLOCK = {}, threading.Lock()      # (종류, 장비 IP, 계정 · 암호 해시) → 다시 써도 되는 시각. 여러 NSX 인스턴스가 함께 쓴다


def _kn(kind): return {'edge2': 'edge'}.get(kind, kind)


SALT = ['']      # 거부 기록 키의 소금(rload가 저장소에서 읽거나 만든다). 저장한 기록에서 암호를 거꾸로 맞혀 보지 못하게


def _ph(user, pw): return hashlib.sha256(('%s\0%s\0%s' % (SALT[0], user, pw)).encode()).hexdigest()[:24]


def rejected(kind, ip, user, pw):
    """이 계정 · 암호가 이 장비에서 최근 거부되었는가"""
    return REJECT.get((_kn(kind), ip, _ph(user, pw)), 0) > time.time()


def rejected_until(kind, ip):
    """이 장비에서 거부된 암호가 있으면 다시 시도할 수 있는 시각(없으면 0). 장비 로그인 표가 '암호 거부'로 보인다"""
    now = time.time(); return max([v for (k, i, _), v in list(REJECT.items()) if k == _kn(kind) and i == ip and v > now] or [0])


def reject(store, kind, ip, user, pw):
    k = (_kn(kind), ip, _ph(user, pw)); now = time.time()
    with RLOCK:
        new = REJECT.get(k, 0) <= now; REJECT[k] = now + REJECT_S
        if len(REJECT) > 5000:
            for z in [z for z, v in REJECT.items() if v <= now]: REJECT.pop(z, None)
    _rsave()
    if new and store is not None:
        try: store.audit('system', 'device.login.rejected', kind=_kn(kind), ip=ip, user=user, retry_min=REJECT_S // 60)
        except Exception: pass


def unreject(kind, ip):
    with RLOCK:
        for z in [z for z in REJECT if z[0] == _kn(kind) and z[1] == ip]: REJECT.pop(z, None)
    _rsave()


RSTORE = [None]      # 거부 기록을 저장할 곳(첫 Fabric이 정한다). 다시 시작해도 거부된 암호로 바로 다시 로그인하지 않게(ESX root · NSX 잠금 방지)


def rload(store):
    """저장한 거부 기록을 읽는다(기한이 남은 것만). 한 번만"""
    if RSTORE[0] is not None or store is None: return
    RSTORE[0] = store; now = time.time()
    try:
        SALT[0] = store.get('dev_rejects_salt') or ''
        if not SALT[0]: SALT[0] = __import__('secrets').token_hex(16); store.put('dev_rejects_salt', SALT[0])
    except Exception: pass
    try:
        for k, v in (store.get('dev_rejects') or {}).items():
            a = k.split('|', 2)
            if len(a) == 3 and v > now:
                with RLOCK: REJECT[tuple(a)] = max(REJECT.get(tuple(a), 0), v)
    except Exception: pass


def _rsave():
    s = RSTORE[0]
    if s is None: return
    now = time.time()
    try:
        with RLOCK: d = {'|'.join(k): v for k, v in REJECT.items() if v > now}
        s.put('dev_rejects', d)
    except Exception: pass


class Out(str):
    """장비 명령의 출력(str) + 종료 코드(rc). rc -1 = 장비가 종료 코드를 보내지 않음(명령이 신호로 끝났거나 연결이 닫힘 — 성공으로 보지 않는다, QA RK-OPS-08).
    rc None = 장비 명령의 출력이 아님(구역 묶음 등) — 종료 코드 검사를 하지 않는다"""
    rc = None


class CmdError(RuntimeError):
    """장비가 명령에 오류로 답했다(종료 코드가 0이 아님 · NSX CLI '% …' 오류 줄). 해석하지 않고 '읽지 못함(이유)'으로 올린다.
    QA FO-01: 예전에는 오류 문장을 정상 출력으로 돌려줘 텍스트 해석기가 '0행 = 정상'으로 판정했다"""


def cli_err(o):
    """NSX CLI 출력의 오류 줄('% Invalid value …', '% Command not found …'). 없으면 ''.
    출력 전체에서 '% ' 다음 대문자로 시작하는 줄을 찾는다(QA RK-OPS-07: 예전에는 앞 200자만 보고, '%'로 시작하는 정상 출력도 오류로 봤다).
    숫자 · 주소로 끝나는 줄도 오류로 둔다(QA OPS8-N1: '% Unable to connect to 10.0.0.1' · '% Timeout 30' 을 값으로 읽으면 확인하지 못한 것을 정상으로 보인다).
    '% Busy' 같은 값은 esxtop CSV의 열 이름에만 있고 esxtop은 이 검사를 거치지 않는다(호스트 root 셸: 종료 코드로 판정).
    NSX Manager 경유(ccli)는 이보다 넓다: 앞 200자 안에 '% '로 시작하는 줄이 있으면 모두 오류로 본다"""
    m = re.search(r'^% [A-Z].*$', o or '', re.M)
    return m.group(0).strip()[:200] if m else ''


# ── 여러 명령을 이은 조회(구역 표식) — QA RK-OPS-03 · 05: ';'로 이은 명령은 마지막 종료 코드만 남아, 앞 구역이 실패해도 그 구역 값이 0으로 해석됐다
SEC_RE = re.compile(r'^@@(\w+)\n(.*?)^@@rc=(\d+)\n', re.M | re.S)


def sec_cmd(parts):
    """[(이름, 명령)] → 한 번에 보낼 셸 명령(명령 안에서 exit를 쓰려면 ( … ) 안에서 — 구역은 { } 묶음이라 셸 전체가 끝난다). 구역마다 'echo @@이름; { 명령; } 2>&1; echo @@rc=$?' — 표준 오류도 그 구역에 담고 종료 코드를 따로 남긴다.
    이름은 영문 · 숫자 · _ 만. 명령 안의 파이프는 마지막 명령의 코드다(ash에 pipefail이 없다): 실패를 봐야 하는 명령은 따로 구역을 만든다"""
    for n, _ in parts:
        if not re.match(r'\w+$', n): raise ValueError('section name %r' % n)
    return ' '.join("echo @@%s; { %s\n} 2>&1; r=$?; echo; echo @@rc=$r;" % (n, c.rstrip().rstrip(';').strip() or ':') for n, c in parts)      # 줄바꿈 하나를 더 찍는다: 마지막 줄에 줄바꿈이 없어도 표식이 줄 맨 앞에 온다(sec_read가 하나를 뗀다)


class Sections(dict):
    """sec_read 결과: {이름: 출력} — 읽은 구역만. bad: {이름: 이유} — 표식이 없거나(출력이 잘림 · 명령이 돌지 않음) 종료 코드가 ok 밖인 구역"""
    def __init__(self): super().__init__(); self.bad = {}

    def legacy(self, mark='@'):
        """옛 해석기용 텍스트: 읽은 구역만 '<mark>이름\n출력' 으로 잇는다. 실패한 구역은 빠진다(해석기가 0으로 채우지 못하게). .bad를 그대로 단다"""
        o = Out(''.join('%s%s\n%s' % (mark, n, v if v.endswith('\n') or not v else v + '\n') for n, v in self.items())); o.bad = dict(self.bad); return o


def sec_read(out, parts, ok=(0,)):
    """sec_cmd 출력 → Sections. parts: sec_cmd에 넘긴 목록(빠진 구역을 알아내려고), 이름마다 다른 ok는 {이름: (코드…)}로 줄 수 있다"""
    S = Sections(); seen = {}
    for m in SEC_RE.finditer(out or ''): seen[m.group(1)] = (m.group(2)[:-1], int(m.group(3)))
    for n, _ in parts:
        good = ok.get(n, (0,)) if isinstance(ok, dict) else ok
        if n not in seen: S.bad[n] = 'No output for this part (the command output ended early or did not run)'
        elif seen[n][1] not in good: S.bad[n] = 'Exit status %d: %s' % (seen[n][1], (seen[n][0].strip().splitlines() or [''])[-1][:200])
        else: S[n] = seen[n][0]
    return S


ANY = tuple(range(256))      # 종료 코드를 보지 않는 구역(없어도 되는 선택 정보: 2>/dev/null로 이미 조용히 둔 명령)


def legacy_parts(cmd, mark='@'):
    """옛 구역 명령 'echo @a; 명령; echo @b; 명령2' → [('a', '명령'), ('b', '명령2')]. 이미 쓰는 명령 문자열을 그대로 두고 run_legacy로 보낼 수 있게"""
    out = []
    for z in re.split(r'(?:^|;)\s*echo %s(?=\w)' % re.escape(mark), cmd)[1:]:
        n, _, c = z.partition(';'); out.append((n.strip(), c.strip()))
    return out


def run_legacy(ssh, cmd, ok=(0,), mark='@', **kw):
    """옛 구역 명령을 구역마다 종료 코드를 보며 실행하고, 옛 해석기가 읽는 '@이름' 텍스트로 돌려준다(읽은 구역만, .bad에 못 읽은 구역 · 이유)"""
    return run_sections(ssh, legacy_parts(cmd, mark), ok, **kw).legacy(mark)


def run_sections(ssh, parts, ok=(0,), **kw):
    """구역 명령을 보내고 Sections를 돌려준다. 전체 종료 코드는 보지 않는다(구역마다 본다). 모든 구역이 실패하면 CmdError — 하나라도 읽었으면 호출한 쪽이 .bad를 '확인하지 못함'으로 보인다"""
    S = sec_read(ssh.run(sec_cmd(parts), ok=None, **kw), parts, ok)
    if parts and not S: raise CmdError('No part of the command could be read on %s: %s' % (getattr(ssh, 'host', '?'), '; '.join('%s: %s' % z for z in list(S.bad.items())[:4])))
    return S


SSH_CONNECT_S, SSH_QUICK_S = 8, 3      # SSH TCP 연결 시간 초과: 보통 · 빠른 확인(지난 동기화에서 닿지 않았거나 NSX가 Down으로 보고한 Edge)
HOSTDOWN, HOSTDOWN_S = {}, 15      # MSYNC-N1: 주소 → (이때까지, 이유). 연결이 닿지 않은 주소에 같은 시간 동안 다른 연결도 바로 실패한다(SSH 객체의 bad_until 과 같은 15초)


class SSH:
    """장비 하나에 연결 하나를 유지하고 채널만 새로 연다."""
    def __init__(self, store, host, user, pw):
        self.store, self.host, self.user, self.pw = store, host, user, pw
        self.sh, self.prompt, self.shlock = None, None, threading.RLock()
        self.t, self.lock, self.bad_until, self.err = None, threading.Lock(), 0, ''; self.why = ('', '', '')      # why: (계정, 장비, 실패 이유) — 화면 번역이 문장 패턴으로 맞도록 따로 둔다
        self.last, self.busy = time.time(), 0; self.kind = ''; self.force = False      # force: 사용자가 화면에서 직접 입력한 암호(최근 거부 기록이 있어도 한 번 시도)
        self.slots = threading.BoundedSemaphore(2)      # Edge는 동시 채널이 많으면 거절한다
        self.ctimeout = SSH_CONNECT_S      # TCP 연결 시간 초과(초). 동기화가 닿지 않을 것으로 보이는 Edge에는 짧게 쓴다(MSYNC-N1)

    def transport(self):
        with self.lock, AUTH[self.host]:
            if self.t and self.t.is_active():
                return self.t
            if time.time() < self.bad_until:          # 인증 실패 반복으로 장비 계정이 잠기지 않게
                raise RuntimeError('Waiting to retry SSH: %s@%s %s' % self.why)
            # 같은 장비 · 같은 암호가 최근(REJECT_S) 거부되었으면 어느 기능에서든 다시 시도하지 않는다. 여러 기능이 동시에 새 연결을 만들어도
            # 실패가 한 번만 쌓인다(ESX · Edge · NSX 계정 잠금은 5회 / 15분, 기본값)
            if not self.force and rejected(self.kind or 'ssh', self.host, self.user, self.pw):
                raise RuntimeError('SSH failed: %s@%s: this password was rejected by the device less than %d minutes ago, so it is not retried automatically (account lockout protection). Log in again' % (self.user, self.host, REJECT_S // 60))
            dn = HOSTDOWN.get(self.host)
            if dn and time.time() < dn[0]:      # MSYNC-N1: 같은 주소에 다른 연결(NSX Manager 경유 CLI 세션 여러 개 등)이 방금 닿지 못했다 — 자리마다 연결 시간 초과를 차례로 기다리지 않는다
                self.why = (self.user, self.host, dn[1]); self.err = '%s@%s %s' % self.why
                raise RuntimeError('SSH failed: %s@%s %s' % self.why)
            t = None
            try:
                import socket
                t = paramiko.Transport(socket.create_connection((self.host, 22), self.ctimeout))
                t.start_client(timeout=12)
                self.store.check_hostkey(self.host, 'SHA256:' + base64.b64encode(hashlib.sha256(t.get_remote_server_key().asbytes()).digest()).decode())
                try:
                    t.auth_password(self.user, self.pw, fallback=False)
                except paramiko.BadAuthenticationType:
                    t.auth_interactive(self.user, lambda a, b, p: [self.pw] * len(p))
                t.set_keepalive(20); self.t = t
                return t
            except Exception as e:
                if t: t.close()
                self.why = (self.user, self.host, neterr.why(e)); self.err = '%s@%s %s' % self.why
                self.bad_until = time.time() + (300 if isinstance(e, paramiko.AuthenticationException) else 15)
                if isinstance(e, (OSError, EOFError, paramiko.SSHException)) and not isinstance(e, paramiko.AuthenticationException): HOSTDOWN[self.host] = (time.time() + HOSTDOWN_S, self.why[2])      # 닿지 못함(시간 초과 · 거부 · 협상 실패)만. 암호 거부는 reject 가 따로 막는다
                if isinstance(e, paramiko.AuthenticationException): reject(self.store, self.kind or 'ssh', self.host, self.user, self.pw)      # 모든 종류(Edge · ESX · vCenter root · NSX Manager CLI)
                raise RuntimeError('SSH failed: %s@%s %s' % self.why)

    def channel(self):
        for n in range(8):
            try: return self.transport().open_session(timeout=10)
            except paramiko.ChannelException:
                if n == 7: raise RuntimeError('%s does not open more SSH channels' % self.host)
                time.sleep(.3 * (n + 1))

    def busy_msg(self, what):
        return 'Device busy: %s is still running %s (waited %d s). Try again shortly' % (self.host, what, DEV_WAIT)

    def run(self, cmd, timeout=40, ok=(0,)):
        """명령 하나. 출력(Out: str + rc)을 돌려준다. ok: 정상으로 받을 종료 코드(root 셸 — ESX · Edge root). 그 밖의 코드면 CmdError.
        ok=None: 종료 코드를 보지 않는다 — 0이 아닌 코드가 정상인 명령(grep 이 찾지 못함 · vmkping 손실 · 사용자가 입력한 명령 · 여러 명령을 이은 것)만.
        Edge CLI(admin)를 exec로 부른 경우 NSX CLI 오류 줄('% …')도 CmdError(QA FO-01)"""
        hit('ssh'); self.busy += 1; c0 = cmd; cmd = bounded(self.kind, cmd, int(timeout) + 5)
        if TOUCH: TOUCH(self.host, self.kind)
        try:      # 장비 자리(2개) → 전체 자리 순서. 거꾸로 잡으면 한 장비를 기다리는 동안 전체 자리를 막는다
            with held(self.slots, DEV_WAIT, self.busy_msg('other commands')), SSH_RATE(self.host), gate(self.host), call(self.host, {'host': 'SSH (ESX)', 'edgeroot': 'SSH (Edge root)'}.get(self.kind, 'CLI'), c0): o = self._run(cmd, timeout)
        finally: self.busy -= 1; self.last = time.time()
        return self.checked(o, c0, ok)

    def checked(self, o, cmd, ok=(0,)):
        """출력을 해석하기 전에 '읽기 성공'을 먼저 본다(QA FO-01): root 셸은 종료 코드, NSX CLI는 '% …' 오류 줄"""
        if self.kind in ('edge', 'edge2'):
            e = cli_err(o)
            if e: raise CmdError('CLI error on %s: %s. Command: %s' % (self.host, e, rawcmd('CLI', cmd)))
        elif self.kind in ('host', 'edgeroot') and ok is not None and getattr(o, 'rc', None) is not None and o.rc not in tuple(ok):      # QA RK-OPS-08: rc -1(종료 코드 없음)도 성공이 아니다 — 오류 문장이 정상 출력으로 해석되던 구멍
            last = next((l.strip() for l in reversed(str(o).splitlines()) if l.strip()), '')[:200]
            how = rawcmd({'host': 'SSH (ESX)', 'edgeroot': 'SSH (Edge root)'}[self.kind], cmd)
            if o.rc == -1: raise CmdError('No exit status from %s (the command was ended by a signal or the connection closed): %s. Output: %s' % (self.host, how, last or '(none)'))
            raise CmdError('Exit status %d on %s: %s. Output: %s' % (o.rc, self.host, how, last or '(none)'))
        return o

    CH_WAIT = 20      # 채널 요청(pty · shell · exec)의 답을 기다리는 한도. paramiko는 이 답을 시간 제한 없이 기다린다

    def req(self, ch, f, *a):
        """채널 요청 하나를 시간 한도 안에서. 반쯤 끊긴 연결(keepalive가 아직 못 알아챈)에서 무한히 멈추지 않게, 한도가 지나면 채널을 닫아 깨운다"""
        w = threading.Timer(self.CH_WAIT, ch.close); w.daemon = True; w.start()
        try: return f(*a)
        except Exception as e:
            if not w.is_alive(): raise TimeoutError('%s did not answer the SSH channel request within %d s' % (self.host, self.CH_WAIT)) from e
            raise
        finally: w.cancel()

    def _run(self, cmd, timeout):
        ch = self.channel()
        try:
            ch.settimeout(timeout); ch.set_combine_stderr(True); self.req(ch, ch.exec_command, cmd); out = bytearray(); end = time.time() + timeout      # bytearray: bytes += 는 출력이 클수록 제곱으로 느려진다(32 MB에 1.2 s)
            while True:
                d = ch.recv(65536)
                if not d: break
                out += d
                if len(out) > 32 << 20 or time.time() > end: raise RuntimeError('Command output too large or timed out')
            o = Out(out.decode(errors='replace'))
            try: o.rc = ch.exit_status if ch.status_event.wait(5) else -1      # 출력이 끝난(EOF) 뒤 종료 코드를 5초까지 기다린다(채널이 닫히면 paramiko가 바로 깨운다 — 5초는 EOF 뒤 닫힘도 종료 코드도 없을 때만). 오지 않으면 -1 → checked가 오류로 올린다
            except Exception: o.rc = -1
            return o
        finally:
            ch.close()

    def cli(self, cmd, timeout=60):
        """NSX CLI 세션 하나를 열어 두고 명령만 이어 보낸다. 명령마다 새로 띄우면 Edge 서비스 코어를 많이 쓴다(실측)."""
        hit('ssh'); self.busy += 1      # NSX CLI(admin)는 셸 명령을 받지 않아 장비에 남길 것이 없다: 닿은 장비(TOUCH)로 적지 않는다(QA OPS-03)
        try:      # 이 장비의 CLI 세션 → 전체 자리 순서(run과 같은 이유)
            with held(self.shlock, DEV_WAIT, self.busy_msg('another CLI command')), SSH_RATE(self.host), gate(self.host), call(self.host, 'CLI', cmd): o = self._cli(cmd, timeout)
        finally: self.busy -= 1; self.last = time.time()
        # Edge CLI 직접 연결도 NSX Manager 경유(ccli)처럼 '% …' 오류 줄을 오류로 올린다(QA FO-01). NSX Manager CLI(mgr)는 ccli가 자기 문구로 본다
        return self.checked(o, cmd) if self.kind in ('edge', 'edge2') else o

    def _cli(self, cmd, timeout):
        with self.shlock:
            for n in (0, 1):
                try:
                    if not self.sh or self.sh.closed or not self.t or not self.t.is_active():
                        self.sh = self.channel(); self.sh.settimeout(self.CH_WAIT); self.req(self.sh, self.sh.get_pty, 'vt100', 1000, 20000); self.req(self.sh, self.sh.invoke_shell); self.prompt = None; o = self._read(25); self.prompt = o.rstrip('\n').split('\n')[-1].strip()
                        if not re.match(r'^[\w.-]+[>#]$', self.prompt): raise RuntimeError('%s: not an NSX CLI prompt' % self.host)
                    self.sh.send(cmd + '\n'); o = self._read(timeout)
                    return o.split('\n', 1)[-1].rsplit(self.prompt, 1)[0]
                except Exception as e:
                    if self.sh: self.sh.close()
                    self.sh = None
                    if isinstance(e, OutputTooLarge): raise RuntimeError('%s: The output was larger than 64 MB, so reading stopped and nothing is shown: %s' % (self.host, rawcmd('CLI', cmd)))
                    if n or isinstance(e, TimeoutError) or 'SSH' in str(e): raise RuntimeError('%s: Response timed out after %d seconds: %s' % (self.host, timeout, rawcmd('CLI', cmd)) if isinstance(e, TimeoutError) or not str(e) else '%s: %s' % (self.host, e))

    def _read(self, timeout):
        b, end = bytearray(), time.time() + timeout; self.sh.settimeout(5)      # bytearray: 큰 출력(64 MB까지)에서 bytes += 의 제곱 비용을 없앤다
        while True:
            try: d = self.sh.recv(1 << 17)
            except TimeoutError: d = None
            if d == b'': raise RuntimeError('Connection lost')
            if d:
                b += d; tail = re.sub(r'\x1b\[[0-9;?]*[a-zA-Z]|\r', '', b[-400:].decode(errors='replace')).split('\n')[-1].strip()
                if tail == self.prompt if self.prompt else re.match(r'^[\w.-]+[>#]$', tail): break
            if len(b) > 64 << 20: raise OutputTooLarge('Response larger than 64 MB')
            if time.time() > end: raise TimeoutError('Response timed out')
        return re.sub(r'\x1b\[[0-9;?]*[a-zA-Z]|\r', '', b.decode(errors='replace'))

    def close(self):
        if self.sh:
            try: self.sh.close()
            except Exception: pass
            self.sh = None
        if self.t: self.t.close(); self.t = None

    def idle(self, s): return bool(self.t) and not self.busy and time.time() - self.last > s


VS_CUR = re.compile(r'\(Cur, Max, Total, Rate\)\s*:\s*\((\d+), (\d+), (\d+), (\d+)\)')      # 세션 (현재, 최대, 누적, 초당)


def vs_blocks(t):
    """get load-balancer <lb> virtual-servers stats → [(가상 서버 이름, 그 블록 글)]. 실시간 값(sample)과 LB 구조 탭이 함께 쓴다"""
    out = []
    for b in str(t or '').split('Virtual Server\n')[1:]:
        n = re.search(r'Display-Name\s*:\s*(.*\S)', b); out.append((n.group(1) if n else '?', b))
    return out


def vs_cur(t):
    """가상 서버 이름 → 현재 세션 수(Cur). 블록에 세션 줄이 없으면 넣지 않는다(0으로 만들지 않는다)"""
    return {n: int(m.group(1)) for n, b in vs_blocks(t) for m in [VS_CUR.search(b)] if m}


class OutputTooLarge(TimeoutError):
    """CLI 출력이 읽기 상한(64 MB)을 넘었다: 시간 초과와 구별해 알린다"""


def js(t):
    i = min([x for x in (t.find('['), t.find('{')) if x >= 0] or [-1])
    if i < 0: raise RuntimeError('Not JSON output: ' + t.strip()[:160])
    r = json.JSONDecoder().raw_decode(t[i:])[0]
    return r[k] if isinstance(r, dict) and len(r) == 1 and UUID.match(k := next(iter(r))) else r      # NSX Manager 경유 CLI는 노드 UUID로 한 번 감싼다


def num(v):
    m = re.match(r'\s*(-?[0-9.]+)', str(v)); return float(m.group(1)) if m else 0.0


def svc_why(e):
    """Edge root 접속 실패를 화면 문구 종류로: rejected · timeout · unreachable · error"""
    m = str(e) or type(e).__name__; l = m.lower()
    if 'login required' in l and 'rejected' not in l: return 'login', m
    if isinstance(e, paramiko.AuthenticationException) or 'authentication' in l or 'rejected' in l: return 'rejected', m
    if isinstance(e, (socket.timeout, TimeoutError)) or 'timed out' in l or 'timeout' in l: return 'timeout', m
    if isinstance(e, (OSError, paramiko.SSHException)) or 'unreachable' in l or 'refused' in l or 'no route' in l: return 'unreachable', m
    return 'error', m


class Ctr(dict):
    """누적 카운터 {이름: 값} + 카운터마다 실제로 읽은 시각(at). 초당 값은 같은 카운터를 읽은 두 시각의 차이로 나눈다.
    표본 전체가 끝난 시각으로 나누면, 한 표본 안에서 명령 순서 · 대기(다른 명령 · NSX Manager 경유)에 따라 카운터를 읽은 때가 몇 초씩 달라져
    값이 들쭉날쭉하고, 앞 표본이 늦게 끝난 바로 다음 표본에서 실제보다 수십 배 큰 순간 값이 생긴다(2026-12-05 실측)"""
    def __init__(self, *a, **k): super().__init__(*a, **k); self.at = {}


def nsx_why(r):
    """NSX 오류 응답의 이유(related_errors 우선). 400 · 404 · 409 · 5xx만 — 예: Traceflow 'realized with error IP Header source and destination address are identical'"""
    if r.status_code in (401, 403) or r.status_code < 400: return ''
    try: j = r.json()
    except ValueError: return ''
    m = next((x.get('error_message') for x in j.get('related_errors') or [] if x.get('error_message')), '') or j.get('error_message') or ''
    return (' — ' + ' '.join(str(m).split())[:300]) if m else ''


def close_pools(sess):
    """requests 묶음의 연결을 실제로 닫는다. urllib3 2.x의 PoolManager.clear()와 Session.close()는 연결 풀을 목록에서 빼기만 하고 닫지 않는다
    (가비지 수집 때 닫힘) — 응답 · 예외가 풀을 붙잡고 있으면 장비가 끊은 연결이 CLOSE_WAIT로 남는다(QA OPS-N5)"""
    for a in list(getattr(sess, 'adapters', {}).values()):
        pm = getattr(a, 'poolmanager', None)
        if pm is None: continue
        try:
            for k in list(pm.pools.keys()):
                p = pm.pools.get(k)
                if p is not None: p.close()
            pm.clear()
        except Exception: pass


class OneShot(requests.Session):
    """요청이 끝나면 연결을 닫는 HTTP 묶음(QA OPS-N5). 'Connection: close'를 보내도 장비가 응답에 그 머리글을 붙이지 않으면 urllib3가 연결을
    묶음에 돌려 두고, 장비가 쉬는 연결을 끊으면 이쪽은 CLOSE_WAIT로 남는다(스레드 풀의 스레드는 오래 살아 묶음도 닫히지 않는다).
    stream=True 응답은 호출한 쪽이 닫을 때(with · close) 연결이 닫힌다"""
    def __init__(self):
        super().__init__(); self.headers['Connection'] = 'close'
    def drop(self): close_pools(self)      # 이 묶음의 쉬는 연결을 닫는다(스레드마다 묶음 하나 — 다른 요청과 겹치지 않는다)

    def send(self, request, **kw):
        try: r = super().send(request, **kw)
        except BaseException: self.drop(); raise      # 실패한 요청(시간 초과 · 연결 끊김)이 남긴 연결도 닫는다
        if not kw.get('stream'): r.close(); self.drop()      # 본문은 이미 읽었다(r.content): 연결을 묶음에 돌려 놓고 바로 닫는다
        else: r.__class__ = _OneShotResp; r._one = weakref.ref(self)      # 호출한 쪽이 닫을 때 묶음도 비운다(순환 참조 없이)
        return r


class _OneShotResp(requests.Response):
    def close(self):
        super().close(); s = getattr(self, '_one', lambda: None)()
        if s: s.drop()


class NSX:
    """NSX Manager API. 세션 인증(POST /api/session/create)으로 로그인 한 번에 세션 하나를 같이 쓰고, 쓰지 않으면 끝낸다(/api/session/destroy).
    기본 인증(요청마다 계정)은 NSX가 요청마다 새 세션(JSESSIONID)을 만든다(4.2.3 실측: 같은 연결에서 3번 보내도 3개) — 세션이 쌓이지 않게 세션 인증을 쓴다.
    세션 인증이 안 되는 경우(엔드포인트 없음 · 세션이 다른 노드로 가서 바로 거부)에만 기본 인증으로 돌아간다.
    로그인 시도는 한 번에 하나: 암호가 틀려도 실패가 한 번만 쌓이고(NSX API 잠금 기본값 5회 / 15분) 그 암호는 15분 동안 다시 쓰지 않는다.
    모든 호출은 NSX_RATE(어플라이언스 전체 초당 20건 · 동시 8건) 안에서 나간다."""
    def __init__(self, c):
        self.b, self.auth, self.verify = 'https://' + c['manager'], (c['nsx_user'], c['nsx_pw']), bool(c.get('verify'))
        self.s = threading.local(); self.pools = weakref.WeakSet(); self.bad = 0; self.fp = c.get('fp'); self.store = None      # pools: 스레드마다 만든 HTTP 묶음(drop_pools가 닫는다)
        self.sid, self.slock, self.basic, self.last, self.inflight = None, threading.Lock(), False, 0, 0; self.ilk = threading.Lock()      # ilk: inflight · drop_pools(QA OPS-N5)
        self.basic_since, self.basic_next, self.basic_why = 0, 0, ''      # 기본 인증으로 처음 바꾼 시각(화면 · 감사) · 세션 인증을 다시 시도할 시각 · 이유(QA OPS18-a: 둘을 나눈다)
        self.blk, self.bok = threading.Lock(), False      # 기본 인증으로 돌아간 경우: 한 번 성공하기 전에는 요청을 하나씩(틀린 암호가 동시에 여러 번 닿지 않게)      # sid: 세션 헤더(Cookie · X-XSRF-TOKEN)

    @property
    def host(self): return self.b[8:]

    def _v(self):
        """검증 켬: 시스템 저장소 + 신뢰할 CA 인증서(관리 › 인증서). 저장한 지문(Pin) 확인은 그대로"""
        if not self.verify: return False
        from vsphere import _verify; return _verify()

    def session(self):
        """이 스레드의 HTTP 연결 묶음(인증 정보 없음 · 쿠키 저장 안 함 — 인증은 send가 헤더로 붙인다)"""
        if not hasattr(self.s, 's'):
            import http.cookiejar
            s = OneShot(); s.verify = self._v(); s.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
            if self.fp: s.mount('https://', Pin(self.fp))
            self.s.s = s; self.pools.add(s)
        return self.s.s

    def drop_pools(self):
        """모든 스레드의 HTTP 연결 묶음을 닫는다(쓰는 중이 아닐 때만). 장비 스레드 풀의 스레드는 오래 살아 있어, 묶음 안에 남은 연결을 장비가 끊으면
        이쪽은 CLOSE_WAIT로 남는다(QA OPS-N5). 닫은 묶음은 다음 요청 때 새 연결을 연다"""
        with self.ilk:      # 요청 수를 세는 잠금 안에서 확인하고 닫는다: 그 사이에 새 요청이 시작하지 못한다(send는 시작할 때 이 잠금으로 수를 올린다).
            if self.inflight: return 0      # 참고: close_pools는 풀에 돌아와 쉬는 연결만 닫는다 — 읽는 중인 stream 응답의 연결은 풀 밖이라 닫히지 않는다
            n = 0
            for s in list(self.pools):
                try: close_pools(s); n += 1
                except Exception: pass
            return n

    def _fail(self, code, p):
        self.bad = time.time() + 300; reject(self.store, 'nsxapi', self.host, *self.auth)
        raise RuntimeError('NSX API %s %s: incorrect username or password, or the account is locked. Not retried for 5 minutes so that the account is not locked' % (code, p.split('?')[0]))

    def login(self):
        """세션 헤더. 없으면 한 번만(다른 스레드는 기다렸다가 같은 세션을 쓴다) 만든다"""
        with self.slock:
            if self.basic and time.time() >= self.basic_next: self.basic = False; self.bok = False      # 세션 인증을 다시 시도한다(세션 복제 지연 · 일시 오류였을 수 있다)
            if self.sid or self.basic: return self.sid
            if time.time() < self.bad: raise RuntimeError('Waiting to retry after NSX authentication failure')
            if rejected('nsxapi', self.host, *self.auth): raise RuntimeError('NSX API: this password was rejected less than %d minutes ago, so it is not retried automatically (account lockout protection)' % (REJECT_S // 60))
            hit('api')
            with NSX_RATE(self.host), call(self.host, 'NSX API', 'POST /api/session/create'):
                to = late_to(25)
                try: r = self.session().post(self.b + '/api/session/create', data={'j_username': self.auth[0], 'j_password': self.auth[1]}, timeout=to)
                except requests.Timeout as e:
                    if to < 25: raise late() from e      # QA UX10-N1
                    raise
            if r.status_code in (401, 403): self._fail(r.status_code, '/api/session/create')
            if r.status_code in LIMIT_CODES:      # 요청 한도: 기본 인증으로 바꾸지 않고 그 Manager로 가는 요청을 멈춘다
                NSX_RATE.limit(self.host, r.status_code, r.headers.get('Retry-After')); raise NSX_RATE.limited(self.host)
            ck, x = r.cookies.get('JSESSIONID'), r.headers.get('X-XSRF-TOKEN')
            if r.status_code != 200 or not ck or not x: self.to_basic('POST /api/session/create returned HTTP %d%s' % (r.status_code, '' if r.status_code != 200 else ' without a session cookie')); return None      # 세션 인증을 쓸 수 없는 Manager: 기본 인증으로
            self.sid = {'Cookie': 'JSESSIONID=' + ck, 'X-XSRF-TOKEN': x}; self.s.made = self.sid      # made: 이 스레드가 방금 만든 세션(첫 요청 결과로 판단 — QA OPS18-N1 · N2)
            return self.sid

    def to_basic(self, why):
        """세션 인증 대신 기본 인증으로(BASIC_TTL 동안). 감사에 남기고 동기화 결과에 알린다(auth_note)"""
        now = time.time(); new = not self.basic_since; self.basic, self.basic_next, self.basic_why = True, now + BASIC_TTL, why      # basic_since는 세션 인증이 다시 될 때만 0: 다시 시도가 실패해도 처음 시각을 지키고 감사를 또 남기지 않는다
        if new: self.basic_since = now
        if new: self.note('nsx.basic_auth', why)

    def note(self, what, why):
        try: self.store and self.store.audit('system', what, manager=self.host, why=why[:200])
        except Exception: pass

    def auth_note(self):
        """기본 인증 중이면 화면 · 동기화 결과에 보일 한 줄, 아니면 ''"""
        if not self.basic: return ''
        return 'NSX API %s uses basic authentication since %s (%s). NSX creates a session for each request, so Lynceus sends at most 2 requests per second and tries session authentication again every %d minutes' % (self.host, time.strftime('%H:%M', time.localtime(self.basic_since)), self.basic_why, BASIC_TTL // 60)

    def logout(self):
        """세션을 끝낸다(쓰는 중이면 그대로 둔다). NSX의 세션 수가 늘지 않게 쓰지 않으면 바로 끝낸다"""
        with self.slock:
            h, self.sid = self.sid, None
        self.destroy(h); self.drop_pools()

    def destroy(self, h):
        """세션 하나를 끝낸다(실패는 무시). 바로 거부된 새 세션도 다른 노드에는 살아 있을 수 있다 — 버리기만 하면 NSX 세션 표에 쌓인다(QA OPS18-b)"""
        if not h: return
        if NSX_RATE.paused(self.host)[0] > 0: return      # QA: 요청 한도로 멈춘 동안에는 보내지 않는다(세션은 NSX에서 스스로 만료된다)
        try:
            hit('api')
            with call(self.host, 'NSX API', 'POST /api/session/destroy'): self.session().post(self.b + '/api/session/destroy', headers=h, timeout=8)
        except Exception: pass

    def idle(self, sec): return bool(self.sid) and not self.inflight and time.time() - self.last > sec

    def send(self, m, p, sess=None, ok=(200, 201), **kw):
        """요청 하나(GET · PUT · DELETE 모두). 세션이 만료되었으면 한 번만 다시 로그인한다. 응답 객체를 돌려준다(상태 확인은 호출한 쪽)"""
        if time.time() < self.bad: raise RuntimeError('Waiting to retry after NSX authentication failure')
        s = sess or self.session(); hd = dict(kw.pop('headers', None) or {}); kw.setdefault('timeout', 25); slot = not kw.pop('long', False)      # long: 지원 번들처럼 오래 걸리는 요청은 동시 자리를 잡지 않는다
        cut = late_check(kw)      # QA UX7-N3: 화면 기한이 지났으면 보내지 않는다(로그인 포함). cut: timeout 을 기한에 맞춰 줄였다(UX10-N1)
        with self.ilk: self.inflight += 1
        try:
            n = k = 0      # n: 인증 다시 시도(최대 3번) · k: 요청 한도(429 · 503) 뒤 다시 보낸 수(최대 LIMIT_TRIES)
            while True:
                h = self.login(); hit('api')
                one = self.blk if not h and not self.bok else contextlib.nullcontext()
                with one:
                    if time.time() < self.bad: raise RuntimeError('Waiting to retry after NSX authentication failure')
                    try:
                        with NSX_RATE(self.host, slot), (BASIC_RATE(self.host, slot) if not h else contextlib.nullcontext()): r = s.request(m, self.b + p, headers=dict(hd, **(h or {})), auth=None if h else self.auth, **kw)
                    except requests.RequestException as e: raise (late_cut(e, cut) or neterr.again(e, 'Could not connect to %s (%s)' % (self.host, neterr.why(e)))) from e      # 같은 예외 종류, 이유만 고정 문구(화면 번역)
                    if r.status_code in LIMIT_CODES:      # 요청 한도: Retry-After(없으면 지수 + 지터)만큼 이 Manager로 가는 요청을 모두 멈추고 다시 보낸다
                        hdr = getattr(r, 'headers', None); ra = hdr.get('Retry-After') if hdr is not None and hasattr(hdr, 'get') else None
                        if ra is None and hasattr(getattr(r, 'rs', None), 'getheader'): ra = r.rs.getheader('Retry-After')      # 번들(http.client 응답)
                        NSX_RATE.limit(self.host, r.status_code, ra, k); r.close(); k += 1
                        if r.status_code == 503 and m.upper() not in SAFE: raise NSX_RATE.limited(self.host)      # QA RK-OPS-06: 503은 NSX가 이미 처리했을 수 있다 — 만드는 요청(POST · PUT · DELETE)은 다시 보내지 않는다(429는 처리하지 않았다는 뜻이라 다시 보낸다)
                        if k > LIMIT_TRIES: raise NSX_RATE.limited(self.host)
                        dl = getattr(DEADLINE, 't', 0)
                        if dl and time.time() + NSX_RATE.paused(self.host)[0] >= dl: raise NSX_RATE.limited(self.host)      # QA UX7-N7: 기한 뒤까지 기다렸다 다시 보내지 않는다
                        continue      # 다음 시도의 NSX_RATE가 멈춤이 끝날 때까지 기다린다
                    if not h and r.status_code not in (401, 403): self.bok = True
                    if not h and r.status_code in (401, 403):      # 기본 인증에서 거부: 암호 문제(403은 NSX가 틀린 계정에 돌려주는 코드다). 잠금 안에서 표시해 다음 요청이 보내지 않게
                        if r.status_code == 401 or 'credential' in r.text[:2000].lower(): r.close(); self._fail(r.status_code, p)
                        return r
                fresh = h is not None and getattr(self.s, 'made', None) is h; self.s.made = None if fresh else getattr(self.s, 'made', None)      # 이 스레드가 방금 만든 세션의 첫 요청인가
                if r.status_code not in (401, 403):
                    if fresh and self.basic_since:      # QA OPS18-N1: 세션으로 보낸 첫 요청이 통과해야 '세션 인증으로 돌아옴' — 로그인 성공만으로는 남기지 않는다(LB에서 10분마다 감사 2행 · 시각이 바뀌던 것)
                        with self.slock:
                            if self.basic_since: self.note('nsx.session_auth', 'Session authentication works again'); self.basic_since, self.basic_next, self.basic_why = 0, 0, ''
                    return r
                with self.slock:      # 세션이 만료되었거나 다른 노드로 갔다: 끝내고 새로 만든다
                    gone = self.sid is h
                    if gone: self.sid = None
                if gone: self.destroy(h)      # QA OPS18-b: 거부된 세션도 로그아웃한다(다른 스레드가 이미 바꿨으면 그쪽이 처리)
                if n >= 1 and fresh:      # QA OPS18-N2: 한 번 만료를 겪고 다시 만든 세션을, 이 스레드가 직접 만들었고 그 첫 요청에서 거부된 경우만 — 다른 스레드가 만든 세션의 평범한 만료는 다시 로그인한다
                    if r.status_code == 403: return r      # 새 세션에서도 403: 권한이 없는 경로
                    self.to_basic('A new session was rejected at once with HTTP %d (load balancer or session replication)' % r.status_code)      # 새 세션이 바로 거부되었다(부하 분산 등): 기본 인증으로
                r.close(); n += 1
                if n > 2: return r
        finally:
            with self.ilk: self.inflight -= 1
            self.last = time.time()

    def get(self, p, **kw):
        with call(self.host, 'NSX API', 'GET ' + p): r = self.send('GET', p, **kw)
        if r.status_code != 200: raise RuntimeError('NSX API %s %s%s' % (r.status_code, p.split('?')[0], nsx_why(r)))
        return r.json()

    def req(self, m, p, **kw):
        with call(self.host, 'NSX API', '%s %s' % (m, p)): r = self.send(m, p, **kw)
        if r.status_code not in (200, 201): raise RuntimeError('NSX API %s %s%s' % (r.status_code, p.split('?')[0], nsx_why(r)))      # SRCH9: 응답 본문 원문(r.text)은 넣지 않는다 — 이 문구는 Traceflow 오류 화면 · 정리 결과로 간다. NSX가 준 error_message만(get과 같게)

    ALL_PAGES = 2000      # 목록 하나의 페이지 상한(500 × 2,000 = 100만 개). 넘거나 같은 cursor가 되풀이되면 멈추고 오류로 알린다(무한 반복 방지)

    def all(self, p):
        """cursor로 끝까지 읽는다. NSX가 알려 준 전체 수(result_count)보다 적게 받으면 self.short에 남긴다(동기화 결과의 오류 목록에 보인다)"""
        out, cur, seen, rc = [], '', set(), None
        for _ in range(self.ALL_PAGES):
            j = self.get(p + ('&' if '?' in p else '?') + 'page_size=500' + ('&cursor=' + urllib.parse.quote(cur, safe='') if cur else '')); out += j.get('results', []); cur = j.get('cursor', '')
            if rc is None and isinstance(j.get('result_count'), int): rc = j['result_count']
            if not cur or cur in seen: break
            seen.add(cur)
        else: raise RuntimeError('NSX API %s: more than %d pages; stopped reading' % (p.split('?')[0], self.ALL_PAGES))
        if cur: raise RuntimeError('NSX API %s: the same page cursor came back twice; stopped reading at %d objects' % (p.split('?')[0], len(out)))
        if rc and len(out) < rc:
            if not isinstance(getattr(self, 'short', None), dict): self.short = {}
            self.short[p] = (len(out), rc)
        return out


def _devapi_reap(sec, force=False):
    """Device API(devapi)가 연 vCenter REST 세션도 같은 규칙으로 끝낸다(모듈을 불러온 경우에만)"""
    import sys
    d = sys.modules.get('devapi')
    if d and hasattr(d, 'reap_all'):
        try: d.reap_all(sec, force)
        except Exception: pass


class Fabric:
    """대상 트리와 장비 연결."""
    def __init__(self, store, c, px=''):
        rload(store)      # 거부된 암호 기록(재시작 전 것 포함)
        self.store, self.c, self.nsx, self.px = store, c, NSX(c), px      # px: 두 번째 NSX부터 개체 ID 앞에 붙는 인스턴스 표시(예: n2~). 첫 NSX는 빈 값이라 기존 ID 그대로
        self.nsx.store = store; self.conns, self.lock, self.tree_, self.idx = {}, threading.Lock(), None, {}
        self.pool, self.tops, self.perf = cf.ThreadPoolExecutor(16), {}, {}; self.sstop = threading.Event()
        self.cache = __import__('os').path.join(store.root, 'tree-%s.json' % px.strip('~') if px else 'tree.json')
        self.snap, self.topo_, self.raw = {}, (0, None), None
        self.stat, self.via, self.vc, self.vcinv, self.svcst = {}, {}, {}, {}, {}
        self.centrals, self.cq = [], queue.LifoQueue()      # NSX Manager 경유 CLI 세션 묶음(CENTRAL_N개). 세션 하나에 모든 Edge 명령이 줄을 서지 않게. LIFO: 쓰던 세션을 먼저 다시 쓰고 나머지는 쉬다 닫힌다
        self._lifg, self._lifm = None, {}      # LIF uuid → 이름(index할 때 만든다)
        self.mem, self.ovc, self.hlocks, self.lazy = {}, (0, None), collections.defaultdict(threading.Lock), False      # mem: 화면에서 로그인한 암호. 암호화해 저장하고 30일 뒤 지운다(재시작해도 유지)
        try: self.mem = {tuple(k.split('|', 1)): tuple(v) for k, v in (store.get('devlogin') or {}).items() if v[2] > time.time()}
        except Exception: self.mem = {}
        self.vcs = {v['id']: VC(v) for v in c.get('vcenters') or [] if not v.get('off')}

    def ssh(self, kind, ip):
        with self.lock:
            o = self.conns.get((kind, ip))
            if o and rejected(kind, ip, o.user, o.pw): self.conns.pop((kind, ip)).close()      # 거부된 암호의 연결은 버리고 다음 순위 암호로
            if (kind, ip) not in self.conns:
                src, u, p, _ = self.cred(kind, ip)
                if not p: raise RuntimeError(('%s login required (%s): the saved password was rejected. Log in again' if src == 'rejected' else '%s login required (%s)') % ({'edge': 'Edge CLI', 'edge2': 'Edge CLI', 'edgeroot': 'Edge root', 'host': 'ESX root'}[kind], ip))
                self.conns[(kind, ip)] = SSH(self.store, ip, u, p); self.conns[(kind, ip)].kind = kind
            return self.conns[(kind, ip)]

    def cred(self, kind, ip):
        """이 장비에 쓸 계정과 암호, 그 출처. 우선순위: 화면에서 이 장비에 로그인(30일) → 장비별 암호 목록 → 화면에서 '모든 장비에 사용'으로 로그인(30일) → 공통 암호 → (Edge CLI) NSX 계정
        출처: screen · list · screen_all · common · nsx · none · rejected. 반환 (출처, 사용자, 암호, 화면 로그인 만료 시각)
        이 장비가 최근 거부한 암호(REJECT_S)는 건너뛰고 다음 순위를 쓴다. 쓸 수 있는 것이 모두 거부되었으면 'rejected'(암호 없음)"""
        k = _kn(kind); now = time.time(); eu = self.c.get('edge_user') or 'admin'; u = eu if k == 'edge' else 'root'; rej = False
        lim = now + keep_s(self.store)      # 보안 정책으로 보관 시간을 줄이면, 줄인 시간보다 오래 남은 화면 로그인은 쓰지 않는다
        def cands():
            m = self.mem.get((k, ip))
            if m and now < m[2] <= lim: yield 'screen', m[0], m[1], m[2]
            for l in (self.c.get('overrides') or '').splitlines():      # 종류 IP 암호 — 장비마다 암호가 다를 때
                w = l.split(None, 2)
                if len(w) == 3 and w[1] == ip and w[0] == k: yield 'list', u, w[2], 0; break
            m = self.mem.get((k, '*'))
            if m and now < m[2] <= lim: yield 'screen_all', m[0], m[1], m[2]
            p = self.c.get({'edge': 'edge_pw', 'edgeroot': 'edge_root_pw', 'host': 'host_pw'}[k]) or ''
            if p: yield 'common', u, p, 0
            if k == 'edge' and self.c.get('same_edge', True) and self.c.get('nsx_pw'): yield 'nsx', self.c['nsx_user'], self.c['nsx_pw'], 0      # 같은 암호면 NSX만 등록해도 Edge에 직접 접속한다
        for x in cands():
            if ip and rejected(k, ip, x[1], x[2]): rej = True; continue
            return x
        return ('rejected' if rej else 'none'), u, '', 0

    def host_mark(self, x):
        """호스트 하나의 로그인 상태 표시. 로그인할 암호가 있으면 필요할 때 읽고(lazy), 없으면 'ESX root 로그인 필요'.
        NSX 준비 여부와 관계없이 같은 규칙이다. 장비에 접속하지 않는다(로그인은 사용자가 그 호스트를 고른 때 한 번, 거부된 암호는 REJECT_S 동안 다시 보내지 않는다)"""
        if x.get('error') or not x.get('ip') or x.get('nonsx') and x.get('down'): return x
        if x.get('nossh') == 'Host not prepared for NSX': x.pop('nossh')      # 1.0.0.1까지의 저장 트리: 미준비 호스트는 로그인하지 않던 표시
        ok = self.can('host', x['ip'])
        if str(x.get('nossh', '')).startswith('ESX root login required') and ok: x.pop('nossh', None); x['lazy'] = True
        elif not x.get('nossh') and not ok: x['nossh'] = 'ESX root login required (%s)' % x['ip']; x['via'] = 'vc'; x.pop('lazy', None)
        elif not x.get('nossh') and x.get('nonsx') and x.get('via') != 'ssh': x['lazy'] = True; x['via'] = 'vc'
        return x

    def can(self, kind, ip):
        """이 장비에 로그인할 암호가 있는가: 저장한 것, 장비별 암호, 화면에서 로그인한 것(30일)"""
        return self.cred(kind, ip)[0] not in ('none', 'rejected')

    def own_cred(self, ip):
        """이 호스트만을 위한 로그인(화면에서 이 호스트에 로그인, 장비별 암호 목록)이 있는가"""
        return self.cred('host', ip)[0] in ('screen', 'list')

    def vclive(self, xs, wait=25):
        """Health Check: 고른 호스트의 vCenter 값(연결 · 메모리 · 물리 NIC)을 지금 다시 읽는다. vCenter마다 호출 한 번, 읽기 전용, 최대 wait초.
        반환 ({호스트 id: 값}, {vCenter id: 실패 이유})"""
        by, live, err = {}, {}, {}
        for x in xs:
            if x.get('mo') and x.get('vc') in self.vcs: by.setdefault(x['vc'], []).append(x)
        if not by: return live, err
        p = cf.ThreadPoolExecutor(len(by)); fs = {i: p.submit(self.vcs[i].hostlive, [x['mo'] for x in L]) for i, L in by.items()}; p.shutdown(wait=False)
        end = time.time() + wait
        for i, z in fs.items():
            try: r = z.result(timeout=max(.1, end - time.time()))
            except cf.TimeoutError: err[i] = 'no answer in %d seconds' % wait; continue
            except Exception as e: err[i] = str(e) or type(e).__name__; continue
            for x in by[i]:
                if x['mo'] in r: live[x['id']] = r[x['mo']]
                else: err.setdefault('host:' + x['id'], 'vCenter did not return this host')
        return live, err

    def relax(self):
        """화면에서 '모든 호스트에 사용'으로 로그인한 뒤: '로그인 필요'로 표시한 호스트를 필요할 때 다시 읽게 한다"""
        for x in (self.tree_ or {}).get('hosts', []):
            if str(x.get('nossh', '')).startswith('ESX root login required') and self.can('host', x.get('ip')): x.pop('nossh', None); x['lazy'] = True

    def esx(self, ip):
        src, _, p, _ = self.cred('host', ip)
        if not p: raise RuntimeError(('ESX root login required (%s): the saved password was rejected. Log in again' if src == 'rejected' else 'ESX root login required (%s)') % ip)      # 빈 암호로 장비에 로그인하지 않는다(실패 횟수만 쌓인다)
        n = SSH(self.store, ip, 'root', p); n.kind = 'host'; return n

    def fresh(self, kind, ip):
        a = self.ssh(kind, ip); n = SSH(self.store, a.host, a.user, a.pw); n.kind = kind; return n

    def need(self, ids):
        """이 대상들을 캡처하기 전에 로그인해야 하는 장비"""
        o = {}
        for i in ids:
            x = self.idx.get(str(i).split('#')[0])
            if not x: continue
            e = x['kind'] in ('lif', 'pport'); ip = x['edge'] if e else x.get('host'); k = 'edgeroot' if e else 'host'
            if not ip: continue
            try: self.ssh(k, ip)
            except RuntimeError: n = next((z['name'] for z in self.idx.values() if z['kind'] in ('edge', 'host') and z['ip'] == ip), ip); o[(k, ip)] = {'kind': k, 'ip': ip, 'name': n}
        return list(o.values())

    def save_mem(self):
        now = time.time()
        for k in [k for k, v in self.mem.items() if v[2] <= now]: self.mem.pop(k)      # 제자리에서 지운다: 여러 NSX 인스턴스가 같은 dict를 함께 쓴다
        cap = now + keep_s(self.store)
        for k in [k for k, v in self.mem.items() if v[2] > cap]: self.mem[k] = (self.mem[k][0], self.mem[k][1], cap)      # 보관 시간을 줄이면 이미 저장한 로그인도 줄인 시간 안에 지운다
        self.store.put('devlogin', {'%s|%s' % k: list(v) for k, v in self.mem.items()})

    def forget(self, kind=None, ip=None):
        """화면에서 로그인한 암호를 잊는다. kind · ip를 주면 그 한 건만(ip '*'는 '모든 장비에 사용')"""
        with self.lock:
            if kind:
                n = int(self.mem.pop((kind, ip), None) is not None); self.save_mem()
                for k in [k for k in self.conns if (ip == '*' or k[1] == ip) and k[0].replace('edge2', 'edge') == kind]: self.conns.pop(k).close()
            else:
                n = len(self.mem); self.mem.clear(); self.save_mem()
                for k in list(self.conns): self.conns.pop(k).close()
        self._relogin_mark()      # 잠금 밖에서(can()이 같은 잠금을 쓸 수 있다)
        return n

    def _relogin_mark(self):
        """암호를 잊은 뒤 바로 트리에 'ESX root 로그인 필요'를 표시한다(다시 시작할 때 하던 표시와 같다). 이전에는 다시 시작할 때까지 로그인된 것처럼 보였다"""
        for x in (getattr(self, 'tree_', None) or {}).get('hosts', []):
            if not x.get('nossh') and not x.get('error') and x.get('ip') and not self.can('host', x['ip']):      # NSX에 준비되지 않은 호스트도 같은 표시(로그인 버튼)
                x['nossh'] = 'ESX root login required (%s)' % x['ip']; x['via'] = 'vc'; x.pop('lazy', None)

    def unlock(self, kind, ip, user, pw, every=False):
        """화면에서 받은 암호로 로그인해 보고, 되면 30일 동안 암호화해 저장한다(어플라이언스를 다시 시작해도 유지).
        every: 같은 종류의 모든 장비에 쓰도록 (종류, '*')에도 저장한다. 장비별 암호 목록에 있는 장비는 목록 암호를 계속 쓴다"""
        if not ip: raise ValueError('Select a device')
        SSHT = SSH(self.store, ip, user, pw); SSHT.kind = kind; SSHT.force = True      # 거부되면 reject()가 기록 · 감사(device.login.rejected)하고 자동 재시도를 막는다
        SSHT.transport(); SSHT.close(); unreject(kind, ip)
        with self.lock:
            ks = keep_s(self.store); self.mem[(kind, ip)] = (user, pw, time.time() + ks)
            if every: self.mem[(kind, '*')] = (user, pw, time.time() + ks)
            self.save_mem()
            for k in [k for k in self.conns if (every or k[1] == ip) and k[0].replace('edge2', 'edge') == kind]: self.conns.pop(k).close()
        if kind == 'edge':
            self.via.pop(ip, None); x = next((x for x in self.idx.values() if x['kind'] == 'edge' and x['ip'] == ip), None)
            if x: x['via'], x['why'] = 'direct', ''
        if kind == 'host':
            x = next((x for x in self.idx.values() if x['kind'] == 'host' and x['ip'] == ip), None)
            if x: self.load_host(x)

    def load_host(self, x):
        """호스트 한 대의 vNIC, uplink, DFW 필터를 SSH로 읽어 목록에 합친다."""
        with self.hlocks[x['id']]:
            if x.get('via') == 'ssh': return x
            n = self._host({'name': x['name'], 'ip': x['ip'], 'node': x.get('node') or x['id'].split(':', 1)[1], 'children': []})
            old = {c['name']: c for c in x['children'] if c['kind'] == 'vm'}
            for c in n['children']:
                if c['kind'] == 'vm' and c['name'] in old: o = old.pop(c['name']); c.update({k: o[k] for k in ('id', 'vc', 'mo', 'on', 'ip', 'gh', 'ips', 'vcpu', 'ram') if k in o})
            x['children'] = n['children'] + list(old.values()); x['via'] = 'ssh'; x.pop('nossh', None); x.pop('lazy', None)
            def walk(y):
                if self.px and not y['id'].startswith(self.px): y['id'] = self.px + y['id']
                self.idx[y['id']] = y
                for z in y.get('children', []): walk(z)
            walk(x); self.lifs(); return x

    def pfx(self):
        """두 번째 NSX부터: 트리의 모든 개체 ID 앞에 인스턴스 표시를 붙인다(이미 붙은 것은 그대로)."""
        if not self.tree_: return
        self.tree_['px'] = self.px
        if not self.px: return
        def walk(x):
            if not str(x.get('id', '')).startswith(self.px): x['id'] = self.px + x['id']
            for y in x.get('children', []): walk(y)
        for x in self.tree_.get('mgr', []) + self.tree_.get('edges', []) + self.tree_.get('hosts', []): walk(x)

    def cli(self, ip, cmd, **k):
        if self.via.get(ip): return self.ccli(ip, cmd, **k)
        return self.ssh('edge', ip).cli(cmd, **k)

    def cli2(self, ip, cmd): return self.ccli(ip, cmd) if self.via.get(ip) else self.ssh('edge2', ip).cli(cmd)

    def ccli(self, ip, cmd, timeout=60):
        """NSX Manager 경유 CLI — Edge 암호 없이 NSX 계정으로 Edge 명령을 실행한다(명령 하나에 수 초)."""
        with self.lock:
            if not self.centrals:
                self.centrals = [SSH(self.store, self.c['manager'], self.c['nsx_user'], self.c['nsx_pw']) for _ in range(CENTRAL_N)]
                for s in self.centrals: s.kind = 'mgr'; self.cq.put(s)      # 거부되면 NSX Manager CLI 잠금(5회 / 15분)을 막도록 기록한다
        end = time.time() + 120; dead = getattr(self, 'cdead', None)
        if dead is not None and dead[0]: raise RuntimeError(dead[0])      # MSYNC-N1: 이번 동기화에서 NSX Manager CLI 에 닿지 못했다 — Edge마다 다시 기다리지 않는다
        while True:
            try: s = self.cq.get(timeout=DEV_WAIT)
            except queue.Empty: raise Busy('Device busy: all %d NSX Manager CLI sessions are in use (waited %d s). Try again shortly' % (len(self.centrals), DEV_WAIT))
            try: o = s.cli('on %s exec %s' % (self.via[ip], cmd), timeout=timeout)
            except Exception as e:
                if dead is not None and str(e).startswith(('SSH failed', 'Waiting to retry SSH')): dead[0] = str(e)
                raise
            finally: self.cq.put(s)
            if 'Please retry the command' not in o: break
            if time.time() > end: raise RuntimeError('NSX Manager did not prepare the remote CLI')
            time.sleep(3)
        if o.lstrip().startswith('%') or re.search(r'^% ', o[:200], re.M): raise RuntimeError('Command not supported through the NSX Manager CLI: ' + rawcmd('CLI', cmd))
        return o

    def route(self, ip, node, quick=False, central=True):
        """Edge마다 접속 방법을 고른다: 직접 CLI → NSX Manager 경유 CLI.
        quick: 연결 시간 초과를 짧게(지난 동기화에서 닿지 않았거나 NSX가 Down으로 보고한 Edge, MSYNC-N1).
        central=False: 직접 CLI가 안 되면 NSX Manager 경유를 시도하지 않고 오류(NSX Manager도 그 Edge와 연결이 끊겼다고 보고한 경우)"""
        self.via.pop(ip, None); s = None
        try:
            s = self.ssh('edge', ip)
            if quick: s.ctimeout = SSH_QUICK_S
            s.transport(); return 'direct', ''
        except Exception as e:
            if not central: raise RuntimeError('%s. NSX reports this Edge as Down, so the NSX Manager CLI was not tried' % (str(e) or type(e).__name__))
            self.via[ip] = node; return 'central', str(e)
        finally:
            if s is not None: s.ctimeout = SSH_CONNECT_S

    def close(self):
        for t in self.tops.values(): t.stop = True
        for s in list(self.conns.values()) + self.centrals: s.close()
        for v in list(self.vcs.values()): v.close()
        self.nsx.logout(); _devapi_reap(-1, True)

    def lif_name(self, u):
        """LIF uuid → 이름, O(1). 표는 index · restore · load_host 때 만들고, idx가 바뀐 것을 보면(다른 dict · 개수 변화) 다시 만든다.
        예전에는 행마다 전체 목록을 훑어 큰 인벤토리의 라우팅 표가 수십 초 걸렸다(QA H3). 같은 uuid가 둘이면 처음 것이 이긴다(예전과 같다)"""
        if self._lifg != (id(self.idx), len(self.idx)): self.lifs()
        return self._lifm.get(u, (u or '')[:8])

    def lifs(self):
        idx = self.idx; m = {}
        for x in list(idx.values()):
            if x.get('kind') == 'lif' and x.get('lif'): m.setdefault(x['lif'], x['name'])
        self._lifm, self._lifg = m, (id(idx), len(idx)); return m

    def pstat(self, ip, p):
        n = p.get('name', '')
        if not NAME.match(n): return {}
        s = js(self.cli(ip, 'get physical-port %s stats verbose | json' % n)); q = s.get('queues') or []
        return {'rx_errors': sum(z.get('rx_errors', 0) for z in q), 'tx_drops': sum(z.get('tx_drops', 0) for z in q), 'rx_misses': s.get('rx_misses', ''), 'rx_nombufs': s.get('rx_nombufs', '')}

    def top(self, h):
        with self.lock:
            t = self.tops.get(h['id'])
            if not t or t.stop: t = self.tops[h['id']] = Esxtop(self.esx(h['ip']), getattr(self, 'jobs', None))
            return t

    def reap(self, sec, force=False):
        """쓰지 않는 연결을 끊는다 — 운영 장비에 세션과 CLI 프로세스를 남기지 않는다."""
        for s in list(self.conns.values()) + self.centrals:
            if s.idle(sec) or force and s.t: s.close()
        for v in list(self.vcs.values()):      # 다른 스레드(Hub.map_vcs)가 vCenter 배정을 옮기며 사전을 바꿀 수 있다(FF-N1 VC-RACE)
            if v.s and (force or not v.busy and time.time() - v.last > sec): v.close()
        if force or self.nsx.idle(sec): self.nsx.logout()      # NSX API 세션도 쓰지 않으면 끝낸다
        elif not self.nsx.inflight and time.time() - self.nsx.last > sec: self.nsx.drop_pools()      # 기본 인증 등 세션이 없을 때도 쉬는 연결은 닫는다(QA OPS-N5)
        _devapi_reap(sec, force)
        if force:
            for t in self.tops.values(): t.stop = True

    @property
    def central(self):
        """예전 이름: 경유 CLI 세션 중 첫 번째(없으면 None)"""
        return self.centrals[0] if self.centrals else None

    def opened(self): return sum(bool(s.t and s.t.is_active()) for s in list(self.conns.values()) + self.centrals) + sum(bool(v.s) for v in list(self.vcs.values())) + sum(not t.stop for t in self.tops.values())

    SAVE_MINFREE = 512 << 20      # 동기화 결과 파일(Large에서 수십 MB)을 쓰기 전에 남아 있어야 할 여유 공간

    def save(self):
        """동기화 결과를 파일로. 디스크가 부족하면 쓰지 않고(이전 파일 유지) 이유를 돌려준다: 메모리의 목록은 그대로 쓴다.
        쓰다가 공간이 모자라도 반쯤 쓴 파일이 이전 파일을 덮지 않는다(.tmp에 쓰고 끝나면 바꾼다)"""
        os_ = __import__('os'); self.save_err = ''
        try: self.store.room(self.SAVE_MINFREE)
        except ValueError as e: self.save_err = 'The inventory was read but not saved to disk: %s' % e; return self.save_err
        try:
            with open(self.cache + '.tmp', 'w') as h: json.dump({'tree': self.tree_, 'via': self.via, 'lazy': self.lazy, 'raw': self.raw}, h, ensure_ascii=False)
            os_.replace(self.cache + '.tmp', self.cache)
        except OSError as e:
            try: os_.unlink(self.cache + '.tmp')
            except OSError: pass
            self.save_err = 'The inventory was read but not saved to disk (%s). The previous saved inventory is kept' % (e.strerror or e); self.store.disk_error(e)
        return self.save_err

    def restore(self):
        """마지막으로 읽은 목록을 쓴다. 시작하거나 로그인할 때 장비에 접속하지 않는다."""
        try: d = json.load(open(self.cache))
        except (OSError, ValueError): return
        if d['tree'].get('manager') != self.c['manager'] or not d.get('raw'): return
        self.tree_, self.via, self.lazy, self.vc = d['tree'], d['via'], d['lazy'], d['tree'].get('vc') or {}; self.pfx(); self.vcinv = {i: v for i, v in self.vc.items() if v.get('hosts') and i in self.vcs}; idx = {}
        def walk(x):
            idx[x['id']] = x
            for y in x.get('children', []): walk(y)
        for x in self.tree_['mgr'] + self.tree_['edges'] + self.tree_['hosts']: walk(x)
        for x in self.tree_['hosts']: self.host_mark(x)      # 저장한 트리가 '로그인 필요'였어도 지금 로그인이 있으면 다시 읽을 수 있게. NSX에 준비되지 않은 호스트도 같은 규칙
        self.idx = idx; self.lifs()
        if d.get('raw'):
            import diag
            self.raw = d['raw']; self.topo_ = (self.tree_['t'], diag.Topo(self, self.raw))

    def topo(self):
        """동기화할 때 저장한 NSX 구성(세그먼트, NAT, VS, Pool, VIF)"""
        if not self.topo_[1]: raise RuntimeError('Sync the inventory first (Sync Inventory)')
        return self.topo_[1]

    def sync(self, scope='all', step=lambda *a: None):
        """인벤토리 동기화. scope: all, nsx, vCenter id. 끝나면 모든 연결을 끊는다."""
        import diag, ff
        t0, c0, old = time.time(), dict(STAT), {i: (x['kind'], x['name']) for i, x in self.idx.items() if x['kind'] in ('edge', 'host', 'vm', 'sr', 'lb')}
        if not self.tree_: scope = 'all'
        self.nsx.short = {}      # 이번 동기화에서 NSX가 알려 준 수보다 적게 읽힌 목록(NSX.all)
        self.cdead = [None]      # MSYNC-N1: 이번 동기화 동안 NSX Manager 경유 CLI 가 닿지 않으면 그 이유(다른 Edge는 바로 실패)
        try:
            with self.hlocks['sync']:
                if scope in ('all', 'nsx'):
                    step('Reading the NSX configuration'); raw = diag.Topo.read(self); n = self.nsx.all('/api/v1/transport-nodes'); kind = lambda x: (x.get('node_deployment_info') or {}).get('resource_type')
                    c = {'segs': len(raw['seg']), 'vs': len(raw['vs']), 't1': len(raw['t1']), 'edges': sum(kind(x) == 'EdgeNode' for x in n), 'hosts': sum(kind(x) == 'HostNode' for x in n), 'vcs': len(self.vcs)}
                    over, hard = ff.check(self.total(c))
                    if hard: raise RuntimeError('This size (%s) cannot manage this environment, so the sync was not run: %s. Deploy a larger size' % (ff.L['name'], ff.say(hard)))
                    step('Reading Edges and hosts'); self.build(scope == 'all', step); self.topo_ = (time.time(), diag.Topo(self, raw)); self.raw = raw
                else:
                    step('Reading vCenter'); hs = [x for x in self.tree_['hosts'] if not x.get('nonsx')]
                    for x in hs:
                        x['children'] = [y for y in x['children'] if y['kind'] != 'vm' or y.get('children')]
                        for y in [x] + [y for y in x['children'] if y['kind'] == 'vm']:
                            for k in ('vc', 'mo', 'on', 'down'): y.pop(k, None)
                    self.tree_['hosts'] = hs + self.merge_vc(hs, {scope}); self.tree_['vc'] = self.vc; self.tree_['t'] = time.time(); self.index()
                self.topo_[1] and setattr(self.topo_[1], 'f', self)
                cnt = {'edges': len(self.tree_['edges']), 'hosts': len(self.tree_['hosts']), 'vms': sum(y['kind'] == 'vm' for x in self.tree_['hosts'] for y in x['children']), 't1': len(self.raw['t1']) if self.raw else 0, 't0': len(self.raw.get('t0') or []) if self.raw else 0, 'lbs': len(self.raw.get('lbs') or []) if self.raw else 0, 'pools': len(self.raw.get('pool') or []) if self.raw else 0, 'nats': len(self.raw.get('nat') or []) if self.raw else 0, 'segs': len(self.raw['seg']) if self.raw else 0, 'vs': len(self.raw['vs']) if self.raw else 0, 'vcs': len(self.vcs)}
                self.tree_.update(cnt=cnt); over, _ = ff.check(self.total(cnt)); self.tree_.update(over=ff.say_w(over, self.c.get('name') or self.c.get('manager') or 'NSX')); self.save()      # C-VCWORLD: vCenter 수 초과는 NSX 인스턴스 이름 · 한도 · 조치와 함께
        finally: self.reap(-1); self.cdead = None
        new = {i: (x['kind'], x['name']) for i, x in self.idx.items() if x['kind'] in ('edge', 'host', 'vm', 'sr', 'lb')}
        ka, kd = [i for i in new if i not in old], [i for i in old if i not in new]      # VM ID에는 호스트 ID가 들어 있다: 호스트만 바뀐 VM은 이동으로 센다
        mvd = {old[i] for i in kd if old[i][0] == 'vm'} & {new[i] for i in ka if new[i][0] == 'vm'}
        ka, kd = [i for i in ka if new[i] not in mvd], [i for i in kd if old[i] not in mvd]
        return {'t': time.time(), 'scope': scope, 'sec': round(time.time() - t0, 1), 'cnt': cnt, 'over': ff.say(over), 'add': [new[i] for i in ka][:200] if old else [], 'del': [old[i] for i in kd][:200], 'nadd': len(ka) if old else 0, 'ndel': len(kd), 'moved': sorted(n for _, n in mvd)[:200] if old else [], 'nmoved': len(mvd) if old else 0, 'api': STAT['api'] - c0['api'], 'ssh': STAT['ssh'] - c0['ssh'], 'vc': STAT['vc'] - c0['vc'], 'notes': [z for z in [self.nsx.auth_note()] if z], 'err': [v['name'] + ': ' + v['error'] for v in self.vc.values() if v.get('error')] + [x['name'] + ': ' + x['error'] for x in self.tree_['edges'] + self.tree_['hosts'] if x.get('error')] + ([self.save_err] if getattr(self, 'save_err', '') else []) + ['NSX %s: only %d of %d objects were returned. The list may be incomplete; sync again' % (q, n_, m_) for q, (n_, m_) in (getattr(self.nsx, 'short', None) or {}).items()]}

    def total(self, c):
        """Form factor 한도 검사에 넘길 수: 한도는 월드(NSX 인스턴스와 그 vCenter) 하나당이므로 이 월드의 수 그대로.
        vcs 는 이 월드의 vCenter 수, nsx 는 붙인 월드 수(인스턴스 수는 유형마다 센다)"""
        oth = [f for f in (getattr(self, 'peers', None) or (lambda: []))() if f is not self]
        t = dict(c); t['vcs'] = c.get('vcs', len(getattr(self, 'vcs', {}) or {})); t['nsx'] = 1 + len(oth); return t

    def index(self):
        idx = {}; self.pfx()
        def walk(x):
            idx[x['id']] = x
            for y in x.get('children', []): walk(y)
        for x in self.tree_['mgr'] + self.tree_['edges'] + self.tree_['hosts']: walk(x)
        self.idx = idx; self.lifs()

    def build(self, full=True, step=lambda *a: None):
        t00 = time.time()
        ver = self.nsx.get('/api/v1/node')
        tn = self.nsx.all('/api/v1/transport-nodes')
        mgr = [{'id': 'mgr:' + n['id'], 'kind': 'mgr', 'name': n.get('display_name'), 'node': n['id'], 'ip': n.get('appliance_mgmt_listen_addr') or ''} for n in self.nsx.all('/api/v1/cluster/nodes')
               if n.get('manager_role')]
        self.ecl, self.ecid = {}, {}
        for k in self.nsx.all('/api/v1/edge-clusters'):
            for m in k.get('members') or []: self.ecl[m.get('transport_node_id')] = k.get('display_name', ''); self.ecid[m.get('transport_node_id')] = k.get('id', '')      # id: 이름이 바뀌어도 같은 클러스터로 비교(경로 진단)
        done, total, many = [0], sum((n.get('node_deployment_info') or {}).get('resource_type') in ('EdgeNode', 'HostNode') for n in tn), len(tn) > 24
        self.lazy = sum((n.get('node_deployment_info') or {}).get('resource_type') == 'HostNode' for n in tn) > 16      # 호스트가 많으면 필요한 호스트만 접속한다
        prev = {x.get('node'): x for x in ((self.tree_ or {}).get('edges') or [])}      # 지난 동기화의 Edge(닿지 않았던 Edge는 빠르게 확인한다)
        def one(n):
            d = n.get('node_deployment_info') or {}; ip = (d.get('ip_addresses') or [''])[0]
            base = {'name': n['display_name'], 'ip': ip, 'node': n['id'], 'children': []}
            try:
                if d.get('resource_type') == 'EdgeNode':
                    dt = d.get('deployment_type') or ''      # VIRTUAL_MACHINE = Edge VM, PHYSICAL_MACHINE = Bare Metal Edge
                    base['etype'] = 'Bare Metal' if dt == 'PHYSICAL_MACHINE' else 'VM' if dt == 'VIRTUAL_MACHINE' else ''
                    if base['etype'] == 'VM': base['size'] = ((d.get('deployment_config') or {}).get('form_factor') or '').title()
                    base['cluster'] = self.ecl.get(n['id'], ''); base['cluster_id'] = self.ecid.get(n['id'], '')
                    base.update(self.edge_nsx(n['id']))      # MSYNC-N1: NSX API 가 아는 Edge 상태(Up · Degraded · Down). Edge CLI 에 닿지 못해도 남는다
                    down = base.get('nsx_status') == 'DOWN' and base.get('nsx_mgmt') == 'DOWN'
                    quick = down or (prev.get(n['id']) or {}).get('cli') == 'unread'
                    try:
                        base['via'], base['why'] = self.route(ip, n['id'], quick=quick, central=not down); e = self._edge(base); e['cli'] = 'ok'; return e
                    except Exception as e:      # 읽지 못함: 게이트웨이 0 · 모두 대기가 아니라 '읽지 못함'(cli=unread). ID는 읽은 Edge와 같다(즐겨찾기 · 보드 · 알림이 이어진다)
                        base.update(id='edge:' + n['id'], kind='edge', error=str(e) or type(e).__name__, cli='unread', children=[]); return base
                if d.get('resource_type') != 'HostNode': return None
                try:
                    if not self.can('host', ip): raise RuntimeError('ESX root login required (%s)' % ip)
                    if self.lazy: base.update(id='host:' + n['id'], kind='host', lazy=True, via='vc'); return base
                    h = self._host(dict(base, children=[])); h['via'] = 'ssh'; return h
                except Exception as e: base.update(id='host:' + n['id'], kind='host', nossh=str(e), via='vc'); return base
            except Exception as e:
                base.update(id='x:' + n['id'], kind='edge' if d.get('resource_type') == 'EdgeNode' else 'host', error=str(e)); return base
        def each(n):
            if self.sstop.is_set(): return None
            r = one(n); done[0] += bool(r)
            if many:        # 장비가 많으면 읽은 장비의 연결은 바로 끊는다
                with self.lock: k = [self.conns[c] for c in self.conns if r and c[1] == r['ip']]
                for s in k: s.close()
            if done[0] % 5 == 0 or done[0] == total: step('Reading Edges and hosts (%d of %d)' % (done[0], total))
            return r
        with cf.ThreadPoolExecutor(SYNCPAR) as p: nodes = [x for x in p.map(each, tn) if x]
        if self.sstop.is_set(): raise RuntimeError('Cancelled. The previous inventory was kept')
        step('Reading vCenter'); nodes += self.merge_vc([x for x in nodes if x['kind'] == 'host'], None if full else set())
        step('Reading host NIC links')
        try: host_state(self, [x for x in nodes if x['kind'] == 'host'], force=True)
        except Exception as e: self.link_err = str(e)[:200]
        step('Reading Edge uplink links')
        try: link_state(self, [x for x in nodes if x['kind'] == 'edge'], tn)
        except Exception as e: self.link_err = str(e)[:200]      # 상태를 못 계산해도 동기화는 끝낸다(개체는 st 없음 = 이전 방식 색)
        self.tree_ = {'version': ver.get('product_version'), 'manager': self.c['manager'], 'mgr': mgr, 'edges': [x for x in nodes if x['kind'] == 'edge'], 'hosts': [x for x in nodes if x['kind'] == 'host'], 't': time.time(), 'cost': round(time.time() - t00, 1), 'vc': self.vc}
        self.index()
        return self.tree_

    def merge_vc(self, hosts, only=None):
        """vCenter 목록을 합친다. SSH로 읽은 VM에는 식별자를 붙이고, 없는 VM(꺼진 VM 포함)과 NSX에 준비되지 않은 호스트를 더한다."""
        extra, nx, self.vc, was = [], [], {}, self.vcinv; self.vcinv, byk = {}, {}
        for x in hosts: byk[x['ip']] = byk[x['name'].lower()] = x
        for i, v in list(self.vcs.items()):      # 사본으로 돈다: 동기화 중 map_vcs 가 vCenter 를 더하거나 빼면 'dictionary changed size during iteration'(FF-N1 VC-RACE)
            try: inv = v.inventory() if only is None or i in only or i not in was else was[i]; v.ver = getattr(v, 'ver', None) or inv.get('ver', ''); v.build = getattr(v, 'build', None) or inv.get('build', '')
            except Exception as e: self.vc[i] = {'name': v.c.get('name') or v.c['addr'], 'addr': v.c['addr'], 'error': str(e)}; continue
            self.vcinv[i] = inv; self.vc[i] = dict(inv, name=v.c.get('name') or v.c['addr'], addr=v.c['addr'], ver=v.ver, build=v.build); by = {}      # MSYNC-N1: 등록한 이름(없으면 주소)
            for m in inv['vms']: by.setdefault(m['host'], []).append(m)
            for h in inv['hosts']:
                x = next((byk[k] for k in h['ips'] + [h['name'].lower()] if k in byk), None)
                if not x: x = {'id': 'vch:%s:%s' % (i, h['mo']), 'kind': 'host', 'name': h['name'], 'ip': (h['ips'] or [''])[0], 'children': [], 'via': 'vc', 'nonsx': True}; extra.append(x); nx.append(x)
                if h['state'] != 'connected': x['down'] = h['state']
                x.update(vc=i, mo=h['mo'], cluster=h['cluster'], cpu=h['cpu'], mem=h['mem'], cores=h['cores'], ram=h['ram'], mm=h['mm'], version=h['ver'], ips=[z for z in h.get('ips') or [] if ':' not in z][:16])
                have = {c['name']: c for c in x['children'] if c['kind'] == 'vm'}
                for m in by.get(h['mo'], []):
                    c = have.get(m['name'])
                    if not c: c = {'id': 'vm:%s:%s' % (x['id'].split(':', 1)[1], m['mo']), 'kind': 'vm', 'name': m['name'], 'children': []}; x['children'].append(c)
                    c.update(vc=i, mo=m['mo'], on=m['on'], ip=m['ip'], gh=m.get('gh', ''), ips=m.get('ips') or [], vcpu=m['vcpu'], ram=m['ram'])      # 게스트 호스트 이름과 모든 IPv4: 검색이 VM 이름 말고도 찾게
        for x in nx:      # NSX에 준비되지 않은 호스트: 등록된 ESX root 암호가 있으면 고를 때 읽고(lazy), 없으면 로그인 버튼. 동기화 중에는 접속하지 않는다
            if x.get('down'): continue      # vCenter에서 연결되지 않은 호스트: 화면이 연결 불가로 표시한다(로그인 버튼 없음)
            ok = bool(x.get('ip')) and self.can('host', x['ip'])
            if ok: x['lazy'] = True
            else: x['nossh'] = 'ESX root login required (%s)' % x['ip'] if x.get('ip') else 'vCenter did not report a management IP for this host'
        return extra

    def vcsample(self, x):
        p = self.vcs[x['vc']].perf('VirtualMachine' if x['kind'] == 'vm' else 'HostSystem', [x['mo']], VMC).get(x['mo'])
        if not p or not any(k != '_t' and v for k, v in p.items()): raise RuntimeError('vCenter has no real-time values (the VM is off or was just powered on)')
        n = x.get('vcpu') or x.get('cores') or 1
        def g(k):      # QA OPS9-N2: vCenter가 값을 주지 않은 지표(없음 · 음수 -1)는 0이 아니라 없음 — 키를 만들지 않는다(판정 '확인하지 못함', 차트는 빈 칸)
            v = (p.get(k) or [None])[-1]
            return v if isinstance(v, (int, float)) and v >= 0 else None
        r = {}
        for key, k, m in (('CPU used %', 'cpu.usage.average', 1 / 100), ('Memory used %', 'mem.usage.average', 1 / 100), ('Rx Mbps', 'net.received.average', 8 / 1000), ('Tx Mbps', 'net.transmitted.average', 8 / 1000),
                          ('Rx dropped pps', 'net.droppedRx.summation', 1 / 20), ('Tx dropped pps', 'net.droppedTx.summation', 1 / 20), ('Disk latency ms', 'disk.maxTotalLatency.latest', 1)) + ((('CPU Ready/vCPU %', 'cpu.ready.summation', 1 / 200 / n),) if x['kind'] == 'vm' else ()):
            if g(k) is not None: r[key] = g(k) * m
        r['_vt'] = str((p.get('_t') or [''])[-1])      # vCenter가 20초 단위로 만든 값의 시각. 같은 값을 새 값처럼 다시 쓰지 않도록 호출한 쪽이 비교한다
        return r

    def edgeload(self, ids):
        """NSX가 갖고 있는 Edge 상태(약 1분 간격). Edge에 접속하지 않는다."""
        def one(i):
            x = self.idx.get(i)
            if not x or x['kind'] != 'edge' or not x.get('node'): return None
            try:
                j = self.nsx.get('/api/v1/transport-nodes/%s/status' % x['node']); s = (j.get('node_status') or {}).get('system_status') or {}; c = s.get('cpu_usage') or {}; t = j.get('tunnel_status') or {}
                r = lambda k: None if c.get(k) is None else round(float(c[k]), 1)
                return {'id': i, 'status': j.get('status', ''), 'dp': r('avg_cpu_core_usage_dpdk'), 'dpx': r('highest_cpu_core_usage_dpdk'), 'sv': r('avg_cpu_core_usage_non_dpdk'), 'svx': r('highest_cpu_core_usage_non_dpdk'), 'ndp': s.get('dpdk_cpu_cores'), 'nsv': s.get('non_dpdk_cpu_cores'), 'mem': round(100 * s['mem_used'] / s['mem_total'], 1) if s.get('mem_total') else None, 'tup': t.get('up_count'), 'tdn': t.get('down_count'), 'mgmt': j.get('mgmt_connection_status', '')}
            except Exception as e: return {'id': i, 'err': str(e)}
        n = len(ids)
        with cf.ThreadPoolExecutor(4) as p: rows = [z for z in p.map(one, ids[:EDGELOAD_MAX]) if z]
        return {'t': time.time(), 'rows': rows, 'total': n, 'limit': EDGELOAD_MAX, 'cap': 'Read %d of %d Edges (limit %d). Narrow the list to read the others' % (EDGELOAD_MAX, n, EDGELOAD_MAX) if n > EDGELOAD_MAX else ''}

    def edge_nsx(self, node):
        """NSX API 의 Edge 상태: {'nsx_status': UP · DEGRADED · DOWN · UNKNOWN, 'nsx_mgmt': Manager 연결, 'nsx_tunnel': 터널}. 못 읽으면 빈 사전(동기화는 계속)"""
        try: j = self.nsx.get('/api/v1/transport-nodes/%s/status' % node)
        except Exception: return {}
        return {k: v for k, v in (('nsx_status', str(j.get('status') or '').upper()), ('nsx_mgmt', str(j.get('mgmt_connection_status') or '').upper()), ('nsx_tunnel', str((j.get('tunnel_status') or {}).get('status') or '').upper())) if v}

    def _edge(self, b):
        ip = b['ip']; b.update(id='edge:' + b['node'], kind='edge')
        m = re.search(r'Version\s+([0-9.]+)', self.cli(ip, 'get version')); b['version'] = m.group(1) if m else '?'
        for p in js(self.cli(ip, 'get physical-ports | json')):
            if NAME.match(p.get('name', '')): b['children'].append({'id': 'pport:%s:%s' % (b['node'], p['name']), 'kind': 'pport', 'name': p['name'], 'edge': ip, 'lif': p['name'], 'ver': b['version'],
                                                         'link': str(p.get('link') or '').lower(), 'admin': str(p.get('admin_status') or '').lower()})      # 상태(link_state)가 쓴다
        # T1 · 세그먼트 · LB 수와 관계없이 명령 네 개로 읽는다(라우터마다 명령을 실행하면 수백 개 환경에서 쓸 수 없다)
        fw = {f['ifuuid'] for f in js(self.cli(ip, 'get firewall interfaces | json', timeout=180))}
        lr = js(self.cli(ip, 'get logical-routers | json', timeout=180)); lr = lr if isinstance(lr, list) else [lr]; by, sr = {}, {}
        for r in lr:
            if not str(r.get('type', '')).startswith('SERVICE_ROUTER'): continue
            r['ha'] = 'Active' if str(r.get('ha_resource_bits', '0')).strip('0') else 'Standby'      # rank는 노드 순위라 상태가 아니다(실측)
            m_ = str(r.get('mp_router_id') or ''); r['lr'] = m_ if UUID.match(m_) and not m_.startswith('00000000') else ''      # Manager 라우터 ID: 상세 화면이 지금 HA를 Manager에서 읽을 때 쓴다(HA-STALE-N1)
            sr[r['uuid']] = r; by[str(r.get('vrf'))] = r['uuid']
        own = {u: u for u in sr}                     # DR은 peer_vrf가 가리키는 SR에 속한다
        for r in lr:
            if str(r.get('type', '')).startswith('DISTRIBUTED_ROUTER'): own[r['uuid']] = by.get(str(r.get('peer_vrf')))
        nm = {r['uuid']: r.get('name', '') for r in lr}; ports = {}
        for p in js(self.cli(ip, 'get logical-router interfaces | json', timeout=240)):
            s = own.get(p.get('lrouter'))
            if not s or p.get('ptype') in ('cpu', 'blackhole', 'loopback') or not p.get('name') or not UUID.match(p.get('ifuuid', '')): continue
            a = p.get('ipns') or p.get('ips') or ['']; r = sr[s]
            ports.setdefault(s, []).append({'id': 'lif:%s:%s' % (b['node'], p['ifuuid']), 'kind': 'lif', 'name': p['name'], 'ptype': p['ptype'], 'router': nm.get(p['lrouter'], ''), 'ip': a[0] if isinstance(a, list) else '', 'edge': ip, 'lif': p['ifuuid'], 'sr': s, 'lr': r['lr'], 'ha': r['ha'] if p.get('lrouter') == s else 'Distributed', 'sr_ha': r['ha'], 'gfw': p['ifuuid'] in fw, 'ver': b['version'], 'edge_name': b['name']})
        for u, r in sorted(sr.items(), key=lambda z: ('TIER0' not in z[1]['type'], z[1].get('name', ''))):
            b['children'].append({'id': 'sr:%s:%s' % (b['node'], u), 'kind': 'sr', 'name': r.get('name', u), 'rtype': 'T0' if 'TIER0' in r['type'] else 'T1', 'sr': u, 'lr': r['lr'], 'edge': ip, 'ha': r['ha'], 'children': ports.get(u, [])})
        o = self.cli(ip, 'get load-balancers | json', timeout=120)
        for l in (js(o) if '[' in o or '{' in o else []):
            d = l.get('id') if isinstance(l.get('id'), dict) else {}; h = '%016x%016x' % (int(d.get('left', 0)), int(d.get('right', 0))); l['uuid'] = l.get('uuid') or '-'.join((h[:8], h[8:12], h[12:16], h[16:20], h[20:]))
            if UUID.match(str(l['uuid'])) and (d or l.get('uuid')): b['children'].append({'id': 'lb:%s:%s' % (b['node'], l['uuid']), 'kind': 'lb', 'name': l.get('display_name') or l['uuid'], 'edge': ip, 'lb': l['uuid'], 'ha': sr.get((l.get('applied_to') or {}).get('service_router_id'), {}).get('ha', '?'), 'lr': sr.get((l.get('applied_to') or {}).get('service_router_id'), {}).get('lr', ''), 'sr': str((l.get('applied_to') or {}).get('service_router_id') or ''), 'size': l.get('size', ''), 'nvs': len(l['virtual_server_id']) if isinstance(l.get('virtual_server_id'), list) else 1 if l.get('virtual_server_id') else 0})
        return b

    def _host(self, b):
        ip = b['ip']; h = self.ssh('host', ip); b.update(id='host:' + b['node'], kind='host'); flt, vm, vms = {}, None, {}
        for line in h.run('summarize-dvfilter').splitlines():
            m = re.match(r'world \d+ vmm\d+:(.*?) vcUuid', line)
            if m: vm = m.group(1)
            elif line.startswith('world '): vm = None
            m = re.search(r'name: (nic-\d+-(eth\d+)-vmware-sfw\.\d+)', line)
            if m and vm: flt[(vm, m.group(2))] = m.group(1)
        for line in h.run('net-stats -l').splitlines()[1:]:
            f = line.split(None, 5)
            if len(f) < 6 or not f[0].isdigit() or not NAME.match(f[5].strip()): continue
            c = f[5].strip(); x = {'host': ip, 'mac': f[4], 'port': f[0], 'portset': f[3], 'host_name': b['name']}
            if f[1] == '4': b['children'].append(dict(x, id='vmnic:%s:%s' % (b['node'], c), kind='vmnic', name=c))
            elif f[1] == '3': b['children'].append(dict(x, id='vmk:%s:%s' % (b['node'], c), kind='vmk', name=c))
            elif f[1] == '5':
                v, _, nic = c.rpartition('.') if re.search(r'\.eth\d+$', c) else (c, '', 'eth0')
                g = vms.setdefault(v, {'id': 'vm:%s:%s' % (b['node'], v), 'kind': 'vm', 'name': v, 'children': []})
                g['children'].append(dict(x, id='vnic:%s:%s' % (b['node'], f[0]), kind='vnic', name=nic, vm=v, filter=flt.get((v, nic), '')))
        b['children'].sort(key=lambda z: z['name']); b['children'] += sorted(vms.values(), key=lambda z: z['name'])
        return b

    def svc_api(self, x):
        """Edge 서비스(비 DPDK) 코어 사용률 평균 · 최고 — NSX API transport-nodes/<id>/status. Edge에 접속하지 않는다(관찰 부하 없음).
        NSX가 약 1분 간격으로 갱신하므로 15초 동안 같은 응답을 다시 쓴다"""
        if not x.get('node'): return {}
        c = getattr(self, '_svapi', None)
        if c is None: c = self._svapi = {}
        o = c.get(x['node'])
        if not o or time.time() - o[0] > 15:
            u = ((self.nsx.get('/api/v1/transport-nodes/%s/status' % x['node']).get('node_status') or {}).get('system_status') or {}).get('cpu_usage') or {}
            o = c[x['node']] = (time.time(), u)
        u = o[1]; r = {}
        if u.get('avg_cpu_core_usage_non_dpdk') is not None: r['Service cores avg (NSX) %'] = round(float(u['avg_cpu_core_usage_non_dpdk']), 1)
        if u.get('highest_cpu_core_usage_non_dpdk') is not None: r['Service cores max (NSX) %'] = round(float(u['highest_cpu_core_usage_non_dpdk']), 1)
        return r

    def snat_unread(self, x):
        """마지막 표본에서 Gateway SNAT 사용률을 읽지 못한 SR 과 이유(gwsnat.UNREAD). 실시간 화면이 '못 읽음'으로 보인다(QA B-3)"""
        return __import__('gwsnat').unread(self, x.get('ip')) if x.get('kind') == 'edge' else []

    def svc_state(self, x):
        """Edge 서비스 코어 값을 읽는 상태: ('ok' | 'login' | 'rejected' | 'timeout' | 'unreachable' | 'error', 메시지). 아직 읽지 않았으면 None"""
        return self.svcst.get(x.get('ip')) if x.get('kind') == 'edge' else None

    def dpcores(self, ip):
        """마지막으로 읽은 Datapath 코어 사용률 {코어: %}과 읽은 시각. sample이 10초에 한 번만 새로 읽으므로 점검은 이 값을 쓴다"""
        pc = self.perf.get(ip)
        if not pc: return {}, None
        return {str(q['core']): num(q['usage']) for q in next((w['CpuStats'] for w in js(pc[1]) if 'CpuStats' in w), []) if re.match(r'\d', str(q.get('usage')))}, pc[0]

    # ── 실시간 값: 누적 카운터는 그대로 돌려주고 초당 값은 호출한 쪽에서 계산
    def sample(self, x):
        k, g, c = x['kind'], {}, {}       # g=현재값, c=누적값
        if k in ('vm', 'host') and x.get('mo'): return self.vcsample(x), c
        if k == 'mgr':
            s = self.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
            # NSX 화면(System › Appliances › VIEW DETAILS)의 System Load 와 같은 값: load average 원래 숫자(1 · 5 · 15분)와 vCPU 수.
            # CPU 사용률이 아니다(디스크 · 메모리를 기다리는 프로세스도 센다). NSX API는 Manager CPU 사용률을 돌려주지 않는다(4.2.3 실측)
            for n, z in zip((1, 5, 15), s.get('load_average') or ()): g['System load %d min' % n] = round(float(z), 2)
            if s.get('cpu_cores'): g['vCPUs'] = s['cpu_cores']
            if s.get('mem_total') and s.get('mem_used') is not None: g['Memory used %'] = round(100 * s['mem_used'] / s['mem_total'], 1)      # QA FO-05: 값이 없으면 키를 만들지 않는다(0%로 '정상' 판정 · 기록되지 않게, 판정은 '확인하지 못함')
            for f in s.get('file_systems', []):
                if f.get('total') and f.get('mount', '').startswith('/') and f['total'] > 1 << 20 and f.get('type') not in ('tmpfs', 'devtmpfs') and not f['mount'].startswith(('/run', '/dev')): g['Disk %s %%' % f['mount']] = round(100 * f['used'] / f['total'], 1)
        elif k == 'edge':
            # cpu stats와 NSX API의 코어 값은 약 1분 늦게 바뀌므로 쓰지 않는다(실측). Datapath는 perfstats, 나머지는 /proc/stat 차이
            pc = self.perf.get(x['ip'], (0, '')); live = lambda c: self.cli2(x['ip'], c)
            # 코어 값은 앞 조회부터 지금까지의 평균(조회 명령이 도는 1초만 재면 그 명령의 부하가 100%로 보인다)
            P, mem, old = None, {}, self.stat.get(x['ip'])
            src = self.cred('edgeroot', x['ip'])[0]
            self.svcst[x['ip']] = ('rejected', '') if src == 'rejected' else ('login', '') if src == 'none' else ('ok', '')      # 서비스 코어 값을 못 읽는 이유(화면이 빈 카드에 보여 준다)
            if self.can('edgeroot', x['ip']):
                try:
                    fresh = old and 1 < time.time() - old[0] < 60
                    o = self.ssh('edgeroot', x['ip']).run(('' if fresh else 'grep "^cpu[0-9]" /proc/stat; sleep 1; echo @; ') + 'grep "^cpu[0-9]" /proc/stat; grep -E "^Mem(Total|Available)" /proc/meminfo')
                    H = [{m[0]: list(map(int, m[1].split()[:8])) for m in re.findall(r'^cpu(\d+)\s+(.*)$', h, re.M)} for h in o.split('@')]
                    P = [old[1] if fresh else H[0], H[-1]]; mem = dict(re.findall(r'Mem(Total|Available):\s+(\d+)', o))
                    if not old or time.time() - old[0] > 1: self.stat[x['ip']] = (time.time(), H[-1])
                except Exception as e: P = None; self.svcst[x['ip']] = svc_why(e)      # root 접속이 안 되면 이 항목만 빠진다(이유는 svcst)
            f = self.pool.submit(live, 'get firewall interfaces | json'); fa = self.pool.submit(self.svc_api, x)      # 서비스 코어 평균 · 최고(NSX API, Edge root 불필요)
            fs = self.pool.submit(__import__('gwsnat').live, self, x)      # GWSNAT-N1: Active SR 의 Gateway SNAT 사용률(NSX API, 캐시)
            dp = set()
            fresh_dp = time.time() - pc[0] > 9.5
            if fresh_dp: pc = self.perf[x['ip']] = (time.time(), live('get dataplane perfstats 1'))      # Edge 서비스 코어를 많이 써서 10초에 한 번만
            for q in next((w['CpuStats'] for w in js(pc[1]) if 'CpuStats' in w), []):
                if not re.match(r'\d', str(q.get('usage'))): continue
                dp.add(str(q['core']))
                if fresh_dp: g['DPDK core %s %%' % q['core']] = num(q['usage']); g['DPDK core %s slowpath pps' % q['core']] = num(q.get('slowpath'))      # 새로 읽은 회차에만 기록(같은 값을 다시 찍지 않는다)
            for k in P[0] if P else ():
                d = [m - n for m, n in zip(P[1].get(k, []), P[0][k])]
                if k not in dp and sum(d): g['Service core %s %%' % k] = round(100 * (1 - (d[3] + d[4]) / sum(d)), 1)
            if mem.get('Total') and mem.get('Available'): g['Memory used %'] = round(100 * (1 - int(mem['Available']) / int(mem['Total'])), 1)
            c = Ctr()
            for p in x['children']:
                if p['kind'] != 'pport': continue
                ta = time.time(); st, n = js(live('get physical-port %s stats | json' % p['lif'])), p['lif']; q = (st.get('queues') if isinstance(st, dict) else None) or []; tb = time.time()
                if not q or not isinstance(st, dict): continue      # QA RK-OPS-03: 카운터가 없는 답(오류 · 빈 출력)은 0이 아니라 값을 만들지 않는다(확인하지 못함)
                for z in ('b:%s Rx Mbps', 'b:%s Tx Mbps', 'r:%s Rx pps', 'r:%s Tx pps', 'r:%s Drop pps'): c.at[z % n] = (ta + tb) / 2      # 명령을 보낸 때와 받은 때의 가운데
                c['b:%s Rx Mbps' % n] = sum(w.get('rx_bytes', 0) for w in q); c['b:%s Tx Mbps' % n] = sum(w.get('tx_bytes', 0) for w in q)
                c['r:%s Rx pps' % n] = sum(w.get('rx_packets', 0) for w in q); c['r:%s Tx pps' % n] = sum(w.get('tx_packets', 0) for w in q)
                c['r:%s Drop pps' % n] = sum(w.get('rx_errors', 0) + w.get('tx_drops', 0) for w in q) + num(st.get('rx_misses', 0)) + num(st.get('rx_nombufs', 0))
            try:
                for k_, v_ in (fa.result() or {}).items(): g[k_] = v_
            except Exception: pass      # NSX API가 답하지 않으면 이 두 값만 빠진다
            try: g.update(fs.result(timeout=30) or {})
            except Exception as e: __import__('gwsnat').UNREAD[(id(self), x.get('ip'))] = ['SNAT usage: %s' % (str(e)[:160] or type(e).__name__)]      # 값은 0 으로 두지 않고 '못 읽음'으로 남긴다
            for i in js(f.result()):
                n = i.get('parent-name', '')         # 연결 수는 라우터 단위 값이 인터페이스마다 반복된다
                g['GFW connections %s' % n] = max(g.get('GFW connections %s' % n, 0), num(i.get('connection-count')))
                g['GFW half-open %s' % n] = max(g.get('GFW half-open %s' % n, 0), num(i.get('TCP Half Opened Active/Max')))
        elif k == 'host':      # vCenter가 없을 때. hostd를 거치지 않는 커널 통계만 읽어 호스트에 로그인 기록이 남지 않는다
            if x.get('nossh'): raise RuntimeError(x['nossh'])
            nic = [n['name'] for n in x['children'] if n['kind'] == 'vmnic']
            # 구역마다 종료 코드를 본다(QA RK-OPS-03 · FO-06): 실패한 구역의 값은 0이 아니라 만들지 않는다(확인하지 못함)
            S = run_sections(self.ssh('host', x['ip']), [('cpu', "( l=$(vsish -e ls /sched/pcpus/) || exit 99; for p in $l; do vsish -e cat /sched/pcpus/${p}stats | grep -E '^ *(idle-time|elapsed-time)'; done; true )"), ('mem', 'vsish -e cat /memory/comprehensive')] + [('n_' + n, 'vsish -e cat /net/pNics/%s/stats' % n) for n in nic if re.match(r'\w+$', n)])
            h = S.get('cpu', ''); s = lambda k: sum(map(int, re.findall(k + r':(\d+)', h))); el, idl = s('elapsed-time'), s('idle-time'); old = self.stat.get(('h', x['ip']))
            if el and old and el > old[0]: g['CPU used %'] = round(max(0, 100 * (1 - (idl - old[1]) / (el - old[0]))), 1)
            if el: self.stat[('h', x['ip'])] = (el, idl)
            t, fr = re.search(r'Physical memory estimate:(\d+)', S.get('mem', '')), re.search(r'Free:(\d+)', S.get('mem', ''))
            if t and fr: g['Memory used %'] = round(100 - 100 * int(fr.group(1)) / int(t.group(1)), 1)
            if nic and all('n_' + n in S for n in nic):      # NIC 하나라도 못 읽으면 합계가 작게 나온다: NIC 카운터를 만들지 않는다
                ns = ''.join(S['n_' + n] for n in nic); f = lambda n: sum(map(int, re.findall(n + r':(\d+)', ns)))
                c = {'rx_bytes': f('Rx Bytes'), 'tx_bytes': f('Tx Bytes'), 'rx_packets': f('Rx Packets'), 'tx_packets': f('Tx Packets'), 'd:Rx drops': f('Rx Dropped') + f('Rx Missed Errors'), 'd:Tx drops': f('Tx Dropped')}
        elif k == 'pport':
            p = js(self.cli(x['edge'], 'get physical-port %s stats verbose | json' % x['lif']))
            if not isinstance(p, dict) or not p.get('queues'): raise CmdError('The Edge did not return counters for port %s (no queues in the answer)' % x['lif'])      # QA RK-OPS-03: 예전에는 drop 0('+0')으로 보였다
            for q in p.get('queues', []):
                for z in ('rx_bytes', 'rx_packets', 'tx_bytes', 'tx_packets'): c[z] = c.get(z, 0) + q.get(z, 0)
                c['drop'] = c.get('drop', 0) + q.get('rx_errors', 0) + q.get('tx_drops', 0)
            for z in ('rx_misses', 'rx_nombufs'): c['drop'] = c.get('drop', 0) + num(p.get(z, 0))
        elif k == 'lif':
            for p in (js(self.cli(x['edge'], 'get logical-router interface %s stats | json' % x['lif'])),):
                if not isinstance(p, dict) or p.get('ifuuid') != x['lif'] or not isinstance(p.get('stats'), dict) or not p['stats']: raise CmdError('The Edge did not return counters for interface %s' % (x.get('name') or x['lif']))      # QA RK-OPS-03: 빈 카운터를 0으로 두지 않는다
                if True:
                    if p.get('ifuuid') == x['lif']:
                        for z, n in p['stats'].items():
                            if z in ('rx_bytes', 'tx_bytes'): c[z] = n
                            elif z in ('rx_pkts', 'tx_pkts', 'rx_packets', 'tx_packets'): c[z[:2] + '_packets'] = n
                            elif 'drop' in z: c['d:' + z] = n; 
        elif k == 'lb':
            for n, b in vs_blocks(self.cli(x['edge'], 'get load-balancer %s virtual-servers stats' % x['lb'])):
                s = VS_CUR.search(b)
                if s: g[n + ' Current sessions'] = int(s.group(1)); c['r:' + n + ' CPS'] = int(s.group(3))
                h = re.search(r'HTTP Requests.*?\(Total, Rate\)\s*:\s*\((\d+)', b, re.S)
                if h: c['r:' + n + ' RPS'] = int(h.group(1))
                m = re.search(r'Packets\s*:\s*\n\s*\(In, Out\)\s*:\s*\((\d+), (\d+)\)', b)
                if m: c['r:' + n + ' Rx pps'] = int(m.group(1)); c['r:' + n + ' Tx pps'] = int(m.group(2))
                m = re.search(r'Bytes\s*:\s*\n\s*\(In, (?:Out|In-Rate)\)\s*:\s*\((\d+), (\d+)\)(?:\s*\n\s*\(Out, Out-Rate\)\s*:\s*\((\d+))?', b)
                if m: c['b:' + n + ' Rx Mbps'] = int(m.group(1)); c['b:' + n + ' Tx Mbps'] = int(m.group(3) or m.group(2))
            self._snat_g(x, g)
            nv = sum(1 for z in g if z.endswith(' Current sessions'))
            if nv > 1:      # VS가 여럿이면 합계를 함께 낸다. 차트는 합계와 상위 값만 그린다
                g['Total Current sessions'] = sum(v for z, v in g.items() if z.endswith(' Current sessions'))
                for suf in (' CPS', ' RPS', ' Rx pps', ' Tx pps', ' Rx Mbps', ' Tx Mbps'):
                    for pre in ('r:', 'b:'):
                        vs = [v for z, v in c.items() if z.startswith(pre) and z.endswith(suf)]
                        if vs: c[pre + 'Total' + suf] = sum(vs)
        elif k == 'vmnic':
            o = self.ssh('host', x['host']).run('vsish -e cat /net/pNics/%s/stats' % x['name']); f = cnt_reader(o, ('Rx Packets', 'Tx Packets', 'Rx Bytes', 'Tx Bytes'), x['name'])
            c = {'rx_bytes': f('Rx Bytes'), 'tx_bytes': f('Tx Bytes'), 'rx_packets': f('Rx Packets'), 'tx_packets': f('Tx Packets'), 'd:Rx drops': f('Rx Dropped') + f('Rx Missed Errors'), 'd:Tx drops': f('Tx Dropped'), 'd:Errors': f('Rx Errors') + f('Tx Errors')}
        elif k in ('vnic', 'vmk'):
            p = '/net/portsets/%s/ports/%s/' % (x['portset'], x['port'])
            S = run_sections(self.ssh('host', x['host']), [('cs', 'vsish -e cat %sclientStats' % p), ('st', 'vsish -e cat %sstats' % p), ('rx', 'vsish -e cat %svmxnet3/rxSummary' % p)], ok={'rx': ANY})      # rxSummary는 vmxnet3에만 있다
            if S.bad.get('cs') or S.bad.get('st'): raise CmdError('Port counters could not be read on %s: %s' % (x['host'], '; '.join('%s: %s' % z for z in S.bad.items() if z[0] != 'rx')))      # QA RK-OPS-03: 예전에는 vsish 실패에도 모든 카운터가 0이었다
            o = S['cs'] + S['st']; f = lambda n: int((re.search(r'\b' + n + r':(\d+)', o) or [0, 0])[1]); r_ = S.get('rx', ''); fr = lambda n: int((re.search(r'\b' + n + r':(\d+)', r_) or [0, 0])[1])
            # 스위치 포트 기준 Tx = VM이 보낸 것
            c = {'rx_bytes': f('bytesRxOK'), 'tx_bytes': f('bytesTxOK'), 'rx_packets': f('pktsRxOK'), 'tx_packets': f('pktsTxOK'), 'd:Rx drops': f('droppedRx'), 'd:Tx drops': f('droppedTx')}
            if 'running out of buffers' in r_: c.update({'d:vmxnet3 buffer shortage': fr('running out of buffers'), 'd:1st ring full': fr('of times the 1st ring is full')})      # vmxnet3 값은 읽었을 때만
        else: raise RuntimeError('This object has no live values')
        return g, c

    SNAT_RETRY = 300      # snat-pools 명령이 실패한 LB는 이 시간(초) 동안 다시 읽지 않는다(지원하지 않는 버전에서 표본마다 명령을 보내지 않게)

    def _snat_g(self, x, g):
        """SNAT 사용률(SNATMON-N1): 표본마다 LB 하나에 Edge CLI 한 번(get load-balancer <lb> snat-pools). 'SNAT usage %' = 가장 높은 SNAT IP의
        할당 포트 ÷ 포트 범위(inspect_.SNAT_NOTE), 'SNAT allocated ports' = 같은 SNAT 풀을 한 번씩 센 합계. 읽지 못하면 키를 만들지 않는다(0%로 '정상' 판정되지 않게)"""
        import inspect_
        bad = self.__dict__.setdefault('_snat_bad', {}); k = (x['edge'], x['lb'])
        if time.time() - bad.get(k, 0) < self.SNAT_RETRY: return
        try: s = inspect_.snat_sum(inspect_.snat_read(self, x)['pools'])
        except Exception: bad[k] = time.time(); return
        bad.pop(k, None)
        if s['pct'] is not None: g['SNAT usage %'] = s['pct']; g['SNAT allocated ports'] = s['alloc']

    def sessions(self, x):
        if x['kind'] == 'lif':
            out = []
            for i in js(self.cli(x['edge'], 'get firewall %s connection | json' % x['lif'], timeout=90)):
                if isinstance(i, dict) and i.get('from'): out.append({'proto': i.get('proto', ''), 'src': i['from'], 'dst': i.get('to', ''), 'dir': i.get('dir', '').replace('dir ', ''), 'state': i.get('state', ''), 'rule': i.get('frid', ''), 'nat': ' '.join(filter(None, [i.get('gw'), i.get('gw2')]))})
            return out
        if x['kind'] == 'vnic' and x.get('filter'):
            out = []
            for l in self.ssh('host', x['host']).run('vsipioctl getflows -f %s' % x['filter'], timeout=60).splitlines():
                m = re.match(r'\S+ (Active|Inactive) (\S+) \S+ (IN|OUT) (\d+)\*?\s+\d+ \d+ (?:\([^)]*\) )?(\S+) -> (\S+)(?: \d+)?\s*(\S+:\S+)?', l)      # 방향 다음 숫자가 룰 ID다(목적지 뒤 숫자 아님). ICMP · IPv6 줄은 상태 괄호가 없다
                if m:
                    cl = lambda s: re.sub(r':[^()]*\((\d+)\)', r':\1', s); rt = re.search(r'rtt (\d+) retrans (\S+)', l)
                    out.append({'proto': m.group(2), 'dir': m.group(3).lower(), 'src': cl(m.group(5)), 'dst': cl(m.group(6)), 'rule': m.group(4) if m.group(4) != '0' else '', 'state': m.group(7) or '', 'nat': '', 'rtt': rt.group(1) if rt else '', 'retrans': rt.group(2) if rt else '', 'raw': l})
            return out
        raise RuntimeError('Sessions are available on Edge interfaces (GFW) and VM vNICs (DFW)')


# ── 개체 상태(STATE-N1): 포트 link → 인터페이스 → Gateway(SR) → Edge. 트리 점 · 구성도 카드 · 연결선이 모두 이 값(st · why)을 쓴다
# st: ok 정상 · warn 일부 장애(아래 개체 중 일부) · bad 장애 · off 사용 안 함 · unk 읽지 못함. 동기화(Sync)마다 다시 계산한다
# 업링크 인터페이스 → fp-eth 경로(NSX 4.2.3 실측 2026-12-09): Edge CLI 인터페이스 ifuuid = MP LogicalRouterUpLinkPort id
#   → linked_logical_switch_port_id → logical-ports/<id>.logical_switch_id → logical-switches/<id>.transport_zone_id
#   → Edge 전송 노드 host_switch 중 그 전송 영역을 가진 스위치의 pnics device_name(fp-ethN). 어느 스위치에도 없는 fp-eth 는 사용 안 함(off)
UPLINK_MAX = 400
RANK = {'ok': 0, 'off': 0, 'unk': 1, 'warn': 2, 'bad': 3}


def link_state(f, edges, tn):
    """STATE-N1: 동기화 때 업링크 → 전송 영역 → Edge 물리 포트 대응을 만들어 f.lk_map 에 두고 판정한다. 새로 고침은 refresh_links 가 포트 link 만 다시 읽어 같은 판정을 다시 돈다"""
    tz_of_up = {}
    try: ups = f.nsx.all('/api/v1/logical-router-ports?resource_type=LogicalRouterUpLinkPort')
    except Exception: ups = []
    sw_tz = {}
    for p in ups[:UPLINK_MAX]:
        lp = (p.get('linked_logical_switch_port_id') or {}).get('target_id')
        if not lp: continue
        try:
            sw = f.nsx.get('/api/v1/logical-ports/' + lp).get('logical_switch_id')
            if sw not in sw_tz: sw_tz[sw] = f.nsx.get('/api/v1/logical-switches/' + sw).get('transport_zone_id')
            tz_of_up[p['id']] = sw_tz[sw]
        except Exception: continue
    tnm = {n.get('id'): n for n in tn}
    em = {}
    for e in edges:
        n = tnm.get(e.get('node')) or {}; tzp, used = {}, set()
        for h in (n.get('host_switch_spec') or {}).get('host_switches') or []:
            pn = [q.get('device_name') for q in h.get('pnics') or [] if q.get('device_name')]; used.update(pn)
            for z in h.get('transport_zone_endpoints') or []: tzp.setdefault(z.get('transport_zone_id'), []).extend(pn)
        em[e.get('node')] = (tzp, used)
    f.lk_map = (tz_of_up, em)
    apply_links(f, edges)


def apply_links(f, edges):
    """포트 link · admin 값으로 포트 → 업링크 → SR → Edge 상태를 다시 판정한다. 이전 판정은 먼저 지운다(복구되면 초록으로 돌아오게)"""
    tz_of_up, em = getattr(f, 'lk_map', None) or ({}, {})
    sig0 = _lk_sig(edges)
    for e in edges:
        if e.get('node') not in em: continue
        tzp, used = em[e['node']]
        # 이전 판정 지우기: 표식(lk_st)이 없는 저장 트리(재시작 전 동기화)도 문구로 알아본다
        if e.pop('lk_st', None) or str(e.get('why') or '').startswith('Problem below'): e.pop('st', None); e.pop('why', None)
        for c in e.get('children') or []:
            if c.get('kind') == 'sr' and (c.pop('lk_st', None) or re.search(r'uplinks down \(', str(c.get('why') or ''))): c.pop('st', None); c.pop('why', None)
        pst = {}
        for c in e.get('children') or []:
            if c.get('kind') != 'pport': continue
            if c['name'] not in used: c['st'], c['why'] = 'off', 'Not used by any Edge switch'
            elif c.get('admin') == 'down': c['st'], c['why'] = 'bad', 'Admin down'
            elif c.get('link') == 'down': c['st'], c['why'] = 'bad', 'Link down'
            elif c.get('link') == 'up': c['st'], c['why'] = 'ok', 'Link up'
            else: c['st'], c['why'] = 'unk', 'Link state not read'
            pst[c['name']] = c
        for c in e.get('children') or []:
            if c.get('kind') != 'sr': continue
            ups_ = []
            for l in c.get('children') or []:
                if l.get('kind') != 'lif' or l.get('ptype') != 'uplink': continue
                tz = tz_of_up.get(str(l.get('id', '')).split(':')[-1])
                ports = [pst[q] for q in tzp.get(tz, []) if q in pst] if tz else []
                if not ports: continue      # T1 의 linked-t0 처럼 물리 포트로 나가지 않는 업링크
                l['pport'] = [q['name'] for q in ports]; bad = [q for q in ports if q.get('st') == 'bad']
                if bad: l['st'], l['why'] = 'bad', '%s on %s' % (bad[0]['why'], ', '.join(q['name'] for q in bad))
                elif any(q.get('st') == 'unk' for q in ports): l['st'], l['why'] = 'unk', 'Link state of %s not read' % ', '.join(l['pport'])
                else: l['st'], l['why'] = 'ok', 'Link up on %s' % ', '.join(l['pport'])
                ups_.append(l)
            nb = [l for l in ups_ if l['st'] == 'bad']
            if nb and len(nb) == len(ups_): c['st'], c['why'], c['lk_st'] = 'bad', 'All uplinks down (%s)' % ', '.join(l['name'] for l in nb), 1
            elif nb: c['st'], c['why'], c['lk_st'] = 'warn', '%d of %d uplinks down (%s)' % (len(nb), len(ups_), ', '.join(l['name'] for l in nb)), 1
        w = [c for c in e.get('children') or [] if c.get('st') in ('bad', 'warn') and c.get('kind') != 'pport' or c.get('kind') == 'pport' and c.get('st') == 'bad']
        if w and not e.get('error') and not e.get('st'): e['st'], e['lk_st'], e['why'] = 'warn', 1, 'Problem below: ' + ', '.join('%s (%s)' % (c['name'], c['why']) for c in w[:3])

    if _lk_sig(edges) != sig0: f.lk_v = getattr(f, 'lk_v', 0) + 1      # 트리 응답 캐시를 새로 만들게 한다


def _lk_sig(edges):
    return hash(tuple((e.get('st'), e.get('why'), tuple((c.get('st'), c.get('why')) for c in e.get('children') or [] for c in [c] + list(c.get('children') or []))) for e in edges))

LINK_TTL = 15
LINK_TIMEOUT = 5   # Edge 인터페이스 다시 읽기 한 번의 상한(초). 응답 없는 Edge 가 화면을 붙잡지 않게
LINK_PAR = 4       # 동시에 읽는 Edge 수
_BG = threading.Lock()


def bg_refresh(F):
    """QA S1: /api/tree 는 기다리지 않는다. 다시 읽기(Edge 포트 · 호스트 NIC · VM 전원)는 백그라운드 하나(lock)로 돌고, 트리는 마지막 값과 읽은 시각을 바로 돌려준다.
    규모 상한 없음(QA S2): Edge 는 4개씩 병렬 · 15초 간격, 호스트는 vCenter 한 번에 200대씩 · 30초 간격"""
    if not _BG.acquire(blocking=False): return False
    def run():
        try:
            for f in getattr(F, 'fabs', None) or [F]:
                try: refresh_links(f)
                except Exception: pass
                try: host_state(f)
                except Exception: pass
                try: mgr_state(f)
                except Exception: pass
                try: nsx_state(f)
                except Exception: pass
        finally: _BG.release()
    import contextvars; cx = contextvars.copy_context()      # 요청의 세계(world) 그대로 — 확인 처리 목록이 세계마다 따로다
    threading.Thread(target=lambda: cx.run(run), daemon=True, name='state-refresh').start()
    return True      # 새로 고침 때 Edge 포트 link 를 다시 읽는 간격(초). 구성도 · 배치도를 열거나 새로 고칠 때만 읽는다


def refresh_links(f, names=None):
    """STATE-N1: NSX Manager 의 Edge 인터페이스 상태(GET /api/v1/transport-nodes/<id>/network/interfaces?source=realtime)로 포트 link 를 다시 읽고
    apply_links 로 다시 판정한다. 끊김과 복구가 모두 새로 고침에 반영된다. 읽은 시각을 Edge 마다 link_t 에 둔다"""
    t = getattr(f, 'tree_', None) or {}
    if not getattr(f, 'lk_map', None) and time.time() - getattr(f, 'lk_try', 0) >= LINK_TTL:      # 재시작 뒤 첫 새로 고침: 대응표가 없으면 NSX 에서 바로 만든다(동기화를 기다리지 않음, 15초에 한 번만 시도)
        f.lk_try = time.time()
        A = [e for e in t.get('edges') or [] if e.get('node')]
        try: tn = f.nsx.all('/api/v1/transport-nodes?node_types=EdgeNode')      # 목록 한 번(Edge 마다 묻지 않음)
        except Exception: tn = []
        link_state(f, A, tn)
    tz_of_up, em = getattr(f, 'lk_map', None) or ({}, {})
    E = [e for e in t.get('edges') or [] if e.get('node') in em and (names is None or e.get('name') in names)]
    now = time.time(); due = [e for e in E if now - (e.get('link_t') or 0) >= LINK_TTL]
    for e in due: e['link_t'] = now      # 실패해도 시도 시각을 둔다(15초 안에 다시 부르지 않음, QA S1)
    def rd(e):
        try:
            try: return e, (f.nsx.get('/api/v1/transport-nodes/%s/network/interfaces?source=realtime' % e['node'], timeout=LINK_TIMEOUT) or {}).get('results') or []
            except TypeError: return e, (f.nsx.get('/api/v1/transport-nodes/%s/network/interfaces?source=realtime' % e['node']) or {}).get('results') or []
        except Exception: return e, None
    with cf.ThreadPoolExecutor(LINK_PAR) as P: got = list(P.map(rd, due))      # 제한된 병렬(4), 짧은 timeout(5초)
    for e, R in got:
        if R is None: continue
        by = {r.get('interface_id'): r for r in R}
        for c in e.get('children') or []:
            r = by.get(c.get('name')) if c.get('kind') == 'pport' else None
            if r:
                c['link'] = str(r.get('link_status') or '').lower() or c.get('link', '')
                c['admin'] = str(r.get('admin_status') or '').lower() or c.get('admin', '')
        e['link_t'] = now
    apply_links(f, E)
    return max([e.get('link_t') or 0 for e in E] or [0])


NSX_TTL = 30      # Edge 전송 노드 · SR HA · LB 상태를 다시 읽는 간격(초)
SR_CHUNK = 80     # 한 번에 읽는 SR 라우터 수(Tier-1 수천: 차례로 돌며 읽고, 새로 고침은 전부)
NSX_PAR = 8


def _nget(f, p):
    try:
        try: return f.nsx.get(p, timeout=6) or {}
        except TypeError: return f.nsx.get(p) or {}
    except Exception as x: return x


def _authfail(x): return bool(re.search(r'\b(401|403)\b|unauthori[sz]ed|forbidden|locked|password', str(x), re.I))


def nsx_state(f, force=False):
    """Edge 전송 노드 상태(GET /api/v1/transport-nodes/<id>/status) · SR HA(GET /api/v1/logical-routers/<id>/status) ·
    LB 서비스와 가상 서버 상태(GET /api/v1/loadbalancer/services/<id>/status, …/virtual-servers/status)를 30초마다 읽는다(읽기 전용).
    결과는 트리 개체에 둔다: Edge nst · nwhy · nst_t, SR 자식 ha · ha_t, LB 자식 lbst · vsdown · vstot · lb_t. 실패는 f.nst['err']"""
    t = getattr(f, 'tree_', None) or {}; now = time.time(); c = getattr(f, 'nst', None) or {}
    if not force and now - (c.get('t') or 0) < NSX_TTL: return c
    c = dict(c, t=now, err=[]); f.nst = c
    E = [e for e in t.get('edges') or [] if e.get('node')]
    srs, lbs = {}, {}
    for e in E:
        for ch in e.get('children') or []:
            if ch.get('kind') == 'sr' and ch.get('lr'): srs.setdefault(ch['lr'], []).append((e, ch))
            if ch.get('kind') == 'lb' and ch.get('lb'): lbs.setdefault(ch['lb'], []).append(ch)
    L = sorted(srs, key=lambda k: (srs[k][0][1].get('rtype') != 'T0', k)); n0 = sum(1 for k in L if srs[k][0][1].get('rtype') == 'T0')
    if force or len(L) <= SR_CHUNK: pick = L
    else:
        T1 = L[n0:]; k = c.get('sr_i', 0) % max(1, len(T1)); pick = L[:n0] + (T1 + T1)[k:k + SR_CHUNK]; c['sr_i'] = k + SR_CHUNK      # Tier-0 은 매번, Tier-1 은 차례로
    jobs = [('e', e) for e in E] + [('sr', k) for k in pick] + [('lb', k) for k in lbs]
    def run(j):
        kd, o = j
        if kd == 'e': return j, _nget(f, '/api/v1/transport-nodes/%s/status' % o['node'])
        if kd == 'sr': return j, _nget(f, '/api/v1/logical-routers/%s/status' % o)
        a = _nget(f, '/api/v1/loadbalancer/services/%s/status' % o)
        return j, (a, _nget(f, '/api/v1/loadbalancer/services/%s/virtual-servers/status' % o) if not isinstance(a, Exception) else None)
    with cf.ThreadPoolExecutor(NSX_PAR) as P: R = list(P.map(run, jobs))
    for (kd, o), r in R:
        if isinstance(r, Exception) or (kd == 'lb' and isinstance(r[0], Exception)):
            x = r if isinstance(r, Exception) else r[0]
            c['err'].append('%s %s: %s' % ({'e': 'Edge', 'sr': 'Router', 'lb': 'Load balancer'}[kd], o.get('name') if isinstance(o, dict) else o, str(x)[:120]))
            if kd == 'e': o.update(nst='UNKNOWN', nwhy=('NSX Manager login failed: ' if _authfail(x) else 'Edge status could not be read: ') + str(x)[:140], nst_t=now)
            continue
        if kd == 'e':
            st = str(r.get('status') or 'UNKNOWN').upper(); tu = r.get('tunnel_status') or {}; pn = r.get('pnic_status') or {}
            W = [w for w in ('Manager connection %s' % r.get('mgmt_connection_status') if str(r.get('mgmt_connection_status') or 'UP').upper() != 'UP' else '',
                             'Controller connection %s' % r.get('control_connection_status', {}).get('status') if isinstance(r.get('control_connection_status'), dict) and str(r['control_connection_status'].get('status') or 'UP').upper() != 'UP' else '',
                             'Tunnels down %s of %s' % (tu.get('down_count'), (tu.get('up_count') or 0) + (tu.get('down_count') or 0)) if tu.get('down_count') else '',
                             'Physical NICs %s' % pn.get('status') if pn.get('status') and str(pn.get('status')).upper() != 'UP' else '') if w]
            o.update(nst=st, nwhy=('Edge transport node %s' % st) + (': ' + ', '.join(W) if W else ''), nst_t=now)
        elif kd == 'sr':
            by = {str(x.get('transport_node_id') or '').lower(): str(x.get('high_availability_status') or '') for x in r.get('per_node_status') or []}
            for e, ch in srs[o]:
                h = by.get(str(e.get('node') or '').lower())
                if h is not None: ch['ha'] = {'ACTIVE': 'Active', 'STANDBY': 'Standby'}.get(h.upper(), h.title() or 'Unknown'); ch['ha_t'] = now
                if h is not None:
                    for c2 in e.get('children') or []:
                        if c2.get('kind') == 'lb' and c2.get('lr') == o: c2['ha'] = ch['ha']
        else:
            a, v = r; V = (v or {}).get('results') or [] if not isinstance(v, Exception) else []
            dn = sum(1 for x in V if str(x.get('status') or '').upper() not in ('UP', 'DISABLED'))
            for ch in lbs[o]: ch.update(lbst=str(a.get('service_status') or 'UNKNOWN').upper(), vsdown=dn, vstot=len(V), lb_t=now)
    return c


MGR_TTL = 30      # NSX Manager 클러스터 상태를 다시 읽는 간격(초)


def mgr_state(f, force=False):
    """NSX Manager 노드 상태를 30초마다 읽는다(GET /api/v1/cluster/status). 노드 재부팅 · 서비스 down 이 지도 · 트리 · Health Check 에 같은 값으로 반영된다.
    노드마다 st(ok · bad · unk) · why · mgr_t, 인스턴스마다 f.mclu = {status, t, err}"""
    t = getattr(f, 'tree_', None) or {}; M = t.get('mgr') or []
    now = time.time(); c = getattr(f, 'mclu', None) or {}
    if not M or (not force and now - (c.get('t') or 0) < MGR_TTL): return c
    try:
        try: r = f.nsx.get('/api/v1/cluster/status', timeout=8) or {}
        except TypeError: r = f.nsx.get('/api/v1/cluster/status') or {}
    except Exception as e:
        if _authfail(e):
            f.mclu = {'status': 'LOGIN', 't': now, 'err': str(e)[:200]}
            for m in M: m.update(st='unk', why='NSX Manager login failed, so the cluster state is not known: %s' % str(e)[:140], mgr_t=now)
            return f.mclu
        # API(VIP)에 닿지 않음: 노드마다 https://<노드>/ 를 인증 없이 GET(읽기 전용) — 503 이면 NSX 가 내는 구성 요소 상태 문구(예: MANAGER:UNKNOWN)를 그대로 근거로
        import ssl, urllib.request, urllib.error, re as _re
        cx = ssl.create_default_context(); cx.check_hostname = False; cx.verify_mode = ssl.CERT_NONE
        def probe(ip):
            try:
                with urllib.request.urlopen(urllib.request.Request('https://%s/' % ip, method='GET'), timeout=5, context=cx) as r_: return r_.status, ''
            except urllib.error.HTTPError as h:
                try: body = h.read(4000).decode('utf-8', 'replace')
                except Exception: body = ''
                return h.code, ' '.join(_re.sub(r'<[^>]+>', ' ', body).split())[:240]
            except Exception as x: return None, str(x)[:120]
        with cf.ThreadPoolExecutor(min(8, len(M))) as P: U = list(P.map(lambda m: probe(m['ip']) if m.get('ip') else (None, 'no address'), M))
        for m, (code, txt) in zip(M, U):
            if code is None: m.update(st='bad', why='Does not answer on https (rebooting, powered off or unreachable): %s' % txt)
            elif code >= 500: m.update(st='bad', why='Answers HTTP %d: %s' % (code, txt or 'service not available'))
            else: m.update(st='warn', why='The NSX Manager API address does not answer, but this node answers HTTP %d. Its cluster state is not known' % code)
            m['mgr_t'] = now
        f.mclu = {'status': 'UNREACHABLE', 't': now, 'err': str(e)[:200]}
        return f.mclu
    mc = r.get('mgmt_cluster_status') or {}; cc = r.get('control_cluster_status') or {}
    off = {str(x.get('uuid') or '').lower() for x in mc.get('offline_nodes') or []}
    offip = {str(x.get('mgmt_cluster_listen_ip_address') or '') for x in mc.get('offline_nodes') or []}
    down = {}      # 노드 → [그룹 이름](member_status 가 UP 이 아닌 서비스 그룹)
    for g in (r.get('detailed_cluster_status') or {}).get('groups') or []:
        for x in g.get('members') or []:
            if str(x.get('member_status') or '').upper() != 'UP':
                for k in (str(x.get('member_uuid') or '').lower(), str(x.get('member_ip') or '')):
                    if k: down.setdefault(k, []).append(g.get('group_type') or '?')
    for m in M:
        u, ip = str(m.get('node') or '').lower(), str(m.get('ip') or '')
        if u in off or (ip and ip in offip): m.update(st='bad', why='Offline in the NSX Manager cluster (rebooting, powered off or unreachable)')
        elif down.get(u) or (ip and down.get(ip)):
            G = sorted(set((down.get(u) or []) + (down.get(ip) or [])))
            m.update(st='bad', why='Service groups not UP on this node: %s' % ', '.join(G))
        else: m.update(st='ok', why='Online in the NSX Manager cluster')
        m['mgr_t'] = now
    f.mclu = {'status': str(mc.get('status') or ''), 'ctl': str(cc.get('status') or ''), 'overall': str((r.get('detailed_cluster_status') or {}).get('overall_status') or ''), 't': now, 'err': ''}
    return f.mclu


HOST_TTL = 30      # 새로 고침 때 호스트 NIC link · 연결 · VM 전원을 다시 읽는 간격(초)
HOST_CHUNK = 200   # vCenter 한 번 조회에 넣는 호스트 수(엔터프라이즈: 호스트 수천)


def vtime(x):
    """vCenter 시각 문자열(2026-12-09T03:04:05.123Z) → epoch 초. 못 읽으면 None"""
    import calendar
    try: return calendar.timegm(time.strptime(str(x)[:19], '%Y-%m-%dT%H:%M:%S'))
    except Exception: return None


def _hsig(h): return (h.get('st'), h.get('why'), h.get('down'), tuple((a['name'], a['st']) for a in h.get('valarm') or []), tuple((c.get('st'), c.get('on')) for c in h.get('children') or []))


def host_state(f, hosts=None, force=False):
    """STATE-N2: vCenter 에서 호스트 연결 상태 · 물리 NIC link(config.network.pnic linkSpeed) · 스위치 업링크 사용 여부와 VM 전원을 읽어
    host · vmnic · vm 노드 상태를 판정한다. 끊김 · 복구 모두 반영(이전 판정은 표식 hk_st 로 지운다). 읽기 전용, vCenter 조회만"""
    t = getattr(f, 'tree_', None) or {}
    H = [h for h in (t.get('hosts') or [] if hosts is None else hosts) if h.get('vc') and h.get('mo')]
    now = time.time()
    if not force: H = [h for h in H if now - (h.get('host_t') or 0) >= HOST_TTL]
    by = {}
    for h in H: by.setdefault(h['vc'], []).append(h)
    for vc, L in by.items():
        v = (getattr(f, 'vcs', None) or {}).get(vc)
        if not v: continue
        for k in range(0, len(L), HOST_CHUNK):
            C = L[k:k + HOST_CHUNK]
            for h in C: h['host_t'] = now      # 실패해도 시도 시각(30초 안에 다시 부르지 않음, QA S1)
            try: R = v.hostlive([h['mo'] for h in C])
            except Exception as x:      # vCenter 에 닿지 않음: 마지막 값을 정상으로 남기지 않는다 — 호스트는 확인 못 함, vCenter 는 빨강(envmap)
                if not hasattr(f, 'vcerr'): f.vcerr = {}
                f.vcerr[vc] = {'err': str(x)[:200], 't': now, 'login': _authfail(x)}
                for h in C: h.update(st='unk', why=('vCenter login failed: ' if _authfail(x) else 'vCenter could not be read: ') + str(x)[:140])
                continue
            if getattr(f, 'vcerr', None): f.vcerr.pop(vc, None)
            vmo = [c['mo'] for h in C for c in h.get('children') or [] if c.get('kind') == 'vm' and c.get('mo')]
            try: P = v.objprops('VirtualMachine', vmo, ['runtime.powerState']) if vmo else {}
            except Exception: P = {}
            for h in C:
                r = R.get(h['mo'])
                if r is None: continue
                h['host_t'] = now; sig = _hsig(h)
                if r.get('state') and r['state'] != 'connected': h['down'] = r['state']
                elif h.get('down') and h.get('down') in ('disconnected', 'notResponding'): h.pop('down', None)
                if h.pop('hk_st', None): h.pop('st', None); h.pop('why', None)
                pn = {p['name']: p for p in r.get('pnic') or []}; used = r.get('used') or set(); bad = []
                have = {c['name']: c for c in h.get('children') or [] if c.get('kind') == 'vmnic'}
                for nm, p in pn.items():
                    c = have.get(nm)
                    if c is None:      # SSH 로 읽지 못한 호스트(vCenter 전용)도 물리 NIC 를 트리에 보인다
                        c = {'id': 'vmnic:%s:%s' % (str(h['id']).split(':', 1)[-1], nm), 'kind': 'vmnic', 'name': nm, 'host': h.get('ip', ''), 'host_name': h.get('name', ''), 'vconly': True}
                        h.setdefault('children', []).insert(0, c); have[nm] = c
                    if p['key'] not in used: c['st'], c['why'] = 'off', 'Not used by any switch'
                    elif p['up']: c['st'], c['why'] = 'ok', 'Link up (%s Mb/s)' % p['mb'] if p.get('mb') else 'Link up'
                    else: c['st'], c['why'] = 'bad', 'Link down'; bad.append(nm)
                    c['link'] = 'up' if p['up'] else 'down'
                kn = {p['key']: nm for nm, p in pn.items()}      # vmk: 붙은 스위치의 업링크가 모두 끊기면 심각, 일부면 주의(vCenter 구성 기준)
                for c in h.get('children') or []:
                    if c.get('kind') != 'vmk' or c.get('name') not in (r.get('vmk') or {}): continue
                    vz = r['vmk'][c['name']]; vz = vz if isinstance(vz, dict) else {'up': vz, 'team': 0}
                    U = [kn[q] for q in vz['up'] if q in kn]; nt = '' if vz.get('team') else ' · teaming (active · standby) of the port group not read'
                    if not U: continue
                    dn = [z for z in U if not pn[z]['up']]
                    if h.get('down'): c['st'], c['why'] = 'off', 'Host is %s' % h['down']
                    elif len(dn) == len(U): c['st'], c['why'] = 'bad', 'All uplinks it uses are down (%s)%s' % (', '.join(dn[:4]), nt); bad.append(c['name'])
                    elif dn: c['st'], c['why'] = 'warn', 'Uplink down: %s (still up: %s)%s' % (', '.join(dn[:4]), ', '.join([z for z in U if z not in dn][:4]), nt)
                    else: c['st'], c['why'] = 'ok', 'Uplinks up: %s%s' % (', '.join(U[:4]), nt)
                h['valarm'] = [{'name': a.get('name') or a.get('alarm'), 'st': a['st'], 't': vtime(a.get('t')), 'ack': a.get('ack')} for a in r.get('valarm') or []]      # vCenter 가 지금 띄운 알람(지도 · Home · Health Check 가 같은 값)
                try:
                    import envmap; AK = envmap.acks()      # Lynceus 에서 확인 처리한 알람은 색에서 뺀다(지도 · Home 과 같은 목록)
                    va = [a for a in h['valarm'] if envmap.akey(h['id'], 'valarm', a['name']) not in AK]
                except Exception: va = h['valarm']
                if va and not h.get('down'):
                    w_ = sorted(va, key=lambda a: a['st'] != 'red')[0]; h['st'], h['hk_st'], h['why'] = ('bad' if w_['st'] == 'red' else 'warn'), 1, 'vCenter alarm: %s%s' % (w_['name'], ' (+%d more)' % (len(va) - 1) if len(va) > 1 else '')
                if bad and not h.get('down') and not h.get('st'): h['st'], h['hk_st'], h['why'] = 'warn', 1, 'Problem below: ' + ', '.join('%s (%s)' % (z, 'No uplink' if z.startswith('vmk') else 'Link down') for z in bad[:3])
                for c in h.get('children') or []:
                    if c.get('kind') == 'vm' and c.get('mo') in P:
                        c['on'] = str(P[c['mo']].get('runtime.powerState') or '') == 'poweredOn'
                if sig != _hsig(h): f.lk_v = getattr(f, 'lk_v', 0) + 1
    return max([h.get('host_t') or 0 for h in H] or [0])
