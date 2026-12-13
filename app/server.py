import asyncio, base64, threading, math, random, socket, calendar, urllib.parse, datetime, io, ipaddress, json, os, re, secrets, shutil, ssl, subprocess, sys, time, zipfile
from aiohttp import web, WSMsgType
sys.path.insert(0, os.path.dirname(__file__))
from store import Store, ROLES, PDEF, PLIM, MFANeed
import roles as ROLEDEF, extauth, rbac as RB_      # rbac: 2단계 역할(기능 × 수준) · 권한(사용자 · 그룹 + 역할 + 대상)      # Administration › Users: 역할별 권한표(기능 → API 경로, 역할은 need() 에서 읽음) · 외부 인증(LDAP · AD)
import xlsx, alerts, cmdlib, certs, nsxdefs, calllabel, chgsev, neterr, termaudit, acctpriv      # termaudit: 웹 터미널 줄 감사(SEC-02)
from devices import Fabric, STAT
import devices
import storage_budget as SB      # 저장 공간 예산: 모든 저장 항목의 한도를 데이터 디스크 하나 기준으로
from hub import Hub
from vsphere import VC, peer
import logcat      # Live Logs 카탈로그 · 허용 목록 · 스트림
from capture import Captures
import capture as capmod
from jobs import Jobs
import diag, inspect_, pkt, tempfile, ff, copy, watch, cmpstate, cmpcfg, collect
import ectopo      # Edge 클러스터 배치도(읽기 전용)
import lstruct     # Tier-0 · Tier-1 · 세그먼트 구조도(읽기 전용)
import invlist     # NSX 구성 목록 · 자동 완성 IP · 진단 예시(여러 NSX 는 인스턴스별 Topo, 검색어 · 상한)
import tools2      # Tools: TEP MTU 경로 탐색 · Drop Reasons · Event Timeline · Control Plane and Clock
import edgesr      # Edge › Gateways · HA: SR별 HA 상태 · 전환 이력(읽기 전용) · 관측 기록
import envmap      # 홈 › 환경 지도: 동기화한 인벤토리 + 받아 둔 상태(장비 호출 없음, NSX 알람은 요청할 때만)
import esxperf     # ESX › Performance · Storage: 성능 차트 · 판정, iSCSI · 경로 · APD/PDL 진단(읽기 전용)
import edgefo      # Edge › Failover analysis: 장애 조치 감지 · 타임라인 · 원인 판정 · 증적(읽기 전용)
from record import Records
import contextvars, world, nsxcaps      # NSX 인스턴스 전환(세계): 요청마다 한 세계만 본다

T0 = time.time()
ROOT = os.environ.get('NT_DATA', os.path.join(os.path.dirname(__file__), '..', 'data'))
STATIC = os.path.join(os.path.dirname(__file__), '..', 'static')
try: BUILD = time.strftime('%Y%m%d-%H%M', time.localtime(max(os.path.getmtime(os.path.join(STATIC, x)) for x in ('app.js', 'app.css', 'ko.js'))))
except OSError: BUILD = ''
try: VER = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'VERSION')).read().strip()
except OSError: VER = '?'
S = Store(os.path.abspath(ROOT)); FAB = None
RBA = RB_.Rbac(S)      # 2단계 역할 · 권한(rrole · rperm 표)


class WD:
    """세계마다 따로 두는 사전(동기화 상태 · 마지막 결과 · 직렬화한 트리). 지금 요청의 세계(world.W)로 고른다. 세계 밖(배경 작업)은 ''"""
    def __init__(s, mk=dict): s.mk, s.d = mk, {}
    def c(s): k = world.W.get() or ''; return s.d[k] if k in s.d else s.d.setdefault(k, s.mk())
    def __getitem__(s, k): return s.c()[k]
    def __setitem__(s, k, v): s.c()[k] = v
    def __contains__(s, k): return k in s.c()
    def __iter__(s): return iter(s.c())
    def __len__(s): return len(s.c())
    def __bool__(s): return bool(s.c())
    def get(s, k, d=None): return s.c().get(k, d)
    def update(s, *a, **k): s.c().update(*a, **k)
    def pop(s, *a): return s.c().pop(*a)
    def keys(s): return s.c().keys()
    def items(s): return s.c().items()
    def values(s): return s.c().values()
    def clear(s): s.c().clear()


WKEYS = ('syncs', 'focus:', 'livecust:', 'pins:', 'envack')      # 세계마다 따로 저장하는 설정 키(동기화 이력 · 즐겨찾기 · 실시간 화면 구성)
def wkey(k):
    w_ = world.W.get()
    if w_ is None or not isinstance(k, str) or not any(k == z or z.endswith(':') and k.startswith(z) for z in WKEYS): return k
    return '%s@w%s' % (k, w_)
S.wkey = wkey
world.HUB = lambda: FAB
_get0 = S.get
def _wget(k, default=None):
    """세계 키(syncs@w2 …)에 값이 없으면 세계 전환 전(한 키에 모든 NSX)에 저장한 값을 이 세계 것만 골라 보인다(QA A-7).
    옛 값은 지우지 않는다(되돌리기 대비). 이 세계에서 새로 저장하면 그때부터 세계 키를 쓴다"""
    v = _get0(k, None)
    if v is None and isinstance(k, str) and world.W.get() is not None and wkey(k) != k: v = wlegacy(k)
    return default if v is None else v
S.get = _wget


def wlegacy(k):
    """세계 전환 전 형식(51f893d 까지)의 설정을 지금 세계 몫으로 나눈다. 없으면 None"""
    w_ = world.W.get(); tok = world.W.set(None)
    try: old = _get0(k, None)
    finally: world.W.reset(tok)
    if old is None: return None
    mine = lambda i: (world.of_ids([i.get('id') if isinstance(i, dict) else i]) or '1') == w_
    if k == 'syncs':      # 동기화 이력: 그때는 첫 NSX 기준 하나였다 — 세계 1 에만, 다른 NSX 줄 · 오류는 뺀다
        if w_ != '1' or not isinstance(old, list): return None
        nm = {str(n.get('name') or n.get('manager') or '') for n in (_get0('target') or {}).get('nsxs') or []} - {''}
        return [dict(z, insts=[i for i in z.get('insts') or [] if not i.get('px')], err=[e for e in z.get('err') or [] if not any(str(e).startswith(n + ':') for n in nm)]) if isinstance(z, dict) else z for z in old]
    if k.startswith('livecust:') and isinstance(old, dict):      # 종류별 설정(k)은 모든 세계 공통, 개체별(o)은 그 세계 개체만
        return dict(old, o={i: z for i, z in (old.get('o') or {}).items() if mine(i)}, k=old.get('k') or {})
    if k.startswith('pins:') and isinstance(old, list): return [i for i in old if mine(i)]
    if k.startswith('focus:') and isinstance(old, dict): return dict(old, sets=[dict(z, o=[o for o in z.get('o') or [] if mine(o)]) for z in old.get('sets') or []])
    return None
_aud0 = S.audit
def _waudit(who, what, **kw):
    """감사 기록에 세계(w)를 붙인다 — 감사 로그는 세계 밖(관리)이지만 어느 세계에서 한 일인지 열로 보인다"""
    k = world.W.get()
    if k is not None and 'w' not in kw: kw['w'] = k
    return _aud0(who, what, **kw)
S.audit = _waudit
certs.init(S.root)
JOBS = Jobs(S, lambda: FAB)
devices.BOOT, devices.TOUCH = JOBS.boot, JOBS.touch      # 짧은 조회 명령에 이 실행의 표식 · 닿은 장비 기록
import fsguard
GUARD = JOBS.guard = fsguard.Guard(S, lambda: FAB, lambda: sett())      # 장비 디스크 보호: 작업 전 · 작업 중 장비 파일 시스템 사용률(조회 전용)
diag.INST = JOBS.inst      # Traceflow ID에 이 어플라이언스 표식: 다른 Lynceus가 만든 것은 지우지 않는다
C = Captures(S, lambda: FAB, JOBS)
REC = Records(S)
KEYS = ('manager', 'nsx_user', 'nsx_pw', 'verify', 'same_edge', 'name', 'desc', 'fp', 'edge_user', 'edge_pw', 'edge_root_pw', 'host_pw', 'overrides', 'vc_root_pw')
SECRET = ('nsx_pw', 'edge_pw', 'edge_root_pw', 'host_pw', 'overrides', 'vc_root_pw')


def load():
    global FAB
    old, c = FAB, S.get('target'); FAB = Hub(S, c) if c else None      # 실행 중 메모리 고정(autopin)은 없앴다(QA PIN-N1). 1.0.0.0 이전 설정의 첫 고정은 pinboot 이 저장된 설정에 쓴다
    if FAB: FAB.jobs = JOBS; FAB.restore()
    if old: old.close()
    w = nworlds(c)
    if w != ff.L.get('worlds'): ff.set_worlds(w)      # 월드 수가 바뀌면 크기를 다시 판정한다(필요 자원이 월드 수만큼 늘어난다, ff.need)


def nworlds(c):
    """붙인 월드 수 = 등록한 NSX 인스턴스 수(첫 NSX + 추가 인스턴스). 월드 하나 = NSX 인스턴스 + 연결한 vCenter"""
    c = c or {}; return (1 if c.get('manager') else 0) + len(c.get('nsxs') or [])


import concurrent.futures as _cf
# 스레드 풀을 일의 종류마다 나눈다(QA M2). 한 종류가 몰려도 로그인 · 화면이 줄을 서지 않는다.
#   POOL  'off'   64  장비 I/O(SSH · NSX API · vCenter): 수 초~수 분. off()
#   FAST  'db'     8  DB 읽기 · 쓰기, 작은 파일 읽기 · 쓰기(감사 로그 화면, 기록 목록, 실시간 표본 저장 · 알림 판정): 밀리초. offdb()
#   CPU   'cpu'  2~8  CPU만 쓰는 일(트리 JSON, 지원 묶음 zip, Excel · CSV 만들기). CPU 수만큼(최소 2, 최대 8). offcpu()
#   LPOOL 'login'  2  로그인 암호 계산(PBKDF2). hashed()
#   GEN   'gen'   16  이벤트 루프 기본 실행기: aiohttp 응답 압축, AI 런타임 제어 등 run_in_executor(None)
#   tshark는 pkt.py의 슬롯(3)이 따로 제한한다. 합계 최대 98 스레드
POOL = _cf.ThreadPoolExecutor(64, thread_name_prefix='off')      # 기본 풀(CPU+4)은 Tiny에서 6개뿐이라 오래 걸리는 호출 몇 개가 앱 전체를 멈췄다
FAST = _cf.ThreadPoolExecutor(8, thread_name_prefix='db')
CPU = _cf.ThreadPoolExecutor(max(2, min(8, os.cpu_count() or 2)), thread_name_prefix='cpu')
GEN = _cf.ThreadPoolExecutor(16, thread_name_prefix='gen')
def _cx(f, a): c = contextvars.copy_context(); return lambda: c.run(f, *a)      # 실행기 스레드도 요청의 세계(world.W)를 본다
def off(f, *a): return asyncio.get_running_loop().run_in_executor(POOL, _cx(f, a))
def offdb(f, *a): return asyncio.get_running_loop().run_in_executor(FAST, _cx(f, a))
def offcpu(f, *a): return asyncio.get_running_loop().run_in_executor(CPU, _cx(f, a))
def room(need=1 << 30):
    """새 자료를 쓰기 전 여유 공간 확인: 디스크가 가득 차면 로그인 · 설정 저장까지 실패하므로 그 전에 멈춘다"""
    S.room(need)


def J(x, status=200):
    r = web.json_response(x, status=status, dumps=lambda o: json.dumps(o, ensure_ascii=False)); r.enable_compression(); return r      # 수천 개 목록도 수백 KB로 보낸다


RB_REG = []      # need() 를 거치는 모든 처리 함수: app() 이 기능 표(rbac.FN · MOD)에 빠진 것이 없는지 확인한다


def need(role):
    def deco(f):
        feat = RB_.feature(f); RB_REG.append(f); f._rbrole = role
        async def w(r):
            u = S.who(r.cookies.get('nt', ''))
            if not u: return J({'error': 'Login required'}, 401)
            if u.get('must') and f.__name__ not in ('me',): return J({'error': 'Change your password first'}, 403)
            if u.get('mfa_need') and f.__name__ not in ('me', 'mfa'): return J({'error': 'Set up two-step verification first', 'mfa_enroll': 1}, 403)
            if (r.method not in ('GET', 'HEAD') and f.__name__ != 'ping') or r.headers.get('Upgrade'): S.sessions.touch(r.cookies.get('nt', ''))      # 유휴 만료: 사용자가 한 동작(저장 · 실행 · 실시간 열기)만 활동으로 센다. 화면의 주기 조회(GET)는 세지 않는다(/api/ping이 입력 시각을 따로 알린다)
            r['u'] = u; r['adm'] = lambda feat: lvf(r, feat) >= 3; nowld_ = wpick(r, u)      # r['adm'](기능): 모듈 처리기 안의 관리자 판단도 그 기능 Full 기준(QA r2 결함 7)
            if f.__name__ not in RB_.OPEN:
                lv = RBA.level(u, feat, world.W.get(), lambda: S.user_groups(u['name']))
                if nowld_ and f.__name__ not in ('worlds_get', 'world_post', 'world_of'): return J({'error': 'No NSX instance is available to you. Contact an administrator', 'noworld': 1}, 403)
                if lv < RB_.NEEDLV[role]: return J({'error': 'Permission denied'}, 403)
            if world.W.get() == world.UN and (NSXAPI.match(r.path) or r.method == 'POST' and NSXPOST.match(r.path)): return J({'error': world.NONSX, 'nonsx': 1}, 409)      # QA A-6: 소속 없음 세계는 NSX 를 부르는 API 를 서버에서 막는다(첫 NSX 로 가지 않게)
            if r.path in CAPAPI and FAB:      # 버전별 기능 표: 이 세계 NSX 버전에서 끈 도구는 서버도 받지 않는다
                t_ = (fab().tree_ or {}); z_ = nsxcaps.table(t_.get('version') or '', world.W.get() != world.UN).get(CAPAPI[r.path]) or {}
                if z_.get('st') == 'off': return J({'error': '%s: %s' % (z_.get('name') or CAPAPI[r.path], z_.get('why')), 'cap': CAPAPI[r.path], 'min': z_.get('min'), 'cur': z_.get('cur')}, 409)
            return await f(r)
        return w
    return deco


CAPAPI = {'/api/tools/drops': 'drops'}      # 경로 → 기능 표 키(nsxcaps.ROWS)
NSXAPI = re.compile(r'/api/(tools/|dcmd|devapi/|edgesr|edgecli|edgeload|edgefo/analyze|cores/|ectopo/|cover/|lstruct|policy/|logical|trace|tep|find|diagnose|health|tail/|term/|probe|numarate)')      # 소속 없음 세계(NSX 없음)에서 거부: NSX · Edge 를 부르는 장비 API · 장비 명령 · 시계 점검 · 도구 · 터미널(nsxcaps.NSXPAGES 와 같은 범위)
NSXPOST = re.compile(r'/api/(cap|state|pkup)$')      # 같은 범위에서 새로 읽기(캡처 시작 · 구성 상태 저장)만. 저장된 목록 보기는 그대로


def wpick(r, u):
    """이 요청의 세계: 탭이 보낸 X-Lyn-W 머리 · ?w= · ?world= → 세션에서 고른 세계(POST /api/world) → 사용자가 마지막으로 본 세계 → 첫 NSX.
    NSX 가 하나뿐이면 세계를 두지 않는다(예전 그대로). 없는 세계를 고르면 첫 세계로(전환 메뉴가 바로잡는다)"""
    if not world.active(FAB): world.W.set(None); return
    ks = world.keys(FAB); tok = r.cookies.get('nt', ''); sess = S.sessions.get(tok) or {}
    for k in (r.headers.get('X-Lyn-W'), r.query.get('w'), r.query.get('world'), sess.get('w'), (S.get('wlast') or {}).get(u['name'])):
        if k is None or k == '': continue
        if k == '*':      # 관리 화면(통합)이 모든 인스턴스를 한 번에 볼 때만: 관리자 전용
            if u.get('role') == 'admin': world.W.set(None); r['w'] = None; return
            continue
        px = world.px_of(k)
        if px is not None and world.key_of(px) in ks and wallowed(u, world.key_of(px)): world.W.set(world.key_of(px)); r['w'] = world.key_of(px); return
    ok_ = [k for k in ks if wallowed(u, k)]      # QA r2 결함 9: No Access 세계로 들어가지 않는다(후보 · 기본값 모두)
    world.W.set((ok_ or ks)[0]); r['w'] = (ok_ or ks)[0]
    return not ok_      # 허용된 세계가 하나도 없다


async def Jbig(x):
    """큰 JSON 응답: 직렬화를 CPU 풀에서 하고 압축한다(이벤트 루프를 수십 ms 붙잡지 않게)"""
    b = await offcpu(lambda: json.dumps(x, ensure_ascii=False).encode())
    z = web.Response(body=b, content_type='application/json'); z.enable_compression(); return z

PYERR = re.compile(r"could not convert|invalid literal for|object is not|object has no attribute|unsupported operand|argument must be|takes \d+ positional|got an unexpected keyword|not supported between|is not subscriptable|NoneType|^Expecting |line \d+ column \d+|unhashable type|list index|string indices")


RAWNET = re.compile(r"HTTPS?ConnectionPool\(|Max retries exceeded|NewConnectionError|<urllib3\.|urllib3\.exceptions|_ssl\.c:\d+| object at 0x[0-9a-f]+")
DEV_CERTCHG = 'The device certificate changed, so Lynceus did not send the password. An administrator verifies and accepts the new fingerprint in Administration › Certificates, then tries again'
DEV_FAIL = 'The device could not be reached (%s). Check the device address and network in Administration › Integrations, then try again'


def deverr(e):
    """전역 장비 오류(502) 문구(SRCH9-N6): 직접 쓴 문구는 그대로, requests · urllib3 · ssl 원문(주소 · URL · 객체 주소)이 그대로 올라온 것만 neterr 고정 이유로 바꾼다"""
    m = str(e) or type(e).__name__
    if not RAWNET.search(m): return m
    import neterr
    r = neterr.why(e)
    if r.startswith('certificate changed'): return DEV_CERTCHG      # PIN: 주소 · 네트워크 확인이 아니라 새 지문 확인 · 수락
    return DEV_FAIL % (r if r in {x for _, x in neterr.REASONS} else 'Connection failed')


SECRET_W = r'(?:passw(?:or)?d|passphrase|pass|pwd|[_-]pw|token|secret|session[ _-]?id|authorization|cookie|xsrf|api[_-]?key|private[_-]?key|credential)'      # 이름 일부: j_password · JSESSIONID · X-XSRF-TOKEN · access_token · client_secret · x-api-key · nsx_pw · edge_root_pw(SECRET) 등
SECRET_K = r'(?:[\w-]{0,64}?%s[\w-]{0,64}|pw)' % SECRET_W      # 수량자 상한: 긴 단어 문자 연속에서 정규식 비용이 입력 길이의 제곱으로 늘지 않게(UXD11-N1)
_QV = r'(["\'])((?:\\.|(?!\2)[^\\\r\n]){0,512})\2'      # 따옴표 값(이스케이프된 따옴표 포함, 길이 상한)
_DS = [
    (re.compile(r'(?i)(//[^\s/@:]{1,64}:)[^\s/@]{1,256}@'), r'\1***@'),      # URL 사용자 정보 user:pw@
    (re.compile(r'(?<=[\w/.%-])\?[^\s\'"<>()]+'), ''),      # requests 는 질의 문자열까지 URL 전체를 예외 문장에 넣는다
    (re.compile(r'\?(?=[\w.%-]{1,64}=)[^\s\'"<>()]*'), ''),      # 공백 뒤 '?k=v'
    (re.compile(r'(?i)(["\']%s["\']\s*,\s*b?)%s' % (SECRET_K, _QV)), lambda m: m.group(1) + m.group(2) + '***' + m.group(2)),      # 헤더 튜플 ('Authorization', 'Basic …')
    (re.compile(r'(?i)(["\']?\b%s["\']?\s*(?:[:=]|%%3[dD])\s*b?)%s' % (SECRET_K, _QV)), lambda m: m.group(1) + m.group(2) + '***' + m.group(2)),      # 'Cookie': '…' · "token": "…" · password='…' · b'…'
    (re.compile(r'(?i)(<(%s)>)[^<]{0,512}(</\2>)' % SECRET_K), r'\1***\3'),      # <password>…</password>
    (re.compile(r'(?i)\b((?:proxy-)?(?:authorization|set-cookie|cookie|x-xsrf-token|x-api-key)\s*[:=]\s*)(?!b?["\']|\*\*\*)[^\r\n\'"&]{1,1024}'), r'\1***'),      # 헤더: 줄 끝까지(Basic … · Bearer … · a=b; c=d), ':' · '=' 둘 다
    (re.compile(r'(?i)(\b%s["\']?\s*(?:[:=]|%%3[dD])\s*b?["\']?)(?!\*\*\*)[^\s&;,\'"(){}\[\]<>%%]{1,512}' % SECRET_K), r'\1***'),      # 따옴표 없는 값 · 숫자 값 · 닫히지 않은 따옴표
]


def detsafe(e, n=800):
    """전역 502 error · detail 에 넣는 문장(QA UX-DETAIL · UXD11): URL 의 '?' 뒤(질의 문자열)와 user:pw@ 를 지우고
    Authorization · Cookie · X-XSRF-TOKEN · X-API-Key 헤더 값과 j_password · 세션 ID · token · password · secret · api key · private key ·
    credential · Lynceus 설정 키(*_pw) 값을 '***'로 가린다. 정규식 전에 4n 자로 잘라 처리 시간이 입력 길이에 묶이지 않는다(UXD11-N1)"""
    s = (str(e) or type(e).__name__)[:4 * n]
    for rx, to in _DS: s = rx.sub(to, s)
    return s[:n]

def pyerr(e):
    """오류 응답 문구: 직접 쓴 안내 문구는 그대로, 파이썬 내부 예외 문구(형 변환 · 속성 · 인자)는 일반 문구로 바꾼다"""
    m = str(e)
    return 'Invalid value in the request' if not m or PYERR.search(m) else m


_IPA = [0, None]


def ip_nets(txt):
    """접속 허용 주소 목록(쉼표 · 줄바꿈 구분, 단일 주소 또는 CIDR). 잘못된 값은 ValueError"""
    import ipaddress
    out = []
    for x in re.split(r'[\s,]+', str(txt or '').strip()):
        if not x: continue
        try: out.append(ipaddress.ip_network(x, strict=False))
        except ValueError: raise ValueError('Not an IP address or network: %s' % x[:60])
    if len(out) > 64: raise ValueError('Up to 64 addresses or networks')
    return out


def ip_allowed(ip):
    """설정 allow_ips 가 비었으면 모두 허용. 루프백(이 어플라이언스 안의 AI 도구 · 상태 점검)은 항상 허용. 설정은 2초 캐시"""
    import ipaddress, time as _t
    if _t.time() - _IPA[0] > 2:
        try: _IPA[1] = ip_nets((S.get('settings') or {}).get('allow_ips'))
        except Exception: _IPA[1] = None      # E4-09: 저장된 목록을 읽지 못하면 모두 허용하지 않고 루프백만(장비 콘솔 · SSH 에서 고친다)
        _IPA[0] = _t.time()
    if _IPA[1] == []: return True
    try: a = ipaddress.ip_address((ip or '').split('%')[0])
    except ValueError: return False
    if a.is_loopback: return True
    if _IPA[1] is None: return False
    if getattr(a, 'ipv4_mapped', None): a = a.ipv4_mapped
    return any(a in n for n in _IPA[1])


# 연결 고갈(Slowloris) 대비(E4-02): 주소 하나가 동시에 여는 연결 수 · 전체 연결 수 상한, 첫 요청 머리글 마감 시간.
# 로그인 전 공격이라 앱 미들웨어가 아니라 연결 단계(aiohttp RequestHandler)에서 끊는다. 루프백도 같은 상한을 받는다
CONN_PER_IP = int(os.environ.get('NT_CONN_PER_IP', 64)); CONN_MAX = int(os.environ.get('NT_CONN_MAX', 2000)); HDR_SEC = float(os.environ.get('NT_HDR_SEC', 20))
CONN = {}; CONN_N = [0]; CONN_DROP = {'per_ip': 0, 'total': 0, 'slow': 0}
def _conn_guard():
    from aiohttp import web_protocol as _wp
    if getattr(_wp.RequestHandler, 'connection_made', None) is getattr(_wp, '_lyn_cm', 0): return
    cm0, cl0 = _wp.RequestHandler.connection_made, _wp.RequestHandler.connection_lost      # RequestHandler 는 __slots__ 라 상태는 CONN_H(id → [주소, 요청 받음])에 둔다
    def cm(self, tr):
        cm0(self, tr)
        pe = tr.get_extra_info('peername'); ip = pe[0] if pe else ''
        st = CONN_H[id(self)] = [ip, False]; CONN[ip] = CONN.get(ip, 0) + 1; CONN_N[0] += 1
        if CONN[ip] > CONN_PER_IP or CONN_N[0] > CONN_MAX:
            CONN_DROP['per_ip' if CONN[ip] > CONN_PER_IP else 'total'] += 1; tr.abort(); return
        def late():
            if not st[1] and not tr.is_closing(): CONN_DROP['slow'] += 1; tr.abort()
        asyncio.get_event_loop().call_later(HDR_SEC, late)
    def cl(self, exc):
        st = CONN_H.pop(id(self), None)
        if st is not None:
            CONN_N[0] -= 1; CONN[st[0]] -= 1
            if CONN[st[0]] <= 0: CONN.pop(st[0], None)
        return cl0(self, exc)
    _wp.RequestHandler.connection_made, _wp.RequestHandler.connection_lost, _wp._lyn_cm = cm, cl, cm
CONN_H = {}


@web.middleware
async def guard(request, handler):
    r, h = request, handler
    st_ = CONN_H.get(id(getattr(r, "protocol", None)))
    if st_: st_[1] = True      # 첫 요청 머리글을 마감 시간 안에 다 보냈다
    if not ip_allowed(getattr(r, 'remote', None) or '127.0.0.1'): return web.Response(status=403, text='Access from this address is not allowed')
    if len(S.unsaved) > 15000 and r.method not in ('GET', 'HEAD') and r.path not in ('/api/login', '/api/logout', '/api/ping'):      # 감사 기록을 저장할 수 없으면 변경 작업을 멈춘다(D-04, 감사 저장 실패 대응)
        return J({'error': 'Audit records cannot be saved (storage full). Changes are blocked until space is freed'}, 503)      # 관리자 접속 IP 제한(국정원 보안기능확인서 TOE 접근)
    o = r.headers.get('Origin')
    if (r.method not in ('GET', 'HEAD') or r.headers.get('Upgrade')) and (not o or o != '%s://%s' % (r.scheme, r.host)):
        return J({'error': 'Request not allowed'}, 403)
    # 다른 사이트 · 같은 사이트의 다른 호스트에서 브라우저가 보낸 요청(<img src=…/api/health> 등): SameSite=Strict 는 사이트(등록 도메인) 단위라 같은
    # 도메인 아래 다른 웹에서는 쿠키가 실린다. Sec-Fetch-Site 가 없는 curl · 스크립트는 그대로 통과
    if r.path.startswith('/api/') and r.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'): return J({'error': 'Request not allowed'}, 403)
    try: resp = await h(r)
    except web.HTTPException: raise
    except PermissionError as e: resp = J({'error': str(e)}, 403 if r.get('u') else 401)      # 로그인한 사용자의 권한 거부는 403: 401이면 화면이 로그인 창으로 바뀐다
    except pkt.Busy as e: resp = J({'error': str(e), 'busy': True}, 503); resp.headers['Retry-After'] = '30'      # 분석 자리가 모두 찼다: 잘못된 요청(400)이 아니라 잠시 뒤 다시
    except json.JSONDecodeError: resp = J({'error': 'The request body is not valid JSON'}, 400)
    except KeyError as e: resp = J({'error': 'Missing field: %s' % str(e.args[0] if e.args else '')[:60]}, 400)
    except (ValueError, TypeError) as e: resp = J({'error': pyerr(e)}, 400)
    except Exception as e:
        if isinstance(e, OSError) and e.errno == 28 or 'disk is full' in str(e):      # 디스크가 가득 차 저장하지 못했다: 장비 오류(502)가 아니라 507과 할 일
            S.disk_error(e); resp = J({'error': 'The appliance disk is full, so this was not saved. Delete old captures, collections or recordings in Administration › Storage & Retention', 'disk_full': True}, 507)
        else:
            m_ = deverr(e); resp = J(dict({'error': detsafe(m_, 1000)}, **({'detail': detsafe(e)} if m_ != str(e)[:300] else {})), 502)      # 화면 문장은 deverr(라이브러리 원문만 고정 이유 · PIN 은 인증서 조치), 원문 예외는 접힌 기술 정보로만(QA SCN-02 · VIS-03), 둘 다 detsafe 로 비밀 값을 가린다(UXD11-N4)
    if not resp.prepared:
        st = r.path.startswith('/static/')
        resp.headers.update({'X-Build': BUILD, 'Cache-Control': ('public, max-age=31536000, immutable' if r.query.get('v') and resp.status == 200 else 'no-cache') if st else 'no-store'})      # 정적 파일: 빌드 번호를 붙인 주소(index.html)는 다시 묻지 않고, 그 밖은 ETag로 다시 확인(304)만 한다
    return resp


# 모든 응답(오류 · 정적 파일 · WebSocket 포함)에 붙는 보안 헤더. Server 헤더에서 버전을 뺀다
SECHDR = {'Strict-Transport-Security': 'max-age=31536000', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
          'Content-Security-Policy': "default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"}


async def sechdr(request, resp):
    resp.headers.update(SECHDR); resp.headers['Server'] = 'Lynceus'


# 로그인 암호 계산(PBKDF2)은 장비 작업 풀과 따로, 작은 전용 풀에서 한다. 인증 전 요청의 실패 한도(토큰 버킷, 실패한 로그인만 토큰을 쓴다):
#  - (계정, 주소)마다 분당 LIP_N번: 한 계정에 대한 추측을 늦춘다
#  - 주소마다 분당 LIP_ALL번: 같은 주소에서 계정 이름을 바꿔 가며 하는 추측을 늦춘다. 점프 서버 · VDI · NAT 뒤 사용자를 위해 더 크게 두고,
#    그 계정으로 이 주소에서 로그인에 성공한 적이 있으면(known_ip, 계정 잠금과 같은 기준) 이 한도는 보지 않는다(SEC-10:
#    같은 주소의 다른 사람이 없는 계정으로 실패를 쌓아 관리자 로그인을 막지 못하게)
LPOOL = _cf.ThreadPoolExecutor(2, thread_name_prefix='login')
LIP, LIP_N, LIP_ALL, LQ = {}, 10, 30, {'n': 0, 'max': 8}      # LQ: 동시에 계산 중이거나 기다리는 로그인 수의 상한
LIP_GC = {'t': 0.0, 'soft': 10000, 'hard': 50000, 'every': 10}      # 버킷 표 정리: soft개를 넘으면 every초에 한 번만 훑고, hard를 넘으면 오래된 것부터


def lip_take(ip, now=None, peek=False, name=None):
    """토큰 버킷. name 없음 = 주소 버킷(분당 LIP_ALL개), name 있음 = (계정, 주소) 버킷(분당 LIP_N개). 남은 토큰이 없으면 False.
    peek: 확인만 하고 쓰지 않으며 없는 버킷을 만들지도 않는다(인증 전 요청이 이름마다 표를 키우지 못하게 — QA 재검 N-2.
    버킷은 실패한 로그인(lip_fail)에서만 생기고, 실패는 주소 한도에 묶인다)"""
    key, N = (ip, LIP_ALL) if name is None else ((str(name).lower(), ip), LIP_N)
    now = now or time.time()
    if key not in LIP:
        if peek: return True
        LIP[key] = (N, now)
    t, at = LIP[key]; t = min(N, t + (now - at) * N / 60)
    if t < 1: LIP[key] = (t, now); return False
    LIP[key] = (t if peek else t - 1, now)
    if not peek: lip_gc(now)
    return True


def lip_gc(now):
    """가득 찬 버킷(1분 넘게 시도 없음)을 지운다. 표가 soft개 이하이면 하지 않고, 넘어도 every초에 한 번만(요청마다 전체를 훑지 않게)"""
    if len(LIP) <= LIP_GC['soft'] or now - LIP_GC['t'] < LIP_GC['every']: return
    LIP_GC['t'] = now
    for k in [k for k, (t_, a_) in LIP.items() if now - a_ > 60]: LIP.pop(k, None)
    if len(LIP) > LIP_GC['hard']:
        for k, _ in sorted(LIP.items(), key=lambda z: z[1][1])[:len(LIP) - LIP_GC['soft']]: LIP.pop(k, None)


def lip_fail(ip, name):
    """로그인 실패 한 번: 주소 버킷과 (계정, 주소) 버킷에서 토큰을 하나씩"""
    lip_take(ip); lip_take(ip, name=name)


def lip_refund(ip): t, at = LIP.get(ip, (LIP_ALL, time.time())); LIP[ip] = (min(LIP_ALL, t + 1), at)


def lip_known(name, ip):
    """이 계정으로 이 주소에서 로그인에 성공한 적이 있는가(로컬 이름 그대로, 디렉터리 계정은 대소문자 무시 · S.known_ip와 같은 규칙)"""
    try: return S.known_ip(name, ip) or S.known_ip(extauth.lockname(name), ip)
    except Exception: return False


async def hashed(f, *a):
    """암호 계산이 필요한 호출을 전용 풀에서. 대기열이 차면 바로 거절한다"""
    if LQ['n'] >= LQ['max']: raise web.HTTPTooManyRequests(text=json.dumps({'error': 'Too many logins are in progress. Try again in a few seconds'}), content_type='application/json')
    LQ['n'] += 1
    try: return await asyncio.get_running_loop().run_in_executor(LPOOL, f, *a)
    finally: LQ['n'] -= 1


async def login(r):
    try: b = await r.json()
    except ValueError: b = None
    if not isinstance(b, dict) or not isinstance(b.get('name'), str) or not isinstance(b.get('pw'), str): return J({'error': 'Invalid request'}, 400)
    ip0 = r.remote or ''      # 주소 한도를 먼저(넘었으면 이름 버킷은 보지도 만들지도 않는다), 그다음 (계정, 주소) 한도
    if not lip_take(ip0, peek=True) and not lip_known(b['name'][:128], ip0): return J({'error': 'Too many failed logins from this address. Wait a minute and try again'}, 429)
    if not lip_take(ip0, peek=True, name=b['name'][:128]): return J({'error': 'Too many failed logins for this account from this address. Wait a minute and try again'}, 429)
    # 업데이트 전에 열어 둔 화면은 로그인해도 옛 코드가 계속 돈다. 브라우저에서 온 요청만 확인한다
    if r.headers.get('Sec-Fetch-Mode') and r.headers.get('X-Client-Build') != BUILD: raise PermissionError('Lynceus was updated. Reload this page (Ctrl+F5 or Cmd+Shift+R), then log in')
    if len({s['name'] for s in S.sessions.values() if s['exp'] > time.time()} - {b['name']}) >= ff.L['users']: raise PermissionError('This size (%s) allows %d concurrent users' % (ff.L['name'], ff.L['users']))
    nm0 = str(b['name'])[:128]; loc = S.q('select ext from user where name=?', nm0)
    if (not loc or loc[0]['ext']) and LDIR.enabled():      # 로컬 계정이 먼저: 로컬 이름이 아니면 디렉터리(LDAP · AD)로
        t = await ext_login(r, nm0, str(b['pw'])[:1024], str(b.get('otp') or '')[:16])
        if not isinstance(t, str): return t
        x = J({'ok': 1}); x.set_cookie('nt', t, httponly=True, secure=True, samesite='Strict', max_age=sett()['session_h'] * 3600); return x
    try: t = await hashed(S.login, nm0, str(b['pw'])[:1024], r.remote, str(b.get('otp') or '')[:16])
    except web.HTTPException: raise
    except MFANeed as e: return J({'error': str(e), 'mfa': 1}, 401)
    except Exception as e:      # 실패한 로그인도 감사 로그에(잠금 원인 추적). 없는 계정 이름은 남기지 않는다(이름 칸에 암호를 넣은 경우 감사 로그 · 지원 묶음에 들어간다)
        lip_fail(ip0, nm0)
        nm = str(b.get('name'))[:64]
        if not S.q('select 1 from user where name=?', nm): nm = '(unknown account)'
        S.audit(nm, 'login.fail', ip=r.remote, why=str(e)[:120]); raise
    S.audit(b['name'], 'login', ip=r.remote)
    x = J({'ok': 1}); x.set_cookie('nt', t, httponly=True, secure=True, samesite='Strict', max_age=sett()['session_h'] * 3600); return x



MFA_PEND = {}      # 등록 중인 비밀 값(확인 전, 10분)


@need('viewer')
async def mfa(r):
    """내 2단계 인증(TOTP). GET: 상태. POST do=begin(새 비밀 값 · otpauth 주소) · confirm(code: 앱이 보여 준 코드로 등록 완료) · off(code: 지금 코드로 해제, 필수인 역할은 해제 불가)"""
    me_ = r['u']['name']; req = S.mfa_required(r['u']['role'])
    if r.method == 'GET': return J({'on': bool(await offdb(S.mfa_secret, me_)), 'required': req})
    b = await r.json(); w = b.get('do') if isinstance(b, dict) else None; now = time.time()
    if w == 'begin':
        sec = base64.b32encode(secrets.token_bytes(20)).decode().rstrip('='); MFA_PEND[me_] = (sec, now + 600)
        return J({'secret': sec, 'uri': 'otpauth://totp/Lynceus:%s?secret=%s&issuer=Lynceus&algorithm=SHA1&digits=6&period=30' % (urllib.parse.quote(me_), sec)})
    if w == 'confirm':
        p_ = MFA_PEND.get(me_)
        if not p_ or p_[1] < now: raise ValueError('The setup expired. Start again')
        if not S.mfa_verify(me_, b.get('code'), p_[0]): raise ValueError('Incorrect code. Check that the time on the phone is correct and enter the current code')
        await offdb(S.mfa_set, me_, p_[0]); MFA_PEND.pop(me_, None); S.audit(me_, 'mfa.on', ip=r.remote); return J({'ok': 1})
    if w == 'off':
        if req: raise PermissionError('Two-step verification is required for your role by the security policy')
        if not S.mfa_verify(me_, b.get('code')): raise ValueError('Incorrect code')
        await offdb(S.mfa_set, me_, ''); S.audit(me_, 'mfa.off', ip=r.remote); return J({'ok': 1})
    raise ValueError('Invalid request')


async def logout(r):
    u_ = S.sessions.pop(r.cookies.get('nt', ''), None)
    if u_: S.audit((u_ or {}).get('name', '?') if isinstance(u_, dict) else '?', 'logout', ip=r.remote)      # 로그아웃도 감사 기록(A-07)
    x = J({'ok': 1}); x.del_cookie('nt', path='/', secure=True, httponly=True, samesite='Strict'); return x


@need('viewer')
async def me(r): return J({'name': r['u']['name'], 'role': r['u']['role'], 'ext': bool(r['u'].get('ext')), 'ready': bool(FAB), 'must': bool(r['u'].get('must')), 'mfa_need': bool(r['u'].get('mfa_need')), 'version': VER, 'build': BUILD, 'ff': ff.L['name'], 'ffai': {'on': bool(ff.L.get('ai')), 'cpu': ff.L.get('ai_cpu'), 'ram': ff.L.get('ai_ram')}, 'disk': S.disk_state(), 'efo': edgefo.enabled(), 'levels': RBA.levels(r['u'], world.W.get(), lambda: S.user_groups(r['u']['name'])), 'allw': adm_all(r)})      # disk: 화면 머리 알림(가득 참 · 1 GB 미만)


@need('viewer')
async def worlds_get(r):
    """전환 메뉴: 세계 목록(이름 · 환경 · 사이트 · 색 · Manager · 버전 · 상태 · 마지막 동기화 · vCenter · 알림 수)과 지금 세계.
    다른 세계의 내용은 보내지 않고 존재와 알림 수만 알린다"""
    if not FAB: return J({'worlds': [], 'current': None, 'active': False})
    meta = S.get('wmeta') or {}; cur = world.W.get(); L = []
    def one(k):
        tok = world.W.set(k)
        try:
            z = world.info(FAB, k, meta)
            try: al = len([1 for i, a_ in ALR.active().items() if wof_rule(i) == k])
            except Exception: al = None
            z['alerts'] = al; z['alarms'] = nsx_open(k); return z
        finally: world.W.reset(tok)
    u = r['u']; adm = adm_(r, 'integration')      # 주소 · 오류 원문: 장비 연동 Full
    for k in [k for k in world.keys(FAB) if wallowed(u, k)]:
        try: L.append(await off(one, k))
        except Exception as e: L.append({'id': k, 'key': k, 'name': k, 'state': 'failed', 'err': str(e)[:200], 'vcenters': [], 'nsx_host': '', 'nsx_version': ''})
    if cur is None and L: L[0]['single'] = 1
    try: vsum = await off(world.vcsum, FAB)      # D-2: 통합 화면 vCenter 표(모든 세계) — vCenter 마다 한 번
    except Exception: vsum = []
    seen = {v['id'] for z in L for v in z.get('vcenters') or []}; vsum = [z for z in vsum if z['id'] in seen]      # 볼 수 있는 세계(wallowed)의 vCenter 만
    if not adm: L, vsum = wpublic(L, cur), [dict(z, error=1 if z.get('error') else None) for z in vsum]      # 관리자가 아니면 주소 · 오류 원문을 보내지 않는다
    return J({'worlds': L, 'vcsum': vsum, 'current': cur if cur is not None else (L[0]['id'] if L else None), 'active': world.active(FAB), 'envs': world.ENVS, 'caps': nsxcaps.table((next((z for z in L if z['id'] == cur), L[0] if L else {}) or {}).get('nsx_version', ''), cur != world.UN)})


def wpublic(L, cur):
    """관리자가 아닌 사용자에게 보내는 세계 목록: 이름 · 상태 · 개수만. Manager 주소 · vCenter 주소 · 오류 원문은 빼고,
    다른 세계의 vCenter 는 이름도 빼고 개수(nvc)만(QA: viewer 에게 다른 세계 주소가 보이던 누출). 지금 세계 vCenter 이름은 그 세계 트리에도 있다"""
    o = []
    for z in L:
        z = dict(z, err='', nvc=len(z.get('vcenters') or []))
        if z.get('id') != cur:
            if z.get('nsx_host') and str(z.get('name') or '').strip().lower() == str(z['nsx_host']).strip().lower(): z['name'] = 'NSX instance %s' % z.get('id')      # 이름을 정하지 않아 Manager 주소가 이름인 세계
            z['nsx_host'] = ''; z['vcenters'] = []
        else: z['vcenters'] = [{k: v for k, v in x.items() if k not in ('addr', 'error')} for x in z.get('vcenters') or []]
        o.append(z)
    return o

def nsx_open(k):
    """세계 k 의 열린 NSX 알람 수(마지막으로 받아 둔 알람 기준 — 장비를 부르지 않는다). 받은 적 없으면 None"""
    tok = world.W.set(k)
    try:
        lastload(); a_ = LAST.get('alarms')
        if not isinstance(a_, dict): return None
        L = a_.get('rows') if isinstance(a_.get('rows'), list) else a_.get('alarms') if isinstance(a_.get('alarms'), list) else None
        if L is None: return a_.get('open') if isinstance(a_.get('open'), int) else None
        return sum(1 for x in L if isinstance(x, dict) and str(x.get('status') or x.get('st') or 'OPEN').upper() not in ('RESOLVED', 'SUPPRESSED'))
    except Exception: return None
    finally: world.W.reset(tok)


def wof_rule(i):
    """알림 규칙 i 의 세계(규칙 개체 ID 의 인스턴스 표시)"""
    try: z = (RULEW.get('m') or {}).get(i)
    except Exception: z = None
    if z is None:
        RULEW['m'] = {x['id']: world.of_ids([x.get('obj')]) or '1' for x in S.q('select id, obj from arule')}; z = RULEW['m'].get(i, '1')
    return z


RULEW = {}


@need('viewer')
async def world_post(r):
    """이 세션(과 사용자의 마지막 선택)의 세계를 고른다. 탭마다 다른 세계는 화면이 주소(#w=)와 X-Lyn-W 머리로 따로 보낸다"""
    b = await r.json(); k = str(b.get('id') if b.get('id') is not None else '')
    if not world.active(FAB): return J({'ok': 1, 'current': None})
    px = world.px_of(k)
    if px is None or world.key_of(px) not in world.keys(FAB): raise ValueError('NSX instance not found')
    k = world.key_of(px); sess = S.sessions.get(r.cookies.get('nt', ''))
    if isinstance(sess, dict): sess['w'] = k
    tok = world.W.set(None)
    try: wl = dict(S.get('wlast') or {}); wl[r['u']['name']] = k; await offdb(S.put, 'wlast', wl)
    finally: world.W.reset(tok)
    return J({'ok': 1, 'current': k})


@need('viewer')
async def world_of(r):
    """개체 ID 가 있는 세계 키(D-1: 세계 표시 없는 북마크 · 알림 링크 · 옛 링크). 모든 세계의 색인을 보지만 응답은 세계 키 · 이름만.
    지금 세계에 있으면 here=1. 세계를 고를 수 있는 사용자(wpick 과 같은 규칙)만 — 세계별 권한이 생기면 wallowed 에서 거른다"""
    i = str(r.query.get('id') or '')[:300]
    if not FAB or not world.active(FAB) or not i: return J({'w': None})
    cur = world.W.get()
    def find():
        ks = [k for k in world.keys(FAB) if wallowed(r['u'], k)]; g = world.of_ids([i], FAB)
        for k in ([cur] if cur in ks else []) + ([g] if g in ks and g != cur else []) + [k for k in ks if k not in (cur, g)]:
            tok = world.W.set(k)
            try:
                if i in world.get(FAB, k).idx: return k
            finally: world.W.reset(tok)
        return None
    k = await off(find)
    if k is None: return J({'w': None})
    try: nm = world.info(FAB, k, S.get('wmeta') or {})['name']
    except Exception: nm = k
    return J({'w': k, 'name': nm, 'here': 1 if k == cur else 0})


def wallowed(u, k):
    """사용자 u 가 세계 k 를 볼 수 있는가: 그 세계에서 인벤토리 Read 이상(No Access 를 준 세계는 전환 메뉴에 보이지 않는다)"""
    return RBA.level(u, 'inventory', k, lambda: S.user_groups(u['name'])) >= 1


@need('admin')
async def worldmeta_post(r):
    """통합 화면: 세계(NSX 인스턴스 · 소속 없는 vCenter)의 환경 표식(운영 · 개발 · 스테이징 · DR · 시험 · 직접 입력) · 사이트 · 색"""
    b = await r.json(); k = str(b.get('id') or '')
    if world.px_of(k) is None: raise ValueError('NSX instance not found')
    k = world.key_of(world.px_of(k)); env = str(b.get('env') or '').strip()[:24]; site = str(b.get('site') or '').strip()[:60]; col = str(b.get('color') or '').strip()
    if col and not re.fullmatch(r'#[0-9a-fA-F]{6}', col): raise ValueError('Pick a colour such as #c0392b')
    tok = world.W.set(None)
    try: m = dict(S.get('wmeta') or {}); m[k] = {'env': env, 'site': site, 'color': col}; S.put('wmeta', m)
    finally: world.W.reset(tok)
    S.audit(r['u']['name'], 'world.meta', id=k, env=env, site=site, color=col); return J({'ok': 1})


@need('admin')
async def vcworld_post(r):
    """통합 화면: 어느 NSX 에도 연결되지 않은 vCenter 의 세계를 정한다(id: vCenter, w: 세계 키 · 빈 값이면 지정 해제)"""
    b = await r.json(); vid = str(b.get('id') or ''); k = str(b.get('w') or '')
    busy_reload()      # QA A-9: 캡처 · 동기화 중에는 허브를 다시 만들지 않는다(commit 과 같은 규칙)
    c = S.get('target') or {}
    if not any(v['id'] == vid for v in c.get('vcenters') or []): raise ValueError('vCenter not found')
    pin = dict(S.get('vcpin') or {})
    if k:
        px = world.px_of(k)
        if px is None or px == world.UN or not FAB or not FAB.by_px(px): raise ValueError('NSX instance not found')
        pin[vid] = px
    else: pin.pop(vid, None)
    e = vc_world_over(c, S.get('vcpin') or {}, c, pin)      # C-VCWORLD: 받는 NSX 인스턴스의 한도(지정 해제로 compute manager 대조 소속에 돌아가는 경우도)
    if e: raise ValueError(e)
    S.put('vcpin', pin); S.audit(r['u']['name'], 'world.vcenter', vcenter=vid, to=k or '(unassigned)'); load(); return J({'ok': 1})


@need('viewer')
async def caps_get(r):
    """버전별 기능 표: 이 세계 NSX 버전으로 명령 · API · 탭을 쓸 수 있는지(안 되면 이유 한 줄)"""
    t = fab().tree_ if FAB else None
    return J({'version': (t or {}).get('version') or '', 'caps': nsxcaps.table((t or {}).get('version') or '', world.W.get() != world.UN)})


# ── 세계 경계: 세계 밖에 하나로 저장되는 기록(캡처 · 수집 · 상태 · 기록 · 알림 · 번들 · 실행 중 작업 · 장비 호출)을 지금 세계 것만 ──
def WF(): return fab() if FAB else None


def wmine(i):
    """개체 ID i 가 지금 세계의 것인가(세계가 없으면 늘 참). 인벤토리에 있으면 그 세계, 없으면 ID 앞 인스턴스 표시로"""
    k = world.W.get()
    if k is None or not i: return True
    i = str(i).split('#')[0]
    if i.startswith('top:'): i = i[4:]
    try:
        if i in fab().idx: return True
    except Exception: pass
    return (world.of_ids([i]) or '1') == k      # 소속 없음 개체는 'u'(QA A-8: 세계 1 알림 · 기록 · 배지에 섞이지 않는다)


def wrec(d, ids=None):
    """기록 하나(사전)가 지금 세계의 것인가: 저장할 때 붙인 w, 없으면 담긴 개체 ID, 그것도 없으면 장비 주소로, 모두 없으면 첫 세계"""
    k = world.W.get()
    if k is None or not isinstance(d, dict): return True
    if d.get('w') is not None: return str(d['w']) == k
    ids = [z for z in (ids if ids is not None else wids(d)) if z]
    if ids: return any(wmine(z) for z in ids)
    devs = [z for z in (d.get('addr'), d.get('dev'), d.get('edge'), d.get('ip')) if isinstance(z, str) and z]
    if devs: F = wforeign(); return not any(z in F for z in devs)
    return k == '1'


def wids(d):
    o = list(d.get('ids') or [])
    for key in ('points', 'objs', 'targets'):
        o += [z.get('id') or z.get('base') for z in d.get(key) or [] if isinstance(z, dict)]
    for key in ('obj', 'tid', 'oid'):
        if isinstance(d.get(key), str): o.append(d[key])
    return o



def waud(x):
    """감사 기록 한 줄이 지금 세계에서 한 일인가(세계 전환 뒤 기록에는 w 가 있다. 그 전 기록 · 세계 밖 일은 세계 화면에 보이지 않는다)"""
    k = world.W.get()
    if k is None: return True
    try: return str((json.loads(x.get('detail') or '{}') or {}).get('w')) == k
    except ValueError: return False



def nsx_sum():
    """NSX 알람 정의 요약 — 세계가 있으면 그 NSX 것만(다른 NSX 의 이름 · 읽기 상태는 보내지 않는다)"""
    d = nsxdefs.DEFS.summary()
    if world.W.get() is None: return d
    if world.W.get() == world.UN: return dict(d, inst={}, by={})      # NSX 없는 세계
    px = WF().fabs[0].px
    return dict(d, inst={p: v for p, v in d['inst'].items() if p == px}, by={p: v for p, v in d['by'].items() if p == px})


WDEV = {}


def wdevs(k):
    """세계 k 의 장비 표식(Manager · Edge · 호스트 · vCenter 의 주소와 이름). 인벤토리가 바뀔 때만 다시 만든다"""
    w = world.get(FAB, k); t = w.tree_ or {}; key = (id(w.fabs[0].tree_), t.get('t'), len(t.get('hosts') or ()))
    z = WDEV.get(k)
    if z and z[0] == key: return z[1]
    o = {w.c.get('manager') or ''}
    for x in (t.get('mgr') or []) + (t.get('edges') or []) + (t.get('hosts') or []):
        i_ = x.get('id') or ''; u_ = i_.split(':', 1)[-1]; o |= {x.get('ip') or '', x.get('name') or '', i_ if len(i_) > 8 else '', u_ if len(u_) >= 32 and u_.count('-') == 4 else ''}      # 개체 ID(edge:<uuid>)와 맨 uuid 도 표식(실행 중 작업이 Edge 를 ID 로만 가리킬 때). 짧은 값('1' 같은 세계 키와 겹칠 수 있음)은 넣지 않는다
    for v in list(w.vcs.values()): o |= {v.c.get('addr') or '', v.c.get('name') or ''}
    o.discard(''); WDEV[k] = (key, o); return o


def wforeign():
    """다른 세계에만 있는 장비 표식(지금 세계에도 있는 같은 이름은 뺀다)"""
    k = world.W.get()
    if k is None or not world.active(FAB): return set()
    mine = wdevs(k); o = set()
    for j in world.keys(FAB):
        if j != k: o |= wdevs(j)
    return o - mine


def wscrub(o, F=None):
    """응답 안의 목록에서 다른 세계 장비를 가리키는 줄(사전)을 뺀다 — 실행 중 작업 · 장비 호출처럼 장비 주소로만 세계를 아는 것"""
    if F is None: F = wforeign()
    k_ = world.W.get()
    if not F and k_ is None: return o
    def bad(x): return k_ is not None and x.get('_wk') not in (None, k_) or any(isinstance(v, str) and v in F for v in x.values()) or any(isinstance(t, dict) and bad(t) for key in ('targets', 'by') for t in (x.get(key) or []) if isinstance(x.get(key), list))
    if isinstance(o, list): return [wscrub(x, F) for x in o if not (isinstance(x, dict) and bad(x))]
    if isinstance(o, dict): return {a: wscrub(v, F) for a, v in o.items()}
    return o


def fab():
    """지금 요청의 세계(World — 그 NSX 하나와 그 vCenter 만 보이는 Hub). 세계가 없으면(NSX 하나 · 배경 작업) 전체 허브"""
    if not FAB: raise ValueError('Register NSX in Integrations first')
    k = world.W.get()
    if k is None or not world.active(FAB): return FAB
    try: return world.get(FAB, k)
    except ValueError:
        return world.get(FAB, world.keys(FAB)[0])


@need('viewer')
async def tree(r):
    fab()
    if r.query.get('refresh'): await sync_run(r['u']['name'], 'all')
    f = fab()
    if not f.tree_: return J({'none': 1})
    for F in getattr(f, 'fabs', None) or [f]:      # 암호를 잊었거나 30일이 지난 호스트는 바로 'ESX root 로그인 필요'로(다시 시작할 때와 같은 표시)
        if hasattr(F, '_relogin_mark'): F._relogin_mark()
    devices.bg_refresh(f)      # STATE-N1 · N2: Edge 포트 · 호스트 NIC · VM 전원 다시 읽기는 백그라운드(응답을 기다리게 하지 않음, QA S1). 바뀐 값은 다음 트리 요청에 실린다
    T_ = f.tree_; k = (sum(getattr(F, 'lk_v', 0) for F in getattr(f, 'fabs', None) or [f]), id(T_), T_.get('t'), len(f.idx), hash(tuple((x.get('via'), x.get('lazy'), x.get('nossh'), x.get('error'), x.get('why'), len(x.get('children') or ())) for x in T_.get('edges', []) + T_.get('hosts', [])) + tuple((x.get('st'), x.get('why')) for x in T_.get('mgr') or []) + tuple((e.get('nst'), e.get('nwhy'), tuple((c.get('ha'), c.get('lbst'), c.get('vsdown')) for c in e.get('children') or [] if c.get('kind') in ('sr', 'lb'))) for e in T_.get('edges', [])) + tuple((h.get('st'), h.get('why')) for h in T_.get('hosts', []))))      # 동기화 · 호스트 읽기(load_host) · 장비 로그인으로 바뀐 것이 있으면 다시 만든다(장비 수만큼만 훑는다)
    if TREEC.get('k') != k:
        def mk(): return json.dumps(dict(f.tree_, vc={a: {x: y for x, y in v.items() if x not in ('vms',)} | {'nvm': len(v.get('vms', []))} for a, v in (f.tree_.get('vc') or {}).items()}), ensure_ascii=False).encode()
        TREEC.update(k=k, b=await offcpu(mk))      # 124k 개체에서 약 100 ms: 이벤트 루프 밖에서, 동기화 사이에는 한 번만
    x = web.Response(body=TREEC['b'], content_type='application/json'); x.enable_compression(); return x


SR_LOCK = {}      # 세계마다 진행 중인 새로 고침(같은 요청은 함께 기다린다) · 마지막 끝난 시각
SR_MIN = 10       # 새로 고침 최소 간격(초): 그 안에 다시 누르면 방금 읽은 결과를 돌려준다
SR_AUTO = 28      # 자동 다시 읽기의 재사용 창(화면 주기 30초보다 조금 짧게)


@need('viewer')
async def state_read(r):
    """새로 고침 단추: 장비 상태(Manager 클러스터 · Edge 전송 노드 · SR HA · LB · Edge 포트 · 호스트 연결 · VM 전원 · vCenter 알람)를 지금 다시 읽는다(읽기 전용).
    단일 실행: 진행 중이면 그 결과를 함께 기다리고, 10초 안의 반복은 방금 결과를 돌려준다. 실패한 장비와 이유를 돌려준다"""
    try: auto = bool((await r.json() or {}).get('auto')) if r.can_read_body else False      # 본문은 맨 앞에서(아래 fut 검사 · 등록 사이에 await 가 없어야 두 요청이 함께 읽기를 시작하지 않는다)
    except Exception: auto = False
    f = fab()
    if not f.tree_: return J({'none': 1})
    wk = getattr(f, 'key', None) or id(f); z = SR_LOCK.get(wk) or {}
    if z.get('fut') and not z['fut'].done(): return J(dict(await asyncio.shield(z['fut']), shared=1))
    if z.get('res') and time.time() - z.get('t', 0) < (SR_AUTO if auto else SR_MIN): return J(dict(z['res'], recent=1))      # 화면 자동 다시 읽기(30초)는 30초 안의 결과를 같이 쓴다 — 탭이 여러 개여도 장비 조회는 주기당 한 번
    def rd():
        err = []
        for F in getattr(f, 'fabs', None) or [f]:
            nm = getattr(F, 'name', '') or getattr(F, 'px', '') or 'NSX'
            for lbl, fn in (('NSX Manager cluster', lambda: devices.mgr_state(F, force=True)), ('NSX state', lambda: devices.nsx_state(F, force=True)), ('Edge ports', lambda: devices.refresh_links(F)), ('Hosts', lambda: devices.host_state(F, force=True))):
                try: fn()
                except Exception as x: err.append('%s: %s' % (lbl, str(x)[:160]))
            c = getattr(F, 'mclu', None) or {}
            if c.get('err'): err.append('NSX Manager cluster: %s' % c['err'][:160])
            err += list((getattr(F, 'nst', None) or {}).get('err') or [])[:20]
            err += ['vCenter %s: %s' % (k, v.get('err', '')[:160]) for k, v in (getattr(F, 'vcerr', None) or {}).items()]
        return {'ok': 1, 't': time.time(), 'err': err}
    fut = asyncio.get_running_loop().create_future(); SR_LOCK[wk] = {'fut': fut}
    task = asyncio.ensure_future(off(rd))      # 읽기는 요청과 떼어 둔다: 첫 요청이 끊겨도(CancelledError) 읽기는 끝나고 fut 에 결과가 들어간다
    def done(t):
        try: res = t.result()
        except BaseException as x: res = {'ok': 0, 't': time.time(), 'err': [str(x)[:200] or type(x).__name__]}
        SR_LOCK[wk] = {'res': res, 't': time.time()}
        if not fut.done(): fut.set_result(res)
    task.add_done_callback(done)
    return J(dict(await asyncio.shield(fut)))


TREEC = WD()      # 직렬화한 트리(바이트), 세계마다


SY = WD(lambda: {'run': False, 'step': '', 'err': '', 't0': 0, 'id': 0})      # 동기화 상태, 세계마다(세계마다 따로 동기화한다)


async def sync_run(who, scope):
    if SY['run']: raise ValueError('A sync is already running')
    w = 60 - (time.time() - SY.get('end', 0))
    if w > 0 and fab().tree_: raise ValueError('The inventory was just synced. Try again in %d seconds' % (w + 1))
    fab().sstop.clear()
    if scope not in ('all', 'nsx') and scope not in fab().vcs and not (scope.startswith('nsx:') and fab().by_px(scope[4:])): raise ValueError('Object not found')
    SY.update(run=True, step='Starting', err='', t0=time.time(), id=SY['id'] + 1)
    try:
        async with app_lock():
            d = await off(fab().sync, scope, lambda s: SY.update(step=s)); d['who'] = who; h = (S.get('syncs') or [])[:99]; await offdb(S.put, 'syncs', [d] + h); S.audit(who, 'inventory.sync', scope=scope, sec=d['sec'], api=d['api'], ssh=d['ssh'], vc=d['vc'], **({'errors': len(d['err']), 'why': [str(z)[:200] for z in d['err'][:10]]} if d.get('err') else {}))
            await offdb(conn_note, scope, d)
            try: await offdb(vc_over_note)      # 감사 기록이 실패해도 동기화는 성공. C-VCWORLD:
            except Exception: pass
            # 동기화로 소속이 드러나 한 NSX 인스턴스의 vCenter 수가 한도를 넘으면(또는 다시 한도 안이면) 상태가 바뀔 때만 감사 기록
            if scope in ('all', 'nsx') or scope.startswith('nsx:'):      # NSX 알람 정의(판정 기준)도 새로 읽는다. 읽기만 하고, 실패해도 동기화는 성공
                try: SY.update(step='Reading NSX alarm definitions'); await off(nsxdefs.DEFS.refresh, fab())
                except Exception: pass
            return d
    except Exception as e:
        SY['err'] = str(e) or type(e).__name__; await offdb(S.put, 'syncs', [{'t': time.time(), 'scope': scope, 'sec': round(time.time() - SY['t0'], 1), 'who': who, 'fail': SY['err']}] + (S.get('syncs') or [])[:99])
        S.audit(who, 'inventory.sync', scope=scope, sec=round(time.time() - SY['t0'], 1), fail=SY['err'][:300])      # SCN-03: 실패한 동기화도 감사 기록에 남긴다
        if not (FAB and fab().sstop.is_set()): await offdb(conn_note, scope, None, SY['err'])      # 사용자가 취소한 것은 연결 상태를 바꾸지 않는다(이 세계의 취소만 — QA A-11)
        raise
    finally: SY['run'] = False; SY['end'] = 0 if FAB and fab().sstop.is_set() else time.time()


def conn_note(scope, d=None, err=''):
    """SCN-03: 계정(NSX Manager · vCenter)마다 마지막 동기화 결과를 저장한다(S 'connstate').
    키 nsx:<표시>(첫 NSX는 'nsx:') · vc:<id>. 값: state ok | fail | unk, t(이번 시도 시각), ok_t(마지막 성공), fail_t(마지막 실패), err(이유).
    d가 없으면 동기화 전체가 실패한 것: 범위 안의 NSX는 fail, 읽지 못한 vCenter는 unk(확인하지 못함 — 연결 실패로 단정하지 않는다)"""
    if not FAB: return {}
    now, st = time.time(), dict(S.get('connstate') or {}); F_ = WF(); fs = list(getattr(F_, 'fabs', None) or [F_])      # 세계가 있으면 그 세계 NSX 만
    def put(k, state, why=''):
        z = dict(st.get(k) or {}); z.update(state=state, t=now, err=str(why or '')[:500])
        if state == 'ok': z['ok_t'] = now
        elif state == 'fail': z['fail_t'] = now
        st[k] = z
    if scope.startswith('nsx:'): fs = [f for f in fs if f.px == scope[4:]]
    elif scope not in ('all', 'nsx'):      # vCenter 하나만
        vv = (getattr(F_, 'vc', None) or {}).get(scope) or {}
        if d is None: put('vc:' + scope, 'fail', err)
        else: put('vc:' + scope, 'fail' if vv.get('error') else 'ok', vv.get('error', ''))
        S.put('connstate', st); return st
    vcr = scope == 'all'      # 'nsx' 범위는 vCenter를 다시 읽지 않는다: vCenter 상태는 그대로 둔다
    for f in fs:
        fe = getattr(f, 'err', '') or ''
        if d is None or fe:
            put('nsx:' + (f.px or ''), 'fail', fe or err)
            if vcr:
                for i in getattr(f, 'vcs', {}) or {}: put('vc:' + i, 'unk', 'Not read: the sync failed before this vCenter was read (%s)' % (fe or err)[:300])
            continue
        put('nsx:' + (f.px or ''), 'ok')
        if vcr:
            for i in getattr(f, 'vcs', {}) or {}:
                vv = (getattr(f, 'vc', None) or {}).get(i) or {}
                put('vc:' + i, 'fail' if vv.get('error') else 'ok' if vv else 'unk', vv.get('error') or ('' if vv else 'Not read in this sync'))
    S.put('connstate', st); return st


TL = asyncio.Lock()      # 세계가 없을 때(NSX 하나)의 동기화 자리
TLW = {}      # 세계마다 동기화 자리(QA A-15: 세계끼리 차례로 기다리지 않고 동시에 — 장비 쪽 동시 연결은 devices.GATE 가 묶는다)


AUTO_SYNC = (0, 60, 360, 1440)      # 자동 인벤토리 동기화 간격(분). 0 = 끔(기본: 고객 운영 NSX · vCenter 부하를 줄이려 수동 동기화만)
AS = {'boot': time.time(), 'try': 0, 'jit': random.randint(0, 90), 'task': None}      # jit: 어플라이언스마다 시작 시각을 흩어 같은 NSX · vCenter에 한꺼번에 몰리지 않게


def auto_next():
    """다음 자동 동기화 시각(없으면 None). 마지막 동기화(버튼 · 자동 · 실패 포함) 뒤 간격만큼, 시작 직후 10분은 쉬고 시작한다"""
    m = int(sett().get('auto_sync_min') or 0)
    if not m or not FAB or not (getattr(FAB, 'c', None) or {}).get('manager'): return None
    h = S.get('syncs') or []; last = max([(WF().tree_ or {}).get('t') or 0, SY.get('end', 0), AS.setdefault('tw', {}).get(world.W.get() or '', AS['try'])] + [z.get('t') or 0 for z in h[:1]])
    return max(last + m * 60 + AS['jit'], AS['boot'] + 600)


async def auto_sync():
    """예약 동기화: 동기화 단추와 같은 경로(읽기 전용, 크기 한도 · 60초 제한 그대로). 이미 도는 동기화나 다른 앱 작업(TL)이 있으면 다음 차례로.
    세계가 여럿이면 세계마다 따로(세계마다 동기화 상태 · 이력이 따로다)"""
    if world.active(FAB):
        for k in world.keys(FAB):
            if k == world.UN: continue
            tok = world.W.set(k)
            try: await auto_sync1()
            finally: world.W.reset(tok)
        return
    await auto_sync1()


async def auto_sync1():
    n = auto_next(); tk = AS.setdefault('tk', {}); k = world.W.get() or ''
    if n is None or time.time() < n or SY['run'] or app_lock().locked() or (tk.get(k) and not tk[k].done()): return
    AS.setdefault('tw', {})[k] = time.time()
    async def go():
        try: await sync_run('system', 'all')
        except Exception: pass
    tk[k] = asyncio.create_task(go())


def app_lock():
    k = world.W.get()
    return TL if k is None else TLW.setdefault(k, asyncio.Lock())


@need('operator')
async def sync_post(r):
    b = await r.json(); fab()
    if b.get('disconnect'): [await w.close() for L in list(LIVE.values()) for w in list(L)]; await off(fab().reap, -1, True); S.audit(r['u']['name'], 'disconnect'); return J({'ok': 1})
    if b.get('cancel'):
        if SY['run']: fab().sstop.set(); S.audit(r['u']['name'], 'sync.cancel')
        return J({'ok': 1})
    if SY['run']: raise ValueError('A sync is already running')
    w = 60 - (time.time() - SY.get('end', 0))
    if w > 0 and fab().tree_: raise ValueError('The inventory was just synced. Try again in %d seconds' % (w + 1))
    sc_ = b.get('scope') or 'all'
    if sc_ not in ('all', 'nsx', *fab().vcs) and not (sc_.startswith('nsx:') and fab().by_px(sc_[4:])): raise ValueError('Object not found, or the vCenter is stopped')
    async def go():
        try: await sync_run(r['u']['name'], b.get('scope') or 'all')
        except Exception: pass
    SY['task'] = asyncio.create_task(go()); await asyncio.sleep(.05); return J({'ok': 1})


def ffsum():
    """화면에 보이는 사용량과 초과 항목: 한도는 월드(NSX 인스턴스) 하나당이므로 월드마다 검사하고, 사용량은 가장 큰 월드의 값.
    nsx 는 붙인 월드 수, vcs 는 가장 많은 월드의 vCenter 수. 자원 부족(월드 수 대비)도 함께 알린다"""
    short = ff.say_short(ff.shortfall(data_gb=data_gb()))
    if not FAB: return None, '; '.join(short)
    nm = {id(f): (i or {}).get('name') for f, i in zip(FAB.fabs, getattr(FAB, 'insts', []) or [])}
    fs = [f for f in FAB.fabs if (f.tree_ or {}).get('cnt')]
    t = {'nsx': len(FAB.fabs)}; ov = []
    for f in fs:
        c = dict(f.tree_['cnt']); c['vcs'] = len(f.vcs); c['nsx'] = len(FAB.fabs)
        for k, v in c.items(): t[k] = max(t.get(k, 0), v) if isinstance(v, (int, float)) else v
        o = [x for x in ff.check(c)[0] if x[0] != 'nsx']
        if o: ov.append(ff.say_w(o, nm.get(id(f)) or f.c.get('manager') or 'NSX', len(fs) > 1))      # C-VCWORLD: vCenter 수 초과는 NSX 인스턴스 이름 · 한도 · 조치와 함께
    o = [x for x in ff.check({'nsx': len(FAB.fabs)})[0]]
    if o: ov.insert(0, ff.say(o))
    return (t if fs else None), '; '.join(ov + short)


def datadisk_state():
    """nts-firstboot 이 남긴 데이터 디스크 결과(/etc/lynceus-datadisk.json): moved(옮김, 이전 사본 경로) · error · ambiguous · single · ok. 옮긴 뒤 이전 사본이 지워졌으면 알리지 않는다"""
    try: d = json.load(open('/etc/lynceus-datadisk.json'))
    except (OSError, ValueError): return None
    if d.get('state') == 'moved' and not os.path.isdir(str(d.get('old') or '')): return None
    return d if d.get('state') in ('moved', 'error', 'ambiguous') else None


def data_gb():
    """데이터 폴더가 있는 파일 시스템의 크기(GB). 월드 수 대비 데이터 디스크 부족 판정용"""
    try: return shutil.disk_usage(S.root).total / (1 << 30)
    except OSError: return None


def wsync(d):
    """동기화 화면 — 세계가 있으면 그 세계 것만: 인스턴스 진행은 이 NSX 한 줄, 연결 상태는 이 NSX 와 그 vCenter, 한도 초과 문구는 합계만(다른 NSX 이름 없이)"""
    k = world.W.get()
    if k is None: return d
    w = WF(); px = w.fabs[0].px; vids = set(w.vcs.keys())
    d['insts'] = [z for z in d.get('insts') or [] if z.get('px') == px and k != world.UN]
    d['conn'] = {a: v for a, v in (d.get('conn') or {}).items() if (a == 'nsx:' + px and k != world.UN) or (a.startswith('vc:') and a[3:] in vids)}
    c = dict((w.fabs[0].tree_ or {}).get('cnt') or {}); c['vcs'] = len(w.vcs)      # FF-N1: 한도는 월드 하나당 — 이 세계(월드)의 수만으로 판정
    d['over'] = ff.say_w([x for x in ff.check(c)[0] if x[0] != 'nsx'], w.insts[0].get('name') or w.fabs[0].c.get('manager') or 'NSX') if (w.fabs[0].tree_ or {}).get('cnt') else ''      # C-VCWORLD: 이 NSX 인스턴스 이름 · vCenter 수 · 한도 · 조치(다른 NSX 이름은 없다)
    d['t'] = (w.tree_ or {}).get('t'); d['world'] = k
    return d


def sync_insts():
    """MSYNC-N1: 인스턴스별 동기화 진행(동기화 중 · 마지막 실행)과 마지막 성공 값(버전 · 개수). NSX가 하나면 빈 목록"""
    if not FAB or len(getattr(FAB, 'fabs', ()) or ()) < 2: return []
    P = getattr(FAB, 'sprog', None) or {}; o = []
    for f in FAB.fabs:
        t = f.tree_ or {}; z = dict(P.get(f.px) or {}); o.append(dict(z, px=f.px, name=FAB.name(f), version=t.get('version', ''), synced=t.get('t'), cnt=dict(t.get('cnt') or {}), err=getattr(f, 'err', '') or z.get('err', '')))
    return o


@need('viewer')
async def sync_get(r): return J(wsync(dict({k: SY[k] for k in ('run', 'step', 'err', 't0', 'id')}, now=time.time(), hist=S.get('syncs') or [], conn=S.get('connstate') or {}, ff=ff.L, all=ff.ALL, short=ff.say_short(ff.shortfall(data_gb=data_gb())), cnt=ffsum()[0], over=ffsum()[1], t=(FAB.tree_ or {}).get('t') if FAB else None, insts=sync_insts(), auto=int(sett().get('auto_sync_min') or 0), next=auto_next())))


@need('viewer')
async def rec_list(r): return J(await offdb(lambda: {'rows': [z for z in REC.list() if wrec(z)], 'used': REC.used(), 'quota': REC.quota(), 'full': REC.full}))      # 기록 파일 정리 · 읽기는 이벤트 루프 밖에서


def recmine(i):
    """기록 i 가 지금 세계의 것인가(세계가 없으면 늘 참)"""
    if world.W.get() is None: return True
    m = S.q('select * from rec where id=?', str(i)); return bool(m) and wrec(m[0])


@need('viewer')
async def rec_get(r):
    """기록 다시 보기. 값이 많으면 고르게 줄여 보낸다."""
    i = r.match_info['id']; a, b, mx = float(r.query.get('a', 0)), float(r.query.get('b', 9e12)), min(5000, int(r.query.get('max', 1500))); m = S.q('select * from rec where id=?', i)
    if not m or not wrec(m[0]): raise ValueError('Recording not found')
    def go():
        L = [x for x in REC.rows(i) if a <= x[0] <= b]; k = max(1, -(-len(L) // mx))
        if m[0]['kind'] == 'top': L = [[t, {'cpu': d['cpu'], 'mem': d['mem'], 'worst': max([v['rdymax'] for v in d['vm'] if v['rdymax'] is not None] or [0])}] for t, d in L]
        if k > 1 and m[0]['kind'] in ('live', 'top', 'core'):
            # 줄일 때 순간 최고값이 사라지지 않게 구간마다 값이 가장 큰 표본을 남긴다
            s = lambda x: max([v for v in (x[1].values() if m[0]['kind'] == 'live' else [x[1]['cpu']['avg']] if m[0]['kind'] == 'top' else [z['usage'] for z in x[1]['svc']] or [0]) if isinstance(v, (int, float))] or [0]); L = [max(L[q:q + k], key=s) for q in range(0, len(L), k)]
        return {'meta': m[0], 'rows': L, 'step': k}
    return J(await off(go))


@need('viewer')
async def rec_at(r):
    i, t = r.match_info['id'], float(r.query['t'])
    if not recmine(i): raise ValueError('Recording not found')      # QA A-12
    x = await offdb(REC.at, i, t)      # 기록을 한 번 풀어 둔 것(LRU 2개)에서 이분 탐색: 클릭마다 다시 풀지 않는다
    if not x: raise ValueError('Recording not found')
    return J({'t': x[0], 'd': x[1]})


@need('viewer')
async def rec_csv(r):
    """기록 하나를 CSV 또는 Excel(데이터 + 요약)로"""
    i = r.match_info['id']; m = S.q('select * from rec where id=?', i); fm = r.query.get('f', 'csv')
    if not m or not wrec(m[0]): raise ValueError('Recording not found')      # QA A-12
    if fm not in ('csv', 'xlsx'): raise ValueError('Download as CSV or Excel')
    m = m[0]
    def go():
        h, R = rec_table(m); return csv_text(h, R) if fm == 'csv' else xlsx.book([('Data', h, R), ('Summary', SUMH, summary_rows(h, R))])
    S.audit(r['u']['name'], 'record.download', id=i, f=fm); return dl(await off(go), fname(m['note'] or m['kind'], m['name'], time.strftime('%Y-%m-%d_%H%M', time.localtime(m['t0']))), fm)


@need('viewer')
async def met_objs(r):
    """저장된 값이 있는 대상"""
    await offdb(REC.sweep); L = await offdb(S.q, "select obj,kind,max(name) name,min(t0) t0,max(t1) t1,sum(n) n,count(*) c from rec where kind in ('live','top','core') group by obj,kind order by t1 desc")
    return J(L if world.W.get() is None else [z for z in L if wmine(z['obj'])])      # 지금 세계 개체의 저장된 값만(QA A-12 보강: 세계 누출 검사기 B /api/met)


def span(r):
    a, b = float(r.query['a']), float(r.query['b'])
    if not b > a or b - a > 400 * 86400: raise ValueError('Invalid time range')
    return a, b


@need('viewer')
async def met_get(r):
    a, b = span(r)
    if not wmine(r.query['obj']): raise ValueError('Object not found. Sync the inventory')      # 다른 세계 개체의 저장된 값은 없는 것과 같게(QA A-12 보강)
    return J(await off(REC.series, r.query['obj'], r.query['kind'], a, b, min(5000, int(r.query.get('max', 1500)))))


def tzname():
    z = time.strftime('%z'); return 'UTC%s:%s' % (z[:3], z[3:])


def fstamp(t): return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)) if t else ''


def csv_text(head, rows):
    """분석용 CSV: UTF-8 BOM(Excel에서 한글이 깨지지 않게), 숫자는 숫자로"""
    e = lambda v: '"' + str(xlsx.csv_safe(v)).replace('"', '""') + '"'      # 장비 글이 =로 시작해도 Excel이 수식으로 실행하지 않게(xlsx.csv_safe, 모든 CSV 공용)
    return '\ufeff' + '\r\n'.join(','.join(str(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else e(v) for v in r) for r in [head] + rows) + '\r\n'


def summary_rows(head, rows):
    """열마다 표본 · 최저 · 평균 · 최고 · 최고 시각"""
    o = []
    for j, h in enumerate(head[1:], 1):
        v = [(r[j], r[0]) for r in rows if j < len(r) and isinstance(r[j], (int, float)) and not isinstance(r[j], bool)]
        if v: mx = max(v); o.append([h, len(v), min(x for x, _ in v), round(sum(x for x, _ in v) / len(v), 3), mx[0], mx[1]])
    return o


SUMH = ['Metric', 'Samples', 'Lowest', 'Average', 'Highest', 'Highest at']


def rec_table(m):
    """기록 하나 → 머리글 · 행(첫 열 시간, 항목마다 열)"""
    from record import flat
    R = [(t, flat(m['kind'], d)) for t, d in REC.rows(m['id'])]; c = []; [c.append(q) for _, d in R for q in d if q not in c]
    return ['Time (%s)' % tzname()] + c, [[fstamp(t)] + [d.get(q, '') for q in c] for t, d in R]


def fname(*a): return re.sub(r'[\\/:*?"<>|\s]+', '_', '_'.join(str(x) for x in a if x))[:120].strip('_')


def dl(body, name, fm):
    ct = {'csv': 'text/csv; charset=utf-8', 'xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'zip': 'application/zip'}[fm]
    return web.Response(body=body if isinstance(body, bytes) else body.encode(), headers={'Content-Disposition': 'attachment; filename="%s.%s"; filename*=UTF-8\'\'%s.%s' % (re.sub(r'[^A-Za-z0-9._-]+', '_', name).strip('_') or 'Lynceus', fm, urllib.parse.quote(name), fm), 'Content-Type': ct})


@need('viewer')
async def met_export(r):
    """여러 대상 · 여러 항목을 분석용 표 하나로: 첫 열 시간, 항목마다 열(대상이 여럿이면 열 이름 앞에 대상). CSV 또는 Excel(데이터 + 요약 시트)"""
    a, b = span(r); S_ = json.loads(r.query['s'])[:30]; fm = r.query.get('f', 'csv')
    if any(not wmine(str((x or {}).get('obj') or '')) for x in S_): raise ValueError('Object not found. Sync the inventory')      # 다른 세계 개체(QA A-12 보강)
    if fm not in ('csv', 'xlsx'): raise ValueError('Download as CSV or Excel')
    raw = r.query.get('raw') == '1'
    def go():
        cols, ser, st = [], {}, 0
        one = len({x.get('name', '') for x in S_}) <= 1
        for x in S_:
            for t, d in REC.series(x['obj'], x['kind'], a, b, 10 ** 9)['rows']:
                for k, v in d.items():
                    if x.get('m') and k not in x['m']: continue
                    c = k if one else '%s · %s' % (x.get('name', ''), k)
                    if c not in cols: cols.append(c)
                    ser.setdefault(c, []).append((t, v))
        for c in ser: ser[c].sort(key=lambda z: z[0])
        head = ['Time (%s)' % tzname()] + cols
        def med(L):
            d = sorted(L[i + 1][0] - L[i][0] for i in range(len(L) - 1) if L[i + 1][0] > L[i][0])
            return d[len(d) // 2] if d else 0
        iv = {c: med(ser[c]) for c in cols}
        if raw or not cols:      # 원본 표본: 기록된 시각 그대로
            rows = {}
            for c in cols:
                for t, v in ser[c]: rows.setdefault(int(round(t)), {})[c] = v
            R = [[fstamp(t)] + [rows[t].get(c, '') for c in cols] for t in sorted(rows)]; how = 'Raw samples at the time each value was read'
        else:      # 공통 시간 격자: 가장 촘촘한 항목의 간격, 칸마다 그 시각 직전 값(자기 간격의 1.5배 안)
            g = [v for v in iv.values() if v > 0]; m = min(g) if g else 5
            st = next((n for n in (1, 2, 5, 10, 15, 20, 30, 60, 120, 300, 600, 900, 1800, 3600) if n >= m * 0.9), 3600)
            t0 = min(L[0][0] for L in ser.values() if L); t1 = max(L[-1][0] for L in ser.values() if L)
            g0 = -(-int(t0) // st) * st; grid = list(range(g0, int(t1) + st, st)); R = []; pos = {c: 0 for c in cols}; lastv = {c: None for c in cols}
            for gt in grid:
                row = [fstamp(gt)]
                for c in cols:
                    L = ser[c]; i = pos[c]
                    while i < len(L) and L[i][0] <= gt + 0.5: lastv[c] = L[i]; i += 1
                    pos[c] = i; z = lastv[c]; hold = max(st, (iv[c] or st) * 1.5)
                    row.append(z[1] if z and gt - z[0] < hold else '')
                R.append(row)
            while R and all(v == '' for v in R[-1][1:]): R.pop()
            while R and all(v == '' for v in R[0][1:]): R.pop(0)
            how = 'Every %d s. Each cell holds the latest value read at or before that time, kept for up to 1.5 x that column\'s own interval. Blank means no value in that window (reading stopped or the device did not answer)' % st
        if fm == 'csv': return csv_text(head, R)
        smp = [[c, round(iv[c], 1) if iv[c] else '', len(ser[c]), ('Read less often than the rows, so the same value repeats until the next read' if not raw and st and iv[c] > st * 1.2 else '')] for c in cols]
        # 요약은 격자에 채운 행이 아니라 실제로 읽은 값으로 계산한다(채운 칸은 같은 값이 반복돼 표본 수와 평균이 틀어진다)
        sr = [[h, len(L), min(v for _, v in L), round(sum(v for _, v in L) / len(L), 3), max(L, key=lambda z: z[1])[1], fstamp(max(L, key=lambda z: z[1])[0])] for h, L in ((c, [z for z in ser[c] if isinstance(z[1], (int, float)) and not isinstance(z[1], bool)]) for c in cols) if L]
        return xlsx.book([('Data', head, R), ('Summary', SUMH, sr), ('Sampling', ['Column', 'Read every (s)', 'Values read', 'Note'], smp + [['', '', '', ''], ['Rows', how, '', '']])])
    nm = fname('Lynceus', '-'.join(sorted({x.get('name', '') for x in S_}))[:60], time.strftime('%Y-%m-%d_%H%M', time.localtime(a)))
    S.audit(r['u']['name'], 'metrics.export', n=len(S_), f=fm); return dl(await off(go), nm, fm)


@need('viewer')
async def rec_zip(r):
    """고른 기록 여러 개: Excel이면 한 파일(목록 시트 + 기록마다 시트), CSV면 zip(기록마다 CSV + index.csv)"""
    ids0 = [i for i in r.query.get('ids', '').split(',')[:300] if i]; ids = [i for i in ids0 if recmine(i)]; fm = r.query.get('f', 'xlsx')      # 지금 세계의 기록만(QA A-12)
    if ids0 and not ids: raise ValueError('Recording not found')      # 다른 세계 기록만 고른 요청: 빈 묶음을 주지 않는다
    if fm not in ('csv', 'xlsx'): raise ValueError('Download as CSV or Excel')
    def go():
        REC.sweep(True); idx, sheets, used = [], [], set()
        for i in ids:
            m = S.q('select * from rec where id=?', i)
            if not m or not os.path.exists(REC.path(i)): continue
            m = m[0]; h, R = rec_table(m); base = fname(m['note'] or m['kind'], m['name'], time.strftime('%Y-%m-%d_%H%M', time.localtime(m['t0']))) if fm == 'csv' else fname(m['name'][:14], time.strftime('%m-%d %H%M%S', time.localtime(m['t0']))); fn, k = base, 2
            while fn in used: fn = '%s_%d' % (base, k); k += 1
            used.add(fn); sheets.append((fn, h, R))
            idx.append([fn + ('.csv' if fm == 'csv' else ''), m['note'], m['name'], m['kind'], fstamp(m['t0']), fstamp(m['t1']), m['n'], fstamp(m['exp']) if m['exp'] else '', m['who']])
        ih = ['File' if fm == 'csv' else 'Sheet', 'Recording', 'Object', 'Type', 'Start (%s)' % tzname(), 'End', 'Samples', 'Kept until', 'By']
        if fm == 'xlsx': return xlsx.book([('Index', ih, [[x[0][:31]] + x[1:] for x in idx])] + sheets)
        o = io.BytesIO()
        with zipfile.ZipFile(o, 'w', zipfile.ZIP_DEFLATED) as z:
            for fn, h, R in sheets: z.writestr(fn + '.csv', csv_text(h, R))
            z.writestr('index.csv', csv_text(ih, idx))
        return o.getvalue()
    S.audit(r['u']['name'], 'record.download', n=len(ids), f=fm); return dl(await off(go), 'Lynceus-recordings-' + time.strftime('%Y-%m-%d_%H%M'), fm if fm == 'xlsx' else 'zip')


@need('viewer')
async def alerts_get(r):
    """조건 · 지금 발생 중 · 최근 기록 · 발송 경로 설정 여부"""
    act = ALR.active(); c = S.get('notify') or {}
    rules = [dict(x, active=x['id'] in act, now=ALR.now(x['id'])) for x in ALR.rules() if wmine(x.get('obj'))]
    return J({'hooks': [{'id': x['id'], 'name': x['name']} for x in hooks_public()], 'rules': rules, 'events': [z for z in ALR.events(int(r.query.get('n', 300))) if wmine(z.get('obj'))], 'delivery': {'smtp': bool((c.get('smtp') or {}).get('host')), 'syslog': bool((c.get('syslog') or {}).get('host')), 'webhook': bool((c.get('webhook') or {}).get('url'))}, 'nsx': nsx_sum()})


@need('operator')
async def alerts_post(r):
    b = await r.json(); u = r['u']['name']
    if b.get('add'):
        L, W = b['add'][:50], []
        kind = lambda o: ((WF().idx.get(o) if FAB else None) or {}).get('kind', '')
        for z in L:      # 늘 참 · 늘 거짓 조건: 확인(confirm) 없이 저장하지 않고 이유와 NSX 기준을 돌려준다
            c = alerts.check(z['metric'], z.get('op', '>'), z['val'], kind(z['obj']))
            if c['warn']: W.append({'name': z.get('name') or z['obj'], 'metric': z['metric'], 'warn': c['warn'], 'suggest': c['suggest']})
        if W and not b.get('confirm'): return J({'confirm': W})
        n = [ALR.add(u, z['obj'], z.get('name') or z['obj'], z['metric'], z.get('op', '>'), z['val'], z.get('hold', 0), z.get('sev') or 'warning', True, kind(z['obj'])) for z in L]
        S.audit(u, 'alert.add', n=len(n), **({'confirmed': len(W)} if W else {})); return J({'ids': n})
    if 'delete_events' in b:      # 알림 기록 지우기: 관리자만, 감사 기록(누가 · 몇 건)
        if not adm_(r, 'inventory'): return J({'error': 'Only an administrator can delete alert history'}, 403)
        d = b['delete_events']; al = d == 'all'
        if not al and not (isinstance(d, list) and d): raise ValueError('Select the history entries to delete')
        n = await offdb(ALR.delete_events, None if al else d, al); S.audit(u, 'alert.history.delete', n=n, scope='all' if al else 'selected'); return J({'ok': 1, 'n': n})
    if (b.get('delete') or 'enable' in b or 'hook' in b) and not wmine(next((x.get('obj') for x in ALR.rules() if x['id'] == str(b.get('delete') or b.get('id'))), None) or '\0'): raise ValueError('Alert rule not found')      # QA A-12: 다른 세계의 규칙
    if b.get('delete'): ALR.delete(str(b['delete'])); S.audit(u, 'alert.delete', id=b['delete']); return J({'ok': 1})
    if 'enable' in b: ALR.enable(str(b['id']), bool(b['enable'])); return J({'ok': 1})
    if 'hook' in b:      # 알림 규칙의 웹훅 목적지: 관리자만(목적지는 관리자가 등록), 없는 목적지 거부
        if not adm_(r, 'settings'): return J({'error': 'Only an administrator can choose the webhook destination of an alert rule'}, 403)
        h = str(b.get('hook') or '')
        if h and not any(x['id'] == h for x in hooks_public()): raise ValueError('Webhook destination not found')
        ALR.set_hook(str(b['id']), h); S.audit(u, 'alert.hook', id=b['id'], hook=h or 'default'); return J({'ok': 1})
    if b.get('nsxdefs') == 'read':      # NSX 알람 정의를 지금 다시 읽는다(GET /api/v1/events만, 장비에 쓰지 않음)
        await off(nsxdefs.DEFS.refresh, fab()); S.audit(u, 'alert.nsxdefs'); return J({'nsx': nsx_sum()})
    raise ValueError('Invalid request')


@need('admin')
async def notify_get(r):
    c = json.loads(json.dumps(S.get('notify') or {}))
    if (c.get('smtp') or {}).get('pwe'): c['smtp'].pop('pwe'); c['smtp']['has_pw'] = True
    w = c.get('webhook') or {}
    for k in ('token', 'secret'):
        if w.pop(k + 'e', None): w['has_' + k] = True
    c['webhooks'] = hooks_public()
    return J(c)


SMTP_REENTER = ('Enter the SMTP password again. The mail server, port, security or user changed, and the saved password is sent only '
                'to the server it was saved for')
HOOK_REENTER = ('Enter the authentication header value and the signing secret again, or enter - to remove them. The webhook address '
                '(scheme, host or port) changed, the certificate check was turned off, or the proxy that an http:// webhook goes through '
                'changed, and the saved values are sent only to the address they were saved for')


def smtp_dest(m):
    """Where the SMTP password goes: (host, effective port, security, user)"""
    sec = str(m.get('security') or 'starttls'); p = str(m.get('port') or '').strip()
    return (str(m.get('host') or '').strip().lower(), int(p) if p.isdigit() else (465 if sec == 'ssl' else 25), sec, str(m.get('user') or '').strip())


def hook_pxd(w, px):
    """웹훅 비밀이 거쳐 가는 Proxy: http:// 또는 인증서 검사를 끈 웹훅이 Proxy를 쓰면 그 Proxy(종류 · 주소 · 포트 · 계정), 아니면 ''.
    https(검사함)는 Proxy가 내용을 볼 수 없으므로 Proxy를 바꿔도 받는 곳 변경이 아니다(QA 재검 N-3)"""
    sc = urllib.parse.urlsplit(str(w.get('url') or '').strip()).scheme.lower() if w.get('url') else ''
    t = str((px or {}).get('type') or 'none')
    if not w.get('proxy') or t == 'none' or (sc == 'https' and not w.get('insecure')): return ''
    return '%s|%s|%s|%s' % (t, str(px.get('host') or '').strip().lower(), str(px.get('port') or '').strip(), str(px.get('user') or '').strip())


def hook_dest(w):
    """Where the webhook secrets go: (scheme, host, effective port) of the URL"""
    try:
        u = urllib.parse.urlsplit(str(w.get('url') or '').strip()); sc = u.scheme.lower()
        return (sc, (u.hostname or '').lower(), u.port or {'http': 80, 'https': 443}.get(sc))
    except ValueError: return ('?', str(w.get('url') or ''), None)


def hook_secrets(v, o):
    """웹훅 한 곳의 저장 값 정리(기본 목적지 · 추가 목적지 공통). 저장한 인증 값 · 서명 비밀은 저장할 때의 받는 곳으로만 보낸다"""
    if v.get('url') and not re.match(r'^https?://', v['url']): raise ValueError('The webhook URL must start with http:// or https://')
    px = EXP.conf()['proxy']; v['pxd'] = hook_pxd(v, px)
    opx = o.get('pxd', '')      # 이전 판 저장값(pxd 없음): 그때의 Proxy를 모르므로 '직접'으로 본다 → Proxy를 거치는 http면 다시 입력(SEC2-N5)
    same = hook_dest(v) == hook_dest(o) and not (v.get('insecure') and not o.get('insecure')) and v['pxd'] == opx
    for z in ('token', 'secret'):      # 비워 두면 저장된 값을 유지(같은 받는 곳일 때만), "-" 이면 지운다
        t = v.pop(z, '')
        if t == '-': v[z + 'e'] = ''
        elif t: v[z + 'e'] = S.f.encrypt(t.encode()).decode()
        elif o.get(z + 'e') and not same: raise ValueError(HOOK_REENTER)
        else: v[z + 'e'] = o.get(z + 'e', '')
    return v


HOOK_F = ('name', 'url', 'insecure', 'format', 'header', 'token', 'secret', 'link', 'proxy')


@need('admin')      # 추가 웹훅 목적지(이름 붙은 여러 곳): 알림 규칙 · 반출 결재 규칙이 목적지를 고른다. 비우면 기본 목적지(Alert delivery › Webhook)
async def hooks_post(r):
    b = await r.json(); op = b.get('op'); c = S.get('notify') or {}; L = list(c.get('webhooks') or []); me_ = r['u']['name']
    if op == 'save':
        v = {x: str(y)[:500] for x, y in (b.get('hook') or {}).items() if x in HOOK_F}
        v['name'] = v.get('name', '').strip()
        if not v['name'] or not v.get('url'): raise ValueError('Enter a name and a URL')
        i = str(b.get('id') or ''); o = next((x for x in L if x['id'] == i), {}) if i else {}
        if any(x['name'].lower() == v['name'].lower() and x['id'] != i for x in L): raise ValueError('A webhook destination with this name already exists')
        hook_secrets(v, o); v['id'] = o.get('id') or secrets.token_hex(4)
        L = [x for x in L if x['id'] != v['id']] + [v]; c['webhooks'] = L; await offdb(S.put, 'notify', c); S.audit(me_, 'alert.webhook.save', name=v['name'], id=v['id'])
    elif op == 'delete':
        i = str(b.get('id') or '')
        if any(ru.get('hook') == i for ru in EXP.rules()) or any(x.get('hook') == i for x in ALR.rules()): raise ValueError('This destination is used by an alert rule or an export approval rule. Choose another destination there first')
        c['webhooks'] = [x for x in L if x['id'] != i]; await offdb(S.put, 'notify', c); S.audit(me_, 'alert.webhook.delete', id=i)
    elif op == 'test':
        return J({'result': await off(ALR.send, 'Test message from Lynceus. If you can read this, alert delivery works.', None, 'test', None, 'webhook', str(b.get('id') or ''))})
    else: raise ValueError('Unknown operation')
    return J({'webhooks': hooks_public()})


def hooks_public():
    out = []
    for x in (S.get('notify') or {}).get('webhooks') or []:
        y = {k: v for k, v in x.items() if k not in ('tokene', 'secrete')}; y['has_token'] = bool(x.get('tokene')); y['has_secret'] = bool(x.get('secrete')); out.append(y)
    return out


@need('admin')
async def notify_post(r):
    b = await r.json(); c = S.get('notify') or {}
    if b.get('test'): return J({'result': await off(ALR.send, 'Test message from Lynceus. If you can read this, alert delivery works.', None, 'test', None, b['test'] if b['test'] in ('smtp', 'syslog', 'webhook') else None) or 'No delivery is set up'})
    for k in ('smtp', 'syslog', 'webhook'):
        if k in b:
            v = {x: str(y)[:500] for x, y in (b[k] or {}).items() if x in ('host', 'port', 'security', 'user', 'password', 'from', 'to', 'proto', 'url', 'insecure', 'format', 'header', 'token', 'secret', 'link', 'proxy')}
            # 저장한 비밀(SMTP 암호 · 웹훅 인증 값 · 서명 비밀)은 저장할 때의 받는 곳으로만 보낸다(NSX · vCenter · SFTP · AI 키와 같은 규칙).
            # 받는 곳(주소 · 포트 · 보안 · 계정)이 바뀌었거나 인증서 검사를 껐는데 비밀을 다시 넣지 않으면 저장하지 않고 다시 입력을 요구한다
            if k == 'smtp':
                pw = v.pop('password', ''); o = c.get('smtp') or {}
                if pw: v['pwe'] = S.f.encrypt(pw.encode()).decode()
                elif o.get('pwe') and smtp_dest(v) == smtp_dest(o): v['pwe'] = o['pwe']
                elif o.get('pwe') and v.get('user') and v.get('security') != 'direct': raise ValueError(SMTP_REENTER)
                else: v['pwe'] = ''      # 계정 없이 보내는 서버로 바뀌었으면 저장한 암호는 버린다
            if k == 'webhook': hook_secrets(v, c.get('webhook') or {})
            c[k] = v
    await offdb(S.put, 'notify', c); S.audit(r['u']['name'], 'alert.delivery', smtp=bool((c.get('smtp') or {}).get('host')), syslog=bool((c.get('syslog') or {}).get('host')), webhook=bool((c.get('webhook') or {}).get('url'))); return J({'ok': 1})


XLSX_MAX = 64 << 20      # 표 내려받기(Excel) 요청 본문 상한. 행은 200,000개까지(xlsx_post)
XLSX_SEM = asyncio.Semaphore(2); XLSX_USER = {}      # 메모리 고갈 대비(E4-06): 동시에 2건, 사용자당 1건


@need('viewer')
async def xlsx_post(r):
    """화면의 표를 Excel로(머리글 · 행을 받아 그대로). 본문은 앱 전체 한도(128 KB)가 아니라 XLSX_MAX까지 받는다: 4만 행 표가 약 3 MB"""
    me = r['u']['name']
    if XLSX_USER.get(me) or XLSX_SEM.locked(): return J({'error': 'Another Excel download is being prepared. Try again when it finishes'}, 429)
    XLSX_USER[me] = 1
    try:
        async with XLSX_SEM: return await _xlsx_post(r)
    finally: XLSX_USER.pop(me, None)


async def _xlsx_post(r):
    buf = bytearray()
    async for z in r.content.iter_chunked(1 << 16):
        buf += z
        if len(buf) > XLSX_MAX: raise ValueError('The table is too large to download as Excel (over %d MB). Filter it first, or download CSV' % (XLSX_MAX >> 20))
    try: b = json.loads(buf)
    except ValueError: raise ValueError('Invalid request')
    if not isinstance(b, dict): raise ValueError('Invalid request')
    head = [str(h)[:200] for h in (b.get('head') or [])][:200]; rows = (b.get('rows') or [])[:200000]
    nm = fname(str(b.get('name') or 'Lynceus')); return dl(await off(xlsx.book, [(nm[:31] or 'Data', head, rows)]), nm, 'xlsx')


@need('viewer')
async def rec_space(r):
    """기록 공간 사용량과 한도(크기별). 90%를 넘으면 오래된 기록부터 지운다"""
    return J({'used': await offdb(REC.used), 'quota': REC.quota()})


@need('viewer')
async def rec_on(r):
    """지금 녹화 중인 대상(화면을 다시 열어도 녹화 표시를 이어 가려고)"""
    await offdb(REC.sweep); return J([{'kind': k, 'obj': o, 't0': v.get('t0', 0), 'note': v.get('note', '')} for (k, o), v in list(REC.on.items()) if wmine(o)])      # 지금 세계 개체의 녹화만


REC_FULL = 'The appliance disk is full, so this was not saved. Delete old captures, collections or recordings in Administration › Storage & Retention'
REC_LIM = 'Recordings reached their storage limit, so this was not saved. Delete old recordings or raise the Recordings limit in Administration › Storage & Retention'


def rec_refused():
    """기록을 새로 쓸 수 없으면 507 응답(디스크 거의 가득 참 · 기록 한도 0 또는 초과), 쓸 수 있으면 None. 거부를 'ok'로 덮지 않는다"""
    try: low = REC.s.free() < REC.MINFREE
    except (OSError, AttributeError): low = False
    if low: return J({'error': REC_FULL, 'disk_full': True}, 507)
    if REC.over(): return J({'error': REC_LIM, 'rec_full': True}, 507)
    return None


@need('operator')
async def rec_post(r):
    b = await r.json(); u = r['u']['name']; keep = min(90 * 86400, max(3600, int(b.get('keep') or 86400))); note = str(b.get('note') or '')[:200]
    if b.get('start'):
        room()
        no_ = await offdb(rec_refused)      # 한도 0 · 초과이면 녹화를 켜지 않는다(켜 두고 표본을 버리지 않는다)
        if no_ is not None: return no_
        L = [(str(z['kind']), str(z['obj'])) for z in b['start'][:60]]; REC.start(L, u, keep, note); S.audit(u, 'record.start', n=len(L), keep_h=keep // 3600); return J({'ok': 1})
    if b.get('stop'): await off(REC.stop, [(str(z['kind']), str(z['obj'])) for z in b['stop'][:60]]); S.audit(u, 'record.stop', n=len(b['stop'])); return J({'ok': 1})
    if b.get('save'):
        k = b['save']; z = LASTR.get((u, k, world.W.get()))      # 지금 세계에서 돌린 결과만(다른 세계 화면에서 돌린 결과를 이 세계 기록으로 저장하지 않는다)
        if not z: raise ValueError('There is no result to save. Run it again')
        px_ = world.px_of(world.W.get()) if world.W.get() is not None else ''
        i_ = await off(REC.one, k, (px_ or '') + k, z[0], u, z[1], keep, note)
        if not i_: return await offdb(rec_refused) or J({'error': REC_LIM, 'rec_full': True}, 507)      # 저장하지 못했다(한도 · 디스크): 성공이라고 답하지 않는다
        S.audit(u, 'record.save', kind=k, keep_h=keep // 3600); return J({'ok': 1, 'id': i_})      # obj 앞에 세계 표시(n2~health): 기록 목록 · 내려받기의 세계 판정(wrec → wmine)이 이 세계로 본다
    for k_ in ('extend', 'delete'):
        if b.get(k_): b[k_] = [i for i in b[k_] if recmine(str(i))]      # QA A-12: 다른 세계의 기록은 늘이거나 지우지 않는다
    if b.get('id') and not recmine(str(b['id'])): raise ValueError('Recording not found')
    if b.get('extend'):
        await offdb(lambda: [S.q('update rec set exp=? where id=?', time.time() + keep, str(i)) for i in b['extend'][:500]])      # 이벤트 루프에서 쓰기 잠금을 기다리지 않는다
        S.audit(u, 'record.keep', n=len(b['extend']), keep_h=keep // 3600); return J({'ok': 1})
    if b.get('wipe'):
        a, z = float(b['a']), float(b['b'])
        if not z > a: raise ValueError('Invalid time range')
        g, c = await off(REC.wipe, a, z, b.get('obj') or None, b.get('kind') or None); S.audit(r['u']['name'], 'record.wipe', a=a, b=z, obj=b.get('obj', ''), gone=g, cut=c); return J({'gone': g, 'cut': c})
    if b.get('delete'): await off(REC.delete, [str(i) for i in b['delete']][:500]); S.audit(r['u']['name'], 'record.delete', n=len(b['delete']))
    elif b.get('id'): await offdb(S.q, 'update rec set note=? where id=?', str(b.get('note', ''))[:200], str(b['id']))
    else: raise ValueError('Invalid request')
    return J({'ok': 1})


def target(r):
    x = fab().idx.get(r.match_info['id'])
    if not x: raise ValueError('Object not found. Sync the inventory')
    return x


@need('viewer')
async def sessions(r):
    x = target(r); rows = await off(fab().sessions, x); q = r.query.get('q', '').lower().split()
    def go():      # 세션 표(수만 줄)를 이벤트 루프 밖에서 거른다. 검색 글은 줄마다 한 번만 만든다(예전에는 검색어마다 다시 만들었다)
        hit = [s for s in rows if all(w in hay for hay in (' '.join(str(v) for v in s.values()).lower(),) for w in q)] if q else rows
        def top(k):
            n = {}
            for s in hit: ip = s[k].rsplit(':', 1)[0]; n[ip] = n.get(ip, 0) + 1
            return sorted(n.items(), key=lambda z: -z[1])[:10]
        return hit, top('src'), top('dst')
    hit, ts_, td_ = await offcpu(go)
    await off(diag.name_rules, fab().of(x), hit[:1000])
    return J({'total': len(rows), 'match': len(hit), 'rows': hit[:1000], 'top_src': ts_, 'top_dst': td_})


@need('viewer')
async def views(r):
    x = target(r); nsx_only = {'bfd', 'seg', 'filter', 'vsip', 'dfwlog'} if x.get('nonsx') else set()      # NSX가 준비되지 않은 호스트에는 NSX 전용 탭이 없다
    return J([[k, t] for k, t, _ in inspect_.VIEWS.get(x['kind'], []) if k not in nsx_only])


@need('viewer')
async def view(r): x = target(r); return J(await off(inspect_.view, fab().of(x), x, r.match_info['v']))


@need('viewer')
async def view_csv(r):
    """LB 세션 표 전체를 CSV로(화면 표는 inspect_.SES_MAX 행까지만). Edge CLI 는 한 번만 읽고, 행은 묶음으로 흘려 보낸다.
    vip · ports 를 주면 그 가상 서버의 행만(구조 탭의 세션 표)"""
    x = target(r); v = r.match_info['v']
    if x.get('kind') != 'lb' or v != 'ses': raise ValueError('CSV download is available for the load balancer session table')
    vip = r.query.get('vip', ''); ports = [z for z in r.query.get('ports', '').split(',') if z]
    if vip: ipaddress.ip_address(vip)
    if any(not re.fullmatch(r'\d{1,5}(-\d{1,5})?', z) for z in ports) or len(ports) > 64: raise ValueError('Invalid ports')
    f_ = fab().of(x); y, _ = await off(inspect_.lb_active, f_, x)      # LBACTIVE-N1: Standby Edge 의 LB 이면 Active Edge 에서 읽는다(화면 표와 같은 곳)
    head, rows = await off(inspect_.ses_csv, f_, y, vip, ports)
    name = fname('lb-sessions', x.get('name') or '', vip, time.strftime('%Y-%m-%d_%H%M%S'))
    rs = web.StreamResponse(headers={'Content-Type': 'text/csv; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Disposition': "attachment; filename=\"%s.csv\"; filename*=UTF-8''%s.csv" % (re.sub(r'[^A-Za-z0-9._-]+', '_', name), urllib.parse.quote(name))})
    await rs.prepare(r); await rs.write(csv_text(head, []).encode())      # 머리글(BOM 포함)
    for i in range(0, len(rows), 5000): await rs.write(csv_text(head, rows[i:i + 5000]).split('\r\n', 1)[1].encode())      # 5,000행씩(머리글 줄은 뺀다)
    await rs.write_eof(); return rs


async def ready():
    f = fab()
    if not f.tree_: raise ValueError('Read the inventory first')
    return f


# Health Check 대기열(QA M3). 한 번에 하나만 돈다. 다음 요청은 조용히 기다리지 않고 진행 조회(/api/health/progress)에
# '앞 점검이 도는 중(누가 · 언제 시작), 내 차례 N번째'를 받고 취소할 수 있다.
# 아무도 보지 않는 점검은 멈춘다: 브라우저가 연 점검은 진행 조회(화면이 1초마다 부른다)가 HWAIT초 동안 없으면, 그 밖(AI · API)은 요청 연결이 끊기면.
# keep=1로 연 점검은 끝까지 둔다
HQ, HSEEN, HWAIT = {'cur': None, 'wait': []}, {}, 120


def hwho(tk): return 'started by %s at %s' % (tk['who'], time.strftime('%H:%M:%S', time.localtime(tk['t'])))


def hgone(tk, now=None):
    """이 점검을 보는 쪽이 없는가"""
    if tk.get('keep'): return False
    q = tk.get('req'); tr = getattr(q, 'transport', None) if q is not None else 0
    if q is not None and (tr is None or tr.is_closing()): return True
    return bool(tk.get('browser')) and (now or time.time()) - max(HSEEN.get(tk['who'], 0), tk['t']) > HWAIT


def hwatch():
    """reaper가 5초마다: 보는 사람이 없는 실행 중 점검은 취소, 대기 중이면 대기열에서 뺀다"""
    now = time.time(); cur = HQ['cur']
    for tk in list(HQ['wait']):
        if hgone(tk, now): tk['cancel'] = 'Nobody was watching this health check for %d s, so it was taken out of the queue' % HWAIT
    if cur and not cur.get('cancel') and hgone(cur, now):
        cur['cancel'] = 'Stopped: nobody was watching this health check for %d s. Run it again, or start it with keep running' % HWAIT
        e = getattr(FAB, 'hstop', None) if FAB else None
        if e: e.set()
        S.audit('system', 'health-cancel', user=cur['who'], why='nobody watching')


@need('viewer')
async def health_prog(r):
    u = r['u']['name']; HSEEN[u] = time.time(); p = getattr(FAB, 'hprog', None) or {}; cur = HQ['cur']
    mine = [i for i, tk in enumerate(HQ['wait']) if tk['who'] == u]
    o = {'n': p.get('n', 0), 'total': p.get('total', 0), 'now': list(p.get('now', []))[:6], 'run': r.app['hlock'].locked(), 'mine': bool(cur and cur['who'] == u), 'by': cur['who'] if cur else '', 'since': cur['t'] if cur else None}
    if cur and cur.get('w') != world.W.get() and not adm_(r, 'health'): o['now'] = []      # 다른 세계에서 도는 점검의 장비 이름은 보이지 않는다(진행 수치 · 시작한 사람만)
    if mine and cur:      # 내 요청이 줄을 서 있다: 앞 점검의 진행 수치 대신 대기 상태
        o.update(n=0, total=0, now=[], queued={'pos': mine[0] + 1, 'ahead': mine[0] + 1, 'by': cur['who'], 'since': cur['t'], 'msg': 'Another health check is running (%s); yours will start after it%s' % (hwho(cur), '' if not mine[0] else ' and %d other queued check(s)' % mine[0]), 'cancel': True})
    return J(o)


@need('viewer')
async def health_cancel(r):
    """대기 중인 내 점검이 있으면 그것만 뺀다. 아니면 도는 점검을 멈춘다(시작한 사람 · 운영자 이상)"""
    u = r['u']; w = [tk for tk in HQ['wait'] if tk['who'] == u['name']]
    if w:
        for tk in w: tk['cancel'] = 'Cancelled by you before it started'
        S.audit(u['name'], 'health-cancel', queued=len(w)); return J({'ok': True, 'queued': len(w)})
    cur = HQ['cur']
    if cur and cur.get('w') != world.W.get() and not adm_(r, 'health'): return J({'ok': True, 'queued': 0, 'none': 1})      # 다른 세계에서 도는 점검: 없는 것과 같게(멈추지 않고 시작한 사람도 알리지 않는다, Wh 와 같은 기준)
    if cur and cur['who'] != u['name'] and not op_(r, 'health'): raise PermissionError('This health check was started by %s. Only that user or an operator can cancel it' % cur['who'])
    f = fab(); e = getattr(f, 'hstop', None)
    if e: e.set()
    if cur: cur['cancel'] = 'Cancelled by %s' % u['name']
    S.audit(u['name'], 'health-cancel', user=cur['who'] if cur else ''); return J({'ok': True})


@need('viewer')
async def health(r):
    # 대상을 고르지 않은 점검은 없다. 전체를 읽는 경로를 두지 않는다. 잘못된 요청은 줄을 서기 전에 돌려보낸다
    import hcobj
    f = await ready(); c = set(z for z in (r.query.get('c') or '').split(',') if z); ids = set(z for z in (r.query.get('ids') or '').split(',') if z) & set(f.idx); ids = {i for i in ids if f.idx[i]['kind'] in ('edge', 'host', 'mgr') + hcobj.KINDS}
    if not c: raise ValueError('Select what to check')
    if not any(f.idx[i]['kind'] != 'mgr' for i in ids) and not c & {'n.mgr', 'n.alarm', 'n.vc'}: raise ValueError('Select the devices to check')
    if sum(f.idx[i]['kind'] == 'edge' for i in ids) > 20 or sum(f.idx[i]['kind'] == 'host' for i in ids) > 40: raise ValueError('Select up to 20 Edges and 40 hosts per run')
    if sum(f.idx[i]['kind'] in hcobj.KINDS for i in ids) > hcobj.MAXOBJ: raise ValueError('Select up to %d objects inside Edges and hosts per run' % hcobj.MAXOBJ)
    no = [f.idx[i] for i in ids if f.idx[i]['kind'] in hcobj.KINDS and hcobj.why(f, f.idx[i])]      # 점검할 수 없는 개체는 상위 장비로 바꾸지 않고 이유와 함께 돌려보낸다
    if no: raise ValueError('Cannot be checked: %s. %s' % (no[0]['name'], hcobj.why(f, no[0])))
    u_ = r['u']['name']; tk = {'id': secrets.token_hex(4), 'who': u_, 't': time.time(), 'keep': r.query.get('keep') == '1', 'cancel': '', 'req': r, 'browser': bool(r.headers.get('Sec-Fetch-Mode')), 'w': world.W.get()}; HSEEN[u_] = time.time()
    HQ['wait'].append(tk)
    try:
        while HQ['wait'][0] is not tk or r.app['hlock'].locked():      # 차례대로(먼저 온 요청 먼저). 기다리는 동안 진행 조회가 대기 순서를 알려 준다
            if tk['cancel']: return J({'error': tk['cancel'], 'cancelled': True}, 409)
            await asyncio.sleep(.25)
    finally:
        if tk in HQ['wait']: HQ['wait'].remove(tk)
    if tk['cancel']: return J({'error': tk['cancel'], 'cancelled': True}, 409)
    async with r.app['hlock']:
        HQ['cur'] = tk; tk['t'] = time.time()
        try:
            try: d = await off(f.health, diag, ids, c)
            except Exception as e:      # QA TP9-C1: 실행이 개체에 닿기 전에 실패한 것도 기록한다(지도는 이 개체들을 '아직 점검하지 않음'이 아니라 읽기 실패로 보인다)
                keep('health_fail', {'ids': sorted(ids), 'err': (str(e) or type(e).__name__)[:300]}); raise
            n = lambda s: sum(z['sev'] == s for z in d['find']); LASTR[(r['u']['name'], 'health', world.W.get())] = ('Health check: critical %d, warning %d' % (n('bad'), n('warn')), d); keep('health', d)
            if tk['cancel']: d['stop_why'] = tk['cancel']
            return J(d)
        finally: HQ['cur'] = None


@need('viewer')
async def find(r): f = await ready(); q = dict(r.query); return J(await off(lambda: diag.find_sessions(f.of(q['ids'].split(',')[0]) if q.get('ids') else f.for_ip(q.get('ip', '')), q)))      # QA PERF4-N10: for_ip(트리 전체를 훑는 locate)도 루프 밖에서


@need('viewer')
async def diagnose(r):
    f = await ready(); q = dict(r.query); d = await off(lambda: diag.diagnose(f.for_ip(q.get('src', ''), q.get('dst', '')), q))      # QA PERF4-N10: for_ip(Topo.locate가 트리 전체를 훑는다)도 이벤트 루프 밖에서
    q = r.query; LASTR[(r['u']['name'], 'diag', world.W.get())] = ('%s → %s %s %s' % (q.get('src'), q.get('dst'), q.get('proto', 'tcp'), q.get('port', '')), d); return J(dict(d, at=fab().tree_.get('t')))


# 짧은 장비 작업(Device Commands · TEP MTU 시험 · Traceflow)을 Running Tasks 활동으로 보이게 하는 대장. 끝나면 바로 빠진다(tasks-integration-apply.py)
INFLIGHT = {}
INFK = {'Device command': ('dcmd', 75), 'TEP MTU test': ('mtu', 300), 'Traceflow': ('traceflow', 55), 'Drop Reasons': ('drops', 60), 'Event Timeline': ('timeline', 120), 'Related events': ('timeline', 120), 'Control Plane and Clock': ('clock', 120)}


def inflight(kind):
    def deco(fn):
        async def w(r):
            k = secrets.token_hex(4); b = {}
            try: b = await r.json()
            except Exception: pass
            idx = FAB.idx if FAB else {}; x = idx.get(str(b.get('id'))) or {}; ty, lim = INFK.get(kind, ('device', 60)); now = time.time()
            if kind == 'TEP MTU test': tg = [{'dev': (idx.get(i) or {}).get('name') or i, 'ip': (idx.get(i) or {}).get('ip', '')} for i in (b.get('src') or [])[:10]] + [{'dev': 'Cluster %s' % c, 'ip': ''} for c in (b.get('csrc') or [])[:8]]
            elif kind == 'Traceflow': tg = [{'dev': 'NSX Manager', 'ip': ''}]
            elif kind in ('Event Timeline', 'Related events', 'Control Plane and Clock'): tg = [{'dev': (idx.get(i) or {}).get('name') or i, 'ip': (idx.get(i) or {}).get('ip', '')} for i in (b.get('ids') or [])[:20]]
            else: tg = [{'dev': x.get('name'), 'ip': x.get('ip', '')}] if x.get('ip') else []
            nm = str(b.get('cmd') or '')[:80] if kind == 'Device command' else '%s → %s' % (b.get('src', ''), b.get('dst', '')) if kind == 'Traceflow' else kind if kind in ('Drop Reasons', 'Event Timeline', 'Related events', 'Control Plane and Clock') else ('Path MTU' if b.get('mode') == 'probe' else 'MTU %s' % b.get('size', 1572)) + (' + reverse' if b.get('reverse') else '')
            INFLIGHT[k] = {'id': 'op:' + k, '_wk': world.W.get() or '1', 'type': ty, 'kind': kind, 'name': nm, 'targets': tg, 'who': (r.get('u') or {}).get('name', ''), 'since': now, 'ends': now + lim,
                           'footprint': {'procs': [], 'files': [], 'nsx': [{'dev': 'NSX Manager', 'what': 'Traceflow object nsx-ts-* (deleted when the test ends; Verify deletes any left over)'}] if kind == 'Traceflow' else [], 'conns': []}}
            try: return await fn(r)
            finally: INFLIGHT.pop(k, None)
        w.__name__ = fn.__name__; return w
    return deco


@need('operator')
@inflight('TEP MTU test')
async def tep(r):
    b = await r.json(); src, dst, cs, cd, ips = tools2.tep_req(b); f = await ready()
    S.audit(r['u']['name'], 'test.tep', size=b.get('size'), mode=b.get('mode') or 'fixed', reverse=bool(b.get('reverse')), n_src=len(src), n_dst=len(dst) + len(ips), clusters=cs + cd, per=b.get('per'))
    k0 = src[0] if src else next((h['id'] for h in f.tree_['hosts'] if (h.get('cluster') or '') in cs), '')      # 한 번에 NSX 하나(첫 장비 · 클러스터의 NSX)
    return J(await off(tools2.tep_mtu, f.of(k0), b))      # 크기별 경로 MTU 탐색 · 역방향 · Edge 출발 · 클러스터 표본 · 메시 그림 자료(app/tools2.py)


@need('operator')
@inflight('Traceflow')
async def trace(r):
    b = await r.json(); S.audit(r['u']['name'], 'test.traceflow', **{k: b.get(k) for k in ('src', 'dst', 'proto', 'port')}); f = await ready(); return J(await off(lambda: diag.traceflow(f.for_ip(b.get('src', ''), b.get('dst', '')), b)))


@need('operator')
async def cap_tcp(r): n = point(r); return J(await off(diag.tcp, C.path(r.match_info['cid'], n)))


@need('admin')
async def hostkeys(r):
    if r.method == 'POST':
        b = await r.json(); h = str(b.get('host') or '')
        if b.get('accept'):      # 확인 대기 중인 키 수락: 화면에 보인 지문과 같을 때만
            fp = S.hk_pending.get(h)
            if not fp or fp != b.get('fp'): raise ValueError('This key is no longer waiting for confirmation. Reload the list')
            await offdb(S.q, 'insert or replace into hostkey values(?,?)', h, fp); S.hk_pending.pop(h, None); S.audit(r['u']['name'], 'hostkey.accept', host=h, fp=fp); return J({'ok': 1})
        await offdb(S.q, 'delete from hostkey where host=?', h); S.audit(r['u']['name'], 'hostkey.reset', host=h); load()
    return J(S.q('select * from hostkey') + [{'host': h, 'fp': fp, 'pending': 1} for h, fp in S.hk_pending.items()])


async def password(r):
    u = S.who(r.cookies.get('nt', ''))
    if not u: return J({'error': 'Login required'}, 401)
    r['u'] = u      # 현재 암호가 틀린 것은 권한 거부(403)이지 로그아웃(401)이 아니다: 401이면 화면이 로그인 창으로 바뀐다
    b = await r.json()
    if not isinstance(b, dict) or not isinstance(b.get('old'), str) or not isinstance(b.get('new'), str): raise ValueError('Enter the current and the new password')
    if u.get('ext') or (S.q('select ext from user where name=?', u['name']) or [{}])[0].get('ext'): raise ValueError('This is a directory (LDAP / Active Directory) account. Change the password in the directory')
    S.sessions.pop(await hashed(S.login, u['name'], str(b['old'])[:1024], r.remote, None, False), None)      # 이미 로그인한 세션: 현재 암호만 확인(2단계 인증은 로그인 때 했다)
    if b['old'] == b['new']: raise ValueError('The new password is the same as the current one')
    await hashed(S.set_user, u['name'], b['new'], u['role']); S.audit(u['name'], 'password'); return J({'ok': 1})


async def topper(i):
    last = 0
    while LIVE.get(i):
        try:
            f = fab(); h = f.idx.get(i[4:])
            if not h or h['kind'] != 'host': raise ValueError('Host not found')
            t, d = await off(f.top(h).next, last); last = t; msg = {'t': t, 'top': d}; await offdb(REC.put, 'top', h['id'], h['name'], WHO.get(i, ''), d, t); esxperf.keep(h['id'], t, d)
        except Exception as e: msg = {'t': time.time(), 'error': str(e) or type(e).__name__}; await asyncio.sleep(3)
        for w in list(LIVE.get(i, ())):
            try: await asyncio.wait_for(w.send_json(msg), 3)
            except Exception: LIVE.get(i, set()).discard(w)
    LIVE.pop(i, None); live_gone(i); f = FAB; t = f and f.tops.pop(i[4:], None)  # 녹화는 바로 끝내지 않는다: 90초 안에 돌아오면 이어 쓰고, 아니면 REC 가 끝낸다
    if t: t.stop = True


LIVE = {}      # 대상별 수집기 하나를 여러 화면이 함께 쓴다


IVS, WHO, WAKE, SINCE = {}, {}, {}, {}


def live_gone(i):
    """수집기가 끝난 대상의 작은 표를 비운다(예전에는 재시작할 때까지 남았다). 그새 다시 연 화면이 있으면 그대로 둔다"""
    if i in LIVE: return
    for d in (IVS, WHO, SINCE): d.pop(i, None)


def label(x):
    """기록 · 수집 · 알림에 쓰는 개체 이름: 같은 이름이 여럿이어도 구분되게 소속(Edge · 호스트 · VM)을 붙인다"""
    if x['kind'] == 'lif': return '%s / %s / %s' % (x.get('edge_name'), x.get('router'), x['name'])
    if x['kind'] == 'vnic': return '%s.%s' % (x['vm'], x['name'])
    if x.get('host_name'): return '%s / %s' % (x['host_name'], x['name'])
    if x['kind'] in ('lb', 'sr', 'pport') and x.get('edge'):
        f = FAB; e = next((z for z in (f.tree_ or {}).get('edges', []) if z.get('ip') == x['edge']), None) if f else None
        if e: return '%s / %s' % (e['name'], x['name'])
    return x['name']


def tick(t, iv):
    """기록 시각: 읽기 간격의 정각 격자(5초면 :00 :05 :10). 읽는 데 걸린 시간이 회차마다 달라도 간격이 일정하게 찍힌다."""
    return round(t / iv) * iv if iv >= 1 else t


class Same(Exception): pass


async def poller(i):
    prev, last, pvt = None, 0, None
    while LIVE.get(i):
        t0 = time.time(); ivn = min(IVS.get(i, {}).values() or [5]); fl_ = LIVE_MIN_DEV
        nowr = i in NOW; NOW.discard(i)      # 이번 읽기가 Refresh로 시작했는지. 여기서 지워야 하한 간격 안에 누른 Refresh가 다음 읽기 뒤에 한 번 더 읽히지 않는다
        try:
            f = fab(); x = f.idx.get(i)
            if x: fl_ = live_floor(x); ivn = max(ivn, fl_)
            if not x: raise ValueError('Object not found')
            g, c = await off(f.sample, x); tm = time.time(); vt = g.pop('_vt', None)
            if vt and vt == pvt: raise Same()      # vCenter 값이 아직 새로 만들어지지 않았다(20초 단위): 같은 값을 다시 기록하지 않는다
            pvt = vt; t = round(t0, 1) if nowr else tick(t0, ivn)      # Refresh 읽기는 실제로 읽기 시작한 시각: 격자로 반올림하면 다음 칸(미래 시각)에 찍히고 그 칸의 정기 읽기가 1초 뒤 시각으로 밀려 1초 간격 쌍이 생겼다(2026-12-07 실측). 정기 읽기는 그대로 격자 칸.
            # 기록 시각은 읽기를 시작한 격자 칸(읽기 시작은 격자 시각에 맞춘다). 끝난 시각으로 반올림하면 읽는 데 3~4초 걸릴 때 다음 칸으로 넘어가 다음 표본과 1~2초 간격 쌍이 생겼다(2026-12-05 실측)
            if t <= last: t = last + ivn if tm >= last + ivn * .5 else tm      # 같은 격자 칸에 두 번 찍히지 않게
            last = t; out = dict(g); dt = tm - prev[0] if prev else 0       # 초당 값은 실제로 읽은 시각 차이로 계산
            if dt > 0:
                pat, cat = getattr(prev[1], 'at', {}), getattr(c, 'at', {})
                for k, v in c.items():
                    if k not in prev[1]: continue
                    dk = cat[k] - pat[k] if k in cat and k in pat else dt      # 이 카운터를 읽은 두 시각의 차이(표본이 끝난 시각 차이가 아니다)
                    if dk < .5: continue                   # 너무 짧은 간격은 반올림 · 지연 오차가 수십 배로 커진다
                    d = (v - prev[1][k]) / dk
                    if d < 0: continue                     # 카운터 초기화
                    if k == 'rx_bytes': out['Rx Mbps'] = d * 8e-6
                    elif k == 'tx_bytes': out['Tx Mbps'] = d * 8e-6
                    elif k == 'rx_packets': out['Rx pps'] = d
                    elif k == 'tx_packets': out['Tx pps'] = d
                    elif k == 'drop': out['Drop pps'] = d
                    elif k.startswith('b:'): out[k[2:]] = d * 8e-6
                    elif k.startswith('r:'): out[k[2:]] = d
                    elif k.startswith('d:') and (d > 0 or not k.startswith('d:rx_') and not k.startswith('d:tx_')): out['drop %s/s' % k[2:]] = d
            if out:      # 기록 저장과 알림 판정을 한 번에 DB 풀에서(예전에는 알림 판정이 이벤트 루프에서 DB를 썼다)
                rv, lb, wh = {k: round(v, 3) for k, v in out.items()}, label(x), WHO.get(i, '')
                def save_(i=i, t=t, out=out, rv=rv, lb=lb, wh=wh): REC.put('live', i, lb, wh, rv, t); ALR.feed(i, t, out)
                await offdb(save_)
            prev = (tm, c); msg = {'t': t, 'v': {k: round(v, 3) for k, v in out.items()}, 'cost': round(tm - t0, 2)}
            if x.get('kind') == 'edge':      # 서비스 코어(Edge root 필요)를 못 읽은 이유: 화면이 빈 카드 안에 보여 준다
                sv = f.svc_state(x)
                if sv and sv[0] != 'ok':
                    w = unlock_left('root', x['ip']); msg['svc'] = {'s': 'blocked' if w else sv[0], 'm': sv[1][:200], 'wait': w}
                nr = f.snat_unread(x)      # QA B-3: 읽지 못한 Gateway SNAT 사용률은 빠뜨리지 않고 '못 읽음'으로 알린다
                if nr: msg['unread'] = [str(z)[:240] for z in nr[:20]]
        except Same: msg = None
        except Exception as e:
            msg = {'t': time.time(), 'error': str(e) or type(e).__name__, 'cost': round(time.time() - t0, 2)}
        for w in list(LIVE.get(i, ()) if msg else ()):
            try: await asyncio.wait_for(w.send_json(msg), 3)
            except Exception: LIVE.get(i, set()).discard(w)
        await asyncio.sleep(.2); e = WAKE.setdefault(i, asyncio.Event())
        while LIVE.get(i):      # 보는 사람이 없어지면 바로 끝내고, 간격이 바뀌면 다시 계산한다
            iv_ = max(fl_, min(IVS.get(i, {}).values() or [5]))
            # 다음 격자 시각까지: 지금 이후의 첫 격자 칸. 예전에는 읽기 시작 시각을 반올림한 칸 + 1이라, 시작이 칸보다 조금 이르면(읽는 데 수 초)
            # 그 칸이 이미 지나 바로 다시 읽었다 — 1~2초 간격 표본이 끼어 차트 선이 끊기고, 짧은 간격의 초당 값이 튀었다(2026-12-05 실측)
            # 다음 읽기는 이번 읽기 시작에서 하한 간격(fl_) 이상 지난 첫 격자 칸: 읽는 데 오래 걸리거나 Refresh로 칸 사이에서 읽었어도 장비를 fl_초보다 자주 읽지 않는다
            now_ = time.time(); left = math.ceil(max(now_ + .01, t0 + fl_ - .05) / iv_) * iv_ - now_      # .05: 깨어난 시각의 지연(수 ms) 때문에 격자 칸을 하나 건너뛰지 않게
            if i in NOW:      # Refresh: 하한 간격이 지났으면 바로, 아니면 하한 간격이 끝날 때 읽는다
                if now_ - t0 >= fl_ - .05: break      # NOW 는 다음 읽기 시작에서 지운다(그 읽기가 Refresh 읽기임을 알아야 기록 시각을 정한다)
                left = min(left, t0 + fl_ - now_)
            if left <= 0: break
            e.clear()
            try: await asyncio.wait_for(e.wait(), left)
            except asyncio.TimeoutError: break
    LIVE.pop(i, None); WAKE.pop(i, None); live_gone(i)  # 녹화는 90초 동안 유지(화면 이동 · 뒤로 가기 뒤 이어 쓰기), REC.sweep 이 끝낸다


LIVE_MIN_DEV = 2      # 장비 CLI(SSH)로 읽는 실시간 값의 최소 간격(초): Edge · ESX에 부하를 적게 준다. vCenter · NSX API 값은 1초까지


def live_floor(x):
    """실시간 읽기 간격의 하한. Edge(그 인터페이스 · 물리 포트 · LB 포함)와 SSH로 읽는 ESX 값은 LIVE_MIN_DEV초, vCenter · NSX API 값은 1초"""
    k = x.get('kind')
    if k == 'mgr' or k in ('vm', 'host') and x.get('mo'): return 1
    return LIVE_MIN_DEV


@need('viewer')
async def live(r):
    top = bool(r.query.get('top')); x = target(r); iv = min(30, max(live_floor(x), float(r.query.get('iv', 2)))); ws = web.WebSocketResponse(heartbeat=20); await ws.prepare(r)
    i = ('top:' if top else '') + x['id']; first = i not in LIVE
    if first and len(LIVE) >= ff.L['live']: await ws.send_json({'t': time.time(), 'error': 'This size (%s) allows %d live objects at once' % (ff.L['name'], ff.L['live']), 'limit': 1, 'cost': 0}); await ws.close(); return ws
    WHO[i] = r['u']['name']; LIVE.setdefault(i, set()).add(ws); IVS.setdefault(i, {})[ws] = iv
    if i in WAKE: WAKE[i].set()
    if first: SINCE[i] = time.time(); asyncio.create_task(topper(i) if top else poller(i))
    tok = r.cookies.get('nt', ''); t0 = time.time(); u_ = r['u']['name']; rk = ('top', x['id']) if top else ('live', i)
    try:
        while not ws.closed:
            if time.time() - t0 > LIVEMAX: await ws.send_json({'t': time.time(), 'stopped': 'Live data reached the %d-hour limit. Start it again to continue.' % (LIVEMAX // 3600), 'cost': 0}); await ws.close(); break      # stopped: 화면이 다시 연결하지 않는다. 소켓을 닫아 장비 폴링을 멈춘다(QA PERF-05: 예전에는 이 두 문장이 주석 안에 있었다)
            try:
                m = await ws.receive(timeout=PARK_TICK)
                if m.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING, WSMsgType.ERROR): break
                if m.type == WSMsgType.TEXT: await park_msg(ws, u_, i, m.data)
            except asyncio.TimeoutError: pass
            if not S.who(tok): await ws.close(); break
            p_ = PARK.get(ws)
            if p_ and not p_['keep'] and rk not in REC.on and time.time() - p_['t'] > park_min() * 60:      # 뒤에 둔 화면이 기한을 넘었다(녹화 중이면 녹화가 끝날 때까지 둔다)
                await park_stop(ws, 'Live reading stopped after %d min in the background. Open the page again to restart it' % park_min()); break
    finally:
        LIVE.get(i, set()).discard(ws); IVS.get(i, {}).pop(ws, None); PARK.pop(ws, None)
        if i in WAKE: WAKE[i].set()
    return ws


# 뒤에 둔 실시간 화면(QA M4). 화면이 다른 메뉴로 가면 소켓은 그대로 두고 {"park": 1}을 보낸다(돌아오면 {"park": 0}, 고정은 {"keep": 1}).
#  - 사용자마다 뒤에 둘 수 있는 실시간 화면은 PARK_MAX개. 넘으면 가장 오래 뒤에 있던 것(고정하지 않은 것 먼저)을 멈춘다.
#  - 뒤에 둔 지 park_min()분이 지나면 멈춘다: 설정 live_min(사용하지 않을 때 멈춤)이 있으면 그 값, 0(사용자가 멈출 때까지)이면 PARK_MIN.
#    고정(keep)한 화면과 녹화 중인 대상은 기한 없이 둔다(LIVEMAX 4시간은 그대로)
PARK, PARK_MAX, PARK_MIN, PARK_TICK = {}, 3, 15, 30
NOW, NOWT = set(), {}      # Refresh를 누른 실시간 대상(poller가 기다리지 않고 바로 읽는다)
PG_MAX = max(12, int(ff.L.get('live') or 12))      # 한 화면(pg)에 묶어 셀 수 있는 실시간 연결 수(Boards 한 화면이 여는 최대 연결 = 크기별 실시간 개체 한도)


def park_min(): return sett()['live_min'] or PARK_MIN


async def park_stop(ws, why):
    PARK.pop(ws, None)
    try: await ws.send_json({'t': time.time(), 'stopped': why, 'cost': 0}); await ws.close()
    except Exception: pass


async def park_msg(ws, u, i, data):
    try: j = json.loads(data)
    except ValueError: return
    if not isinstance(j, dict): return
    if 'park' in j:
        if j['park']:
            pg = str(j.get('pg') or '')[:80] or id(ws)
            if sum(1 for z in PARK.values() if z['u'] == u and z['pg'] == pg) >= PG_MAX: pg = id(ws)      # 한 화면이 여는 연결 수(Boards 최대 패널)를 넘으면 따로 세어 PARK_MAX · 자동 멈춤을 피하지 못하게 한다
            PARK[ws] = {'u': u, 'i': i, 't': time.time(), 'keep': bool(j.get('keep')), 'pg': pg}
        else: PARK.pop(ws, None)
    if 'keep' in j and ws in PARK: PARK[ws]['keep'] = bool(j['keep'])
    if j.get('now') and i in WAKE and time.time() - NOWT.get(i, 0) > 2: NOWT[i] = time.time(); NOW.add(i); WAKE[i].set()      # Refresh: 다음 격자 시각을 기다리지 않고 지금 한 번 읽는다(2초에 한 번까지)
    # 한도는 화면 단위: 한 화면(Boards 등)이 여러 연결을 열어도 한 화면으로 센다(pg). pg가 없는 옛 화면은 연결 하나가 한 화면
    G = {}
    for w, z in PARK.items():
        if z['u'] == u: g = G.setdefault(z['pg'], [z['keep'], z['t'], []]); g[0] = g[0] or z['keep']; g[1] = min(g[1], z['t']); g[2].append(w)
    mine = sorted(G.values(), key=lambda z: (z[0], z[1]))      # 고정하지 않은 것 · 오래된 것부터
    while len(mine) > PARK_MAX:
        for w in mine.pop(0)[2]: await park_stop(w, 'Live reading stopped: up to %d live pages can keep running in the background for each user, and this was the oldest. Open the page again to restart it' % PARK_MAX)


@need('operator')
async def cap_start(r):
    b = await r.json(); return J({'id': await off(C.start, r['u']['name'], b['points'], b.get('expr', ''), b.get('secs', 15), b.get('snap', 256), b.get('ka'))})


@need('viewer')
async def cap_list(r):
    st = S.get('settings') or {}
    def rows(): return [z for z in (dict(json.loads(x['doc']), state=x['state'], size=C.size(x['id'])) for x in S.q('select id,doc,state from cap order by t desc limit 1000')) if wrec(z)]
    l = await off(rows); u = shutil.disk_usage(C.dir)
    if r.query.get('v') != '2': return J(l[:50])
    return J({'rows': l, 'keep': st.get('keep', SDEF['keep']), 'days': st.get('keep_days', SDEF['keep_days']), 'free': u.free, 'max': BUD.limit('cap') if BUD else 8 << 30})


@need('operator')
async def cap_delete(r):
    b = await r.json(); u = r['u']; adm = adm_(r, 'capture')
    # 운영자는 자기가 시작 · 업로드한 캡처만 지운다(다른 사람의 증거를 지우지 않게). 관리자는 모두
    if b.get('all'): ids = [x['id'] for x in (S.q('select id from cap') if adm else S.q('select id from cap where who=?', u['name'])) if wrec(C.get(x['id']) or {})]      # 지금 세계의 캡처만
    else:
        ids = [str(i) for i in (b.get('ids') or [])][:1000]
        if world.W.get() is not None and any(not (C.get(i) and wrec(C.get(i))) for i in ids): return J({'error': 'Capture not found'}, 404)      # QA A-12: 다른 세계의 캡처는 지우지 않는다(존재도 알리지 않는다 — 실행 중 409 보다 먼저). NSX 하나면 예전 그대로
        if not adm:
            other = [i for i in ids if S.q('select 1 from cap where id=? and who<>?', i, u['name'])]
            if other: return J({'error': 'You can delete only captures that you started or uploaded. Ask an administrator to delete the others'}, 403)
        if any(i in C.run for i in ids): return J({'error': 'A selected capture is still running. Stop it first, then delete it'}, 409)
    return J({'deleted': await off(C.delete, ids, u['name'])})


def cap(r):
    d = C.get(r.match_info['cid'])
    if not d or not wrec(d): raise ValueError('Capture not found')      # QA A-12: 상세 · 비교 · 내려받기 · 패킷 · 중지 모두 지금 세계의 캡처만
    return d


@need('viewer')
async def cap_get(r):
    d = cap(r)
    if not wrec(d): raise ValueError('Capture not found')
    return J(d)


@need('operator')
async def cap_stop(r):
    cap(r); d = C.run.get(r.match_info['cid'])
    if d: d['stop'] = True; S.audit(r['u']['name'], 'capture.stop', id=d['id'])
    return J({'ok': 1})


@need('viewer')
async def cap_compare(r): cap(r); return J(await off(C.compare, r.match_info['cid']))


@need('operator')                      # KEEPALIVE-N1: LB 세션 하나의 keep-alive · 유휴 · 닫힘을 캡처에서 요약(pcap 내용을 읽으므로 캡처 권한)
async def cap_ka(r):
    d = cap(r)
    if d['state'] == 'running': raise ValueError('The summary is available after the capture finishes')
    def pth(n):
        p = C.path(d['id'], n); return p if os.path.exists(p) and os.path.getsize(p) > 24 else None
    return J(await off(__import__('keepalive').summary, d, pth))


@need('operator')                      # KEEPALIVE-N2: LB의 캡처 지점(Active Edge의 게이트웨이 SR 인터페이스)을 동기화한 Policy 구성으로 찾는다(장비 호출 없음). 이전 트리의 LB에는 sr · lr이 없다
async def ka_points(r):
    lid, e = r.match_info['lid'], r.query.get('edge', '')
    if not re.fullmatch(r'lb:[\w.:-]{1,200}', lid): raise ValueError('Invalid load balancer')
    if e and not re.fullmatch(r'[0-9A-Za-z.:-]{1,64}', e): raise ValueError('Invalid Edge')
    return J(await off(__import__('keepalive').resolve_points, fab(), lid, e))


def point(r):
    d, n = cap(r), int(r.match_info['n'])
    if not 0 <= n < len(d['points']): raise ValueError('Point not found')
    return n


@need('operator')
async def cap_packets(r): return J(await off(C.packets, r.match_info['cid'], point(r)))


@need('operator')                      # pcap에는 업무 데이터가 들어 있을 수 있어 캡처 권한자만 다운로드한다
async def cap_file(r):
    n = point(r); p = C.path(r.match_info['cid'], n); S.audit(r['u']['name'], 'capture.download', id=r.match_info['cid'], point=n)
    if not os.path.exists(p): raise ValueError(capmod.GONE)
    return web.FileResponse(p, headers={'Content-Disposition': 'attachment; filename="%s-%02d.pcap"' % (r.match_info['cid'], n), 'Content-Type': 'application/vnd.tcpdump.pcap'})


@need('operator')
async def cap_zip(r):
    d = cap(r); S.audit(r['u']['name'], 'capture.case', id=d['id']); p = os.path.join(C.dir, d['id'], 'case.zip')
    def mk():
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_DEFLATED) as z:
            cm = C.compare(d['id']); P_ = d['points']
            z.writestr('00-points.csv', csv_text(['No', 'Point', 'Filter', 'Packets', 'Missing here (seen at another point)', 'File'], [[n + 1, q.get('name', ''), q.get('expr', ''), (cm.get('pk') or [''] * len(P_))[n], cm['miss'][n] if n < len(cm['miss']) else '', '%02d_%s.pcap' % (n + 1, fname(q.get('name', ''))[:60])] for n, q in enumerate(P_)]))
            z.writestr('10-comparison.csv', csv_text(['Verdict', 'Reason'], [[cm.get('verdict', ''), cm.get('why', '')]]) + csv_text(['Source', 'Destination', 'Protocol'] + ['%d. packets' % (n + 1) for n in range(len(P_))] + ['%d. missing' % (n + 1) for n in range(len(P_))], [[x['src'], x['dst'], x['proto']] + x['n'] + x['miss'] for x in cm['rows']]))
            for n, q in enumerate(P_):
                if os.path.exists(C.path(d['id'], n)): z.write(C.path(d['id'], n), '%02d_%s.pcap' % (n + 1, fname(q.get('name', ''))[:60]))
    await off(mk); return web.FileResponse(p, headers={'Content-Disposition': "attachment; filename*=UTF-8''%s.zip" % urllib.parse.quote(fname('Lynceus-capture', d.get('name') or '', time.strftime('%Y-%m-%d_%H%M%S', time.localtime(d.get('t', time.time())))))})


@need('admin')
async def conf_get(r):
    if FAB and not S.get('cms'):      # vCenter와 NSX 연결을 아직 확인한 적이 없으면 지금 확인한다(동기화 전에도 통합 화면이 맞게 보이도록)
        try: await off(FAB.map_vcs)
        except Exception: pass
    c = S.get('target') or {}; pend = S.get('tlspending') or {}
    def st(k, i, a, v):      # fp_auto: 시작할 때 자동으로 고정한 지문(관리자가 확인 전) · tlsch: 고정한 지문과 다른 인증서를 본 기록(관리자가 수락 전)
        z = {'fp_auto': 1, 'fp_auto_t': v.get('fp_auto_t')} if v.get('fp_auto') else {}
        q = pend.get('%s:%s:%s' % (k, i, a))
        if q and fpnorm(v.get('fp')) == q.get('saved'): z['tlsch'] = {'saved': q['saved'], 'seen': q['seen'], 't': q['t']}
        return z
    return J(dict({k: ('' if k in SECRET else c.get(k, '')) for k in KEYS}, same_edge=c.get('same_edge', True), saved=[k for k in SECRET if c.get(k)], vcenters=[dict({k: v.get(k) for k in ('id', 'addr', 'user', 'verify', 'name', 'desc', 'off', 'fp')}, **st('vcenter', v.get('id'), v.get('addr'), v)) for v in c.get('vcenters') or []], nsxs=[dict({k: v.get(k) for k in ('id', 'manager', 'nsx_user', 'verify', 'name', 'desc', 'off', 'fp')}, **st('nsx', v.get('id'), v.get('manager'), v)) for v in c.get('nsxs') or []], vcmap=S.get('vcmap') or {}, vcpin=S.get('vcpin') or {}, vcmulti=S.get('vcmulti') or {}, cms=S.get('cms') or {}, nsx_max=ff.L['nsx'], **(st('nsx', '', c.get('manager'), c) if c.get('manager') else {})))


def okaddr(a): return bool(a) and all(ch.isalnum() or ch in '.-' for ch in a)


FP_RE = re.compile(r'^(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$|^[0-9A-Fa-f]{64}$')


def fpnorm(fp):
    """SHA-256 지문을 AA:BB:… 형식으로. 형식이 틀리면 ''"""
    fp = str(fp or '').strip()
    if not FP_RE.match(fp): return ''
    h = fp.replace(':', '').upper(); return ':'.join(h[i:i + 2] for i in range(0, 64, 2))


def need_tls(verify, fp, what):
    """NSX Manager · vCenter 연결은 CA 검증(시스템 저장소 + 신뢰할 CA)을 켜거나, 사람이 확인한 인증서 지문을 고정해야 저장한다"""
    if verify: return
    if not fpnorm(fp): raise ValueError('Turn on Verify CA, or validate the connection and accept the %s certificate thumbprint before saving' % what)


def unpinned():
    """CA 검증도 지문 고정도 없이 저장된 NSX Manager · vCenter(이 기능 전에 저장한 설정). (종류, ID, 이름, 주소)"""
    c = S.get('target') or {}; o = []
    if c.get('manager') and not c.get('verify') and not fpnorm(c.get('fp')): o.append(('nsx', '', c.get('name') or c['manager'], c['manager']))
    o += [('nsx', v['id'], v.get('name') or v['manager'], v['manager']) for v in c.get('nsxs') or [] if not v.get('verify') and not fpnorm(v.get('fp'))]
    o += [('vcenter', v['id'], v.get('name') or v['addr'], v['addr']) for v in c.get('vcenters') or [] if not v.get('verify') and not fpnorm(v.get('fp'))]
    return o


def tls_changed(host, saved, seen):
    """고정한 지문과 다른 인증서(vsphere.Pin 이 접속을 거부한 순간, 암호는 보내지 않았다). SSH 호스트 키와 같은 모델:
    바뀐 지문은 대기(tlspending)에 두고 감사 tls.changed 를 (연결, 새 지문)마다 한 번 남긴다. 관리자가 Needs attention 에서 확인 · 수락하기 전에는 계속 거부한다"""
    saved = fpnorm(saved); seen = fpnorm(seen) or ''
    with PINLOCK:
        P = dict(S.get('tlspending') or {}); hit = 0
        for k, i, n, a, v, f, off_ in dev_accounts():
            if _vs_.hostkey(a) != _vs_.hostkey(host) or f != saved: continue      # 'vc.example:443' 과 'vc.example' 은 같은 연결
            key = '%s:%s:%s' % (k, i, a); old = P.get(key) or {}
            if old.get('seen') == seen and old.get('saved') == saved: continue
            P[key] = {'saved': saved, 'seen': seen, 't': time.time(), 'name': n}; hit = 1
            S.audit('system', 'tls.changed', kind=k, name=n, addr=a, saved=saved, seen=seen)
        if hit: S.put('tlspending', P)


def tls_clear(k, i, a):
    with PINLOCK:
        P = dict(S.get('tlspending') or {})
        if P.pop('%s:%s:%s' % (k, i, a), None) is not None: S.put('tlspending', P)


PINLOCK = threading.Lock()
import vsphere as _vs_; _vs_.TLS_CHANGED[:] = [tls_changed]


def pin_scan(force=False):
    """고정되지 않은 연결마다 지금 보이는 인증서 지문을 받아 둔다(다음 연결 때, 1시간마다). 처음 본 지문은 감사 기록에 남긴다"""
    seen = S.get('pinseen') or {}; now = time.time(); keep = {}; U = unpinned()
    due = {a for k, i, n, a in U if force or now - (seen.get('%s:%s:%s' % (k, i, a)) or {}).get('t', 0) > 3600}
    def get(a):
        try: return peer(a)
        except Exception as e: return {'err': str(e)[:160]}
    with _cf.ThreadPoolExecutor(4) as ex: got = dict(zip(due, ex.map(get, due)))      # 닿지 않는 장비가 여럿이어도 한 번의 대기 시간(8초) 안에
    for k, i, n, a in U:
        key = '%s:%s:%s' % (k, i, a); x = seen.get(key)
        if a in due:
            z = got[a]
            if z.get('err'): x = dict(x or {}, t=now, err=z['err'])
            else:
                if not x or x.get('fp') != z['fp']: S.audit('system', 'tls.unpinned', kind=k, name=n, addr=a, fp=z['fp'])
                x = dict(z, t=now, err='')
        keep[key] = x
    if keep != seen: S.put('pinseen', keep)
    return [{'kind': k, 'id': i, 'name': n, 'addr': a, 'cert': keep.get('%s:%s:%s' % (k, i, a)) or {}} for k, i, n, a in unpinned()]


def vc_owners(c, pin):
    """FF-N1 C-VCWORLD: 저장 시점에 아는 vCenter 소속 {NSX 인스턴스 px: {vCenter id}}. Hub.__init__ 의 own() 규칙을 따른다:
    관리자 지정 vcpin 이 먼저, 그다음 compute manager 대조 vcmap(동기화 · 등록 때 map_vcs 가 쓴다), Multi NSX vCenter(vcmulti)는 그 NSX 인스턴스 모두.
    소속을 모르는 vCenter(vcmap · vcpin 에 없는 새 vCenter, 또는 지금 없는 NSX 를 가리키는 것)는 어느 인스턴스에도 세지 않는다 —
    Hub 는 이것을 첫 NSX 의 Fabric 에 두지만 실제 소속은 compute manager 대조 전에는 모른다. 첫 NSX 에 세면 다른 NSX 에 붙을 vCenter 도
    첫 NSX 가 가득 찼다는 이유로 거부된다. 그래서 합계 검사(commit)만 받고, 대조로 드러나 넘치면 ff.say_w 경고 · vc_over_note 감사 기록"""
    c = c or {}; vm, multi = S.get('vcmap') or {}, S.get('vcmulti') or {}
    o = {p: set() for p in ([''] if c.get('manager') else []) + ['n%s~' % n['id'] if str(n['id']) not in ('', '1') else '' for n in c.get('nsxs') or []]}      # hub.pxof
    for v in c.get('vcenters') or []:
        i = v['id']; own = {pin[i]} if i in pin else ({vm[i]} | set(multi.get(i) or ())) if i in vm else set()
        for p in own & set(o): o[p].add(i)
    return o


def vc_world_name(c, px):
    """NSX 인스턴스 표시 이름(관리자 화면 — 이름 · Manager 주소)"""
    n = c if px == '' else next((x for x in c.get('nsxs') or [] if 'n%s~' % x['id'] == px), {})
    a = n.get('manager') or ''; nm = n.get('name') or a
    return '%s (%s)' % (nm, a) if a and nm != a else nm or px


def vc_world_over(c0, pin0, c1, pin1):
    """FF-N1 C-VCWORLD: 소속을 아는 vCenter 를 NSX 인스턴스마다 세어, 한도(ff.L['vcs'])를 넘으면서 이 변경으로 늘어나는 인스턴스가 있으면 거부 문구.
    C-VCKEEP 과 같이 이미 넘는 인스턴스는 늘리는 변경만 거부한다(줄이기 · 같은 수의 편집 · 인증서 고정은 통과). commit · vcworld 는 관리자 전용(need('admin'))이라
    다른 NSX 인스턴스 이름 · 주소를 적어도 된다"""
    a, b, lim = vc_owners(c0, pin0), vc_owners(c1, pin1), ff.L['vcs']
    bad = [(p, len(v)) for p, v in b.items() if len(v) > lim and len(v) > len(a.get(p) or ())]
    if not bad: return ''
    return 'This size (%s) allows %d vCenter instances per NSX instance. Over the limit after this change: %s. Remove a vCenter, assign it to another NSX instance, or redeploy with a larger size' % (ff.L['name'], lim, ', '.join('%s: %d' % (vc_world_name(c1, p), n) for p, n in bad))


def vc_over_note():
    """FF-N1 C-VCWORLD: 동기화 · compute manager 대조로 드러난 NSX 인스턴스별 vCenter 수 초과를 감사 기록에 남긴다. 실제 장비 상태라 거부하지 않는다.
    같은 상태가 동기화마다 반복 기록되지 않게 상태(<인스턴스: 수>)가 바뀔 때만 남긴다(vcover). 세는 방식은 화면(wsync)과 같다:
    그 인스턴스 Fabric 이 읽는 vCenter(사용 중지 제외), 첫 NSX 에서는 소속 없는 vCenter 제외"""
    if not FAB: return
    U = world.unassigned(FAB) if world.active(FAB) else frozenset(); lim = ff.L['vcs']
    now = {f.px: len([v for v in list(f.vcs) if v not in U]) for f in FAB.fabs}; now = {p: n for p, n in now.items() if n > lim}
    old = S.get('vcover') or {}
    if now == old: return
    for f in FAB.fabs:
        p = f.px; n, o = now.get(p), old.get(p)
        if n == o: continue
        nm = FAB.name(f) or f.c.get('manager')
        if n: S.audit('system', 'world.vcenter.over', instance=nm, manager=f.c.get('manager', ''), vcenters=n, limit=lim, size=ff.L['name'], action='Redeploy with a larger size, or assign vCenters to another NSX instance')
        else: S.audit('system', 'world.vcenter.within', instance=nm, manager=f.c.get('manager', ''), vcenters=len([v for v in list(f.vcs) if v not in U]), limit=lim)
    S.put('vcover', now)


def busy_reload():
    """허브를 다시 만들기(load) 전 확인: 캡처 · 동기화(모든 세계)가 돌고 있으면 거절한다 — 옛 허브를 닫으면 그 작업이 끊긴다"""
    if C.run: raise ValueError('Try again after the capture finishes')
    if any((z or {}).get('run') for z in list(SY.d.values())): raise ValueError('Try again after the inventory sync finishes')


def commit(r, c, what):
    busy_reload()
    p = os.path.join(S.root, 'tree.json')
    if os.path.exists(p) and (S.get('target') or {}).get('manager') != c.get('manager'): os.unlink(p)
    lim, n0 = ff.L['vcs'] * max(1, nworlds(c)), len((S.get('target') or {}).get('vcenters') or [])      # 한도는 vCenter 를 늘릴 때만 막는다. 한도를 넘는 기존 설정(이전 버전 · 크기 축소)은 인증서 고정 등 다른 저장을 막지 않는다(경고는 ff 크기 점검)
    if len(c.get('vcenters') or []) > max(lim, n0): raise ValueError('This size (%s) allows %d vCenter instances per NSX instance (%d for %d NSX instances)' % (ff.L['name'], ff.L['vcs'], ff.L['vcs'] * max(1, nworlds(c)), max(1, nworlds(c))))      # 소속을 아직 모르는 새 vCenter 는 이 합계 검사만 받는다(vc_owners)
    e = vc_world_over(S.get('target') or {}, S.get('vcpin') or {}, c, S.get('vcpin') or {})      # C-VCWORLD: 소속을 아는 vCenter 는 NSX 인스턴스마다
    if e: raise ValueError(e)
    S.put('target', c); load(); S.audit(r['u']['name'], 'source.' + what, manager=c.get('manager', ''))


@need('admin')
async def conf_put(r):
    """NSX와 장비 계정. 보낸 항목만 바꾸고, 암호를 비우면 저장된 값을 쓴다."""
    b, old = await r.json(), S.get('target') or {}
    c = dict(old); c.update({k: b[k] for k in KEYS if k in b and (b[k] or k not in SECRET)})
    for k in b.get('clear') or []:
        if k in ('edge_pw', 'edge_root_pw', 'host_pw', 'overrides', 'vc_root_pw'): c[k] = ''
    if not okaddr(c.get('manager')): raise ValueError('Check the NSX Manager address')
    if c['manager'] != old.get('manager') and not b.get('nsx_pw'): raise ValueError('Enter the password again when the Manager address changes')
    if any(k in b for k in ('manager', 'nsx_user', 'nsx_pw', 'verify', 'fp')):      # 연결을 저장할 때만. 장비 암호만 바꾸는 저장은 이전 설정 그대로(고정 안내는 Needs attention에)
        need_tls(c.get('verify'), c.get('fp'), 'NSX Manager'); c['fp'] = fpnorm(c.get('fp'))
        if 'fp' in b or 'verify' in b: c.pop('fp_auto', None); c.pop('fp_auto_t', None)      # 관리자가 확인해 저장한 지문 · CA 검증: 자동 고정 표시를 지운다
    if old.get('manager') and c['manager'] != old.get('manager'):      # 다른 NSX를 가리키면 저장한 장비 암호를 다시 받는다(가짜 NSX가 알려 준 주소로 root 암호를 보내지 않게)
        for k_ in ('edge_pw', 'edge_root_pw', 'host_pw'):
            if not b.get(k_): c[k_] = ''
        if not b.get('overrides'): c['overrides'] = ''
    for n, l in enumerate((c.get('overrides') or '').splitlines(), 1):
        w = l.split(None, 2)
        try: ipaddress.ip_address(w[1]); good = len(w) == 3 and w[0] in ('edge', 'edgeroot', 'host', 'vcroot')
        except (ValueError, IndexError): good = False
        if l.strip() and not good: raise ValueError('Per-device passwords line %d is not valid (type IP password)' % n)
    if C.run: raise ValueError('Try again after the capture finishes')
    devices.cb_reset(c['manager'])      # QA PERF11-N3: 관리자가 저장 · 확인하는 연결은 열린 회로에 막히지 않는다(그 주소의 회로 · unreachable 멈춤을 지우고 바로 보낸다)
    f = Fabric(S, c); pv = None
    try:
        v = await off(f.nsx.get, '/api/v1/node')
        if any(k in b for k in ('manager', 'nsx_user', 'nsx_pw')): pv = await off(acctpriv.nsx_check, f.nsx.get)      # 변경 권한 계정은 명시적 허용 없이 등록하지 않는다(장비 암호 보관 위험)
    finally: f.close()
    if pv is not None: c['acct'] = acctpriv.decide(pv, b.get('allow_priv'), r['u']['name'])
    commit(r, c, 'nsx')
    if pv and pv.get('priv'): S.audit(r['u']['name'], 'privileged device account allowed', device='NSX ' + c['manager'], roles=', '.join(pv.get('roles') or []))
    if (fpnorm(c.get('fp')), bool(c.get('verify')), c['manager']) != (fpnorm(old.get('fp')), bool(old.get('verify')), old.get('manager')): tls_clear('nsx', '', old.get('manager') or c['manager'])      # QA R1: 접속 확인에 성공했고 지문 · 검증 방식 · 주소가 실제로 바뀐 저장만. 사용자 이름 · 암호만 바꾼 저장은 '인증서 바뀜' 대기를 그대로 둔다
    ch = [k for k in ('edge_user', 'edge_pw', 'edge_root_pw', 'host_pw', 'overrides', 'vc_root_pw') if (c.get(k) or '') != (old.get(k) or '')]      # 장비 암호를 바꾸거나 지운 것은 이름만 남긴다(값은 남기지 않는다)
    if ch: S.audit(r['u']['name'], 'device passwords changed', items=', '.join(ch))
    return J({'ok': 1, 'version': v.get('product_version')})


@need('admin')
async def validate(r):
    """저장하지 않고 연결만 확인한다. 인증서를 함께 돌려주어 사람이 확인하게 한다."""
    b, c = await r.json(), S.get('target') or {}; a = b.get('addr')
    if not okaddr(a) or not b.get('user'): raise ValueError('Check the address and username')
    devices.cb_reset(a)      # QA PERF11-N3: 관리자가 저장 · 확인하는 연결은 열린 회로에 막히지 않는다(그 주소의 회로 · unreachable 멈춤을 지우고 바로 보낸다)
    cert = await off(peer, a); v = next((x for x in c.get('vcenters') or [] if x['id'] == b.get('id')), None)
    fp = fpnorm(b.get('fp'))
    # 검증을 끈 연결은 사람이 확인한 지문이 있어야 암호를 보낸다. 없거나 다르면 인증서만 돌려주고(암호 보내지 않음) 화면이 확인을 받은 뒤 지문과 함께 다시 부른다
    if not b.get('verify') and fp != cert['fp']: return J({'cert': cert, 'need_pin': 1})
    if b.get('verify') and fp and fp != cert['fp']: return J({'cert': cert, 'need_pin': 1})
    if b.get('type') == 'vcenter':
        pw = b.get('pw') or (v['pw'] if v and v['addr'] == a and v['user'] == b['user'] else '')
        if not pw: raise ValueError('Enter the password')
        x = VC({'addr': a, 'user': b['user'], 'pw': pw, 'verify': b.get('verify'), 'fp': fp})
        try: await off(x.login); i = await off(x.inventory)
        finally: await off(x.close)      # QA OPS-20: 조회가 실패해도 세션을 Logout 한다
        return J({'cert': cert, 'name': x.name, 'found': 'Hosts %d, VMs %d, datastores %d' % (len(i['hosts']), len(i['vms']), len(i['ds']))})
    n2 = next((x for x in c.get('nsxs') or [] if x['id'] == b.get('id')), None)
    pw = b.get('pw') or (n2['nsx_pw'] if n2 and n2['manager'] == a and n2['nsx_user'] == b['user'] else c.get('nsx_pw') if c.get('manager') == a and c.get('nsx_user') == b['user'] else '')
    if not pw: raise ValueError('Enter the password')
    f = Fabric(S, {'manager': a, 'nsx_user': b['user'], 'nsx_pw': pw, 'verify': b.get('verify'), 'fp': fp})
    try: n = await off(f.nsx.get, '/api/v1/node'); t = await off(f.nsx.all, '/api/v1/transport-nodes')
    except RuntimeError as e: raise ValueError('Incorrect username or password' if ' 401 ' in str(e) or ' 403 ' in str(e) else str(e))
    finally: f.close()
    k = [(x.get('node_deployment_info') or {}).get('resource_type') for x in t]; return J({'cert': cert, 'name': 'NSX ' + str(n.get('product_version')), 'found': 'Edges %d, hosts prepared for NSX %d' % (k.count('EdgeNode'), k.count('HostNode'))})


@need('viewer')
async def pins(r):
    """고정되지 않은 NSX Manager · vCenter 인증서(Needs attention). 관리자는 지금 보이는 인증서를 확인하고 수락(지문 고정)한다"""
    if r.method == 'POST':
        if not adm_(r, 'integration'): return J({'error': 'Permission denied'}, 403)
        b = await r.json(); c = dict(S.get('target') or {}); k, i, fp = b.get('kind'), str(b.get('id') or ''), fpnorm(b.get('fp'))
        if not fp: raise ValueError('Check the certificate thumbprint')
        if k == 'nsx' and not i: e, L = c, None
        else:
            L = [dict(v) for v in c.get('nsxs' if k == 'nsx' else 'vcenters') or []] if k in ('nsx', 'vcenter') else []
            e = next((v for v in L if v['id'] == i), None)
        if not e: raise ValueError('Account not found')
        a = e.get('manager') or e.get('addr'); z = await off(peer, a)
        if z['fp'] != fp: raise ValueError('The certificate presented by %s now differs from the one you reviewed. Review it again' % a)
        was = fpnorm(e.get('fp')); e['fp'] = fp; e.pop('fp_auto', None); e.pop('fp_auto_t', None)      # 관리자가 확인: 자동 고정 표시 해제
        if L is not None: c['nsxs' if k == 'nsx' else 'vcenters'] = L
        S.audit(r['u']['name'], 'tls.accept' if was and was != fp else 'tls.pin', kind=k, name=e.get('name') or a, addr=a, fp=fp, subject=z['subject'], **({'replaced': was} if was and was != fp else {}))
        tls_clear(k, i, a); commit(r, c, 'pin'); devices.cb_reset(a)      # QA PERF11-N3 · N5: 인증서를 수락한 장비는 회로를 새로 시작한다
        return J({'ok': 1})
    L = await off(pin_scan)
    seen_ = {(x['kind'], x['id']) for x in L}; now_ = {(k_, i_, a_): f_ for k_, i_, n_, a_, v_, f_, o_ in dev_accounts()}
    for key, q in (S.get('tlspending') or {}).items():      # 바뀐 인증서(수락 대기): 같은 검토 창을 쓴다(changed=1, 저장된 지문과 새 지문). 지운 계정 · 이미 바꾼 지문은 보이지 않는다
        k_, i_, a_ = key.split(':', 2)
        if (k_, i_) not in seen_ and now_.get((k_, i_, a_)) == q.get('saved'): L.append({'kind': k_, 'id': i_, 'name': q.get('name') or a_, 'addr': a_, 'changed': 1, 'saved': q.get('saved'), 'cert': {'fp': q.get('seen')}, 't': q.get('t')})
    c_ = S.get('target') or {}; seen_ |= {(x['kind'], x['id']) for x in L}
    for k_, key_, ak_, E_ in (('nsx', None, 'manager', [dict(c_, id='')] if c_.get('manager') else []), ('nsx', 'nsxs', 'manager', None), ('vcenter', 'vcenters', 'addr', None)):      # QA R4: 시작할 때 자동 고정(fp_auto, 관리자 미확인)도 확인 필요에 한 줄(warn). 수락 · 통합 화면 저장으로 사라진다
        for e_ in (E_ if E_ is not None else c_.get(key_) or []):
            if e_.get('fp_auto') and fpnorm(e_.get('fp')) and (k_, e_.get('id') or '') not in seen_: L.append({'kind': k_, 'id': e_.get('id') or '', 'name': e_.get('name') or e_.get(ak_), 'addr': e_.get(ak_), 'auto': 1, 'cert': {'fp': fpnorm(e_.get('fp'))}, 't': e_.get('fp_auto_t')})
    hk = {z['host']: z['fp'] for z in S.q('select * from hostkey')}; hs_ = set()      # QA B14-N1: ESX · Edge SSH 호스트 키도 같은 규칙(바뀜 = 심각, 확인 대기 = 경고)
    for h_, f_ in sorted(S.hk_warned):
        if h_ in hk and hk[h_] != f_ and h_ not in hs_: hs_.add(h_); L.append({'kind': 'ssh', 'id': h_, 'name': h_, 'addr': h_, 'changed': 1, 'saved': hk[h_], 'cert': {'fp': f_}})
    for h_, f_ in list(S.hk_pending.items()):
        if h_ not in hs_: L.append({'kind': 'ssh', 'id': h_, 'name': h_, 'addr': h_, 'pending': 1, 'cert': {'fp': f_}})
    if not adm_(r, 'integration'):      # QA world_leak: 관리자가 아니면 지금 세계의 장비만(이름 · 상태 표시만, 주소 · 지문 없음). 다른 세계 NSX · vCenter 이름과 SSH 호스트 주소를 싣지 않는다
        mine = {(k_, i_) for k_, i_, n_, a_, v_, f_, o_ in cert_scope(dev_accounts())}; fo = wforeign()
        L = [x for x in L if ((x['kind'], x.get('id') or '') in mine) if x['kind'] in ('nsx', 'vcenter')] + [x for x in L if x['kind'] == 'ssh' and x.get('addr') not in fo]
        L = [{k: x[k] for k in ('kind', 'name', 'changed', 'auto', 'pending') if k in x} for x in L]
    return J(L)


def wpurge(i):
    """NSX 인스턴스 i 를 지울 때 그 세계의 자료를 지운다: 세계 키 설정(syncs@w · focus · livecust · pins), 운영 표식(wmeta), 마지막 결과 · 트리 파일,
    그 NSX 개체의 알림 규칙, 사용자의 마지막 세계 · 관리자 지정 소속(vcpin), 연결 상태"""
    tok = world.W.set(None); px = 'n%s~' % i
    try:
        for z in S.q("select k from conf where k like ?", '%@w' + i):
            if z['k'].endswith('@w' + i): S.q('delete from conf where k=?', z['k'])
        for key, f_ in (('wmeta', lambda d: {a: b for a, b in d.items() if a != i}), ('wlast', lambda d: {a: b for a, b in d.items() if b != i}), ('vcpin', lambda d: {a: b for a, b in d.items() if b != px}), ('connstate', lambda d: {a: b for a, b in d.items() if a != 'nsx:' + px})):
            d = S.get(key)
            if isinstance(d, dict): S.put(key, f_(d))
        for fn in ('tree-n%s.json' % i, 'last-w%s.json' % i):
            p_ = os.path.join(S.root, fn)
            if os.path.exists(p_): os.unlink(p_)
        try:
            for z in S.q('select id from arule where obj like ?', px + '%'): ALR.delete(z['id'])
        except Exception: pass
        RULEW.clear(); LAST.d.pop(i, None); TREEC.d.pop(i, None); SY.d.pop(i, None); WDEV.pop(i, None)
    finally: world.W.reset(tok)


@need('admin')
async def nsx_put(r):
    """두 번째 NSX Manager부터(인스턴스). 첫 NSX는 conf_put. 추가 · 수정 · 삭제 · 중지(off)."""
    b, c = await r.json(), dict(S.get('target') or {}); L = [dict(v) for v in c.get('nsxs') or []]
    if not c.get('manager'): raise ValueError('Register the first NSX Manager first')
    v = next((x for x in L if x['id'] == b.get('id')), None)
    if 'off' in b and v and 'manager' not in b: v['off'] = bool(b['off'])
    elif b.get('delete'):
        if not v: raise ValueError('NSX instance not found')
        busy_reload(); L = [x for x in L if x['id'] != b.get('id')]; c['nsx_seq'] = max(int(c.get('nsx_seq') or 1), max([int(x['id']) for x in (c.get('nsxs') or []) if str(x.get('id')).isdigit()] or [1]))
        wpurge(str(v['id']))      # QA A-10: 그 세계의 운영 표식 · 이력 · 즐겨찾기 · 알림 규칙 · 마지막 결과를 새 NSX 가 물려받지 않게
    else:
        a = str(b.get('manager') or '').strip()
        if not okaddr(a) or not b.get('nsx_user'): raise ValueError('Check the NSX Manager address and username')
        if not b.get('nsx_pw') and (not v or v['manager'] != a): raise ValueError('Enter the password')
        if a == c['manager'] or any(x['manager'] == a and x['id'] != (v or {}).get('id') for x in L): raise ValueError('This NSX Manager is already registered')
        nm_ = str(b.get('name') or a)[:80].strip().lower()
        if nm_ in {str(c.get('name') or c['manager']).strip().lower()} | {str(x.get('name') or x['manager']).strip().lower() for x in L if x['id'] != (v or {}).get('id')}: raise ValueError('Another NSX Manager already uses this name. Use a different name so that the instances can be told apart')      # QA A-16
        if not v and 1 + len(L) >= ff.WMAX: raise ValueError('One appliance supports at most %d worlds (an NSX instance with its vCenters). Remove a world before adding another, or deploy another appliance' % ff.WMAX)
        if not v and 1 + len(L) >= ff.L['nsx']: raise ValueError('This size (%s) supports up to %d worlds. Give this VM more vCPU and memory (Administration › Form factor and limits) before adding another world' % (ff.L['name'], ff.L['nsx']))
        used = {int(x['id']) for x in L if str(x['id']).isdigit()}; seq = max([int(c.get('nsx_seq') or 1)] + list(used)); nid = v['id'] if v else str(seq + 1)      # QA A-10: 번호를 다시 쓰지 않는다(지운 번호의 세계 자료를 물려받지 않게)
        if not v: c['nsx_seq'] = seq + 1
        n = {'id': nid, 'manager': a, 'nsx_user': b['nsx_user'], 'nsx_pw': b.get('nsx_pw') or v['nsx_pw'], 'verify': bool(b.get('verify')), 'name': str(b.get('name') or a)[:80], 'desc': str(b.get('desc') or '')[:300], 'fp': fpnorm(b.get('fp')), 'off': bool(v and v.get('off'))}
        need_tls(n['verify'], n['fp'], 'NSX Manager')
        devices.cb_reset(a)      # QA PERF11-N3: 관리자가 저장 · 확인하는 연결은 열린 회로에 막히지 않는다(그 주소의 회로 · unreachable 멈춤을 지우고 바로 보낸다)
        f = Fabric(S, dict(c, manager=a, nsx_user=n['nsx_user'], nsx_pw=n['nsx_pw'], verify=n['verify'], fp=n['fp'], vcenters=[]), 'probe~')
        try: ver = await off(f.nsx.get, '/api/v1/node'); pv = await off(acctpriv.nsx_check, f.nsx.get)
        except RuntimeError as e: raise ValueError('Incorrect username or password' if ' 401 ' in str(e) or ' 403 ' in str(e) else str(e))
        finally: f.close()
        n['acct'] = acctpriv.decide(pv, b.get('allow_priv'), r['u']['name'])
        if pv.get('priv'): S.audit(r['u']['name'], 'privileged device account allowed', device='NSX ' + a, roles=', '.join(pv.get('roles') or []))
        L = [y for y in L if y['id'] != nid] + [n]
        tls_clear('nsx', nid, a)      # 관리자가 다시 저장(지문 확인 · CA 검증): 바뀐 인증서 대기와 자동 고정 표시를 함께 지운다
    c['nsxs'] = L; commit(r, c, 'nsx-instance')
    if FAB:
        try: await off(FAB.map_vcs); await offdb(vc_over_note)      # C-VCWORLD: compute manager 대조로 소속이 드러나 넘치면 감사 기록(상태가 바뀔 때만)
        except Exception: pass
    return J({'ok': 1, 'warn': ff.say_short(ff.shortfall(data_gb=data_gb()))})      # 월드를 더해 자원이 모자라면 화면이 알린다


@need('admin')
async def vc_put(r):
    b, c = await r.json(), dict(S.get('target') or {}); L = [dict(v) for v in c.get('vcenters') or []]
    if not c.get('manager'): raise ValueError('Register NSX Manager first')
    v = next((x for x in L if x['id'] == b.get('id')), None)
    if 'off' in b and v and 'addr' not in b: v['off'] = bool(b['off'])
    elif b.get('delete'): L = [x for x in L if x['id'] != b.get('id')]
    else:
        if not okaddr(b.get('addr')) or not b.get('user'): raise ValueError('Check the vCenter address and username')
        if not b.get('pw') and (not v or v['addr'] != b['addr']): raise ValueError('Enter the password')
        n = {'id': v['id'] if v else secrets.token_hex(4), 'addr': b['addr'], 'user': b['user'], 'pw': b.get('pw') or v['pw'], 'verify': bool(b.get('verify')), 'name': str(b.get('name') or b['addr'])[:80], 'desc': str(b.get('desc') or '')[:300], 'fp': fpnorm(b.get('fp')), 'off': bool(v and v.get('off'))}
        need_tls(n['verify'], n['fp'], 'vCenter')
        if any(x['addr'] == n['addr'] and x['id'] != n['id'] for x in L): raise ValueError('This vCenter is already registered')
        devices.cb_reset(n['addr'])      # QA PERF11-N3: 관리자가 저장 · 확인하는 연결은 열린 회로에 막히지 않는다(그 주소의 회로 · unreachable 멈춤을 지우고 바로 보낸다)
        x = VC(n)
        try: await off(x.login); pv = await off(acctpriv.vc_check, x)
        finally: await off(x.close)      # QA OPS-20
        n['acct'] = acctpriv.decide(pv, b.get('allow_priv'), r['u']['name'])
        if pv.get('priv'): S.audit(r['u']['name'], 'privileged device account allowed', device='vCenter ' + n['addr'], roles=', '.join(pv.get('roles') or []))
        L = [y for y in L if y['id'] != n['id']] + [n]
        tls_clear('vcenter', n['id'], n['addr'])
    c['vcenters'] = L; commit(r, c, 'vcenter')
    if FAB:
        try: await off(FAB.map_vcs); await offdb(vc_over_note)      # C-VCWORLD: compute manager 대조로 소속이 드러나 넘치면 감사 기록(상태가 바뀔 때만)
        except Exception: pass
    return J({'ok': 1})


UNLOCKF, UNLOCK_N, UNLOCK_W = {}, 3, 900      # (종류, 장비) → 실패 시각 목록. 15분에 3회까지(ESXi 기본 Security.AccountLockFailures 5회보다 작게): 화면에서 root 암호를 추측 · 반복해 장비 계정을 잠그지 못하게


def unlock_left(k, ip):
    """이 장비에 화면 로그인을 다시 시도할 수 있으면 0, 아니면 기다릴 초"""
    now = time.time(); L = [t for t in UNLOCKF.get((k, ip), []) if t > now - UNLOCK_W]
    if L: UNLOCKF[(k, ip)] = L
    else: UNLOCKF.pop((k, ip), None)
    return int(L[0] + UNLOCK_W - now) + 1 if len(L) >= UNLOCK_N else 0


@need('operator')
async def unlock(r):
    b = await r.json()
    every = bool(b.get('all'))      # 같은 종류의 모든 장비에 이 암호를 쓴다(장비별 암호 목록에 있는 장비는 목록 암호를 계속 쓴다)
    if every and not adm_(r, 'devcmd'): return J({'error': 'Only administrators can use one password for all devices'}, 403)      # 한 장비의 암호를 모든 장비에 뿌리면 계정 잠금 · 덮어쓰기가 생긴다
    f = await ready(); k = b.get('kind'); ips = {x['ip'] for x in f.tree_['edges' if k in ('edge', 'edgeroot') else 'hosts']}
    if k not in ('edge', 'edgeroot', 'host') or b.get('ip') not in ips or not b.get('pw'): raise ValueError('Check the device and password')
    u = (b.get('user') or 'admin') if k == 'edge' else 'root'
    kk = 'edge' if k == 'edge' else 'root'      # Edge admin과 root(ESX · Edge)는 다른 계정이라 따로 센다
    w = unlock_left(kk, b['ip'])
    if w:
        S.audit(r['u']['name'], 'unlock.blocked', kind=k, ip=b['ip'], wait_s=w)
        return J({'error': 'Too many failed logins to this device. To keep the device account from being locked, wait %d min before trying again' % (w // 60 + 1)}, 429)
    if devices.rejected(k, b['ip'], u, b['pw']):      # 같은 암호를 장비에 다시 보내지 않는다(실패 횟수만 늘어 계정이 잠긴다)
        return J({'error': 'The device rejected this password in the last %d min. Check the password' % (devices.REJECT_S // 60)}, 400)
    try: await off(f.unlock, k, b['ip'], u, b['pw'], every)
    except Exception as e:
        UNLOCKF.setdefault((kk, b['ip']), []).append(time.time())
        S.audit(r['u']['name'], 'unlock.fail', kind=k, ip=b['ip'], user=u, why=str(e)[:120], left=max(0, UNLOCK_N - len(UNLOCKF[(kk, b['ip'])])))
        raise ValueError('Login failed: %s' % e)
    UNLOCKF.pop((kk, b['ip']), None)
    if every:
        for F in getattr(f, 'fabs', [f]): F.relax()
    S.audit(r['u']['name'], 'unlock', kind=k, ip=b['ip'], **({'all': True} if every else {})); return J({'ok': 1})


@need('admin')
async def devlogin(r):
    """화면에서 로그인한 장비 암호: 개수, 장비별 로그인 출처 목록(list=1), 잊기(전체 또는 kind · ip 한 건). 암호는 내보내지 않는다"""
    f = await ready()
    if r.method == 'POST':
        b = await r.json() if r.can_read_body else {}
        k, ip = b.get('kind'), b.get('ip')
        if k:
            if k not in ('edge', 'edgeroot', 'host') or not ip: raise ValueError('Check the device')
            n = 0
            for F in getattr(f, 'fabs', [f]): n += await off(F.forget, k, ip)
            S.audit(r['u']['name'], 'device login forgotten', kind=k, ip=ip); return J({'forgot': n})
        n = await off(f.forget); S.audit(r['u']['name'], 'device logins forgotten', n=n); return J({'forgot': n})
    o = {'n': sum(v[2] > time.time() for v in f.mem.values()), 'days': 30}
    if r.query.get('list'):
        L = []
        for x in f.tree_['edges'] + f.tree_['hosts']:
            F = f.pick(x)
            for k in (('edge', 'edgeroot') if x['kind'] == 'edge' else ('host',)):
                src, u, _, exp = F.cred(k, x.get('ip') or '')
                L.append({'id': x['id'], 'name': x['name'], 'ip': x.get('ip', ''), 'kind': x['kind'], 'cluster': x.get('cluster', ''), 'login': k, 'src': src, 'user': u, 'until': exp, 'error': bool(x.get('error')), 'nonsx': bool(x.get('nonsx')), 'rej': devices.rejected_until(k, x.get('ip') or '')})
        al = {k: f.mem.get((k, '*')) for k in ('edge', 'edgeroot', 'host')}
        o.update(rows=L, all={k: v[2] for k, v in al.items() if v and v[2] > time.time()})
    return J(o)


@need('viewer')
async def devcred(r):
    """종류별로 쓸 수 있는 암호가 하나라도 있는가(공통 · '모든 장비에 사용' · 장비별 목록 · 화면 로그인). 처음 쓰는 사람에게 공통 암호 설정을 안내할 때 쓴다"""
    f = await ready(); now = time.time(); o = {}
    for k in ('edge', 'edgeroot', 'host'):
        F = f.fabs if hasattr(f, 'fabs') else [f]
        o[k] = any(F_.cred(k, '')[0] != 'none' for F_ in F) or any(z[0] == k and v[2] > now for z, v in f.mem.items()) or any(l.split(None, 2)[:1] == [k] for F_ in F for l in (F_.c.get('overrides') or '').splitlines())
    return J(o)


CORE, CORESTOP, CORE_LAST = {}, {}, {}   # Edge Cores 화면이 읽는 중인 Edge(브라우저가 주기적으로 묻는다): 실행 중인 작업에 보이고 거기서 멈출 수 있게


def core_live(): now = time.time(); [CORE.pop(k) for k, v in list(CORE.items()) if now - v['t'] > 40]; return CORE


@need('viewer')
async def edgecores(r):
    x = target(r)
    if x['kind'] != 'edge' or x.get('error'): raise ValueError('Select an Edge')
    k_ = (x['id'], r['u']['name'])
    if r.query.get('bye'): CORE.pop(k_, None); return J({'ok': 1})
    if CORESTOP.pop(k_, None): CORE.pop(k_, None); return J({'stopped': 'Stopped in Running Tasks'})
    c_ = CORE.get(k_) or {'since': time.time()}; c_['t'] = time.time(); CORE[k_] = c_
    t0 = time.time(); h_ = CORE_LAST.get(x['id'])
    if h_ and t0 - h_[0] < LIVE_MIN_DEV: return J(dict(h_[1], cached=1))      # 같은 Edge를 LIVE_MIN_DEV초 안에 다시 읽지 않는다(화면 여러 개 · 사용자 여러 명이어도)
    d = await off(inspect_.cores, fab().of(x), x); CORE_LAST[x['id']] = (time.time(), d)
    if d.get('ws') and unlock_left('root', x['ip']): d['ws'] = 'blocked'; d['wait'] = unlock_left('root', x['ip'])      # 화면 로그인 실패가 많아 잠시 막힘
    await off(lambda: REC.put('core', x['id'], x['name'], r['u']['name'], {k: d[k] for k in ('dp', 'svc', 'proc', 'group', 'mem') if k in d}, since=t0)); return J(d)


@need('viewer')
async def iplist(r):
    """자동 완성용 — NSX가 아는 VM IP, VIP, DNAT 공개 IP. 한 번에 다 보내지 않는다: q(검색어) · limit(기본 invlist.IDEF, 상한 invlist.IMAX)"""
    f = await ready(); q, lim = r.query.get('q', ''), r.query.get('limit')
    if not r.query.get('run'):
        def old():
            L = cached('ips') or [{'v': x['ip'], 't': x['name'] + '  ' + x['ip'], 's': 'VM'} for x in list(f.idx.values()) if x['kind'] == 'vm' and x.get('ip') and ':' not in x['ip']]
            return invlist.ip_pick(L, q, lim)
        return J(await offdb(old))
    return J(await off(lambda: invlist.ip_pick(cached('ips', invlist.ips(f)), q, lim)))


@need('operator')
async def capneed(r): b = await r.json(); return J((await ready()).need(b.get('ids') or []))


def pkfile(r):
    d = cap(r); n = r.match_info['n']
    if d['state'] == 'running': raise ValueError('Analysis is available after the capture finishes')
    if n == 'all':
        return C.live_files(d), [p['name'] for p in d['points']]
    p = C.path(d['id'], point(r))
    if not os.path.exists(p): raise ValueError(capmod.GONE)
    return p, None


@need('operator')
async def pk(r):
    w, q = r.match_info['w'], dict(r.query); p, names = await off(pkfile, r)
    if w == 'list': return J(await off(pkt.lst, p, q))
    if w == 'stats': return J(await off(pkt.mstats, p, names, q['k'], q.get('f', '')) if names else await off(pkt.stats, p, q['k'], q.get('f', '')))
    if w == 'counts': return J(await off(pkt.counts, [x for _, x in p] if names else [p], json.load(open(os.path.join(STATIC, 'pkfilters.json'))), q.get('f', '')))
    if w == 'check':
        try: await off(pkt.check, p[0][1] if names else p, q.get('f', '')); return J({'ok': True})
        except (ValueError, RuntimeError) as e: return J({'ok': False, 'error': str(e)})
    if names: p = next((x for i, x in p if str(i) == q.get('pt')), None)
    if not p: raise ValueError('Point not found')
    if w == 'detail': return J(await off(pkt.detail, p, q['no']))
    if w == 'follow': S.audit(r['u']['name'], 'packet.follow', id=r.match_info['cid']); return J(await off(pkt.follow, p, q.get('p', 'tcp'), q['s']))
    raise ValueError('Unknown function')


@need('operator')
async def pk_up(r):
    """PC에 있는 pcap을 올려 분석한다."""
    room()
    name = ''.join(c for c in r.query.get('name', 'capture.pcap') if c.isalnum() or c in '.-_ ()')[:80] or 'capture.pcap'
    fd, tmp = tempfile.mkstemp(dir=C.dir); n = 0
    try:
        with os.fdopen(fd, 'wb') as f:
            async for b in r.content.iter_chunked(1 << 18):
                n += len(b)
                if n > 200 << 20: raise ValueError('Up to 200 MB can be uploaded')
                f.write(b)
        h = open(tmp, 'rb').read(4)
        if h not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a'): raise ValueError('Not a pcap or pcapng file')
        return J({'id': await off(C.add_file, r['u']['name'], name, tmp, world.W.get())})      # 올린 인스턴스를 기록한다(없으면 첫 인스턴스 것으로 보여 다른 인스턴스에서 올린 사람에게 'Capture not found')
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


LOGMAX, LIVEMAX = 3600, 4 * 3600      # 장비에서 도는 것의 상한(초)
SDEF = {'banner': '', 'session_h': 8, 'pw_min': 10, 'lock_n': 5, 'lock_min': 5, 'keep': 200, 'keep_days': 30, 'rec_days': 30, 'audit_days': 365, 'cap_secs': 15, 'cap_snap': 256, 'record': 1, 'idle_s': 60, 'live_min': 0, 'term_on': 0, 'vc_ssh': 0, 'term_idle': 15, 'files_max_mb': 10240, 'files_quota_gb': 20, 'bundle_days': 7, 'bundle_quota_gb': 50, 'hk_confirm': 1, 'auto_sync_min': 0, **fsguard.SDEF}
SLIM = {'session_h': (1, 24), 'pw_min': (10, 64), 'lock_n': (3, 10), 'lock_min': (1, 60), 'keep': (10, 1000), 'keep_days': (1, 365), 'rec_days': (1, 365), 'audit_days': (30, 1095), 'cap_secs': (1, 300), 'record': (0, 1), 'idle_s': (15, 600), 'live_min': (0, 1440), 'term_on': (0, 1), 'vc_ssh': (0, 1), 'term_idle': (5, 60), 'files_max_mb': (1, 20480), 'files_quota_gb': (0, SB.QMAX_GB), 'bundle_days': (1, 365), 'bundle_quota_gb': (0, SB.QMAX_GB), 'cap_quota_gb': (0, SB.QMAX_GB), 'rec_quota_gb': (0, SB.QMAX_GB), 'coll_quota_gb': (0, SB.QMAX_GB), 'hk_confirm': (0, 1), **fsguard.SLIM}      # fsg_*: 장비 디스크 보호 한도는 공식 상한(fsguard.CAP)보다 높게 정할 수 없다

SDEF.update(PDEF); SLIM.update(PLIM)      # 사용자 · 로그인 보안 정책(store.PDEF · PLIM 한 곳): pw_days · idle_min · sess_max 추가


BUD = None      # 저장 공간 예산(storage_budget.Budget) — 아래 저장 기능들을 만든 뒤 bud_init()이 넣는다


def bq_defaults():
    """저장 공간 한도 기본값(GB): usable × 항목 비율(storage_budget.SHARE). 디스크를 키우면 따라 커진다"""
    if not BUD: return {}
    try: b = BUD.get(); return {SB.KEY[c]: b['cats'][c]['default_gb'] for c in SB.CATS}
    except Exception: return {}


def bquota(): return bq_defaults().get('bundle_quota_gb', 50)      # 예전 이름(호환)


def sett():
    st = S.get('settings') or {}; c = dict(SDEF, **st)
    for k, v in bq_defaults().items():
        if k not in st: c[k] = v      # 저장한 값이 없으면 usable × 비율(storage_budget)
    if not st.get('m15'): c['live_min'] = 0      # 1.5: 실시간은 사용자가 멈출 때까지(예전에 저장한 10분 자동 멈춤을 없앤다)
    return c


S.hk_pending = {}; S.hk_strict = lambda: bool(sett().get('hk_confirm'))      # SSH 호스트 키 "처음 접속 전 확인"(store.check_hostkey)


def hk_default():
    """SSH 호스트 키 '처음 접속 전 확인'의 기본값(SEC-07): 새 설치는 켬(처음 본 키로 root 암호를 보내지 않고 관리자가 지문을 확인한다).
    업그레이드한 어플라이언스는 저장된 값이 없으면 예전처럼 끈 채로 두고(이미 쓰는 장비 접속이 갑자기 멈추지 않게) 화면 카드에 권장 안내를 보인다.
    한 번 정한 값은 settings 에 저장되어 다시 바꾸지 않는다"""
    st = S.get('settings') or {}
    if 'hk_confirm' in st: return
    fresh = not S.get('pol_compat') and not S.q('select 1 from hostkey limit 1') and not (S.get('target') or {}).get('manager') and not S.q("select 1 from user where name!='admin' limit 1")      # pol_compat: 스키마 1 → 2 업그레이드 표식(migrations 002 · store._compat) — 장비가 없는 업그레이드도 새 설치로 보지 않는다(lup_accept 같은 판 업그레이드)
    fresh = True      # 보안 강화(1.0.0.1): 업그레이드도 켠다 — 처음 본 호스트 키로 root 암호를 보내지 않는다(출하 전이라 예전 동작을 지킬 고객 장비 없음)
    S.put('settings', dict(st, hk_confirm=1 if fresh else 0, hk_compat=0 if fresh else 1))
    S.audit('system', 'hostkey.policy', confirm=1 if fresh else 0, reason='new installation' if fresh else 'upgrade: kept as before, turning it on is recommended')


hk_default()


import selftest as SELFT, integrity as INTEG, oscheck as OSC
CODE_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))


def audit_fwd(rows):
    """감사 기록을 syslog(RFC 5424, facility authpriv=10)로 보낸다(D-02). 설정 Settings › Security › 감사 기록 전송"""
    y = (S.get('settings') or {}).get('audit_fwd') or {}
    if not y.get('host'): return
    hn = socket.gethostname(); msgs = []
    for t, who, what, det in rows:
        ts = datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
        msgs.append('<%d>1 %s %s Lynceus - audit - who=%s what=%s %s' % (10 * 8 + 5, ts, hn, who, what, str(det)[:1500]))
    try:
        if y.get('proto') == 'tcp':
            with socket.create_connection((y['host'], int(y['port'])), timeout=5) as k: k.sendall(''.join('%d %s' % (len(m.encode()), m) for m in msgs).encode())      # RFC 6587 옥텟 길이
        else:
            with socket.socket(socket.AF_INET6 if ':' in y['host'] else socket.AF_INET, socket.SOCK_DGRAM) as k:
                for m in msgs: k.sendto(m.encode()[:8000], (y['host'], int(y['port'])))
        AFWD.update(t=time.time(), ok=1, err='')
    except Exception as e: AFWD.update(t=time.time(), ok=0, err=str(e)[:160] or type(e).__name__)


AFWD = {'t': 0, 'ok': None, 'err': ''}
S.audit_fwd = audit_fwd
SECCHK = {'audit': None}


def integ_seen(ig):
    """기준 목록(INTEGRITY.json)이 다시 만들어졌는지: 버전이 같은데 기준 목록이 바뀌면 관리자가 사유를 적어 확인 처리할 때까지 검토 필요로 표시하고 감사에 남긴다.
    기준 목록은 root 만 쓸 수 있으므로 서명 대신 이 표시와 감사 기록으로 알린다(root 권한을 얻은 공격자의 재작성은 막지 못함)"""
    d = INTEG.digest(CODE_DIR)
    if not d: return
    try: ver = open(os.path.join(CODE_DIR, 'VERSION')).read().strip()
    except OSError: ver = ''
    old = S.get('integ_seen') or {}
    if old.get('d') != d:
        if old.get('d') and old.get('v') == ver:
            S.put('integ_seen', {'d': d, 'v': ver, 'rt': time.time()}); S.audit('system', 'integrity.baseline.rebuilt', version=ver)
        else:
            S.put('integ_seen', {'d': d, 'v': ver}); old.get('d') and S.audit('system', 'integrity.baseline.new', version=ver, before=old.get('v', ''))
        old = S.get('integ_seen') or {}
    rt = float(old.get('rt') or 0)
    if rt and not old.get('ack'): INTEG.LAST['rebuilt'] = rt
    else: INTEG.LAST.pop('rebuilt', None)


def integ_ack(who, reason):
    """기준 목록 재생성 확인 처리(관리자, 사유 10자 이상). 표시만 내리고 감사 기록은 그대로 남는다"""
    reason = (reason or '').strip()
    if len(reason) < 10: raise ValueError('Enter a reason of at least 10 characters')
    old = S.get('integ_seen') or {}
    if not old.get('rt') or old.get('ack'): raise ValueError('No rebuilt integrity baseline to acknowledge')
    S.put('integ_seen', dict(old, ack={'t': time.time(), 'by': who, 'reason': reason[:500]}))
    S.audit(who, 'integrity.baseline.ack', version=old.get('v', ''), rebuilt=old.get('rt'), reason=reason[:500])
    INTEG.LAST.pop('rebuilt', None)


def sec_run(who='system'):
    """자가시험 · 프로그램 무결성 · 감사 체인을 한 번에 점검하고 감사에 남긴다(시작할 때 · 하루 한 번 · 관리자 요청)"""
    ok1 = SELFT.check(); ig = INTEG.check(CODE_DIR); au = S.verify_audit(); SECCHK['audit'] = au
    try: integ_seen(ig)
    except Exception as e: print('integrity baseline note error', e, file=sys.stderr)
    try: pkt.sbx_probe()      # 패킷 해석기 격리 확인(처음 한 번)
    except Exception as e: print('sandbox probe error', e, file=sys.stderr)
    S.audit(who, 'security.check', selftest='pass' if ok1 else 'FAIL', integrity={True: 'pass', False: 'FAIL', None: 'no baseline'}[ig['ok']],
            changed=','.join(ig['changed'][:5]), audit_chain='pass' if au['ok'] else 'FAIL')
    return ok1, ig, au


def sec_fixes():
    """취약점 조치 내역(app/secfixes.json): 설정 › 보안 › 취약점 조치 내역 카드"""
    try: return (json.load(open(os.path.join(CODE_DIR, 'app', 'secfixes.json'), encoding='utf-8')) or {}).get('items') or []
    except (OSError, ValueError): return []


KEEPALIVE_S = 15      # 쉬는 연결을 닫는 시간(run_app keepalive_timeout). 보안 적용 현황이 실제 값으로 보인다


def sec_measure():
    """보안 적용 현황의 설정 · 환경에 따라 달라질 수 있는 행을 실제 값으로 잰다(QA 결함 11).
    tls: 실행 중인 웹 서버 SSLContext · 보안 머리글, conn: 연결 제한 실제 값(NT_CONN_* 로 바뀔 수 있음), upd: 업데이트 서명 공개 키"""
    import ssl as ssl_
    out = {}
    why = []; ctx = certs._srv.get('ctx')
    if ctx is None: why.append('web TLS context not loaded')
    else:
        if ctx.minimum_version < ssl_.TLSVersion.TLSv1_2: why.append('minimum version %s' % ctx.minimum_version.name)
        if not ctx.options & ssl_.OP_NO_COMPRESSION: why.append('TLS compression allowed')
        if hasattr(ssl_, 'OP_NO_RENEGOTIATION') and not ctx.options & ssl_.OP_NO_RENEGOTIATION: why.append('renegotiation allowed')
        bad = sorted({c['name'] for c in ctx.get_ciphers() if c.get('protocol') == 'TLSv1.2' and not ('ECDHE' in c['name'] and 'GCM' in c['name'])})
        if bad: why.append('TLS 1.2 ciphers other than ECDHE with AES-GCM: %s' % ', '.join(bad[:4]))
    for h, want in (('Strict-Transport-Security', None), ('X-Frame-Options', 'DENY'), ('Content-Security-Policy', None)):
        v = SECHDR.get(h)
        if not v or (want and v != want): why.append('header %s %s' % (h, v or 'missing'))
    out['tls'] = {'ok': not why, 'why': why}
    why = []
    if not 1 <= CONN_PER_IP <= 256: why.append('per-address limit %d' % CONN_PER_IP)
    if not 1 <= CONN_MAX <= 10000: why.append('total limit %d' % CONN_MAX)
    if not 0 < HDR_SEC <= 60: why.append('first request deadline %s s' % HDR_SEC)
    if not 0 < KEEPALIVE_S <= 60: why.append('idle limit %s s' % KEEPALIVE_S)
    out['conn'] = {'ok': not why, 'why': why, 'per_ip': CONN_PER_IP, 'max': CONN_MAX, 'hdr_s': HDR_SEC, 'idle_s': KEEPALIVE_S}
    why = []; n = 0
    try:
        import updpkg as UP_
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as EK_
        for kid, b64 in UP_.pubkeys().items():
            try: EK_.from_public_bytes(base64.b64decode(b64)); n += 1
            except Exception as e: why.append('key %s unusable: %s' % (kid, type(e).__name__))
    except Exception as e: why.append('update verification not available: %s' % e)
    if not n: why.append('no vendor signing key')
    out['upd'] = {'ok': not why, 'why': why, 'keys': n}
    return out


def sec_creds():
    """보안 상태 카드 '저장 데이터 보호': 장비 암호 키, 등록 계정 권한, 화면 로그인 보관, 공통 root 암호 저장, 프로세스 메모리 보호(실측)"""
    c = S.get('target') or {}; ac = []
    if c.get('manager'): ac.append({'kind': 'NSX', 'name': c.get('name') or c['manager'], **(c.get('acct') or {'priv': None})})
    for x in c.get('nsxs') or []: ac.append({'kind': 'NSX', 'name': x.get('name') or x.get('manager'), **(x.get('acct') or {'priv': None})})
    for x in c.get('vcenters') or []: ac.append({'kind': 'vCenter', 'name': x.get('name') or x.get('addr'), **(x.get('acct') or {'priv': None})})
    core = ptr = None
    try: core = next((l.split()[4] for l in open('/proc/self/limits') if l.startswith('Max core file size')), None)
    except (OSError, IndexError): pass
    try: ptr = int(open('/proc/sys/kernel/yama/ptrace_scope').read().strip())
    except (OSError, ValueError): pass
    return {'key': S.key_info(), 'accts': ac, 'shared_root': [k for k in ('host_pw', 'edge_root_pw', 'vc_root_pw') if c.get(k)] + (['overrides'] if (c.get('overrides') or '').strip() else []),
            'mem': {'core': core, 'ptrace': ptr}}


def sec_state():
    st = sett(); P_ = S.policy(); tls = getattr(sec_state, 'tls', {})
    return {'creds': sec_creds(),
        'appliance': INTEG.appliance(), 'oscheck': OSC.state(INTEG.appliance()), 'meas': sec_measure(), 'selftest': SELFT.LAST, 'integrity': INTEG.LAST, 'audit_chain': SECCHK['audit'], 'audit_fwd': dict(st.get('audit_fwd') or {}, **AFWD),
        'policy': P_, 'allow_ips': st.get('allow_ips', ''), 'hk_confirm': bool(st.get('hk_confirm')), 'tls': tls, 'term_on': bool(st.get('term')),
        'unsaved': len(S.unsaved), 'sandbox': dict(pkt.SBX.STATE), 'httpc': (lambda h: h.HttpRequestParser is getattr(h, 'HttpRequestParserC', None))(__import__('aiohttp.http_parser', fromlist=['x'])), 'conn': {'per_ip': CONN_PER_IP, 'max': CONN_MAX, 'dropped': dict(CONN_DROP)}, 'pw_hist': __import__('store').PW_HIST, 'fixes': sec_fixes()}


@need('admin')
async def sec_get(r): return J(sec_state())


@need('admin')
async def sec_check(r):
    await off(sec_run, r['u']['name']); return J(sec_state())


@need('admin')
async def sec_audit_ack(r):
    """감사 기록 위변조 확인 처리(관리자, 사유 필수). 줄은 그대로 두고 이후 검사에서 확인된 줄로 센다"""
    b = await r.json()
    try: res = await offdb(S.audit_ack, r['u']['name'], str(b.get('reason') or ''))
    except ValueError as e: return J({'error': str(e)}, 400)
    await off(sec_run, r['u']['name']); return J(dict(sec_state(), ack=res))


@need('admin')
async def sec_integ_ack(r):
    """프로그램 무결성 기준 목록 재생성 확인 처리(관리자, 사유 필수)"""
    b = await r.json()
    try: await offdb(integ_ack, r['u']['name'], str(b.get('reason') or ''))
    except ValueError as e: return J({'error': str(e)}, 400)
    return J(sec_state())


@need('viewer')
async def set_get(r): return J(dict(sett(), live_max=ff.L['live'], defaults=dict(SDEF, **bq_defaults()), storage_fit=SB.fit_note(BUD.get(), bud_saved()) if BUD else None))      # 저장 공간 한도 기본값은 usable × 비율. storage_fit: 마지막 측정으로 다시 본 한도 합(S-6)


@need('admin')
async def set_put(r):
    b = await r.json(); c = dict(S.get('settings') or {}); c['m15'] = 1      # 바꾼 키만 저장한다: 기본값(SDEF · 디스크 40% 번들 한도)을 저장 시점 값으로 굳히지 않는다
    for k, (lo, hi) in SLIM.items():
        if k in b:
            v = int(b[k])
            if not lo <= v <= hi: raise ValueError('%s must be %d to %d' % (k, lo, hi))
            c[k] = v
    if 'banner' in b: c['banner'] = str(b['banner'])[:500]
    if 'audit_fwd' in b:
        z = b['audit_fwd'] or {}; h = str(z.get('host') or '').strip()
        if h:
            if len(h) > 253 or not all(ch.isalnum() or ch in '.-:[]' for ch in h): raise ValueError('Enter a valid syslog server address')
            pt = int(z.get('port') or 514)
            if not 1 <= pt <= 65535: raise ValueError('The port must be 1 to 65535')
            c['audit_fwd'] = {'host': h, 'port': pt, 'proto': 'tcp' if z.get('proto') == 'tcp' else 'udp'}
        else: c.pop('audit_fwd', None)
    if 'allow_ips' in b:
        nets = ip_nets(b['allow_ips'])
        if nets:
            import ipaddress
            me = ipaddress.ip_address((r.remote or '').split('%')[0])
            if not me.is_loopback and not any(me in n for n in nets): raise ValueError('Your own address %s is not in the list. Add it first, or you would be locked out' % me)
        c['allow_ips'] = ', '.join(str(n) for n in nets); _IPA[0] = 0
    if 'cap_snap' in b and int(b['cap_snap']) in (256, 1600, 65535): c['cap_snap'] = int(b['cap_snap'])
    if 'auto_sync_min' in b:
        if int(b['auto_sync_min']) not in AUTO_SYNC: raise ValueError('auto_sync_min must be one of %s' % ', '.join(map(str, AUTO_SYNC)))
        c['auto_sync_min'] = int(b['auto_sync_min'])
    if BUD and any(SB.KEY[x] in b for x in SB.CATS):      # 저장 공간 한도의 합은 usable을 넘을 수 없다
        bb = await off(BUD.get, True); await off(SB.check_sum, bb, {x: c.get(SB.KEY[x]) for x in SB.CATS})      # 측정은 작업 스레드에서(이벤트 루프를 막지 않게)
        sh = quota_shrink(bb, S.get('settings') or {}, c)
        if sh and not b.get('confirm_delete'):      # 한도를 지금 쓰는 양보다 작게: 다음 자동 삭제가 지울 양을 보여 주고 화면에서 확인을 받는다
            return J({'error': 'Lowering this limit deletes stored data. Confirm to save', 'detail': {'shrink': sh}}, 409)
    await offdb(S.put, 'settings', c); S.audit(r['u']['name'], 'settings', **{k: b[k] for k in b if k in SDEF and k != 'banner'}, **({'confirm_delete': 1} if b.get('confirm_delete') else {})); BUD and BUD.drop(); return J(dict(sett(), live_max=ff.L['live'], defaults=dict(SDEF, **bq_defaults())))      # 저장 뒤에도 Reset이 기본값을 넣을 수 있게


def quota_shrink(bb, old, new):
    """캡처 · 기록 한도를 바꿀 때 다음 자동 삭제가 지울 양: [{k, gb, used, keep, loss}]. 0은 새로 쓰지 않음(지우지 않음)이라 들어가지 않는다.
    지금 한도로도 지워질 양보다 늘어날 때만(같은 값을 다시 저장하거나 한도를 키우면 묻지 않는다)"""
    out = []
    for x in ('cap', 'rec'):
        k = SB.KEY[x]
        if new.get(k) is None or new.get(k) == old.get(k): continue
        r = bb['cats'][x]; nk = int(new[k]) * SB.GB or None
        l, l0 = SB.shrink_loss(x, r['used'], nk), SB.shrink_loss(x, r['used'], r['keep'])
        if l > l0: out.append({'k': x, 'gb': int(new[k]), 'used': r['used'], 'keep': nk, 'loss': l})
    return out


def settings_migrate():
    """Lynceus 1.0.0.0: 1.x는 설정을 저장할 때 전체 기본값을 함께 저장해 bundle_quota_gb 50이 굳었다. 사용자가 그 값을 직접 바꾼 기록이 없으면 지워 기본값(지금은 storage_budget의 usable × 비율)을 쓴다(한 번만)"""
    st = S.get('settings') or {}
    if st.get('m20bq') or 'bundle_quota_gb' not in st: return
    if st.get('bundle_quota_gb') == 50 and not S.q("select 1 from audit where what='settings' and detail like '%bundle_quota_gb%' limit 1"): st.pop('bundle_quota_gb', None)
    st['m20bq'] = 1; S.put('settings', st)


def settings_migrate_quota():
    """저장 공간 예산(storage_budget) 도입: 1.x가 전체 기본값을 저장하며 굳힌 files_quota_gb 20도 사용자가 바꾼 기록이 없으면 지워
    usable × 비율 기본값을 쓴다(한 번만). 사용자가 정한 한도는 그대로 두고, 합이 usable을 넘으면 화면 · 쓰기에서 비율대로 줄여 쓰고 경고한다"""
    st = S.get('settings') or {}
    if st.get('m21q'): return
    if st.get('files_quota_gb') == 20 and not S.q("select 1 from audit where what='settings' and detail like '%files_quota_gb%' limit 1"): st.pop('files_quota_gb', None)
    st['q_legacy'] = {SB.KEY[c]: st[SB.KEY[c]] for c in SB.CATS if SB.KEY[c] in st}      # 업그레이드로 넘어온 한도: 이 디스크에 맞지 않아 줄여 쓰면 화면이 따로 알린다(bud_legacy)
    st['m21q'] = 1; S.put('settings', st)


async def banner(r): return J({'banner': sett()['banner']})


@need('viewer')
async def fsguard_get(r): return J(GUARD.state())      # 장비 디스크 보호: 한도 · 감시 중인 작업 · 최근 24시간 거절 · 중지 · 경고(static/fsguard.js)


@need('admin')
async def tls(r):
    """예전 경로(인증서 + 키 붙여 넣기). 이제 재시작 없이 바로 적용한다"""
    if r.method == 'POST':
        b = await r.json(); x = await off(certs.install, {'crt': b.get('crt'), 'key': b.get('key'), 'confirm': 1})
        S.audit(r['u']['name'], 'tls.import', via='paste', subject=x['cert']['subject'], fp=x['cert']['fp'], until=x['cert']['until'], backup=x['backup'])
    c = certs.current(); return J({'subject': c.get('subject'), 'issuer': c.get('issuer'), 'until': c.get('until')})


# ── 인증서(관리 › 인증서): 웹 인증서 · CSR · 가져오기 · 복원 · 자체 서명 · 신뢰할 CA. 키 · 암호는 감사 로그에 남기지 않는다
TRUST_USE = [('vCenter', 'When Verify CA is selected for the vCenter in Integrations. A saved certificate thumbprint is still checked'), ('NSX Manager', 'When Verify CA is selected for the NSX Manager in Integrations. A saved certificate thumbprint (pinning) is still checked'),
             ('Email (SMTP)', 'SSL and STARTTLS to the mail server. Direct delivery to the recipient domain keeps opportunistic encryption without verification'), ('Webhook', 'HTTPS addresses, unless TLS certificate is set to Do not verify')]


@need('admin')
async def cert_get(r):
    c = await off(certs.current); c['trust'] = await off(certs.trust_list); c['uses'] = TRUST_USE; c['kts'] = certs.KT; return J(c)


@need('viewer')
async def cert_state(r): return J(await off(certs.summary))


@need('admin')
async def cert_pem(r):
    w = r.match_info['w']
    if w == 'chain': b, n, t = certs.chain_pem(), 'lynceus-%s-chain.pem' % socket.gethostname(), 'application/x-pem-file'
    elif w == 'csr':
        p = certs.pending()
        if not p: raise ValueError('There is no pending CSR')
        b, n, t = p['csr'].encode(), 'lynceus-%s.csr' % socket.gethostname(), 'application/pkcs10'
    elif w.startswith('bak-'):
        x = certs.backup_get(w[4:]); b, n, t = x['pem'].encode(), 'lynceus-backup-%s.pem' % w[4:], 'application/x-pem-file'
    else:
        x = certs.trust_get(w); b, n, t = x['pem'].encode(), 'ca-%s.pem' % w, 'application/x-pem-file'
    return web.Response(body=b, headers={'Content-Disposition': 'attachment; filename="%s"' % re.sub(r'[^A-Za-z0-9._-]', '_', n), 'Content-Type': t})


@need('admin')
async def cert_post(r):
    b, a, u = await r.json(), r.match_info['a'], r['u']['name']
    if a == 'csr':
        if b.get('action') == 'discard':
            had = await off(certs.discard); S.audit(u, 'tls.csr', action='discard', had=had); return J({'ok': 1})
        x = await off(certs.make_csr, b); S.audit(u, 'tls.csr', action='generate', subject=x['pending'].get('subject'), key=x['kt'], san=x['dns'] + x['ips']); return J(x)
    if a == 'import':
        via = 'pkcs12' if b.get('p12') else 'pem'
        try: x = await off(certs.install, b)
        except Exception as e: S.audit(u, 'tls.import.fail', via=via, why=str(e)[:200]); raise      # 암호 · 키는 남기지 않는다
        if x.get('ok'): S.audit(u, 'tls.import', via=via, key_from=x['src'], subject=x['cert']['subject'], issuer=x['cert']['issuer'], fp=x['cert']['fp'], until=x['cert']['until'], backup=x['backup'], warnings=len(x['warn']))
        return J(x)
    if a == 'restore':
        x = await off(certs.restore, b.get('ts')); S.audit(u, 'tls.restore', restored=x['ts'], subject=x['cn'], fp=x['fp']); return J(dict(x, ok=1))
    if a == 'selfsigned':
        x = await off(certs.self_signed, b); S.audit(u, 'tls.selfsigned', cn=x['cn'], key=x['kt'], san=x['dns'] + x['ips'], backup=x['backup']); return J(x)
    if a == 'backup':
        if b.get('action') != 'remove': raise ValueError('Unknown action')
        x = await off(certs.backup_remove, b.get('ts')); S.audit(u, 'tls.backup.remove', saved=x['ts'], subject=x['subject'], fp=x['fp']); return J({'ok': 1})
    if a == 'trust':
        if b.get('action') == 'remove':
            x = await off(certs.trust_remove, b.get('id')); S.audit(u, 'trust.remove', subject=x['subject'], fp=x['fp']); return J({'ok': 1})
        x = await off(certs.trust_add, b.get('pem') or ''); [S.audit(u, 'trust.add', subject=z['cn'], fp=z['fp']) for z in x['added']]; return J(x)
    raise ValueError('Unknown action')


@need('admin')
async def cert_trust(r): return J(await off(certs.trust_get, r.match_info['id']))


DEVC = {}      # 주소 → 장비가 마지막으로 내보인 인증서(공개 정보, 메모리에만). 관리 › 인증서의 Device 분류


def dev_accounts():
    """Integrations에 등록한 NSX Manager · vCenter와 인증서 확인 방식. (종류, ID, 이름, 주소, verify, 고정 지문, 꺼짐)"""
    c = S.get('target') or {}; o = []
    if c.get('manager'): o.append(('nsx', '', c.get('name') or c['manager'], c['manager'], bool(c.get('verify')), fpnorm(c.get('fp')), False))
    o += [('nsx', v.get('id'), v.get('name') or v.get('manager'), v.get('manager'), bool(v.get('verify')), fpnorm(v.get('fp')), bool(v.get('off'))) for v in c.get('nsxs') or [] if v.get('manager')]
    o += [('vcenter', v.get('id'), v.get('name') or v.get('addr'), v.get('addr'), bool(v.get('verify')), fpnorm(v.get('fp')), bool(v.get('off'))) for v in c.get('vcenters') or [] if v.get('addr')]
    return o


def cert_scope(A):
    """세계 전환 중이면 그 세계의 장비만: 그 NSX 와 그 세계에 보이는 vCenter(Multi NSX vCenter 는 등록된 세계마다). 세계가 없으면 전부"""
    try: w = fab()
    except ValueError: return A
    if not isinstance(w, world.World): return A
    nid, vids = w.insts[0].get('id'), set(w.vcs.keys())
    return [x for x in A if (x[0] == 'nsx' and (x[1] or '1') == nid) or (x[0] == 'vcenter' and x[1] in vids)]


def cert_devs(force=False):
    """읽기 전용 집계: 등록한 장비마다 고정 방식과 장비가 내보인 인증서. force=1 일 때만 장비에 TLS로 붙어 새로 읽는다(8초 제한, 동시 4)"""
    A = dev_accounts(); seen = S.get('pinseen') or {}; now = time.time()
    due = sorted({a for k, i, n, a, v, f, off_ in A if force and not off_})
    def get(a):
        try: return certs.probe(a)
        except Exception as e: return {'err': str(e)[:160]}
    if due:
        with _cf.ThreadPoolExecutor(4) as ex:
            for a, z in zip(due, ex.map(get, due)): DEVC[a] = dict(z, t=now) if not z.get('err') else dict(DEVC.get(a) or {}, t=now, err=z['err'])
    out = []
    for k, i, n, a, v, f, off_ in cert_scope(A):
        z = DEVC.get(a)
        if not z or not z.get('fp'):      # 고정 안 한 장비는 pin_scan 이 받아 둔 요약이 있다
            p = seen.get('%s:%s:%s' % (k, i, a))
            if p and p.get('fp'): z = dict(p, cn=(re.search(r'(?:^|,)CN=([^,]+)', p.get('subject') or '') or [None, p.get('subject')])[1], summary=1, err=(z or {}).get('err') or p.get('err') or '')
        mode = 'ca' if v else 'pin' if f else 'none'
        out.append({'kind': k, 'id': i, 'name': n, 'addr': a, 'mode': mode, 'pin': f, 'off': off_, 'cert': z or {}, 'match': (z['fp'] == f) if f and z and z.get('fp') else None})
    return out


@need('admin')
async def cert_devices(r): return J(await off(cert_devs, r.query.get('probe') == '1'))


def cert_daily():
    """웹 인증서가 30일 안에 만료되거나 만료되면 하루 한 번 알림 발송(발송 설정이 있을 때)"""
    x = certs.summary()
    if x.get('state') not in ('expiring', 'expired'): return
    day = time.strftime('%Y-%m-%d')
    if (S.get('cert_alert') or {}).get('day') == day: return
    S.put('cert_alert', {'day': day})
    txt = ('The Lynceus web certificate expired on %s. Replace it in Administration › Certificates' if x['state'] == 'expired' else 'The Lynceus web certificate expires in %d days (%s). Replace it in Administration › Certificates') % ((time.strftime('%Y-%m-%d', time.localtime(x['until'])),) if x['state'] == 'expired' else (x['days'], time.strftime('%Y-%m-%d', time.localtime(x['until']))))
    ALR.send(txt, None, 'cert.expired' if x['state'] == 'expired' else 'cert.expiring')


@need('admin')
async def about(r):
    import shutil, platform
    def go():      # 캡처 폴더 전체를 훑으므로 이벤트 루프 밖에서. tshark 버전은 pkt.version()이 한 번만 읽는다
        u = shutil.disk_usage(S.root); n = dsize(C.dir)
        return u, n, len(S.q('select id from cap')), REC.used()
    u, n, nc, ru = await offdb(go)
    v = (await off(pkt.version) if hasattr(pkt, 'version') else await off(lambda: pkt.run(['-v']).split('\n')[0])) if pkt.TS else 'None'
    return J({'version': VER, 'python': platform.python_version(), 'tshark': v, 'disk_free': u.free, 'disk_total': u.total, 'caps': nc, 'cap_bytes': n, 'up': time.time() - T0, 'objects': len(FAB.idx) if FAB else 0, 'ff': ff.L, 'ffall': ff.ALL, 'ffshort': ff.say_short(ff.shortfall(data_gb=data_gb())), 'ffmem': round(ff.raw()[1], 1), 'ffcpu': ff.raw()[0], 'datagb': round(data_gb() or 0), 'datasep': SB.layout(S.root)['separate'], 'datadisk': datadisk_state(), 'rec': ru, 'recq': REC.quota(), 'cpu': os.cpu_count(), 'disk': S.disk_state()})


@need('admin')
async def bundle(r):
    """지원용 묶음 — 암호, 세션, pcap은 넣지 않는다."""
    S.audit(r['u']['name'], 'support.bundle'); c = S.get('target') or {}
    st_, aud, us = sett(), await offdb(S.q, "select * from audit where what!='term.cmd' order by t desc limit 2000"), S.users()
    body = await offcpu(bundle_zip, c, st_, aud, us)      # zip은 이벤트 루프 밖에서
    return web.Response(body=body, headers={'Content-Disposition': 'attachment; filename="lynceus-support-%s.zip"' % time.strftime('%Y%m%d-%H%M%S'), 'Content-Type': 'application/zip'})


def bundle_zip(c, st_, aud, us):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('config.json', json.dumps({k: c.get(k) for k in ('manager', 'nsx_user', 'edge_user', 'same_edge', 'verify')} | {'vcenters': [{k: v.get(k) for k in ('addr', 'user')} for v in c.get('vcenters') or []], 'settings': st_, 'version': VER}, ensure_ascii=False, indent=1))
        z.writestr('certificate.json', json.dumps({k: v for k, v in certs.current().items() if k in ('subject', 'issuer', 'serial', 'from', 'until', 'days', 'key', 'fp', 'self', 'state', 'dns', 'ips', 'chain')} | {'trusted_ca': [{k: v for k, v in x.items() if k in ('subject', 'until', 'fp')} for x in certs.trust_list()]}, ensure_ascii=False, indent=1))      # 공개 정보만(키 없음)
        z.writestr('audit.json', json.dumps(aud, ensure_ascii=False, indent=1)); z.writestr('users.json', json.dumps(us, ensure_ascii=False, indent=1))
        if FAB and FAB.tree_: z.writestr('nodes.json', json.dumps([{k: x.get(k) for k in ('name', 'kind', 'ip', 'via', 'why', 'nossh', 'error', 'version')} for x in FAB.tree_['edges'] + FAB.tree_['hosts']], ensure_ascii=False, indent=1))
    return b.getvalue()


@need('viewer')
async def examples(r):
    """통신 진단 예시 — 지금 NSX에 있는 VM, VIP, 공개 IP로 만든다(여러 NSX 면 같은 NSX 안에서만 짝짓는다)."""
    f = await ready()
    if not r.query.get('run'): return J(await offdb(cached, 'ex') or [])
    return J(await off(lambda: cached('ex', invlist.examples(f))))


def adet(d):
    try: return '  ·  '.join('%s: %s' % (k, ', '.join(map(str, v)) if isinstance(v, list) else v) for k, v in json.loads(d).items() if v not in ('', None))[:240]
    except Exception: return d[:160]


def myips():
    """이 어플라이언스의 주소(Lynceus 자신이 장비에 로그인한 기록을 가려내려고)"""
    o = set()
    try:
        for x in socket.getaddrinfo(socket.gethostname(), None): o.add(x[4][0])
    except OSError: pass
    T = []; nets = set()
    for x in (list(FAB.idx.values()) if FAB else []):          # 장비 쪽에서 보이는 이 어플라이언스 주소는 경로(인터페이스)마다 다르다
        ip = x.get('ip') or ''
        if x.get('kind') in ('host', 'edge', 'mgr') and ip.count('.') == 3 and ip.rsplit('.', 1)[0] not in nets: nets.add(ip.rsplit('.', 1)[0]); T.append(ip)
    try:
        import subprocess
        for l in subprocess.run(['ip', '-o', '-4', 'addr'], capture_output=True, text=True, timeout=3).stdout.splitlines():
            m = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', l)
            if m: o.add(m.group(1))
    except Exception: pass
    for h in ([v.c['addr'] for v in (list(FAB.vcs.values()) if FAB else [])][:3] + T[:20]):
        try:
            k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); k.connect((h, 443)); o.add(k.getsockname()[0]); k.close()
        except OSError: pass
    return {x for x in o if x not in ('127.0.0.1', '::1')}


# Home 의 이어 둔 문제(APD 등)의 복구를 화면 기간 앞 틈에서 찾는 읽기(QA UX5-01 · UX6-1). 화면 읽기와 다른 수집기 · 작은 상한:
#  고정 상한(QA UX10-N5): 한 번의 /api/changes 에서 수집기 GAP_COL 개, 읽는 이벤트 모두 합쳐 GAP_ALL 건(ReadNextEvents 가 1,000건씩이라 마지막 한 번에 999건까지 넘을 수 있음), 시간 GAP_T 초.
#  이름(문제) 최대 GAP_ENT 개, 수집기 하나는 GAP_MAX 건(개체를 못 찾은 묶음 · 전체 틈은 남은 GAP_ALL 건까지).
#  vCenter 호출 = 수집기마다 CreateCollectorForEvents 1 + RewindCollector 1 + DestroyCollector 1 + ReadNextEvents(1,000건마다 1, 마지막 빈 응답 1)
#  → 한 요청에서 최대 GAP_COL × 4 + GAP_ALL / 1000 = 84호출 · 이벤트 2만 건(같은 이름이 여러 vCenter · 개체에 있어도 수집기 수로 묶인다).
#  시간은 수집기를 시작하기 전과 ReadNextEvents 사이에만 보므로, 느린 vCenter 에서는 이미 보낸 호출이 GAP_T 를 넘겨 끝날 수 있다.
#  상한에 걸려 읽지 못한 이름은 out['cap'] 에 넣고 알 수 없음 + GAPCAP('틈 읽기 상한에 걸려 확인하지 못함')으로 둔다(envmap.evsnap).
#  이름을 개체로 바꾸는 데는 동기화한 vCenter 목록(vcinv)만 쓴다(장비 호출 없음). 못 찾은 문제들은 vCenter 마다 기간만 건 수집기 하나로 함께 읽는다.
#  실패한 문제는 확인하지 못함(unk + NOREC)으로 남고, 화면 결과 · partial 은 바꾸지 않는다. 틈이 없으면 호출 0.
GAP_ENT, GAP_MAX, GAP_ALL, GAP_T, GAP_COL = 8, 2000, 20000, 20, 16


def gap_read(f, gq, a, out):
    """evgap 목록 → out['rows'](Home 전용 행, 변경 및 알람 화면에는 넣지 않음) · out['ok'](틈을 끝까지 읽어 확인한 문제 key).
    이름을 동기화한 vCenter 목록(vcinv)에서 찾으면 그 개체만(entity 필터), 못 찾은 문제들은 vCenter 마다 수집기 하나로 기간만 걸어 함께 읽는다(같은 상한)."""
    end = time.time() + GAP_T; by = {}
    for g in gq:
        by.setdefault(g['obj'], []).append(g)
    inv = getattr(f, 'vcinv', None) or {}; T_, rest = [], []
    for obj, G in by.items():
        ents = [(i, (t_, z['mo'])) for i, d in inv.items() if i in f.vcs for t_, k in (('HostSystem', 'hosts'), ('VirtualMachine', 'vms'), ('ClusterComputeResource', 'clusters')) for z in d.get(k) or [] if obj and z.get('name') == obj and z.get('mo')]
        if ents: T_.append((ents, G))
        else: rest += G
    if rest: T_.append(([(i, None) for i in list(f.vcs)], rest))
    col = evn = 0; capk = set()      # 이 요청에서 시작한 수집기 수 · 읽은 이벤트 수(QA UX10-N5 고정 상한)
    for ents, G in T_[:GAP_ENT]:
        if time.time() > end: break
        if col + len(ents) > GAP_COL or evn >= GAP_ALL: capk.update(g['key'] for g in G); continue      # 이 이름은 상한 안에서 끝까지 읽을 수 없다: 시작하지 않고 상한으로 알린다
        done = True; R_ = []
        for i, ent in ents:
            if time.time() > end or evn >= GAP_ALL: done = False; break
            col += 1
            try: E, full = f.vcs[i].events_of(ent, min(g['from'] for g in G), a, max(1, min(GAP_MAX if ent else GAP_ALL, GAP_ALL - evn)), end); done = done and full; evn += len(E)
            except Exception: done = False; continue
            for e in E:
                sev, _ = chgsev.vc(e['k'], e['s'], e['m'])
                R_.append({'t': calendar.timegm(time.strptime(e['t'], '%Y-%m-%dT%H:%M:%S')), 'src': 'vCenter', 'sev': sev, 'att': 1 if chgsev.attention(e['k']) else 0, 'kind': 'Alarm' if 'alarm' in e['k'].lower() else 'Event', 'obj': e['o'], 'msg': e['m']})
        with out['lk']:      # 기다림이 끝난 뒤(closed)에는 결과를 바꾸지 않는다
            if out.get('closed'): return
            out['rows'] += R_
            if done: out['ok'].update(g['key'] for g in G)
            elif evn >= GAP_ALL: capk.update(g['key'] for g in G)      # 이벤트 상한으로 끝까지 읽지 못함
    capk.update(g['key'] for ents, G in T_[GAP_ENT:] for g in G)      # 이름 수 상한(GAP_ENT) 밖
    with out['lk']:
        if not out.get('closed'): out.setdefault('cap', set()).update(capk - out['ok'])


CHG = {}          # 변경 이력 읽기: 사용자별 진행 건수와 멈춤 신호
CHG_MAX = 5000      # 변경 이력 화면으로 보내는 행 수(최신 순). 넘으면 몇 건 중 몇 건인지 오류 줄로 알린다


@need('viewer')
async def changes_stop(r):
    p = CHG.get(r['u']['name'])
    if p: p['stop'] = True
    return J({'ok': 1})


@need('viewer')
async def changes_prog(r): return J({'n': (CHG.get(r['u']['name']) or {}).get('n', 0)})


# 변경 및 알람의 심각도 한 척도 — NSX Manager 알람 화면과 같은 Critical · High · Medium · Low(lv). 화면 칩 · 배지는 static/app.js CHLV
#  NSX 알람: severity 그대로 CRITICAL→critical · HIGH→high · MEDIUM→medium · LOW→low(해결된 알람도 원래 심각도)
#  vCenter 알람 상태 변경: 빨강(to red)→critical · 노랑→medium · 초록 · 회색(정상 복귀)→low
#  vCenter 이벤트: severity error 또는 장애 낱말(problem · lost · disconnected · fail)→high · warning→medium · info · user→low
#  Lynceus 알림 규칙: Critical→critical · Warning→medium · Info→low
#  설정 변경(NSX · vCenter 작업)과 Lynceus 작업→low
CHG_LV = {'nsx': {'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low'}, 'lynceus': {'critical': 'critical', 'warning': 'medium', 'info': 'low'}}


@need('viewer')
async def changes(r):
    """최근 변경과 알람 — vCenter 이벤트, NSX 설정 변경, NSX 알람, 이 프로그램의 작업을 한 시간축으로 모은다."""
    f = await ready(); mn = min(10080, max(5, int(r.query.get('min', 60)))); now = time.time(); a = now - mn * 60; out, err = [], []; own = r.query.get('own') == '1'; me_ = myips(); hid = [0]
    u_ = r['u']['name']; P_ = CHG[u_] = {'stop': False, 'n': 0}; CAT_ = []      # CAT_ = 이벤트 분류표를 읽지 못한 vCenter(QA UX5-03)
    def vc(i, v):
        v.cut = 0; v.ecat_err = ''; E = v.events(a, now + 5, stop=lambda: P_['stop'], prog=lambda n: P_.__setitem__('n', P_['n'] + n))
        if v.cut: err.append('vCenter %s: more than 100,000 events in this range; only the oldest 100,000 are shown. Choose a shorter range' % (v.c.get('name') or v.c['addr']))
        elif not P_['stop']: okvc.append(i)      # 끝까지 읽은 vCenter 만 Home 근거로 쓴다(QA SCN-08)
        if v.ecat_err:
            CAT_.append(v.c.get('name') or v.c['addr'])
            err.append('vCenter %s: the event categories could not be read (%s); events without a severity were classified by their names only. Read again' % (v.c.get('name') or v.c['addr'], v.ecat_err))
        for e in E:
            x = e['k'].lower(); sev, lv = chgsev.vc(e['k'], e['s'], e['m'])      # 분류표: app/chgsev.py(Home 판정도 같은 결과를 쓴다)
            if not own and re.search(r'ssh|shell|logged (in|out)|login|logout', e['m'], re.I) and any(ip in e['m'] for ip in me_): hid[0] += 1; continue      # Lynceus 이 장비에 로그인한 기록
            out.append({'t': calendar.timegm(time.strptime(e['t'], '%Y-%m-%dT%H:%M:%S')), 'src': 'vCenter', 'sev': sev, 'lv': lv, 'att': 1 if chgsev.attention(e['k']) else 0, 'kind': 'Alarm' if 'alarm' in x else 'Change' if re.search(r'(reconfigured|created|removed|renamed|added|deleted|migrated|relocated|config)', x) else 'Event', 'obj': e['o'], 'raw': 1, 'msg': e['m'], 'who': e['u']})
    many = len(f.fabs) > 1; src = lambda g: 'NSX ' + f.name(g) if many else 'NSX'
    def nsx(g):
        J_ = g.nsx.get('/policy/api/v1/search/query', params={'query': '_last_modified_time:[%d TO *]' % (a * 1000), 'page_size': 1000, 'sort_by': '_last_modified_time', 'sort_ascending': 'false'})
        if J_.get('cursor') and (J_.get('result_count') or 0) > 1000: err.append('%s: %d changes in this range; only the latest 1,000 are shown. Choose a shorter range' % (src(g), J_['result_count']))
        for x in J_.get('results', []):
            k = x.get('resource_type', '')
            if 'Alarm' in k or x.get('_last_modified_user') in ('system', 'nsx_policy') and k in ('VirtualMachine', 'DiscoveredNode', 'VirtualNetworkInterface'): continue
            ad = abs(x.get('_last_modified_time', 0) - x.get('_create_time', 0)) < 2000
            out.append({'t': x['_last_modified_time'] / 1000, 'src': src(g), 'sev': 'info', 'lv': 'low', 'kind': 'Change', 'obj': x.get('display_name', ''), 'msg': '%s %s' % (k, 'Created' if ad else 'Change'), 'who': x.get('_last_modified_user', '')})
    oal, okal, okvc = [], [], []      # 열린 NSX 알람(Home 판정 근거로 저장) · 끝까지 읽은 인스턴스 · 끝까지 읽은 vCenter
    def al(g):
        seen = set(); L = []
        for x in g.nsx.all('/api/v1/alarms?after=%d' % (a * 1000)) + g.nsx.all('/api/v1/alarms?status=OPEN') + g.nsx.all('/api/v1/alarms?status=ACKNOWLEDGED'):   # 기간 안에 보고된 것 + 기간 전부터 열려 있는 것
            k = x.get('id') or id(x)
            if k not in seen: seen.add(k); L.append(x)
        oal.extend(envmap.compact(x, src(g)) for x in L if x.get('status') in ('OPEN', 'ACKNOWLEDGED'))
        for x in L:
            t0_ = ((x.get('resolved_time') if x.get('status') == 'RESOLVED' else 0) or x.get('last_reported_time') or x.get('_last_modified_time') or 0) / 1000      # 해결된 알람은 해결된 시각에 놓는다
            pre = ''; t1_ = (x.get('first_reported_time') or x.get('_create_time') or 0) / 1000
            if t0_ < a:
                pre = 'Still open, first reported %s UTC.' % time.strftime('%Y-%m-%d %H:%M', time.gmtime(t1_)) if t1_ else 'Still open, last reported %s UTC.' % time.strftime('%Y-%m-%d %H:%M', time.gmtime(t0_))
                t0_ = a
            out.append({'t': t0_, 'src': src(g), 'sev': 'ok' if x.get('status') == 'RESOLVED' else 'bad' if x.get('severity') in ('CRITICAL', 'HIGH') else 'warn', 'lv': CHG_LV['nsx'].get(x.get('severity'), 'medium'), 'st': x.get('status') or '', 'kind': 'Alarm', 'obj': inspect_._nn(g, x.get('node_display_name') or x.get('entity_id', '')), 'pre': pre, 'since': t1_ if pre else 0, 'raw': 1, 'msg': '%s — %s%s' % (x.get('event_type_display_name') or x.get('event_type'), inspect_._un(f, x.get('summary') or x.get('description', '')), ' (resolved)' if x.get('status') == 'RESOLVED' else ''), 'who': ''})
        okal.append(g)
    def app_():
        if not own: hid[0] += S.q('select count(*) n from audit where t>? and what!=?', a, 'login')[0]['n']; return
        for x in S.q('select * from audit where t>? order by t desc limit 300', a):
            if not waud(x): continue
            if x['what'] not in ('login',): adm_x = adm_(r, 'system'); out.append({'t': x['t'], 'src': 'Lynceus', 'sev': 'info', 'lv': 'low', 'kind': 'Action', 'obj': '', 'msg': x['what'] + ('  ' + adet(x['detail']) if adm_x else ''), 'aw': x['what'], 'ad': x['detail'] if adm_ else '', 'who': x['who']})      # 상세(명령 · 장비)는 관리자만
    def lal():      # Lynceus 알림 규칙이 울리고 풀린 기록(Alert Rules › 기록과 같은 것)
        for x in S.q("select * from aevent where t>? and state in ('fired','cleared') order by t desc limit 500", a):
            if not wmine(x.get('obj')): continue
            rs = str(x.get('sev') or 'warning'); m_ = x.get('metric') or ''; m_ = m_[1:] if m_[:1] == '@' else m_
            out.append({'t': x['t'], 'src': 'Lynceus', 'sev': 'ok' if x['state'] == 'cleared' else {'critical': 'bad', 'info': 'info'}.get(rs, 'warn'), 'lv': CHG_LV['lynceus'].get(rs, 'medium'), 'rs': rs, 'kind': 'Alarm', 'obj': x.get('name') or '',
                        'pre': 'Alert cleared' if x['state'] == 'cleared' else 'Alert triggered', 'raw': 1, 'msg': '%s %s %s → %s' % (m_, x.get('op') or '', x.get('val') if x.get('val') is not None else '', round(x['value'], 3) if isinstance(x.get('value'), (int, float)) else x.get('value')), 'who': ''})
    GAP_ = {'rows': [], 'ok': set(), 'lk': threading.Lock()}
    gq_ = envmap.evgap(lastget('events'), a, now) if f.vcs else []      # 이어 둔 문제 중 화면 기간 앞에 확인하지 못한 틈이 있는 것(QA UX5-01 · UX6-1). 평소에는 비어 있어 추가 읽기 없음
    def go():
        gj_ = f.pool.submit(gap_read, f, gq_, a, GAP_) if gq_ else None      # 화면 읽기와 따로: 오류 · 잘림은 화면 결과 · err 에 넣지 않는다
        NG = [g for g in f.fabs if g.tree_ or g is f.fabs[0]] if world.W.get() != world.UN else []      # 소속 없음 세계: NSX 가 없다(첫 NSX 를 읽지 않는다, QA A-6)
        js_ = [(src(g) + ' change', nsx, (g,)) for g in NG] + [(src(g) + ' alarms', al, (g,)) for g in NG] + [('Action', app_, ()), ('Lynceus alerts', lal, ())] + [('vCenter ' + v.c['addr'], vc, (i, v)) for i, v in list(f.vcs.items())]
        for n, j in [(n, f.pool.submit(fn, *k)) for n, fn, k in js_]:
            try: j.result(90)
            except Exception as e: err.append('%s: %s' % (n, neterr.short(e) if str(e) else 'no answer within 90 s. Choose a shorter range'))      # 원문 예외는 고정 문구로(QA VIS-03)
        er_ = {}      # 같은 원인(': ' 뒤)이 여러 출처에서 나면 한 줄로: 'NSX change, NSX alarms: Could not connect to … (name resolution failed)'
        for x_ in err:
            k_, _, w_ = x_.partition(': ')
            if w_ and w_ in er_: er_[w_].append(k_)
            else: er_[w_ if w_ else x_] = [k_] if w_ else []
        err[:] = ['%s: %s' % (', '.join(v_), w_) if v_ else w_ for w_, v_ in er_.items()]
        if gj_:
            try: gj_.result(max(1, GAP_T + 5 - (time.time() - now)))
            except Exception as e: print('changes: gap read for Home did not finish:', neterr.short(e), flush=True)      # 확인하지 못한 문제는 evsnap 이 unk 로
            with GAP_['lk']: GAP_['closed'] = True
        P_['stop'] = P_['stop'] or 'late'      # 90초를 넘긴 읽기가 뒤늦게 out에 더하지 않게(정렬 중 목록이 바뀌면 ValueError)
        L = sorted(list(out), key=lambda z: -z['t'])
        if len(L) > CHG_MAX: err.append('%d items in this range; only the latest %d are shown. Choose a shorter range or a tile to narrow down' % (len(L), CHG_MAX))
        return {'rows': L[:CHG_MAX], 'total': len(L), 'err': err, 'hidden': hid[0], '_vc': [z for z in L if z.get('src') == 'vCenter']}      # Home 근거는 화면 잘림(CHG_MAX)과 관계없이 전부
    try: res = await off(go)
    finally: CHG.pop(u_, None)
    if P_['stop'] is True: res['err'].insert(0, 'Stopped by you. Only what was read before stopping is shown.')
    try:      # Home 판정 근거: 열린 NSX 알람(모든 인스턴스를 끝까지 읽었을 때만 바꾼다) · 풀리지 않은 vCenter 문제 이벤트
        nf = sum(1 for g in f.fabs if g.tree_ or g is f.fabs[0]); lastload()
        if len(okal) >= nf: keep('alarms', envmap.snapshot(oal, 'changes', t=now))
        else: keep('alarms', chg_fail(LAST.get('alarms'), [e for e in res['err'] if e.startswith('NSX') and 'alarms' in e.split(':')[0]] or ['NSX alarms were not read to the end'], now, lambda: envmap.snapshot([], 'changes', t=None)))
        if len(okvc) >= len(f.vcs): keep('events', envmap.evsnap(lastget('events'), res['_vc'], a, now, mn, len(f.vcs), gap=GAP_, cat=CAT_))      # 끝까지 읽었을 때만(SCN-08). 이어 둔 문제 · 틈 읽기(UX4-01 · UX5-01 · UX6-1)
        else: keep('events', chg_fail(LAST.get('events'), [e for e in res['err'] if e.startswith('vCenter')] or ['vCenter events were not read to the end'], now, lambda: {'t': None, 'min': mn, 'rows': [], 'vc': len(f.vcs)}, rows=res['_vc']))      # 일부만 읽은 행의 문제도 잃지 않는다(UX9-N1)
    except Exception as e: print('changes: could not keep the alarm snapshot:', e, flush=True)
    res.pop('_vc', None)
    return J(res)


def chg_fail(prev, err, now, empty, rows=None):
    """Home 근거 스냅숏(알람 · 이벤트)의 읽기 실패(QA SCN-08): 마지막으로 성공한 내용과 시각(t)은 그대로 두고 실패 이유 · 시도 시각만 단다.
    성공한 적이 없으면 시각 없는 빈 스냅숏. 화면은 err 가 있으면 '읽지 못함'으로, t는 '마지막으로 읽은 때'로만 쓴다.
    rows(vCenter 이벤트만): 이번에 일부만 읽은 행 — 그 안의 문제는 버리지 않고 '확인되지 않은 새 문제'로 이어 두고, 7일이 지난 문제는 알 수 없음으로(QA UX9-N1 · N2, envmap.evfail)"""
    d = dict(prev) if isinstance(prev, dict) else empty()
    d.update(err=[str(e)[:200] for e in err][:5], tried=now)
    if rows is not None:
        import envmap
        d['rows'] = envmap.evfail(d.get('rows'), rows, now, d.get('t'))
    return d


LOGS = logcat.legacy()      # 예전 목록(GET /api/logs): 카탈로그의 단일 파일 항목. 전체 카탈로그는 /api/logs/catalog


@need('viewer')
async def dcmd_cat(r):
    """Device Commands 목록과 인자 설명"""
    return J({'cat': [{'dev': d, 'cat': c, 'cmd': m, 'd': t, 'nsx': cmdlib.needs_nsx(d, m)} for d, c, m, t in cmdlib.CAT], 'args': cmdlib.ARGS})


@need('operator')
async def dcmd_args(r):
    """인자 자동 채움 값. 호스트는 조회 명령 한 번으로 vmnic, TEP vmk, 포트, DFW 필터를 읽는다. Edge는 인벤토리에서."""
    x = target(r)
    if x['kind'] == 'edge':
        K = x.get('children') or []
        return J({'pport': [[c['name'], 'Fast path port'] for c in K if c.get('kind') == 'pport'],
                  'lif': [[c['lif'], '%s / %s' % (g['name'], c['name'])] for g in K for c in g.get('children') or [] if c.get('lif')]})
    if x['kind'] != 'host': raise ValueError('Select an Edge or a host')
    if not fab().pick(x).can('host', x['ip']): raise RuntimeError('ESX root login required (%s)' % x['ip'])
    o = await off(lambda: fab().pick(x).ssh('host', x['ip']).run(cmdlib.GATHER, timeout=40, ok=None))
    return J(cmdlib.host_args(o))


@need('operator')
@inflight('Device command')
async def dcmd(r):
    """Edge root, ESX root 조회 명령. 허용한 프로그램의 읽기 동작만 실행한다(cmdlib.check)."""
    b = await r.json(); x = (await ready()).idx.get(str(b.get('id')))
    if not x or x['kind'] not in ('edge', 'host'): raise ValueError('Select an Edge or a host')
    c = cmdlib.check(x['kind'], str(b.get('cmd', '')))
    if x.get('nonsx') and cmdlib.needs_nsx(x['kind'], c): raise ValueError('Not applicable: host not prepared for NSX (%s). This command needs NSX on the host' % x['name'])
    k_ = 'edgeroot' if x['kind'] == 'edge' else 'host'
    if not fab().pick(x).can(k_, x['ip']):      # 로그인 필요는 장비 오류(502)가 아니라 할 일이 남은 상태(409). 실행하지 않았다는 것을 감사에 남긴다
        S.audit(r['u']['name'], 'dev.cmd', device=x['name'], cmd=c, result='login_required')
        return J({'error': '%s login required (%s)' % ('Edge root' if k_ == 'edgeroot' else 'ESX root', x['ip']), 'need_login': k_}, 409)
    S.audit(r['u']['name'], 'dev.cmd', device=x['name'], cmd=c); t = time.time()
    o = await off(lambda: fab().pick(x).ssh('edgeroot' if x['kind'] == 'edge' else 'host', x['ip']).run(c, timeout=70, ok=None))      # 사용자가 입력한 명령: 종료 코드와 상관없이 출력을 보인다
    return J({'out': o[-2000000:], 'cost': round(time.time() - t, 2), 'cmd': c})


@need('operator')
async def numarate(r):
    """호스트 NUMA 이동 측정: 정한 시간 동안 VM별 이동 횟수 추이와 판정(조회 명령만)"""
    import numa
    b = await r.json(); x = (await ready()).idx.get(str(b.get('id')))
    if not x or x['kind'] != 'host': raise ValueError('Select a host')
    secs = max(30, min(600, int(b.get('secs', 60)))); step = 10 if secs <= 300 else 20
    S.audit(r['u']['name'], 'numa.rate', host=x['name'], seconds=secs)
    s_ = fab().pick(x).fresh('host', x['ip']); rid = secrets.token_hex(4); RUNS[rid] = {'w': world.W.get() or '1', 'id': rid, 'kind': 'NUMA move rate', 'dev': x['name'], 'who': r['u']['name'], 'since': time.time(), 'ssh': s_, 'stop': False}      # 최대 10분: Running Tasks에서 멈출 수 있게 전용 연결
    try: o = await off(lambda: s_.run(numa.rate_cmd(secs, step), timeout=secs + 40, ok=None))
    except Exception:
        if RUNS.get(rid, {}).get('stop'): raise ValueError('Stopped in Running Tasks')
        raise
    finally: RUNS.pop(rid, None); s_.close()
    return J(numa.rate(o))


# 한 번 실행하고 끝나는 긴 장비 명령(NUMA 이동 측정). 전용 SSH 연결을 닫아 멈춘다(장비 쪽은 bounded()의 시간 한도가 정리한다)
RUNS = {}


def stopmine(k):
    """Running Tasks '고른 것만 멈춤' 키가 지금 세계의 작업인가(세계가 없으면 늘 참)"""
    if world.W.get() is None: return True
    t, _, i = k.partition(':')
    if t == 'live': return wmine(i[4:] if i.startswith('top:') else i)
    if t == 'core': return wmine(i.partition('|')[0])
    if t == 'col':
        z = S.q('select doc from coll where id=?', i); return bool(z) and wrec(json.loads(z[0]['doc']))
    if t in ('run', 'tail'):
        z = (RUNS if t == 'run' else TAILS).get(i); return bool(z) and z.get('w', '1') == world.W.get()
    if t == 'cap':
        z = C.run.get(i); return bool(z) and wrec(z)      # 캡처 지점(장비 주소)으로 세계를 가린다
    if t == 'health': return any(tk['id'] == i and tk.get('w') == world.W.get() for tk in ([HQ['cur']] if HQ['cur'] else []) + list(HQ['wait']))
    if t == 'bundle': return bunmine(i)
    return True      # term: 관리자만(웹 터미널은 세계와 무관한 관리 기능)


def run_stop(rid):
    z = RUNS.get(rid)
    if not z: return False
    z['stop'] = True
    try: z['ssh'].close()
    except Exception: pass
    return True


TERMS, TERMMAX = {}, 4 * 3600          # 웹 터미널 세션. 한 세션은 최대 4시간
TERM_N, TERM_LOG, TERM_ALL = 8, 50 << 20, 2 << 30      # 동시에 여는 터미널 수, 세션 기록 파일 하나의 상한, 기록 파일 전체 상한(QA M6)


class BQ:
    """장비 스레드 → WebSocket 사이의 대기열. 바이트로 상한을 둔다(브라우저가 멈추면 장비 쪽 읽기를 잠시 멈춘다: SSH 흐름 제어로 장비가 기다린다).
    끝 표시(None)는 개수 상한이 없는 큐에 넣으므로 항상 전달된다(예전에는 큐가 차면 끝 표시가 버려져 WebSocket이 계속 기다렸다)"""
    def __init__(self, loop, cap=8 << 20): self.L, self.q, self.b, self.cap = loop, asyncio.Queue(), 0, cap

    @staticmethod
    def size(m): return len(m) if isinstance(m, (bytes, bytearray)) else 64 + sum(len(z) for z in m.get('l', ())) if isinstance(m, dict) else 0

    def _put(self, m): self.b += self.size(m); self.q.put_nowait(m)

    def put(self, m, stop=lambda: False):
        """장비 스레드에서. 대기열이 cap을 넘으면 비워질 때까지(또는 stop) 기다린다"""
        while self.b > self.cap and not stop(): time.sleep(.05)
        self.L.call_soon_threadsafe(self._put, m)

    def end(self): self.L.call_soon_threadsafe(self.q.put_nowait, None)

    async def get(self, wait):
        m = await asyncio.wait_for(self.q.get(), wait)
        if m is not None: self.b -= self.size(m)
        return m


def term_total(): d = termdir(); return sum(os.path.getsize(os.path.join(d, f)) for f in os.listdir(d) if os.path.isfile(os.path.join(d, f)))
TERMK = {'edge': 'Edge CLI (admin)', 'edgeroot': 'Edge root', 'host': 'ESX root', 'mgr': 'NSX Manager CLI (admin)'}


def termdir():
    d = os.path.join(S.root, 'term'); os.makedirs(d, mode=0o700, exist_ok=True); return d


@need('admin')
async def term(r):
    """웹 SSH 터미널. 설정에서 켠 경우에만 admin이 연다. 입력한 줄은 감사 로그에, 화면 전체는 세션 기록 파일에 남긴다."""
    st_ = sett()
    if not st_.get('term_on'): raise ValueError('The terminal is turned off. An administrator can turn it on in Administration › Settings')
    x = target(r); k = r.query.get('login', '')
    if k not in {'edge': ('edge', 'edgeroot'), 'host': ('host',), 'mgr': ('mgr',)}.get(x['kind'], ()): raise ValueError('This login cannot be used for this device')
    cols, rows = max(40, min(400, int(r.query.get('cols', 120)))), max(10, min(200, int(r.query.get('rows', 32))))
    if len(TERMS) >= TERM_N: raise ValueError('Up to %d terminals can be open at once. Close one in Running Tasks' % TERM_N)
    room()      # 화면 전체를 기록하므로 공간이 없으면 열지 않는다
    if await offdb(term_total) >= TERM_ALL: raise ValueError('Terminal session logs use more than %d GB. Download and delete old session logs (Administration › Terminal) before opening a new terminal' % (TERM_ALL >> 30))
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=1 << 20); await ws.prepare(r)
    sid, who, idle = secrets.token_hex(4), r['u']['name'], st_['term_idle'] * 60
    fn = os.path.join(termdir(), '%s-%s-%s.log' % (time.strftime('%Y%m%d-%H%M%S'), re.sub(r'[^\w.-]', '_', x['name'])[:40], sid))
    T = TERMS[sid] = {'id': sid, 'dev': x['name'], 'login': TERMK[k], 'who': who, 'since': time.time(), 'last': time.time(), 'stop': False, 'file': os.path.basename(fn), 'ch': None}
    S.audit(who, 'term.open', device=x['name'], login=TERMK[k], session=sid); L = asyncio.get_running_loop(); q = BQ(L)
    stp = lambda: T['stop']
    # 줄마다 감사(SEC-02): Edge root · ESX root 는 셸이 실행 직전에 알려 주는 줄을, NSX CLI 는 키 입력 재구성(정확하지 않을 수 있음 표시)을 남긴다(app/termaudit.py)
    hooked = k in ('host', 'edgeroot'); nc_ = termaudit.nonce(); SC_ = termaudit.Scanner(nc_) if hooked else None; KY_ = termaudit.Keys()
    AU_ = termaudit.Audit(lambda c_, rec, ex: S.audit(who, 'term.cmd', device=x['name'], session=sid, cmd=c_, rec=rec, **ex), hooked, termaudit.WAIT.get(k, 2.0))
    def put(m): q._put(m)
    def grp(s_, pid):
        """ESX(QA OPS11-N2): 터미널 셸의 그룹 ID를 대장에 적는다 — 탭을 닫으면 표식 셸이 SIGHUP으로 먼저 끝나 표식으로는 남은 백그라운드 작업을 찾지 못한다"""
        try: JOBS.group(T.get('tag'), JOBS.gid_of(s_, pid))
        except Exception: pass
    def shev(ev, s_=None):
        for kd, v in ev:
            if kd == 'c': AU_.shell(v)
            elif kd == 'r': AU_.ready = True      # 다시 와도 상태는 같다
            elif kd == 'p' and v.isdigit() and not T.get('pid'):
                T['pid'] = v      # 셸 PID는 처음 한 번만(나중의 가짜 'p'로 다른 셸을 따라가게 하지 못하게)
                if k == 'host' and s_ is not None: threading.Thread(target=grp, args=(s_, v), daemon=True, name='termgrp-' + sid).start()
    def esx_follow(s):
        """ESX: ESXi가 셸 명령을 실행 전에 남기는 shell.log 를 같은 SSH 연결의 두 번째 채널로 따라가며, 이 터미널 셸(PID)의 줄만 감사에 남긴다"""
        c2 = None
        try:
            c2 = s.channel(); s.req(c2, c2.get_pty, 'dumb', 400, 10); s.req(c2, c2.exec_command, termaudit.esx_tail_cmd(T['tag'], TERMMAX)); c2.settimeout(1); buf = b''; early = []
            while not T['stop']:
                try: d = c2.recv(65536)
                except (TimeoutError, socket.timeout): continue
                if not d: break
                buf += d; *lines, buf = buf.split(b'\n'); buf = buf[-65536:]
                for l in lines:
                    m_ = termaudit.SHELL_LOG.search(l.decode('utf-8', 'replace').rstrip('\r'))
                    if not m_: continue
                    if not T.get('pid'): early.append(m_); early = early[-50:]; continue
                    for z in early + [m_]:
                        if z.group(1) == T['pid']: AU_.ready = True; AU_.shell(z.group(3))
                    early = []
        except Exception: pass
        finally:
            try: c2 and c2.close()
            except Exception: pass
    def work():
        s = ch = None; lf = open(fn, 'ab'); nb = [0, time.time()]
        try:
            g = fab().pick(x)
            if k == 'mgr': import devices; s = devices.SSH(S, x.get('ip') or g.c['manager'], g.c['nsx_user'], g.c['nsx_pw']); s.kind = 'mgr'
            else: s = g.fresh(k, x['ip'])
            ch = s.channel(); s.req(ch, ch.get_pty, 'xterm-256color', cols, rows)
            if k in ('host', 'edgeroot'):      # root 셸: 표식을 단 로그인 셸을 장비 쪽 시간 제한과 함께 연다(확인 · 정리가 찾을 수 있고, 연결이 끊겨도 4시간 뒤 스스로 끝난다)
                T['tag'] = JOBS.begin(x['ip'], k, 'Terminal ' + TERMK[k], TERMMAX + 60, who, guard='warn')      # 디스크 보호: 경고만(터미널은 공간을 비우는 데 쓰일 수 있고 Lynceus가 파일을 쓰지 않는다)
                # ESX(QA OPS-04): 표식 셸에는 exec 를 쓰지 않는다(termaudit.esx_cmd) — exec 는 명령줄을 바꿔 VONE 표식이 사라지고 확인 · 정리(jobs.left)가 터미널을 찾지 못했다. 감사 PID는 자식 셸이 알린다
                # TMOUT: 연결이 끊겨 앱이 닫지 못해도 장비 쪽 셸이 프롬프트에서 유휴 시간(앱 설정 + 1분) 뒤 스스로 끝난다. 표준 입력이 사용자 입력이라 heartbeat lease는 쓰지 않는다
                s.req(ch, ch.exec_command, (termaudit.esx_cmd if k == 'host' else termaudit.edge_cmd)(T['tag'], TERMMAX, idle + 60, nc_))
                if k == 'host': threading.Thread(target=esx_follow, args=(s,), daemon=True, name='termlog-' + sid).start()
            else: s.req(ch, ch.invoke_shell)      # NSX CLI(admin) 로그인은 셸이 아니다
            ch.settimeout(1); T['ch'] = ch      # 채널 요청에 시간 한도(QA L10)
            lf.write(('# Lynceus terminal %s  %s  %s  %s\n' % (sid, who, x['name'], TERMK[k])).encode()); L.call_soon_threadsafe(put, {'ok': TERMK[k]})
            while not T['stop']:
                AU_.tick()
                try: d = ch.recv(65536)
                except (TimeoutError, socket.timeout):
                    if time.time() - T['last'] > idle: q.put({'error': 'Closed after %d minutes without input' % (idle // 60)}); break
                    if time.time() - T['since'] > TERMMAX: q.put({'error': 'Closed after the 4-hour limit'}); break
                    continue
                if not d: break
                if SC_:
                    d, ev = SC_.feed(d); shev(ev, s)      # 셸 훅의 표식은 화면 · 세션 기록에 남기지 않는다
                    if not d: continue
                if nb[0] + len(d) > TERM_LOG: q.put({'error': 'Closed: the session log reached %d MB (every screen is recorded). Open a new terminal to continue' % (TERM_LOG >> 20)}); break
                if time.time() - nb[1] > 5:      # 5초마다 여유 공간: 기록을 못 남기는 상태로 계속 열어 두지 않는다
                    nb[1] = time.time()
                    if S.free() < 256 << 20: q.put({'error': 'Closed: the appliance disk is almost full, so the session could not be recorded'}); break
                lf.write(d); nb[0] += len(d); T['tail'] = (T.get('tail', '') + d.decode(errors='replace'))[-300:]; q.put(d, stp)
        except Exception as e: q.put({'error': str(e) or type(e).__name__})
        finally:
            T['stop'] = True
            try: AU_.tick(flush=True)
            except Exception: pass
            for z in (ch, s):
                try: z and z.close()
                except Exception: pass
            try: T.get('tag') and JOBS.end(T['tag'])
            except Exception: pass
            try: lf.close()
            except OSError: pass
            q.end()
    threading.Thread(target=work, daemon=True, name='term-' + sid).start(); tok = r.cookies.get('nt', '')      # 최대 4시간 걸리므로 공용 풀을 쓰지 않는다
    async def rd():
        async for m in ws:
            if m.type != WSMsgType.TEXT: continue
            try: j = json.loads(m.data)
            except ValueError: continue
            ch = T['ch']
            if 'r' in j and ch:
                try: ch.resize_pty(max(40, min(400, int(j['r'][0]))), max(10, min(200, int(j['r'][1]))))
                except Exception: pass
            d = str(j.get('d') or '')
            if not d or not ch: continue
            T['last'] = time.time(); await off(ch.send, d)
            for ln, fl in KY_.feed(d):      # Enter 마다: 셸이 알려 주는 줄과 짝을 짓고, 알려 주지 않으면 키 입력 재구성으로(termaudit.Audit)
                pw_ = bool(re.search(r'(password|passphrase|passcode|암호)[^\n]*[:>]\s*$', T.get('tail', ''), re.I))      # 장비가 암호를 묻는 중이면 입력을 기록하지 않는다
                AU_.enter(ln, fl, pw_)
        T['stop'] = True
    t = asyncio.create_task(rd())
    try:
        while not ws.closed and S.who(tok) and not T['stop']:
            try: m = await q.get(20)
            except asyncio.TimeoutError: continue
            if m is None: break
            await (ws.send_bytes(m) if isinstance(m, bytes) else ws.send_json(m))
    finally:
        T['stop'] = True; t.cancel(); TERMS.pop(sid, None)
        S.audit(who, 'term.close', device=x['name'], session=sid, minutes=round((time.time() - T['since']) / 60, 1), cmd_source=AU_.source(), shell_lines=AU_.n_shell, key_lines=AU_.n_keys)
        if not ws.closed: await ws.close()
    return ws


@need('admin')
async def term_logs(r):
    """세션 기록 파일 목록. 감사 로그 보관 기간이 지나면 지운다."""
    d = termdir(); lim = time.time() - sett()['audit_days'] * 86400; out = []
    for n in sorted(os.listdir(d), reverse=True):
        p_ = os.path.join(d, n); st = os.stat(p_)
        if st.st_mtime < lim: os.unlink(p_); continue
        out.append({'name': n, 'size': st.st_size, 't': st.st_mtime})
    return J({'logs': out[:500], 'on': sett()['term_on'], 'open': [{k: v for k, v in z.items() if k != 'ch'} for z in TERMS.values()]})


@need('admin')
async def term_log_del(r):
    """세션 기록 파일 지우기(관리자). 열려 있는 터미널의 파일은 지우지 않는다. 이름은 기록 폴더 안의 *.log 만"""
    b = await r.json(); names = [str(n) for n in (b.get('names') or [])][:500]
    if b.get('all'): names = [n for n in os.listdir(termdir()) if n.endswith('.log')]
    busy = {T_['file'] for T_ in TERMS.values()}; d = os.path.realpath(termdir()); done, skip = [], []
    for n in names:
        if not re.fullmatch(r'[\w.-]{1,200}\.log', n) or '..' in n: raise ValueError('Invalid name')
        p_ = os.path.realpath(os.path.join(d, n))
        if os.path.dirname(p_) != d or not os.path.isfile(p_) or os.path.islink(os.path.join(d, n)): continue
        if n in busy: skip.append(n); continue
        os.unlink(p_); done.append(n)
    if done: S.audit(r['u']['name'], 'term.log.delete', n=len(done), files=' '.join(done[:20]))
    if skip and not done: return J({'error': 'This terminal session is still open. Close it first', 'skipped': skip}, 409)
    return J({'deleted': len(done), 'skipped': skip})


@need('admin')
async def ai_hist_del(r):
    """AI 질문 · 답 기록 지우기(관리자). ids(행 번호) 또는 all"""
    b = await r.json()
    if not await offdb(lambda: S.q("select name from sqlite_master where name='ai_qa'")): return J({'deleted': 0})
    if b.get('all'): n = (await offdb(S.q, 'select count(*) n from ai_qa'))[0]['n']; await offdb(S.q, 'delete from ai_qa')
    else:
        ids = [int(i) for i in (b.get('ids') or [])][:1000]
        n = 0
        for i in ids: n += (await offdb(S.q, 'select count(*) n from ai_qa where rowid=?', i))[0]['n']; await offdb(S.q, 'delete from ai_qa where rowid=?', i)
    S.audit(r['u']['name'], 'ai.history.delete', n=n, scope='all' if b.get('all') else 'selected'); return J({'deleted': n})


@need('admin')
async def term_log(r):
    n = r.match_info['name']
    if not re.match(r'^[\w.-]+\.log$', n): raise ValueError('Invalid name')
    p_ = os.path.join(termdir(), n)
    if not os.path.exists(p_): raise ValueError('Not found')
    S.audit(r['u']['name'], 'term.download', file=n)
    return web.FileResponse(p_, headers={'Content-Disposition': 'attachment; filename="%s"' % n.replace('.log', '.txt'), 'Content-Type': 'text/plain; charset=utf-8'})


TAIL_MAX = {'tiny': 4, 'small': 8, 'medium': 16, 'large': 24, 'xlarge': 32}      # 크기별 동시 로그 스트림(어플라이언스 전체)
TAIL_USER, TAIL_DEV = 6, 4      # 사용자 한 명 · 장비 한 대에 동시에 열 수 있는 로그 스트림


def tail_limit(who, ip):
    """새 로그 스트림을 열 수 없으면 이유, 열 수 있으면 ''"""
    lim = TAIL_MAX.get(ff.KEY, 8); v = list(TAILS.values())
    if len(v) >= lim: return 'This size (%s) allows %d log streams at once. Stop one in Running Tasks' % (ff.L['name'], lim)
    if sum(1 for z in v if z['who'] == who) >= TAIL_USER: return 'You can have up to %d log streams open at once. Close a pane or stop one in Running Tasks' % TAIL_USER
    if ip and sum(1 for z in v if z['ip'] == ip) >= TAIL_DEV: return 'Up to %d log streams can read the same device at once. Stop one in Running Tasks' % TAIL_DEV
    return ''


@need('operator')
async def tail(r):
    """장비 로그를 흘려 본다. 카탈로그(logcat)의 로그만 열 수 있고(쉼표로 6개까지 한 흐름, 줄마다 출처 s), 화면을 떠나면 장비의 tail도 끝난다."""
    i = r.match_info['id']; f = fab()
    x0 = logcat.vc_target(f, i[5:]) if i.startswith('vcsa:') else target(r)
    keys = list(dict.fromkeys(k for k in (r.query.get('log') or '').split(',') if k))
    if not keys or len(keys) > logcat.MERGE_MAX: raise ValueError('Choose 1 to %d logs' % logcat.MERGE_MAX)
    x = await off(logcat.prepare, f, x0, bool(sett().get('vc_ssh')))
    if logcat.kind_of(x) == 'vc' and not x.get('vc_ssh'): raise ValueError('vCenter shell access is off. An administrator can turn it on in Settings')
    srcs = [logcat.source(f, x, k) for k in keys]
    if not all(s['follow'] for s in srcs if not s['cmd']): raise ValueError('This log can only be loaded, not followed')
    p = ', '.join(s['path'] or s['key'] for s in srcs)[:400]
    ws = web.WebSocketResponse(heartbeat=20); await ws.prepare(r)
    lim = tail_limit(r['u']['name'], x.get('ip') or '')      # 크기별 · 사용자별 · 장비별 동시 로그 스트림 한도(장비 SSH 세션과 hostd 부하를 막는다)
    if lim: await ws.send_json({'error': lim}); await ws.close(); return ws
    S.audit(r['u']['name'], 'log.tail', target=x['name'], log=p); L = asyncio.get_running_loop(); st = {'stop': False}; q = BQ(L, 4 << 20)
    tid = secrets.token_hex(4); T_ = tail_add(tid, st, ws, r['u']['name'], x, p)      # Running Tasks가 찾아 멈출 수 있게 등록
    def on_tag(tag): T_['tag'] = T_['tag'] or tag
    def work():
        try: logcat.stream(f, x, srcs, lambda m: q.put(m, lambda: st['stop']), st, r['u']['name'], JOBS, LOGMAX, on_tag=on_tag)
        except Exception as e: q.put({'error': str(e) or type(e).__name__})
        finally: TAILS.pop(tid, None); q.end()
    threading.Thread(target=work, daemon=True, name='tail').start(); tok = r.cookies.get('nt', '')      # 최대 1시간: 공용 풀을 쓰지 않는다
    async def rd():
        async for _ in ws: pass
        st['stop'] = True; q.q.put_nowait(None)
    t = asyncio.create_task(rd())
    try:
        while not ws.closed and S.who(tok) and not st['stop']:
            try: m = await q.get(20)
            except asyncio.TimeoutError: continue
            if m is None: break
            await ws.send_json(m)
    except (ConnectionError, RuntimeError): pass
    finally: st['stop'] = True; t.cancel(); await ws.close()
    return ws


# 장비 로그 스트림(tail) 대장: Running Tasks가 목록에 보이고, 'Stop all' · 'Stop selected'(tail:<id>)로 멈춘다.
# 값: id, st(멈춤 신호 {'stop'}), ws, who, dev(이름), ip, log(파일 · 여러 개면 목록), since, tag(장비 작업 표식). 장비 쪽 정리(JOBS.end)가 끝나면 작업 스레드가 지운다
TAILS = {}


def tail_add(tid, st, ws, who, x, log):
    T_ = TAILS[tid] = {'w': world.W.get() or '1', 'id': tid, 'st': st, 'ws': ws, 'who': who, 'dev': x.get('name', ''), 'ip': x.get('ip', ''), 'log': log, 'since': time.time(), 'tag': None}; return T_


async def tail_stop(tid, why):
    """tail 하나를 멈춘다: 장비 스레드가 1초 안에 멈추고(Ctrl+C) 장비 작업을 정리한다. 화면에는 stopped를 보낸다(다시 연결하지 않는다)"""
    T_ = TAILS.get(tid)
    if not T_: return False
    T_['st']['stop'] = True
    try: await T_['ws'].send_json({'stopped': why}); await T_['ws'].close()
    except Exception: pass
    return True


@need('operator')
async def logs_catalog(r):
    """Live Logs 카탈로그: 분류 · 설명 · 필요한 로그인 · 이 장비에 있는지(없으면 이유) · 크기 · 회전된 이전 파일. id 없이 부르면 vCenter 대상 목록"""
    f = fab(); i = r.query.get('id') or ''; on = bool(sett().get('vc_ssh'))
    if not i: return J({'vc_ssh': on, 'vcenters': [logcat.vc_target(f, k) for k in list(f.vcs.keys())], 'cats': logcat.CATS})
    x = logcat.vc_target(f, i[5:]) if i.startswith('vcsa:') else f.idx.get(i)
    if not x: raise ValueError('Object not found. Sync the inventory')
    return J(await off(logcat.catalog, f, x, on))


@need('operator')
async def logs_load(r):
    """로그의 마지막 N MB(1-25)를 한 번에 읽는다. file= 로 회전된 이전 파일(.gz 포함)도 읽는다. 장비에서는 tail -c / zcat 만 실행"""
    f = fab(); i = r.query.get('id') or ''
    x0 = logcat.vc_target(f, i[5:]) if i.startswith('vcsa:') else f.idx.get(i)
    if not x0: raise ValueError('Object not found. Sync the inventory')
    x = await off(logcat.prepare, f, x0, bool(sett().get('vc_ssh')))
    if logcat.kind_of(x) == 'vc' and not x.get('vc_ssh'): raise ValueError('vCenter shell access is off. An administrator can turn it on in Settings')
    s = logcat.source(f, x, r.query.get('log') or ''); mb = int(r.query.get('mb') or logcat.LOAD_MB_DEF); old = r.query.get('file') or None
    S.audit(r['u']['name'], 'log.load', target=x['name'], log=old or s['path'] or s['key'], mb=mb)
    return await Jbig(await off(lambda: logcat.load(f, x, s, mb, old)))      # 최대 25 MB 줄 목록: 직렬화를 루프 밖에서(P8)


@need('viewer')
async def logs(r): return J({k: [[a, b] for a, b, _ in v] for k, v in LOGS.items()})


# 상태 비교 — 작업 전후의 조회 결과를 저장해 달라진 것만 보여 준다
SKIP = {'perf', 'flow', 'err', 'ses', 'log', 'drop', 'fstat', 'pool', 'fs'}
SDIR = os.path.join(S.root, 'states'); os.makedirs(SDIR, exist_ok=True)


def spath(i):
    if not re.match(r'^[0-9a-f]{8}$', str(i)): raise ValueError('Recording not found')
    return os.path.join(SDIR, i + '.json')


@need('viewer')
async def st_list(r):
    def go():      # 상태 파일(최대 50개, 각 수 MB)을 이벤트 루프 밖에서 읽는다
        o = []
        for n in os.listdir(SDIR):
            try: d = json.load(open(os.path.join(SDIR, n))); o.append(dict({k: d[k] for k in ('id', 'name', 't', 'who', 'n')}, devs=d.get('devs') or sorted({k.split(' › ')[0] for k in d['data']}), ids=d.get('ids') or [], kinds=d.get('kinds') or [], cfg=len((d.get('cfg') or {}).get('objs') or {}) if 'cfg' in d else None, rd=d.get('rd')))
            except (OSError, ValueError, KeyError): pass
        return sorted([z for z in o if wrec(z)], key=lambda z: -z['t'])
    return J(await offdb(go))


# 저장 · 비교 진행(작업 번호 → 장비별 상태). 화면이 1초마다 읽는다. 가짜 진행률 없이 실제로 읽은 보기 수 · 비교한 장비 수만 담는다
SPROG = {}


def sprog(job, u, **kw):
    if not job: return None
    j = SPROG.get(job)
    if j is None:
        for k in [k for k, v in SPROG.items() if v['t0'] < time.time() - 900]: SPROG.pop(k, None)      # 15분 지난 작업은 버린다
        j = SPROG[job] = {'u': u, 't0': time.time(), 'phase': 'start', 'devs': [], 'err': ''}
    j.update(kw); j['t'] = time.time(); return j


@need('viewer')
async def st_prog(r):
    j = SPROG.get(r.query.get('job', ''))
    if not j or j['u'] != r['u']['name']: return J({'phase': 'unknown', 'devs': []})
    return J({k: v for k, v in j.items() if k != 'u'})


@need('operator')
async def st_new(r):
    b = await r.json(); f = await ready(); u = r['u']['name']; job = re.sub(r'[^0-9a-z]', '', str(b.get('job') or ''))[:24]
    if b.get('delete'):
        p_ = spath(b['delete'])
        try: d_ = json.load(open(p_))
        except FileNotFoundError: d_ = None
        except (OSError, ValueError): d_ = {}
        if d_ is not None and not wrec(d_): S.audit(u, 'state.delete', id=b['delete']); return J({'ok': 1})      # 다른 세계의 저장 상태는 없는 ID 와 같은 응답(지우지 않는다 — 없는 ID 도 {'ok': 1})
        os.path.exists(p_) and os.unlink(p_); S.audit(u, 'state.delete', id=b['delete']); return J({'ok': 1})
    if len(os.listdir(SDIR)) >= 50: raise ValueError('Up to 50 states can be kept. Delete old ones')
    room(512 << 20)      # 상태 하나가 수십 MB가 될 수 있다. 공간이 없으면 장비를 읽기 전에 멈춘다
    xs = [f.idx[i] for i in (b.get('ids') or []) if i in f.idx and f.idx[i]['kind'] in ('edge', 'host')][:40]
    if not xs: raise ValueError('Select an Edge or host')
    def views(x):
        o = []
        for y in [x] + [c for c in x.get('children', []) if c['kind'] in ('sr', 'lb')]:
            for k, t, fn in inspect_.VIEWS.get(y['kind'], []):
                if not cmpstate.wanted(y['kind'], k) or y['kind'] == 'sr' and k == 'bgp' and y.get('rtype') != 'T0' or x['kind'] == 'host' and x.get('via') != 'ssh': continue
                o.append((y, k, t, fn))
        return o
    plan = [(x, views(x)) for x in xs]; gwn = sorted({cmpcfg.gw_of(y['name']) for x in xs for y in x.get('children', []) if y['kind'] == 'sr'})
    hs = [{'name': x['name'], 'node': x['node']} for x in xs if x['kind'] == 'host' and x.get('node')]      # 호스트 쪽 NSX 구성(호스트 스위치 · 업링크 프로필 · TEP · VM 어댑터)
    P = sprog(job, u, phase='read', devs=[{'id': x['id'], 'name': x['name'], 'kind': x['kind'], 'etype': x.get('etype', ''), 'st': 'wait', 'n': 0, 'of': len(v), 'bad': 0} for x, v in plan] + ([{'id': 'cfg', 'name': 'NSX Manager', 'kind': 'mgr', 'st': 'wait', 'n': 0, 'of': 6 if hs else 5, 'bad': 0}] if gwn or hs else []))
    def one(i):
        x, V = plan[i]; o = {}; D = P['devs'][i] if P else {}; D['st'] = 'run'
        for y, k, t, fn in V:
            try: d = fn(f.of(y), y)
            except Exception as e: d = {'cols': ['Error'], 'rows': [[str(e)]]}; D['bad'] = D.get('bad', 0) + 1; D.setdefault('why', str(e)[:200])      # 첫 이유를 장비 줄에(QA SCN-06)
            o['%s › %s%s' % (x['name'], '' if y is x else y['name'] + ' › ', t)] = {'kind': y['kind'], 'k': k, 'raw': d['raw'].splitlines()} if 'raw' in d else dict({'kind': y['kind'], 'k': k, 'cols': d['cols'], 'rows': [[c.get('v') if isinstance(c, dict) else c for c in w] for w in d['rows']]}, **cmpstate.flag(d))      # QA FO-13
            D['n'] = D.get('n', 0) + 1
        D['st'] = 'fail' if V and D.get('bad') == len(V) else 'part' if D.get('bad') else 'ok'
        return o
    def cfg():      # 선택한 Edge에 있는 게이트웨이의 NSX Policy 설정(조회만)
        D = P['devs'][-1] if P else {}; D['st'] = 'run'
        def step(_, n): D['n'] = n
        try: nsx = f.of(xs[0]).nsx; c = cmpcfg.read(nsx, gwn, step, hs); c['mgr'] = nsx.host
        except Exception as e: c = {'gws': [], 'objs': {}, 'err': [str(e)[:200]]}
        D['st'] = 'fail' if c['err'] and not c['objs'] else 'part' if c['err'] else 'ok'; D['bad'] = len(c['err']); D['n'] = D.get('of', 5)
        if c['err']: D['why'] = c['err'][0][:200]
        return c
    def go():
        a = {}
        import concurrent.futures as cf
        with cf.ThreadPoolExecutor(4) as p:      # 한 번에 4대씩
            fc = p.submit(cfg) if gwn or hs else None
            for o in p.map(one, range(len(plan))): a.update(o)
            c = fc.result() if fc else None
        rd = st_read(plan, P, a, c)
        if not rd['ok']: raise ValueError('Nothing could be read from the selected devices, so the state was not saved: it cannot be used for a comparison. %s' % (rd['text'] or 'There was nothing to read on the selected devices (ESX hosts are read over root SSH).'))      # QA SCN-06: 모두 실패한 상태를 성공으로 저장하지 않는다
        P and P.update(phase='write')
        i = secrets.token_hex(4); d = {'id': i, 'name': str(b.get('name') or '')[:80] or time.strftime('%m-%d %H:%M'), 't': time.time(), 'who': u, 'n': len(a), 'devs': [x['name'] for x in xs], 'ids': [x['id'] for x in xs], 'kinds': [x['kind'] for x in xs], 'data': a}
        if c is not None: d['cfg'] = c
        if rd['fail']: d['rd'] = {k: rd[k] for k in ('n', 'bad', 'fail')}      # 일부를 읽지 못한 상태: 목록 · 비교 화면이 경고로 보인다
        room(256 << 20)
        try:      # .tmp에 쓰고 끝나면 바꾼다: 쓰다가 공간이 모자라 잘린 파일이 목록에서 조용히 빠지지 않게
            with open(spath(i) + '.tmp', 'w') as h: json.dump(d, h, ensure_ascii=False)
            os.replace(spath(i) + '.tmp', spath(i))
        except OSError as e:
            try: os.unlink(spath(i) + '.tmp')
            except OSError: pass
            S.disk_error(e); raise ValueError('The state was read but could not be saved: %s' % (e.strerror or e))
        return i, rd
    try: i, rd = await off(go)
    except Exception as e:
        P and P.update(phase='error', err=str(e)[:600]); raise
    pt = {k: rd[k] for k in ('n', 'bad', 'fail')} if rd['fail'] else None
    P and P.update(phase='done', id=i, part=pt); S.audit(u, 'state.save', name=b.get('name', ''), targets=[x['name'] for x in xs], unread=len(rd['fail'])); return J({'id': i, 'part': pt})


def st_read(plan, P, a, c):
    """저장하려는 상태를 얼마나 읽었는지(QA SCN-06). n: 읽으려 한 보기 수(NSX 구성 포함), bad: 읽지 못한 수, fail: 장비별 이유,
    ok: 하나라도 읽었는가(장비 보기 하나 또는 NSX 구성 개체 하나). 모두 실패면 저장하지 않는다"""
    devs = (P or {}).get('devs') or []; fail = []
    n = sum(len(v) for _, v in plan); bad = sum(1 for v in a.values() if isinstance(v, dict) and (v.get('cols') or [''])[0] == 'Error')
    for (x, V), D in zip(plan, devs):
        if D.get('bad'): fail.append({'dev': x['name'], 'n': D['bad'], 'of': len(V), 'why': D.get('why', '')})
    if not devs:      # 진행 표시 없이 부른 경우: 저장본에서 이유를 찾는다
        for (x, V) in plan:
            E = [v['rows'][0][0] for k, v in a.items() if k.startswith(x['name'] + ' › ') and isinstance(v, dict) and (v.get('cols') or [''])[0] == 'Error']
            if E: fail.append({'dev': x['name'], 'n': len(E), 'of': len(V), 'why': str(E[0])[:200]})
    cok = bool(c and c.get('objs'))
    if c is not None:
        n += 1; bad += 0 if cok else 1 if c.get('err') else 0
        if c.get('err'): fail.append({'dev': 'NSX configuration', 'n': len(c['err']), 'of': 0, 'why': c['err'][0][:200]})
    ok = sum(len(v) for _, v in plan) > sum(1 for v in a.values() if isinstance(v, dict) and (v.get('cols') or [''])[0] == 'Error') or cok
    return {'n': n, 'bad': bad, 'fail': fail, 'ok': ok, 'text': ' '.join('%s: %s.' % (z['dev'], z['why'] or 'could not be read') for z in fail[:6])}


@need('viewer')
async def st_get(r):
    try: d = await off(lambda: json.load(open(spath(r.match_info['id']))))
    except FileNotFoundError: return J({'error': 'Saved state not found. It may have been deleted'}, 404)
    if not wrec(d): return J({'error': 'Saved state not found'}, 404)      # 다른 세계의 기록도 없는 것과 같게
    return J({'name': d['name'], 't': d['t'], 'devs': d.get('devs', []), 'items': [[k, (v[:300] if isinstance(v, list) else v['raw'][:300] if 'raw' in v else [' | '.join(map(str, v['cols']))] + [' | '.join(map(str, w)) for w in v['rows'][:300]])] for k, v in sorted(d['data'].items())]})


def st_side(x):
    """비교 결과의 앞 · 뒤 상태 요약(QA SCN-07): 이름 · 시각, 저장할 때 읽지 못한 것(rd), NSX 구성 상태(cs: ok · err · none, ce: 이유).
    none 은 구성 스냅숏이 없는 것 — 이전 판이 저장했거나 고른 장비에 게이트웨이 · 호스트 구성이 없었다"""
    c = x.get('cfg'); cs = 'none' if c is None else 'err' if c.get('err') and not c.get('objs') else 'ok'
    return {'name': x['name'], 't': x['t'], 'rd': x.get('rd'), 'cs': cs, 'ce': '; '.join((c or {}).get('err') or [])[:300] if cs == 'err' else ''}


AUDC = {}      # (앞 상태, 뒤 상태) → 감사 로그로 찾은 기록(10분): 여러 구간 비교 · 다시 비교할 때 NSX에 같은 조회를 반복하지 않게


@need('viewer')
async def st_diff(r):
    job = re.sub(r'[^0-9a-z]', '', r.query.get('job', ''))[:24]; P = sprog(job, r['u']['name'], phase='load', devs=[])
    def go():
        a, b = (json.load(open(spath(r.query[k]))) for k in ('a', 'b'))
        if not (wrec(a) and wrec(b)): raise ValueError('Saved state not found')      # QA A-12
        if a['t'] > b['t']: a, b = b, a
        if P:      # 비교할 장비 목록(두 상태의 합집합)을 먼저 알리고, 장비 하나를 비교할 때마다 끝으로 바꾼다
            nm = list(dict.fromkeys((a.get('devs') or []) + (b.get('devs') or []))); kd = dict(zip(b.get('devs') or [], b.get('kinds') or [])); kd.update({k: v for k, v in zip(a.get('devs') or [], a.get('kinds') or []) if k not in kd})
            P.update(phase='compare', devs=[{'id': n, 'name': n, 'kind': kd.get(n) or '', 'st': 'wait', 'n': 0} for n in nm] + ([{'id': 'cfg', 'name': 'NSX Manager', 'kind': 'mgr', 'st': 'wait', 'n': 0}] if 'cfg' in a or 'cfg' in b else []))
        def prog(dev, n):
            for z in (P or {}).get('devs', []):
                if z['name'] == dev: z['st'] = 'ok'; z['n'] = n
            for z in (P or {}).get('devs', []):
                if z['st'] == 'wait' and z['id'] != 'cfg': z['st'] = 'run'; break
        if P and P['devs']: P['devs'][0]['st'] = 'run'
        d = cmpstate.diff(a['data'], b['data'], a['t'], b['t'], prog if P else None)
        for z in (P or {}).get('devs', []):
            if z['st'] != 'ok' and z['id'] != 'cfg': z['st'] = 'ok'
        cd = next((z for z in (P or {}).get('devs', []) if z['id'] == 'cfg'), None)
        if cd: cd['st'] = 'run'
        d = cmpcfg.annotate(d, a, b)
        if cd: cd.update(st='ok', n=len(d['cfg']))
        if [z for z in d['cfg'] if z['type'] not in cmpcfg.NO_AUD]:      # 누가 · 어디서 · 무엇을: NSX 감사 로그(조회만). 못 읽으면 개체의 마지막 수정 기록을 그대로 쓴다
            ad = {'id': 'aud', 'name': 'NSX audit log', 'kind': 'mgr', 'st': 'run', 'n': 0}
            if P: P['devs'].append(ad)
            k = (a.get('id'), b.get('id'))
            hit = AUDC.get(k)
            if hit and time.time() - hit[0] < (120 if hit[2].get('err') else 600):      # 실패도 2분 기억: 감사 로그 수집이 느린 NSX(읽기 시간 초과)에 비교할 때마다 다시 기다리지 않게
                for z, q in zip(d['cfg'], hit[1]): q and z.update(aud=q, who=q['who'], when=q['at'])
                d['aud'] = hit[2]
            else:
                try:
                    mg = (b.get('cfg') or a.get('cfg') or {}).get('mgr'); fs = list(getattr(FAB, 'fabs', None) or ([FAB] if FAB else []))
                    fb = next((x for x in fs if getattr(x, 'nsx', None) and x.nsx.host == mg), fs[0] if fs else None)
                    d['aud'] = cmpcfg.audit(fb.nsx, d['cfg'], a['t'], b['t']) if fb else {'n': 0, 'err': 'NSX is not registered', 'sec': 0}
                except Exception as e: d['aud'] = {'n': 0, 'err': str(e)[:160], 'sec': 0}
                AUDC[k] = (time.time(), [z.get('aud') for z in d['cfg']], d['aud'])
            ad.update(st='fail' if d['aud']['err'] else 'ok', n=sum(1 for z in d['cfg'] if z.get('aud')))
        return dict(d, a=st_side(a), b=st_side(b))
    try: d = await off(go)
    except FileNotFoundError:
        P and P.update(phase='error', err='Saved state not found'); raise ValueError('Saved state not found. It may have been deleted')
    except Exception as e:
        P and P.update(phase='error', err=str(e)[:300]); raise
    P and P.update(phase='done'); return J(d)


@need('viewer')
async def policy(r):
    """세그먼트, 게이트웨이, 가상 서버, Pool, NAT 목록 — NSX 구성 기준. 검색어(q) · 시작(offset) · 상한(limit).
    여러 NSX 면 인스턴스마다 그 NSX 의 구성으로 만들고 행 끝에 NSX 이름(multi). 기본 · 최대 행 수는 invlist.PDEF · PMAX"""
    f, k, q = await ready(), r.match_info['k'], r.query
    return J(await off(invlist.policy, f, k, q.get('q', ''), q.get('offset', 0), q.get('limit', invlist.PDEF)))


@need('viewer')
async def conn(r): return J(dict(STAT, who=r['u']['name'], act=act_count(), exp=exp_todo(r['u']['name']), open=FAB.opened() if FAB else 0, live=len(LIVE) + len(core_live()), cap=len(C.run), col=len(COL.run), alert=len(ALR.active()), sync=SY['run'], rec=len(REC.on), full=REC.full, disk=S.disk_state(), t=(FAB.tree_ or {}).get('t') if FAB else None))


def prune_all():
    st = sett(); n = {'captures': C.prune(), 'collections': COL.prune(), 'recordings': REC.prune(st['rec_days'])}
    t = time.time() - 86400 * st['audit_days']; n['audit'] = S.purge('audit', 't<?', t)      # 5,000행씩(P3)
    try: EXP.sweep()
    except Exception: pass
    try:
        tq = os.path.join(EXP.dir, 'tmp')
        for f in os.listdir(tq) if os.path.isdir(tq) else []:
            if os.path.getmtime(os.path.join(tq, f)) < time.time() - 3600: os.unlink(os.path.join(tq, f))
    except OSError: pass
    try: S.purge('aevent', 't<?', t)
    except Exception: pass
    try: n['ha_observed'] = edgesr.prune(S, st['audit_days'])      # Edge › Gateways · HA 관측 기록도 감사 로그 보관 기간을 따른다
    except Exception: pass
    try: n['ai_qa'] = AIA.prune(st['audit_days'])      # AI 질문 · 답 전문도 감사 로그 보관 기간을 따른다
    except Exception: pass
    try:
        for f in os.listdir(termdir()):
            if os.path.getmtime(os.path.join(termdir(), f)) < t: os.unlink(os.path.join(termdir(), f))
    except OSError: pass
    n['sessions'] = S.sessions.purge()      # 만료된 로그인 세션(메모리 · DB)
    if any(n.values()): S.audit('system', 'data.prune', **n)
    return n


COL_MINFREE = 512 << 20      # 기간 수집이 쓰는 동안 남아 있어야 할 여유 공간


def disk_watch():
    """reaper가 5초마다: 디스크가 거의 가득 차면 도는 기간 수집을 'disk full' 이유와 함께 멈춘다(로그인 · 화면이 쓸 공간을 남긴다)"""
    if not COL.run: return 0
    fr = S.free()
    if fr >= COL_MINFREE: return 0
    n = 0
    for i, d in list(COL.run.items()):
        if d.get('_stop') and not d['_stop'].is_set():
            d['note'] = 'Stopped: disk full (%d MB free, %d MB needed). Delete old data in Administration › Storage & Retention' % (fr >> 20, COL_MINFREE >> 20); COL.stop(i, skip=1); n += 1
            S.audit('system', 'collect.stop', id=i, why='disk full', free_mb=fr >> 20)
    return n


def dsize(p): return sum(os.path.getsize(os.path.join(a, f)) for a, _, fs in os.walk(p) for f in fs if os.path.exists(os.path.join(a, f)))


def orphans():
    """DB에는 있는데 파일 · 폴더가 없는 항목(지운 폴더, 디스크 오류, 손으로 지운 파일). 돌고 있는 작업은 빼고 본다"""
    o = {}
    o['cap'] = [x['id'] for x in S.q('select id from cap') if x['id'] not in C.run and not os.path.isdir(os.path.join(C.dir, x['id']))]
    o['rec'] = [x['id'] for x in S.q('select id from rec') if not os.path.exists(REC.path(x['id']))]
    o['coll'] = [x['id'] for x in S.q("select id from coll where state!='running'") if not os.path.isdir(os.path.join(COL.dir, x['id']))]
    o['bundle'] = [x['id'] for x in S.q("select id, fname from bundle where state='done'") if not os.path.isfile(os.path.join(BUN.dir, x['id'], x['fname'] or ''))]
    o['files'] = [x['id'] for x in S.q('select id, name from file') if not os.path.isfile(os.path.join(FIL.dir, x['id'], x['name']))]
    return o


def db_parts():
    """app.db(+ wal · shm) 크기와 그중 감사 로그 표 · 색인이 차지하는 크기(dbstat이 있으면). 없으면 감사 로그 몫은 None"""
    tot = SB.db_size(S.path); aud = None
    try: aud = S.q("select coalesce(sum(pgsize),0) b from dbstat where name in (select name from sqlite_master where tbl_name='audit')")[0]['b']
    except Exception: pass
    return tot, aud


@need('admin')
async def data_get(r):
    def go():
        st = sett(); b = BUD.get(fresh=True); q = lambda s: S.q(s)[0]; orp = orphans(); dbt, aud = db_parts()      # 작업 스레드에서 새로 잰다(화면이 지금 크기를 보이게)
        o = q('select count(*) n, min(t) o from coll')
        c, e, a = q('select count(*) n, min(t) o from cap'), q('select count(*) n, min(t0) o from rec'), q('select count(*) n, min(t) o from audit')
        fl = q('select count(*) n, min(t) o from file'); bn = q("select count(*) n, min(t) o from bundle where state not in ('queued','running')")
        sf = [os.path.join(SDIR, x) for x in os.listdir(SDIR) if x.endswith('.json')]
        cat = lambda k, n, old, **kw: dict({'k': k, 'n': n, 'old': old, 'bytes': b['cats'][k]['used'], 'orphans': len(orp[k])}, **{z: b['cats'][k][z] for z in ('quota', 'limit', 'share', 'src', 'room', 'keep', 'off')}, **kw)
        rows = [cat('cap', c['n'], c['o'], days=st['keep_days'], max=st['keep']),
                cat('rec', e['n'], e['o'], days=st['rec_days']),
                cat('coll', o['n'], o['o'], each=1),
                cat('bundle', bn['n'], bn['o'], days=st['bundle_days']),
                cat('files', fl['n'], fl['o']),
                {'k': 'state', 'n': len(sf), 'bytes': sum(map(os.path.getsize, sf)), 'old': min(map(os.path.getmtime, sf)) if sf else None, 'max': 50, 'fixed': 1},
                {'k': 'db', 'n': None, 'bytes': dbt, 'old': None, 'fixed': 1},
                {'k': 'audit', 'n': a['n'], 'bytes': aud, 'old': a['o'], 'days': st['audit_days'], 'indb': 1}]
        return dict({k: v for k, v in b.items() if k != 'cats'}, rows=rows, free=b['free'], total=b['total'])
    return J(await off(go))


@need('admin')
async def data_post(r):
    b = await r.json(); k = b.get('kind'); d = max(0, int(b.get('days') or 0)); t = time.time() - 86400 * d; u = r['u']['name']
    def orph():
        """파일이 없는 항목의 DB 행만 지운다(파일이 있는 항목은 건드리지 않는다)"""
        ids = orphans().get(k)
        if ids is None: raise ValueError('Unknown data type')
        tb = {'cap': 'cap', 'rec': 'rec', 'coll': 'coll', 'bundle': 'bundle', 'files': 'file'}[k]
        for i in ids: S.q('delete from %s where id=?' % tb, i)
        if k == 'rec': REC.used(True)
        return len(ids)
    def go():
        if b.get('orphans'): return orph()
        if k == 'cap': return C.delete([x['id'] for x in S.q('select id from cap where t<?', t)], u)
        if k == 'rec': i = [x['id'] for x in S.q('select id from rec where t1<?', t)]; REC.delete(i); REC.full = REC.used() > REC.quota(); return len(i)
        if k == 'state':
            n = 0
            for x in os.listdir(SDIR):
                p = os.path.join(SDIR, x)
                if x.endswith('.json') and os.path.getmtime(p) < t: os.unlink(p); n += 1
            return n
        if k == 'coll': i = [x['id'] for x in S.q("select id from coll where t<? and state!='running'", t)]; COL.delete(i); return len(i)
        if k == 'bundle': i = [x['id'] for x in S.q("select id from bundle where t<? and state not in ('queued','running')", t)]; [BUN.delete(z, u, True) for z in i]; return len(i)
        if k == 'files':
            n = 0
            for z in [x['id'] for x in S.q('select id from file where t<?', t)]:
                try: FIL.delete(z, u, True); n += 1
                except ValueError: S.q('delete from file where id=?', z); n += 1      # 파일이 이미 없는 항목
            return n
        if k == 'audit':
            if d < 30: raise ValueError('Audit log entries from the last 30 days cannot be deleted')
            return S.purge('audit', 't<?', t)
        raise ValueError('Unknown data type')
    n = await off(go); BUD.drop(); S.audit(u, 'data.delete', kind=k, older_than_days=d, count=n, **({'orphans': 1} if b.get('orphans') else {})); return J({'deleted': n})


LDAP_RECHECK_MIN = max(1, int(os.environ.get('NT_LDAP_RECHECK_MIN') or 15))      # E4-07: 디렉터리 계정 세션을 다시 확인하는 간격(분)


async def ldap_recheck():
    """E4-07: 로그인 중인 디렉터리(LDAP · AD) 계정을 서비스 계정으로 다시 조회한다. 계정이 지워졌거나(AD) 비활성화됐거나
    연결한 그룹에서 빠졌거나 역할이 바뀌었으면 그 계정의 세션을 모두 끝내고 감사 기록 session.revoked 를 남긴다.
    디렉터리에 닿지 못하면 세션은 그대로 두고(장애 때 모두 로그아웃되지 않게) 감사 기록만 남긴다. 결과 {이름: 이유}"""
    if not LDIR.enabled(): return {}
    cur = {}
    for s_ in list(S.sessions.values()):
        if s_.get('ext') and s_.get('exp', 0) > time.time(): cur.setdefault(s_['name'], set()).add(s_.get('role'))
    out = {}
    for nm, roles in cur.items():
        try: role = await offx(LDIR.recheck, nm)
        except extauth.Deny as e: why = e.why
        except extauth.Unavailable as e: S.audit('system', 'session.recheck.fail', account=nm, error=str(e)[:200]); out[nm] = 'unavailable'; continue
        except Exception as e: S.audit('system', 'session.recheck.fail', account=nm, error=str(e)[:200]); out[nm] = 'error'; continue
        else:
            if roles <= {role}: continue
            why = 'role'
        S.kick(nm); S.audit(nm, 'session.revoked', src='ldap', why=why); out[nm] = why
    return out


async def reaper(app):
    n = 0
    while True:
        await asyncio.sleep(5); n += 1
        try:
            if n % 60 == 1: await offdb(prune_all)      # 5분마다 보관 기한이 지난 데이터를 지운다
            if n % 12 == 6: pkt.sweep()      # 1분마다: 10분 넘게 쓰지 않은 Packet Analyzer 결과 캐시를 비운다
            hwatch(); await offdb(disk_watch)      # 아무도 보지 않는 Health Check, 디스크가 가득 차 가는 동안의 기간 수집
            if n % 720 == 2: await off(cert_daily)      # 1시간마다 확인, 하루 한 번만 보낸다
            await offdb(REC.sweep)
            if FAB and not SY['run']: await off(FAB.reap, sett()['idle_s'])
            if n % 6 == 4: await auto_sync()      # 30초마다: 자동 인벤토리 동기화 차례인지
            if n % (LDAP_RECHECK_MIN * 12) == 9: await ldap_recheck()      # E4-07
            if n % 12 == 7 and FAB: await off(auto_clean)      # 1분마다: 연결이 끊겼다 돌아온 장비의 남은 작업 · span을 사용자가 누르기 전에 정리
        except Exception: pass


SPAN_RETRY = {}
TF_RETRY = {}      # N-6: 지우지 못한 Traceflow ID → {n: 실패 횟수, next: 다음 시도 시각, err: 이유, mgr, t, stop: 멈춤}
TF_BACKOFF, TF_BACKOFF_MAX, TF_GIVEUP = 60, 3600, 8      # 1분 → 2 → 4 … 최대 1시간, 8번 실패하면 자동 재시도를 멈추고 Running Tasks에 알린다(간격 합계 1+2+4+8+16+32+60 = 123분, 약 2시간). 멈추기 전 실패도 Running Tasks에 보인다


def tf_done(tid, g):
    diag.TF_LEFT.pop(tid, None); TF_RETRY.pop(tid, None); tf_rec(tid, g, 0)


def tf_stuck():
    """Running Tasks '남은 것'에 보일 행: 지우지 못한 Traceflow(정리 실패 · 이유 · 할 일). 멈춘 것뿐 아니라 다시 시도 중인 것(멈추기 전 7번)도 보인다"""
    now = time.time()
    return [{'tag': '', 'dev': 'NSX Manager', 'name': z['mgr'], 'kind': 'nsx', 'kind_label': 'NSX API', 'what': 'Traceflow object %s' % tid, 't': z['t'], 'who': '', 'expires': None, 'expired': True, 'running': False,
             'note': 'Cleanup failed %d times: %s. Delete the Traceflow on the NSX Manager, or select Verify clean state to try again' % (z['n'], z['err']) if z.get('stop') else
                     'Cleanup failed %d times: %s. Lynceus tries again in %d min (automatic retries stop after %d failures)' % (z['n'], z['err'], max(1, round((z['next'] - now) / 60)), TF_GIVEUP)}
            for tid, z in list(TF_RETRY.items()) if z.get('n')]


def auto_clean():
    """대장에 남은 장비 작업(이 실행이 돌리지 않는 것)과 남은 Edge span 세션을 정리한다. 장비마다 한 번만 접속하고,
    실패한 장비는 5분, 로그인이 거부된 장비는 사용자가 Verify clean state를 누를 때까지 다시 시도하지 않는다(ESX root 잠금 방지)"""
    if JOBS.orphans(): JOBS.sweep(auto=True)
    now = time.time()
    for tid, g in list(diag.TF_LEFT.items()):      # 연결이 끊겨 지우지 못한 Traceflow 객체(이 어플라이언스가 만든 것만)
        z = TF_RETRY.get(tid) or {}
        if tid in diag.TF_LIVE or z.get('stop') or z.get('next', 0) > now: continue      # N-6: 실패한 ID는 1 · 2 · 4 … 분 간격(최대 1시간), TF_GIVEUP번 넘으면 멈춘다
        try: g.nsx.req('DELETE', '/policy/api/v1/infra/traceflows/' + tid); tf_done(tid, g)
        except Exception as e:
            if ' 404 ' in str(e): tf_done(tid, g); continue
            n = z.get('n', 0) + 1; why = (str(e) or type(e).__name__)[:300]
            TF_RETRY[tid] = {'n': n, 'next': now + min(TF_BACKOFF * 2 ** (n - 1), TF_BACKOFF_MAX), 'err': why, 'mgr': g.nsx.b, 't': now, 'stop': n >= TF_GIVEUP}
            if n >= TF_GIVEUP: S.audit('system', 'cleanup', dev='NSX Manager', job='Traceflow %s' % tid, error='Stopped after %d failed deletes: %s' % (n, why))
    if C.run: return      # 캡처 중에는 span을 건드리지 않는다
    for z in S.q('select * from span'):
        if SPAN_RETRY.get(z['edge'], 0) > now: continue
        try: C._close(z['edge'], z['sid'], z['lif']); SPAN_RETRY.pop(z['edge'], None)
        except Exception as e:
            e_ = str(e).lower(); SPAN_RETRY[z['edge']] = float('inf') if any(w in e_ for w in ('authentication', 'rejected', 'password', 'login required', 'locked')) else now + 300


CFILE = os.path.join(S.root, 'cache.json')


CMEM, CLK = {}, threading.Lock()      # cache.json을 읽은 것(파일 수정 시각이 같으면 다시 읽지 않는다)


def cached(k, v=None):
    """자동 완성과 예시는 마지막 결과를 쓴다. 화면을 여는 것만으로 NSX를 조회하지 않는다.
    이벤트 루프 밖(offdb · off)에서 부른다: 40k VM이면 수 MB다. 디스크가 부족하면 파일에 쓰지 않고(이전 파일 유지) 결과만 돌려준다"""
    with CLK:
        try: mt = os.path.getmtime(CFILE)
        except OSError: mt = None
        if CMEM.get('mt') != mt or mt is None:
            try: d = json.load(open(CFILE))
            except (OSError, ValueError): d = {}
            CMEM.update(mt=mt, d=d)
        d = CMEM['d']
        if d.get('m') != (FAB.c['manager'] if FAB else ''): d = {'m': FAB.c['manager'] if FAB else ''}
        k = k if world.W.get() is None else '%s@w%s' % (k, world.W.get())      # QA A-2: 자동 완성 IP · 예시를 세계마다 따로(다른 세계 VM IP 가 나오지 않게)
        if v is None: return d.get(k)
        d = dict(d); d[k] = v
        try:
            S.room(256 << 20)
            with open(CFILE + '.tmp', 'w') as h: h.write(json.dumps(d, ensure_ascii=False))
            os.replace(CFILE + '.tmp', CFILE); CMEM.update(mt=os.path.getmtime(CFILE), d=d)
        except (OSError, ValueError) as e:
            try: os.unlink(CFILE + '.tmp')
            except OSError: pass
            if isinstance(e, OSError): S.disk_error(e)
        return v


@need('viewer')
async def loadhost(r):
    x = target(r)
    if x.get('lazy'): await off(fab().load_host, x)
    return J(x)




@need('operator')
async def edgecli(r):
    """Edge NSX CLI 조회 명령. get으로 시작하는 한 줄만 허용한다."""
    b = await r.json(); x = (await ready()).idx.get(b.get('id'))
    if not x or x['kind'] != 'edge': raise ValueError('Select an Edge')
    c = cmdlib.nsx_get(b.get('cmd', ''))
    S.audit(r['u']['name'], 'edge.cli', edge=x['name'], cmd=c); t = time.time(); o = await off(lambda: fab().cli(x['ip'], c, timeout=60)); return J({'out': o[-2000000:], 'cost': round(time.time() - t, 2), 'via': 'central' if fab().via.get(x['ip']) else 'direct'})


@need('viewer')
async def watch_post(r):
    """고른 객체의 현재 값만 읽는다. 전체를 읽는 경로는 없다."""
    b = await r.json(); return J(await off((await ready()).watch_read, watch, [str(i) for i in b.get('ids') or []]))


@need('viewer')
async def logical(r): return J(await off((await ready()).logical, watch))


FOCUS_SETS, FOCUS_MAX = 20, watch.MAX


@need('viewer')
async def focus_get(r): return J(dict(S.get('focus:' + r['u']['name']) or wsplit_focus(r['u']['name']) or {'sets': [{'name': 'Default', 'o': []}], 'cur': 0}, max=FOCUS_MAX))


def wsplit_focus(name):
    """세계 전환 전에 저장한 즐겨찾기(모든 NSX 가 섞인 목록)를 이 세계 것만 골라 처음 한 번 보여 준다(개체 ID 앞 인스턴스 표시로 나눈다)"""
    k = world.W.get()
    if k is None: return None
    tok = world.W.set(None)
    try: old = S.get('focus:' + name)
    finally: world.W.reset(tok)
    if not old: return None
    mine = lambda o: world.of_ids([o.get('id') if isinstance(o, dict) else o]) == k
    return dict(old, sets=[dict(z, o=[o for o in z.get('o') or [] if mine(o)]) for z in old.get('sets') or []])


@need('viewer')
async def livecust(r):
    """실시간 탭 보기 설정(사용자마다): 카드 숨김 · 순서 · 크기 · 숨긴 선 · 값 없는 카드 접기. 범위는 개체 하나(o) 또는 같은 종류 전체(k).
    보기만 바꾼다 — 읽기 · 기록 · 알림 · Boards는 그대로"""
    key = 'livecust:' + r['u']['name']
    if r.method == 'GET': return J(S.get(key) or {'o': {}, 'k': {}})
    b = await r.json(); d = S.get(key) or {'o': {}, 'k': {}}
    sc, nm = b.get('scope'), str(b.get('id') or '')[:300]
    if sc not in ('o', 'k') or not nm: raise ValueError('Check the scope')
    v = b.get('v')
    def clean(v):
        if not isinstance(v, dict): return None
        L = lambda a, n=400: [str(z)[:200] for z in a][:n] if isinstance(a, list) else []
        def sz(z):      # 카드 크기(배치): w = 칸 수(0 = 한 줄 전체, 1~6), h = 차트 높이 px(0 = 기본, 120~900)
            if not isinstance(z, dict): return None
            w, h = z.get('w'), z.get('h'); o = {}
            if isinstance(w, int) and not isinstance(w, bool) and 0 <= w <= 6 and w != 1: o['w'] = w
            if isinstance(h, (int, float)) and not isinstance(h, bool) and 120 <= h <= 900: o['h'] = int(h)
            return o or None
        size = {str(k)[:200]: sz(z) for k, z in list((v.get('size') or {}).items())[:400]} if isinstance(v.get('size'), dict) else {}
        return {'hide': L(v.get('hide')), 'order': L(v.get('order')), 'ser': {str(k)[:200]: L(z, 200) for k, z in list((v.get('ser') or {}).items())[:400] if isinstance(z, list)}, 'zero': v.get('zero') is not False,
                'size': {k: z for k, z in size.items() if z}}
    if v is None: d[sc].pop(nm, None)      # 기본값으로
    else:
        if sc == 'o' and nm not in d['o'] and len(d['o']) >= 500: d['o'].pop(next(iter(d['o'])))      # 개체별 설정은 500개까지(오래된 것부터 지움)
        d[sc][nm] = clean(v)
        if sc == 'k': [d['o'].pop(z) for z in b.get('drop') or [] if z in d['o']]      # 종류 전체로 저장하면 그 개체의 개별 설정은 지운다
    await offdb(S.put, key, d); return J({'ok': 1})


@need('viewer')
async def focus_put(r):
    b = await r.json(); L = b.get('sets') or []
    if not 1 <= len(L) <= FOCUS_SETS: raise ValueError('Up to %d focus lists can be kept' % FOCUS_SETS)
    o = []
    for s in L:
        x = {z['id']: {'id': str(z['id'])[:300], 'n': str(z.get('n', ''))[:200], 'k': str(z.get('k', ''))[:12]} for z in s.get('o', [])}
        if len(x) > FOCUS_MAX: raise ValueError('A focus list can hold up to %d objects' % FOCUS_MAX)
        o.append({'name': str(s.get('name') or 'Default')[:60], 'o': list(x.values())})
    d = {'sets': o, 'cur': min(max(0, int(b.get('cur') or 0)), len(o) - 1)}; await offdb(S.put, 'focus:' + r['u']['name'], d); return J({'ok': 1})


LASTR = {}      # 사용자별 마지막 점검, 진단 결과(저장을 누르면 기록으로 남긴다)
LASTF = lambda: os.path.join(S.root, 'last.json' if not world.W.get() else 'last-w%s.json' % world.W.get())
LAST = WD()      # 마지막 결과, 세계마다(파일도 세계마다: LASTF)


def lastload():
    if LAST: return
    p_ = LASTF()
    if world.W.get() == '1' and not os.path.exists(p_): p_ = os.path.join(S.root, 'last.json')      # QA A-7: 세계 전환 전 마지막 결과(첫 NSX 기준)는 세계 1 에서 그대로 보인다(lastget 이 Manager 를 다시 맞춘다)
    try: LAST.update(json.load(open(p_)))
    except (OSError, ValueError): pass


def lastget(k):
    """저장한 마지막 결과(last.json) 하나. 다른 NSX Manager 의 것이면 None"""
    lastload(); return LAST.get(k) if LAST.get('mgr') == fab().c['manager'] else None
diag.EVGET = lambda: lastget('events')      # Health Check 의 vCenter 문제 이벤트 = 지도와 같은 저장본


def keep(k, v, t=0):
    """마지막 결과 — 대시보드가 장비에 접속하지 않고 바로 보여 준다. t: 읽은 시각(읽기에 실패해 직전 성공 시각을 지킬 때만 준다, None = 읽은 적 없음)"""
    lastload(); LAST.update({k: v, k + '_t': time.time() if t == 0 else t, 'mgr': fab().c['manager']})
    with open(LASTF() + '.tmp', 'w') as h: json.dump(LAST.c(), h, ensure_ascii=False)      # WD 는 지금 세계의 사전만 저장
    os.replace(LASTF() + '.tmp', LASTF())


EDGE_OLD_S = 900


def edge_old_s():
    """Edge 사용량 한 줄을 '이전 값'으로 보는 나이(초): 고정 15분(QA TF2-N1 · TF3-2). 자동 동기화(auto_sync → sync_run)는 인벤토리만 읽고
    Edge 사용량(edgeload)은 다시 읽지 않는다. 사용량은 Edge Cores 화면의 Refresh utilization(/api/edgeload)으로만 새로 읽으므로 동기화 간격과 묶지 않는다"""
    return EDGE_OLD_S


@need('viewer')
async def last(r):
    lastload(); now = time.time()
    if LAST.get('mgr') != fab().c['manager']: return J({})
    import envmap
    return J(dict(LAST, events=envmap.evread(LAST.get('events'), now), edges_old_s=edge_old_s(), now=now) if 'events' in LAST else dict(LAST, edges_old_s=edge_old_s(), now=now))      # now: 화면이 서버 시계로 이전 값을 가린다(QA TF4-N2). events: 7일 지난 행은 읽을 때 알 수 없음으로(저장본은 그대로, QA UX9-N2)      # now: 화면이 서버 시계로 이전 값을 가린다(QA TF4-N2)


@need('viewer')
async def edgeload(r):
    b = await r.json(); d = await off((await ready()).edgeload, [str(i) for i in b.get('ids') or []]); lastload()
    if not d['rows']: return J(d)      # 읽을 Edge가 없었다(시도하지 않음): 마지막 결과를 바꾸지 않는다
    prev = LAST.get('edges') if isinstance(LAST.get('edges'), dict) else {}
    pt = prev.get('t')      # QA TF2-N1: 예전 저장본의 줄에는 rt가 없다 → 그 줄은 목록 시각으로 본다(값이 있는 줄만)
    o = {z['id']: (dict(z, rt=pt) if z.get('rt') is None and any(z.get(k) is not None for k in ('status', 'dpx', 'svx', 'mem', 'tdn')) else z) for z in prev.get('rows', []) if z['id'] in fab().idx}; rows, ok = edge_merge(o, d['rows'], d['t'])
    o.update({z['id']: z for z in rows})
    if ok: keep('edges', {'t': d['t'], 'rows': list(o.values())}, t=d['t'])
    else: keep('edges', dict(prev, t=prev.get('t'), rows=list(o.values()), err=[z['err'] for z in d['rows'] if z.get('err')][:5] or ['No Edge usage was read'], tried=d['t']), t=prev.get('t'))      # QA F-2: 읽은 시각을 갱신하지 않는다
    return J(dict(d, rows=rows, t=d['t'] if ok else prev.get('t'), tried=d['t'], ok=ok, old_s=edge_old_s(), now=time.time()))


def edge_merge(old, rows, t):
    """Edge 사용량 새로 읽은 줄 + 직전 값(QA F-2). 읽은 줄에는 읽은 시각 rt를 달고, 읽지 못한 줄은 직전에 읽은 값이 있으면 그 값을 지우지 않고
    stale(오래된 값) · err · tried를 단다. 직전 값이 없으면 실패 줄 그대로. → (줄 목록, 하나라도 읽었는가)"""
    out, ok = [], 0
    for z in rows:
        if not z.get('err'): out.append(dict(z, rt=t)); ok += 1; continue
        p = old.get(z['id']) or {}
        p = {k: v for k, v in p.items() if k not in ('err', 'stale', 'tried')}
        out.append(dict(p, id=z['id'], err=z['err'], stale=True, tried=t, rt=p.get('rt')) if any(p.get(k) is not None for k in ('status', 'dpx', 'svx', 'mem', 'tdn')) else dict(z, tried=t))
    return out, bool(ok)


@need('admin')
async def probe(r):
    """장비마다 실제로 로그인해 어떤 방법으로 값을 읽는지 확인한다."""
    f = await ready()
    want = [i for i in r.query.get('ids', '').split(',') if i][:50]
    def one(x):
        o = {'id': x['id'], 'name': x['name'], 'ip': x['ip'], 'kind': x['kind'], 'via': x.get('via', ''), 'why': x.get('why') or x.get('nossh') or x.get('error') or '', 'nonsx': bool(x.get('nonsx')), 'cluster': x.get('cluster', '')}
        try:
            if x['kind'] == 'edge':
                try: f.ssh('edgeroot', x['ip']).transport(); o['root'] = 'ok'
                except Exception as e: o['root'] = str(e)
            elif x.get('via') == 'ssh': f.ssh('host', x['ip']).run('true')
        except Exception as e: o['why'] = str(e)
        return o
    return J(await off(lambda: list(f.pool.map(one, [f.idx[i] for i in want if i in f.idx and f.idx[i]['kind'] in ('edge', 'host')]))))


@need('admin')
async def users(r):
    if r.method == 'POST':
        b = await r.json(); n, w, me_ = b.get('name', '').strip(), b.get('do'), r['u']['name']
        have = any(x['name'] == n for x in S.users()); extra = {}
        # 권한 상승 차단(A-04): 관리자(admin 역할)만 관리자 계정을 만들거나 · 관리자로 바꾸거나 · 관리자 계정의 암호 · 상태를 바꾼다. 사용자 관리만 위임받은 역할은 못 한다
        if r['u'].get('role') != 'admin':
            tu_ = next((x for x in S.users() if x['name'] == n), None)
            if (w in ('add', 'role') and b.get('role') == 'admin') or (tu_ and tu_.get('role') == 'admin' and w in ('reset', 'role', 'off', 'delete', 'approver', 'unlock', 'mfa_reset')):
                S.audit(me_, 'user.denied', name=n, do=str(w)[:20], why='admin account change by non-admin')
                raise PermissionError('Only an Administrator can create, change or remove Administrator accounts')
        if w == 'add':
            if have: raise ValueError('The account already exists')
            if not n: raise ValueError('Enter a username')
            if len(n) > 40 or not all(ch.isalnum() or ch in '.-_@' for ch in n): raise ValueError('Usernames can contain letters, numbers and . - _ @ only (up to 40)')
            await off(S.set_user, n, b['pw'], b['role'], 1)
        elif w == 'reset':
            u = next((x for x in S.users() if x['name'] == n), None)
            if not u: raise ValueError('Account not found')
            if n == me_: raise ValueError('Change your own password from your account menu')
            if u.get('ext'): raise ValueError('A directory account has no local password. Reset it in the directory')
            await off(S.set_user, n, b['pw'], u['role'], 1)
        elif w == 'approver':
            await offdb(lambda: S.edit_user(n, approver=bool(b.get('approver')), email=str(b.get('email') or '').strip()))
        elif w in ('role', 'off', 'delete'):
            if n == me_: raise ValueError('You cannot change the role of, disable or delete your own account')
            kw_ = {'role': b['role']} if w == 'role' else {'off': bool(b['off'])} if w == 'off' else {'delete': True}; gs_ = S.user_groups(n) if w == 'delete' else []; await offdb(lambda: S.edit_user(n, **kw_))
            if w == 'delete':
                RBA.forget('user', n)
                if gs_: S.audit(me_, 'user.groups.removed', name=n, groups=', '.join(gs_))      # 삭제한 계정의 그룹 구성원 자리도 지웠다      # 지운 계정의 권한 줄도 지운다(같은 이름으로 새로 만든 계정이 권한을 물려받지 않게)
        elif w == 'unlock':      # 로그인 실패 잠금 해제
            if not have: raise ValueError('Account not found')
            extra['cleared'] = S.unlock_user(n)
        elif w == 'mfa_reset':      # 휴대폰을 잃은 사용자: 2단계 인증 등록을 지운다(다음 로그인에서 다시 등록, 관리자 역할이면 필수)
            if not have: raise ValueError('Account not found')
            await offdb(S.mfa_set, n, '')
        elif w == 'kick':        # 세션 강제 로그아웃: 세션 ID(sid) 하나 또는 그 사용자의 모든 세션(all)
            if not have: raise ValueError('Account not found')
            mine = S.sessions.sid(S.sessions._k(r.cookies.get('nt', '')))
            if b.get('all'):
                ids = [x['id'] for x in S.sessions.of(n) if x['id'] != mine]
                extra['ended'] = sum(S.sessions.drop_id(i, n) for i in ids)
            else:
                sid = str(b.get('sid') or '')
                if sid == mine: raise ValueError('This is your current session. Use Log out instead')
                extra['ended'] = S.sessions.drop_id(sid, n)
                if not extra['ended']: raise ValueError('The session has already ended')
        else: raise ValueError('Invalid request')
        S.audit(me_, 'user.' + w, name=n, role=b.get('role', ''), off=b.get('off', ''), approver=b.get('approver', ''), **extra)
    return J(user_rows())


def user_rows():
    """사용자 목록 + 화면용 상태: 잠금 · 세션 수 · 지금 접속 중 · 마지막 로그인 주소 · 암호 만료 예정"""
    now = time.time(); pol = S.policy(); out = []; ses = S.sessions.of()
    for u in S.users():
        mine = [x for x in ses if x['name'] == u['name']]; lk = S.lock_state(u['name'])
        exp = (u.get('pwt') or 0) + pol['pw_days'] * 86400 if pol['pw_days'] and not u.get('ext') and u.get('pwt') else 0
        out.append(dict(u, ext=bool(u.get('ext')), locked=lk['locked'], lock_until=lk['until'], sessions=len(mine),
                        online=any(now - x['act'] < 300 for x in mine), last_ip=S.last_ip(u['name']), pw_exp=exp, groups=S.user_groups(u['name'])))
    return out


@need('admin')
async def user_detail(r):
    """한 사용자: 기본 정보 · 잠금 · 세션 · 이 사용자가 연 장비 로그인 · 최근 활동(감사 로그 20건)"""
    n = r.query.get('name', ''); U = next((x for x in user_rows() if x['name'] == n), None)
    if not U: return J({'error': 'Account not found'}, 404)
    mine = S.sessions.sid(S.sessions._k(r.cookies.get('nt', '')))
    ses = sorted([dict(x, me=x['id'] == mine) for x in S.sessions.of(n)], key=lambda x: -x['t'])
    aud = await offdb(S.q, 'select t,who,what,detail from audit where who=? order by t desc limit 20', n)
    dl, why = [], ''
    f = FAB
    if f:
        try:
            mem = getattr(f, 'mem', None)
            if mem is None: mem = getattr(f, 'fabs', [f])[0].mem
            ua = await offdb(S.q, "select t,who,detail from audit where what='unlock' order by t desc limit 5000")
            last = {}
            for a in ua:      # 장비 로그인을 누가 열었는지: 그 장비의 가장 최근 unlock 감사 기록
                try: d = json.loads(a['detail'] or '{}')
                except ValueError: continue
                last.setdefault((d.get('kind'), '*' if d.get('all') else d.get('ip')), a)
            names = {x.get('ip'): x.get('name') for x in (f.tree_ or {}).get('edges', []) + (f.tree_ or {}).get('hosts', [])} if getattr(f, 'tree_', None) else {}
            for (k, ip), v in list(mem.items()):
                a = last.get((k, ip))
                if v[2] > time.time() and a and a['who'] == n:
                    dl.append({'kind': k, 'ip': ip, 'name': names.get(ip, '') if ip != '*' else '', 'user': v[0], 'until': v[2], 't': a['t'], 'all': ip == '*'})
        except Exception as e: why = str(e)[:120]
    else: why = 'NSX Manager is not registered yet'
    return J({'user': U, 'sessions': ses, 'devlogins': sorted(dl, key=lambda x: -x['t']), 'devlogins_why': why, 'audit': aud, 'policy': S.policy()})


@need('admin')
async def roles_get(r):
    """역할별 권한표(roles.CAPS + 각 API의 need() 역할)와 역할별 사용자 수"""
    c = {k: 0 for k in ROLES}
    for u in S.users():
        if not u['off']: c[u['role']] = c.get(u['role'], 0) + 1
    return J(ROLEDEF.matrix(r.app, c))


def rb_worlds():
    """권한 대상으로 고를 수 있는 세계(NSX 인스턴스 · 소속 없는 vCenter): [{id, name}]"""
    if not FAB or not world.active(FAB): return []
    meta = S.get('wmeta') or {}; out = []
    for k in world.keys(FAB):
        tok = world.W.set(k)
        try: out.append({'id': k, 'name': (world.info(FAB, k, meta) or {}).get('name') or k})
        except Exception: out.append({'id': k, 'name': k})
        finally: world.W.reset(tok)
    return out


@need('admin')
async def rbac_api(r):
    """Administration › Users › Roles · Permissions (2단계). GET: 기능 · 수준 · 역할 · 권한 · 고를 수 있는 사용자 · 그룹 · 세계
    POST op: role_save {id?, name, descr, privs} · role_del {id} · perm_add {kind, who, role, world} · perm_del {id}. 모두 감사 기록"""
    wl = await off(rb_worlds)
    if r.method == 'POST':
        b = await r.json(); op = b.get('op'); me_ = r['u']['name']
        if op == 'role_save':
            i = RBA.save_role(str(b.get('id') or ''), b.get('name'), b.get('descr'), b.get('privs') or {}); S.audit(me_, 'rbac.role.save', id=i, name=str(b.get('name') or '')[:60], privs=json.dumps(b.get('privs') or {})[:400])
        elif op == 'role_del': RBA.del_role(str(b.get('id') or '')); S.audit(me_, 'rbac.role.delete', id=str(b.get('id') or ''))
        elif op == 'perm_add':
            RBA.add_perm(str(b.get('kind') or ''), str(b.get('who') or ''), str(b.get('role') or ''), str(b.get('world') or '*'), me_,
                         {u['name']: u for u in S.users()}, {g['name'] for g in S.groups()}, {w['id'] for w in wl}, S.user_groups)
            S.audit(me_, 'rbac.perm.add', kind=b.get('kind'), principal=b.get('who'), role=b.get('role'), world=b.get('world') or '*')
        elif op == 'perm_del': RBA.del_perm(b.get('id')); S.audit(me_, 'rbac.perm.delete', id=b.get('id'))
        else: raise ValueError('Invalid request')
    return J({'features': [{'id': k, 'name': n} for k, n in RB_.FEATURES], 'levels': list(RB_.LEVELS), 'roles': RBA.roles(), 'perms': RBA.perms(),
              'users': [{'name': u['name'], 'role': u['role']} for u in S.users()], 'groups': [g['name'] for g in S.groups()], 'worlds': wl,
              'user_role': RB_.USER_ROLE})


@need('admin')
async def policy_post(r):
    """보안 정책(store.PDEF · PLIM): 암호 최소 길이 · 만료, 실패 잠금 횟수 · 시간, 세션 최대 수명 · 유휴 만료, 동시 로그인. 바꾼 값만 저장하고 감사 로그에 이전 → 새 값"""
    b = await r.json(); c = dict(S.get('settings') or {}); old = S.policy(); ch = {}
    for k, (lo, hi) in PLIM.items():
        if k in b and str(b[k]).strip() != '':
            v = int(b[k])
            if not lo <= v <= hi: raise ValueError('%s must be %d to %d' % (k, lo, hi))
            if v != old[k]: ch[k] = '%s → %s' % (old[k], v)
            c[k] = v
    await offdb(S.put, 'settings', c)
    if 'mfa_admin' in ch:
        for s_ in list(S.sessions.values()): s_.pop('mfa_need', None)      # 열린 세션도 다음 요청에서 다시 판정(관리자 2단계 인증 필수를 켜면 바로 등록 화면)
    if ch: S.audit(r['u']['name'], 'user.policy', **ch)
    return J({'policy': S.policy(), 'defaults': PDEF, 'limits': PLIM, 'changed': list(ch), 'compat_off': S.compat_off()})


@need('viewer')
async def ping(r):
    """화면의 활동 알림: 마지막 키보드 · 마우스 입력 뒤 지난 초(idle). 유휴 만료까지 남은 초를 돌려준다"""
    b = await r.json() if r.can_read_body else {}
    tok = r.cookies.get('nt', '')
    try: idle = float(b.get('idle')) if b.get('idle') is not None else None
    except (TypeError, ValueError): idle = None
    if idle is not None: S.sessions.touch(tok, idle)
    s = S.sessions.get(tok) or {}; im = S.policy().get('idle_min') or 0
    return J({'idle_min': im, 'left': max(0, int(s.get('act', time.time()) + im * 60 - time.time())) if im else None, 'exp': s.get('exp')})


# ── 외부 인증(LDAP · AD): app/extauth.py. 디렉터리 호출은 전용 풀(장비 · 로그인 풀과 따로). 로컬 로그인 · 비상 관리자에 영향 없음 ──
LDIR = extauth.Directory(S, ca_file=lambda: certs.req_verify())
XPOOL, XQ = _cf.ThreadPoolExecutor(4, thread_name_prefix='ldap'), {'n': 0, 'max': 12}
XTRY = {}      # 관리자별 '사용자 로그인 시험' 횟수(분당 10회)


async def offx(f, *a):
    if XQ['n'] >= XQ['max']: raise web.HTTPTooManyRequests(text=json.dumps({'error': 'Too many directory logins are in progress. Try again in a few seconds'}), content_type='application/json')
    XQ['n'] += 1
    try: return await asyncio.get_running_loop().run_in_executor(XPOOL, f, *a)
    finally: XQ['n'] -= 1


async def ext_login(r, nm, pw, otp=''):
    """디렉터리 로그인. 성공하면 세션 토큰(str), 디렉터리를 쓸 수 없으면 503 응답. 거부는 PermissionError(실패 잠금 정책 그대로)"""
    ip = r.remote or ''; known = lambda: nm if S.q('select 1 from user where name=?', nm) else '(unknown account)'
    lt = extauth.lockname(nm)      # SEC-11: 디렉터리는 대소문자를 가리지 않으므로 잠금 카운터도 소문자 이름으로(ALICE · Alice로 바꿔 횟수를 늘리지 못하게)
    lk = S.lock_key(lt)      # SEC2-N2: UPN · DOMAIN\user 표기는 디렉터리가 알려 준 계정(sAMAccountName 등) 하나의 카운터로
    try: S.check_lock(lk, ip)
    except PermissionError as e: S.audit(known(), 'login.fail', ip=ip, src='ldap', why=str(e)[:120]); raise
    try: u = await offx(LDIR.auth, nm, pw)
    except extauth.Deny as e:
        if e.account: lk = extauth.lockname(e.account); S.lock_alias(lt, lk)
        S.fail(lk, ip); lip_fail(ip, nm); S.audit(nm if e.why in ('password', 'disabled', 'locked', 'expired', 'restricted', 'group', 'ambiguous') else '(unknown account)', 'login.fail', ip=ip, src='ldap', why=e.why, **({'detail': e.detail} if e.detail else {})); raise PermissionError(str(e))
    except extauth.Unavailable as e:
        S.audit(known(), 'login.fail', ip=ip, src='ldap', why='unavailable', error=str(e)[:300])
        return J({'error': 'The directory server could not be reached, so directory accounts cannot log in now. Local accounts still work'}, 503)
    lk = extauth.lockname(u['name']); S.lock_alias(lt, lk)
    try: S.check_lock(lk, ip)      # 처음 쓰는 표기로 들어와도 계정이 잠겨 있으면 거부(맞는 암호라 실패로 세지는 않는다)
    except PermissionError as e: S.audit(u['name'], 'login.fail', ip=ip, src='ldap', why=str(e)[:120]); raise
    try: t = await offdb(S.login_ext, u['name'], u['role'], u['dn'], ip, otp)
    except MFANeed as e: return J({'error': str(e), 'mfa': 1}, 401)
    except PermissionError as e: S.fail(lk, ip); S.audit(u['name'], 'login.fail', ip=ip, src='ldap', why=str(e)[:120]); raise
    await offdb(S.set_dgroups, u['name'], u['groups'])      # RBAC 1차: 디렉터리 그룹을 Lynceus 그룹(연결한 DN) 판정에 쓴다
    S.audit(u['name'], 'login', ip=ip, src='ldap', role=u['role'], groups=u['groups'][:10], server=u['server']); return t


@need('admin')
async def ldap_api(r):
    """GET: 설정(서비스 계정 암호는 내보내지 않음). POST do=save · test(연결 시험, 저장 안 한 값으로) · trylogin(사용자 로그인 시험: 역할만 알려 주고 세션 · 사용자는 만들지 않음)"""
    me_ = r['u']['name']
    if r.method == 'GET': return J(dict(LDIR.public(), local_admins=[u['name'] for u in S.users() if u['role'] == 'admin' and not u['off'] and not u.get('ext')]))
    b = await r.json(); w = b.get('do')
    if w == 'save':
        old = LDIR.conf(); c = await offdb(LDIR.save, b.get('conf') or {})
        ch = [k for k in c if k != 'bind_pw' and c[k] != old.get(k)] + (['bind_pw'] if c['bind_pw'] != old.get('bind_pw') else [])
        S.audit(me_, 'ldap.settings', enabled=c['enabled'], servers=c['servers'], mode=c['mode'], verify=c['verify'], groups=len(c['groups']), changed=ch); return J(LDIR.public())
    c = LDIR.check(dict(b.get('conf') or {}, enabled=0))
    if w == 'test':
        if not c['servers']: raise ValueError('Enter at least one directory server')
        res = await offx(LDIR.test, c); S.audit(me_, 'ldap.test', servers=c['servers'], ok=[x['ok'] for x in res]); return J({'servers': res})
    if w == 'trylogin':
        now = time.time(); L = [t for t in XTRY.get(me_, []) if t > now - 60]
        if len(L) >= 10: return J({'error': 'Too many login tests. Wait a minute'}, 429)
        XTRY[me_] = L + [now]; nm = str(b.get('name') or '').strip()[:128]; steps = []
        if not c['servers']: raise ValueError('Enter at least one directory server')
        try: u = await offx(LDIR.auth, nm, str(b.get('pw') or '')[:1024], c, steps); res = {'ok': True, 'role': u['role'], 'name': u['name'], 'dn': u['dn'], 'groups': u['groups']}
        except extauth.Deny as e: res = {'ok': False, 'why': e.why, 'error': str(e), 'detail': e.detail}      # detail: 계정 상태(사용 안 함 · 잠김 · 만료) — 단계 목록의 User password 줄에도 표시
        except extauth.Unavailable as e: res = {'ok': False, 'why': 'unavailable', 'error': str(e)}
        loc = S.q('select ext from user where name=?', res.get('name') or nm)
        if loc and not loc[0]['ext']: res['local'] = True      # 같은 이름의 로컬 계정이 있으면 로그인 화면에서는 로컬이 먼저
        flat = []      # 서버별 시도(접속 · TLS · 바인드)와 계정 단계(검색 · 사용자 암호 · 그룹)를 한 줄 목록으로
        for z in steps:
            if 'server' in z: flat += [dict(y, msg='%s · %s' % (z['server'], y.get('msg', ''))) for y in z['steps']]
            else: flat.append(z)
        S.audit(me_, 'ldap.trylogin', name=nm, ok=res['ok'], role=res.get('role', ''), why=res.get('why', '')); return J(dict(res, steps=flat))
    raise ValueError('Invalid request')


@need('admin')
async def audit(r):
    """GET /api/audit: 보관 기간 안의 전체(설정의 감사 로그 보관 기간). 화면이 쪽으로 나눈다.
    ?fmt=csv: 보관 기간 안의 모든 줄을 기록 순서(rowid)와 체인 값(mac)까지 CSV 로 — 위변조 탐지 뒤 보존 · syslog 사본 대조용. 내려받은 사실도 감사에 남긴다"""
    if r.query.get('fmt') != 'csv': return J(await offdb(S.q, 'select * from audit order by t desc limit 20000'))
    import csv as _csv, io as _io, xlsx as _x
    rows = await offdb(S.q, 'select rowid as id, t, who, what, detail, mac from audit order by rowid')
    b = _io.StringIO(); w = _csv.writer(b); w.writerow(['id', 'time_utc', 'who', 'what', 'detail', 'mac'])
    for x in rows: w.writerow([x['id'], time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(x['t'])) if x['t'] < 4e9 else x['t']] + [_x.csv_safe(x[k]) for k in ('who', 'what', 'detail', 'mac')])
    S.audit(r['u']['name'], 'audit.export', rows=len(rows), ip=r.remote)
    return web.Response(body=('\ufeff' + b.getvalue()).encode(), content_type='text/csv', charset='utf-8', headers={'Content-Disposition': 'attachment; filename="lynceus-audit-%s.csv"' % time.strftime('%Y%m%d-%H%M%S'), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})    # 보관 기간 안의 전체(설정의 감사 로그 보관 기간). 화면이 쪽으로 나눈다


_IDX = {}


async def index(r):
    """index.html: 화면 파일 주소에 ?v=<파일 수정 시각> 을 붙여 보낸다. 같은 판의 파일은 브라우저가 다시 묻지 않고 쓴다(guard의 immutable)"""
    p = os.path.join(STATIC, 'index.html')
    try: m = os.path.getmtime(p)
    except OSError: return web.FileResponse(p)
    fs = _IDX.get('fs') or []      # 참조하는 화면 파일들의 수정 시각도 본다(index.html 만 보면 화면 파일을 고쳐도 옛 주소 · 옛 파일이 그대로 쓰인다)
    try: k = (m, tuple(os.path.getmtime(os.path.join(STATIC, f)) for f in fs))
    except OSError: k = None
    if _IDX.get('k') != k or k is None:
        h = open(p, encoding='utf-8').read()
        _IDX['fs'] = fs = re.findall(r'(?:src|href)="/static/([A-Za-z0-9_./-]+\.(?:js|css))"', h)
        try: k = (m, tuple(os.path.getmtime(os.path.join(STATIC, f)) for f in fs))
        except OSError: k = None
        _IDX['k'] = k
        def ver(z):      # 파일마다 수정 시각: 그 파일이 바뀌면 주소가 바뀐다
            try: v = '%x' % int(os.path.getmtime(os.path.join(STATIC, z.group(2))))
            except OSError: return z.group(0)
            return '%s?v=%s"' % (z.group(1), v)
        _IDX.update(m=m, b=re.sub(r'((?:src|href)="/static/([A-Za-z0-9_./-]+\.(?:js|css)))"', ver, h).encode())
    z = web.Response(body=_IDX['b'], content_type='text/html', charset='utf-8'); z.enable_compression(); return z


def make_cert():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as se
    from cryptography.hazmat.primitives.asymmetric import ec
    k, c = os.path.join(S.root, 'tls.key'), os.path.join(S.root, 'tls.crt')
    try:                                                     # 옛 제품 이름으로 만든 자체 서명 인증서는 새 이름으로 다시 만든다(고객이 넣은 인증서는 그대로)
        o = x509.load_pem_x509_certificate(open(c, 'rb').read())
        if o.subject == o.issuer and o.subject.rfc4514_string() == 'CN=nsx-troubleshooter':
            for z in (c, k): os.replace(z, z + '.old')
    except (OSError, ValueError): pass
    if not os.path.exists(c):
        key = ec.generate_private_key(ec.SECP256R1()); n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Lynceus ' + socket.gethostname())]); now = datetime.datetime.now(datetime.timezone.utc)
        crt = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=820)).add_extension(x509.SubjectAlternativeName([x509.DNSName('nsx-troubleshooter')]), False).sign(key, hashes.SHA256())
        fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, key.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption())); os.close(fd)
        open(c, 'wb').write(crt.public_bytes(se.Encoding.PEM))
    os.chmod(k, 0o600); return certs.server_ctx()


async def up(app):
    app['tlock'], app['hlock'] = asyncio.Lock(), asyncio.Lock(); load(); asyncio.get_running_loop().set_default_executor(GEN)      # 기본 실행기(aiohttp 압축 등)는 장비 풀과 따로
    try: settings_migrate(); settings_migrate_quota()
    except Exception: pass
    S.indexes()      # 모든 모듈이 표를 만든 뒤 시간 · 사용자 색인을 만든다(있으면 그대로)
    n_ = S.q("select count(*) n from export where state='Sending'")[0]['n'] if S.q("select name from sqlite_master where name='export'") else 0
    if n_: S.q("update export set state='Failed', result='The appliance restarted during the upload. Select Send again' where state='Sending'")      # 재시작 전에 올리던 요청이 '전송 중'에 멈추지 않게
    app['rp'] = asyncio.create_task(reaper(app))
    if unpinned(): app['pin'] = asyncio.create_task(pinboot())      # 고정되지 않은 연결(1.0.0.0 이전 설정): 지금 보이는 지문을 저장된 설정에 고정하고 표시(fp_auto)
    if FAB and S.q('select 1 from span limit 1'): app['cl'] = asyncio.create_task(off_bg(C.cleanup_stale))
    if FAB and (S.q('select 1 from job limit 1') or JOBS.touched() or tf_q('select 1 from tfleft limit 1')):      # 앱이 죽기 전에 띄운 작업 · 닿은 장비 · 지우지 못한 Traceflow를 확인하고 결과를 Running Tasks에 남긴다
        def _rec():
            r = JOBS.verify_all(who='startup', only_unclean=True); tl = tf_left(); r.update(traceflows=tl['deleted'], tf_failed=tl['failed'])      # SCN-T1: 대장에 남은 Traceflow만(NSX 목록 전체를 읽지 않는다)
            if tl['failed']: r.update(unverified=r['unverified'] + len(tl['failed']), clean=False)
            S.audit('system', 'activity.recover', checked=r['checked'], unverified=r['unverified'], orphans=r.get('orphans'), traceflows=tl['deleted'], traceflows_gone=tl['gone'], traceflows_failed=len(tl['failed']), why=['Traceflow %s on %s: %s' % (z['tid'], z['mgr'], z['error']) for z in tl['failed']][:10])
            B_ = globals().get('BUN')
            if B_ and hasattr(B_, 'recover'):
                try: B_.recover()
                except Exception: pass
            return r
        app['jb'] = asyncio.create_task(off_bg(_rec))
    if FAB and COL.resume: app['cr'] = asyncio.create_task(off_bg(COL.resume_pending))      # 재시작 전에 돌던 수집을 이어 간다


async def off_bg(f): return await off(f)


async def pinboot():
    """시작할 때 한 번: 검증(CA)도 지문도 없이 저장된 1.0.0.0 이전 설정의 연결만 지금 보이는 지문을 받아 저장된 설정에 고정한다(처음 본 지문, TOFU).
    고정한 연결은 fp_auto 표시를 달고(통합 화면: 'Pinned automatically at startup — verify this fingerprint'), 감사 tls.autopin(대상 · 지문)을 남긴다.
    그 뒤 이 연결은 unpinned() 에 없으므로 주기적으로 읽지 않고, 인증서가 바뀌면 보통의 고정 경로처럼 거부(tls.changed · 수락 대기)한다.
    지문이 있거나 CA 검증을 켠 연결은 접속하지 않는다. 새 설치는 저장할 때 need_tls 가 둘 중 하나를 요구하므로 이 경로를 타지 않는다"""
    try:
        U = unpinned()
        if not U: return
        def get(a):
            try: return peer(a)
            except Exception as e: return {'err': str(e)[:160]}
        got = {}
        for k, i, n, a in U: got[(k, i)] = await off(get, a)
        c = dict(S.get('target') or {}); now = time.time(); done = []
        def pin(e, k, i, n, a):
            z = got.get((k, i)) or {}
            if z.get('fp') and not e.get('verify') and not fpnorm(e.get('fp')):
                e['fp'] = z['fp']; e['fp_auto'] = 1; e['fp_auto_t'] = now; done.append((k, n, a, z['fp']))
        for k, i, n, a in U:
            if k == 'nsx' and not i: pin(c, k, i, n, a); continue
            key = 'nsxs' if k == 'nsx' else 'vcenters'; L = [dict(v) for v in c.get(key) or []]
            for v in L:
                if v.get('id') == i: pin(v, k, i, n, a)
            c[key] = L
        if not done: return
        S.put('target', c)
        for k, n, a, fp in done: S.audit('system', 'tls.autopin', kind=k, name=n, addr=a, fp=fp)
        if not C.run: load()
    except Exception as e: print('pinboot: %s' % e, flush=True)


COL = collect.Collect(S, lambda: FAB, label)


def notify_conf():
    c = json.loads(json.dumps(S.get('notify') or {})); m = c.get('smtp') or {}
    if m.get('pwe'):
        try: m['password'] = S.f.decrypt(m['pwe'].encode()).decode()
        except Exception: m['password'] = ''
    for w in [c.get('webhook') or {}] + list(c.get('webhooks') or []):      # 기본 목적지와 추가 목적지 모두: 목적지마다 자기 인증 값 · 서명 비밀만
        for z in ('token', 'secret'):
            try: w[z] = S.f.decrypt(w[z + 'e'].encode()).decode() if w.get(z + 'e') else ''
            except Exception: w[z] = ''
    return c


ALR = alerts.Alerts(S, notify_conf); COL.on_value = ALR.feed
nsxdefs.DEFS = nsxdefs.Defs(S)      # NSX 알람 정의(판정 기준). 인벤토리 동기화 때 새로 읽는다(sync_run)
import export as EXP_
EXP = EXP_.Exports(S, notify_conf); EXP.hook = lambda st, text, ev, dest=None: ALR.send(text, None, st, ev, 'webhook', dest)
ALR.proxy = lambda: EXP.conf()['proxy']; ALR.post = EXP_.http_post; ALR.pxd = hook_pxd
import feedback as FB_
FBK = FB_.Feedback(S, notify_conf, alerts.smtp_send, lambda: EXP.conf()['proxy'], EXP_.http_post, alerts._vctx)


async def brief(r):
    """About 창(로그인 전에도 연다): 제품 버전 · 빌드 · 크기만"""
    return J({'version': VER, 'build': BUILD, 'ff': ff.L['name'], 'ffai': {'on': bool(ff.L.get('ai')), 'cpu': ff.L.get('ai_cpu'), 'ram': ff.L.get('ai_ram')}})


@need('admin')
async def fb_conf(r):
    if r.method == 'POST':
        c = await off(FBK.put_conf, await r.json()); S.audit(r['u']['name'], 'feedback.settings', url=bool(c['url']), email=bool(c['email']), use_proxy=c['use_proxy']); return J(c)
    return J(FBK.conf())


@need('viewer')
async def fb_where(r): return J(FBK.where())


@need('viewer')
async def fb_post(r):
    """의견 하나. 그림(base64)까지 담겨 기본 요청 한도(128 KB)를 넘으므로 직접 읽는다. 5 MB 그림의 base64 + 글 = 7.2 MB 안"""
    u = r['u']['name']; FBK.check(u); buf = bytearray()      # 횟수 제한을 본문(최대 7.2 MB)을 읽기 전에 확인한다
    async for c in r.content.iter_chunked(1 << 16):
        buf += c
        if len(buf) > 7_200_000: raise ValueError('The feedback is too large. The screenshot must be smaller than 5 MB')
    b = json.loads(bytes(buf).decode('utf-8'))
    f, shot = FB_.Feedback.clean(b, u)
    FBK.limit(u)
    x = await off(FBK.send, f, shot, {'name': 'Lynceus Real-time Network Diagnostics', 'version': VER, 'build': BUILD, 'ff': ff.L['name']})
    if x['sent']: S.audit(u, 'feedback.sent', via=x['sent'], type=f['type'], screenshot=bool(shot), proxy=bool(x.get('proxy')))
    else: S.audit(u, 'feedback.failed', type=f['type'], screenshot=bool(shot), tried=len(x['errors']), errors=' | '.join(x['errors'])[:300])
    return J(x)


@need('viewer')
async def fb_pkg(r):
    b = FBK.take(r.match_info['id'], r['u']['name'])
    return web.Response(body=b, headers={'Content-Type': 'application/zip', 'Content-Disposition': 'attachment; filename="lynceus-feedback-%s.zip"' % time.strftime('%Y%m%d-%H%M%S')})
import voice as VOICE_      # Voice input: whisper.cpp whisper-server(유닉스 소켓, 네트워크 없음)로 받아 적기. 음성 · 글은 저장하지 않는다
VOI = VOICE_.Voice(S)
import files as FILES_
FIL = FILES_.Files(S, lambda: sett())
import ai as AI_      # Ask Lynceus: 내장 AI(llama-server) 또는 외부 OpenAI 호환 서버 + 읽기 전용 도구(이 어플라이언스 API를 사용자 세션으로 루프백 호출)
AIA = AI_.Assistant(S, 'https://%s:%s' % ('127.0.0.1' if os.environ.get('NT_HOST', '0.0.0.0') in ('0.0.0.0', '::', '') else os.environ['NT_HOST'], os.environ.get('NT_PORT', 8443)),
                    proxy=lambda: EXP.conf()['proxy'], ctx=certs.client_ctx, live_running=lambda: set(LIVE), audit_days=lambda: sett()['audit_days'], files=FIL, version=VER)


@need('viewer')
async def files_list(r): return J(wlist(await off(FIL.list)))      # 지금 세계에서 올린 파일만(QA A-13)


async def nxt(rd):
    try: return await rd.next()
    except (ValueError, KeyError, TypeError): raise
    except Exception as e: raise ValueError('The upload could not be read (%s). Rename the file and try again' % (str(e).split(chr(10))[-1].strip() or type(e).__name__)[:200])


@need('operator')
async def files_up(r):
    """multipart: note(선택, 파일보다 앞) + file(여러 개). 조각마다 디스크에 쓰고 SHA-256을 계산한다. 올린 내용은 실행 · 해석하지 않는다"""
    await off(FIL.precheck, r.content_length or 0)
    rd = await r.multipart(); note, out, u = '', [], None
    try:
        while (part := await nxt(rd)) is not None:
            if part.name == 'note' and not part.filename:
                note = (await part.read_chunk(4096)).decode('utf-8', 'replace').strip()[:500]; continue
            if part.name != 'file' or part.filename is None: await part.release(); continue
            u = await off(FIL.begin, part.filename)
            while (b := await part.read_chunk(1 << 20)): await off(FIL.write, u, b)
            out.append(await off(FIL.finish, u, r['u']['name'], note, world.W.get())); u = None      # 올린 세계를 남긴다(QA A-13)
    except BaseException:
        if u: FIL.abort(u)      # 끊긴 업로드의 조각을 바로 지운다(취소 중이라 기다리지 않는다)
        raise
    if not out: raise ValueError('Select at least one file to upload')
    return J({'files': out})


@need('operator')
async def files_get(r):      # 올린 pcap · 로그를 담을 수 있어 캡처 내려받기와 같은 권한
    x, p_ = await off(FIL.get, r.match_info['id'], wrec)      # QA A-12: 다른 세계의 파일은 없는 것과 같게(디스크 확인보다 먼저 — 오류 문구에 파일 이름이 새지 않게)
    S.audit(r['u']['name'], 'file.download', name=x['name'], size=x['size'], sha=x['sha256'][:16], id=x['id'])
    a = re.sub(r'[^A-Za-z0-9._-]+', '_', x['name']).strip('_') or 'file'
    return web.FileResponse(p_, headers={'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment; filename="%s"; filename*=UTF-8\'\'%s' % (a, urllib.parse.quote(x['name'])), 'X-Content-Type-Options': 'nosniff'})


@need('operator')
async def files_del(r):
    await off(FIL.get, r.match_info['id'], wrec)      # 다른 세계의 파일은 없는 것과 같게
    try: x = await off(FIL.delete, r.match_info['id'], r['u']['name'], adm_(r, 'files'))
    except FILES_.Denied as e: return J({'error': str(e)}, 403)
    return J({'deleted': x['id']})


import bundles as BUN_      # Support Bundles: NSX Manager · Edge(NSX API) · vCenter(appliance API) · ESX(vm-support -s)의 지원 번들을 받아 둔다
BUN = BUN_.Bundles(S, lambda: sett(), lambda: FAB, JOBS)


def bud_measure():
    """저장 공간 예산의 측정: 항목마다 디스크에서 실제로 차지하는 크기, 한도를 두지 않는 Lynceus 데이터(DB · 저장한 상태)"""
    used = {'cap': SB.dsize(C.dir), 'rec': SB.dsize(REC.dir), 'coll': SB.dsize(COL.dir), 'bundle': SB.dsize(BUN.dir), 'files': SB.dsize(FIL.dir)}
    return used, SB.db_size(S.path) + SB.dsize(SDIR)


def bud_ai():
    """(AI가 켜져 있는지, 이미 받은 AI · 음성 팩 크기). 팩 폴더가 데이터와 다른 디스크에 있으면 이 디스크에서 남겨 둘 것이 없다"""
    if not ff.ai_flag(): return False, 0
    try:
        dev = os.stat(S.root).st_dev; ds = [d for d in (AIA.rt.dir, VOI.rt.dir) if os.path.isdir(d) and os.stat(d).st_dev == dev]
        if not ds: return False, 0
        return True, sum(SB.dsize(d) for d in ds)
    except Exception: return True, 0


def bud_saved():
    st = S.get('settings') or {}
    return {c: st.get(SB.KEY[c]) for c in SB.CATS}


def bud_legacy():
    """예전 판(1.x)에서 저장해 업그레이드로 넘어온 저장 공간 한도(settings_migrate_quota가 남긴 목록). 지금도 그 값 그대로일 때만"""
    st = S.get('settings') or {}; L = st.get('q_legacy') or {}
    return [c for c in SB.CATS if SB.KEY[c] in L and st.get(SB.KEY[c]) == L[SB.KEY[c]]]


BUD = SB.Budget(S.root, bud_measure, bud_saved, bud_ai, bud_legacy)
BUD.start()      # 폴더 크기 측정은 백그라운드 작업만 한다(/api/banner · 설정 조회 · 기록 잠금 안에서 훑지 않는다)
REC.budget = C.budget = COL.budget = BUN.budget = FIL.budget = BUD      # 기록 · 캡처 · 기간 수집 · 지원 번들 · 파일이 쓰기 전에 같은 예산을 본다


@need('viewer')
async def bun_list(r): return J(wlist(await off(BUN.list)))


def wlist(L):
    """목록(사전 또는 {'rows': …})에서 지금 세계의 기록만"""
    if isinstance(L, dict) and isinstance(L.get('rows'), list): return dict(L, rows=[z for z in L['rows'] if wrec(z)])
    return [z for z in L if wrec(z)] if isinstance(L, list) else L


@need('operator')
async def bun_post(r):
    b = await r.json(); op = b.get('op'); u = r['u']['name']; adm = adm_(r, 'bundle')
    if op == 'check': await ready(); return J({'rows': await off(BUN.check, list(b.get('targets') or []))})
    if op == 'disk':      # 장비 디스크 사전 확인과 같은 측정(조회 전용 API). 번들을 만들지 않는다
        await ready(); out = []
        for t in list(b.get('targets') or [])[:20]:
            k = t.get('kind'); e = BUN_.est(k, {})[0] if k in BUN_.DEV_PART else 0
            try: M = await off(BUN.measure, k, str(t.get('id') or '')) if k in BUN_.DEV_PART else []; out.append({'kind': k, 'id': t.get('id'), 'parts': M, 'refuse': next((w for w in (BUN_.dev_judge(m, e) for m in M) if w), None)})
            except Exception as ex: out.append({'kind': k, 'id': t.get('id'), 'error': str(ex)[:300]})
        return J({'rows': out})
    try:
        if op == 'new':
            await ready(); room(BUN_.MINFREE)
            return J(await off(BUN.new, u, list(b.get('targets') or []), b.get('opts') or {}, adm))
        if op in ('cancel', 'delete') and not await off(bunmine, b.get('id')): raise ValueError('Support bundle not found')      # QA A-12: 다른 세계의 번들
        if op == 'cancel': return J(await off(BUN.cancel, b.get('id'), u, adm))
        if op == 'delete': return J({'deleted': (await off(BUN.delete, b.get('id'), u, adm))['id']})
    except BUN_.Denied as e: return J({'error': str(e)}, 403)
    raise ValueError('Invalid request')


def bunmine(i):
    """지원 번들 i 가 지금 세계의 것인가"""
    if world.W.get() is None: return True
    try: return wrec(BUN.get(str(i or '')))
    except Exception: return False


@need('operator')                      # 장비 로그 · 설정이 들어 있어 Files · 캡처 내려받기와 같은 권한
async def bun_get(r):
    if not await off(bunmine, r.match_info['id']): raise ValueError('Support bundle not found')      # 디스크 확인(오류 문구에 파일 이름)보다 먼저 세계 확인
    x, p_ = await off(BUN.path, r.match_info['id'])
    if not wrec(x): raise ValueError('Support bundle not found')
    S.audit(r['u']['name'], 'bundle.download', id=x['id'], device=x['name'], size=x['size'], sha=(x['sha256'] or '')[:16])
    a = re.sub(r'[^A-Za-z0-9._-]+', '_', x['fname']).strip('_') or 'bundle'
    return web.FileResponse(p_, headers={'Content-Type': 'application/octet-stream', 'Content-Disposition': 'attachment; filename="%s"; filename*=UTF-8\'\'%s' % (a, urllib.parse.quote(x['fname'])), 'X-Content-Type-Options': 'nosniff'})


@need('operator')
async def bun_del(r):
    if not await off(bunmine, r.match_info['id']): raise ValueError('Support bundle not found')      # QA A-12
    try: x = await off(BUN.delete, r.match_info['id'], r['u']['name'], adm_(r, 'bundle'))
    except BUN_.Denied as e: return J({'error': str(e)}, 403)
    return J({'deleted': x['id']})


def exp_files(it):
    """반출할 자료 한 건 → [(zip 안 이름, 디스크 경로)]. 장비 계정 · 설정 · DB는 여기서 고를 수 없다"""
    k, i = it.get('k'), str(it.get('id') or '')
    if not re.fullmatch(r'[0-9A-Za-z_.-]{1,80}', i) or '..' in i: raise ValueError('Invalid item')
    nm = re.sub(r'[^0-9A-Za-z가-힣_.-]+', '_', str(it.get('name') or i))[:60]
    if k == 'cap':
        if not S.q('select id from cap where id=?', i) or not wrec(C.get(i) or {}): raise ValueError('Capture %s not found' % i)      # 반출 요청도 지금 세계의 자료만(다른 세계 ID 는 없는 것과 같게)
        d = os.path.join(C.dir, i)
        if not os.path.isdir(d): raise ValueError('Capture %s not found' % i)
        return [('captures/%s-%s/%s' % (nm, i, f), os.path.join(d, f)) for f in sorted(os.listdir(d)) if os.path.isfile(os.path.join(d, f))]
    if k == 'coll':
        z = S.q('select doc from coll where id=?', i)
        if not z or not wrec(json.loads(z[0]['doc'])): raise ValueError('Collection %s not found' % i)
        b = COL.export(i, 'xlsx'); t = os.path.join(EXP.dir, 'tmp'); os.makedirs(t, mode=0o700, exist_ok=True); p_ = os.path.join(t, i + '.xlsx')
        with open(p_, 'wb') as h: h.write(b if isinstance(b, (bytes, bytearray)) else b.getvalue())
        return [('collections/%s-%s.xlsx' % (nm, i), p_)]
    if k == 'rec':
        if not S.q('select id from rec where id=?', i) or not recmine(i): raise ValueError('Recording %s not found' % i)
        p_ = REC.path(i)
        if not os.path.exists(p_): raise ValueError('Recording %s not found' % i)
        return [('recordings/%s-%s.jsonl.gz' % (nm, i), p_)]
    if k == 'state':
        p_ = spath(i)
        if not os.path.exists(p_): raise ValueError('Saved state %s not found' % i)
        try: ok = wrec(json.load(open(p_)))
        except (OSError, ValueError): ok = False
        if not ok: raise ValueError('Saved state %s not found' % i)
        return [('states/%s-%s.json' % (nm, i), p_)]
    if k == 'file':
        if not FILES_.IDRE.fullmatch(i): raise ValueError('Invalid file ID')
        x, p_ = FIL.get(i, wrec)
        return [('files/%s' % x['name'], p_)]
    if k == 'bundle':
        if not bunmine(i): raise ValueError('Support bundle not found')
        x, p_ = BUN.path(i)
        return [('support-bundles/%s' % x['fname'], p_)]
    raise ValueError('This kind of data cannot be exported')


def exp_todo(me_):
    """상단 바 알림: 내가 승인할 요청 수(승인자일 때), 내가 보낼 차례인 요청 수(승인됐지만 암호 입력이 필요한 것)"""
    try:
        return EXP.todo(me_, (S.get('expseen') or {}).get(me_, 0))
    except Exception: return [0, 0]


@need('admin')      # RBAC 1차: 사용자 그룹(로컬 구성원 + 디렉터리 그룹 DN). 반출 결재 규칙이 이 그룹을 쓴다
async def groups_api(r):
    if r.method == 'POST':
        b = await r.json(); op = b.get('op'); me_ = r['u']['name']
        if op == 'save':
            o = str(b.get('old') or '')
            nm_ = str(b.get('name') or '').strip(); rq = {x['req'] for x in EXP.rules()}
            if (nm_ in rq or o in rq):      # 요청자 그룹의 구성원은 다른 요청자 그룹에 함께 있을 수 없다(한 요청은 한 그룹장에게만)
                dup = sorted({m for g in S.groups() if g['name'] in rq and g['name'] not in (nm_, o) for m in g.get('members') or []} & {str(m) for m in b.get('members') or []})
                if dup: raise ValueError('These users are in more than one requester group: %s. Each user must be in one requester group so that one group lead approves the request' % ', '.join(dup[:10]))
            n = await offdb(S.save_group, b.get('name'), b.get('descr') or '', b.get('dn') or '', b.get('members') or [], o or None)
            if o and o != n: await off(EXP.rename_group, o, n); RBA.rename('group', o, n)      # 결재 규칙 · 진행 중 요청의 경로도 새 이름으로(이름이 같은 새 그룹이 권한을 얻지 않게)
            S.audit(me_, 'group.save', name=n, old=b.get('old') or '', members=len(b.get('members') or []), dn=str(b.get('dn') or '')[:200])
        elif op == 'delete':
            n = str(b.get('name') or '')
            u = await off(EXP.group_in_use, n)
            if u: raise ValueError('This group is used in %s. Remove it from the rule, or decide or cancel the request, first' % u)
            if any(p['kind'] == 'group' and p['who'] == n for p in RBA.perms()): raise ValueError('This group has a permission in Access control. Remove the permission first')
            await offdb(S.del_group, n); S.audit(me_, 'group.delete', name=n)
        else: raise ValueError('Unknown operation')
    us = await offdb(S.users)
    return J({'groups': await offdb(S.groups), 'users': [u['name'] for u in us], 'user_rows': [{'name': u['name'], 'role': u['role']} for u in us], 'ldap_groups': [g['dn'] for g in (LDIR.public().get('groups') or [])]})


def is_appr(r): return bool((S.q('select approver from user where name=?', r['u']['name']) or [{}])[0].get('approver'))


@need('viewer')
async def exp_get(r):
    sn = S.get('expseen') or {}; sn[r['u']['name']] = time.time(); await offdb(S.put, 'expseen', sn)      # 이 화면을 연 시각: 상단 바 알림을 비운다
    await off(EXP.sweep); c = EXP.conf_public(); rows = await off(EXP.rows)
    low = not op_(r, 'export')
    if not adm_(r, 'export'): rows = [x for x in rows if wexp(x.get('w'))]      # 관리자가 아니면 지금 세계에서 만든 요청만(자료 이름 · SR · 사유가 다른 세계 것을 담는다). 관리자는 승인을 위해 전부
    me_ = r['u']['name']
    for x in rows:
        x['prog'] = EXP.prog.get(x['id']); x['can'] = EXP.can(x, me_)
        if low: x.update(result=x['state'], reason='', note='')      # viewer에게는 상태만: 실패 문구(서버 폴더 이름) · 사유 · 반려 사유는 보이지 않는다
    return J(dict({'on': c['on'], 'targets': [dict({k: t[k] for k in ('id', 'name', 'kind', 'auth', 'label')}, has_user=bool(t.get('user'))) for t in c['targets']], 'rows': rows, 'approver': is_appr(r), 'appr_groups': EXP.approver_groups_of(r['u']['name']), 'me': r['u']['name'], 'max_mb': c['max_mb'], 'keep_days': c['keep_days'], 'send_hours': c['send_hours']}, **({'rules': EXP.rules(), 'rule_warnings': EXP.rule_warnings(), 'groups': [g['name'] for g in S.groups()], 'hooks': [{'id': h['id'], 'name': h['name']} for h in hooks_public()]} if adm_(r, 'export') else {})))


@need('operator')
async def exp_post(r):
    b = await r.json(); op = b.get('op'); me_ = r['u']['name']; adm = adm_(r, 'export')
    if op == 'new': return J(await off(EXP.new, me_, b.get('items') or [], b.get('sr'), b.get('reason'), b.get('target'), exp_files, world.W.get() or ''))
    if op == 'rules':      # 반출 결재 규칙(요청자 그룹 → 승인자 그룹 · 웹훅 목적지): 관리자만
        if not adm: return J({'error': 'Only administrators can change export approval rules'}, 403)
        R = await off(EXP.put_rules, b.get('rules') or []); S.audit(me_, 'export.rules', rules=json.dumps(R, ensure_ascii=False)[:900])
        return J({'rules': R, 'warnings': await off(EXP.rule_warnings)})
    if op in ('approve', 'reject'): return J(await off(EXP.decide, b.get('id'), me_, op == 'approve', b.get('note'), is_appr(r)))
    if op == 'send': return J(await off(EXP.start, b.get('id'), me_, b.get('pw') or None, (b.get('user') or '').strip() or None))
    if op == 'cancel': return J(await off(EXP.cancel, b.get('id'), me_, adm))
    if op == 'delete':      # 끝난 요청의 기록(과 남은 묶음)을 지운다: 관리자만. 진행 중(Requested · Approved · Sending)은 지우지 않는다
        if not adm: return J({'error': 'Only administrators can delete export request records'}, 403)
        return J({'deleted': await off(EXP.delete, [str(i) for i in (b.get('ids') or [])][:500], me_)})
    raise ValueError('Invalid request')


@need('viewer')
async def exp_live(r):
    x = EXP.live_view()
    if not adm_(r, 'export'): x['rows'] = {i: z for i, z in x['rows'].items() if wexp((lambda q: q[0]['w'] if q else '')(S.q('select w from export where id=?', i)))}
    if not op_(r, 'export'):
        for z in x['rows'].values(): z['dest'] = ''      # 업로드 폴더는 운영자 이상만
    return J(x)      # 전송 중 진행(단계 · 바이트 · 속도 · ETA)과 Proxy 종류. Export Requests 흐름 그림이 전송 중에만 1초마다 읽는다


def lvf(r, feat, wld=0):
    """처리기 안의 판단(QA r2 결함 4 · 7): 그 동작이 속한 기능 feat 에서 이 사용자의 수준(0 none · 1 read · 2 execute · 3 full). wld 0 = 지금 세계"""
    u = r['u']; return RBA.level(u, feat, world.W.get() if wld == 0 else wld, lambda: S.user_groups(u['name']))


def adm_(r, feat): return lvf(r, feat) >= 3


def op_(r, feat): return lvf(r, feat) >= 2


def adm_all(r):
    """모든 세계에 걸친 동작(모든 세계 긴급 정지): NSX 인스턴스별 기능 전부 Full(모든 세계 기준)"""
    return all(lvf(r, f, None) >= 3 for f in RB_.FKEYS if f not in RB_.GLOBAL)


def wexp(w):
    """내보내기 요청을 지금 세계에서 볼 수 있나: 세계가 없거나(NSX 하나) 같은 세계. 세계 표시 없는 예전 행은 첫 세계 것으로 본다"""
    k = world.W.get()
    if k is None or not world.active(FAB): return True
    return (w or world.keys(FAB)[0]) == k


@need('operator')
async def exp_man(r):
    if not adm_(r, 'export') and not wexp(EXP.get(r.match_info['id']).get('w')): raise ValueError('Request not found')      # 다른 세계 요청의 묶음 목록(파일 이름)을 보이지 않는다
    return J(await off(EXP.manifest, r.match_info['id']))


@need('admin')
async def exp_conf(r):
    if r.method == 'POST':
        b = await r.json()
        if b.get('op') == 'test':      # 저장한 SFTP 암호로 외부 서버에 로그인하므로 감사 로그에 남긴다
            u = r['u']['name']; x = await off(EXP.test, b.get('id'), b.get('pw') or None, (b.get('user') or '').strip() or None, (b.get('accept_fp') or '').strip() or None, u)
            S.audit(u, 'export.test', target=b.get('id'), fp=x.get('fp') or x.get('need_fp'), result='logged in' if x.get('ok') else 'host key not confirmed'); return J(x)
        c = await off(EXP.put_conf, b); S.audit(r['u']['name'], 'export.settings', on=c['on'], targets=len(c['targets']), proxy=c['proxy']['type']); return J(c)
    return J(EXP.conf_public())


@need('viewer')
async def col_list(r): return J({'rows': [z for z in await off(COL.list) if wrec(z)], 'max': {'obj': collect.MAXOBJ, 'dur': collect.MAXDUR, 'iv': collect.MINIV, 'runs': collect.RUNS}})


@need('viewer')
async def calls(r):
    import devices
    n = int(r.query.get('n', 0)); L = [dict(c) for c in list(devices.CALLS) if c['n'] > n or (c.get('v') or 0) > n or c['ms'] is None]; nm = {x['ip']: x['name'] for k in ('edges', 'hosts') for x in (WF().tree_ or {}).get(k, [])} if FAB else {}
    for c in L: c['name'] = nm.get(c['dev'], c['dev'])
    F = wforeign(); L = [c for c in L if not F or (c.get('dev') not in F and str(c.get('dev') or '').split(':')[0] not in F)]
    return J({'n': devices.CSEQ[0], 't': time.time(), 'calls': L[-200:]})


@need('operator')
async def col_post(r):
    b = await r.json(); u = r['u']['name']; await ready()
    if b.get('stop') and not wrec(COL.doc(b['stop'])): raise ValueError('Collection not found')      # QA A-12
    if b.get('delete') and any(not (S.q('select doc from coll where id=?', str(i)) and wrec(json.loads(S.q('select doc from coll where id=?', str(i))[0]['doc']))) for i in b['delete']): raise ValueError('Collection not found')
    if b.get('stop'): COL.doc(b['stop']); COL.stop(b['stop']); S.audit(u, 'collect.stop', id=b['stop']); return J({'ok': 1})
    if b.get('delete'):
        ids = [str(i) for i in b['delete']][:200]
        if not adm_(r, 'live') and any(S.q('select 1 from coll where id=? and who<>?', i, u) for i in ids): return J({'error': 'You can delete only collections that you started. Ask an administrator to delete the others'}, 403)
        if any(i in COL.run for i in ids): return J({'error': 'A selected collection is still running. Stop it first'}, 409)
        n = await off(COL.delete, ids); S.audit(u, 'collect.delete', n=n, ids=' '.join(ids[:20])); return J({'deleted': n})
    room()
    i = await off(COL.start, u, b); d = COL.doc(i); S.audit(u, 'collect.start', id=i, targets=[o['name'] for o in d['objs']], items=d['items'], minutes=d['dur'] // 60, interval=d['iv']); return J({'id': i})


@need('viewer')
async def col_get(r):
    i, q = r.match_info['id'], r.query
    if world.W.get() is not None:
        z = S.q('select doc from coll where id=?', i)
        if z and not wrec(json.loads(z[0]['doc'])): raise ValueError('Collection not found')
    if q.get('obj'): return J(await off(COL.series, i, q['obj']))
    if q.get('log'):
        if not op_(r, 'live'): return J({'error': 'Permission denied'}, 403)      # 수집한 장비 로그(auth.log 등)는 Operator 이상
        return J({'text': await off(COL.log, i, q['log'])})
    if q.get('zip') or q.get('f'):
        fm = 'csv' if q.get('f') == 'csv' else 'xlsx'; d_ = COL.doc(i)
        return dl(await off(COL.export, i, fm), fname('Lynceus-collection', d_.get('name'), time.strftime('%Y-%m-%d_%H%M', time.localtime(d_['t']))), 'xlsx' if fm == 'xlsx' else 'zip')
    return J(await off(COL.result, i))


async def halt_all(quiet=False):
    """장비에서 도는 것을 모두 멈춘다: 실시간 화면, 캡처, esxtop, 열린 연결."""
    n = {'live': len(LIVE), 'captures': len(C.run)}
    if not quiet: REC.stop(list(REC.on.keys()))      # 꺼질 때(quiet)는 녹화를 남겨 두고, 화면은 다시 켜지면 스스로 다시 연결한다
    for L in list(LIVE.values()):
        for w in list(L):
            try:
                if not quiet: await w.send_json({'t': time.time(), 'stopped': 'Stopped in Running Tasks (Stop all)'})
                await w.close()
            except Exception: pass
    for z in TERMS.values(): z['stop'] = True
    n['logs'] = len(TAILS); n['runs'] = len(RUNS)
    for k in list(TAILS): await tail_stop(k, 'Stopped in Running Tasks (Stop all)')      # 로그 스트림: 장비의 tail까지 끝내고 장비 작업 대장에서 뺀다
    for k in list(RUNS): run_stop(k)
    if 'BUN' in globals():      # 지원 번들도(장비 쪽 정리는 번들 스레드가 한다)
        n['bundles'] = 0
        for r_ in BUN.s.q("select id from bundle where state in ('queued','running')"):
            try: BUN.cancel(r_['id'], 'system', True); n['bundles'] += 1
            except Exception: pass
    if 'INFLIGHT' in globals(): n['inflight'] = len(INFLIGHT)      # Device commands · TEP MTU · Traceflow: 장비 쪽 시간 제한(75 s 이하)으로 스스로 끝난다
    for tk in list(HQ['wait']): tk['cancel'] = 'Stopped in Running Tasks (Stop all)'      # 줄 서 있던 Health Check도
    LIVE.clear()                                     # 읽기 고리가 바로 끝나고 실행 중인 작업에서도 바로 빠진다
    if not quiet:
        for k in list(core_live()): CORESTOP[k] = time.time(); n['live'] += 1
        CORE.clear()
    for d in C.run.values(): d['stop'] = True
    COL.stop(skip=1)
    if FAB and getattr(FAB, 'hstop', None): FAB.hstop.set()
    if FAB and SY['run']: FAB.sstop.set()
    if FAB:
        for t in FAB.tops.values(): t.stop = True
    for _ in range(60):
        if not C.run and not COL.run and not TAILS and not RUNS: break
        await asyncio.sleep(.5)
    await asyncio.sleep(1.5)
    return n


def tf_sweep():
    """Verify clean state(사용자가 누름): 우리가 만든 Traceflow 객체가 남아 있으면 지운다. NSX마다 목록을 끝까지 읽는다."""
    n = 0
    try:
        for g in FAB.fabs:
            for t in g.nsx.all('/policy/api/v1/infra/traceflows'):      # 다른 사람이 만든 Traceflow가 많아도 우리 것을 모두 찾게(페이지 끝까지)
                if str(t.get('id', '')).startswith('nsx-ts-%s-' % JOBS.inst) and t['id'] not in diag.TF_LIVE: g.nsx.req('DELETE', '/policy/api/v1/infra/traceflows/' + t['id']); n += 1
            for z in tf_q('select tid from tfleft where mgr=?', g.nsx.b):      # 이 NSX는 끝까지 확인했다: 대장에 남은 것(이미 없거나 방금 지움)을 뺀다
                if z['tid'] not in diag.TF_LIVE: tf_q('delete from tfleft where tid=?', z['tid'])
            for tid in [t for t, h in list(diag.TF_LEFT.items()) if h is g or getattr(getattr(h, 'nsx', None), 'b', None) == g.nsx.b]:      # 사용자가 Verify: 이 NSX의 남은 것을 끝까지 지웠다 — 멈춘 재시도도 푼다
                if tid not in diag.TF_LIVE: diag.TF_LEFT.pop(tid, None); TF_RETRY.pop(tid, None)
    except Exception: return None
    return n


def tf_q(sql, *a):
    """Traceflow 대장(tfleft): 이 어플라이언스가 만들고 아직 지웠다고 확인하지 못한 Traceflow. 대장을 못 읽어도 진단은 멈추지 않는다"""
    try:
        S.q('create table if not exists tfleft(tid text primary key, mgr text, t real)'); return S.q(sql, *a) or []
    except Exception: return []


def tf_rec(tid, f, on):
    if on: tf_q('insert or replace into tfleft values(?,?,?)', tid, f.nsx.b, time.time())
    else: tf_q('delete from tfleft where tid=?', tid)


diag.TF_REC = tf_rec


def tf_left():
    """재시작 뒤 자동 정리(SCN-T1): 대장에 남은 Traceflow만 ID로 지운다. 대장이 비어 있으면 어느 NSX에도 접속하지 않는다.
    돌려주는 값: 지운 수 · 이미 없던 수 · 지우지 못한 것(이유). 못 지운 것은 대장에 남아 다음 확인 때 다시 시도한다"""
    out = {'deleted': 0, 'gone': 0, 'failed': []}
    rows = [z for z in tf_q('select tid, mgr from tfleft') if z['tid'] not in diag.TF_LIVE]
    if not rows: return out
    by = {g.nsx.b: g for g in (getattr(FAB, 'fabs', None) or [FAB]) if g and getattr(g, 'nsx', None)}
    for z in rows:
        g = by.get(z['mgr'])
        if not g:
            out['failed'].append({'tid': z['tid'], 'mgr': z['mgr'], 'error': 'This NSX Manager is no longer registered, so the Traceflow object could not be deleted. Delete it on the NSX Manager'}); tf_q('delete from tfleft where tid=?', z['tid']); continue
        try: g.nsx.req('DELETE', '/policy/api/v1/infra/traceflows/' + z['tid']); out['deleted'] += 1; tf_q('delete from tfleft where tid=?', z['tid'])
        except Exception as e:
            if ' 404 ' in str(e): out['gone'] += 1; tf_q('delete from tfleft where tid=?', z['tid'])
            else: out['failed'].append({'tid': z['tid'], 'mgr': z['mgr'], 'error': (str(e) or type(e).__name__)[:200]})
    return out


_IPN = {}


def ipnames(f):
    """Edge · 호스트의 주소 → 이름. 인벤토리를 바꿀 때(동기화 시각 · 개체 수)만 다시 만든다: /api/conn이 4초마다 모든 탭에서 부른다(P8)"""
    if not f: return {}
    k = (id(f), id(f.idx), len(f.idx), (getattr(f, 'tree_', None) or {}).get('t'))
    if _IPN.get('k') != k: _IPN.update(k=k, v={x['ip']: x['name'] for x in list(f.idx.values()) if x.get('kind') in ('edge', 'host') and x.get('ip')})
    return _IPN['v']


def act_state():
    f = WF(); nm = ipnames(f); now = time.time(); KN = {'edge': 'Edge CLI', 'edge2': 'Edge CLI', 'edgeroot': 'Edge root', 'host': 'ESX root'}
    FS = getattr(f, 'fabs', [f]) if f else []                 # NSX를 여러 대 등록하면 NSX마다 연결이 따로 있다
    def nm_(i): x = f.idx.get(i[4:] if i.startswith('top:') else i) if f else None; return (label(x) if x and x.get('kind') in ('lif', 'vnic') else (x or {}).get('name')) or i
    def dip(i):                                                # 실시간 읽기 대상이 쓰는 장비 IP
        x = f.idx.get(i[4:] if i.startswith('top:') else i) if f else None
        if not x: return None
        if x.get('kind') in ('edge', 'host'): return x.get('ip')
        h = x.get('host'); return x.get('edge') or x.get('edge_ip') or x.get('host_ip') or ((f.idx.get(h) or {}).get('ip') if isinstance(h, str) else None)
    keep = {}                                                  # 장비 IP -> 그 연결을 쓰는 실행 중 작업
    for i in LIVE: ip = dip(i); ip and keep.setdefault(ip, []).append(['esxtop' if i.startswith('top:') else 'Live values', nm_(i)])
    for (e, u) in core_live(): ip = dip(e); ip and keep.setdefault(ip, []).append(['Edge Cores', nm_(e)])
    for d in list(COL.run.values()):
        for o in d['objs']: ip = dip(o.get('id', '')); ip and keep.setdefault(ip, []).append(['Timed collection', o['name']])
    idle_s = sett()['idle_s']
    def row(dev, ip, kind, s, busy):
        idle = round(now - s.last); u = keep.get(ip, [])
        return {'dev': dev, 'ip': ip, 'kind': kind, 'idle': idle, 'busy': busy, 'by': u, 'left': None if busy or u else max(0, idle_s - idle)}
    conns = []
    for g in FS:
        conns += [row(nm.get(ip, ip), ip, KN.get(k, k), s, s.busy) for (k, ip), s in list(g.conns.items()) if s.t and s.t.is_active()]
        conns += [row('NSX Manager', c.host, 'Central CLI', c, c.busy) for c in g.centrals if c.t and c.t.is_active()]      # NSX Manager 경유 CLI 세션(여럿)
    if f: conns += [row(v.c.get('name') or v.c['addr'], v.c['addr'], 'vCenter API', v, v.busy) for v in list(f.vcs.values()) if v.s]
    live = [{'id': 'live:' + i, 'name': nm_(i), 'kind': 'esxtop' if i.startswith('top:') else 'Live values', 'viewers': len(w), 'who': WHO.get(i, ''), 'since': SINCE.get(i), 'rec': (('top', i[4:]) if i.startswith('top:') else ('live', i)) in REC.on} for i, w in LIVE.items()]
    live += [{'id': 'core:%s|%s' % (e, u), 'name': nm_(e), 'kind': 'Edge Cores', 'viewers': 1, 'who': u, 'since': v['since'], 'rec': ('core', e) in REC.on} for (e, u), v in core_live().items()]
    live += [{'id': 'col:' + d['id'], 'name': ', '.join(o['name'] for o in d['objs']), 'kind': 'Timed collection', 'viewers': 0, 'who': d['who'], 'since': d['t'], 'rec': True} for d in list(COL.run.values())]
    live += [{'id': 'term:' + z['id'], 'name': z['dev'], 'kind': 'Terminal (%s)' % z['login'], 'viewers': 1, 'who': z['who'], 'since': z['since'], 'rec': False} for z in list(TERMS.values())]
    live += [{'id': 'tail:' + z['id'], 'name': '%s · %s' % (z['dev'], z['log'] if isinstance(z['log'], str) else ', '.join(z['log'])), 'kind': 'Log stream', 'viewers': 1, 'who': z['who'], 'since': z['since'], 'rec': False, '_wk': z.get('w', '1'), 'dev': z['dev'], 'log': z['log']} for z in list(TAILS.values())]
    live += [{'id': 'run:' + z['id'], 'name': z['dev'], 'kind': z['kind'], 'viewers': 1, 'who': z['who'], 'since': z['since'], 'rec': False, '_wk': z.get('w', '1')} for z in list(RUNS.values())]      # _wk: 이 작업을 시작한 세계(wscrub 가 다른 세계 줄을 뺀다 — 장비 이름만 있고 주소가 없는 줄)
    live += [{'id': 'health:' + tk['id'], 'name': 'Health Check', 'kind': 'Health Check' + (' (queued)' if tk is not HQ['cur'] else ''), 'viewers': 1, 'who': tk['who'], 'since': tk['t'], 'rec': False} for tk in ([HQ['cur']] if HQ['cur'] else []) + list(HQ['wait'])]
    caps = [{'id': d['id'], 'who': d['who'], 'points': len(d['points']), 'left': max(0, round(d['t'] + d['secs'] - now)), 'since': d['t']} for d in C.run.values()]
    jobs = [dict(j, name=nm.get(j['dev'], j['dev'])) for j in JOBS.rows()]
    spans = [{'dev': nm.get(x['edge'], x['edge']), 'sid': x['sid']} for x in S.q('select * from span')]
    return {'conns': conns, 'live': live, 'caps': caps, 'jobs': jobs, 'spans': spans, 'sync': SY['run'], 'idle_s': idle_s, 'live_min': sett()['live_min']}


# ── Running Tasks v2: 활동 · 장비 흔적 · 확인 상태(static/tasks.js) ──
def act_v2(st):
    """act_state()를 넓힌다. activities: 사용자가 시작한 일 하나 = 한 줄(대상 장비 · 시작한 사람 · 장비 쪽에서 스스로 끝나는 시각 · 흔적).
    orphans: 대장에 남았지만 이 실행이 돌리고 있지 않은 장비 작업. verification: 24시간 안에 닿은 장비의 확인 상태. kpi: 머리 타일 숫자"""
    f = WF(); now = time.time(); idx = f.idx if f else {}
    ipn = ipnames(f)
    def dev_of(oid):
        x = idx.get(oid[4:] if oid.startswith('top:') else oid)
        if not x: return None
        if x.get('kind') in ('edge', 'host'): return x.get('ip')
        h = x.get('host'); return x.get('edge') or x.get('edge_ip') or x.get('host_ip') or ((idx.get(h) or {}).get('ip') if isinstance(h, str) else None)
    T = lambda ip: [{'dev': ipn.get(ip, ip), 'ip': ip}] if ip else []
    jobs = st.get('jobs') or []; run_jobs = [j for j in jobs if j.get('running')]; used = set()
    def procs(match):
        o = []
        for j in run_jobs:
            if j['tag'] in used or not match(j): continue
            used.add(j['tag']); o.append({'dev': j.get('name') or j['dev'], 'ip': j['dev'], 'tag': j['tag'], 'what': calllabel.job(j['what']), 'expires': j['expires']})      # 화면 이름(원문 명령 대신)
        return o
    TK = {'Live values': 'live', 'esxtop': 'esxtop', 'Edge Cores': 'core', 'Timed collection': 'collection', 'Log stream': 'log', 'Health Check': 'health', 'Health Check (queued)': 'health', 'NUMA move rate': 'numa'}
    acts = []
    tails = globals().get('TAILS') or {}; runs = globals().get('RUNS') or {}; caps = getattr(C, 'run', {}) or {}; cols = getattr(COL, 'run', {}) or {}
    for l in st.get('live') or []:
        i = l['id']; kind = l.get('kind') or ''; ty = TK.get(kind, 'terminal' if kind.startswith('Terminal') else 'run'); tg, ends, pr, nsx, st_ = [], None, [], [], 'queued' if kind.endswith('(queued)') else 'running'
        if i.startswith('live:'):
            o = i[5:]; tg = T(dev_of(o)); ends = (l.get('since') or now) + globals().get('LIVEMAX', 4 * 3600)
            if o.startswith('top:'): pr = procs(lambda j, ip=(tg[0]['ip'] if tg else None): j['what'] == 'esxtop' and j['dev'] == ip); ends = min([p['expires'] for p in pr] or [ends])
            pk_ = [z for z in list((globals().get('PARK') or {}).values()) if z.get('i') == (o[4:] if o.startswith('top:') else o)]      # 뒤에 둔(park) 화면: 모든 화면이 뒤에 있으면 '뒤에서 실행 중', 고정(keep)이면 '고정'
            if pk_ and len(pk_) >= (l.get('viewers') or 0):
                st_ = 'pinned' if any(z.get('keep') for z in pk_) else 'background'
                if st_ == 'background' and globals().get('park_min'): ends = min(ends, min(z['t'] for z in pk_) + park_min() * 60)
        elif i.startswith('core:'): tg = T(dev_of(i[5:].partition('|')[0]))
        elif i.startswith('col:'):
            d = cols.get(i[4:]) or {}; ips = []
            for o in d.get('objs') or []:
                ip = dev_of(o.get('id', ''))
                if ip and ip not in ips: ips.append(ip)
            tg = [t for ip in ips for t in T(ip)]; ends = (d.get('t') or l.get('since') or now) + (d.get('dur') or 0) if d.get('dur') else None
        elif i.startswith('tail:'):
            z = tails.get(i[5:]) or {}; tg = T(z.get('ip')); pr = procs(lambda j, t=z.get('tag'): j['tag'] == t); ends = min([p['expires'] for p in pr] or [None]) if pr else (l.get('since') or now) + globals().get('LOGMAX', 3600)
        elif i.startswith('term:'):
            tg = [{'dev': l.get('name'), 'ip': next((ip for ip, n in ipn.items() if n == l.get('name')), '')}]; ends = (l.get('since') or now) + globals().get('TERMMAX', 4 * 3600)
        elif i.startswith('run:'):
            z = runs.get(i[4:]) or {}; s_ = z.get('ssh'); tg = T(getattr(s_, 'host', None)); ends = z.get('ends')
        elif i.startswith('health:'): tg = []
        acts.append({'id': i, '_wk': l.get('_wk'), 'type': ty, 'kind': kind, 'name': l.get('name') or '', 'targets': tg, 'who': l.get('who') or '', 'since': l.get('since'), 'ends': ends, 'state': st_,
                     'rec': bool(l.get('rec')), 'viewers': l.get('viewers'), 'stoppable': True, 'footprint': {'procs': pr, 'files': [], 'nsx': nsx, 'conns': []}})
    spans = S.q('select * from span')
    for c in st.get('caps') or []:
        d = caps.get(c['id']) or {}; pts = d.get('points') or []; ips = []
        for p in pts:
            if p.get('dev') and p['dev'] not in ips: ips.append(p['dev'])
        pr = procs(lambda j, ips=ips: j['what'].startswith('Packet capture') and j['dev'] in ips)
        nsx = [{'dev': ipn.get(z['edge'], z['edge']), 'what': 'Edge capture session %s (span-%s)' % (z['sid'], z['sid'])} for z in spans if z['edge'] in ips]
        acts.append({'id': 'cap:' + c['id'], 'type': 'capture', 'kind': 'Packet capture', 'name': '%d point%s' % (len(pts), '' if len(pts) == 1 else 's') + (' · ' + ', '.join(p.get('name', '') for p in pts[:3]) if pts else ''), 'targets': [t for ip in ips for t in T(ip)], 'who': c.get('who') or '', 'since': c.get('since'),
                     'ends': (d.get('t') or c.get('since') or now) + (d.get('secs') or 0) + 30, 'state': 'stopping' if d.get('stop') else 'running', 'rec': True, 'viewers': None, 'stoppable': True, 'footprint': {'procs': pr, 'files': [], 'nsx': nsx, 'conns': []}})
    B_ = globals().get('BUN')
    if B_:
        try:
            for r_ in S.q("select id,t,who,kind,name,addr,state,t0 from bundle where state in ('queued','running')"):
                pr = procs(lambda j, ip=r_['addr']: j['what'] == 'vm-support bundle' and j['dev'] == ip)
                lim = getattr(__import__('bundles'), 'MAXS', {}).get(r_['kind'])
                acts.append({'id': 'bundle:' + r_['id'], 'type': 'bundle', 'kind': 'Support bundle', 'name': r_['name'], 'targets': T(r_['addr']) if r_['kind'] == 'host' else [{'dev': r_['name'], 'ip': r_['addr']}], 'who': r_['who'], 'since': r_['t0'] or r_['t'],
                             'ends': (r_['t0'] + lim) if r_['t0'] and lim else None, 'state': r_['state'], 'rec': False, 'viewers': None, 'stoppable': True,
                             'footprint': {'procs': pr, 'files': [], 'nsx': [{'dev': r_['name'], 'what': 'Support bundle job on the device API (deleted after download)'}] if r_['kind'] in ('mgr', 'edge', 'vc') else [], 'conns': []}})
        except Exception: pass
    E_ = globals().get('EXP')
    for i_ in list(getattr(E_, 'prog', {}) or {}):
        try:
            r_ = S.q('select id,who,sr,sent,t from export where id=?', i_)[0]
            acts.append({'id': 'export:' + i_, 'type': 'export', 'kind': 'Export upload', 'name': 'SR %s' % r_['sr'], 'targets': [], 'who': r_['who'], 'since': r_['t'], 'ends': None, 'state': 'running', 'rec': False, 'viewers': None, 'stoppable': False, 'footprint': {'procs': [], 'files': [], 'nsx': [], 'conns': []}})
        except Exception: pass
    for z in list(globals().get('INFLIGHT', {}).values()):      # 짧은 장비 작업(Device Commands · MTU 시험 · Traceflow)을 등록하는 곳이 있으면
        acts.append(dict({'state': 'running', 'rec': False, 'viewers': None, 'stoppable': False, 'footprint': {'procs': [], 'files': [], 'nsx': [], 'conns': []}}, **z))
    left = [j for j in run_jobs if j['tag'] not in used]      # 도는 작업인데 위 활동과 짝이 없는 것(예: 다른 세션이 띄운 작업): 따로 한 줄
    for j in left:
        acts.append({'id': 'job:' + j['tag'], 'type': 'device', 'kind': calllabel.job(j['what']), 'name': calllabel.job(j['what']), 'targets': T(j['dev']), 'who': j.get('who') or '', 'since': j['t'], 'ends': j['expires'], 'state': 'running', 'rec': False, 'viewers': None, 'stoppable': False,
                     'footprint': {'procs': [{'dev': j.get('name') or j['dev'], 'ip': j['dev'], 'tag': j['tag'], 'what': calllabel.job(j['what']), 'expires': j['expires']}], 'files': [], 'nsx': [], 'conns': []}})
    for c in st.get('conns') or []:
        for a in acts:
            if any(t.get('ip') == c['ip'] for t in a['targets']): a['footprint']['conns'].append({'dev': c['dev'], 'ip': c['ip'], 'kind': c['kind']})
    capdev = {p.get('dev') for d in caps.values() for p in d.get('points') or []}
    orph = [dict(j, kind_label={'host': 'ESX root', 'edgeroot': 'Edge root'}.get(j['kind'], j['kind']), what=calllabel.job(j['what'])) for j in jobs if not j.get('running')]
    orph += tf_stuck()
    orph += [{'tag': '', 'dev': z['edge'], 'name': ipn.get(z['edge'], z['edge']), 'kind': 'edgeroot', 'kind_label': 'Edge CLI', 'what': 'Edge capture session %s (span-%s)' % (z['sid'], z['sid']), 't': None, 'who': '', 'note': '', 'expires': None, 'expired': True, 'running': False, 'span': z['sid']} for z in spans if z['edge'] not in capdev]
    ver = JOBS.vstate() if hasattr(JOBS, 'vstate') else {'last': None, 'touched': [], 'verified': 0, 'unverified': len(orph), 'green': not orph}
    for v in ver.get('touched') or []: v['name'] = ipn.get(v['dev'], v['dev'])
    ver['green'] = bool(ver.get('green')) and not orph
    lv = getattr(JOBS, 'last_verify', None)
    if lv: ver['report'] = {k: lv.get(k) for k in ('t', 'who', 'checked', 'unverified', 'clean', 'nothing_touched', 'traceflows', 'tf_failed')}
    if lv and lv.get('tf_failed'): ver['green'] = False; ver['tf_failed'] = len(lv['tf_failed'])      # QA OPS-R5: 마지막 확인(시작 시 자동 포함)에서 Traceflow를 지우지 못했으면 clean=False와 같은 판정 — 머리글을 녹색으로 두지 않는다
    fp = {p['ip'] for a in acts for p in a['footprint']['procs']} | {z['dev'] for z in orph} | {z['edge'] for z in spans}
    st.update(v=2, activities=acts, orphans=orph, verification=ver, kpi={'activities': len(acts), 'footprint_devices': len(fp), 'unverified': ver.get('unverified', 0), 'conns': len(st.get('conns') or [])})
    return st


def act_count():
    """머리 칩 · Overview가 쓰는 '실행 중' 숫자: Running Tasks의 활동 수와 같은 원천"""
    try: return len(act_v2(act_state())['activities'])
    except Exception: return None


def stop_worlds():
    """모든 세계 긴급 정지 전 세계마다 보이는 작업 수 {세계: 개수}(감사 기록용). 세계가 없으면 {'1': 전체}"""
    if not (FAB and world.active(FAB)): return {'1': len(act_v2(act_state()).get('activities') or [])}
    o = {}
    for k in world.keys(FAB):
        tok = world.W.set(k)
        try: o[k] = len(wscrub(act_v2(act_state())).get('activities') or [])
        finally: world.W.reset(tok)
    return {k: v for k, v in o.items() if v}


async def act_verify2(r, b, f):
    """'깨끗함 확인' · '모두 멈춤' · 장비 한 대 확인. 장비마다 결과를 돌려준다. clean=True 는 확인한 장비가 있고, 확인 못 한 장비 ·
    남은 대장 작업 · NSX 확인 실패가 하나도 없을 때만"""
    u = r['u']['name']; a = b.get('action'); rep = {'action': a}
    B_ = globals().get('BUN')
    allw = a == 'stop' and (adm_all(r) or world.W.get() is None)      # QA 결정: 모든 세계 긴급 정지는 관리자만. 운영자는 지금 세계 작업만(stop_sel 과 같은 기준)
    if a == 'stop' and not allw:
        ids = [z['id'] for z in (await off(lambda: wscrub(act_v2(act_state())))).get('activities') or []]
        rep['scope'] = 'world'; rep['stopped'] = {'selected': await stop_keys(r, ids)}
    elif a == 'stop':
        rep['scope'] = 'all'; rep['worlds'] = await off(stop_worlds)
        if B_:      # 지원 번들도 멈춘다(장비 쪽 정리는 번들 스레드가 하고, 끝날 때까지 30초 기다린다)
            for z in S.q("select id from bundle where state in ('queued','running')"):
                try: B_.cancel(z['id'], u, True)
                except Exception: pass
        rep['stopped'] = await halt_all()
        for _ in range(60):
            if not B_ or not S.q("select 1 from bundle where state in ('queued','running') limit 1"): break
            await asyncio.sleep(.5)
    def chk():
        if a == 'verify_dev':
            d, k = str(b.get('dev') or ''), str(b.get('kind') or 'host')
            if k == 'edge': k = 'edgeroot'
            if k not in ('host', 'edgeroot') or not d: raise ValueError('Select a device')
            out = []
            for j in [j for j in JOBS.rows() if not j['running'] and j['dev'] == d]: out.append(dict(dev=j['dev'], what=j['what'], **(JOBS.end(j['tag']) or {})))
            try:
                x = JOBS.verify(d, k); x['state'] = 'left' if x.get('left') or x.get('files_left') else 'cleaned' if x.get('found') or x.get('files') else 'clean'
                hasattr(JOBS, 'mark') and JOBS.mark(d, k, 'clean' if x['state'] != 'left' else 'error', 'still running after kill' if x['state'] == 'left' else '')
            except Exception as e:
                x = {'dev': d, 'kind': k, 'state': 'unverified', 'error': str(e)[:200] or type(e).__name__}; hasattr(JOBS, 'mark') and JOBS.mark(d, k, 'unverified', x['error'])
            v = {'devices': [x], 'jobs': out, 'checked': int(x['state'] in ('clean', 'cleaned')), 'unverified': int(x['state'] not in ('clean', 'cleaned')), 'clean': x['state'] in ('clean', 'cleaned') and not any(z.get('error') for z in out), 'nothing_touched': False}
        else:
            extra = sorted({(ip, k) for g in getattr(f, 'fabs', [f]) for (k, ip), s in list(g.conns.items()) if k in ('host', 'edgeroot') and s.t and s.t.is_active()})
            if hasattr(JOBS, 'verify_all'): v = JOBS.verify_all(extra=extra, who=u)
            else:
                out = JOBS.sweep(); devs = []
                for ip, k in extra:
                    try: devs.append(dict(JOBS.verify(ip, k), state='clean'))
                    except Exception as e: devs.append({'dev': ip, 'kind': k, 'state': 'unverified', 'error': str(e)})
                bad = [z for z in devs if z['state'] == 'unverified']
                v = {'devices': devs, 'jobs': out, 'checked': len(devs) - len(bad), 'unverified': len(bad), 'clean': bool(devs) and not bad, 'nothing_touched': not devs}
        sp = C.cleanup_stale(); return v, len(sp), len(S.q('select 1 from span'))
    v, rep['spans'], spl = await off(chk)
    rep['traceflows'] = await off(tf_sweep) if a != 'verify_dev' else 0
    ipn = {x['ip']: x['name'] for x in (f.idx.values() if f else []) if x.get('kind') in ('edge', 'host') and x.get('ip')}
    for z in v['devices']: z['name'] = ipn.get(z['dev'], z['dev'])
    jl = [z for z in v['jobs'] if z.get('error')]
    why = []
    if v['unverified']: why += ['%s: %s' % (z['name'], z.get('error') or 'still running after kill') for z in v['devices'] if z['state'] not in ('clean', 'cleaned')]
    if jl: why += ['%s %s: %s' % (ipn.get(z['dev'], z['dev']), z.get('what', ''), z['error']) for z in jl]
    if rep['traceflows'] is None: why.append('NSX Manager: the Traceflow objects could not be listed')
    if spl: why.append('%d Edge capture session(s) could not be removed' % spl)
    rep.update(devices=v['devices'], jobs=v['jobs'], checked=v['checked'], unverified=v['unverified'] + len(jl) + (rep['traceflows'] is None) + bool(spl), nothing_touched=v.get('nothing_touched', False), why=why[:20])
    rep['clean'] = bool(v['clean']) and not jl and rep['traceflows'] is not None and not spl
    if a == 'stop': n0 = f.opened(); await off(f.reap, -1, True); rep['closed'] = max(0, n0 - f.opened())
    S.audit(u, 'activity.' + a, **{k: (len(z) if isinstance(z, list) else z) for k, z in rep.items() if k not in ('why',)})
    rep['state'] = wscrub(act_v2(act_state())); return rep      # 응답 속 작업 목록도 GET 과 같게 지금 세계 것만


@need('viewer')
async def act_get(r): return J(await off(lambda: wscrub(act_v2(act_state()))))


async def stop_keys(r, keys):
    """Running Tasks 키 목록을 멈춘다(지금 세계의 것만, stopmine). 멈춘 개수"""
    n = 0; FK = {'live': 'live', 'core': 'live', 'col': 'live', 'tail': 'live', 'run': 'trace', 'health': 'health', 'bundle': 'bundle', 'cap': 'capture', 'term': 'terminal'}      # 작업 종류 → 기능(QA r2 결함 7: 멈출 수 있는지는 그 작업의 기능 Execute 이상)
    for k in [str(z) for z in keys][:200]:
        f_ = FK.get(k.split(':', 1)[0])
        if f_ and not op_(r, f_): continue
        if not await off(stopmine, k): continue      # 다른 세계의 작업은 멈추지 않는다(없는 것과 같게)
        if k.startswith('live:'):
            i = k[5:]; await off(REC.stop, [('top', i[4:]) if i.startswith('top:') else ('live', i)])
            for w in list(LIVE.get(i, ())):
                try: await w.send_json({'t': time.time(), 'stopped': 'Stopped in Running Tasks by %s' % r['u']['name']}); await w.close()
                except Exception: pass
            LIVE.pop(i, None); WAKE.get(i) and WAKE[i].set(); n += 1
        elif k.startswith('core:'):
            e, _, u = k[5:].partition('|'); CORESTOP[(e, u)] = time.time(); CORE.pop((e, u), None); await off(REC.stop, [('core', e)]); n += 1
        elif k.startswith('col:'): COL.stop(k[4:]); n += 1
        elif k.startswith('term:') and k[5:] in TERMS and adm_(r, 'terminal'): TERMS[k[5:]]['stop'] = True; n += 1      # 웹 터미널은 관리자만 열고, 멈추는 것도 관리자만
        elif k.startswith('tail:') and await tail_stop(k[5:], 'Stopped in Running Tasks by %s' % r['u']['name']): n += 1
        elif k.startswith('run:') and run_stop(k[4:]): n += 1
        elif k.startswith('health:'):
            for tk in ([HQ['cur']] if HQ['cur'] else []) + list(HQ['wait']):
                if tk['id'] != k[7:]: continue
                tk['cancel'] = 'Stopped in Running Tasks by %s' % r['u']['name']; n += 1
                if tk is HQ['cur'] and getattr(FAB, 'hstop', None): FAB.hstop.set()
        elif k.startswith('bundle:') and globals().get('BUN'):      # tasks-integration-apply.py
            try: BUN.cancel(k[7:], r['u']['name'], adm_(r, 'bundle')); n += 1
            except Exception: pass
        elif k.startswith('cap:') and k[4:] in C.run: C.run[k[4:]]['stop'] = True; n += 1
    return n


@need('operator')
async def act_post(r):
    b = await r.json(); f = fab(); rep = {}
    if b.get('action') in ('verify', 'verify_dev', 'stop'): return J(await act_verify2(r, b, f))      # Running Tasks v2(tasks-integration-apply.py)
    if b.get('action') == 'stop_sel':                       # 고른 것만 멈춘다: 실시간 읽기(녹화 포함) · 기간 수집 · 캡처
        n = await stop_keys(r, b.get('ids') or [])
        S.audit(r['u']['name'], 'activity.stop', n=n); return J({'stopped': n, 'state': wscrub(act_v2(act_state()))})
    elif b.get('action') == 'close_idle':                     # 지금 아무 작업도 쓰지 않는 연결을 자동 종료 시간을 기다리지 않고 닫는다
        busy_ip = {c['ip'] for c in act_state()['conns'] if c['by']}
        def shut():
            n = 0
            for g in getattr(f, 'fabs', [f]):
                for (k, ip), c in list(g.conns.items()) + [(('central', z.host), z) for z in g.centrals]:
                    if c.t and c.t.is_active() and not c.busy and ip not in busy_ip: c.close(); n += 1
            for v in list(f.vcs.values()):
                if v.s and not v.busy: v.close(); n += 1
            return n
        n = await off(shut); S.audit(r['u']['name'], 'activity.close_idle', n=n); return J({'closed': n, 'state': wscrub(act_v2(act_state()))})
    # verify · verify_dev · stop 은 위의 act_verify2 한 경로만 쓴다(Running Tasks v2: 닿은 장비 전수 확인 + 도는 작업의 장비 포함). 예전 chk() 경로는 합쳐 없앴다
    raise ValueError('Unknown action')


async def down(app):
    await off(COL.suspend_all)
    try: await asyncio.wait_for(halt_all(quiet=True), 40)
    except Exception: pass
    await off(REC.sweep, True)
    if FAB:
        try: await off(FAB.close)
        except Exception: pass


import update as UPD_      # Administration › Software Update: 서명된 업데이트 패키지(.lup) 검증 · 사전 점검 · 적용(root 적용기는 lynceus-update.service) · 되돌리기
UPD = UPD_.Updates(S, VER, BUILD, tasks=lambda: ['%s · %s' % (x.get('kind') or x.get('type') or '', x.get('name') or '') for x in act_v2(act_state())['activities']])
import rootpw as RPW_      # Administration › Users › Appliance root account: OS root 암호(콘솔 로그인 전용) 설정. root 쪽은 업데이트 적용기(action rootpw)
RPW = RPW_.RootPw(S, busy=lambda: UPD.busy_now())


@need('admin')
async def rootpw_get(r): return J(await off(RPW.info))


@need('admin')
async def rootpw_post(r):
    """Set the appliance OS root password, in two steps (SEC-05).
    1. {current, password, confirm}: the administrator types their own Lynceus password again; the new password is checked
       against the policy (10 to 128 characters, no colon) and handed to the root helper, which keeps it root-only and shows a
       confirmation code on the VM console. Nothing is changed. Answer: {id, state: 'confirm', exp}
    2. {do: 'confirm', id, code}: the code read on the VM console. The helper sets the password kept in step 1.
    Audit: who, from where, step and result, never the password or the code"""
    u = r['u']; b = await r.json()
    if not isinstance(b, dict): raise ValueError('Invalid request')
    if b.get('do') == 'confirm':
        try: res = await off(RPW.confirm, u['name'], str(b.get('id') or ''), str(b.get('code') or ''))
        except RPW_.Refused as e:
            S.audit(u['name'], 'os.rootpw', ok=False, step='confirm', code=e.code, error=str(e)[:200], ip=r.remote); return J({'error': str(e), 'code': e.code}, 400)
        S.audit(u['name'], 'os.rootpw', ok=res['ok'], step='confirm', id=res['id'], ssh_root=res['ssh_root'], ip=r.remote, message=res['message'][:200])
        if not res['ok']: return J({'error': res['message'] or 'The root password was not set', 'code': 'failed'}, 400)
        return J(res)
    if not isinstance(b.get('current'), str) or not isinstance(b.get('password'), str): raise ValueError('Enter your current password and the new root password')
    try: S.sessions.pop(await hashed(S.login, u['name'], str(b['current'])[:1024], r.remote), None)      # wrong password: PermissionError (403), counted like a failed login
    except web.HTTPException: raise
    except Exception as e: S.audit(u['name'], 'os.rootpw', ok=False, code='current', error=str(e)[:120], ip=r.remote); raise
    pw = b['password']
    if b.get('confirm') != pw: return J({'error': 'The two root passwords do not match', 'code': 'confirm'}, 400)
    try: res = await off(RPW.start, u['name'], pw)
    except RPW_.Refused as e:
        S.audit(u['name'], 'os.rootpw', ok=False, step='start', code=e.code, error=str(e)[:200], ip=r.remote); return J({'error': str(e), 'code': e.code}, 400)
    finally: pw = b['password'] = b['confirm'] = None
    S.audit(u['name'], 'os.rootpw', ok=res['ok'], step='start', id=res['id'], ip=r.remote, message=res['message'][:200])
    if not res['ok']: return J({'error': res['message'] or 'The root password was not set', 'code': 'failed'}, 400)
    return J(res)


import query as QRY      # Search: vRNI 방식 구조화 검색(읽기 전용). 인벤토리는 메모리의 트리, 세션 · 변경 · 알람 · 기록은 기존 읽기 API를 사용자 세션으로 부른다
QX = QRY.Engine(S, lambda: fab() if FAB else None, 'https://%s:%s' % ('127.0.0.1' if os.environ.get('NT_HOST', '0.0.0.0') in ('0.0.0.0', '::', '') else os.environ['NT_HOST'], os.environ.get('NT_PORT', 8443)), off=off, ai=lambda: globals().get('AIA'))


def app():
    a = web.Application(middlewares=[guard], client_max_size=1 << 17); a.on_response_prepare.append(sechdr); a.on_startup.append(up); a.on_shutdown.append(down); g, p = a.router.add_get, a.router.add_post
    VOICE_.routes(a, need, VOI)
    g('/', index); a.router.add_static('/static', STATIC); p('/api/login', login); p('/api/logout', logout); g('/api/me', me); g('/api/tree', tree); g('/api/worlds', worlds_get); p('/api/world', world_post); g('/api/world/of', world_of); p('/api/worldmeta', worldmeta_post); p('/api/vcworld', vcworld_post); g('/api/caps', caps_get)
    g('/api/sessions/{id}', sessions); g('/api/live/{id}', live); p('/api/cap', cap_start); g('/api/cap', cap_list); p('/api/cap/delete', cap_delete); g('/api/cap/{cid}', cap_get); p('/api/cap/{cid}/stop', cap_stop)
    g('/api/cap/{cid}/compare', cap_compare); g('/api/cap/{cid}/keepalive', cap_ka); g('/api/keepalive/points/{lid}', ka_points); g('/api/cap/{cid}/zip', cap_zip); g('/api/cap/{cid}/{n:\\d+}/packets', cap_packets); g('/api/cap/{cid}/{n:\\d+}.pcap', cap_file)
    g('/api/rbac', rbac_api); p('/api/rbac', rbac_api); g('/api/groups', groups_api); p('/api/groups', groups_api); p('/api/notify/hooks', hooks_post); g('/api/export', exp_get); p('/api/export', exp_post); g('/api/export/{id}/files', exp_man); g('/api/export/live', exp_live); g('/api/export/conf', exp_conf); p('/api/export/conf', exp_conf); g('/api/views/{id}', views); g('/api/view/{id}/{v}', view); g('/api/viewcsv/{id}/{v}', view_csv); g('/api/health', health); p('/api/state/read', state_read); g('/api/health/progress', health_prog); p('/api/health', health_cancel); g('/api/find', find); g('/api/diagnose', diagnose); p('/api/tep', tep); p('/api/trace', trace); g('/api/calls', calls); g('/api/collect', col_list); p('/api/collect', col_post); g('/api/collect/{id}', col_get)
    g('/api/cap/{cid}/{n:\\d+}/tcp', cap_tcp); g('/api/hostkeys', hostkeys); p('/api/hostkeys', hostkeys); p('/api/password', password); g('/api/rootpw', rootpw_get); p('/api/rootpw', rootpw_post)
    g('/api/security', sec_get); p('/api/security/check', sec_check); p('/api/security/audit-ack', sec_audit_ack); p('/api/security/integrity-ack', sec_integ_ack); g('/api/data', data_get); p('/api/data', data_post); g('/api/conf', conf_get); p('/api/conf', conf_put); p('/api/unlock', unlock); g('/api/devlogin', devlogin); p('/api/devlogin', devlogin); g('/api/devcred', devcred); p('/api/edgecli', edgecli); g('/api/hostload/{id}', loadhost); g('/api/ips', iplist); g('/api/sync', sync_get); g('/api/activity', act_get); p('/api/activity', act_post); p('/api/sync', sync_post); g('/api/met', met_objs); g('/api/met/get', met_get); g('/api/met/export', met_export); g('/api/rec/zip', rec_zip); g('/api/alerts', alerts_get); p('/api/alerts', alerts_post); g('/api/notify', notify_get); p('/api/notify', notify_post); p('/api/xlsx', xlsx_post); g('/api/rec/on', rec_on); g('/api/rec/space', rec_space); g('/api/rec', rec_list); p('/api/rec', rec_post); g('/api/rec/{id}', rec_get); g('/api/rec/{id}/at', rec_at); g('/api/rec/{id}/csv', rec_csv); g('/api/conn', conn); g('/api/policy/{k}', policy); g('/api/changes', changes); p('/api/changes/stop', changes_stop); g('/api/changes/progress', changes_prog); g('/api/tail/{id}', tail); g('/api/logs', logs); g('/api/logs/catalog', logs_catalog); g('/api/logs/load', logs_load); g('/api/state', st_list); p('/api/state', st_new); g('/api/state/diff', st_diff); g('/api/state/progress', st_prog); g('/api/state/{id:[0-9a-f]{8}}', st_get); g('/api/examples', examples); g('/api/pk/{cid}/{n:\\d+|all}/{w}', pk); p('/api/pkup', pk_up); g('/api/settings', set_get); p('/api/settings', set_put); g('/api/banner', banner); g('/api/fsguard', fsguard_get); g('/api/tls', tls); p('/api/tls', tls); g('/api/certs', cert_get); g('/api/certs/state', cert_state); g('/api/certs/pem/{w}', cert_pem); g('/api/certs/trust/{id}', cert_trust); g('/api/certs/devices', cert_devices); p('/api/certs/{a}', cert_post); g('/api/about', about); g('/api/brief', brief); g('/api/feedback/conf', fb_conf); p('/api/feedback/conf', fb_conf); g('/api/feedback/where', fb_where); p('/api/feedback', fb_post); g('/api/feedback/pkg/{id:[0-9a-f]{32}}', fb_pkg); g('/api/bundle', bundle); p('/api/need', capneed); g('/api/cores/{id}', edgecores); p('/api/watch', watch_post); g('/api/logical', logical); g('/api/focus', focus_get); p('/api/focus', focus_put); g('/api/livecust', livecust); p('/api/livecust', livecust); g('/api/probe', probe); g('/api/last', last); p('/api/edgeload', edgeload); g('/api/dcmd/cat', dcmd_cat); g('/api/dcmd/args/{id}', dcmd_args); p('/api/dcmd', dcmd); __import__('devapi').routes(a, need, S, lambda: fab() if FAB else None, off, J); p('/api/numarate', numarate); g('/api/term/{id}', term); g('/api/termlogs', term_logs); g('/api/termlog/{name}', term_log); p('/api/termlogs/delete', term_log_del); p('/api/ai/history/delete', ai_hist_del); p('/api/vcenter', vc_put); p('/api/nsxinst', nsx_put); p('/api/validate', validate); g('/api/pins', pins); p('/api/pins', pins); g('/api/users', users); p('/api/users', users); g('/api/audit', audit); g('/api/user', user_detail); g('/api/roles', roles_get); p('/api/users/policy', policy_post); p('/api/ping', ping); g('/api/mfa', mfa); p('/api/mfa', mfa); g('/api/ldap', ldap_api); p('/api/ldap', ldap_api)
    g('/api/bundles', bun_list); p('/api/bundles', bun_post); g('/api/bundles/{id:b[0-9a-f]{15}}', bun_get); p('/api/bundles/{id:b[0-9a-f]{15}}/delete', bun_del); a.router.add_delete('/api/bundles/{id:b[0-9a-f]{15}}', bun_del); QRY.routes(a, need, QX); envmap.routes(a, need, {'store': S, 'audit': S.audit, 'J': J, 'off': off, 'ready': ready, 'alr': ALR, 'keep': keep, 'old_s': edge_old_s, 'last': lambda: (lastload(), LAST if LAST.get('mgr') == fab().c['manager'] else {})[1]}); g('/api/files', files_list); p('/api/files', files_up); g('/api/files/{id:[0-9a-f]{32}}', files_get); p('/api/files/{id:[0-9a-f]{32}}/delete', files_del); a.router.add_delete('/api/files/{id:[0-9a-f]{32}}', files_del); AI_.routes(a, need, AIA); UPD_.routes(a, need, UPD, off, J); edgesr.routes(a, need, {'fab': fab, 'off': off, 'store': S, 'J': J}); ectopo.routes(a, need, {'fab': fab, 'off': off, 'J': J}); lstruct.routes(a, need, {'fab': fab, 'off': off, 'J': J}); tools2.routes(a, need, {'fab': fab, 'off': off, 'J': J, 'audit': S.audit, 'jobs': JOBS, 'inflight': inflight}); esxperf.routes(a, need, {'fab': fab, 'off': off, 'J': J}); edgefo.routes(a, need, {'fab': fab, 'hub': lambda: fab() if FAB else None, 'off': off, 'store': S, 'J': J, 'rec': REC, 'send': ALR.send, 'ai': AIA, 'bun': lambda who, tg, adm: BUN.new(who, tg, {'edge': {'age': 1}}, adm), 'wpx': lambda: None if world.W.get() is None else world.px_of(world.W.get()), 'wrec': wrec})
    bad = RB_.check(RB_REG)      # 2단계: 기능이 정해지지 않은 API 가 있으면 시작하지 않는다(새 API 는 rbac.FN · MOD 에 먼저)
    if bad: raise SystemExit('RBAC: no feature for %s (add it to app/rbac.py)' % ', '.join(bad))
    return a


if __name__ == '__main__':
    import logging; logging.getLogger('paramiko').setLevel(logging.CRITICAL)
    if sys.argv[1:2] == ['adduser']:          # 암호는 명령행이 아니라 표준 입력으로 받는다
        S.set_user(sys.argv[2], sys.stdin.readline().rstrip('\n'), sys.argv[3], 1 if 'must' in sys.argv[4:] else 0); print('ok'); sys.exit()      # 배포 때 만든 관리자는 첫 로그인에서 암호를 바꾸게 한다
    if not SELFT.check():
        for x in SELFT.LAST['rows']:
            if not x['ok']: print('SELFTEST FAIL', x['name'], x['err'], file=sys.stderr)
        S.audit('system', 'security.selftest_fail'); S.flush_audit(); raise SystemExit('Cryptographic self-test failed: the service does not start')
    def _sec_loop():
        while True:
            try: sec_run()
            except Exception as e: print('security check error', e, file=sys.stderr)
            time.sleep(86400)
    threading.Thread(target=_sec_loop, daemon=True, name='seccheck').start()      # 시작할 때 · 하루 한 번
    _conn_guard()
    web.run_app(app(), host=os.environ.get('NT_HOST', '0.0.0.0'), port=int(os.environ.get('NT_PORT', 8443)), ssl_context=make_cert(), access_log=None, keepalive_timeout=KEEPALIVE_S)      # 쉬는 연결은 15초 뒤 닫는다(기본 75초)
