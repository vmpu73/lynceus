"""저장 공간 예산 — 데이터 폴더가 있는 파일 시스템 하나(어플라이언스: 두 번째 VMDK 인 데이터 디스크, 1.0.0.x 단일 디스크 VM: OS 디스크)를 기준으로, 모든 저장 항목(캡처 · 기록 · 기간 수집 · 지원 번들 · 파일)의
한도를 같은 방식으로 정한다. 화면(Storage & Retention), 설정 저장 검사, 각 저장 기능(쓰기 전 확인 · 자동 삭제)이 모두 이 모듈을 쓴다.

계산(바이트)
  other    = total - free - lynceus          디스크에서 Lynceus 데이터가 아닌 것(OS · 앱 · AI 팩 · 시스템 로그 · 다른 프로그램)
  ai_res   = AI가 켜져 있으면 max(0, AI_DISK_GB - 이미 있는 AI 팩 크기) — 아직 받지 않은 모델 팩을 위해 남겨 둘 공간
  head     = max(2 GB, 디스크의 5%)            안전 여유: 로그인 · DB · 시스템 로그가 늘어날 공간(어떤 항목도 쓰지 않는다)
  fixed    = DB(app.db + wal) + 저장한 상태      한도를 따로 두지 않는 Lynceus 데이터
  usable   = max(0, total - other - ai_res - head - fixed)   항목 한도의 합이 넘을 수 없는 값
  quota[c] = 저장한 설정(GB) 또는 usable × SHARE[c]. 합이 usable을 넘으면 저장한 항목만 비율대로 줄여 쓰고 경고한다(설정은 그대로 둔다,
             저장하지 않은 기본 항목은 줄이지 않는다)
  limit[c] = min(quota[c], used[c] + max(0, free - ai_res - head))   지금 새로 쓸 수 있는 한도(여유가 모자라면 quota보다 작다)
  keep[c]  = 크기 기준 자동 삭제가 지킬 크기. 저장한 한도 GB 그대로(0이면 None: 새로 쓰지만 않고 지우지 않는다), 저장하지 않았으면
             고정 기준 (total - head) × SHARE[c]. 다른 프로그램 사용 · AI 예약 · 비율 축소로는 바뀌지 않는다(여유가 줄면 새로 쓰는 것만 막는다)
순수 계산(compute)은 시험할 수 있게 입출력만 다루고, 측정(Budget.measure)은 백그라운드 작업이 하고 요청은 마지막 측정값만 읽는다."""
import asyncio, os, shutil, threading, time

GB = 1 << 30
CATS = ('cap', 'rec', 'coll', 'bundle', 'files')
KEY = {'cap': 'cap_quota_gb', 'rec': 'rec_quota_gb', 'coll': 'coll_quota_gb', 'bundle': 'bundle_quota_gb', 'files': 'files_quota_gb'}
# 기본 비율(usable 기준, 합 100%). 지원 번들이 가장 크다: NSX Manager 3대 · Edge 수십 대 · ESX 수백 대에서 받으면 수십~수백 GB가 된다
SHARE = {'bundle': 0.40, 'coll': 0.15, 'cap': 0.15, 'files': 0.15, 'rec': 0.15}
HEAD_MIN, HEAD_PCT = 2 * GB, 0.05
QMAX_GB = 100000      # 설정 칸 상한(GB). 실제 상한은 usable
OFF_MSG = '%s is not stored: the limit for this type of data is 0 GB in Settings › Storage limits, which means no new data (nothing is deleted). Raise the limit to store it'

# 기간 수집 예상 크기(바이트, gzip 뒤). 측정값이다(이 한 곳만 바꾼다). 측정: 2026-12-08, collect.py와 같은 쓰기(gzip 수준 9 한 스트림, 회차마다 flush)
#  - live: 개체 하나 · 표본 한 줄. 실측 줄(시험 환경 NSX 4.2.3 · ESX 8.0.3 기간 수집 파일, labsim 기간 수집 12개체 · 15분 · 5초 간격)의 숫자를
#    흔들어(로그정규 σ 0.35, 같은 소수 자리) 1,000줄을 회차마다 flush하며 압축한 줄당 크기. 회차당 개체 1개(가장 불리) 기준.
#    방법 확인: labsim이 15분 동안 실제로 쓴 파일 18,102 B(945줄)를 같은 방식으로 다시 쓰면 18,178 B(0.4% 차이)
#    edge 109 B(값 39개 = DPDK 코어 2 · 서비스 코어 2 · 업링크 4 · SR 4의 시험 환경 Edge) → 값 140개 큰 Edge 기준으로 400 B
#    host 37~41 B → 48 · vm 48.5 B → 56 · mgr 48~52 B → 56, 그 밖의 종류는 측정하지 않아 큰 Edge 값(400 B)
#  - live_vc: ESX · VM 값은 vCenter 실시간 통계가 20초마다 바뀌어 같은 값을 다시 쓰지 않는다(labsim 실측 19.5초에 한 줄)
#  - state_*: 상태 표 묶음 한 번(실측 파일 그대로): 시험 환경 Edge 기본 표 5개 + SR 4개 3.0 KB, 그중 T0 SR(경로 131개) 약 2.1 KB(경로당 약 16 B)
#    → SR 하나를 경로 1,000개 기준 16 KB로, Edge 기본 1 KB. 시험 환경 ESX 표 8개(DFW 필터 201줄) 4.1 KB → 8 KB
#  - log_*: collect.py가 장비마다 'tail -n 20000'으로 읽으므로 장비 하나의 로그는 20,000줄을 넘지 않는다. 시험 환경 Edge syslog 490줄/102초
#    = 시간당 약 17,300줄 → 20,000줄, 줄당 gzip 20.5 B(Edge) · 29.6 B(ESX vmkernel 27줄) → 32 B
COLL_EST = {'live': {'edge': 400, 'host': 48, 'vm': 56, 'mgr': 56, '*': 400},
            'live_vc': 20,                  # ESX · VM 줄 간격(초)의 하한
            'state_edge': 1 << 10, 'state_sr': 16 << 10, 'state_host': 8 << 10,
            'log_line': 32, 'log_lph': 20000, 'log_max': 20000}


def headroom(total):
    e = os.environ.get('NT_HEADROOM_MB')      # 시험 환경만: 안전 여유를 바꾼다
    if e: return int(e) << 20
    return max(HEAD_MIN, int(total * HEAD_PCT))


def appliance(root):
    """Lynceus 어플라이언스(OVA)의 데이터 디스크인지. 아니면 다른 프로그램과 같이 쓰는 일반 디스크(개발 PC 등)"""
    e = os.environ.get('NT_APPLIANCE')
    if e is not None: return e == '1'
    return os.path.isdir('/opt/nsx-troubleshooter') and os.path.abspath(root).startswith('/var/lib/')


def layout(root):
    """데이터 디스크 구성: separate = 데이터 폴더가 OS(/)와 다른 파일 시스템(두 번째 VMDK)에 있는지.
    어플라이언스가 아니면(개발 PC) None — 화면이 '데이터 디스크를 더하라' 안내를 띄우지 않는다.
    1.0.0.x 에서 올린 단일 디스크 VM 은 False: 그대로 동작하고, 화면이 데이터 디스크를 더하도록 권한다(nts-firstboot 이 다음 부팅에 옮긴다)"""
    mp = mount_of(root)
    if not appliance(root): return {'separate': None, 'mount': mp}
    try: sep = os.stat(mp).st_dev != os.stat('/').st_dev
    except OSError: sep = None
    return {'separate': sep, 'mount': mp}


def mount_of(p):
    p = os.path.realpath(p)
    while not os.path.ismount(p) and p != os.path.dirname(p): p = os.path.dirname(p)
    return p


def keep_default(total, c, head=None):
    """저장한 한도가 없을 때 크기 기준 자동 삭제의 고정 기준: (디스크 - 안전 여유) × 비율. 디스크 크기만 따른다"""
    return int(max(0, total - (headroom(total) if head is None else head)) * SHARE[c])


def compute(total, free, used, fixed=0, saved=None, ai_on=False, ai_have=0, head=None, legacy=None):
    """used: 항목 → 바이트, fixed: 한도를 두지 않는 Lynceus 데이터(DB · 저장한 상태), saved: 항목 → 저장한 한도 GB(없으면 None),
    legacy: 예전 판(1.x)에서 저장해 업그레이드로 넘어온 항목(줄어들면 화면이 따로 알린다)"""
    saved = saved or {}; used = {c: int(used.get(c) or 0) for c in CATS}
    lyn = sum(used.values()) + fixed
    other = max(0, total - free - lyn)
    ai_res = max(0, int(getattr(__import__('ff'), 'AI_DISK_GB', 50)) * GB - ai_have) if ai_on else 0
    head = headroom(total) if head is None else head
    usable = max(0, total - other - ai_res - head - fixed)
    room = max(0, free - ai_res - head)      # 지금 새로 쓸 수 있는 양(모든 항목 공용)
    q, src, kp = {}, {}, {}
    for c in CATS:
        v = saved.get(c)
        if v is None: q[c] = int(usable * SHARE[c]); src[c] = 'default'; kp[c] = keep_default(total, c, head)
        else: q[c] = max(0, int(v)) * GB; src[c] = 'saved'; kp[c] = q[c] or None      # 0 = 새로 쓰지 않음(지우지 않는다)
    warn = []; s = sum(q.values())
    if s > usable:      # 저장한 항목만 줄인다: 저장하지 않은 기본 항목(usable × 비율)은 그대로(합이 usable을 넘는 것은 저장값 때문이다)
        sv = [c for c in CATS if src[c] == 'saved' and q[c]]
        free_sv = max(0, usable - sum(q[c] for c in CATS if c not in sv)); ss = sum(q[c] for c in sv)
        f = free_sv / ss if ss else 0
        for c in sv: q[c] = int(q[c] * f); src[c] = 'clamped'
        if sv: warn.append({'k': 'clamped', 'sum': s, 'usable': usable, 'cats': sv, 'legacy': sorted(set(sv) & set(legacy or ()))})
    rows = {}
    for c in CATS:
        lim = min(q[c], used[c] + room)
        rows[c] = {'used': used[c], 'quota': q[c], 'limit': lim, 'share': round(q[c] * 100.0 / usable, 1) if usable else 0, 'src': src[c],
                   'default_gb': int(usable * SHARE[c]) // GB, 'room': max(0, lim - used[c]), 'keep': kp[c], 'off': src[c] != 'default' and not kp[c]}
    if room < 1: warn.append({'k': 'noroom', 'free': free, 'need': ai_res + head})
    return {'total': total, 'free': free, 'lyn': lyn, 'other': other, 'ai_res': ai_res, 'ai_have': ai_have, 'ai_on': bool(ai_on), 'head': head,
            'fixed': fixed, 'usable': usable, 'room': room, 'cats': rows, 'warn': warn, 'share': dict(SHARE)}


TIGHT = 0.9      # 한도 합이 지금 usable의 이 비율을 넘으면 "여유가 적다"고 알린다(다른 프로그램이 조금만 늘어도 줄여 적용된다)


def limit_sum(b, saved):
    """한도 합(바이트): 저장한 항목은 저장값, 아니면 usable × 비율"""
    tot = 0
    for c in CATS:
        v = saved.get(c)
        tot += int(v) * GB if v is not None else int(b['usable'] * SHARE[c])
    return tot


def fit_note(b, saved):
    """저장 뒤에도 같은 합 검사를 측정마다 다시 한 결과(QA 검토 C S-6: 저장 순간의 usable만 보지 않는다).
    None = 여유 있음 · {'k': 'clamped', since}: 지금은 합이 usable을 넘어 저장한 항목을 줄여 적용 중(since = 처음 그렇게 잰 시각) ·
    {'k': 'tight'}: 아직 맞지만 usable의 TIGHT 비율을 넘는다. b = Budget.get() 결과(마지막 측정), saved = 항목 → GB"""
    w = next((x for x in b.get('warn') or () if x.get('k') == 'clamped'), None)
    if w: return {'k': 'clamped', 'sum': w['sum'], 'usable': w['usable'], 'since': w.get('since'), 'cats': w['cats']}
    if not any(saved.get(c) for c in CATS): return None      # 저장한 한도가 없으면 기본값(usable × 비율)이 usable을 따라간다
    tot = limit_sum(b, saved)
    if b['usable'] and tot > b['usable'] * TIGHT: return {'k': 'tight', 'sum': tot, 'usable': b['usable']}
    return None


def check_sum(b, saved_new):
    """설정 저장 검사: 바꾼 뒤의 한도 합이 usable 이하인지. b = compute() 결과(지금 상태), saved_new = 항목 → GB(저장값, 없으면 None).
    저장 뒤에도 Budget.get()이 측정마다 같은 합을 다시 보고(fit_note), 넘으면 그때부터 줄여 적용하며 화면이 알린다"""
    tot = limit_sum(b, saved_new)
    if tot > b['usable']:
        raise ValueError('The storage limits add up to %s, but only %s is usable on this disk (disk %s - system and other programs %s - AI reserve %s - safety headroom %s - database and saved states %s). Lower one of the limits'
                         % tuple(fb(x) for x in (tot, b['usable'], b['total'], b['other'], b['ai_res'], b['head'], b['fixed'])))
    return tot


def fb(n):
    n = int(n or 0)
    return '%.1f GB' % (n / GB) if n >= GB else '%.1f MB' % (n / 2 ** 20) if n >= 2 ** 20 else '%d KB' % -(-n // 1024)


def dsize(p):
    t = 0
    for a, _, fs in os.walk(p):
        for f in fs:
            try: t += os.lstat(os.path.join(a, f)).st_size
            except OSError: pass
    return t


def db_size(path):
    """SQLite DB가 디스크에서 차지하는 크기: 본 파일 + wal + shm"""
    return sum(os.path.getsize(path + x) for x in ('', '-wal', '-shm') if os.path.exists(path + x))


def shrink_loss(c, used, keep_new):
    """한도를 keep_new 바이트로 바꾸면 다음 자동 삭제가 지울 양(바이트). 크기 기준으로 지우는 항목은 캡처(한도까지) · 기록(90%를 넘으면 80%까지)뿐.
    keep_new가 None · 0이면(새로 쓰지 않음) 지우지 않는다"""
    if not keep_new: return 0
    if c == 'cap': return max(0, int(used) - int(keep_new))
    if c == 'rec': return max(0, int(used) - int(.8 * keep_new)) if used > .9 * keep_new else 0
    return 0


def in_loop():
    """지금 asyncio 이벤트 루프(요청 처리) 안에서 불렸는지. 루프 안에서는 폴더를 훑지 않는다"""
    try: asyncio.get_running_loop(); return True
    except RuntimeError: return False


class Budget:
    """측정(measure: 항목마다 폴더를 훑는다 · ai: AI 팩 크기)은 백그라운드 작업(start)이 TTL초마다, 또는 drop() 뒤 곧바로 한다.
    get()은 마지막 측정값과 지금의 디스크 여유(statvfs, 가볍다)로 계산만 한다: 요청 처리(이벤트 루프) · 기록 잠금 안에서 폴더를 훑지 않는다.
    이벤트 루프 밖(작업 스레드)에서 fresh=True로 부르면(쓰기 직전 확인 · 설정 저장 · Storage & Retention) 그 자리에서 다시 잰다"""
    TTL = 15

    def __init__(self, root, measure, saved, ai=lambda: (False, 0), legacy=lambda: ()):
        self.root, self.measure, self.saved, self.ai, self.legacy = root, measure, saved, ai, legacy
        self.lock = threading.Lock(); self._c = (0, None); self._m = None; self._stale = True
        self._mlock = threading.Lock(); self._ev = threading.Event(); self._th = None; self.walks = 0
        self.over_t = None      # 저장한 한도 합이 usable을 넘는다고 처음 잰 시각(다시 맞으면 None)

    def start(self):
        """백그라운드 측정 작업을 켠다(서버가 한 번). 이미 돌고 있으면 그대로"""
        if self._th and self._th.is_alive(): return
        def loop():
            while True:
                try: self.remeasure()
                except Exception: pass
                self._ev.wait(self.TTL); self._ev.clear()
        self._th = threading.Thread(target=loop, name='storage-budget', daemon=True); self._th.start()

    def remeasure(self):
        with self._mlock:
            self._stale = False; used, fixed = self.measure(); on, have = self.ai(); self.walks += 1
            self._m = (time.time(), used, fixed, on, have)
        with self.lock: self._c = (0, None)
        return self._m

    def get(self, fresh=False):
        loop = in_loop()
        with self.lock:
            t, v = self._c
            if v is not None and not fresh and time.time() - t < 1: return v
        m = self._m
        bg = bool(self._th and self._th.is_alive())
        if not loop and (fresh or not bg and (m is None or self._stale)): m = self.remeasure()      # 백그라운드 작업이 없을 때(시험 · 단독 사용)만 일반 조회도 그 자리에서 잰다
        elif m is None or self._stale or time.time() - m[0] > self.TTL: self._ev.set()      # 백그라운드 작업에 다시 재 달라고만 한다
        u = self.disk(); _, used, fixed, on, have = m if m else (0, {}, 0, False, 0)
        try: lg = self.legacy()
        except Exception: lg = ()
        v = compute(u.total, u.free, used, fixed, self.saved(), on, have, legacy=lg)
        cl = next((w for w in v['warn'] if w['k'] == 'clamped'), None)      # 측정마다 합 검사를 다시 한다: 저장 순간만이 아니다
        if cl is None: self.over_t = None
        else:
            if self.over_t is None: self.over_t = m[0] if m else time.time()
            cl['since'] = self.over_t
        v.update(path=os.path.realpath(self.root), mount=mount_of(self.root), appliance=appliance(self.root), measured=m[0] if m else None, separate=layout(self.root)['separate'])
        with self.lock: self._c = (time.time(), v)
        return v

    def disk(self): return shutil.disk_usage(self.root)      # 시험은 이 함수만 바꿔 디스크 크기를 흉내 낸다

    def drop(self):
        """저장 · 삭제 뒤: 다음 계산이 새로 잰 값을 쓰게 한다(루프 밖 get은 그 자리에서, 루프 안은 백그라운드가 잰다)"""
        self._stale = True; self._ev.set()
        with self.lock: self._c = (0, None)

    def limit(self, c): return self.get()['cats'][c]['limit']

    def quota(self, c): return self.get()['cats'][c]['quota']

    def keep(self, c):
        """자동 삭제(크기 기준)가 지킬 크기: 저장한 한도 그대로, 저장하지 않았으면 고정 기준 (디스크 - 안전 여유) × 비율.
        다른 프로그램 사용 · AI 예약 · 비율 축소로 줄지 않는다(그때는 새로 쓰는 것만 막는다). 0으로 저장했으면 None(지우지 않는다)"""
        return self.get()['cats'][c]['keep']

    def need(self, c, n, what):
        """쓰기 전 확인: n 바이트를 더 쓰면 항목 c의 지금 한도를 넘는지. 넘으면 이유를 담아 ValueError"""
        b = self.get(fresh=True); r = b['cats'][c]
        if r.get('off'): raise ValueError(OFF_MSG % what)
        if n > r['room']:
            raise ValueError('%s needs about %s, but only %s is left for it (limit %s, used %s; the limit is the smaller of its share %s and what the disk has free above the safety headroom %s). Delete old data in Administration › Storage & Retention, or enlarge the data disk'
                             % (what, fb(n), fb(r['room']), fb(r['limit']), fb(r['used']), fb(r['quota']), fb(b['head'])))
