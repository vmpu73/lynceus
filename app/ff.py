"""Form factor — 크기 등급(class)과 붙인 월드 수(1 · 2 · 3)로 VM에 줄 vCPU · 메모리 · 데이터 디스크가 정해진다.

월드(world) = NSX 인스턴스 하나와 거기 연결한 vCenter. 월드마다 인벤토리 · 동기화 · 색인 · 저장 데이터가 따로 있다.
자원은 두 부분이다(기준 문서 docs/크기기준.md, 표 docs/ff.md):
  고정분(한 번만): OS · 웹 · 앱 · DB 기본 — FIX_CPU · FIX_RAM_GB · FIX_DATA_GB. AI 예약분(AI_CPU · AI_MEM_GB · AI_DISK_GB)도 월드 수와 무관하다
  월드당(월드 수만큼 곱한다): 인벤토리 메모리 · 동기화 CPU와 병렬 수집 · 색인 · 데이터(번들 · 캡처 · 기록 · 기간 수집)
  필요량(등급, 월드 w) = 고정분 + w × 월드당(= 1월드 값 - 고정분), 올림. 고정분을 작게 잡아 2월드는 1.9~2배, 3월드는 2.7~2.9배가 된다(여유를 둔 보수적 산정)
한도(호스트 · VM · Edge · T1 · 세그먼트 · VS · vCenter)는 월드 하나당 값이다. 한 어플라이언스에 붙일 수 있는 월드는 최대 WMAX(3)개."""
import os

WMAX = 3      # 한 어플라이언스의 최대 월드 수(NSX 인스턴스 수). 등록할 때 막는다(server.py nsx_put)
# 크기 등급. 이름, 1월드 vCPU, 1월드 메모리GB, 최대 월드, 월드당 vCenter, 월드당 호스트, VM, Edge, T1, 세그먼트, VS,
# 동시 실시간, 동시 캡처, 캡처 지점, 동시 로그인, 기록 GB, 1월드 데이터 디스크 GB
# - 1월드 vCPU · 메모리는 1.0.0.x 의 Tiny · Small · Medium · Large 와 같다(배포된 1월드 VM 의 판정이 바뀌지 않게). X-Large 는 새 등급
# - 월드당 한도의 근거(공식 구성 최대값 · 측정)는 docs/크기기준.md
F = {
    'tiny':   ('Tiny', 2, 4, 1, 1, 16, 500, 8, 50, 200, 200, 6, 1, 6, 5, 2, 40),
    'small':  ('Small', 4, 8, 3, 2, 300, 7500, 40, 600, 2500, 2000, 12, 2, 12, 15, 5, 70),
    'medium': ('Medium', 8, 16, 3, 4, 1250, 36000, 200, 4000, 10000, 8000, 24, 3, 12, 30, 20, 140),
    'large':  ('Large', 16, 32, 3, 16, 2500, 50000, 640, 4000, 10000, 30000, 40, 4, 12, 60, 60, 250),
    'xlarge': ('X-Large', 24, 48, 3, 25, 5000, 125000, 640, 4000, 10000, 30000, 60, 6, 12, 100, 120, 470)}
K = ('name', 'cpu', 'ram', 'nsx', 'vcs', 'hosts', 'vms', 'edges', 't1', 'segs', 'vs', 'live', 'caps', 'points', 'users', 'recgb', 'disk')
ORDER = ('xlarge', 'large', 'medium', 'small')      # 큰 것부터 판정한다(tiny 는 나머지)
T = {'nsx': 'Worlds (NSX instances)', 'vcs': 'vCenter instances per world', 'hosts': 'Hosts', 'vms': 'VM', 'edges': 'Edge', 't1': 'T1 gateways', 'segs': 'Segments', 'vs': 'Virtual Servers'}
INST = ('nsx', 'vcs')      # 인스턴스 수: 등록할 때 막는다(server.py). 동기화 검사에서는 넘으면 알리기만 하고 동기화를 거부하지 않는다

# 고정분(월드 수와 무관). 측정: 동기화 전 앱 RSS 약 115 MB(labsim, 2026-12-08, MEAS). OS(Ubuntu 24.04 서버) · 페이지 캐시 몫을 더해 1 GB(설계값 — 메모리 판정에서 빼는 값).
# 고정분을 실제보다 작게 잡는다: 월드를 더할 때 필요량이 1월드의 2배 · 3배에 가깝게(2월드 약 1.9~2배, 3월드 약 2.75~2.9배) 되어 여유가 남는다
FIX_CPU, FIX_RAM_GB = 0.5, 1
FIX_DATA_GB = 10   # 데이터 디스크의 고정분: DB · 저장한 상태 · 업로드 파일 기본

# 내장 AI 예약분(측정 뒤 확정할 자리값 — 이 한 곳에서만 바꾼다). AI를 켜고 모델이 있으면 크기 판정 전에 이만큼 뺀다:
# AI 때문에 늘린 CPU · 메모리가 진단 크기와 한도를 올리지 않는다. 월드 수와 무관한 고정분이다
AI_CPU, AI_MEM_GB = 8, 10   # deploy/lynceus-llm.service가 이 값에 맞춘다(MemoryMax=10G · MemoryHigh=9G. CPU 8은 크기 판정에서 빼는 최소 보장분이고 실행기 스레드는 vCPU−2 최대 16 · 낮은 우선순위). 기준 모델 Qwen3.5-9B Q4_K_M(가중치 약 5.7 GB). 바꾸면 둘 다 바꾼다
# GPU 모드(NVIDIA GPU PCI passthrough, Settings › AI Assistant › Compute device 가 GPU 로 정해져 GPU 실행기가 돌 때)의 예약분:
# 모델은 GPU 메모리에 있고 CPU 는 GPU 에 일을 넘기기만 하므로 작다(deploy/lynceus-llm-gpu.service: --threads 2 · CPUQuota=200% · MemoryMax=4G · MemoryHigh=3G).
# 규칙: 크기 판정에서 빼는 양만 바뀐다. AI 를 켤 수 있는 조건(ai_check)은 CPU 예약분 그대로다 — GPU 를 쓰지 못하면 언제든 CPU 로 돌아가야 하므로
# VM 은 CPU 예약분까지 갖고 있어야 한다. GPU 에서 CPU 로 돌아가면 <data>/ai.reserve 가 '1' 로 바뀌고 크기를 다시 판정한다(app/ai.py sync_reserve)
AI_CPU_GPU, AI_MEM_GB_GPU = 2, 4
AI_DISK_GB = 50   # AI 모델 팩(교체 시 두 벌) · 음성 팩 · 여유. OS 디스크에 있다(OS_DISK_GB 에 들어 있음)
# 저장 항목(캡처 · 기록 · 기간 수집 · 지원 번들 · 파일)의 한도는 app/storage_budget.py 한 곳에서 정한다
# 디스크 두 개(thin): OS 디스크(고정) + 데이터 디스크(<data> 에 붙는다, 배포 뒤 키울 수 있다). AI · 음성 모델 팩(/var/lib/lynceus-models · -voice-models)은
# OS 디스크에 있으므로 OS 디스크 크기에 AI 예약분이 들어 있다: OS · 앱 · 실행기 약 12 GB(추론, 빌드 VM 실측 필요) + AI_DISK_GB + 로그 · 업데이트 작업 공간
OS_DISK_GB = 80    # OVA 첫 VMDK(OS, thin). 배포 뒤 바꾸지 않는다
OVA_DISK_GB = OS_DISK_GB      # 예전 이름(단일 디스크 OVA 의 VMDK 크기). 새 코드는 OS_DISK_GB · need() 의 데이터 디스크를 쓴다
DATA_MIN_GB = 20   # 데이터 디스크로 인정하는 최소 크기(nts-firstboot). 이보다 작은 빈 디스크는 포맷하지 않는다
TOL = .85      # 메모리는 게스트 OS가 보는 값이 할당값보다 조금 작다


def _r10(x): return int(-(-x // 10) * 10)


def need(k, w=1):
    """등급 k를 월드 w개로 쓸 때 VM에 줄 (vCPU, 메모리GB, 데이터 디스크GB). 고정분 + w × 월드당"""
    w = max(1, int(w)); f = F[k]; up = lambda x: int(-(-x // 1))
    return (up(FIX_CPU + w * (f[1] - FIX_CPU)), up(FIX_RAM_GB + w * (f[2] - FIX_RAM_GB)), _r10(FIX_DATA_GB + w * (f[16] - FIX_DATA_GB)))

# 측정값(docs/크기기준.md 7-2절 표와 같은 값 — tests/qa/test_ff_n1.py 가 대조한다). 키는 (등급, 월드 수) — 측정한 조합만 둔다.
# 월드 2 · 3개 칸은 월드 1개 측정값으로 계산한 값이라 여기 없다(docs/ff.md 근거 칸 '1월드 측정값으로 계산'). 3월드 동시 측정 결과가 나오면 (k, 3) 항목을 더한다.
# 항목: 개체 수(월드당 한도 규모, 월드당 vCenter 1개), 앱 RSS(동기화 전 · 전체 최고, MB), 동기화 CPU 시간(초), 동기화 시간(초, 벽시계), 측정 조건 cond.
# 다시 재기: tests/qa/ff_measure.py --size <등급> --worlds <N>
MEAS_COND = 'Mac16,7 Apple M4 Pro (10P+4E, 48 GB), macOS, app clamped to the 4 efficiency cores (taskpolicy -c background), memory not limited (reference values), labsim, one vCenter per world, ff-n1 938c324, 2026-12-08'
MEAS = {
    ('tiny', 1):   dict(w=1, hosts=16, vms=499, edges=8, t1=50, segs=200, vs=200, rss0=114, rss=145, cpu=0.9, sync=2.1, cond=MEAS_COND),
    ('small', 1):  dict(w=1, hosts=300, vms=7492, edges=40, t1=600, segs=2500, vs=2000, rss0=111, rss=244, cpu=5.2, sync=15.5, cond=MEAS_COND),
    ('medium', 1): dict(w=1, hosts=1250, vms=35964, edges=200, t1=4000, segs=10000, vs=8000, rss0=111, rss=659, cpu=20.1, sync=76.7, cond=MEAS_COND),
    ('large', 1):  dict(w=1, hosts=2500, vms=49950, edges=640, t1=4000, segs=10000, vs=30000, rss0=111, rss=933, cpu=24.7, sync=200.1, cond=MEAS_COND),
    ('xlarge', 1): dict(w=1, hosts=5000, vms=124875, edges=640, t1=4000, segs=10000, vs=30000, rss0=111, rss=1703, cpu=64.7, sync=251.6, cond=MEAS_COND),
}
# 동기화 시간 통과 기준: 가장 짧은 자동 동기화 주기(app/server.py AUTO_SYNC 의 0 아닌 최솟값 60분) 안에 한 바퀴가 끝나야 다음 주기와 겹치지 않는다
SYNC_MAX_S = 3600
# 판정(fits): 측정한 (등급, 월드 수)만 판정한다 — 측정이 없으면 KeyError(1월드 값으로 3월드를 판정하지 않는다).
#   메모리: 앱 최고 RSS 가 그 구성의 VM 메모리 × TOL - FIX_RAM_GB 안에 든다
#   시간: 동기화 시간(벽시계)이 SYNC_MAX_S 안에 든다
def fits(k, w=1, rss_mb=None, sync_s=None):
    m = MEAS[(k, w)]
    rss = m['rss'] if rss_mb is None else rss_mb; sy = m['sync'] if sync_s is None else sync_s
    return rss / 1024 <= need(k, w)[1] * TOL - FIX_RAM_GB and sy <= SYNC_MAX_S


def raw():
    """VM에 할당된 vCPU와 메모리(GB)"""
    if os.environ.get('NT_VM'): n, g = os.environ['NT_VM'].split(','); return int(n), float(g)      # 시험용: "vCPU,GB"
    n = os.cpu_count() or 2
    try: g = int(next(l for l in open('/proc/meminfo') if l.startswith('MemTotal')).split()[1]) / 1048576
    except (OSError, StopIteration): g = 8
    return n, g


def classify(n, g, w=1):
    """vCPU n · 메모리 g 로 월드 w개를 돌릴 때의 등급: 필요량을 채우는 가장 큰 등급(없으면 Tiny)"""
    for k in ORDER:
        c, m, _ = need(k, w)
        if w <= F[k][3] and n >= c and g >= m * TOL: return k
    return 'tiny'


def _data(): return os.environ.get('NT_DATA', os.path.join(os.path.dirname(__file__), '..', 'data'))


def worlds():
    """붙인 월드 수(server.py 가 등록 · 삭제 때 <data>/worlds 에 적는다). 시험은 NT_WORLDS. 크기 판정은 설정 DB를 읽기 전에 하므로 파일로 둔다"""
    e = os.environ.get('NT_WORLDS')
    try: return max(1, int(e if e else open(os.path.join(_data(), 'worlds')).read().strip() or 1))
    except (OSError, ValueError): return 1


def set_worlds(w):
    """월드 수를 적고 크기를 다시 판정한다(서버: NSX 인스턴스를 등록 · 삭제한 뒤, 시작할 때)"""
    w = max(1, int(w))
    try:
        p = os.path.join(_data(), 'worlds'); open(p + '.tmp', 'w').write('%d\n' % w); os.replace(p + '.tmp', p)
    except OSError: pass
    return refresh(w)


def ai_deploy():
    """OVA를 'AI assistant' 구성(small-ai · medium-ai …)으로 배포했는지. nts-firstboot이 숨은 OVF 속성 ai_reserve를 읽어 /etc/lynceus-ai.deploy를 둔다.
    이 구성은 모델이 없어도 예약분을 빼고 판정한다(같은 12 vCPU 18 GB라도 Medium이 아니라 Small + AI)"""
    return os.path.exists('/etc/lynceus-ai.deploy') or os.path.exists(os.path.join(_data(), 'ai.deploy'))      # Lynceus 1.0.0.0: nts-firstboot이 root 소유 /etc에 둔다(앱 폴더의 예전 표식은 업그레이드 전 VM용)


def ai_flag():
    """AI 예약분을 뺄지: AI 구성으로 배포했거나, 내장 AI가 켜져 있고 모델이 있을 때(ai.py가 <data>/ai.reserve를 둔다). 크기 판정은 암호화된 설정을 읽기 전에 하므로 파일로 표시한다"""
    return ai_deploy() or os.path.exists(os.path.join(_data(), 'ai.reserve'))


def reserve():
    """지금 빼는 예약분(vCPU, GB): <data>/ai.reserve 가 'gpu' 면 GPU 모드 예약분, 아니면 CPU 예약분(AI 구성으로 배포만 한 경우 포함)"""
    try:
        if open(os.path.join(_data(), 'ai.reserve')).read().strip() == 'gpu': return AI_CPU_GPU, AI_MEM_GB_GPU
    except OSError: pass
    return AI_CPU, AI_MEM_GB


def detect(ai=None, n=None, g=None, w=None):
    if n is None: n, g = raw()
    if w is None: w = worlds()
    k = os.environ.get('NT_FF')
    if k in F: return k
    if ai is None: ai = ai_flag()
    rc, rg = reserve() if ai else (0, 0)
    return classify(n - rc, g - rg, w)


def ai_check(n=None, g=None, dep=None, w=None):
    """내장 AI를 켤 수 있는지. 진단 크기는 Small 이상 + AI 예약분이 있어야 한다(Tiny에는 켤 수 없다).
    돌려주는 값: ok, 부족하면 정확히 더할 양이 담긴 문장, AI를 켠 뒤의 크기, 지금 크기"""
    if n is None: n, g = raw()
    if dep is None: dep = ai_deploy()
    if w is None: w = worlds()
    now, after = classify(n, g, w), classify(n - AI_CPU, g - AI_MEM_GB, w)
    if dep: now = after      # AI 구성으로 배포: 이미 예약분을 뺀 크기로 돌고 있다
    sc, sg, _ = need('small', w)
    need_c = max(0, sc + AI_CPU - n)
    add_g = 0 if g >= (sg + AI_MEM_GB) * TOL else max(1, int(-(-(sg + AI_MEM_GB - g) // 1)))
    if after == 'tiny':
        parts = [('%d vCPU' % need_c) if need_c else '', ('%d GB' % add_g) if add_g else '']
        what = ' and '.join(p for p in parts if p) or '%d vCPU and %d GB' % (AI_CPU, AI_MEM_GB)
        return {'ok': False, 'msg': 'The built-in AI needs at least %d vCPU and %d GB (Small %d vCPU %d GB plus the AI reserve %d vCPU %d GB). This VM has %d vCPU and %.0f GB. Add %s to this VM' % (sc + AI_CPU, sg + AI_MEM_GB, sc, sg, AI_CPU, AI_MEM_GB, n, g, what),
                'now': now, 'after': after, 'cpu': n, 'ram': round(g, 1)}
    note = '' if after == now else 'With the AI on, the diagnostic size becomes %s (now %s). To keep %s, add %d vCPU and %d GB to this VM' % (F[after][0], F[now][0], F[now][0], AI_CPU, AI_MEM_GB)
    return {'ok': True, 'msg': note, 'now': now, 'after': after, 'cpu': n, 'ram': round(g, 1)}


def shortfall(n=None, g=None, w=None, ai=None, data_gb=None):
    """붙인 월드 수에 비해 VM 자원이 모자란지: 1월드로 판정한 등급(base)을 w월드에서 지키려면 줄 vCPU · 메모리, 데이터 디스크 부족, 월드 수 초과.
    돌려주는 값: [{'k': 'worlds'|'res'|'disk', ...}] — 문장은 say_short"""
    if os.environ.get('NT_FF') in F and n is None: return []      # 시험 환경이 크기를 정해 두었다
    if n is None: n, g = raw()
    if w is None: w = worlds()
    if ai is None: ai = ai_flag()
    rc, rg = reserve() if ai else (0, 0); n0, g0 = n - rc, g - rg
    out = []; base, now = classify(n0, g0, 1), classify(n0, g0, w)
    if w > F[now][3]: out.append({'k': 'worlds', 'w': w, 'max': F[now][3], 'size': now})
    cn, mn, _ = need(now, w)
    # 1월드 기준 등급보다 낮아졌고, 지금 등급에 필요한 양보다 25% 이상 많은 자원이 있을 때(= 더 큰 등급용으로 만든 VM 에 월드를 더했다)만 알린다.
    # 그 등급 × 월드 수 구성(예: large-w3)으로 배포한 VM 은 필요량과 같으므로 알리지 않는다
    if now != base and w <= F[base][3] and (n0 >= cn * 1.25 or g0 >= mn * 1.25):
        c, m, _ = need(base, w)
        out.append({'k': 'res', 'w': w, 'base': base, 'now': now, 'cpu': c + rc, 'ram': m + rg, 'add_cpu': max(0, c - n0), 'add_ram': max(0, int(-(-(m - g0) // 1)))})
    if data_gb is not None:
        d = need(now, w)[2]
        if data_gb < d * .95: out.append({'k': 'disk', 'w': w, 'size': now, 'need': d, 'have': int(data_gb)})
    return out


def say_short(s):
    m = []
    for x in s:
        if x['k'] == 'worlds': m.append('%d worlds are attached, but the %s size allows %d. Remove a world, or give this VM more vCPU and memory' % (x['w'], F[x['size']][0], x['max']))
        elif x['k'] == 'res': m.append('With %d worlds attached, this VM runs as %s instead of %s. To keep %s with %d worlds, give the VM %d vCPU and %d GB (add %d vCPU and %d GB)' % (x['w'], F[x['now']][0], F[x['base']][0], F[x['base']][0], x['w'], x['cpu'], x['ram'], x['add_cpu'], x['add_ram']))
        elif x['k'] == 'disk': m.append('The data disk has %d GB, but %s with %d worlds needs %d GB. Enlarge the data disk' % (x['have'], F[x['size']][0], x['w'], x['need']))
    return m


def _mk(k, ai, w=1):
    d = dict(zip(K, F[k]), key=k, os_disk=OS_DISK_GB, worlds=w)
    c, m, dk = need(k, w)
    d.update(cpu=c, ram=m, disk=dk, cpu1=F[k][1], ram1=F[k][2], disk1=F[k][16])
    # 월드 수마다 필요량(화면 표: 등급 × 1 · 2 · 3월드). AI 는 고정분이라 어느 월드 수에서나 같은 양을 더한다(Tiny 에는 없다)
    d['by_w'] = {str(i): dict(zip(('cpu', 'ram', 'disk'), need(k, i)), ai_cpu=need(k, i)[0] + AI_CPU if k != 'tiny' else None, ai_ram=need(k, i)[1] + AI_MEM_GB if k != 'tiny' else None)
                 for i in range(1, WMAX + 1) if i <= F[k][3]}
    # 이 크기로 AI까지 쓰려면 VM에 줄 vCPU · 메모리. 디스크: 모델 팩은 OS 디스크에 있어 데이터 디스크는 그대로다(ai_disk 는 데이터 디스크가 없는
    # 단일 디스크 VM 이 AI 를 켤 때 권장하는 디스크 크기: 데이터 디스크 + OS 디스크)
    d.update(ai_cpu=c + AI_CPU if k != 'tiny' else None, ai_ram=m + AI_MEM_GB if k != 'tiny' else None, ai_disk=dk + OS_DISK_GB if k != 'tiny' else None)
    if ai is not None: d['ai'] = ai
    return d


NSXS = {k: F[k][K.index('nsx')] for k in F}      # 예전 이름(크기마다 붙일 수 있는 월드 = NSX 인스턴스 수). 원천은 F
KEY = detect()
L = _mk(KEY, ai_flag(), worlds())
ALL = [_mk(k, None) for k in F]


def refresh(w=None):
    """AI를 켜거나 끈 뒤 · 월드 수가 바뀐 뒤 크기를 다시 판정한다. L을 제자리에서 바꾸므로 ff.L을 쓰는 곳에 바로 반영된다"""
    global KEY
    if w is None: w = worlds()
    KEY = detect(w=w); L.clear(); L.update(_mk(KEY, ai_flag(), w)); return L


def check(c):
    """넘은 항목(월드 하나의 개체 수 c, nsx 는 붙인 월드 수). 한도를 넘으면 알리고, 개체 수가 1.5배를 넘으면 동기화하지 않는다.
    NSX(월드) · vCenter 인스턴스 수는 유형마다 세어 알리기만 한다(등록에서 막는다)"""
    over = [(k, c[k], L[k]) for k in T if c.get(k, 0) > L[k]]; hard = [x for x in over if x[1] > 1.5 * x[2] and x[0] not in INST]
    return over, hard


def say(o): return ', '.join('%s %s (limit %s)' % (T[k], format(n, ','), format(m, ',')) for k, n, m in o)
VCS_OVER = 'NSX instance %s has %s vCenter instances (limit %s for this size). Redeploy with a larger size, or assign vCenters to another NSX instance'


def say_w(o, name, tag=False):
    """FF-N1 C-VCWORLD: 월드(NSX 인스턴스) 하나의 초과 목록 o 를 문장으로. vCenter 인스턴스 수 초과(vcs)는 그 NSX 인스턴스 이름 · 수 · 한도 · 조치를
    한 문장으로 적는다(동기화로 소속이 드러나 넘친 경우 — 실제 장비 상태라 거부하지 않고 알린다). tag 면 다른 항목 앞에 'name: '"""
    a = [x for x in o if x[0] != 'vcs']; s = []
    if a: s.append('%s: %s' % (name, say(a)) if tag else say(a))
    s += [VCS_OVER % (name or 'NSX', format(n, ','), format(m, ',')) for k, n, m in o if k == 'vcs']
    return '; '.join(s)
