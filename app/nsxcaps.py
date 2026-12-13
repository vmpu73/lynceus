"""버전별 기능 표 — 한 곳. 고른 세계의 NSX 버전으로 화면(도구 · 탭) · 명령 · API 를 쓸 수 있는지 판정한다.

상태
  on     쓸 수 있다
  note   쓸 수 있다. 다만 Lynceus 가 그 버전에서 출력 형식을 실측하지 않았다(이유 한 줄을 함께 보인다)
  off    쓸 수 없다 — 화면은 회색으로 두고 이유 한 줄을 보인다

규칙(행)  (키, 이름, 최소 버전, 그 버전 미만일 때 상태, 근거)
  - 최소 버전은 Lynceus 가 명령 · 출력 해석을 실측한 버전이다(근거 칸의 모듈 주석). 공식 문서의 도입 버전이 아니다.
  - Drop Reasons 는 폐기 카운터를 해석해 원인을 단정하므로, 실측하지 않은 버전에서는 잘못된 원인을 보일 수 있어 끈다(off).
    그 밖의 도구는 결과를 그대로 보여 주므로 켜 두고 안내만 한다(note).
  - NSX 가 없는 세계(소속 없는 vCenter)는 NSX 를 읽는 모든 도구가 off.
"""
import re

ROWS = (      # 근거: 괄호 안 모듈의 머리 주석(실측 버전)
    ('drops', 'Drop Reasons', '4.2.3', 'off', 'Drop counters and their meaning were verified only on NSX 4.2.3 and later. On an earlier version the cause shown could be wrong, so this tool is turned off.'),      # app/dropx.py
    ('dcmd', 'Device Commands', '4.2.3', 'note', 'Command names and output formats were verified on NSX 4.2.3. On an earlier version some commands may not exist.'),      # app/cmdlib.py
    ('clk', 'Control Plane and Clock', '4.2.3', 'note', 'Edge clock and controller commands were verified on NSX 4.2.3. On an earlier version some values may not be read.'),      # app/tools2.py
    ('edgesr', 'Edge Gateways and HA', '4.2.3', 'note', 'Edge HA commands were verified on NSX 4.2.3. On an earlier version some values may not be read.'),      # app/edgesr.py
    ('devapi', 'Device API', '4.2.3', 'note', 'API paths were compared with the NSX 4.2.3 API specification. On an earlier version some paths may not exist.'),      # app/devapi.py
)
NOWHY = 'This world has no NSX Manager. Assign the vCenter to an NSX instance in Administration › Integrations.'
NSXPAGES = ('drops', 'dcmd', 'clk', 'edgesr', 'devapi', 'tool', 'evt', 'cap', 'core', 'diag', 'chg', 'tail', 'term', 'health', 'cmp', 'board')


def vt(v):
    """'4.2.1.3.0.24533884' → (4, 2, 1, 3). 읽지 못하면 None"""
    m = re.match(r'\s*(\d+(?:\.\d+)*)', str(v or ''))
    if not m: return None
    return tuple(int(x) for x in m.group(1).split('.')[:4])


def table(version, nsx=True):
    """키 → {'st': on|note|off, 'why': 이유(고정 문장), 'min': 필요한 버전, 'cur': 이 인스턴스 버전, 'name': 이름}.
    version 이 비어 있으면(동기화 전) 판정하지 않는다(on)"""
    o = {}
    if not nsx:
        for k in NSXPAGES: o[k] = {'st': 'off', 'why': NOWHY, 'name': k, 'min': '', 'cur': ''}
        return o
    v = vt(version); cur = '.'.join(map(str, v)) if v else ''
    for k, nm, mn, below, why in ROWS:
        o[k] = {'st': 'on', 'why': '', 'name': nm, 'min': mn, 'cur': cur} if v is None or v >= vt(mn) else {'st': below, 'why': why, 'name': nm, 'min': mn, 'cur': cur}
    return o


def ok(key, version):
    """서버 쪽 판정: off 면 이유(문자열), 쓸 수 있으면 ''"""
    z = table(version).get(key) or {}
    return z.get('why', '') if z.get('st') == 'off' else ''
