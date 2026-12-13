"""어플라이언스 운영체제 강화 상태(설정 › 보안 적용 현황 › Appliance operating system).
root 타이머(lynceus-hardening-report.timer)가 부팅 2분 뒤 · 하루 한 번 읽기 전용 점검(deploy/hardening-check.sh)을 돌려
/var/lib/lynceus-hardening/report.txt 에 남기고, 웹 서비스(root 아님)는 그 파일만 읽어 행마다 결과를 낸다.
웹 서비스 계정 행은 서비스 자신의 프로세스 상태(/proc/self/status: uid · 권한 · NoNewPrivs · seccomp)를 직접 잰다.
개발 실행(NT_APPLIANCE 없음)은 모든 행이 해당 없음(na)."""
import os, re, time

REPORT = os.environ.get('NT_OSCHECK_REPORT', '/var/lib/lynceus-hardening/report.txt')
PENDING_S = 600      # 부팅 뒤 10분 안: 첫 점검(타이머 OnBootSec=2min)이 아직 돌지 않았을 수 있다 → 실패가 아니라 검토(첫 점검 대기 중), 결함 26
STALE_S = 26 * 3600      # 하루 한 번 + 여유. 넘으면 결과가 오래됨(검토 필요)
# 화면 행 ↔ 점검 항목 ID(docs/SECURITY-HARDENING-OS.md). N 은 커널 · 네트워크 매개변수(ID 없이 N 한 글자)
ROWS = {
    'network': ('F-',),
    'ssh': ('S-', 'P-', 'B-'),
    'kernel': ('N', 'A-'),
    'other': ('T-', 'V-', 'O-'),
}
LINE = re.compile(r'^(PASS|FAIL|WARN)\s+(\S+)\s+(.*)$')
CAP_NET_BIND_SERVICE = 1 << 10


def _group(i):
    for k, pre in ROWS.items():
        for p in pre:
            if (p == 'N' and (i == 'N' or i.startswith('N-'))) or (p != 'N' and i.startswith(p)): return k
    return 'other'


def parse(text):
    """점검 출력 → {행: {'pass': n, 'fail': [..], 'warn': [..]}} 와 종료 줄의 존재(끝까지 돌았는지)"""
    g = {k: {'pass': 0, 'fail': [], 'warn': []} for k in ROWS}
    done = False
    for l in (text or '').splitlines():
        if l.startswith('== result:'): done = True
        m = LINE.match(l.strip())
        if not m: continue
        r, i, t = m.groups(); k = _group(i); x = g[k]
        if r == 'PASS': x['pass'] += 1
        elif r == 'FAIL': x['fail'].append('%s %s' % (i, t[:160]))
        else: x['warn'].append('%s %s' % (i, t[:160]))
    return g, done


def service_account(status_path='/proc/self/status'):
    """웹 서비스 프로세스: root 가 아니고, 실효 권한은 낮은 포트 열기(CAP_NET_BIND_SERVICE)뿐이고, 권한 상승 금지(NoNewPrivs)인지"""
    try: st = dict(l.split(':', 1) for l in open(status_path).read().splitlines() if ':' in l)
    except OSError: return {'st': 'fail', 'why': ['cannot read process status']}
    why = []
    try:
        uid = int(st.get('Uid', '0').split()[1])
        if uid == 0: why.append('runs as root')
    except (ValueError, IndexError): why.append('unknown user id')
    try:
        cap = int(st.get('CapEff', '').strip() or 'ffff', 16)
        if cap & ~CAP_NET_BIND_SERVICE: why.append('extra capabilities beyond opening low ports')
    except ValueError: why.append('unknown capabilities')
    if st.get('NoNewPrivs', '').strip() != '1': why.append('NoNewPrivileges not set')
    return {'st': 'fail' if why else 'pass', 'why': why}


def trusted(p, owner=0):
    """보고서와 그 폴더가 root 소유이고 그룹 · 기타 쓰기가 없으며 심볼릭 링크가 아닌가. 아니면 이유(빈 문자열 = 믿을 수 있음)"""
    import stat
    for q in (p, os.path.dirname(os.path.abspath(p))):
        try: st_ = os.lstat(q)
        except OSError: return ''
        if stat.S_ISLNK(st_.st_mode): return 'report path is a symbolic link'
        if st_.st_uid != owner: return 'report not root-owned'
        if st_.st_mode & 0o022: return 'report writable by group or others'
    return ''


def uptime(path='/proc/uptime'):
    try: return float(open(path).read().split()[0])
    except (OSError, ValueError, IndexError): return None


def state(appliance, report=None, now=None, status_path='/proc/self/status', owner=0, uptime_path='/proc/uptime'):
    """행마다 {'st': pass|fail|warn|stale|missing|pending|na, 'why': [...]} 와 보고서 시각"""
    if not appliance:
        return {'t': None, 'rows': {k: {'st': 'na', 'why': []} for k in ('service',) + tuple(ROWS)}}
    out = {'service': service_account(status_path)}
    p = report or REPORT; now = now or time.time()
    try: txt = open(p, encoding='utf-8', errors='replace').read(); t = os.stat(p).st_mtime
    except OSError:
        up = uptime(uptime_path)
        if up is not None and up < PENDING_S:
            for k in ROWS: out[k] = {'st': 'pending', 'why': ['first check pending']}
            return {'t': None, 'rows': out}
        for k in ROWS: out[k] = {'st': 'missing', 'why': ['no OS hardening check result']}
        return {'t': None, 'rows': out}
    bad = trusted(p, owner)
    if bad:
        for k in ROWS: out[k] = {'st': 'fail', 'why': [bad]}
        return {'t': t, 'rows': out}
    g, done = parse(txt)
    for k, x in g.items():
        if not done: out[k] = {'st': 'fail', 'why': ['the OS hardening check did not finish']}
        elif x['fail']: out[k] = {'st': 'fail', 'why': x['fail'][:8]}
        elif not x['pass'] and not x['warn']: out[k] = {'st': 'fail', 'why': ['no check item in the report']}
        elif now - t > STALE_S: out[k] = {'st': 'stale', 'why': ['result older than a day']}
        elif x['warn']: out[k] = {'st': 'warn', 'why': x['warn'][:8]}
        else: out[k] = {'st': 'pass', 'why': [], 'n': x['pass']}
    return {'t': t, 'rows': out}
