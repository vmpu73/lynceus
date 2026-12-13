"""홈 › 환경 지도 — NSX Manager 클러스터 · vCenter · Edge 클러스터 · Tier-0 · Tier-1 · 세그먼트 · 로드 밸런서 · 호스트 클러스터를 한 그림의 재료로.

장비 호출 없음(기본): 이미 동기화한 인벤토리(tree · NSX 구성 topo)와 이미 받아 둔 상태만 합친다.
  상태 근거  ① 마지막 Health Check 결과(LAST.health) ② 켜진 알림 규칙(ALR.active) ③ Edge 마지막 사용률 읽기(LAST.edges)
            ④ vCenter 호스트 연결 · 유지 보수(동기화 시점) ⑤ 동기화 시점의 SR HA 상태
  근거마다 시점을 함께 돌려준다(화면은 '값 시점'을 보이고, 오래된 근거는 회색 문구로 알린다).
알람(선택): ?alarms=1 일 때만 NSX Manager 에 GET /api/v1/alarms?status=OPEN 한 번(인스턴스마다, 30초 캐시). 화면의 'NSX 알람 읽기' 단추가 부른다.
"""
import re

import nsxdefs
import threading
import time

ATTL = 30
_AF = {}      # 인스턴스마다 알람 읽기 잠금(single-flight)
_AC, _AL = {}, threading.Lock()
SEV = {'bad': 3, 'warn': 2, 'unk': 1, 'ok': 0}


def _worse(a, b): return a if SEV.get(a, 0) >= SEV.get(b, 0) else b


def _alarms(f):
    """인스턴스 하나의 열린 NSX 알람(30초 캐시). 실패하면 (None, 오류 문장)"""
    k = id(f)
    with _AL:
        c = _AC.get(k)
        if c and time.time() - c[0] < ATTL: return c[1], c[2], c[0]
        fl = _AF.setdefault(k, threading.Lock())
    with fl:      # 한 인스턴스는 한 번만 읽는다(탭 여러 개가 동시에 와도) — 기다린 요청은 방금 읽은 것을 쓴다
        with _AL:
            c = _AC.get(k)
            if c and time.time() - c[0] < ATTL: return c[1], c[2], c[0]
        return _alarms_read(f, k)


def _alarms_read(f, k):
    try: L, err = f.nsx.all('/api/v1/alarms?status=OPEN') + f.nsx.all('/api/v1/alarms?status=ACKNOWLEDGED'), ''
    except Exception as e: L, err = None, str(e) or type(e).__name__
    t = time.time()
    with _AL: _AC[k] = (t, L, err)
    return L, err, t


# ── 저장해 두는 알람 · 문제 이벤트(Home 판정 근거). 장비를 다시 부르지 않고 마지막으로 읽은 것을 쓴다
def compact(a, src=''):
    """NSX 알람 한 건 → 저장용 요약(열린 것만 쓴다)"""
    return {'id': a.get('id') or '', 'sev': 'bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', 'severity': a.get('severity') or '', 'st': a.get('status') or '',
            'ev': a.get('event_type_display_name') or a.get('event_type') or '', 'et': a.get('event_type') or '', 'feat': a.get('feature_display_name') or a.get('feature_name') or '',
            'sum': re.sub(r'\s+', ' ', str(a.get('summary') or a.get('description') or ''))[:300], 'node': a.get('node_id') or '', 'node_name': a.get('node_display_name') or '',
            'ent': a.get('entity_id') or '', 'etype': a.get('entity_resource_type') or '', 't': (a.get('last_reported_time') or a.get('_last_modified_time') or 0) / 1000,
            't1': (a.get('first_reported_time') or a.get('_create_time') or 0) / 1000, 'src': src,
            'path': [p for p in a.get('alarm_source') or [] if isinstance(p, str) and p.startswith('/')][:4],
            'desc': re.sub(r'\s+', ' ', str(a.get('description') or ''))[:400] if a.get('summary') else ''}


OVL = ('alarm_service_overloaded', 'heavy_volume_of_alarms')      # hclive.OVL 과 같은 두 종류
M_OVL = 'The NSX alarm service is overloaded (%s, read at %s). New alarms are not shown in the alarm list, so no open alarm does not mean normal. Check the NSX syslog'


def overloaded(rows):
    """저장한 알람 중 알람 서비스 과부하(알람 관리 기능) — 이름 목록 문자열, 없으면 ''. 예전 저장본(event_type 없음)은 표시 이름으로 맞춘다"""
    n = lambda v: re.sub(r'[^a-z]+', '_', str(v or '').lower()).strip('_')
    return ', '.join(sorted({a.get('et') or n(a.get('ev')) for a in rows or [] if (a.get('et') or n(a.get('ev'))) in OVL}))


def snapshot(rows, src, err=None, t=None):
    """LAST['alarms'] 에 둘 것 — rows: compact() 목록, src: 'changes'(변경 및 알람) | 'envmap'(지도의 알람 읽기)"""
    return {'t': t or time.time(), 'src': src, 'rows': [r for r in rows if r.get('st') in ('OPEN', 'ACKNOWLEDGED', '')], 'err': list(err or [])}


REC = re.compile(r'\b(restored|recovered|reconnected|completed|successfully|exited|cleared|is back|returned to|is responding|connected)\b', re.I)      # 복구 · 완료 문장
ONEOFF = re.compile(r'(login|log in|logon|authenticat|password|ssh).{0,40}(fail|denied|reject|invalid)|(fail|denied|reject|invalid|cannot|can\'t|unable to).{0,40}(login|log in|logon|authenticat|password)', re.I)      # 상태가 아니라 한 번 일어난 사건(복구 이벤트 없음)
ACK = {'get': lambda: {}}      # Lynceus 안의 확인(Acknowledge) 목록 {키: {who, why, t, until, obj, src, text}} — 장비에는 쓰지 않는다. routes() 가 저장소로 바꾼다
ACK_MAX = 7 * 86400


def akey(i, src, text):
    """확인 키: 개체 · 출처 · 문장이 같은 근거(같은 알람 · 같은 이벤트 · 같은 링크 판정)"""
    import hashlib
    return hashlib.sha1(('%s|%s|%s' % (i, src, str(text or '')[:240])).encode(), usedforsecurity=False).hexdigest()[:16]


def acks(now=None):
    now = time.time() if now is None else now
    try: A = ACK['get']() or {}
    except Exception: A = {}
    return {k: v for k, v in A.items() if isinstance(v, dict) and (v.get('until') or 0) > now}


ONEOFF_KEEP = 3600   # 한 번 일어난 사건을 개체 상태에 반영하는 시간(초). 지나면 변경 및 알람 목록에만 남는다
PEV_OLD = 1800       # 30분이 지난 미해결 문제는 지우지 않고 old 표시만 한다(화면은 근거 시점으로 오래됨을 보인다)

# 문제와 복구를 짝짓는 대상(같은 개체 안에서도 장치 · 데이터스토어 · NIC 가 다르면 다른 문제다)
SUBJ = [re.compile(r'\b(?:naa|eui|t10|mpx)\.[\w.:-]+', re.I),                 # 저장 장치
        re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{12}\b', re.I),  # VMFS 볼륨 uuid
        re.compile(r'\b(?:vmnic|vmk|vmhba)\d+(?::\S+)?', re.I),                   # NIC · VMkernel · HBA
        re.compile(r'\(([^()]{2,80})\)')]                                     # 괄호 안 이름(데이터스토어 이름 등)
TOPIC = [('conn', re.compile(r'not responding|disconnected|is responding|reconnected|\bconnected\b|connection', re.I)),
         ('ha', re.compile(r'vSphere HA|failover|host failure', re.I)),
         ('storage', re.compile(r'volume|datastore|storage|path|device|APD|PDL', re.I)),
         ('net', re.compile(r'uplink|network|link|redundancy', re.I))]


def subjects(msg):
    """문장에서 짝짓기 대상(장치 · 볼륨 · NIC · 괄호 이름) 집합"""
    out = set()
    for rx in SUBJ:
        for m in rx.finditer(msg): out.add((m.group(1) if m.groups() else m.group(0)).strip().lower())
    return out


def topic(msg): return next((k for k, rx in TOPIC if rx.search(msg)), '')


def closes(p, r):
    """복구 r 이 문제 p 를 닫는가: 같은 개체, 뒤에 일어남, 그리고 같은 대상(장치 · 볼륨 · NIC 등)을 말하거나
    둘 다 대상이 없으면 같은 종류(연결 · HA · 저장소 · 네트워크)일 때만"""
    if p.get('obj') != r.get('obj') or (r.get('t') or 0) < (p.get('t') or 0): return False
    a, b = subjects(str(p.get('msg') or '')), subjects(str(r.get('msg') or ''))
    if a or b: return bool(a & b)
    ta = topic(str(p.get('msg') or '')); return bool(ta) and ta == topic(str(r.get('msg') or ''))


def problems(rows, t, old=PEV_OLD):
    """변경 및 알람 목록(rows) → 아직 풀리지 않은 문제 이벤트(vCenter 만). 심각도는 변경 및 알람 분류표(chgsev)를 그대로 쓴다.
    - vCenter 알람: 대상 · 알람 이름별 마지막 상태가 Red 인 것
    - 그 밖의 심각 이벤트와 이중화 감소(주의, att): 같은 개체 · 같은 대상의 복구 이벤트가 뒤에 오지 않은 것(closes). 다른 장치의 복구로는 닫지 않는다.
    - 오래된 미해결 문제도 지우지 않는다: 읽은 시점보다 old 초(30분) 이전이면 'old': True (QA ACC-06)
    NSX 알람은 compact() 로 따로 저장하고, Lynceus 알림은 켜진 규칙(ALR.active)이 이미 판정한다."""
    last, bad, rec = {}, [], []
    for r in sorted([r for r in rows if r.get('src') == 'vCenter'], key=lambda z: z.get('t') or 0):
        msg = str(r.get('msg') or '')
        if r.get('kind') == 'Alarm':
            m = re.search(r"[Aa]larm '([^']+)'", msg); last[(r.get('obj'), m.group(1) if m else msg[:60])] = r
        elif r.get('sev') == 'bad' or r.get('att'): bad.append(r)      # 심각도를 먼저 본다: 심각 문장에 connected · completed 가 들어 있어도 복구가 아니다(QA RCK-03). att = 이중화 감소(주의지만 확인 필요)
        elif r.get('sev') == 'ok' or (r.get('sev') in ('info', '', None) and REC.search(msg)): rec.append(r)      # 복구 문장 검사는 분류표가 정하지 못한 정보 이벤트에만 보조로
    out = [p for p in bad if not any(closes(p, r) for r in rec)] + [r for r in last.values() if r.get('sev') == 'bad']
    out.sort(key=lambda z: -(z.get('t') or 0)); seen = set()
    out = [r for r in out if (r.get('obj'), r.get('msg')) not in seen and not seen.add((r.get('obj'), r.get('msg')))]      # 같은 문장은 가장 최근 한 번
    return [{'t': r.get('t'), 'src': r.get('src'), 'sev': r.get('sev'), 'kind': r.get('kind'), 'obj': r.get('obj') or '', 'msg': str(r.get('msg') or '')[:300], 'att': 1 if r.get('att') else 0,
             'old': (r.get('t') or 0) < t - old} for r in out[:20]]


EVKEEP = 7 * 86400      # 이어 두는 미해결 문제의 최대 나이(이보다 오래되면 지운다)
NOREC = 'Could not confirm recovery · re-read with a longer period'
GAPCAP = 'Could not confirm recovery · re-read with a longer period (the recovery read limit was reached)'      # QA UX10-N5: 틈 읽기 상한(수집기 · 이벤트 수)에 걸려 읽지 않은 이름
UNCONF = 'Seen while another vCenter could not be read · not confirmed yet · read again when every vCenter answers'      # QA UX9-N1
STALE = 'Could not confirm · last checked'      # QA UX9-N2: 화면은 뒤에 '마지막 확인' 시각(since)을 붙인다
HOLE = ('*', 'vCenter', 'hole')      # evgap 의 '마지막 온전 읽기 이후 전체' 항목 key(QA UX9-N1 b)
_NOTE = ('why', 'was', 'lost', 'unconf', 'since')


def _carried(pv, a, now):
    """이전 저장본에서 이번에 이어 둘 문제 행: 화면 기간 시작(a) 전, 7일 이내"""
    return [z for z in (pv.get('rows') or []) if isinstance(z, dict) and a > (z.get('t') or 0) and (z.get('t') or 0) > now - EVKEEP]


def _chk(pv, z):
    """이 문제의 복구를 어디까지 확인했는가(그 시각까지의 vCenter 이벤트를 이미 읽음). chk 가 없는 예전 저장본은 저장 시각(t, 마지막으로 끝까지 읽은 때)"""
    if z.get('chk') is not None: return z['chk']
    return pv.get('t') or (z.get('t') or 0)


def _k(z): return (z.get('obj'), z.get('msg'), z.get('t'))


def evgap(prev, a, now):
    """화면 기간(a~) 앞에서 이어 둔 문제 중, 복구를 확인한 시각(chk)이 a 보다 앞이라 틈이 있는 것(QA UX5-01 · UX6-1).
    [{'key', 'obj', 'from'}] — from = 그 문제의 확인 시각(최대 7일 전). 문제마다 정해지고, 화면 읽기의 실패 · 잘림과 관계없다.
    /api/changes 는 이것만 개체별로 따로 읽는다(server.gap_read: 화면 읽기와 다른 수집기 · 작은 상한). 틈이 없으면 빈 목록 = 추가 읽기 없음."""
    pv = prev if isinstance(prev, dict) else {}
    out = []
    for z in _carried(pv, a, now):
        c = max(_chk(pv, z), z.get('t') or 0, now - EVKEEP)
        if c < a: out.append({'key': _k(z), 'obj': z.get('obj') or '', 'from': c})
    if pv.get('err') and pv.get('tried'):      # QA UX9-N1(b): 마지막 시도가 끝까지 읽지 못함 → 마지막 온전 읽기(t, 없으면 7일 전)부터 화면 기간 앞까지 전체를 한 번(vCenter 마다 수집기 하나, GAP_ALL 상한)
        c = max(pv.get('t') or 0, now - EVKEEP)
        if c < a: out.append({'key': HOLE, 'obj': '', 'from': c})
    return out


def evsnap(prev, rows, a, now, mn, nvc, gap=None, cat=()):
    """모든 vCenter 를 끝까지 읽었을 때(QA SCN-08: 그때만 Home 근거를 바꾼다) 저장할 vCenter 이벤트 결과.
    prev = 이전 저장본, rows = 화면 기간(a~now)에 읽은 vCenter 행 전부(화면 잘림 CHG_MAX 와 관계없이), nvc = vCenter 수,
    gap = 틈 읽기 결과 {'rows': 틈에서 읽은 행(Home 전용), 'ok': 끝까지 읽어 확인한 문제 key 집합}, cat = 이벤트 분류표를 읽지 못한 vCenter 이름(QA UX5-03).
    - 짧은 기간으로 읽어도 이전 미해결 문제(APD · PDL 등)를 지우지 않는다: 기간 시작 전 문제는 7일까지 이어 둔다(QA UX4-01).
      같은 장비 · 주제의 복구 이벤트가 화면 행 또는 틈 행에 있으면 problems() 가 닫는다.
    - 틈(evgap)을 끝까지 읽지 못한 문제만 Critical 로 단정하지 않고 unk + NOREC, lost 표시(QA UX5-01 · UX6-1). 틈은 다시 읽지 않으므로(chk 를 옮김)
      복구를 찾거나 7일이 될 때까지 unk. 틈 읽기의 잘림 · 실패는 화면 결과와 저장본의 err 에 넣지 않는다.
    - 행마다 chk = now(화면 기간까지 끝까지 읽었으므로 그 시각까지 복구를 확인함)."""
    pv = prev if isinstance(prev, dict) else {}; gap = gap or {}
    old = _carried(pv, a, now)
    need = {g['key'] for g in evgap(pv, a, now)}
    lost = (need - set(gap.get('ok') or ())) | {_k(z) for z in old if z.get('lost')}
    back = lambda z: dict({k: v for k, v in z.items() if k not in _NOTE}, sev=z.get('was') or 'bad') if z.get('sev') == 'unk' else z      # 알 수 없음 표시는 이번 판정에서 다시 정한다
    out = problems([back(z) for z in old] + list(gap.get('rows') or []) + list(rows), now)
    for z in out:
        k = _k(z); z['chk'] = now
        if k in lost: z.update(sev='unk', was=z.get('sev'), why=GAPCAP if k in (gap.get('cap') or ()) else NOREC, lost=1)
    hole = [z for z in [pv.get('hole')] if z and z[1] > now - EVKEEP]      # 전체 틈을 끝까지 읽지 못한 구간: 7일 동안 Home 에 알 수 없음으로 알린다(다시 읽지 않음)
    if HOLE in need and HOLE not in (gap.get('ok') or ()): hole = [[next(g['from'] for g in evgap(pv, a, now) if g['key'] == HOLE), a]]
    return {'t': now, 'min': mn, 'from': min([a] + [z['t'] for z in old]), 'rows': out, 'vc': nvc, 'partial': False, 'err': [], 'cat': list(cat), 'hole': hole[0] if hole else None}


def stale(z, now, last=None):
    """7일 규칙 한 곳(QA UX9-N2): 보관 기간(EVKEEP 7일)을 넘긴(t < now - EVKEEP, 딱 7일은 아직 아님) Critical · Warning 행은 지금의 Critical 이 아니다 →
    알 수 없음 + STALE + 마지막 확인 시각(since = chk, 없으면 마지막으로 읽은 때 last, 그것도 없으면 t)인 사본. 해당 없으면 z 그대로.
    저장할 때(evfail)와 읽을 때(evread)가 모두 이 함수만 쓴다."""
    if isinstance(z, dict) and z.get('sev') in ('bad', 'warn') and (z.get('t') or 0) < now - EVKEEP:
        return dict(z, was=z['sev'], sev='unk', why=STALE, since=z.get('chk') or last or z.get('t'))
    return z


def evread(ev, now):
    """읽을 때의 변환(/api/last · 환경 지도, 업그레이드 전 저장본 포함): stale() 을 적용한 사본. 저장본(last.json)은 바꾸지 않고, 바꿀 행이 없으면 받은 것 그대로"""
    if not isinstance(ev, dict) or not ev.get('rows'): return ev
    keep = [z for z in ev['rows'] if not (isinstance(z, dict) and ONEOFF.search(str(z.get('msg') or '')) and now - (z.get('t') or 0) > ONEOFF_KEEP)]      # 한 번 일어난 사건(로그인 실패 등)은 복구 이벤트가 없다 — 1시간 지나면 미해결 문제가 아니다(지도 · Home · Health Check 같은 규칙). 변경 및 알람 기록에는 남는다
    rows = [stale(z, now, ev.get('t')) for z in keep]
    return dict(ev, rows=rows) if len(keep) != len(ev['rows']) or any(x is not y for x, y in zip(rows, keep)) else ev


def evfail(rows, seen, now, last=None):
    """vCenter 이벤트를 끝까지 읽지 못한 시도(SCN-08 chg_fail)에서 저장본 행을 고친다.
    - 일부만 읽은 판에서 본 문제(seen)는 버리지 않고 '확인되지 않은 새 문제'(알 수 없음 + UNCONF)로 더한다. chk 를 두지 않으므로
      다음 온전 읽기가 그 시각부터 틈을 읽어 확인하거나(복구가 없으면 Critical) 확인하지 못하면 NOREC(QA UX9-N1)
    - 보관 기간(EVKEEP 7일)을 넘긴 Critical · Warning 은 지금의 Critical 이 아니다: 알 수 없음 + STALE + 마지막 확인 시각(since)(QA UX9-N2)"""
    old = [dict(z) for z in rows or [] if isinstance(z, dict)]; ks = {(z.get('obj'), z.get('msg')) for z in old}
    for z in problems(list(seen or []), now):
        if (z.get('obj'), z.get('msg')) in ks: continue
        z.update(was=z.get('sev'), sev='unk', why=UNCONF, unconf=1); old.append(z)
    return [stale(z, now, last) for z in old]


UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.I)


def targets(a, ix):
    """알람 한 건이 가리키는 지도 개체 id 목록. ix = build() 안의 색인 {'node', 'gw', 'path'}.
    ① alarm_source 정책 경로(/infra/tier-0s/T0-01 → Tier-0) ② entity_id · node_id: 게이트웨이 unique_id · realization_id,
    Edge 의 SR uuid, 전송 노드 id(Edge · Manager · 호스트) ③ 설명 문장 속 라우터 uuid(BGP Down 은 'In Router {lr_id}' 이고 entity_id 는 이웃이다)"""
    out = []
    for p in a.get('path') or []:
        if p in ix['path']: out.append(ix['path'][p])
    for k in [a.get('ent')] + UUID.findall('%s %s' % (a.get('sum') or '', a.get('desc') or '')):
        k = (k or '').lower()
        out += sorted(ix['gw'].get(k) or ())
        if k in ix['node']: out.append(ix['node'][k])
    n = ix['node'].get((a.get('node') or '').lower())      # 알린 노드: Edge · 호스트면 함께 칠하고, Manager 는 다른 대상을 못 찾았을 때만(LB 알람도 Manager 가 알린다)
    if n and (not out or not n.startswith('mgr:')): out.append(n)
    return list(dict.fromkeys(out))


def build(hub, last, active_alerts, rules, alarms=False, now=None, old_s=900):
    """now · old_s: Edge 사용량 한 줄이 이전 값이 되는 기준(줄마다 읽은 시각 rt, 없으면 목록 시각 t — QA TF2-N1)"""
    now = time.time() if now is None else now
    tr = hub.tree_ or {}
    topo_err = ''
    # 인스턴스(NSX Manager)마다 따로 읽는다: 두 번째 NSX 부터 게이트웨이 · 세그먼트 · LB id 에 인스턴스 표시(px)를 넣어 경로가 같아도 겹치지 않는다(첫 NSX 는 예전 id 그대로)
    FB = list(getattr(hub, 'fabs', None) or [hub])
    many = len(FB) > 1
    TP = []      # [(px, topo | None)]
    for f in FB:
        px = getattr(f, 'px', '') or ''
        if many and not getattr(f, 'tree_', None): TP.append((px, None)); continue
        try: TP.append((px, (f if many else hub).topo()))
        except Exception as e:
            TP.append((px, None)); m = '%s: %s' % (type(e).__name__, str(e)[:160])      # 게이트웨이 · 세그먼트가 빠진 이유를 화면에(QA FO-18)
            topo_err = topo_err or ('%s · %s' % (hub.name(f), m) if many and hasattr(hub, 'name') else m)
    tp = next((t for _, t in TP if t), None)
    gid = lambda px, path: 'gw:' + px + path
    mgrc = lambda px: px + 'mgrc'
    st, why, seen = {}, {}, {}
    AK = acks(now)      # 확인한 근거는 판정(색 · 개수)에서 빼고 why 에 sev 'ack' 으로만 남긴다(누가 · 왜 · 언제까지)
    fails = []      # QA TP9-C1: 읽기를 시도했다가 실패한 기록 (개체 id 목록, 출처, 이유 · 할 일, 시각) — 다른 근거가 없는 개체만 끝에서 unk 로 남긴다(회색 '아직 점검하지 않음'이 아니다)

    def mark(i, s, src, text, t=None, prev=None, base=None, fail=None):
        """prev · base · fail: 이전 값의 경고 · 심각(QA TF3-1 · TF4-N1) — 화면이 base(원래 문장) 뒤에 읽은 시각 HH:MM과 마지막 읽기 실패 이유(fail)를 붙인다"""
        if not i: return
        k = akey(i, src, text)
        if s in ('bad', 'warn') and k in AK:
            a = AK[k]; why.setdefault(i, []).append({'src': src, 'sev': 'ack', 'was': s, 'text': text, 't': t, 'k': k, 'ack': {x: a.get(x) for x in ('who', 'why', 't', 'until')}}); return
        st[i] = _worse(s, st.get(i, 'ok')); why.setdefault(i, []).append(dict({'src': src, 'sev': s, 'text': text, 't': t, 'k': k}, **{k: v for k, v in (('prev', prev), ('base', base), ('fail', fail)) if v}))

    def saw(i, src, t=None):
        """이 개체를 실제로 읽어 문제 없음을 확인한 근거(출처 · 시각). 근거가 없는 개체는 화면에서 정상이 아니라 확인하지 못함(QA FO-04)"""
        if i and (i not in seen or (t or 0) > (seen[i].get('t') or 0)): seen[i] = {'src': src, 't': t}

    # ① 마지막 Health Check: 개체별 최악 항목
    H, ht = last.get('health') or {}, last.get('health_t')
    # 확인하지 못한 항목(unk)도 개체에 남긴다. skip 은 '해당 없음'(예: Active Tier-0 가 없는 Edge 의 BGP)이라 버리지만, 항목이 전부 skip 이면 점검한 것이 없으므로 unk
    for z in H.get('objs') or []:
        oid = z.get('id') or (mgrc(max([(len(hub.name(f)), getattr(f, 'px', '')) for f in FB if getattr(f, 'px', '') and hasattr(hub, 'name') and str(z.get('name', '')).startswith(hub.name(f) + ' · ')] or [(0, '')])[1]) if z.get('kind') == 'NSX Manager' else '')      # 이름이 가장 길게 맞는 인스턴스(첫 일치가 아니라 — QA A-16)      # 여러 NSX: 클러스터 결과 이름 앞에 인스턴스 이름(hub.health)
        I = z.get('items') or []
        for it in I:
            s = {'info': 'ok'}.get(it.get('sev'), it.get('sev'))
            if s in ('bad', 'warn'): mark(oid, s, 'health', '%s: %s' % (it.get('check'), it.get('val')), ht)
            elif s == 'unk': mark(oid, 'unk', 'health', 'Health Check could not check %s%s' % (it.get('check'), ' (%s)' % (it.get('val') or ' · '.join(it.get('msgs') or [])) if it.get('val') or it.get('msgs') else ''), ht)
            elif s == 'ok': saw(oid, 'health', ht)
        if I and all(it.get('sev') == 'skip' for it in I):
            mark(oid, 'unk', 'health', 'Health Check could not check this object: %s' % ' · '.join(sorted({m for it in I for m in it.get('msgs') or []})[:2] or ['every check was skipped']), ht)
    # 현황 점검을 시도했지만 개체에 닿지 못함: 저장한 결과의 err(실행 실패) · 요청한 ids 중 결과가 없는 개체 · 실행 자체가 실패한 기록(health_fail, 마지막 결과보다 나중)
    devs = lambda: [x['id'] for k in ('edges', 'hosts', 'mgr') for x in tr.get(k) or []]
    got = {z.get('id') for z in H.get('objs') or []}
    if H.get('err'): fails.append(([i for i in (H.get('ids') or devs()) if i not in got], 'health', 'Health Check could not check this object: %s · To do: check the connection and account for this device, then run Health Check again' % str(H['err'])[:160], ht))
    elif H.get('ids'): fails.append(([i for i in H['ids'] if i not in got], 'health', 'Health Check did not reach this object in the last run · To do: run Health Check again for this object', ht))
    hf, hft = last.get('health_fail') or {}, last.get('health_fail_t') or 0
    if hf and hft > (ht or 0): fails.append(([i for i in (hf.get('ids') or devs()) if i not in got], 'health', 'Health Check could not run: %s · To do: check the connection and account for this device, then run Health Check again' % str(hf.get('err') or '')[:160], hft))
    # ② 켜진 알림 규칙
    R = {r['id']: r for r in rules}
    for rid, z in (active_alerts or {}).items():
        r = R.get(rid)
        if r: mark(r['obj'], 'bad' if r.get('sev') == 'critical' else 'warn', 'alert', '%s %s %s (now %s)' % (r.get('metric'), r.get('op'), r.get('val'), z.get('v')), z.get('t'))
    # ③ Edge 마지막 사용률 읽기
    E, et = (last.get('edges') or {}).get('rows') or [], (last.get('edges') or {}).get('t')
    erow = {z['id']: z for z in E}
    eerr = (last.get('edges') or {}).get('err') or []
    if eerr: fails.append(([e['id'] for e in tr.get('edges') or [] if e['id'] not in erow], 'edge', 'Usage could not be read: %s · To do: check access to the Edge, then select Refresh utilization in Edge Cores' % str(eerr[0])[:160], (last.get('edges') or {}).get('tried') or et))
    eold = eoal = 0
    for z in E:
        rt = z.get('rt') or et      # QA TF2-N1: 줄마다 읽은 시각으로 판정 · 표시(예전 저장본은 rt가 없어 목록 시각)
        has = any(z.get(k) is not None for k in ('status', 'dpx', 'svx', 'mem', 'tdn'))
        if z.get('err') and not has: mark(z['id'], 'unk', 'edge', 'Usage could not be read: %s' % str(z['err'])[:160], z.get('tried') or et); continue      # 이전 값도 없음
        if not has: continue
        er = str(z.get('err') or '')[:160]
        old = bool(er) or not rt or now - rt > old_s or rt > now + 60      # QA TF4-N1: 마지막 읽기 실패 = 이전 값 · TF4-N3: 미래 시각(시계 되돌림)도 이전 값
        P = []      # (심각도, 문장)
        if z.get('status') and z['status'] not in ('UP', 'SUCCESS'): P.append(('bad', 'Edge status %s' % z['status']))
        if z.get('tdn'): P.append(('bad', '%d tunnels down' % z['tdn']))
        for k, f_, lab in (('dp', 'dpx', 'DPDK core'), ('sv', 'svx', 'Service core'), ('mem', 'mem', 'Memory')):      # 기준은 nsxdefs.edge_th(NSX 알람 정의) 하나(QA ACC-09)
            sv, w, b = nsxdefs.edge_sev(k, z.get(f_), nsxdefs.px_of(z['id']))
            if sv: P.append((sv, '%s %g%% (%s from %g%%)' % (lab, z[f_], 'critical' if sv == 'bad' else 'warning', b if sv == 'bad' else w)))
        if not old:
            saw(z['id'], 'edge', rt)
            for sv, tx in P: mark(z['id'], sv, 'edge', tx, rt)
        elif P:      # QA TF3-1 · TF4-N1: 이전 값의 경고 · 심각은 묻지 않고 심각도를 지킨다(지금은 다를 수 있다는 메모 · 읽기 실패 이유 + 할 일, 화면이 prev 시각을 HH:MM으로 붙인다)
            eoal += 1
            for sv, tx in P:
                if er: mark(z['id'], sv, 'edge', '%s · Previous value · last refresh failed: %s · Action: Refresh utilization' % (tx, er), rt or z.get('tried'), prev=rt or z.get('tried'), base=tx, fail=er)
                else: mark(z['id'], sv, 'edge', '%s · Previous value, may differ now · Action: Refresh utilization' % tx, rt, prev=rt, base=tx)
        elif er: mark(z['id'], 'unk', 'edge', 'Usage could not be read: %s' % er, z.get('tried') or et)      # 이전 값이 정상 + 마지막 읽기 실패: 확인하지 못함(지금과 같음)
        else:      # 이전 값이 정상: 정상으로 세지 않는다(saw 없음) = 확인하지 못함
            eold += 1
            mark(z['id'], 'unk', 'edge', 'Not checked: only a previous Edge usage value is saved · Reason: not read in the last %d min · To do: select Refresh utilization in Edge Cores' % (old_s // 60), rt)
    # NSX 구성(동기화 시점)
    gw = {}      # key = (px, path)
    for px, t in TP:
        if not t: continue
        for k in ('t0', 't1'):
            for x in getattr(t, k, []) or []:
                gw[(px, x['path'])] = {'id': gid(px, x['path']), 'path': x['path'], 'inst': px, 'name': x.get('display_name') or x['path'].split('/')[-1], 'kind': k, 'ha': x.get('ha_mode') or x.get('failover_mode') or '', 't0': x.get('tier0_path') or '', 'edges': [], 'lbs': [], 'uid': [u for u in (x.get('unique_id'), x.get('realization_id')) if u], 'lr': x.get('unique_id') or ''}
    byname = {(g['inst'], g['kind'], g['name']): g for g in gw.values()}
    epx = lambda i: next((getattr(f, 'px', '') for f in FB if getattr(f, 'px', '') and str(i).startswith(f.px)), '')      # 세계 안에서는 NSX 가 하나여도 접두어(n2~ · n3~)가 있으므로 첫 Fabric 도 본다      # 개체 id → 인스턴스 표시
    srid = {}
    ecl, edges = {}, []
    for e in tr.get('edges') or []:
        r = erow.get(e['id'], {}); srs = []; px = e.get('inst') if e.get('inst') is not None else epx(e['id'])
        for c in e.get('children') or []:
            if c.get('kind') == 'sr':
                g = byname.get((px, 't0' if c.get('rtype') == 'T0' else 't1', re.sub(r'^SR-', '', c.get('name', ''))))
                srs.append({'name': re.sub(r'^SR-', '', c.get('name', '')), 'rtype': c.get('rtype'), 'ha': c.get('ha') or '', 'gw': g['id'] if g else ''})
                if g: g['edges'].append({'edge': e['id'], 'ha': c.get('ha') or ''})
                if c.get('sr'): srid.setdefault(c['sr'], set()).add(g['id'] if g else e['id'])
        ed = {'id': e['id'], 'inst': px, 'name': e['name'], 'ip': e.get('ip', ''), 'node': e.get('node'), 'etype': e.get('etype', ''), 'size': e.get('size', ''), 'cluster': e.get('cluster') or '', 'why': e.get('why') or '', 'srs': srs,
              'mem': r.get('mem'), 'core': max([v for v in (r.get('dpx'), r.get('svx')) if v is not None] or [None]) if r else None, 'tun': [r.get('tup'), r.get('tdn')] if r else None}
        if e.get('why') and 'not' in str(e.get('why')).lower(): mark(e['id'], 'unk', 'inventory', str(e['why']), tr.get('t'))
        edges.append(ed); ecl.setdefault(ed['cluster'], []).append(ed)
    seg, lbs = [], []
    for px, t in TP:
        if not t: continue
        cnt = {}
        att = {}      # 포트 attachment id → 세그먼트 경로
        for p in getattr(t, 'ports', []) or []:
            if p.get('parent_path'): cnt[p['parent_path']] = cnt.get(p['parent_path'], 0) + 1; att[(p.get('attachment') or {}).get('id')] = p['parent_path']
        svm = {}      # 세그먼트 경로 → 붙은 VM(이름 · NSX 인스턴스 uuid). NSX 포트 → VIF(lport_attachment_id) → VM(owner_vm_id = external_id)
        tvm = getattr(t, 'vm', None) or {}
        for x in getattr(t, 'vif', None) or []:
            sp = att.get(x.get('lport_attachment_id'))
            if not sp: continue
            vo = tvm.get(x.get('owner_vm_id')) or {}
            nm = vo.get('display_name') or ''
            if nm: svm.setdefault(sp, {})[nm] = x.get('owner_vm_id') or ''
        for s in t.seg or []:
            seg.append({'id': 'seg:' + px + s['path'], 'inst': px, 'name': s.get('display_name') or s['path'].split('/')[-1], 'gw': gid(px, s['connectivity_path']) if (px, s.get('connectivity_path')) in gw else '', 'vlan': ','.join(s.get('vlan_ids') or []),
                        'subnet': ', '.join(u.get('gateway_address', '') for u in s.get('subnets') or []), 'ports': cnt.get(s['path'], 0), 'vms': sorted(svm.get(s['path'], {}))})
        vsn = {}
        for v in t.vs or []: vsn.setdefault(v.get('lb_service_path'), []).append(v)
        for l in t.lbs or []:
            V = vsn.get(l['path'], [])
            lbs.append({'id': 'lbs:' + px + l['path'], 'inst': px, 'name': l.get('display_name') or l['path'].split('/')[-1], 'gw': gid(px, l['connectivity_path']) if (px, l.get('connectivity_path')) in gw else '', 'vs': len(V), 'vs_on': sum(1 for v in V if v.get('enabled', True)), 'size': l.get('size', '')})
            if (px, l.get('connectivity_path')) in gw: gw[(px, l['connectivity_path'])]['lbs'].append(l.get('display_name'))
    # vCenter · 호스트 클러스터 · Edge VM 이 올라간 호스트
    vcs, hc, hostof = [], {}, {}
    vstate = {}
    for vid, v in (tr.get('vc') or {}).items():
        for h in v.get('hosts') or []: vstate[(vid, h.get('mo'))] = h
    for vid, v in (tr.get('vc') or {}).items():
        if v.get('hosts'): saw('vc:' + vid, 'inventory', tr.get('t'))      # 동기화 때 호스트 목록을 읽었다
    for vid, v in (tr.get('vc') or {}).items():
        if v.get('error'): fails.append((['vc:' + vid], 'vcenter', 'vCenter could not be read at the last inventory sync: %s · To do: check the vCenter connection and account in Integrations, then sync the inventory' % str(v['error'])[:160], tr.get('t')))
        elif not v.get('hosts'): fails.append((['vc:' + vid], 'vcenter', 'Read 0 hosts from vCenter · To do: check the account permissions and the vCenter inventory', tr.get('t')))      # QA TP9-E: 응답은 했지만 호스트 0 — 미점검이 아니라 읽기 결과 이상
    verr = [str(v['error']) for v in (tr.get('vc') or {}).values() if v.get('error')]
    vinst, vname = {}, {}
    for f in FB:
        for vid, vo in (getattr(f, 'vcs', None) or {}).items():
            vinst.setdefault(vid, getattr(f, 'px', '') or ''); c_ = getattr(vo, 'c', None) or {}
            if isinstance(c_, dict) and c_.get('name'): vname[vid] = c_['name']      # 등록 이름(Integrations)이 있으면 그것, 없으면 주소
    for vid, v in (tr.get('vc') or {}).items(): vcs.append({'id': 'vc:' + vid, 'vc': vid, 'inst': vinst.get(vid, ''), 'name': vname.get(vid) or v.get('name') or v.get('addr') or vid, 'addr': v.get('name') or '', 'ver': v.get('ver') or '', 'hosts': len(v.get('hosts') or []), 'vms': len(v.get('vms') or []), 'err': str(v.get('error') or '')[:160]})
    enames = {e['name']: e['id'] for e in edges}; eips = {e['ip']: e['id'] for e in edges if e['ip']}
    for h in tr.get('hosts') or []:
        z = vstate.get((h.get('vc'), h.get('mo'))) or {}
        state = str(z.get('state') or '').lower()
        o = {'id': h['id'], 'inst': epx(h['id']), 'dc': z.get('dc') or '', 'name': h['name'], 'ip': h.get('ip', ''), 'vc': h.get('vc', ''), 'cluster': h.get('cluster') or '?', 'cpu': h.get('cpu'), 'mem': h.get('mem'), 'mm': bool(h.get('mm')), 'state': state or 'unknown', 'nsx': not h.get('nonsx') and 'not prepared' not in str(h.get('nossh') or h.get('why') or '').lower(), 'vms': sum(1 for c in h.get('children') or [] if c.get('kind') == 'vm')}
        if state == 'connected': saw(h['id'], 'vcenter', tr.get('t'))
        elif not state and h.get('vc'):      # QA TP9-C1: vCenter 를 읽었는데 이 호스트 상태가 없다(동기화 실패 · 목록에 없음) — 미점검이 아니라 읽기 실패
            ve = ((tr.get('vc') or {}).get(h['vc']) or {}).get('error')
            fails.append(([h['id']], 'vcenter', 'vCenter did not report this host at the last inventory sync%s · To do: check the vCenter connection in Integrations, then sync the inventory' % (': %s' % str(ve)[:160] if ve else ''), tr.get('t')))
        elif not state and verr:     # vCenter 읽기 실패 때 merge_vc 는 호스트에 vc 를 달지 않는다 — 어느 vCenter 소속인지 몰라도 상태를 못 읽은 것
            fails.append(([h['id']], 'vcenter', 'vCenter could not be read at the last inventory sync, so the state of this host is not known: %s · To do: check the vCenter connection and account in Integrations, then sync the inventory' % verr[0][:160], tr.get('t')))
        if state and state != 'connected': mark(h['id'], 'bad', 'vcenter', 'Host %s in vCenter' % state, tr.get('t'))
        if o['mm']: mark(h['id'], 'maint', 'vcenter', 'In maintenance mode', tr.get('t'))
        hc.setdefault((o['vc'], o['cluster']), []).append(o)
        for c in h.get('children') or []:
            if c.get('kind') == 'vm' and (c.get('name') in enames or c.get('ip') in eips): hostof[enames.get(c.get('name')) or eips.get(c.get('ip'))] = h['id']
    # NSX 알람: 기본은 저장해 둔 마지막 읽기(변경 및 알람 화면 · 지도의 알람 읽기), alarms=True 면 지금 다시 읽어 저장할 것을 돌려준다
    IX = {getattr(f, 'px', '') or '': {'node': {}, 'gw': {}, 'path': {}} for f in FB}      # 인스턴스마다 따로(정책 경로는 NSX 마다 같을 수 있다)
    for z in edges + (tr.get('mgr') or []) + (tr.get('hosts') or []):
        if z.get('node'): IX.setdefault(epx(z['id']), {'node': {}, 'gw': {}, 'path': {}})['node'][str(z['node']).lower()] = z['id']
    for l in lbs: IX[l['inst']]['path'][l['id'][4 + len(l['inst']):]] = l['id']
    for g in gw.values():
        IX[g['inst']]['path'][g['path']] = g['id']
        for u in g.pop('uid'): IX[g['inst']]['gw'].setdefault(str(u).lower(), set()).add(g['id'])
    for u, S in srid.items():
        for i in S: IX.setdefault(epx(i[3:] if i.startswith('gw:') else i), {'node': {}, 'gw': {}, 'path': {}})['gw'].setdefault(str(u).lower(), set()).add(i)      # SR uuid → 게이트웨이(못 찾으면 그 Edge)
    isrc = {('NSX ' + hub.name(f)) if many and hasattr(hub, 'name') else 'NSX': getattr(f, 'px', '') or '' for f in FB}      # 알람 출처 문구(compact src) → 인스턴스
    ix = IX.get('', next(iter(IX.values())))
    MC = sorted({mgrc(epx(m['id'])) for m in tr.get('mgr') or []})      # 인스턴스마다 Manager 클러스터 하나
    snap = last.get('alarms') if isinstance(last.get('alarms'), dict) else None
    al = {'read': False, 'stored': bool(snap)}
    if alarms:
        rows, err, tt = [], [], None
        for f in getattr(hub, 'fabs', [hub]):
            if not getattr(f, 'tree_', None): continue
            L, e_, tt = _alarms(f)
            if L is None: err.append(e_); continue
            nm = hub.name(f) if len(getattr(hub, 'fabs', [])) > 1 and hasattr(hub, 'name') else ''
            rows += [compact(x, 'NSX ' + nm if nm else 'NSX') for x in L]
        if not err or rows: snap = snapshot(rows, 'envmap', err, tt); al['snap'] = snap
        al.update(read=True, err=err)
    if snap:
        al.update(n=0, other=0, t=snap.get('t'), src=snap.get('src'), err=al.get('err') or snap.get('err') or [])
        ovl = overloaded(snap.get('rows'))
        if ovl:      # QA COV-01: 알람 서비스 과부하면 새 알람이 목록에 오지 않는다 — '열린 알람 없음'을 정상 근거로 쓰지 않고 확인하지 못함으로
            al['overload'] = M_OVL % (ovl, time.strftime('%H:%M:%S', time.localtime(snap.get('t') or time.time())))
            for i in [e['id'] for e in edges] + [g['id'] for g in gw.values()] + [l['id'] for l in lbs] + [z['id'] for z in seg] + [m['id'] for m in tr.get('mgr') or []] + MC: mark(i, 'unk', 'alarm', al['overload'], snap.get('t'))
        elif not al['err']:      # 알람을 읽었으면 NSX 개체마다 '열린 알람 없음' 이 근거가 된다(알람이 있으면 mark 가 이긴다)
            for i in [e['id'] for e in edges] + [g['id'] for g in gw.values()] + [l['id'] for l in lbs] + [z['id'] for z in seg] + [m['id'] for m in tr.get('mgr') or []] + MC: saw(i, 'alarms', snap.get('t'))
        for a in snap.get('rows') or []:
            tg = targets(a, IX.get(isrc.get(a.get('src'), ''), ix)); txt = '%s%s' % (a.get('ev'), ' — ' + a['sum'] if a.get('sum') else '')
            for i in tg:
                mark(i, a.get('sev') or 'warn', 'alarm', txt, a.get('t') or snap.get('t'))      # 근거 시각 = NSX 가 마지막으로 보고한 시각(읽은 시각 아님)
                if a.get('id'): why[i][-1]['aid'] = a['id']      # 화면이 그 알람(변경 및 알람 · NSX Manager)으로 연결한다
            if not tg: al['other'] += 1
            al['n'] += 1
    if al.get('err'):      # NSX 알람 읽기 실패: 알람으로 확인할 NSX 개체(다른 근거가 없는 것)는 읽기 실패
        fails.append(([e['id'] for e in edges] + [g['id'] for g in gw.values()] + [l['id'] for l in lbs] + [z['id'] for z in seg] + [m['id'] for m in tr.get('mgr') or []], 'alarm', 'NSX alarms could not be read: %s · To do: check the connection and account for NSX Manager, then select Read NSX alarms' % str(al['err'][0])[:160], (snap or {}).get('t') or now))
    # 풀리지 않은 vCenter 문제 이벤트(변경 및 알람 화면을 마지막으로 읽은 것): 호스트 이름이 맞으면 그 호스트에
    ev = evread(last.get('events'), now) if isinstance(last.get('events'), dict) else None      # 7일 지난 저장 행은 지금의 Critical 이 아님(읽을 때 변환)
    if ev:
        hn = {h['name']: h for h in tr.get('hosts') or [] if h.get('name')}
        for z in ev.get('rows') or []:
            if ONEOFF.search(str(z.get('msg') or '')) and now - (z.get('t') or 0) > ONEOFF_KEEP: continue      # 한 번 일어난 사건(로그인 실패 등)은 복구 이벤트가 없다 — 지난 사건을 지금 상태(빨강)로 두지 않는다
            h = hn.get(z.get('obj'))
            if not h: continue
            if h.get('host_t') and h['host_t'] > (z.get('t') or 0) and not h.get('down') and h.get('st') not in ('bad', 'warn'): continue      # 이벤트 뒤 30초 실시간 읽기에서 호스트가 정상(connected)이면 지난 사건: 지금 상태(심각)로 세지 않는다(변경 및 알람 목록에는 남음)
            mark(h['id'], z.get('sev') or 'bad', 'event', (z.get('msg') or '') + (' · ' + z['why'] if z.get('why') else ''), z.get('t'))
    # Edge 전송 노드 · LB 서비스 · vCenter 접속: devices.nsx_state · host_state 가 30초마다 읽은 값
    for e in tr.get('edges') or []:
        if not e.get('nst_t'): continue
        s_ = str(e.get('nst') or '').upper()
        if s_ == 'DOWN': mark(e['id'], 'bad', 'tnode', e.get('nwhy') or 'Edge transport node DOWN', e['nst_t'])
        elif s_ == 'DEGRADED': mark(e['id'], 'warn', 'tnode', e.get('nwhy') or 'Edge transport node DEGRADED', e['nst_t'])
        elif s_ == 'UP': saw(e['id'], 'tnode', e['nst_t'])
        else: fails.append(([e['id']], 'tnode', e.get('nwhy') or 'Edge transport node status not known', e['nst_t']))
        for ch in e.get('children') or []:
            if ch.get('kind') != 'lb' or not ch.get('lb_t') or str(ch.get('ha') or '') == 'Standby': continue
            ls = ch.get('lbst') or ''; tx = 'Load balancer %s%s' % (ls, ', %d of %d virtual servers not up' % (ch['vsdown'], ch['vstot']) if ch.get('vsdown') else '')
            sv = 'bad' if ls in ('DOWN', 'ERROR') else 'warn' if ls in ('PARTIALLY_UP', 'NO_STANDBY', 'DETACHED') or ch.get('vsdown') else ''
            L_ = [l['id'] for l in lbs if l['inst'] == epx(e['id']) and l['name'] == ch.get('name')]
            for i in [ch['id']] + L_:
                if sv: mark(i, sv, 'lbst', tx, ch['lb_t'])
                else: saw(i, 'lbst', ch['lb_t'])
    for f_ in FB:
        for vid, z in (getattr(f_, 'vcerr', None) or {}).items(): mark('vc:' + vid, 'bad', 'vcenter', ('vCenter login failed: ' if z.get('login') else 'vCenter not reachable: ') + str(z.get('err') or '')[:160], z.get('t'))
    for g in gw.values():
        dn = [x for x in g['edges'] if str(x.get('ha') or '').lower() not in ('active', 'standby', '')]
        if dn and any(re.search('active', x.get('ha') or '', re.I) for x in g['edges']): mark(g['id'], 'warn', 'ha', 'Service router not Active or Standby on %d Edge(s): %s' % (len(dn), ', '.join(sorted({str(x.get('ha')) for x in dn}))), now)
    # NSX Manager 노드: 클러스터 상태(devices.mgr_state 가 30초마다 GET /api/v1/cluster/status) — 노드 재부팅 · 서비스 down 이 바로 빨강
    MD = {}
    for m in tr.get('mgr') or []:
        if not m.get('mgr_t'): continue
        px = epx(m['id']); MD.setdefault(px, [0, 0])[1] += 1
        if m.get('st') in ('bad', 'warn'): mark(m['id'], m['st'], 'cluster', m.get('why') or 'Not online in the NSX Manager cluster', m['mgr_t']); MD[px][0] += 1
        elif m.get('st') == 'unk': fails.append(([m['id']], 'cluster', m.get('why') or 'NSX Manager cluster status could not be read', m['mgr_t']))
        else: saw(m['id'], 'cluster', m['mgr_t'])
    for f_ in FB:
        c_ = getattr(f_, 'mclu', None) or {}
        if c_.get('status') == 'UNREACHABLE': mark(mgrc(getattr(f_, 'px', '') or ''), 'bad', 'cluster', 'NSX Manager API not reachable: %s' % (c_.get('err') or '')[:160], c_.get('t'))
    for px, (nb, nt) in MD.items():
        if nb: mark(mgrc(px), 'bad' if nb * 2 >= nt else 'warn', 'cluster', '%d of %d NSX Manager nodes not online in the cluster' % (nb, nt), now)
    for x in tr.get('hosts') or []:      # vCenter 가 지금 띄운 호스트 알람(트리 · Health Check 와 같은 값, host_state 가 30초마다 읽는다)
        for a in x.get('valarm') or []: mark(x.get('id'), 'bad' if a.get('st') == 'red' else 'warn', 'valarm', a.get('name') or 'vCenter alarm', a.get('t') or x.get('host_t'))
        if x.get('host_t') and x.get('valarm') is not None: saw(x.get('id'), 'valarms', x.get('host_t'))
    for x in (tr.get('edges') or []) + (tr.get('hosts') or []):      # STATE-N1 · N2: 트리와 같은 판정(Edge 포트 · 업링크, 호스트 vmnic link)을 지도에도
        if x.get('id') and x.get('st') in ('bad', 'warn') and x.get('why'): mark(x['id'], x['st'], 'link', x['why'], x.get('link_t') or x.get('host_t') or tr.get('t'))
    for g in gw.values():      # Service router 를 둔 Edge 중 Active 가 하나도 없음(동기화 시점) — 화면 · 목록 · 개수가 같은 판정을 쓴다
        if g['edges'] and not any(re.search('active', e.get('ha') or '', re.I) for e in g['edges']): mark(g['id'], 'bad', 'ha', 'No Edge reports this gateway Active', now)
    for ids, src, text, t in fails:      # 다른 근거(문제 · 확인)가 없는 개체만: 읽기 실패 Unknown(이유 · 할 일)
        for i in dict.fromkeys(ids):
            if i not in st and i not in seen: mark(i, 'unk', src, text, t)
    mgr = [{'id': m['id'], 'inst': epx(m['id']), 'name': m['name'], 'ip': m.get('ip', '')} for m in tr.get('mgr') or []]
    insts = [dict(i) for i in tr.get('insts') or []] or [{'px': '', 'id': '1', 'name': tr.get('manager') or '', 'manager': tr.get('manager') or '', 'version': tr.get('version') or '', 't': tr.get('t'), 'synced': bool(tr), 'vcs': sorted(tr.get('vc') or {}), 'err': ''}]
    return {'t': tr.get('t'), 'health_t': ht, 'edges_t': et, 'edges_err': (last.get('edges') or {}).get('err') or [], 'edges_old': eold, 'edges_old_alert': eoal, 'edges_old_min': old_s // 60, 'manager': tr.get('manager'), 'version': tr.get('version'), 'mgr': mgr, 'vcs': vcs,
            'ecl': [{'name': k, 'edges': v} for k, v in ecl.items()], 'gw': list(gw.values()), 'seg': seg, 'lbs': lbs,
            'hc': [{'vc': k[0], 'name': k[1], 'hosts': v} for k, v in sorted(hc.items(), key=lambda z: z[0][1])], 'hostof': hostof,
            'st': st, 'why': why, 'seen': seen, 'alarms': al, 'events': ev, 'topo_err': topo_err, 'insts': insts}


def meta(d):
    return {k: d.get(k) for k in ('t', 'health_t', 'edges_t', 'edges_err', 'edges_old', 'edges_old_alert', 'edges_old_min', 'manager', 'version', 'alarms', 'topo_err')}


def answer(q, core, ext=None):
    """단계 보기 한 요청(q = 질의 사전, view 필수). core(fresh) → (gen, Ix): sum 은 새로 만들고 나머지는 같은 세대를 다시 쓴다(화면 시험이 가짜 build 결과로도 부른다).
    ext = 장비를 읽는 부분(실제 처리기만 준다): alarms(q) → 카드 알람 응답, links(px) → Tier-1 링크 주소, north(px, t0) → 물리 BGP 이웃. 없으면 알람은 빈 응답, 토폴로지는 장비 값 없이"""
    import envview
    ext = ext or {}
    v = q.get('view') or ''
    if v == 'alarms':      # 카드(NSX · vCenter)를 누르면 그 장비가 지금 가진 열린 알람
        if ext.get('alarms'): return ext['alarms'](q)
        return {'view': 'alarms', 'src': q.get('src') or 'nsx', 't': 0, 'err': 'Not read', 'rows': []}
    if v == 'sum':
        t0 = time.time(); gen, ix = core(True)
        return dict(meta(ix.d), view='sum', gen=gen, ms=round((time.time() - t0) * 1000, 1), **envview.summary(ix))
    gen, ix = core(False)
    if v == 'verdict':
        return dict(envview.verdict(ix.d, [i for i in (q.get('ids') or '').split(',') if i][:20], q.get('sr') or '', q.get('lb') or ''), view='verdict', gen=gen)
    L = lambda k: [i for i in (q.get(k) or '').split(',') if i][:200]
    if v == 'map':
        o = envview.vc_map(ix, q['vc'], q.get('root') or '', L('open'), L('focus')) if q.get('vc') else envview.nsx_map(ix, q.get('nsx') or '', q.get('root') or '', L('open'), L('focus'), q.get('only') or '')
        return dict(o, view='map', gen=gen, meta=meta(ix.d))
    if v == 'kids': return dict(envview.kids(ix, q.get('tile') or '', q.get('q') or '', q.get('st') or '', q.get('page') or 0, q.get('n') or envview.PAGE), view='kids', gen=gen)
    if v == 'find': return dict(envview.find(ix, q.get('q') or ''), view='find', gen=gen)
    if v == 'topo':      # NSX Topology 처럼 고른 개체 중심(검색으로 고른다)
        px = q.get('nsx') or ''; root = q.get('root') or ''; T0 = []
        if root.startswith('vmn:'): T0 = [p_ for sid in envview.vm_segs(ix, px, root[4:]) for p_ in ix.path(sid) if ix.o[p_]['kind'] == 't0']
        elif root in ix.o: T0 = [p_ for p_ in ix.path(root) if ix.o[p_]['kind'] == 't0']
        lk = ext['links'](px) if ext.get('links') else {}
        nn = {t: ext['north'](px, t) for t in dict.fromkeys(T0)} if ext.get('north') else None
        o = envview.topo(ix, px, root, L('open'), lk, nn)
        return dict(o, view='topo', gen=gen, meta=meta(ix.d))
    raise ValueError('Unknown view')


_NC, _NL = {}, threading.Lock()
NORTH_TTL = 60


def north(f, path):
    """Tier-0 위쪽: 업링크(외부 인터페이스 IP · Edge) · BGP 이웃(주소 · AS · 상태). GET 만, 60초 보관. 못 읽으면 err"""
    k = (id(f), path)
    with _NL:
        c = _NC.get(k)
        if c and time.time() - c[0] < NORTH_TTL: return c[1]
    o = {'ifs': [], 'nbr': [], 'err': ''}
    try:
        for ls in f.nsx.all('/policy/api/v1%s/locale-services' % path):
            lp = ls.get('path') or ''
            for i in f.nsx.all('/policy/api/v1%s/interfaces' % lp):
                if i.get('type') not in (None, 'EXTERNAL'): continue
                ips = ['%s/%s' % (a, z.get('prefix_len')) for z in i.get('subnets') or [] for a in z.get('ip_addresses') or []]
                o['ifs'].append({'name': i.get('display_name') or i.get('id') or '', 'ips': ips, 'edge': (i.get('edge_path') or '').rsplit('/', 1)[-1], 'seg': (i.get('segment_path') or '').rsplit('/', 1)[-1]})
            st = {}
            try:
                for z in f.nsx.all('/policy/api/v1%s/bgp/neighbors/status' % lp):
                    a = z.get('neighbor_address'); s_ = str(z.get('connection_state') or '')
                    st.setdefault(a, []).append(s_)
            except Exception: pass
            for nb in f.nsx.all('/policy/api/v1%s/bgp/neighbors' % lp):
                a = nb.get('neighbor_address') or ''; S = st.get(a) or []
                up = sum(1 for x in S if x.upper() == 'ESTABLISHED')
                o['nbr'].append({'ip': a, 'as': nb.get('remote_as_num') or '', 'src': nb.get('source_addresses') or [],
                                 'state': ('BGP %d/%d Established' % (up, len(S))) if S else 'BGP state not read', 'st': 'ok' if S and up == len(S) else 'bad' if S and not up else 'warn' if S else 'unk'})
    except Exception as e: o['err'] = str(e)[:200] or type(e).__name__
    with _NL: _NC[k] = (time.time(), o)
    return o


def routes(app, need, ctx):
    """server.py: envmap.routes(a, need, ctx) — ctx: ready(), off(), J, last(), alr, keep(k, v)
    GET /api/envmap                         전체(예전 모양 — 내보내기 · 시험 · 예전 화면용)
    GET /api/envmap?view=sum[&alarms=1]     첫 화면: 인스턴스 카드 · 지금 봐야 할 개체 · Home 개수(새 세대 gen 을 만든다)
    GET /api/envmap?view=map&nsx=<px>|vc=<vid>[&root=..][&open=a,b][&focus=a,b][&gen=]   한 인스턴스의 지도(노드 상한)
    GET /api/envmap?view=kids&tile=..[&q=][&st=][&page=][&n=][&gen=]                   타일 구성원 목록
    GET /api/envmap?view=find&q=..[&gen=]                                             검색(모든 인스턴스)
    GET /api/envmap?view=verdict&ids=a,b[&sr=][&lb=]                                   개체 머리 판정 근거"""
    import envview
    J, off = ctx['J'], ctx['off']
    STO = ctx.get('store')
    if STO is not None: ACK['get'] = lambda: STO.get('envack') or {}

    def fresh_all():
        WC.clear()
        with envview._L: envview._C.pop('ix', None)

    def full(f, q):
        d = build(f, ctx['last'](), ctx['alr'].active(), ctx['alr'].rules(), q.get('alarms') == '1', None, ctx['old_s']() if ctx.get('old_s') else 900)
        sn = d['alarms'].pop('snap', None)
        if sn and ctx.get('keep'): ctx['keep']('alarms', sn)      # 다음 Home · 지도는 장비를 부르지 않고 이것을 쓴다
        return d

    WC = {}      # 세계마다 마지막 세대(gen, ix, 시각): envview 의 한 칸 캐시는 세계를 모른다 — 다른 세계의 세대를 쓰지 않고 서로 밀어내지 않게(wfix-n1)
    def core(f, q, fresh):
        wk = getattr(f, 'key', None); gen = str(q.get('gen') or ''); z = None if fresh else WC.get(wk)
        if z and (str(z[0]) == gen and time.time() - z[2] < envview.TTL or not gen and time.time() - z[2] < 30): return z[0], z[1]
        d = full(f, q); g = envview.keep(d, f.tree_ or {}); WC[wk] = (g[0], g[1], time.time()); return g

    def run(f, q):
        if not q.get('view'): return full(f, q)
        FB = getattr(f, 'fabs', None) or [f]
        def alarms_(q):      # 카드 알람: 지금 읽음(NSX 30초 · vCenter ATTL 보관, 동시 요청은 한 번만 읽음)
            src, key = q.get('src') or 'nsx', q.get('key') or ''
            if src == 'nsx':
                F = next((x for x in FB if (getattr(x, 'px', '') or '') == key), None)
                if F is None: raise ValueError('Unknown NSX instance')
                L, err, t = _alarms(F)
                rows = [compact(x) for x in L or []]
                rows.sort(key=lambda a: (a['sev'] != 'bad', -(a.get('t') or 0)))
                return {'view': 'alarms', 'src': 'nsx', 't': t, 'err': err, 'rows': rows}
            for F in FB:
                c = (getattr(F, 'vcs', None) or {}).get(key)
                if c is None: continue
                k = ('vc', key)
                with _AL:
                    z = _AC.get(k)
                    if z and time.time() - z[0] < ATTL: return {'view': 'alarms', 'src': 'vc', 't': z[0], 'err': z[2], 'rows': z[1]}
                try: rows, err = c.open_alarms(), ''
                except Exception as e: rows, err = [], str(e)[:200] or type(e).__name__
                with _AL: _AC[k] = (time.time(), rows, err)
                return {'view': 'alarms', 'src': 'vc', 't': time.time(), 'err': err, 'rows': rows}
            raise ValueError('Unknown vCenter')
        fab = lambda px: next((x for x in FB if (getattr(x, 'px', '') or '') == px), f)
        def links_(px):
            try:
                import lstruct; return lstruct.links(fab(px))
            except Exception: return {}
        ext = {'alarms': alarms_, 'links': links_, 'north': lambda px, t: north(fab(px), t[3 + len(px):])}
        if q.get('view') == 'sum' and q.get('alarms') != '1':      # 요약(Home · 지도)은 NSX 알람이 60초보다 오래되면 다시 읽는다(_alarms 30초 캐시) — 버튼을 눌러야만 반영되지 않게
            sn = (ctx['last']() or {}).get('alarms')
            if not isinstance(sn, dict) or time.time() - (sn.get('t') or 0) > 60: q = dict(q, alarms='1')
        if q.get('view') == 'verdict': q = dict(q, alarms='1')      # 개체 머리 판정은 열린 알람을 다시 읽는다(30초 캐시) — 해결된 알람이 남아 보이지 않게
        return answer(q, lambda fresh: core(f, q, fresh), ext)

    @need('viewer')
    async def envmap(r):
        f = await ctx['ready']()
        q = dict(r.query)
        try:
            import devices
            if q.get('read') == '1':      # 새로 고침 단추: 장비 상태(Manager 클러스터 · Edge 포트 · 호스트)를 지금 다시 읽은 뒤 판정한다
                def rd():
                    for F in getattr(f, 'fabs', None) or [f]:
                        for fn in (lambda: devices.mgr_state(F, force=True), lambda: devices.refresh_links(F), lambda: devices.host_state(F, force=True)):
                            try: fn()
                            except Exception: pass
                await off(rd)
            elif q.get('view') == 'sum': devices.bg_refresh(f)      # 지도를 열거나 요약을 다시 받을 때마다 백그라운드로 다시 읽기(15 · 30초 간격)
        except Exception: pass
        try: return J(await off(run, f, q))
        except KeyError: return J({'error': 'Not found. The inventory may have changed; select Refresh'}, status=404)
    app.router.add_get('/api/envmap', envmap)

    def findk(f, k):
        """k 가 지금 인스턴스(세계) 지도에 실제로 있는 문제(심각 · 주의 · 이미 확인한 것)의 키인지: (개체 id, 출처, 문장) 또는 None"""
        d = full(f, {})
        for i, W in (d.get('why') or {}).items():
            for z in W:
                if z.get('k') == k and z.get('sev') in ('bad', 'warn', 'ack'): return i, z.get('src') or '', str(z.get('text') or '')
        return None

    @need('operator')
    async def ack(r):
        """POST /api/envmap/ack {k, why, hours} — Lynceus 안에서만 확인 표시(장비의 알람 상태는 바꾸지 않는다). hours 0 = 해제.
        저장은 세계(NSX 인스턴스)마다 따로(WKEYS 'envack'). 키는 이 세계 지도에 실제로 있는 문제여야 하고, 개체 · 문장은 서버가 찾은 값을 쓴다.
        다른 사람이 등록한 확인의 해제 · 덮어쓰기는 그 기능 Full(관리자)만"""
        import math
        if STO is None: return J({'error': 'No store'}, status=500)
        b = await r.json(); k = str(b.get('k') or '')
        if not re.fullmatch(r'[0-9a-f]{16}', k): return J({'error': 'Bad key'}, status=400)
        try: h = float(b.get('hours') or 0)
        except (TypeError, ValueError): return J({'error': 'Bad hours'}, status=400)
        if not math.isfinite(h) or h < 0: return J({'error': 'Bad hours'}, status=400)
        u = r['u']['name']; now = time.time()
        A = {x: v for x, v in (STO.get('envack') or {}).items() if isinstance(v, dict) and (v.get('until') or 0) > now}
        old = A.get(k)
        if old and old.get('who') != u and not r['adm']('inventory'): return J({'error': 'Only an administrator can change an acknowledgement made by another user'}, status=403)
        if h <= 0:
            if not old: return J({'error': 'Not found'}, status=404)
            A.pop(k); STO.put('envack', A)
            if ctx.get('audit'): ctx['audit'](u, 'envmap.unack', obj=old.get('obj', ''), text=old.get('text', '')[:200], by=old.get('who', ''))
        else:
            why = str(b.get('why') or '').strip()[:300]
            if not why: return J({'error': 'Enter a reason'}, status=400)
            hit = await off(findk, await ctx['ready'](), k)
            if not hit: return J({'error': 'Not found'}, status=404)
            A[k] = {'who': u, 'why': why, 't': now, 'until': now + min(h * 3600, ACK_MAX), 'obj': hit[0][:120], 'src': hit[1][:20], 'text': hit[2][:300]}
            STO.put('envack', A)
            if ctx.get('audit'): ctx['audit'](u, 'envmap.ack', obj=A[k]['obj'], text=A[k]['text'][:200], hours=h, why=why)
        fresh_all(); return J({'ok': 1, 'n': len(A)})
    app.router.add_post('/api/envmap/ack', ack)

    @need('viewer')
    async def acklist(r):
        now = time.time(); return J({'rows': sorted(({'k': k, **v} for k, v in acks(now).items()), key=lambda z: -z.get('t', 0))})
    app.router.add_get('/api/envmap/acks', acklist)
