"""Event Timeline — Edge · Gateway · 호스트 · NSX Manager · vCenter 의 이벤트를 한 시간축에 모은다(읽기 전용).

출처(모두 조회만 한다. 장비 설정을 바꾸는 명령 · API 없음)
  Edge        tools2.timeline: get logical-router <SR> high-availability history state details · get edge-cluster history state
                               get bfd-sessions · get logical-router <SR> bgp neighbor summary · get clock(Edge 시계 차이 보정)
  NSX         GET /api/v1/alarms?after=<ms> · /api/v1/alarms?status=OPEN       알람 열림 · 해결 시각과 심각도
              GET /api/v1/transport-nodes/<node>/status                         터널 · 컨트롤러 연결 · 물리 NIC 상태가 마지막으로 바뀐 시각
              GET /api/v1/cluster/status                                        Manager 클러스터 현재 상태
              GET /policy/api/v1/search/query?query=_last_modified_time:[a TO *]  사람이 바꾼 설정(system 작업 · 알람 개체 제외)
  vCenter     EventHistoryCollector(개체 하나: Edge VM · 호스트, 또는 vCenter 전체)    vMotion · DRS · HA 재시작 · 전원 · 호스트 연결 · 유지 보수 모드

응답: objs(그룹과 행) · events(시각순) · spans(상태 구간) · incidents(사고 구간) · now · errors · notes · empty · clocks
시각은 이 장비(Lynceus) 시계 기준이다. Edge 이력은 get clock 으로 잰 Edge 시계 차이만큼 옮긴다.
NSX Manager · vCenter 시각은 각 장비 시계 그대로다(NTP 로 맞춰져 있다고 본다 — 보정하지 않는다)."""
import concurrent.futures as cf
import re
import time

import tools2
import edgefo
import chgsev

KINDS = ('edge', 'sr', 'host', 'mgr', 'vcsa', 'vm', 'svc')
SOURCES = ('edge', 'alarm', 'tn', 'cluster', 'vc', 'cfg', 'dfw')      # kinds 인자: 읽을 출처
MAX_OBJS, MAX_PATH = 16, 30
GAP = 90                      # 이 초 안에 이어진 이벤트는 같은 사고 구간으로 묶는다
VC_CAP, VC_ALL_CAP = 600, 3000   # vCenter 이벤트 상한(개체 하나 · vCenter 전체)
EV_MAX = 5000
CFG_MAX = 1000
HA_SEV = {'Down': 'bad', 'Active': 'ok', 'Standby': 'info', 'Init': 'warn', 'Sync': 'warn'}
NODE_SEV = {'Down': 'bad', 'Offline': 'bad', 'Inactive': 'warn', 'Disabled': 'warn', 'Active': 'ok'}
TN_PART = (('tunnel_status', 'Tunnels'), ('control_connection_status', 'Controller connection'), ('pnic_status', 'Physical NICs'))
TN_SEV = {'UP': 'ok', 'DEGRADED': 'warn', 'DOWN': 'bad'}
VC_BAD = ('hareset', 'harestart', 'reset', 'poweroff', 'guestreboot', 'host')
VC_KEEP = ('vmotion', 'poweron', 'net', 'msg')


def _ev(t, o, r, src, sev, what, frm='', to='', why='', **k):
    return dict({'t': t, 'o': o, 'r': r, 'src': src, 'sev': sev, 'what': what, 'from': frm, 'to': to, 'why': why}, **k)


def _sev_tr(frm, to, table):
    """상태 전환의 심각도: Down · Offline 으로 = bad, Active 에서 벗어남 = warn, Active 로 = ok, 그 밖 = 표"""
    s = table.get(to, 'info')
    if s not in ('bad',) and frm == 'Active' and to != 'Active': s = 'warn'
    return s


def _spans(seq, a, b, o, r, table, prior=None):
    """[(t, state)] 시각순 → 상태 구간. prior = 기간 전 마지막 상태(기간 시작부터 칠한다). 첫 상태 전 구간은 모른다(칠하지 않는다)"""
    out = []; cur = (a, prior) if prior else None
    if not prior and seq and seq[0][0] > a + 60: out.append({'o': o, 'r': r, 't0': a, 't1': seq[0][0], 'st': 'No record', 'sev': 'unk', 'unk': 1})      # 기간 앞쪽: 장비 이력에 기록이 없다(재부팅 · 이력 보관 한도). 정상으로 칠하지 않는다
    for t, st in seq:
        if cur and cur[1] != st and t > cur[0]: out.append({'o': o, 'r': r, 't0': max(a, cur[0]), 't1': t, 'st': cur[1], 'sev': table.get(cur[1], 'info')})
        if not cur or cur[1] != st: cur = (t, st)
    if cur: out.append({'o': o, 'r': r, 't0': max(a, cur[0]), 't1': b, 'st': cur[1], 'sev': table.get(cur[1], 'info')})
    return [z for z in out if z['t1'] > z['t0']]


def _fab(F, x):
    try: return F.of(x) if hasattr(F, 'of') else F
    except Exception: return F


def _vc(F, vid):
    owner = F.vc_owner(vid) if hasattr(F, 'vc_owner') else F
    return (getattr(owner, 'vcs', None) or {}).get(vid)


def _gw_name(sr_name): return re.sub(r'^SR-', '', sr_name or '')


# ───────────────────────── 주제 필터(다른 도구의 '관련 이벤트' 패널): 그 도구가 보는 것과 관계있는 이벤트만
TOPICS = {
    'clock': {      # 컨트롤 플레인 · 시계: 시계 · NTP · 인증서 · Manager/Controller 연결과 Edge VM 이동 · 재시작
        'alarm': re.compile(r'ntp|clock|time|cert|manager|controller|ccp|mpa|connect|communication|cluster|heartbeat|latency', re.I),
        'vc': re.compile(r'HostConnectionLost|HostNotResponding|HostDisconnected|HostReconnectionFailed|HostConnectedEvent|ntp|timesync|clock|cert\w*(expir|fail|invalid|untrust)|ssl', re.I),
        'vcm': re.compile(r'clock skew|time synchroni|ntp|certificate (has )?expire|certificate .*(not trusted|invalid)', re.I),      # 메시지 문구
        'vm_edge': True,      # VM 이동 · 재시작은 Edge VM 것만
        'tn': {'Controller connection'},
    },
}


# ───────────────────────── NSX 알람
def _alarms(f, a, b):
    """기간과 겹치는 알람(열린 시각 ≤ b, 해결되지 않았거나 해결 시각 ≥ a)"""
    seen, L = set(), []
    for x in f.nsx.all('/api/v1/alarms?after=%d' % int(a * 1000)) + f.nsx.all('/api/v1/alarms?status=OPEN'):
        k = x.get('id') or id(x)
        if k in seen: continue
        seen.add(k)
        t0 = (x.get('_create_time') or x.get('last_reported_time') or 0) / 1000.0; t1 = (x.get('resolved_time') or 0) / 1000.0 or None
        if not t0 or t0 > b or (t1 and t1 < a): continue
        if str(x.get('status') or '').upper() == 'RESOLVED' and not t1: continue
        L.append(dict(x, _t0=t0, _t1=t1))
    return L


def _alarm_events(x, o, r, a, b):
    """알람 하나 → 열림 · 해결 이벤트와 열린 구간"""
    nm = x.get('event_type_display_name') or x.get('event_type') or 'Alarm'; sv = str(x.get('severity') or '').upper()
    sev = 'bad' if sv in ('CRITICAL', 'HIGH') else 'warn'
    src = ', '.join(str(s) for s in (x.get('alarm_source') or [])[:2])
    why = (x.get('summary') or x.get('description') or '')[:300]
    det = {'sevn': sv.title(), 'node': x.get('node_display_name') or '', 'feature': x.get('feature_display_name') or x.get('feature_name') or '', 'source': src, 'status': x.get('status') or ''}
    E, S = [], []
    if a <= x['_t0'] <= b: E.append(_ev(x['_t0'], o, r, 'NSX alarm', sev, nm, '', 'Open', why, kind='alarm', **det))
    if x['_t1'] and a <= x['_t1'] <= b: E.append(_ev(x['_t1'], o, r, 'NSX alarm', 'ok', nm, 'Open', 'Resolved', why, kind='alarm', **det))
    S.append({'o': o, 'r': r, 't0': max(a, x['_t0']), 't1': min(b, x['_t1'] or b), 'st': nm, 'sev': sev, 'alarm': 1})
    return E, S


# ───────────────────────── Transport node 상태(터널 · 컨트롤러 · NIC)
def _tn(f, node, o, a, b):
    """GET /api/v1/transport-nodes/<node>/status → 마지막으로 바뀐 시각의 이벤트, 현재 상태"""
    j = f.nsx.get('/api/v1/transport-nodes/%s/status' % node)
    E, now = [], []
    for k, nm in TN_PART:
        z = j.get(k) or {}; st = str(z.get('status') or '').upper()
        if not st: continue
        t = (z.get('last_status_changed_time') or 0) / 1000.0
        cnt = ' · '.join('%s %s' % (n, z[c]) for c, n in (('up_count', 'up'), ('down_count', 'down'), ('degraded_count', 'degraded')) if z.get(c) is not None)
        now.append({'o': o, 'lane': 'tn', 'obj': nm, 'state': st.title(), 'since': t or None, 'detail': cnt})
        if t and a <= t <= b: E.append(_ev(t, o, 'tn', 'NSX transport node status', TN_SEV.get(st, 'info'), nm, '', st.title(), 'Last change. ' + cnt if cnt else 'Last change', kind='tn'))
    m = str(j.get('mgmt_connection_status') or '').upper()
    if m: now.append({'o': o, 'lane': 'tn', 'obj': 'Manager connection', 'state': m.title(), 'since': None, 'detail': ''})
    return E, now


# ───────────────────────── vCenter
def _vc_rows(evs, o, r, keep):
    E = []
    for z in evs:
        t = edgefo.pts(z['t'] + 'Z') if z.get('t') else None      # vCenter createdTime(UTC)
        if not t: continue
        k = z.get('k') or ''; cls, title = edgefo.VMEV.get(k) or ('', '')
        ht = edgefo.HOSTEV.get(k, None)
        sev, _ = chgsev.vc(k, z.get('s') or '', z.get('m') or '')
        if cls in VC_BAD: sev = 'bad'
        title = title or ht or ''
        if not keep(k, cls, ht, sev, z): continue
        if not title:      # 표에 없는 종류: 메시지 첫 문장을 이름으로(eventTypeId 그대로 보이지 않게)
            m_ = re.sub(r'\s+', ' ', z.get('m') or '').strip(); title = re.split(r'(?<=[a-z0-9)])\. ', m_)[0][:70] or k
        E.append(_ev(t, o, r, 'vCenter event', sev, title, '', '', z.get('m') or '', kind='vc', who=z.get('u') or '', obj=z.get('o') or '', k=k))
    return E


def _keep_obj(k, cls, ht, sev, z=None):
    """Edge VM · 호스트 하나의 이벤트: 분류표에 있는 것과 주의 · 위험만(작업 진행 · 정보성 메시지는 뺀다)"""
    if cls == '' and k in edgefo.VMEV: return False      # 표에 '무시'로 적힌 종류
    if ht == '': return False
    return bool(cls) or bool(ht) or sev in ('bad', 'warn')


HOST_KEEP = {'HostConnectedEvent', 'HostShutdownEvent', 'EnteringMaintenanceModeEvent', 'EnteredMaintenanceModeEvent', 'ExitMaintenanceModeEvent'}
VM_DONE = {'VmMigratedEvent', 'DrsVmMigratedEvent'}


def _keep_all(k, cls, ht, sev, z=None):
    """vCenter 전체: 호스트 연결 · HA · 유지 보수와 VM 재시작 · 이동 완료, 그 밖 주의 · 위험. 게스트 작업(도구 로그인) · 정보성 HA 상태 변경 · 이동 시작은 뺀다"""
    if cls == '' and k in edgefo.VMEV: return False
    if ht == '' or chgsev.GUEST.search(k): return False
    if cls == 'vmotion': return k in VM_DONE
    return cls in VC_BAD or k in HOST_KEEP or sev in ('bad', 'warn')


# ───────────────────────── 설정 변경(NSX)
def _cfg(f, a, o):
    J = f.nsx.get('/policy/api/v1/search/query', params={'query': '_last_modified_time:[%d TO *] AND NOT resource_type:Alarm' % int(a * 1000), 'page_size': CFG_MAX, 'sort_by': '_last_modified_time', 'sort_ascending': 'false'})
    E, cut = [], bool(J.get('cursor')) and (J.get('result_count') or 0) > CFG_MAX
    for x in J.get('results') or []:
        k = x.get('resource_type', ''); u = x.get('_last_modified_user', '')
        if 'Alarm' in k or u in ('system', 'nsx_policy'): continue      # 사람이 바꾼 것만(알람 · 시스템 작업 제외 — 최근 변경 화면과 같은 기준)
        new = abs((x.get('_last_modified_time') or 0) - (x.get('_create_time') or 0)) < 2000
        E.append(_ev(x['_last_modified_time'] / 1000.0, o, 'cfg', 'NSX configuration', 'info', '%s %s' % (k, 'created' if new else 'changed'), '', '', x.get('path') or x.get('display_name') or '',
                     kind='cfg', who=u, obj=x.get('display_name') or ''))
    return E, cut


def _changes(f, a, b):
    """기간 안에 사람이 바꾼 Policy 개체(룰 포함, 시스템 작업 · 알람 제외). 기간으로만 조회한다(전체 목록 조회 아님)"""
    J = f.nsx.get('/policy/api/v1/search/query', params={'query': '_last_modified_time:[%d TO *] AND NOT resource_type:Alarm' % int(a * 1000), 'page_size': CFG_MAX, 'sort_by': '_last_modified_time', 'sort_ascending': 'false'})
    o = []
    for x in J.get('results') or []:
        u = x.get('_last_modified_user', '')
        if u in ('system', 'nsx_policy') or not x.get('path'): continue
        new = abs((x.get('_last_modified_time') or 0) - (x.get('_create_time') or 0)) < 2000
        o.append({'t': x['_last_modified_time'] / 1000.0, 'rt': x.get('resource_type', ''), 'path': x['path'], 'name': x.get('display_name') or '', 'who': u, 'act': 'created' if new else 'changed',
                  'src': list(x.get('source_groups') or []), 'dst': list(x.get('destination_groups') or []), 'scope': list(x.get('scope') or []), 'groups': list(x.get('source_groups') or []) + list(x.get('destination_groups') or [])})
    return o


def _vm_groups(f, ext):
    """VM 이 속한 그룹 경로(NSX 가 계산한 소속). GET /policy/api/v1/infra/virtual-machine-group-associations"""
    J = f.nsx.get('/policy/api/v1/infra/virtual-machine-group-associations', params={'vm_external_id': ext, 'enforcement_point_path': '/infra/sites/default/enforcement-points/default'})
    return [z.get('target_id') or z.get('path') for z in J.get('results') or [] if z.get('target_id') or z.get('path')]


def _keep_topic(tp, edge_vms=()):
    """주제 필터: 이벤트 종류 · 메시지가 주제에 맞는 것, VM 이동 · 재시작은 Edge VM(edge_vms 이름)만"""
    def keep(k, cls, ht, sev, z=None):
        z = z or {}
        if tp['vc'].search(k or '') or tp['vcm'].search(z.get('m') or ''): return True
        return cls in ('vmotion', 'hareset', 'harestart', 'reset', 'poweroff', 'poweron', 'guestreboot') and (z.get('o') or '') in edge_vms
    return keep


# ───────────────────────── 사고 구간
def incidents(E, gap=GAP):
    """같은 시각 근처(gap 초)에 이어진 이벤트 묶음 중, 두 행 이상에 걸쳤거나 4개 이상이고 위험 · 주의가 하나라도 있는 것.
    같은 이벤트가 두 그룹(Edge 와 그 Gateway)에 보이면 한 번만 센다. 번호는 시각순 1부터"""
    seen, L = set(), []
    for e in sorted(E, key=lambda z: z['t']):
        if e.get('kind') == 'cfg': continue
        k = (round(e['t'], 1), e['src'], e['what'], e.get('to'), e.get('edge') or e['o'])
        if k in seen: continue
        seen.add(k); L.append(e)
    out, cur = [], None
    for e in L:
        if cur and e['t'] - cur['t1'] <= gap: cur['t1'] = e['t']; cur['ev'].append(e)
        else:
            if cur: out.append(cur)
            cur = {'t0': e['t'], 't1': e['t'], 'ev': [e]}
    if cur: out.append(cur)
    R = []
    for c in out:
        ev = c['ev']; rows = {(e['o'], e['r']) for e in ev}; objs = sorted({e['o'] for e in ev}); bad = [e for e in ev if e['sev'] == 'bad']
        if not (len(rows) >= 2 or len(ev) >= 4) or not any(e['sev'] in ('bad', 'warn') for e in ev): continue
        first = (bad or [e for e in ev if e['sev'] == 'warn'] or ev)[0]
        R.append({'t0': c['t0'], 't1': c['t1'], 'n': len(ev), 'bad': len(bad), 'objs': objs, 'rows': len(rows), 'srcs': sorted({e['src'] for e in ev}),
                  'first': {'t': first['t'], 'o': first['o'], 'what': first['what'], 'from': first.get('from', ''), 'to': first.get('to', '')}})
    for i, r in enumerate(R): r['id'] = i + 1
    return R


# ───────────────────────── 모으기
def collect(F, ids, hours=24, now=None, kinds=None, topic=None, t=None, start=None):
    try: return _collect(F, ids, hours, now, kinds, topic, t, start)
    except ValueError: raise      # 안내 문구(대상 없음 · 상한)
    except Exception:
        import traceback; traceback.print_exc(); raise      # 화면에는 일반 문구만 가므로 원인을 서버 기록에 남긴다


def _collect(F, ids, hours=24, now=None, kinds=None, topic=None, t=None, start=None):
    """시간순 이벤트(공용). 반환은 모듈 설명 참고.
    ids    트리 개체 id(Edge · Gateway(sr) · 호스트 · VM · NSX Manager · vCenter)
    hours  기간(시간). t 를 주면 t 앞뒤로 hours, 없으면 지금까지 hours
    kinds  읽을 출처(SOURCES 중). 없으면 모두
    topic  TOPICS 의 이름(예: 'clock'): 그 주제와 관계있는 알람 · vCenter 이벤트 · 연결 상태만
    start  서비스 경로 시작점(VM id · IP · vs:<경로>). 주면 svcpath.path 로 모은 경로 개체를 ids 에 더하고 이벤트에 경로상 위치(pos)를 붙인다"""
    t_ = time.time() if now is None else now
    hours = max(1, min(24 * 30, float(hours or 24))); a, b = ((t - 3600 * hours, min(t_, t + 3600 * hours)) if t else (t_ - 3600 * hours, t_))
    SRC = set(kinds or SOURCES); TP = TOPICS.get(topic) if topic else None
    if topic and TP is None: raise ValueError('Unknown topic: %s' % topic)
    P, step = None, {}
    if start:
        import svcpath
        P = svcpath.path(F, start); ids = list(ids or [])
        for st in P['steps']:
            for i in st['ids']: ids.append(i); step.setdefault(i, st)
            if not st['ids'] and st['paths']: ids.append('path:%d' % st['n']); step['path:%d' % st['n']] = st
    idx = getattr(F, 'idx', None) or {}; tree = getattr(F, 'tree_', None) or {}
    look = lambda i: ({'id': i, 'kind': 'svc', 'name': step[i]['name'], 'paths': step[i]['paths']} if i in step and i.startswith('path:') else None) or idx.get(i) or next((m for m in tree.get('mgr') or [] if m.get('id') == i), None) or (({'id': i, 'kind': 'vcsa', 'vcid': i[5:], 'name': ((tree.get('vc') or {}).get(i[5:]) or {}).get('name') or i[5:]}) if str(i).startswith('vcsa:') else None)
    X, seen = [], set()
    for i in ids or []:
        x = look(str(i))
        if not x or x.get('kind') not in KINDS: continue
        k = x['id'] if x['kind'] != 'sr' else 'gw:' + _gw_name(x.get('name'))
        if k in seen: continue
        seen.add(k); X.append(x)
    if not X: raise ValueError('Select one or more objects: Edge, Gateway, host, NSX Manager or vCenter')
    if len(X) > (MAX_PATH if P else MAX_OBJS): raise ValueError('Select up to %d objects' % (MAX_PATH if P else MAX_OBJS))
    edges = tree.get('edges') or []
    EVM = {e.get('name') for e in edges} | {(edgefo.edge_vm(F, e) or {}).get('name') for e in edges if TP} - {None}      # Edge VM 이름(주제 필터)
    objs, E, S, NOW, ERR, NOTES, EMPTY, CLK = [], [], [], [], [], [], [], []
    def err(o, m): ERR.append({'edge': o, 'name': o, 'msg': m})

    # 1) Edge 이력: 고른 Edge + 고른 Gateway 가 올라간 Edge(한 번에 읽는다)
    gws = [x for x in X if x['kind'] == 'sr']
    gw_edges = {}
    for g in gws:
        nm = g.get('name'); gw_edges[nm] = [e for e in edges if any(c.get('kind') == 'sr' and c.get('name') == nm for c in e.get('children') or [])]
    need = [e for e in X if e['kind'] == 'edge'] + [e for L in gw_edges.values() for e in L]
    need_ids = list(dict.fromkeys(e['id'] for e in need))
    TL = None
    jobs, EN = {}, {}
    with cf.ThreadPoolExecutor(6) as p:
        if need_ids and 'edge' in SRC:
            byf = {}      # 합친 화면(NSX 여러 개): Edge 마다 그 Edge 의 NSX 에서 읽는다 — 첫 Edge 의 NSX 하나로 모두 읽으면 다른 NSX 의 Edge 가 조용히 빠졌다(QA B-8)
            for i in need_ids[:tools2.EVT_EDGES]:
                f_ = _fab(F, next(e for e in need if e['id'] == i)); byf.setdefault(id(f_), (f_, []))[1].append(i)
            for k_, (f_, L) in byf.items(): jobs['edge:%s' % k_] = p.submit(tools2.timeline, f_, L, hours); EN['edge:%s' % k_] = [e['name'] for e in need if e['id'] in L][:5]
            if len(need_ids) > tools2.EVT_EDGES: NOTES.append('Edge history was read for %d of %d Edges (limit).' % (tools2.EVT_EDGES, len(need_ids)))
        fabs = {}
        for x in X:
            if x['kind'] in ('edge', 'sr', 'host', 'mgr', 'svc', 'vm'): fabs.setdefault(id(_fab(F, x)), _fab(F, x))
        for k_, f_ in fabs.items():
            if 'alarm' in SRC: jobs['al:%s' % k_] = p.submit(_alarms, f_, a, b)
            if P and ('cfg' in SRC or 'dfw' in SRC): jobs['pcfg:%s' % k_] = p.submit(_changes, f_, a, b)      # 경로 모드: 기간 안 설정 변경(경로 개체 · 룰만 고른다)
        if P and 'dfw' in SRC:
            for st in P['steps']:
                if st['role'] == 'VM' and st.get('ext'): jobs['grp:' + st['ids'][0]] = p.submit(_vm_groups, _fab(F, idx.get(st['ids'][0]) or {}), st['ext'])
        for x in X:
            if x['kind'] in ('edge', 'host') and x.get('node') and not x.get('nonsx') and 'tn' in SRC: jobs['tn:' + x['id']] = p.submit(_tn, _fab(F, x), x['node'], x['id'], a, b)
            if x['kind'] == 'mgr':
                f_ = _fab(F, x)
                if 'cl:%d' % id(f_) not in jobs and 'cluster' in SRC: jobs['cl:%d' % id(f_)] = p.submit(lambda f_=f_: f_.nsx.get('/api/v1/cluster/status'))
                if 'cfg:%d' % id(f_) not in jobs and 'cfg' in SRC and not P: jobs['cfg:%d' % id(f_)] = p.submit(_cfg, f_, a, 'mgr:%d' % id(f_))
            if 'vc' not in SRC: continue
            if x['kind'] == 'vm' and x.get('mo') and x.get('vc'):
                vc = _vc(F, x['vc'])
                if vc: jobs['vv:' + x['id']] = p.submit(vc.events_of, ('VirtualMachine', x['mo']), a, b, VC_CAP, time.time() + 60)
                else: err(x['name'], 'vCenter is not registered, so VM events were not read')
            if x['kind'] == 'edge':
                v = edgefo.edge_vm(F, x)
                if v:
                    vc = _vc(F, v['vc'])
                    if vc: jobs['vm:' + x['id']] = p.submit(vc.events_of, ('VirtualMachine', v['mo']), a, b, VC_CAP, time.time() + 60)
                    else: NOTES.append('%s: vCenter %s is not registered, so VM events were not read.' % (x['name'], v['vc']))
                elif x.get('etype') != 'Bare Metal': NOTES.append('%s is not found as a VM in the vCenter inventory, so vCenter events were not read for it.' % x['name'])
            if x['kind'] == 'host' and x.get('mo') and x.get('vc'):
                vc = _vc(F, x['vc'])
                if vc: jobs['hv:' + x['id']] = p.submit(vc.events_of, ('HostSystem', x['mo']), a, b, VC_CAP, time.time() + 60)
                else: err(x['name'], 'vCenter is not registered, so vCenter events were not read')
            if x['kind'] == 'vcsa':
                vc = _vc(F, x.get('vcid'))
                if vc: jobs['va:' + x['id']] = p.submit(lambda vc=vc: (vc.events(a, b), getattr(vc, 'cut', 0)))
                else: err(x['name'], 'vCenter is not registered or stopped')
        R = {}
        for k, j in jobs.items():
            try: R[k] = (True, j.result(150))
            except Exception as ex: R[k] = (False, str(ex)[:200] or type(ex).__name__)

    # 알람: 개체마다 고른다. 어떤 고른 개체에도 맞지 않는 것은 NSX Manager 를 골랐을 때 '그 밖의 알람'으로
    AL = []
    for k, (ok, v) in R.items():
        if k.startswith('al:'):
            if ok: AL += v
            else: ERR.append({'edge': 'NSX Manager', 'name': 'NSX Manager', 'msg': 'NSX alarms could not be read: %s' % v})
    al_ok = all(ok for k, (ok, _) in R.items() if k.startswith('al:'))
    used = set()
    mgr_nodes = {m.get('node') for m in tree.get('mgr') or []}

    for k in [k for k in R if k.startswith('edge:')]:
        ok, v = R[k]
        if not ok: err('Edge', 'Edge history could not be read (%s): %s' % (', '.join(EN.get(k) or []), v)); continue
        if TL is None: TL = {'events': [], 'prior': [], 'now': [], 'errors': [], 'notes': [], 'empty': [], 'clocks': []}
        for kk in TL: TL[kk] += list(v.get(kk) or [])
    if TL:
        ERR += TL.get('errors') or []; NOTES += TL.get('notes') or []; EMPTY += TL.get('empty') or []
        sk = {c['edge']: c['skew'] for c in TL.get('clocks') or [] if abs(c['skew']) >= max(1.0, c.get('err') or 0)}      # 측정 오차(왕복 절반)보다 크고 1초 이상일 때만 옮긴다
        CLK += [dict(c, fixed=c['edge'] in sk) for c in TL.get('clocks') or []]
        fix = lambda ed, t: t - sk.get(ed, 0.0)      # Edge 시계 → 이 장비 시계
        hev = [dict(z, t=fix(z['edge'], z['t'])) for z in TL['events']]
        prior = {(z['edge'], z['lane'], z['obj']): z['state'] for z in TL.get('prior') or []}
        tlnow = [dict(z, since=fix(z['edge'], z['since']) if z.get('since') else None) for z in TL.get('now') or []]
    else: hev, prior, tlnow = [], {}, []

    def ha_rows(ed, o, only=None, label_edge=False):
        """Edge 하나의 HA 이력 → (행들, 이벤트, 구간). 같은 전환을 한 Gateway 들은 한 행으로 합친다"""
        seqs = {}
        for z in hev:
            if z['edge'] == ed and z['lane'] == 'ha' and (only is None or z['obj'] == only): seqs.setdefault(z['obj'], []).append(z)
        for (e_, ln, ob), st in prior.items():
            if e_ == ed and ln == 'ha' and (only is None or ob == only): seqs.setdefault(ob, [])
        groups = {}
        for ob in sorted(seqs, key=lambda n: (not n.startswith('SR-T0'), n)):
            key = (prior.get((ed, 'ha', ob)), tuple((round(z['t']), z['state']) for z in seqs[ob]))
            groups.setdefault(key, []).append(ob)
        rows, ev, sp = [], [], []
        for key, obs in groups.items():
            rk = 'ha:' + obs[0]
            sub = ed if label_edge else (obs[0] if len(obs) == 1 else '%s +%d' % (obs[0], len(obs) - 1))
            rows.append({'k': rk, 'lab': 'HA', 'sub': sub, 'full': obs, 'lane': 'ha'})
            pv = prior.get((ed, 'ha', obs[0]))
            for z in seqs[obs[0]]:
                frm = pv or ''
                if z['state'] != pv or not ev or ev[-1]['r'] != rk:
                    ev.append(_ev(z['t'], o, rk, 'Edge HA history', _sev_tr(frm, z['state'], HA_SEV), '%s → %s' % (frm, z['state']) if frm and frm != z['state'] else z['state'], frm, z['state'],
                                  ' · '.join(w for w in (z.get('what'), z.get('why')) if w), kind='ha', edge=ed, gws=obs))
                pv = z['state']
            sp += _spans([(z['t'], z['state']) for z in seqs[obs[0]]], a, b, o, rk, HA_SEV, prior.get((ed, 'ha', obs[0])))
        return rows, ev, sp

    for x in X:
        o = x['id']; kind = x['kind']; rows = []
        if kind == 'edge':
            ed = x['name']
            if not P: r_, e_, s_ = ha_rows(ed, o); rows += r_; E.extend(e_); S.extend(s_)      # 경로 모드: HA 는 경로의 Gateway 그룹에(Edge 마다 한 행) — 경로 밖 Gateway 는 읽기만 하고 보이지 않는다
            nseq = [z for z in hev if z['edge'] == ed and z['lane'] == 'node']
            if nseq or prior.get((ed, 'node', 'Edge node')):
                rows.append({'k': 'node', 'lab': 'Edge node', 'sub': '', 'lane': 'node'}); pv = prior.get((ed, 'node', 'Edge node')) or ''
                for z in nseq:
                    E.append(_ev(z['t'], o, 'node', 'Edge cluster history', _sev_tr(pv, z['state'], NODE_SEV), '%s → %s' % (pv, z['state']) if pv and pv != z['state'] else z['state'], pv, z['state'], ' · '.join(w for w in (z.get('what'), z.get('why')) if w), kind='node', edge=ed)); pv = z['state']
                S.extend(_spans([(z['t'], z['state']) for z in nseq], a, b, o, 'node', NODE_SEV, prior.get((ed, 'node', 'Edge node'))))
            bk = lambda ob: ' '.join(re.match(r'^(\S+)(?: peer)? (\S+)', ob).groups()) if re.match(r'^(\S+)(?: peer)? (\S+)', ob) else ob      # 'SR-T0-A peer 1.1.1.1 (AS 1)' · 'SR-T0-A 1.1.1.1' → 'SR-T0-A 1.1.1.1'
            peers = sorted({bk(z['obj']) for z in hev + tlnow if z['edge'] == ed and z['lane'] == 'bgp'})
            for pr in peers:
                rk = 'bgp:' + pr; srn, _, ip = pr.partition(' '); rows.append({'k': rk, 'lab': 'BGP', 'sub': ip or pr, 'full': [pr], 'lane': 'bgp'})
                for z in hev:
                    if z['edge'] == ed and z['lane'] == 'bgp' and bk(z['obj']) == pr: E.append(_ev(z['t'], o, rk, 'bgp neighbor summary', z['sev'], 'BGP %s' % z['state'], '', z['state'], z['obj'], kind='bgp', edge=ed))
                for z in tlnow:
                    if z['edge'] == ed and z['lane'] == 'bgp' and bk(z['obj']) == pr and z.get('since'):
                        S.append({'o': o, 'r': rk, 't0': max(a, z['since']), 't1': b, 'st': z['state'], 'sev': 'ok' if z['state'] == 'Established' else 'bad'})
            bfd = [z for z in hev if z['edge'] == ed and z['lane'] == 'bfd']
            if bfd or any(z['edge'] == ed and z['lane'] == 'bfd' for z in tlnow):
                rows.append({'k': 'bfd', 'lab': 'BFD', 'sub': '', 'lane': 'bfd'})
                for z in bfd: E.append(_ev(z['t'], o, 'bfd', 'get bfd-sessions', z['sev'], 'BFD %s' % z['state'], '', z['state'].title(), z['obj'] + (' · ' + z['why'] if z.get('why') else ''), kind='bfd', edge=ed))
            NOW.extend(dict(z, o=o) for z in tlnow if z['edge'] == ed)
        elif kind == 'sr':
            gname = _gw_name(x.get('name'))
            for e in gw_edges.get(x.get('name')) or []:
                r_, e_, s_ = ha_rows(e['name'], 'gw:' + gname, only=x.get('name'), label_edge=True)
                for r in r_: r['k'] = 'ha@' + e['name']
                for z in e_: z['r'] = 'ha@' + e['name']
                for z in s_: z['r'] = 'ha@' + e['name']
                rows += r_; E.extend(e_); S.extend(s_)
            o = 'gw:' + gname
        if kind == 'vm':
            ok, v = R.get('vv:' + x['id'], (None, None))
            if ok: rows.append({'k': 'vc', 'lab': 'vCenter events', 'sub': '', 'lane': 'vc'}); E.extend(_vc_rows(v[0], o, 'vc', _keep_obj if not TP else _keep_topic(TP, EVM)))
            elif ok is False: err(x['name'], 'vCenter events could not be read: %s' % v)
            if P and 'dfw' in SRC: rows.append({'k': 'dfw', 'lab': 'Firewall rule changes', 'sub': '', 'lane': 'cfg'})
        if (kind == 'svc' or kind == 'sr' and P) and 'cfg' in SRC: rows.append({'k': 'cfg', 'lab': 'Configuration changes', 'sub': '', 'lane': 'cfg'})
        if kind in ('edge', 'host'):
            k = 'tn:' + x['id']
            if k in R:
                ok, v = R[k]
                if ok:
                    ev_ = [z for z in v[0] if not TP or z['what'] in TP['tn']]; nw_ = [z for z in v[1] if not TP or z['obj'] in TP['tn'] | {'Manager connection'}]
                    rows.append({'k': 'tn', 'lab': 'NSX status', 'sub': '', 'lane': 'tn'}); E.extend(ev_); NOW.extend(nw_)
                else: err(x['name'], 'NSX transport node status could not be read: %s' % v)
        if kind == 'edge' and 'vm:' + x['id'] in R:
            ok, v = R['vm:' + x['id']]
            if ok: rows.append({'k': 'vm', 'lab': 'VM (vCenter)', 'sub': '', 'lane': 'vc'}); E.extend(_vc_rows(v[0], o, 'vm', _keep_obj if not TP else _keep_topic(TP, EVM))); NOTES += ['%s: more than %d vCenter events; only the oldest %d are shown.' % (x['name'], VC_CAP, VC_CAP)] if not v[1] else []
            else: err(x['name'], 'vCenter events could not be read: %s' % v)
        if kind == 'host' and 'hv:' + x['id'] in R:
            ok, v = R['hv:' + x['id']]
            if ok: rows.insert(0, {'k': 'vc', 'lab': 'vCenter events', 'sub': '', 'lane': 'vc'}); E.extend(_vc_rows(v[0], o, 'vc', _keep_obj if not TP else _keep_topic(TP, EVM)))
            else: err(x['name'], 'vCenter events could not be read: %s' % v)
        if kind == 'vcsa':
            k = 'va:' + x['id']
            if k in R:
                ok, v = R[k]
                if ok:
                    hn = {h.get('name') for h in tree.get('hosts') or []}
                    ev = _vc_rows(v[0], o, 'vms', _keep_all if not TP else _keep_topic(TP, EVM))
                    for z in ev:
                        if z['k'] in edgefo.HOSTEV or z.get('obj') in hn: z['r'] = 'hosts'
                    if len(ev) > VC_ALL_CAP: NOTES.append('%s: %d events; only the latest %d are shown. Choose a shorter period.' % (x['name'], len(ev), VC_ALL_CAP)); ev = ev[-VC_ALL_CAP:]
                    if v[1]: NOTES.append('%s: more than 100,000 events in this period; only the oldest are read. Choose a shorter period.' % x['name'])
                    rows += [{'k': 'hosts', 'lab': 'Hosts', 'sub': '', 'lane': 'vc'}, {'k': 'vms', 'lab': 'VMs', 'sub': '', 'lane': 'vc'}]; E.extend(ev)
                else: err(x['name'], 'vCenter events could not be read: %s' % v)
        if kind == 'mgr':
            f_ = _fab(F, x); o = 'mgr:%d' % id(f_)
            if any(z['k'] == o for z in objs): continue      # 같은 NSX 의 Manager 노드를 여러 개 골라도 그룹은 하나
            ok, v = R.get('cl:%d' % id(f_), (None, None))
            if ok:
                for gk, nm in (('mgmt_cluster_status', 'Management cluster'), ('control_cluster_status', 'Control cluster')):
                    z = v.get(gk) or {}; st = str(z.get('status') or ''); off = [n.get('mgmt_cluster_listen_ip_address', '') for n in z.get('offline_nodes') or []]
                    if st: NOW.append({'o': o, 'lane': 'cluster', 'obj': nm, 'state': st.title(), 'since': None, 'detail': ('Offline: ' + ', '.join(off)) if off else ''})
            elif ok is False: err('NSX Manager', 'Cluster status could not be read: %s' % v)
            ok, v = R.get('cfg:%d' % id(f_), (None, None))
            if ok is not None: rows.append({'k': 'cfg', 'lab': 'Configuration changes', 'sub': '', 'lane': 'cfg'})
            if ok:
                for z in v[0]: z['o'] = o
                E.extend(z for z in v[0] if z['t'] >= a)
                if v[1]: NOTES.append('NSX configuration: more than %d changes in this period; only the latest %d are shown.' % (CFG_MAX, CFG_MAX))
            elif ok is False: err('NSX Manager', 'Configuration changes could not be read: %s' % v)
        if kind not in ('vcsa', 'vm') and 'alarm' in SRC:
            rows.append({'k': 'alarm', 'lab': 'NSX alarms', 'sub': '', 'lane': 'alarm'})
        nm = x['name'] if kind not in ('sr', 'mgr') else gname if kind == 'sr' else 'NSX Manager'
        if kind == 'mgr':
            ip = (getattr(_fab(F, x), 'c', None) or {}).get('addr') or ''
            nm = 'NSX Manager' + (' ' + ip if ip else '')
        ob = {'k': o, 'name': nm, 'kind': kind, 'id': x['id'], 'rows': rows}
        st = step.get(x['id'])
        if st: ob.update(step=st['n'], role=st['role'], paths=st.get('paths') or [])
        objs.append(ob)

    # 알람 배정
    gwpath = {}
    for g in gws:
        nm = _gw_name(g.get('name')); gwpath[nm] = re.compile(r'/tier-[01]s/%s(/|$)' % re.escape(nm))
    def owners(al):
        out = []
        for ob in objs:
            x = next((y for y in X if y['id'] == ob['id']), {})
            if ob['kind'] in ('edge', 'host') and x.get('node') and x['node'] in (al.get('node_id'), al.get('entity_id')): out.append(ob['k'])
            elif ob['kind'] == 'sr' and any(gwpath[ob['name']].search(str(s)) for s in al.get('alarm_source') or []): out.append(ob['k'])
            elif ob['kind'] == 'svc' and any(str(s).startswith(p_) for s in al.get('alarm_source') or [] for p_ in ob.get('paths') or []): out.append(ob['k'])
            elif ob['kind'] == 'mgr' and (al.get('node_id') in mgr_nodes or str(al.get('node_resource_type') or '') == 'ClusterNodeConfig'): out.append(ob['k'])
        return out
    if TP: AL = [al for al in AL if TP['alarm'].search('%s %s' % (al.get('event_type') or '', al.get('feature_name') or ''))]
    other = []
    for al in AL:
        ow = owners(al)
        for o in ow:
            e_, s_ = _alarm_events(al, o, 'alarm', a, b); E.extend(e_); S.extend(s_)
        if not ow: other.append(al)
    mg = next((ob for ob in objs if ob['kind'] == 'mgr'), None)
    if mg and other and not P:
        mg['rows'].append({'k': 'other', 'lab': 'Other NSX alarms', 'sub': '', 'lane': 'alarm'})
        for al in other:
            e_, s_ = _alarm_events(al, mg['k'], 'other', a, b); E.extend(e_); S.extend(s_)
    if not al_ok:
        for ob in objs:
            for r in ob['rows']:
                if r['k'] == 'alarm': r['unk'] = 1

    if P:
        CH = []
        for k, (ok, v) in R.items():
            if k.startswith('pcfg:'):
                if ok: CH += v
                else: err('NSX Manager', 'Configuration changes could not be read: %s' % v)
        grp = set()
        for k, (ok, v) in R.items():
            if k.startswith('grp:'):
                if ok: grp |= set(v)
                else: err('NSX Manager', 'VM group membership could not be read: %s' % v)
        gwp = [p_ for st in P['steps'] if st['role'] in ('Tier-0', 'Tier-1') for p_ in st['paths']]
        for ob in objs:
            if ob['kind'] in ('svc', 'sr') and 'cfg' in SRC:
                for z in CH:
                    if z['rt'] != 'Rule' and any(z['path'] == p_ or z['path'].startswith(p_ + '/') for p_ in ob.get('paths') or []): E.append(_ev(z['t'], ob['k'], 'cfg', 'NSX configuration', 'info', '%s %s' % (z['rt'], z['act']), '', '', z['path'], kind='cfg', who=z['who'], obj=z['name']))
            if ob['kind'] == 'vm' and 'dfw' in SRC:
                for z in CH:
                    if z['rt'] != 'Rule': continue
                    hit = [g for g in z['groups'] if g in grp]; anyg = 'ANY' in z['src'] or 'ANY' in z['dst']; sc = [q for q in z['scope'] if q in grp or q in gwp]
                    if hit or sc or (anyg and (not z['scope'] or 'ANY' in z['scope']) and '/security-policies/' in z['path']):
                        why = 'Group %s' % ', '.join(g.rsplit('/', 1)[-1] for g in hit) if hit else 'Applied to %s' % ', '.join(q.rsplit('/', 1)[-1] for q in sc) if sc else 'Source or destination is any'
                        E.append(_ev(z['t'], ob['k'], 'dfw', 'NSX configuration', 'warn' if z['act'] == 'deleted' else 'info', 'Rule %s %s' % (z['name'], z['act']), '', '', '%s · %s' % (why, z['path']), kind='cfg', who=z['who'], obj=z['name']))
        objs.sort(key=lambda o: o.get('step') or 99)
        nm_of = {o['k']: o for o in objs}
        for z in E:
            o = nm_of.get(z['o'])
            if o and o.get('step'): z['pos'] = ' '.join(w for w in ('%d ·' % o['step'], o['role'], o['name'] if o['name'] != o['role'] and not (o['role'] == 'Edge' and z.get('edge')) else '', ('SR @ ' + z['edge']) if z.get('edge') and o['role'] in ('Tier-0', 'Tier-1') else (z.get('edge') or '') if o['role'] == 'Edge' else '') if w)
        NOTES += P['notes']
        if 'cfg' in SRC or 'dfw' in SRC: NOTES.append('Configuration and firewall rule changes come from the NSX search API, which returns only objects that still exist: deleted rules and objects are not shown.')      # QA S-8

    # 행에 아무것도 없는 그룹도 남긴다(읽었고 기록이 없음). 이벤트 정리
    E = sorted([z for z in E if a <= z['t'] <= b + 5], key=lambda z: z['t'])
    if len(E) > EV_MAX: NOTES.append('%d events in this period; only the latest %d are shown. Choose a shorter period.' % (len(E), EV_MAX)); E = E[-EV_MAX:]
    for i, z in enumerate(E): z['i'] = i
    inc = incidents(E)
    return {'objs': objs, 'events': E, 'spans': S, 'incidents': inc[-60:], 'now': NOW, 'errors': ERR, 'notes': list(dict.fromkeys(NOTES)), 'empty': EMPTY,
            'clocks': CLK, 'from': a, 't': b, 'edges': [x['name'] for x in X if x['kind'] == 'edge'], 'path': P, 'topic': topic or ''}
