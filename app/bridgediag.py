"""경로 진단의 L2 bridge(Edge bridge) 구간.

오버레이 세그먼트에 bridge 프로필이 붙어 있으면(Policy Segment bridge_profiles[]) 그 세그먼트와 VLAN 사이의 트래픽은
VM → 오버레이 세그먼트 → (Geneve) → bridge 가 Active 인 Edge → bridge(VLAN id) → Edge VLAN uplink → 물리 호스트 순서로 간다.
이 모듈은 그 구간의 구성 · 실현 · 현재 상태를 읽어 진단 결과(hop 'bridge')에 붙인다. 장비 설정은 바꾸지 않는다(읽기만).

읽는 것
  GET  /policy/api/v1<bridge_profile_path>                       edge_paths(첫째 = Primary) · failover_mode · ha_mode
  GET  /api/v1/edge-clusters/<id>                                  member_index → transport node(Edge)
  CLI  get bridge summary (프로필의 Edge 마다)                       UUID · State · VLAN · Switch Name(브리지가 실현된 Edge에만 줄이 있다)
  CLI  get bridge <uuid> (summary 줄이 있는 Edge 마다)               세부 정보. 형식은 NSX 4.2.3 의 실현된 브리지에서 확인했다: 'Key : value' 줄
                                                                   (Bridge Port UUID · Attached Logical Switch Name · VLAN ID · State(Forwarding/Blocked)
                                                                   · Device(Edge uplink, fp-ethN) · Device State · Rank · HA Failover Mode · Last RARP · RARP Count)
                                                                   과 들여 쓴 HA 묶음(State · Event · Time · Peer Node UUID · Peer HA State).
                                                                   Standby 쪽 summary 의 State 는 Blocking, 세부 정보는 Blocked 로 쓴다: 둘은 같은 상태로 보고,
                                                                   Forwarding · Active 는 Active, Blocked · Blocking · Standby 는 Standby 역할로 맞춘다. 모르는 줄은 extra 로 남기고, MAC 이동 · flap 계수
                                                                   줄 찾기는 예전처럼 원문에서 한다(다른 버전 형식 대비)
  GET  /policy/api/v1/infra/realized-state/realized-entities?intent_path=<세그먼트>   실현 상태와 경보(오류 원문)
  GET  /api/v1/transport-nodes/<id> (실현 안 됐을 때만)               Edge 가 bridge 의 VLAN 전송 영역에 들어 있는지
  GET  /api/v1/firewall/sections?enforced_on=BRIDGEENDPOINT        bridge firewall 섹션(NSX 4.2 관리 가이드: bridge 가 붙은 논리 스위치의
                                                                   bridge 포트에 firewall 섹션 · 규칙을 둔다. Policy 의 bridge-policies 는
                                                                   4.2.3 에 없다 — 시험 환경 실측 404, NSX 9.0 API 에만 있다)"""
import re, urllib.parse

HEAD = re.compile(r'^\s*UUID\s+State\s+VLAN', re.M)
ROW = re.compile(r'^\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\s+(\S+)\s+(\S+)\s*(.*)$', re.I)
FLAP = re.compile(r'(mac[\w \-]*(?:move|moves|flap|flapping)[\w \-]*)\s*[:=]?\s*(\d+)', re.I)


def st_norm(s):
    s = str(s or '').strip()
    return s.replace('_', ' ').capitalize() if s else 'Unknown'


def role(s):
    """상태 낱말 → 역할. Forwarding · Active → 'Active', Blocked · Blocking · Standby → 'Standby'(NSX 는 같은 Standby Edge 를
    summary 에서 Blocking, 세부 정보에서 Blocked 로 쓴다). 그 밖의 값은 st_norm 그대로"""
    k = str(s or '').strip().lower()
    return 'Active' if k in ('active', 'forwarding') else 'Standby' if k in ('standby', 'blocked', 'blocking') else st_norm(s)


def fstate(s):
    """세부 정보의 State: Blocked 와 Blocking 은 같은 상태(Blocked)"""
    k = str(s or '').strip().lower()
    return 'Blocked' if k in ('blocked', 'blocking') else 'Forwarding' if k == 'forwarding' else str(s or '').strip()


KV = re.compile(r'^(\s*)([A-Za-z][^:]*?)\s+:\s?(.*)$')      # 'Key<공백>: value' — 시각 줄(10:43:58)은 콜론 앞에 공백이 없어 잡지 않는다
TOP = {'bridge port uuid': 'port', 'bridge logical switch uuid': 'bls', 'attached logical switch uuid': 'ls_uuid', 'attached logical switch name': 'ls_name',
       'vlan id': 'vlan', 'state': 'state', 'transport zone': 'tz', 'device': 'device', 'device state': 'device_state', 'rank': 'rank',
       'ha failover mode': 'failover_mode', 'last rarp': 'last_rarp', 'rarp count': 'rarp_count'}
HA = {'state': 'ha_state', 'event': 'ha_event', 'time': 'ha_time', 'peer node uuid': 'peer_node', 'peer ha state': 'peer_ha_state'}
DKEYS = list(dict.fromkeys(list(TOP.values()) + list(HA.values())))


def parse_detail(t):
    """'get bridge <uuid>' → dict. 들여 쓴 줄(첫 키 줄보다 깊은 줄)의 State 는 HA 상태, Event · Time · Peer … 는 깊이와 상관없이 HA 묶음.
    모르는 키는 extra 에 원문 그대로, 알아본 키가 하나도 없으면 known 0(호출 쪽은 원문만 보인다). 값은 해석하지 않고 그대로 둔다
    (State 만 Blocked/Blocking 을 Blocked 로, HA 상태는 첫 글자만 대문자로)"""
    d = dict.fromkeys(DKEYS, ''); d['extra'] = {}; d['known'] = 0; base = None
    for l in (t or '').splitlines():
        m = KV.match(l.rstrip())
        if not m: continue
        ind, k, v = len(m.group(1).expandtabs()), m.group(2).strip(), m.group(3).strip(); kl = re.sub(r'\s+', ' ', k.lower())
        if base is None: base = ind
        deep = ind > base
        if kl in HA and (kl != 'state' or deep): f = HA[kl]
        elif kl == 'state' and d['state']: f = 'ha_state'      # 들여 쓰지 않은 두 번째 State: HA 묶음(들여쓰기가 없는 출력 대비)
        elif kl in TOP: f = TOP[kl]
        else: d['extra'][k] = v; continue
        d[f] = v; d['known'] += 1
    d['state'] = fstate(d['state'])
    for k in ('ha_state', 'peer_ha_state'): d[k] = st_norm(d[k]) if d[k] else ''
    return d


def parse_summary(t):
    """'get bridge summary' → 줄 목록. 표 머리가 없으면 '실현 안 됨'이 아니라 읽지 못함(예외)"""
    if not HEAD.search(t or ''):
        raise RuntimeError('bridge summary not recognized: %s' % (((t or '').strip().splitlines() or ['empty output'])[0][:120]))
    out = []
    for l in (t or '').splitlines():
        m = ROW.match(l)
        if m: out.append({'uuid': m.group(1).lower(), 'state': st_norm(m.group(2)), 'vlan': m.group(3), 'sw': m.group(4).strip()})
    return out


def bseg(t, X):
    """locate 결과 X 가 놓인 bridge 세그먼트(Policy Segment 객체). VM 이면 그 NSX 포트의 세그먼트, VM 이 아니면 서브넷이 맞는 세그먼트"""
    segs = [s for s in t.seg if s.get('bridge_profiles')]
    if not segs or not X: return None
    if X.get('port'):
        pp = next((p.get('parent_path') for p in t.ports if p.get('path') == X['port']), None) or str(X['port']).split('/ports/')[0]
        return next((s for s in segs if s.get('path') == pp), None)
    if not X.get('vm') and not X.get('lif') and X.get('seg'):
        return next((s for s in segs if s.get('display_name') == X['seg']), None)
    return None


def _mine(rows, s, vlan, nprof):
    """summary 줄 중 이 세그먼트의 것: Switch Name 에 세그먼트 이름 · id · 실현 이름(infra-<id>-ls) · uuid 가 있으면.
    이름으로 못 가르면 VLAN 이 같은 줄, 세그먼트의 bridge 프로필이 하나(nprof 1)이고 이 Edge 에 bridge 가 하나뿐이면 그 줄.
    이름으로 고르지 못한 줄은 guess 표시를 붙인다: 호출 쪽이 'get bridge <uuid>' 의 Attached Logical Switch 로 확인한다(_confirm)"""
    keys = [k for k in (s.get('display_name'), s.get('id'), 'infra-%s-ls' % s.get('id') if s.get('id') else '', s.get('unique_id')) if k]
    L = [r for r in rows if any(k in r['sw'] for k in keys)]
    if L: return L
    if vlan: L = [r for r in rows if r['vlan'] in vlan.split(',')]
    if not L and len(rows) == 1 and nprof == 1: L = rows
    return [dict(r, guess=True) for r in L]


def same_ls(d, s):
    """세부 정보(parse_detail)의 Attached Logical Switch 가 세그먼트 s 인가. True · False, 세부 정보에 논리 스위치가 없으면 None"""
    nm, u = str(d.get('ls_name') or '').strip(), str(d.get('ls_uuid') or '').strip().lower()
    if not nm and not u: return None
    names = {s.get('display_name'), s.get('id'), 'infra-%s-ls' % s.get('id') if s.get('id') else None} - {None, ''}
    ids = {str(x).lower() for x in (s.get('unique_id'), s.get('realization_id')) if x}
    return bool((nm and nm in names) or (u and u in ids))


def _confirm(f, e, L, s, add):
    """고른 줄마다 'get bridge <uuid>' 를 읽는다(원문은 e['_tx'][uuid]). 이름으로 고르지 못한 줄(guess)은 세부 정보의 Attached Logical Switch
    Name · UUID 가 세그먼트의 이름 · 실현된 논리 스위치 id 와 다르면 버린다(다른 세그먼트의 bridge). 남은 줄을 돌려준다"""
    out, tx = [], {}
    for z in L:
        try: tx[z['uuid']] = f.cli(e['ip'], 'get bridge %s' % z['uuid'], timeout=60) or ''
        except Exception as ex:
            e['det_err'] = str(ex)[:160] or type(ex).__name__; out.append(z); continue
        if z.get('guess'):
            d = parse_detail(tx[z['uuid']])
            if d['known'] and same_ls(d, s) is False:
                add('info', 'The bridge on %s for VLAN %s belongs to logical switch %s, not to segment %s. It is not counted for this segment' % (
                    e['name'], z['vlan'], d['ls_name'] or d['ls_uuid'], s.get('display_name') or s.get('id') or '?'))
                tx.pop(z['uuid'], None); continue
        out.append(z)
    e['_tx'] = tx
    return out


def info(f, t, s):
    """세그먼트 s 의 bridge: 프로필 · Edge 마다 상태 · Active Edge · 실현 · bridge firewall · 판정(find = [(sev, msg)])"""
    bps = s.get('bridge_profiles') or []; bp = bps[0] if bps else {}
    pp = str(bp.get('bridge_profile_path') or ''); vlan = ','.join(map(str, bp.get('vlan_ids') or []))
    r = {'seg': s.get('display_name') or s.get('id') or '', 'seg_path': s.get('path') or '', 'profile': pp.rsplit('/', 1)[-1], 'profile_path': pp, 'vlan': vlan,
         'vlan_tz': str(bp.get('vlan_transport_zone_path') or '').rsplit('/', 1)[-1], 'edges': [], 'active': '', 'primary': '', 'state': '', 'failover': '',
         'real': None, 'tz_missing': [], 'fw': None, 'detail': [], 'find': [], 'nprof': len(bps),
         'forwarding': [], 'blocked': [], 'device': '', 'device_state': '', 'device_edge': '', 'ha_failover_mode': '', 'last_rarp': ''}
    F = r['find']; add = lambda sev, m: F.append((sev, m))
    if len(bps) > 1: add('info', 'Segment %s has %d bridge profiles. The diagram follows the first one (%s)' % (r['seg'], len(bps), r['profile']))
    edges = {e.get('node'): e for e in (f.tree_ or {}).get('edges') or [] if e.get('node')}
    prof = None
    try: prof = f.nsx.get('/policy/api/v1' + pp)
    except Exception as e: add('unk', 'Bridge profile %s could not be read: %s' % (r['profile'], str(e)[:160] or type(e).__name__))
    if prof:
        r['profile'] = prof.get('display_name') or r['profile']; r['failover'] = str(prof.get('failover_mode') or '')
        eps = [str(p) for p in prof.get('edge_paths') or []]; mem = {}
        cids = {m.group(1) for p in eps for m in [re.search(r'/edge-clusters/([^/]+)/edge-nodes/', p)] if m}
        for c in cids:
            try: mem.update({(c, int(m.get('member_index'))): m.get('transport_node_id') for m in (f.nsx.get('/api/v1/edge-clusters/' + c) or {}).get('members') or []})
            except Exception as e: add('unk', 'Edge cluster %s of bridge profile %s could not be read: %s' % (c, r['profile'], str(e)[:120] or type(e).__name__))
        for k, p in enumerate(eps):
            m = re.search(r'/edge-clusters/([^/]+)/edge-nodes/(\d+)$', p)
            node = mem.get((m.group(1), int(m.group(2)))) if m else None; x = edges.get(node) or {}
            r['edges'].append({'name': x.get('name') or (node or p.rsplit('/', 1)[-1]), 'ip': x.get('ip') or '', 'node': node or '', 'id': x.get('id') or '',
                               'role': 'Primary' if k == 0 else 'Backup', 'state': '', 'rows': [], 'err': ''})
        if not eps: add('bad', 'Bridge profile %s has no Edge (edge_paths is empty). The bridge cannot run anywhere' % r['profile'])
    for e in r['edges']:      # Edge 마다 지금 상태(CLI). 못 읽음 ≠ 실현 안 됨
        if not e['ip']: e['err'] = 'Edge not in the synced inventory'; continue
        try:
            rows = parse_summary(f.cli(e['ip'], 'get bridge summary', timeout=60)); L = _confirm(f, e, _mine(rows, s, vlan, r['nprof']), s, add)
            e['rows'] = L; e['sstate'] = L[0]['state'] if L else ''; e['state'] = role(L[0]['state']) if L else 'Not realized'
        except Exception as ex: e['err'] = str(ex)[:160] or type(ex).__name__
    _details(f, r, add)
    r['primary'] = r['edges'][0]['name'] if r['edges'] else ''
    act = [e for e in r['edges'] if e['state'] == 'Active' or e.get('drole') == 'Active']; stb = [e for e in r['edges'] if e['state'] == 'Standby' and e not in act]; unr = [e for e in r['edges'] if e['err']]
    nores = [e for e in r['edges'] if e['state'] == 'Not realized']
    if len(act) == 1: r['active'] = act[0]['name']; r['state'] = 'Active'
    elif len(act) > 1: r['active'] = act[0]['name']; r['state'] = 'Active on %d Edges' % len(act)
    elif stb: r['state'] = 'Standby only'
    elif unr: r['state'] = 'Not read'
    elif r['edges']: r['state'] = 'Not realized'
    else: r['state'] = 'Not read'
    if r['state'] in ('Not realized', 'Standby only', 'Not read') or nores: _real(f, t, s, r)
    _tz(f, r, r['state'] == 'Not realized')
    _fw(f, s, r)
    _judge(r, act, stb, unr, add)
    _detail_judge(r, act, add)
    return r


def _details(f, r, add):
    """summary 줄이 있는 Edge 마다 'get bridge <uuid>' 를 읽어 e['det'](parse_detail) · e['drole'](세부 정보가 말하는 역할)를 채운다.
    r['detail'] 은 summary 가 Active 인 Edge(없으면 처음 읽은 Edge)의 원문. MAC 이동 · flap 계수는 원문 줄에서 찾는다(예전 방식 유지)"""
    nm = r['profile']; byn = {e['node']: e['name'] for e in r['edges'] if e['node']}
    for e in sorted(r['edges'], key=lambda e: e['state'] != 'Active'):
        T = e.pop('_tx', None) or {}
        for z in e['rows'] if e['ip'] else []:      # 이 세그먼트의 줄(_confirm 이 확인한 줄)마다. 첫 줄의 세부 정보가 e['det']
            if z['uuid'] not in T: continue
            tx = T[z['uuid']]; raw = [l.rstrip() for l in tx.splitlines() if l.strip()][:24]
            if not r['detail']: r['detail'] = raw; r['detail_edge'] = e['name']
            d = parse_detail(tx)
            if d['known'] and not e.get('det'):
                d['peer_name'] = byn.get(d['peer_node'], '')
                e['det'] = d; e['drole'] = role(d['state'] or d['ha_state']) if (d['state'] or d['ha_state']) else ''
            fl = [(m.group(1).strip(), int(m.group(2))) for l in raw for m in [FLAP.search(l)] if m and int(m.group(2)) > 0]
            if fl: add('warn', 'Bridge %s on %s reports MAC moves (%s). The same MAC address is seen on the overlay and the VLAN side, which can mean a loop or a second bridge for the same VLAN' % (nm, e['name'], ', '.join('%s %d' % z for z in fl[:3])))
    D = [e for e in r['edges'] if e.get('det')]
    fw_ = [e for e in D if e['det']['state'] == 'Forwarding']; bl = [e for e in D if e['det']['state'] == 'Blocked']
    r['forwarding'] = [e['name'] for e in fw_]; r['blocked'] = [e['name'] for e in bl]
    a = next((e for e in fw_), None) or next((e for e in D if e['state'] == 'Active'), None) or (D[0] if D else None)
    if a:
        d = a['det']; r['device'], r['device_state'], r['device_edge'] = d['device'], d['device_state'], a['name']
        r['ha_failover_mode'], r['last_rarp'] = d['failover_mode'], d['last_rarp']


def _detail_judge(r, act, add):
    """세부 정보 판정: uplink device 상태, summary 와 세부 정보의 역할 일치, HA 상태와 State 의 일치, 짝 Edge 가 말하는 상태"""
    nm = r['profile']
    for e in r['edges']:
        d = e.get('det')
        if not d: continue
        ds = d['device_state']
        if ds and ds.lower() != 'up':
            act_ = e in act
            add('bad' if act_ else 'warn', ('Bridge %s on %s: uplink device %s is %s, not Up. The bridge cannot pass traffic between segment %s and VLAN %s. Check the Edge uplink: the %s port of the Edge, its link state and the vSphere port group it is attached to' if act_ else
                                          'Bridge %s on standby Edge %s: uplink device %s is %s, not Up. If the bridge fails over to this Edge, traffic between segment %s and VLAN %s does not pass. Check the Edge uplink: the %s port of the Edge, its link state and the vSphere port group it is attached to') % (nm, e['name'], d['device'] or '?', ds, r['seg'], r['vlan'], d['device'] or 'fp-eth'))
        ss = role(e.get('sstate')) if e.get('sstate') else ''
        dr = role(d['state']) if d['state'] else ''; hr = role(d['ha_state']) if d['ha_state'] else ''
        if ss in ('Active', 'Standby') and dr in ('Active', 'Standby') and ss != dr:
            add('warn', 'Bridge %s on %s: the bridge summary says %s but the bridge detail says %s. The state may be changing (failover in progress): run the diagnosis again' % (nm, e['name'], e['sstate'], d['state']))
        if dr in ('Active', 'Standby') and hr in ('Active', 'Standby') and dr != hr:
            add('warn', 'Bridge %s on %s: State is %s but HA State is %s. The bridge port and its HA state do not agree' % (nm, e['name'], d['state'], d['ha_state']))
    if len(act) == 1:
        e = act[0]; d = e.get('det') or {}
        if d.get('peer_ha_state') == 'Active' and role(d.get('state') or d.get('ha_state')) == 'Active':
            add('bad', 'Bridge %s is Active on %s, and its HA peer %s also reports Active. Two Active bridges for VLAN %s can loop traffic. Check the Edge HA state' % (nm, e['name'], d.get('peer_name') or d.get('peer_node') or '?', r['vlan']))


def _real(f, t, s, r):
    try:
        j = f.nsx.get('/policy/api/v1/infra/realized-state/realized-entities?intent_path=' + urllib.parse.quote(r['seg_path'], safe='/'))
        L = [x for x in (j or {}).get('results') or [] if x.get('entity_type') == 'RealizedLogicalSwitch'] or (j or {}).get('results') or []
        if L:
            x = L[0]
            r['real'] = {'state': str(x.get('state') or ''), 'alarms': [str((a.get('error_details') or {}).get('error_message') or a.get('message') or '')[:400] for a in x.get('alarms') or []],
                         'codes': [(a.get('error_details') or {}).get('error_code') for a in x.get('alarms') or []]}
    except Exception as e: r['real'] = {'state': '', 'alarms': [], 'codes': [], 'err': str(e)[:160] or type(e).__name__}


def _tz(f, r, member):
    """VLAN 전송 영역 이름, 그리고 실현 안 됐으면(member) Edge 마다 그 영역(vlan_transport_zone_path)이 있는지. NSX 는 bridge 를 그 영역이 있는 Edge 에만 만든다"""
    tz = r['vlan_tz']
    if not tz: return
    try: r['vlan_tz_name'] = (f.nsx.get('/api/v1/transport-zones/' + tz) or {}).get('display_name') or tz
    except Exception: r['vlan_tz_name'] = tz
    for e in r['edges'] if member else []:
        if not e['node']: continue
        try:
            j = f.nsx.get('/api/v1/transport-nodes/' + e['node']) or {}
            ids = {z.get('transport_zone_id') for hs in (j.get('host_switch_spec') or {}).get('host_switches') or [] for z in hs.get('transport_zone_endpoints') or []}
            if ids and tz not in ids: r['tz_missing'].append(e['name'])
        except Exception: pass


def _fw(f, s, r):
    try:
        L = (f.nsx.get('/api/v1/firewall/sections?enforced_on=BRIDGEENDPOINT') or {}).get('results') or []
        ids = {s.get('unique_id'), s.get('realization_id'), s.get('path'), s.get('id')} - {None, ''}
        mine = [x for x in L if any(a.get('target_id') in ids or a.get('target_display_name') == r['seg'] for a in x.get('applied_tos') or [])]
        r['fw'] = {'sections': [x.get('display_name') or x.get('id') for x in mine], 'rules': sum(int(x.get('rule_count') or 0) for x in mine), 'other': len(L) - len(mine), 'read': True}
    except Exception as e: r['fw'] = {'sections': [], 'rules': 0, 'other': 0, 'read': False, 'err': str(e)[:160] or type(e).__name__}


def _judge(r, act, stb, unr, add):
    nm, P = r['profile'], r['primary']
    if len(act) > 1: add('bad', 'Bridge %s is Active on %d Edges (%s) at the same time. Two Active bridges for VLAN %s can loop traffic. Check the Edge HA state' % (nm, len(act), ', '.join(e['name'] for e in act), r['vlan']))
    elif act:
        e = act[0]; add('ok', 'Bridge %s is Active on %s (VLAN %s)' % (nm, e['name'], r['vlan']))
        if r['failover'] == 'PREEMPTIVE' and P and e['name'] != P and any(x['name'] == P and x['state'] == 'Standby' for x in r['edges']):
            add('info', 'Bridge %s is Active on %s, not on its primary Edge %s, although failover mode is preemptive. The primary may still be taking over' % (nm, e['name'], P))
        bad_v = [z['vlan'] for z in e['rows'] if r['vlan'] and z['vlan'] not in r['vlan'].split(',')]
        if bad_v: add('warn', 'Bridge %s on %s runs VLAN %s, but segment %s is configured with VLAN %s' % (nm, e['name'], ', '.join(bad_v), r['seg'], r['vlan']))
    elif stb: add('bad', 'Bridge %s is Standby on %s and Active on no Edge. Bridged traffic is not forwarded now' % (nm, ', '.join(e['name'] for e in stb)))
    elif unr and len(unr) == len(r['edges']): add('unk', 'The state of bridge %s could not be read on any Edge (%s). The diagram shows the configured primary Edge %s, not the Active one' % (nm, '; '.join('%s: %s' % (e['name'], e['err']) for e in unr), P or '?'))
    elif r['edges']:
        why = ''
        if r['tz_missing']: why = 'Edge %s is not in the VLAN transport zone %s of the bridge, so NSX cannot create the bridge there' % (', '.join(r['tz_missing']), r.get('vlan_tz_name') or r['vlan_tz'])
        elif r['real'] and r['real'].get('alarms'): why = 'NSX reports: %s' % r['real']['alarms'][0]
        add('bad', 'Bridge %s is configured for segment %s (VLAN %s) but is not realized on any Edge: the bridge summary of %s is empty. Traffic between the segment and VLAN %s does not pass.' % (nm, r['seg'], r['vlan'], ', '.join(e['name'] for e in r['edges'] if not e['err']), r['vlan']) + (' ' + why if why else ''))
        if unr: add('unk', 'The bridge state of %s could not be read: %s' % (', '.join(e['name'] for e in unr), '; '.join(e['err'] for e in unr)))
    if r['real'] and r['real'].get('state') == 'ERROR' and r['real'].get('alarms') and not (r['state'] == 'Not realized' and not r['tz_missing']):
        add('warn', 'Realization of segment %s is ERROR: %s' % (r['seg'], r['real']['alarms'][0]))
    fw = r['fw'] or {}
    if not fw.get('read'): add('unk', 'Bridge firewall sections could not be read: %s' % fw.get('err', ''))
    elif fw['sections']: add('info', 'Bridge firewall applies to segment %s: %s (%d rules). Lynceus does not evaluate bridge firewall rules: use Traceflow (Bridge firewall observation)' % (r['seg'], ', '.join(fw['sections']), fw['rules']))
    else: add('info', 'No bridge firewall section applies to segment %s' % r['seg'])


def text(r):
    """hop sub 글: VLAN · 상태 · Edge"""
    st = r['state']; dev = (' · %s %s' % (r['device'], r['device_state'])).rstrip() if r.get('device') else ''
    return 'VLAN %s · %s%s' % (r['vlan'] or '?', ('Active %s' % r['active']) if st == 'Active' else '%s (primary %s)' % (st, r['primary'] or '?'), dev)
