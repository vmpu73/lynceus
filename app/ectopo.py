"""Edge 클러스터 배치도 — Edge 클러스터 · 멤버 Edge · 각 Edge가 실행하는 SR(Tier-0 · VRF · Tier-1 · LB 전용 Tier-1)과 서비스의 배치.

모두 읽기 전용이다. 화면을 열 때만 읽고(평상시 장비 호출 0), 장비에 쓰는 요청은 없다. Edge에는 접속하지 않는다(NSX Manager API만).
  구성(60초 캐시, edgesr.config 재사용)  GET /api/v1/logical-routers · /api/v1/edge-clusters · Policy search(Tier0 · Tier1 · NAT · LB · VPN · DNS forwarder · bridge 프로필)
  HA 상태(8초 캐시, edgesr.statuses)     GET /api/v1/logical-routers/<id>/status  (노드별 high_availability_status · service_router_id)
  Edge 노드(15초 캐시, Edge마다 3개)     GET /api/v1/transport-nodes/<id> · /status · /state  (폼팩터 · Failure Domain · 유지 보수 · 코어 · 메모리 · 터널 · BFD · TEP)
  클러스터(15초 캐시)                    GET /api/v1/edge-clusters/<id>/allocation-status (LB 할당 풀 사용률), /api/v1/failure-domains
호스트 위치는 인벤토리(vCenter에서 읽어 둔 VM 목록)에서 Edge VM 이름 · 관리 IP로 찾는다(추가 호출 없음).
"""
import concurrent.futures as cf
import threading
import time

import edgesr
import nsxdefs

TTL_NODE, TTL_FD = 15, 60
KEYS = ('GFW', 'NAT', 'LB', 'VPN', 'DHCP', 'DNS')


def svc_keys(svc):
    """edgesr.config 의 서비스 글 목록 → 배지 키"""
    o = []
    for s in svc or []:
        k = 'GFW' if s.startswith('Gateway Firewall') else 'NAT' if s.startswith('NAT') else 'LB' if s.startswith('Load balancer') else 'VPN' if 'VPN' in s else 'DHCP' if s.startswith('DHCP') else 'DNS' if s.startswith('DNS') else ''
        if k and k not in o: o.append(k)
    return [k for k in KEYS if k in o]


def _f(v, n=1):
    try: return None if v is None else round(float(v), n)
    except (TypeError, ValueError): return None


def node_view(tn, st, ss):
    """transport-nodes/<id> · /status · /state → 화면 값"""
    tn, st, ss = tn or {}, st or {}, ss or {}
    d = tn.get('node_deployment_info') or {}; dc = d.get('deployment_config') or {}; vm = dc.get('vm_deployment_config') or {}; ra = vm.get('resource_allocation') or {}
    ns = st.get('node_status') or {}; sy = ns.get('system_status') or {}; cu = sy.get('cpu_usage') or {}; mu = sy.get('edge_mem_usage') or {}; dm = mu.get('datapath_mem_usage_details') or {}
    t = st.get('tunnel_status') or {}; b = t.get('bfd_status') or {}; p = st.get('pnic_status') or {}; c = st.get('control_connection_status') or {}
    teps = [e.get('ip') for h in ss.get('host_switch_states') or [] for e in h.get('endpoints') or [] if e.get('ip')]
    mm = str(tn.get('maintenance_mode') or ns.get('maintenance_mode') or ss.get('maintenance_mode_state') or '').upper()
    dt = d.get('deployment_type') or ''
    return {'status': str(st.get('status') or '').strip().upper(), 'mgmt': str(st.get('mgmt_connection_status') or ns.get('mpa_connectivity_status') or '').strip().upper(), 'ctrl': str(c.get('status') or ns.get('lcp_connectivity_status') or '').strip().upper(),
            'maint': mm in ('ENABLED', 'ENTERING', 'FORCE_ENABLED') or mm.startswith('ENTER'), 'maint_state': mm, 'deploy': str((ss.get('node_deployment_state') or {}).get('state') or ns.get('host_node_deployment_status') or ''),
            'ff': {'XLARGE': 'Extra Large'}.get(str(dc.get('form_factor') or '').upper(), str(dc.get('form_factor') or '').replace('_', ' ').title()), 'etype': 'Bare Metal' if dt == 'PHYSICAL_MACHINE' else 'VM' if dt == 'VIRTUAL_MACHINE' else '',
            'vcpu': ra.get('cpu_count') or sy.get('cpu_cores'), 'ram_mb': ra.get('memory_allocation_in_mb'), 'fd': tn.get('failure_domain_id') or '', 'version': ns.get('software_version') or '',
            'ndp': sy.get('dpdk_cpu_cores'), 'nsv': sy.get('non_dpdk_cpu_cores'), 'dp': _f(cu.get('avg_cpu_core_usage_dpdk')), 'dpx': _f(cu.get('highest_cpu_core_usage_dpdk')), 'sv': _f(cu.get('avg_cpu_core_usage_non_dpdk')), 'svx': _f(cu.get('highest_cpu_core_usage_non_dpdk')),
            'mem': _f(mu.get('system_mem_usage')) if mu.get('system_mem_usage') is not None else (_f(100 * sy['mem_used'] / sy['mem_total']) if sy.get('mem_total') else None),
            'dpmem': _f(mu.get('datapath_total_usage')), 'pool': _f(dm.get('highest_datapath_mem_pool_usage')), 'pooln': ', '.join(dm.get('highest_datapath_mem_pool_usage_names') or []),
            'disk': _f(100 * sy['disk_space_used'] / sy['disk_space_total']) if sy.get('disk_space_total') else None, 'load': [_f(x, 2) for x in (sy.get('load_average') or [])[:3]],
            'tun': {'up': t.get('up_count'), 'down': t.get('down_count'), 'status': str(t.get('status') or '').strip().upper()}, 'bfd': {'up': b.get('bfd_up_count'), 'down': b.get('bfd_down_count'), 'init': b.get('bfd_init_count'), 'admin_down': b.get('bfd_admin_down_count')},
            'pnic': {'up': p.get('up_count'), 'down': p.get('down_count'), 'degraded': p.get('degraded_count')}, 'tep': teps, 'err': st.get('error') or tn.get('error') or ''}


def judge(e, th):
    """Edge 상태 배지: maint · bad · warn · ok · unk 와 이유 목록(영문 문장, 화면이 번역)"""
    why, lv = [], 'ok'
    def up(l, w):
        nonlocal lv
        why.append(w); lv = l if {'ok': 0, 'warn': 1, 'bad': 2}[l] > {'ok': 0, 'warn': 1, 'bad': 2}[lv] else lv
    if e.get('err') and not e.get('status'): return 'unk', ['NSX Manager did not return the state of this Edge']
    if e['status'] in ('DOWN',): up('bad', 'Node status Down')
    elif e['status'] in ('DEGRADED',): up('warn', 'Node status Degraded')
    unk = _st_unk(e)      # UNKNOWN · 빈 값 · 모르는 값은 정상 · 주의가 아니라 '확인하지 못함'(WED2-N1)
    if e['mgmt'] and e['mgmt'] != 'UP': up('bad', 'Manager connection ' + e['mgmt'].title())
    if e['ctrl'] and e['ctrl'] not in ('UP',): up('warn', 'Controller connection ' + e['ctrl'].title())
    t = e['tun']
    if t.get('down'): up('bad' if not t.get('up') else 'warn', 'Tunnels down: %s of %s' % (t['down'], (t.get('up') or 0) + t['down']))
    elif _tun_down(t): up('bad', 'Tunnel status Down')
    elif t.get('up') is None and t.get('down') is None and t.get('status') in ('UNKNOWN', 'DEGRADED'): up('warn', 'Tunnel status ' + t['status'].title())      # WED3-N5
    if (e['bfd'].get('down') or 0) > 0: up('warn', 'BFD sessions down: %s' % e['bfd']['down'])
    if _pnic_all_down(e): up('bad', 'Every physical port is Down')
    elif (e['pnic'].get('down') or 0) > 0: up('warn', 'Physical ports down: %s' % e['pnic']['down'])
    for k, lab, (w, b) in (('dpx', 'DPDK core', th['dp']), ('svx', 'Service core', th['sv']), ('mem', 'Memory', th['mem'])):
        v = e.get(k); sv = nsxdefs.sev_of(v, w, b)      # 판정 함수는 nsxdefs 하나(Home · 개체 진단 · Health Check 와 같은 규칙, QA RCK-02)
        if sv == 'bad': up('bad', '%s %g%% (critical from %g%%)' % (lab, v, b))
        elif sv == 'warn': up('warn', '%s %g%% (warning from %g%%)' % (lab, v, w))
    if e['maint']: return 'maint', ['Maintenance mode'] + why
    if unk and lv != 'bad': return 'unk', unk + why      # 읽은 값에 확실한 장애(bad)가 없으면 단정하지 않는다
    return lv, why + unk


def _st_unk(e):
    """노드 상태가 UP · DOWN · DEGRADED 가 아니면 이유 문장 목록(영문, 화면이 번역), 알아볼 수 있으면 []"""
    s = e.get('status') or ''
    if s in ('UP', 'DOWN', 'DEGRADED'): return []
    if not s: return ['NSX Manager did not return the node state of this Edge']
    if s == 'UNKNOWN': return ['NSX Manager reports the node state as Unknown']
    return ['Node state not recognised', 'Reported node state: ' + s]      # 값은 원문 그대로, 앞말만 번역(WED3-N4)


def _tun_down(t):
    """터널 상태 DOWN 인데 터널 수가 없음(WED2-N2) — 수가 있으면 수로 판단한다"""
    return (t or {}).get('status') == 'DOWN' and t.get('up') is None and t.get('down') is None


def _pnic_all_down(e):
    """물리 포트(pNIC)가 하나도 Up 이 아니고 Down 이 있다(WED2-N2): 넘겨받아도 트래픽을 나를 수 없다"""
    p = e.get('pnic') or {}
    return p.get('up') == 0 and (p.get('down') or 0) > 0


def _kids(G):
    """부모 경로 → 바로 아래 게이트웨이 목록(G 순서). 한 번 만들어 _desc 가 같이 쓴다(예전: 부모마다 게이트웨이 전체 — 게이트웨이 수의 제곱)"""
    K = {}
    for v in G.values():
        if v.get('parent'): K.setdefault(v['parent'], []).append(v)
    return K


def _desc(G, path, K=None):
    """게이트웨이 path 아래에 붙은 게이트웨이 이름 전부(자손, 다른 Edge 클러스터 · SR 없는 것 포함). K: _kids(G)(여러 번 부를 때 한 번 만들어 넘긴다)"""
    if not path: return []
    K = _kids(G) if K is None else K
    out, todo, seen = [], [path], {path}
    while todo:
        pp = todo.pop()
        for v in K.get(pp, ()):
            if v.get('path') not in seen:
                seen.add(v.get('path')); out.append(v.get('name') or ''); todo.append(v.get('path'))
    return sorted(out)


def thresholds(px=''):
    """DPDK 코어 · 서비스 코어 · 메모리 기준 — nsxdefs.edge_th 하나에서(QA ACC-09: 서비스 코어도 NSX 정의 80/90, 예전 고정 80/95 폐기)"""
    T = nsxdefs.edge_th(px)
    return {'dp': T['dp'][:2], 'mem': T['mem'][:2], 'sv': T['sv'][:2]}


def placement_inv(f):
    """인벤토리에서 (Edge 이름 또는 관리 IP) → 호스트 {'name','id','vc'} 와 (노드, SR uuid) → SR 개체 ID"""
    host, srobj, lbobj = {}, {}, {}
    t = getattr(f, 'tree_', None) or {}
    vcn = {i: (v or {}).get('name') for i, v in (t.get('vc') or getattr(f, 'vc', {}) or {}).items()}
    for h in t.get('hosts') or []:
        for c in h.get('children') or []:
            if c.get('kind') != 'vm': continue
            z = {'name': h.get('name'), 'id': h.get('id'), 'vc': vcn.get(h.get('vc')) or '', 'cluster': h.get('cluster') or '', 'vm': c.get('name'), 'on': c.get('on')}
            host.setdefault('n:' + str(c.get('name') or '').lower(), z)
            for ip in [c.get('ip')] + list(c.get('ips') or []):
                if ip: host.setdefault('i:' + ip, z)
    for e in t.get('edges') or []:
        for c in e.get('children') or []:
            if c.get('kind') == 'sr' and c.get('sr'): srobj[(e.get('node'), c['sr'])] = c['id']
            if c.get('kind') == 'lb' and c.get('lb'): lbobj.setdefault((e.get('node'), c['lb']), c['id'])
    return host, srobj, lbobj


def assemble(c, ec, nodes, st, alloc, fds, inv, en, th):
    """수집한 원자료 → 배치도 자료(장비 호출 없음, 단위 시험이 직접 부른다).
    c: edgesr.config 결과, ec: 이 Edge 클러스터, nodes: {노드: node_view}, st: {lr: status}, alloc: allocation-status, fds: {id: 이름},
    inv: placement_inv 결과, en: edgesr.edges_by_node, th: thresholds"""
    host, srobj, lbobj = inv; mem = sorted(ec.get('members') or [], key=lambda m: m.get('member_index', 0))
    al = {m.get('node_id'): m for m in (alloc or {}).get('members') or []}
    edges = []
    for m in mem:
        nd = m.get('transport_node_id'); i = en.get(nd) or {}; v = dict(nodes.get(nd) or node_view({}, {'error': 'not read'}, {}))
        nm = i.get('name') or m.get('display_name') or nd[:8]
        h = host.get('n:' + nm.lower()) or (host.get('i:' + i['ip']) if i.get('ip') else None)
        a = al.get(nd) or {}; pools = [s for p in a.get('allocation_pools') or [] for s in p.get('sub_pools') or []]
        lbp = next((s for s in pools if 'LoadBalancer' in str(s.get('sub_pool_type'))), None)
        v.update(node=nd, idx=m.get('member_index'), name=nm, id=i.get('id'), ip=i.get('ip') or '', host=h, fdn=fds.get(v.get('fd'), v.get('fd', '')[:8]) if v.get('fd') else '',
                 lbpool={'pct': _f(lbp.get('usage_percentage')), 'left': lbp.get('remaining_credit_number')} if lbp else None, srs=[])
        v['health'], v['why'] = judge(v, th)
        edges.append(v)
    by = {e['node']: e for e in edges}
    lbsize = {}
    for m in (alloc or {}).get('members') or []:
        for s in m.get('allocated_services') or []:
            d = {z.get('key'): z.get('value') for z in s.get('allocation_details') or []}
            if d.get('sub_pool_size'): lbsize[(s.get('service_reference') or {}).get('target_id')] = str(d['sub_pool_size']).title()
    gws = []
    lb_of = {}; gbp = {}; K = _kids(c['gws'])
    for v in c['gws'].values():
        if v.get('path'): gbp.setdefault(v['path'], v)      # 경로 → 게이트웨이(먼저 나온 것 — 예전 next(...) 와 같다)
    for lbu, lr in (c.get('lbgw') or {}).items(): lb_of.setdefault(lr, []).append(lbu)
    for u, lr in c['lrs'].items():
        if lr.get('edge_cluster_id') != ec.get('id') or lr.get('router_type') not in ('TIER0', 'TIER1', 'VRF'): continue
        g = c['gws'].get(u) or {}; z = st.get(u) or {}; per = z.get('per_node_status') or []
        ty = g.get('type') or {'TIER0': 'Tier-0', 'TIER1': 'Tier-1', 'VRF': 'VRF'}[lr['router_type']]
        hm = edgesr.ha_mode(lr.get('high_availability_mode') or g.get('ha_mode'))
        pi = lr.get('preferred_edge_cluster_member_index'); pref = next((e['name'] for e in edges if e['idx'] == pi), '') if pi is not None else ''
        place = []
        for p in per:
            nd = p.get('transport_node_id'); s = edgesr.st_norm(p.get('high_availability_status'))
            o = srobj.get((nd, p.get('service_router_id')))
            if not o: o = next((lbobj.get((nd, lb)) for lb in lb_of.get(u, []) if lbobj.get((nd, lb))), None)
            place.append({'node': nd, 'edge': (by.get(nd) or {}).get('name') or (en.get(nd) or {}).get('name') or nd[:8], 'state': s, 'sr': p.get('service_router_id'), 'obj': o})
        err = z.get('error', '')
        lim = not per and u not in st      # 한 번에 읽는 한도(edgesr.STATE_MAX) 밖: 새로 고쳐도 같은 게이트웨이만 읽으므로 할 일이 다르다(WED2-N5)
        if not per:      # 상태를 읽지 못하면 구성의 멤버 번호로 자리만 표시. 번호도 없으면(NSX 4.2.3 시험 환경의 Tier-0처럼) 어느 Edge인지 모른다 → d['unread'](WED-03)
            if not err: err = 'HA state was not read: the Edge cluster has more gateways than are read at once' if u not in st else 'NSX Manager returned no HA state for this gateway'
            for ix in lr.get('edge_cluster_member_indices') or []:
                e = next((e for e in edges if e['idx'] == ix), None)
                if e: place.append({'node': e['node'], 'edge': e['name'], 'state': 'Unknown', 'sr': '', 'obj': None})
        nA = sum(p['state'] == 'Active' for p in place)
        pr = g.get('parent'); parent = (gbp.get(pr) or {}).get('name', '') if pr else ''
        kids = _desc(c['gws'], g.get('path'), K) if ty in ('Tier-0', 'VRF') else []      # 자손 전부(Tier-0 → VRF → Tier-1, WED3-N2)      # 이 Tier-0 에 붙은 게이트웨이(다른 Edge 클러스터 · SR 없는 Tier-1 포함, WED-06)
        gws.append({'lr': u, 'name': g.get('name') or lr.get('display_name') or u[:8], 'type': ty, 'path': g.get('path', ''), 'parent': parent, 'ppath': pr or '', 'kids': kids, 'ha_mode': hm,
                    'failover': edgesr.fo_mode(lr.get('failover_mode') or g.get('failover_mode')) if hm != 'Active-Active' else '', 'pref': pref,
                    'svc': svc_keys(g.get('svc')), 'svc_text': list(g.get('svc') or []), 'lbsize': lbsize.get(u, ''), 'place': place,
                    'ecmp': hm == 'Active-Active' and nA > 1, 'n_active': nA, 'err': err, 'lim': lim, 'unread': u not in st or bool(z.get('error')),      # unread: CD2-N3(Edge 의 Active · Standby 수 '—'), err · lim: WED 판정 이유
                    'warn': 'No Edge reports Active' if place and not nA and all(p['state'] != 'Unknown' for p in place) else 'More than one Edge reports Active' if nA > 1 and hm != 'Active-Active' else ''})
        for p in place:
            if p['node'] in by: by[p['node']]['srs'].append({'lr': u, 'state': p['state'], 'obj': p['obj']})
    # L2 bridge: 프로필의 edge_paths(첫째 = Primary). 상태 명령은 Edge CLI라 배치도에서는 구성만
    pre = '/edge-clusters/%s/edge-nodes/' % ec.get('id')
    for b in c.get('bridges') or []:
        eps = [str(p) for p in b.get('edge_paths') or [] if pre in str(p)]
        if not eps: continue
        segs = (c.get('bsegs') or {}).get(b.get('path')) or []
        u = 'bridge:' + (b.get('path') or b.get('id') or '')
        place = []
        for k, p in enumerate(eps):
            ix = p.rsplit('/', 1)[1]; e = next((e for e in edges if str(e['idx']) == ix), None)
            if e: place.append({'node': e['node'], 'edge': e['name'], 'state': 'Primary' if k == 0 else 'Backup', 'sr': '', 'obj': None}); e['srs'].append({'lr': u, 'state': 'Primary' if k == 0 else 'Backup', 'obj': None})
        gws.append({'lr': u, 'name': b.get('display_name') or b.get('id'), 'type': 'L2 bridge', 'path': b.get('path', ''), 'parent': '', 'ha_mode': edgesr.ha_mode(b.get('ha_mode')), 'failover': edgesr.fo_mode(b.get('failover_mode')),
                    'pref': '', 'svc': ['BRIDGE'], 'svc_text': ['Bridged segment ' + s for s in segs] or ['No segment uses this profile'], 'lbsize': '', 'place': place, 'ecmp': False, 'n_active': 0, 'err': '', 'warn': ''})
    order = {'Tier-0': 0, 'VRF': 1, 'Tier-1': 2, 'Tier-1 standalone': 3, 'Tier-1 standalone (one-arm LB)': 4, 'L2 bridge': 5}
    gws.sort(key=lambda g: (order.get(g['type'], 3), g['name'].lower()))
    rank = {g['lr']: i for i, g in enumerate(gws)}
    for e in edges:
        e['srs'].sort(key=lambda s: rank.get(s['lr'], 999))
        e['n_active'] = sum(s['state'] == 'Active' for s in e['srs']); e['n_standby'] = sum(s['state'] == 'Standby' for s in e['srs'])
    # CD2-N3: HA 상태를 읽지 못한 게이트웨이(오류 또는 STATE_MAX 초과)가 있으면, 그 게이트웨이가 놓일 수 있는 Edge의 Active · Standby 수는 확정이 아니다 → None(화면 '—')
    #         놓인 자리(멤버 번호)를 모르면 클러스터의 모든 Edge가 해당한다
    unr = [g for g in gws if g.get('unread')]
    for g in unr:
        nds = {p['node'] for p in g['place']} or {e['node'] for e in edges}
        for e in edges:
            if e['node'] in nds: e['ha_unread'] = e.get('ha_unread', 0) + 1
    for e in edges:
        if e.get('ha_unread'): e['n_active'] = e['n_standby'] = None
    # 쏠림: Active-Standby 게이트웨이의 Active가 한 Edge에 몰렸는지(정보). 서비스할 수 있는 Edge 수로 나눈 몫과 비교
    asg = [g for g in gws if g['type'] != 'L2 bridge' and g['ha_mode'] != 'Active-Active' and g['n_active'] == 1]
    cnt = {e['node']: sum(1 for g in asg for p in g['place'] if p['node'] == e['node'] and p['state'] == 'Active') for e in edges}
    able = [e for e in edges if e['health'] not in ('maint', 'bad', 'unk')] or edges
    skew = None
    if asg and len(able) >= 2:
        fair = len(asg) / len(able); top = max(edges, key=lambda e: cnt[e['node']])
        if cnt[top['node']] >= 3 and cnt[top['node']] >= 1.5 * fair:
            skew = {'edge': top['name'], 'node': top['node'], 'n': cnt[top['node']], 'of': len(asg), 'fair': round(fair, 1)}
    for e in edges: e['as_active'] = cnt[e['node']]
    stop_marks(gws, edges)
    unread = [{'lr': g['lr'], 'name': g['name'], 'type': g['type'], 'why': g['err'], 'lim': g['lim']} for g in gws if g['err'] and not g['place']]
    ha_unread = [{'lr': g['lr'], 'name': g['name'], 'type': g['type'], 'why': g['err'], 'lim': g['lim'], 'placed': bool(g['place'])} for g in gws if g['err']]      # 배치를 알든 모르든 HA 상태를 읽지 못한 게이트웨이 전부(WED2-N5)
    fdl = sorted({e['fdn'] for e in edges if e['fdn']})
    rule = any(((r.get('action') or {}).get('action_type') == 'AllocationBasedOnFailureDomain' and (r.get('action') or {}).get('enabled', True)) for r in ec.get('allocation_rules') or [])
    return {'ectopo': 1, 'cluster': {'id': ec.get('id'), 'name': ec.get('display_name') or ec.get('id'), 'type': {'VIRTUAL_MACHINE': 'Edge VM', 'PHYSICAL_MACHINE': 'Bare Metal Edge'}.get(ec.get('deployment_type'), ''),
            'n': len(edges), 'fds': fdl, 'fd_rule': rule}, 'edges': edges, 'gws': gws, 'skew': skew,
            'sum': {'gws': sum(g['type'] != 'L2 bridge' for g in gws), 't0': sum(g['type'] in ('Tier-0', 'VRF') for g in gws), 't1': sum(g['type'].startswith('Tier-1') for g in gws),
                    'aa': sum(g['ha_mode'] == 'Active-Active' for g in gws), 'warn': sum(bool(g['warn']) for g in gws), 'spof': sum(g.get('spof') is True for g in gws),
                    'spof_unk': sum(g.get('spof') is None for g in gws),      # 단일 장애점인지 확인하지 못한 게이트웨이(WED2-N3) — 0 이 아니면 '단일 장애점 없음'으로 읽히지 않게 화면이 따로 적는다
                    'health': {k: sum(e['health'] == k for e in edges) for k in ('ok', 'warn', 'bad', 'maint', 'unk')}},
            'th': {k: list(v) for k, v in th.items()}, 'unread': unread, 'ha_unread': ha_unread}


# ── 이 Edge가 멈추면 · 단일 장애점 — 배치도 자료만으로 판정한다(장비 호출 없음)
# 판정 4상태: ok(영향 없음) · warn(다른 Edge로 넘어감) · bad(중단) · unknown(읽지 못함). 읽은 시각(d['t'])이 오래되었는지는 화면이 본다(STALE_S)
STALE_S = 300


def _cap(e):
    """Edge가 게이트웨이를 실행하거나 넘겨받을 수 있는지: ('ok' | 'bad' | 'unk', 이유 목록).
    데이터 경로 · HA 기준만 본다(WED-02): 노드 Down · 터널 전부 Down(또는 수 없이 터널 상태 Down) · pNIC 전부 Down · 유지 보수 = bad,
    상태를 읽지 못함 · 노드 상태 UNKNOWN · 빈 값 · 모르는 값 = unk(WED2-N1 · N2).
    Manager 연결 · Controller 연결 · 코어 · 메모리 부하는 HA(BFD)의 넘겨받기를 막지 않으므로 'ok' 에 주의 이유로만 붙인다"""
    if not e: return 'unk', ['NSX Manager did not return the state of this Edge']
    if e.get('err') and not e.get('status'): return 'unk', list(e.get('why') or ['NSX Manager did not return the state of this Edge'])
    bad, t = [], e.get('tun') or {}
    if e.get('maint'): bad.append('Maintenance mode')
    if e.get('status') == 'DOWN': bad.append('Node status Down')
    if t.get('down') and not t.get('up'): bad.append('Tunnels down: %s of %s' % (t['down'], t['down']))
    elif _tun_down(t): bad.append('Tunnel status Down')
    if _pnic_all_down(e): bad.append('Every physical port is Down')
    if bad: return 'bad', bad
    u = _st_unk(e)      # 노드 상태 UNKNOWN · 빈 값 · 모르는 값: 넘겨받을 수 있다고 단정하지 않는다(WED2-N1)
    if u: return 'unk', u
    return 'ok', [w for w in e.get('why') or [] if w != 'Maintenance mode']


def _alt(g, node, by, want):
    """node 말고 다른 Edge에서 want 상태인 자리: (넘겨받을 수 있는 Edge 이름, 비정상 Edge 이름, 상태 모름 Edge 이름, {Edge 이름: (수준, 이유)})
    수준: warn = 넘겨받지만 주의(관리 연결 · 부하), bad = 넘겨받지 못함, unk = 상태 모름"""
    ok, bad, unk, why = [], [], [], {}
    for p in g['place']:
        if p['node'] == node: continue
        if p['state'] == 'Unknown': unk.append(p['edge']); continue
        if p['state'] in want:
            c, w = _cap(by.get(p['node']))
            (ok if c == 'ok' else unk if c == 'unk' else bad).append(p['edge'])
            if w: why[p['edge']] = ('warn' if c == 'ok' else c, w)
        elif p['state'] not in ('Active', 'Primary'): bad.append(p['edge']); why[p['edge']] = ('bad', ['The gateway is not ready on that Edge (HA state is not Active or Standby)'])      # Standby 자리가 Down · Sync 등 비정상
    return ok, bad, unk, why


def _r(v, k, to, why=None, **x):
    r = {'v': v, 'k': k, 'to': to}
    w = [{'edge': n, 'lv': why[n][0], 'why': why[n][1]} for n in to if why and why.get(n)]
    if w: r['why'] = w
    r.update(x); return r


def stop_one(g, node, by):
    """게이트웨이 g가 node Edge를 잃으면: {'v': ok|warn|bad|unknown, 'k': 이유 코드, 'to': [Edge 이름], 'why': [{'edge', 'why'}]}"""
    here = next((p['state'] for p in g['place'] if p['node'] == node), '')
    if g.get('err') or here == 'Unknown':      # 모든 '확인하지 못함' 행에 이유(WED2-N5). 400 한도 밖이면 새로 고침은 소용없다 → 다른 할 일(unread_lim)
        return {'v': 'unknown', 'k': 'unread_lim' if g.get('lim') else 'unread', 'to': [], 'err': g.get('err') or 'NSX Manager reports the HA state of this gateway as Unknown on this Edge'}
    if g['type'] == 'L2 bridge':      # Primary · Backup 은 브리지 프로필의 Edge 순서(구성). 실제 Active 쪽은 Edge CLI 에서만 보인다(cfg 표시)
        if here == 'Primary':
            ok, bad, unk, why = _alt(g, node, by, ('Backup',))
            r = _r('warn', 'br_fo', ok, why) if ok else _r('unknown', 'stb_unk', unk, why) if unk else _r('bad', 'br_bad' if bad else 'nostb', bad, why)
        else:      # Backup 을 멈추면: 브리지는 Primary Edge 에서 계속 동작해야 한다 — Primary Edge 의 실제 상태를 본다(WED-01)
            ok, bad, unk, why = _alt(g, node, by, ('Primary',))
            r = _r('ok', 'stays', ok, why) if ok else _r('unknown', 'pri_unk', unk, why) if unk else _r('bad', 'br_pri_bad' if bad else 'nopri', bad, why)
        r['cfg'] = True; return r
    if here == 'Active':
        if g['ha_mode'] == 'Active-Active':
            ok, bad, unk, why = _alt(g, node, by, ('Active',))
            return _r('warn', 'ecmp', ok, why) if ok else _r('unknown', 'stb_unk', unk, why) if unk else _r('bad', 'noalt', bad, why)
        ok, bad, unk, why = _alt(g, node, by, ('Standby',))
        if ok: return _r('warn', 'fo', ok, why)
        if unk: return _r('unknown', 'stb_unk', unk, why)
        return _r('bad', 'stb_bad' if bad else 'nostb', bad, why)
    if here == 'Standby':      # Standby 를 멈추면: Active Edge 의 실제 상태를 본다(브리지 WED-01 과 같은 규칙, WED2-N7)
        act = [p for p in g['place'] if p['node'] != node and p['state'] == 'Active']
        if not act: return {'v': 'unknown', 'k': 'noact', 'to': []}      # Active 를 보고하는 Edge 가 없으면 단정하지 않는다(WED3-N6)
        ok, bad, unk, why = [], [], [], {}
        for p in act:
            c, w = _cap(by.get(p['node']))
            (ok if c == 'ok' else unk if c == 'unk' else bad).append(p['edge'])
            if w: why[p['edge']] = ('warn' if c == 'ok' else c, w)
        return _r('ok', 'stays', ok, why) if ok else _r('unknown', 'act_unk', unk, why) if unk else _r('bad', 'act_bad', bad, why)
    return {'v': 'ok', 'k': 'idle', 'to': [], 'st': here}


def spof(g, by):
    """단일 장애점: 게이트웨이를 실행할 수 있는 Edge가 하나뿐이다. (True · False · None(상태 모름), [{'edge', 'lv', 'why'}] 실행하지 못하거나 상태를 모르는 Edge와 이유)
    규칙(WED9-N1): 실행할 수 있는 자리(A/S = Active · Standby, A/A = Active, 브리지 = Primary · Backup, HA 상태 Unknown 자리 포함)의 Edge 를
    정상(ok) · 상태 모름(unk) · 실행 못 함(bad)으로 나눈다. 정상 + 모름 < 2 → True(모르는 Edge 가 정상이어도 1대뿐), 정상 ≥ 2(Active 보고 있음) → False, 그 밖 None"""
    if g.get('err'): return None, []
    if not g['place']: return (None if g['type'] == 'L2 bridge' else False), []
    br = g['type'] == 'L2 bridge'
    can = ('Primary', 'Backup') if br else ('Active',) if g['ha_mode'] == 'Active-Active' else ('Active', 'Standby')
    n_ok, w = 0, []
    for p in g['place']:
        if p['state'] == 'Unknown': c, why = 'unk', ['NSX Manager reports the HA state of this gateway as Unknown on this Edge']
        elif p['state'] in can: c, why = _cap(by.get(p['node']))
        else: c, why = 'bad', ['The gateway is not ready on that Edge (HA state is not Active or Standby)']      # Standby 자리가 Down · Sync 등 비정상
        if c == 'ok': n_ok += 1
        else: w.append({'edge': p['edge'], 'lv': c, 'why': why})
    n_unk = sum(x['lv'] == 'unk' for x in w)
    if n_ok + n_unk < 2: return True, w
    if n_ok >= 2 and (br or any(p['state'] == 'Active' for p in g['place'])): return False, []      # Active 를 보고하는 Edge 가 없으면 단정하지 않는다(WED3-N6)
    return None, [x for x in w if x['lv'] == 'bad']


def spof_unk_why(g, by):
    """단일 장애점을 확인하지 못한 이유(WED2-N3): (영문 문장 하나 — 화면이 번역, 관련 Edge 이름 목록, 할 일 종류).
    할 일 종류(WED3-N3): lim = 한 번에 읽는 한도 밖(새로 고쳐도 같음 → 검색 · NSX Manager), nsx = NSX Manager 에서 확인, refresh = 다시 읽으면 풀릴 수 있음"""
    if g.get('err'): return g['err'], [], 'lim' if g.get('lim') else 'refresh'
    if not g['place']: return 'No Edge reports this gateway', [], 'nsx'
    u = [p['edge'] for p in g['place'] if p['state'] == 'Unknown']
    if u: return 'The HA state of the gateway is Unknown on these Edges', u, 'refresh'
    cu = [(p['edge'], _cap(by.get(p['node']))) for p in g['place']]; u = [n for n, (c, _w) in cu if c == 'unk']
    if u: return 'The state of these Edges was not confirmed', u, 'nsx' if all(_w and _w[0] == 'Node state not recognised' for n, (c, _w) in cu if c == 'unk') else 'refresh'
    return 'No Edge reports Active', [], 'nsx'


def stop_marks(gws, edges):
    """배치도 자료에 단일 장애점(g['spof'])과 Edge마다 '멈추면' 판정(e['stop'])을 더한다"""
    by = {e['node']: e for e in edges}; bylr = {}
    for g in gws: bylr.setdefault(g['lr'], g)      # lr → 게이트웨이(먼저 나온 것). 예전: 행마다 게이트웨이 전체(게이트웨이 수의 제곱)
    pth = {g['lr']: g['path'] for g in gws}; byp = {g['path']: g for g in gws if g['path']}
    for g in gws:
        g['spof'], g['spof_why'] = spof(g, by)
        g['spof_unk'], g['spof_unk_e'], g['spof_unk_k'] = spof_unk_why(g, by) if g['spof'] is None else ('', [], '')
    for e in edges:
        rows = []
        for g in gws:
            if g.get('err') and not g['place']:      # HA 상태도 멤버 번호도 없다: 이 Edge에서 도는지 모른다 → 모든 Edge에 '확인하지 못함'(WED-03)
                rows.append({'v': 'unknown', 'k': 'unplaced_lim' if g.get('lim') else 'unplaced', 'to': [], 'lr': g['lr'], 'name': g['name'], 'type': g['type'], 'here': 'Unknown', 'lb': 'LB' in (g.get('svc') or []), 'err': g['err']}); continue
            if not any(p['node'] == e['node'] for p in g['place']): continue
            r = stop_one(g, e['node'], by); r.update(lr=g['lr'], name=g['name'], type=g['type'], here=next(p['state'] for p in g['place'] if p['node'] == e['node']), lb='LB' in (g.get('svc') or []))
            rows.append(r)
        # Tier-0 이 중단되면 그 아래 Tier-1 의 북남(외부) 트래픽도 끊긴다: Tier-0 행에 붙은 게이트웨이 수, Tier-1 행은 중단(WED-06)
        # Tier-0 을 확인하지 못하면 그 아래 Tier-1 도 '영향 없음 · Failover' 로 단정하지 않는다(WED2-N4): 확인하지 못함(t0_unk), 자체 판정은 own 으로 남긴다
        ov = {pth.get(r['lr'], ''): (r['v'], r['name']) for r in rows if r['type'] in ('Tier-0', 'VRF')}      # 바꾸기 전 판정(전파가 판정 순서에 좌우되지 않게)
        def up_(g):      # 위 게이트웨이 경로, 가까운 것부터(Tier-1 → VRF → Tier-0, WED3-N2)
            pp, seen = g.get('ppath'), set()
            while pp and pp not in seen: seen.add(pp); yield pp; pp = (byp.get(pp) or {}).get('ppath')
        for r in rows:
            g = bylr.get(r['lr']) or {}
            if r['type'] in ('Tier-0', 'VRF') and r['v'] == 'bad' and g.get('kids'): r['kids'] = g['kids']
            if r['v'] not in ('ok', 'warn', 'unknown'): continue
            ch = [ov[p] for p in up_(g) if p in ov]
            ob = next((n for v, n in ch if v == 'bad'), None); ou = next((n for v, n in ch if v == 'unknown'), None)
            if r['v'] == 'unknown' and not ob: continue      # 자기 판정을 모르는 행은 위가 중단일 때만 중단으로 올린다(WED9-N4: 아래 Tier-1 과 같은 단계)
            if ob: r['own'] = {'v': r['v'], 'k': r['k'], 'to': r['to']}; r.update(v='bad', k='t0_out', to=[ob])
            elif ou: r['own'] = {'v': r['v'], 'k': r['k'], 'to': r['to']}; r.update(v='unknown', k='t0_unk', to=[ou])
        rank = {'bad': 0, 'unknown': 1, 'warn': 2, 'ok': 3}
        rows.sort(key=lambda r: rank[r['v']])
        e['stop'] = rows


def cluster_of(c, node='', ecid=''):
    for ec in c['ecs']:
        if ecid and ec.get('id') == ecid: return ec
        if node and any(m.get('transport_node_id') == node for m in ec.get('members') or []): return ec
    return None


_LAST, _LASTL = {}, threading.Lock()      # (NSX, Edge 노드 또는 클러스터) → (시각, 마지막으로 읽은 배치도). 화면을 열 때만 채운다


def build(f, x=None, ecid=''):
    """배치도: x = 아무 멤버 Edge 개체(또는 ecid). 기한 GW_DEADLINE 초(QA UX7-N3): NSX 가 답하지 않으면 275초가 아니라 기한 안에,
    마지막으로 읽은 배치도(시각 표시) 또는 '읽지 못함 · 이유 · 할 일'"""
    d, why = edgesr.bounded(_build, edgesr.GW_DEADLINE, f, x, ecid)
    if not why: return d
    lk = (getattr(f, 'px', '') or '', (x or {}).get('node', '') or ecid)
    m = 'NSX Manager did not answer within %d s, so the Edge cluster of this Edge could not be read. %s' % (edgesr.GW_DEADLINE, edgesr.NSX_ACT)
    with _LASTL: last = _LAST.get(lk)
    if last: return dict(last[1], notes=[m, 'Showing the placement read at %s. It may not be the current state' % time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last[0]))], stale=True, t=last[0], src='Last read (NSX Manager)')
    raise RuntimeError(m)


def _build(f, x=None, ecid=''):
    c = edgesr.config(f); notes = edgesr.squash(c['err'])
    ec = cluster_of(c, (x or {}).get('node', ''), ecid)
    lk = (getattr(f, 'px', '') or '', (x or {}).get('node', '') or ecid)
    if not ec:
        # QA VIS-01: Edge 클러스터를 읽지 못한 것을 '클러스터 멤버가 아님'으로 말하지 않는다. 마지막으로 읽은 배치도가 있으면 시각과 함께 보인다
        bad = [e for e in c['err'] if e.startswith('/api/v1/edge-clusters')] or (c['err'] if not c['ecs'] else [])
        if bad:
            m = 'NSX Manager could not be read (%s), so the Edge cluster of this Edge is not known. Check the connection to NSX Manager (Administration > Integrations) and read again' % edgesr.short('; '.join(bad), 300)      # QA UX10-N3: 단어 · 괄호 경계에서 자르고 ' …'
            with _LASTL: last = _LAST.get(lk)
            if last: return dict(last[1], notes=[m, 'Showing the placement read at %s. It may not be the current state' % time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last[0]))], stale=True, t=last[0], src='Last read (NSX Manager)', age_s=max(0.0, time.time() - last[0]))      # age_s: 화면이 '이 Edge가 멈추면'의 나이를 받은 시각이 아니라 실제로 읽은 시각부터 재게 한다(WED-09 와 VIS-01 이 겹치는 자리)
            raise RuntimeError(m)
        raise ValueError('This Edge is not a member of an Edge cluster')
    def one(nd):
        def go():
            o = []
            for suf in ('', '/status', '/state'):
                try: o.append(f.nsx.get('/api/v1/transport-nodes/%s%s' % (nd, suf)))
                except Exception as e: o.append({'error': edgesr.short(e)})
            return node_view(*o)
        return nd, edgesr.cached(f, 'ectn:' + nd, TTL_NODE, go)
    nds = [m.get('transport_node_id') for m in ec.get('members') or []]
    with cf.ThreadPoolExecutor(4) as p: nodes = dict(p.map(one, nds))
    lrs = [u for u, l in c['lrs'].items() if l.get('edge_cluster_id') == ec.get('id') and l.get('router_type') in ('TIER0', 'TIER1', 'VRF')]
    st = edgesr.statuses(f, lrs)
    bad = [u for u in lrs[:edgesr.STATE_MAX] if (st.get(u) or {}).get('error')]
    if bad: notes.append('HA state could not be read for %d of %d gateways in this Edge cluster: %s. Active and Standby counts are not shown (—) for the Edges these gateways can run on.' % (len(bad), len(lrs), st[bad[0]]['error']))
    if len(lrs) > edgesr.STATE_MAX: notes.append('HA state was read for the first %d of %d gateways in this Edge cluster (limit per refresh). Active and Standby counts are not shown (—) for the Edges the others can run on.' % (edgesr.STATE_MAX, len(lrs)))
    try: alloc = edgesr.cached(f, 'ecal:' + ec['id'], TTL_NODE, lambda: f.nsx.get('/api/v1/edge-clusters/%s/allocation-status' % ec['id']))
    except Exception as e: alloc = {}; notes.append('Edge cluster allocation could not be read: %s' % edgesr.short(e, 120))
    try: fds = edgesr.cached(f, 'fds', TTL_FD, lambda: {z['id']: z.get('display_name') or z['id'] for z in (f.nsx.get('/api/v1/failure-domains') or {}).get('results') or []})
    except Exception as e: fds = {}; notes.append('Failure domains could not be read: %s' % edgesr.short(e, 120))
    for nd, v in nodes.items():
        if v.get('err') and not v.get('status'): notes.append('State of Edge %s could not be read: %s' % ((edgesr.edges_by_node(f).get(nd) or {}).get('name') or nd[:8], v['err']))
    px = getattr(f, 'px', '') or ''
    d = assemble(c, ec, nodes, st, alloc, fds, placement_inv(f), edgesr.edges_by_node(f), thresholds(px))
    overlay(f, d)
    d.update(notes=notes, t=time.time(), src='NSX Manager', stale_s=STALE_S, inst=px)      # inst: 화면이 구조도(Structure)를 열 때 이 NSX 를 함께 보낸다
    if not c['err']:
        with _LASTL: _LAST[lk] = (d['t'], d)
    return d


def overlay(f, d):
    """STATE-N1: 동기화 때 계산한 포트 · 업링크 상태(devices.link_state)를 배치도 Edge · SR 에 더한다. 트리와 같은 판정을 한 곳에서 가져온다"""
    try: d['link_t'] = __import__('devices').refresh_links(f, {e.get('name') for e in d.get('edges') or []}) or None
    except Exception: pass
    t = getattr(f, 'tree_', None) or {}; R = {'ok': 0, 'warn': 1, 'bad': 2}
    te = {e.get('name'): e for e in t.get('edges') or []}
    for e in d.get('edges') or []:
        x = te.get(e.get('name')) or {}
        if x.get('st') in ('warn', 'bad') and e.get('health') in R:
            if R[x['st']] > R[e['health']]: e['health'] = x['st']
            e['why'] = list(e.get('why') or []) + [x.get('why') or '']
        sr = {c.get('id'): c for c in x.get('children') or [] if c.get('kind') == 'sr'}
        for s in e.get('srs') or []:
            c = sr.get(s.get('obj')) or {}
            if c.get('st') in ('warn', 'bad'): s['st'], s['why'] = c['st'], c.get('why', '')


def routes(app, need, ctx):
    """server.py: ectopo.routes(a, need, ctx) — ctx: fab(), off(), J"""
    J, off = ctx['J'], ctx['off']

    @need('viewer')
    async def topo(r):
        f = ctx['fab'](); x = f.idx.get(r.match_info['id'])
        if not x or x.get('kind') != 'edge': raise ValueError('Object not found. Sync the inventory')
        return J(await off(build, f.of(x), x))

    app.router.add_get('/api/ectopo/{id}', topo)
