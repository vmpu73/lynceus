"""논리 구조도 — Tier-0 · Tier-1 · 세그먼트를 열면 위(상위 연결) · 가운데(이 개체 · Edge 배치) · 아래(하위 연결)로 보여 줄 자료.

모두 읽기 전용이다(NSX Manager GET만, Edge · 호스트 접속 없음). 화면을 열 때만 읽는다.
  Tier-0   GET <path> · <path>/locale-services · …/interfaces(업링크) · …/bgp/neighbors · …/bgp/neighbors/status(이웃 상태 · 받은/보낸 경로 수)
  Tier-1   GET <path> · <path>/locale-services · …/interfaces(서비스 인터페이스)
  공통     edgesr.config(게이트웨이 · 서비스 · Manager 라우터 · Edge 클러스터, 60초) · edgesr.statuses(HA, 8초)
           Policy search Segment(60초) · /api/v1/logical-router-ports(TIER0 · TIER1 라우터 링크, 60초) · /api/v1/logical-ports(세그먼트 포트, 60초)
  세그먼트 위에 더해 /api/v1/fabric/vifs · /api/v1/fabric/virtual-machines(VM · vNIC · IP · 전원, 60초) · Transport Zone 하나
"""
import neterr      # 원문 예외 대신 고정 이유 · 같은 원인 묶기(QA VIS-03)
import ipaddress
import re
import time
import urllib.parse

import edgesr

TTL = 60
PORTS_EACH = 20      # 구조도의 아래 세그먼트가 이 수 이하면 세그먼트마다 포트를 따로 읽는다(logical-ports?logical_switch_id)
EP = re.compile(r'/edge-clusters/([^/]+)/edge-nodes/(\d+)$')


def _c(f, k, fn, ttl=TTL): return edgesr.cached(f, 'ls:' + k, ttl, fn)
def _all(f, p): return _c(f, 'A' + p, lambda: f.nsx.all(p))
def _get(f, p): return _c(f, 'G' + p, lambda: f.nsx.get(p))


def segs(f): return _all(f, '/policy/api/v1/search/query?query=resource_type:Segment')


def sub_txt(s):
    """Policy 세그먼트 subnets → [('10.0.2.1/24', '10.0.2.0/24')]"""
    return [(z.get('gateway_address') or '', z.get('network') or '') for z in s.get('subnets') or []]


def ifip(i): return ', '.join('%s/%s' % (a, z.get('prefix_len')) for z in i.get('subnets') or [] for a in z.get('ip_addresses') or [])


def edge_names(f, c, ecpath):
    """edge_path(…/edge-clusters/<id>/edge-nodes/<n>) → Edge 이름 · 개체 ID"""
    en = edgesr.edges_by_node(f); out = {}
    for ec in c['ecs']:
        for m in ec.get('members') or []:
            out['%s/%s' % (ec.get('id'), m.get('member_index'))] = {'name': (en.get(m.get('transport_node_id')) or {}).get('name') or m.get('display_name'), 'id': (en.get(m.get('transport_node_id')) or {}).get('id'), 'node': m.get('transport_node_id')}
    def nm(p):
        m = EP.search(str(p or '')); return out.get('%s/%s' % m.groups()) if m else None
    return nm


_IX = {}      # id(idx) → (판 표식, 색인): SR (노드, SR uuid) → 개체 ID · VM 이름 → 개체 ID. 인벤토리 판마다 한 번


def inv_ix(f):
    """인벤토리 색인 {'sr': {(노드, SR uuid): 개체 ID}, 'vm': {VM 이름: 개체 ID(먼저 나온 것)}}. 예전에는 열 때마다 개체 전체를 훑었다"""
    I = getattr(f, 'idx', None) or {}; T = getattr(f, 'tree_', None)
    k = (len(I), T.get('t') if isinstance(T, dict) else None, id(T)); h = _IX.get(id(I))
    if h and h[0] == k: return h[1]
    sr, vm = {}, {}
    for x in list(I.values()):
        kd = x.get('kind')
        if kd == 'sr' and x.get('sr'): sr[(x['id'].split(':')[-2] if x['id'].count(':') >= 2 else '', x['sr'])] = x['id']
        elif kd == 'vm' and x.get('name') is not None: vm.setdefault(x['name'], x['id'])
    if len(_IX) > 16: _IX.clear()
    _IX[id(I)] = (k, {'sr': sr, 'vm': vm}); return _IX[id(I)][1]


def placement(f, c, lr, st=None, en=None):
    """HA 배치 [{'edge','state','obj','id'}]. SR 개체 ID는 인벤토리(노드 · SR uuid). st · en 을 주면 다시 읽지 않는다"""
    if not lr: return []
    en = edgesr.edges_by_node(f) if en is None else en; st = (edgesr.statuses(f, [lr]).get(lr) or {}) if st is None else st; o = []
    kids = inv_ix(f)['sr']
    for p in st.get('per_node_status') or []:
        nd = p.get('transport_node_id'); e = en.get(nd) or {}
        o.append({'edge': e.get('name') or nd[:8], 'id': e.get('id'), 'state': edgesr.st_norm(p.get('high_availability_status')), 'obj': kids.get((nd, p.get('service_router_id')))})
    es = {e.get('name'): e for e in ((getattr(f, 'tree_', None) or {}).get('edges') or [])}      # STATE-N1: 동기화 때 계산한 Edge 상태(아래 포트 · 업링크 문제)
    for z in o:
        e = es.get(z['edge']) or {}
        if e.get('st') in ('bad', 'warn'): z['est'], z['ewhy'] = e['st'], e.get('why', '')
    return sorted(o, key=lambda z: (z['state'] != 'Active', z['edge']))


def gw_brief(c, g, u):
    return {'name': g.get('name'), 'path': g.get('path'), 'type': g.get('type'), 'svc': __import__('ectopo').svc_keys(g.get('svc')), 'lr': u}


def ports_by_ls(f):
    """logical_switch_id → [포트]. 한 번에 읽어 60초 둔다"""
    def go():
        o = {}
        for p in f.nsx.all('/api/v1/logical-ports'): o.setdefault(p.get('logical_switch_id'), []).append(p)
        return o
    return _c(f, 'ports', go)


def vm_count(ps):
    return sum(1 for p in ps if (p.get('attachment') or {}).get('attachment_type') == 'VIF')


def links(f):
    """T1 MP 라우터 ID → (T0 쪽 IP, T1 쪽 IP) 라우터 링크(100.64.x)"""
    def go():
        t0 = {p['id']: p for p in f.nsx.all('/api/v1/logical-router-ports?resource_type=LogicalRouterLinkPortOnTIER0')}; o = {}
        ip4 = lambda p: next((a for z in p.get('subnets') or [] for a in z.get('ip_addresses') or [] if '.' in a), '')
        for p in f.nsx.all('/api/v1/logical-router-ports?resource_type=LogicalRouterLinkPortOnTIER1'):
            l = p.get('linked_logical_router_port_id'); l = l.get('target_id') if isinstance(l, dict) else l; q = t0.get(l) or {}
            o[p.get('logical_router_id')] = {'t0': ip4(q), 't1': ip4(p), 't0lr': q.get('logical_router_id')}
        return o
    return _c(f, 'links', go)


def seg_brief(s, ps):
    st = sub_txt(s)
    return {'name': s.get('display_name'), 'path': s.get('path'), 'kind': 'VLAN' if s.get('vlan_ids') and not s.get('connectivity_path') else 'Overlay', 'vlan': ','.join(map(str, s.get('vlan_ids') or [])),
            'gw_ip': ', '.join(a for a, _ in st if a), 'cidr': ', '.join(b for _, b in st if b), 'vms': vm_count(ps.get(s.get('unique_id')) or []), 'dhcp': bool(s.get('dhcp_config_path')), 'bridge': bool(s.get('bridge_profiles'))}


def gateway(f, path):
    c = edgesr.config(f); notes = list(c['err'])
    g0 = _get(f, '/policy/api/v1' + path); u = g0.get('unique_id') or g0.get('realization_id') or ''
    g = c['gws'].get(u) or {}; t0 = '/tier-0s/' in path; lr = c['lrs'].get(u) or {}
    ls = _all(f, '/policy/api/v1%s/locale-services' % path)
    nm = edge_names(f, c, ''); ecn = ''
    for l in ls:
        m = re.search(r'/edge-clusters/([^/]+)$', str(l.get('edge_cluster_path') or ''))
        if m: ecn = next((e.get('display_name') for e in c['ecs'] if e.get('id') == m.group(1)), m.group(1)[:8])
    ifs = []
    for l in ls:
        try: ifs += _all(f, '/policy/api/v1%s/locale-services/%s/interfaces' % (path, l['id']))
        except Exception as e: notes.append('Interfaces could not be read: %s' % neterr.short(e, 120))
    S = segs(f); byp = seg_index(f); down = [s for s in S if s.get('connectivity_path') == path]
    try:      # 아래 세그먼트가 적으면 그 세그먼트의 포트만(세그먼트마다 한 번), 많으면 전체 포트 한 번(60초 보관)
        if len(down) <= PORTS_EACH: ps = {s.get('unique_id'): seg_ports(f, s) for s in down}
        else: ps = ports_by_ls(f)
    except Exception as e: ps = {}; notes.append('Segment ports could not be read: %s' % neterr.short(e, 120))
    hm = edgesr.ha_mode(g0.get('ha_mode') or lr.get('high_availability_mode')); en = edgesr.edges_by_node(f)
    d = {'lstruct': 1, 'kind': 't0' if t0 else 't1', 'name': g0.get('display_name') or g.get('name'), 'path': path, 'type': g.get('type') or ('Tier-0' if t0 else 'Tier-1'), 'ha_mode': hm,
         'failover': edgesr.fo_mode(g0.get('failover_mode')) if hm != 'Active-Active' else '', 'ecl': ecn, 'svc': __import__('ectopo').svc_keys(g.get('svc')), 'svc_text': g.get('svc') or [],
         'place': placement(f, c, u, en=en), 'lr': u, 'notes': notes, 't': time.time(), 'inst': getattr(f, 'px', '') or ''}
    d['ecmp'] = hm == 'Active-Active' and sum(p['state'] == 'Active' for p in d['place']) > 1
    down_segs = [seg_brief(s, ps) for s in down]
    d['segs'] = sorted(down_segs, key=lambda z: z['name'].lower())
    if t0:
        up = []
        for i in ifs:
            e = nm(i.get('edge_path')) or {}; s = byp.get(i.get('segment_path')) or {}
            up.append({'name': i.get('display_name'), 'type': i.get('type') or '', 'edge': e.get('name') or '', 'edge_id': e.get('id'), 'ip': ifip(i), 'seg': s.get('display_name') or str(i.get('segment_path') or '').rsplit('/', 1)[-1], 'seg_path': i.get('segment_path'), 'vlan': ','.join(map(str, s.get('vlan_ids') or []))})
        try: d['link_t'] = __import__('devices').refresh_links(f, {z['edge'] for z in up if z.get('edge')}) or None      # 새로 고침마다 포트 link 를 다시 읽는다(복구도 반영)
        except Exception as e: notes.append('Edge port link state could not be read again: %s' % str(e)[:120])
        lk = {(e.get('name'), l.get('name')): l for e in ((getattr(f, 'tree_', None) or {}).get('edges') or []) for c in e.get('children') or [] if c.get('kind') == 'sr'
              for l in c.get('children') or [] if l.get('kind') == 'lif' and l.get('st')}      # STATE-N1: 동기화 때 계산한 업링크 상태(포트 link)
        for z in up:
            l = lk.get((z['edge'], z['name']))
            if l: z['st'], z['why'], z['pport'] = l['st'], l.get('why', ''), l.get('pport') or []
        d['uplinks'] = sorted(up, key=lambda z: (z['edge'], z['name']))
        es = {e.get('name'): e for e in ((getattr(f, 'tree_', None) or {}).get('edges') or [])}
        for z in d.get('place') or []:
            e = es.get(z['edge']) or {}; z.pop('est', None); z.pop('ewhy', None)
            if e.get('st') in ('bad', 'warn'): z['est'], z['ewhy'] = e['st'], e.get('why', '')
        peers = {}
        for l in ls:
            b = '/policy/api/v1%s/locale-services/%s/bgp/neighbors' % (path, l['id'])
            try:
                for n in _all(f, b): peers[n.get('neighbor_address')] = {'ip': n.get('neighbor_address'), 'as': str(n.get('remote_as_num') or ''), 'name': n.get('display_name') if not re.match(r'^[0-9a-f-]{36}$', str(n.get('display_name'))) else '', 'enabled': n.get('enabled', True), 'bfd': bool((n.get('bfd') or {}).get('enabled')), 'state': []}
            except Exception as e: notes.append('BGP neighbors could not be read: %s' % neterr.short(e, 120))
            try:
                for z in (edgesr.cached(f, 'ls:bgpst:' + b, 15, lambda: f.nsx.get(b + '/status')) or {}).get('results') or []:
                    p = peers.setdefault(z.get('neighbor_address'), {'ip': z.get('neighbor_address'), 'as': str(z.get('remote_as_number') or ''), 'name': '', 'enabled': True, 'bfd': False, 'state': []})
                    e = nm(z.get('edge_path')) or {}
                    p['state'].append({'edge': e.get('name') or '', 'src': z.get('source_address') or '', 'state': str(z.get('connection_state') or '').title(), 'in': z.get('total_in_prefix_count'), 'out': z.get('total_out_prefix_count'), 'up_s': z.get('time_since_established'), 'rid': z.get('neighbor_router_id') or ''})
            except Exception as e: notes.append('BGP neighbor status could not be read: %s' % neterr.short(e, 120))
        d['peers'] = sorted(peers.values(), key=lambda z: z['ip'] or '')
        for p in d['peers']: p['state'].sort(key=lambda z: z['edge'])
        rd = []
        for l in ls:
            for r in ((l.get('route_redistribution_config') or {}).get('redistribution_rules') or []): rd += [t for t in r.get('route_redistribution_types') or [] if t not in rd]
        d['redist'] = rd
        try: lk = links(f)
        except Exception as e: lk = {}; notes.append('Router links could not be read: %s' % neterr.short(e, 120))
        kids = []; K = [(k, v) for k, v in c['gws'].items() if v.get('parent') == path]
        nseg = {}
        for s in S: nseg[s.get('connectivity_path')] = nseg.get(s.get('connectivity_path'), 0) + 1      # 세그먼트 수: 한 번 세어 둔다(예전 Tier-1 마다 세그먼트 전체)
        # HA 상태: 아래 게이트웨이 전부를 한 번에(8개씩 동시에, 화면 기한 안) — 예전에는 Tier-1 마다 하나씩 차례로 불렀다
        ST = edgesr.statuses_all(f, [k for k, _ in K if (c['lrs'].get(k) or {}).get('edge_cluster_id')], edgesr.cur_ctl()) if K else {}
        for k, v in K:
            b = gw_brief(c, v, k); b['vrf'] = v.get('type') == 'VRF'; b['link'] = lk.get(k) or {}
            b['segs'] = nseg.get(v.get('path'), 0) if v.get('path') else 0
            b['dr_only'] = not (c['lrs'].get(k) or {}).get('edge_cluster_id'); z = ST.get(k) or {}
            st = z.get('per_node_status') or []
            b['active'] = sorted((en.get(p.get('transport_node_id')) or {}).get('name') or '' for p in st if str(p.get('high_availability_status')).upper() == 'ACTIVE')
            if not b['dr_only'] and not st and (z.get('unread') or z.get('error')): b['ha_unread'] = neterr.short(z.get('unread') or z.get('error'), 120)      # 읽지 못함: 'Active 없음'으로 단정하지 않는다
            kids.append(b)
        # 서비스 없는 Tier-1(DR만)은 edgesr.config 에 SR이 없어도 Policy 목록에 있다(config 의 gws 는 Policy search 전체라 포함됨)
        d['t1s'] = sorted([k for k in kids if not k['vrf']], key=lambda z: z['name'].lower()); d['vrfs'] = sorted([k for k in kids if k['vrf']], key=lambda z: z['name'].lower())
    else:
        p = g0.get('tier0_path') or ''
        up = next((gw_brief(c, v, k) for k, v in c['gws'].items() if v.get('path') == p), None) if p else None
        try: lk = links(f).get(u) or {}
        except Exception as e: lk = {}; notes.append('Router links could not be read: %s' % str(e)[:120])
        d['up'] = dict(up, link=lk) if up else None
        d['adv'] = list(g0.get('route_advertisement_types') or [])
        d['svcif'] = [{'name': i.get('display_name'), 'ip': ifip(i), 'seg': (byp.get(i.get('segment_path')) or {}).get('display_name') or str(i.get('segment_path') or '').rsplit('/', 1)[-1], 'seg_path': i.get('segment_path')} for i in ifs]
        d['dhcp'] = bool(g0.get('dhcp_config_paths')); d['dr_only'] = not ls or not any(l.get('edge_cluster_path') for l in ls)
        d['pool'] = g0.get('pool_allocation') or ''
    try: adv_mark(f, c, d, S)
    except Exception as e: notes.append('Route advertisement could not be read: %s' % str(e)[:120])
    try: seg_peers(f, c, path, (d.get('svcif') or []) + (d.get('segs') or []), byp)
    except Exception as e: notes.append('Gateways on the same segment could not be read: %s' % str(e)[:120])
    return d


SRCH = '/policy/api/v1/search/query?query='
CHUNK = 40      # Policy search 한 번에 묶는 ID 수(필드:(a OR b …), NSX 4.2.3 시험 환경에서 30개 묶음 확인 — URL 이 너무 길어지지 않게)


ADV_TTL = 15      # 광고 경로 · 라우팅 표를 다시 읽는 간격(초). 구성도를 열거나 새로 고칠 때만 읽는다
EPP = '/infra/sites/default/enforcement-points/default'


def adv_state(f, t0):
    """ADV-N1: Tier-0 이 실제로 가진 경로와 BGP 이웃마다 광고한 경로(NSX Policy API, 읽기 전용).
    {'rt': {네트워크}, 'adv': {이웃 주소: {네트워크}}, 'nb': [이웃 주소], 'err': '', 't': 시각}"""
    def go():
        o = {'rt': set(), 'adv': {}, 'nb': [], 'err': '', 't': time.time()}
        try:
            for z in (f.nsx.get('/policy/api/v1%s/routing-table?enforcement_point_path=%s' % (t0, EPP)) or {}).get('results') or []:
                o['rt'] |= {r.get('network') for r in z.get('route_entries') or [] if r.get('network')}
        except Exception as e: o['err'] = 'Routing table: ' + neterr.short(e, 100)
        try: L = _all(f, '/policy/api/v1%s/locale-services' % t0)
        except Exception as e: o['err'] = 'Locale services: ' + neterr.short(e, 100); L = []
        for l in L:
            try: N = _all(f, '/policy/api/v1%s/locale-services/%s/bgp/neighbors' % (t0, l['id']))
            except Exception: N = []
            # 세션 상태(이웃 × Edge): ESTABLISHED 가 하나도 없는 이웃 = 세션 끊김. 분모는 그 이웃을 맡는 Edge 행만:
            # 이웃에 source_addresses 가 있으면 그 주소에서 맺는 행만, 없으면 출발 주소(source_address)가 있는 행만(그 이웃에 닿는 인터페이스가 없는 Edge 는 빼서 오탐을 막는다, QA c523851-1)
            src = {n.get('neighbor_address'): set(n.get('source_addresses') or []) for n in N}
            try:
                for z in f.nsx.all('/policy/api/v1%s/locale-services/%s/bgp/neighbors/status?enforcement_point_path=%s' % (t0, l['id'], EPP)) or []:      # 페이지 끝까지, 60초 보관 없이(세션 상태는 ADV_TTL 로만)
                    ip, sa = z.get('neighbor_address'), z.get('source_address')
                    if src.get(ip) and sa not in src[ip]: continue
                    if not src.get(ip) and not sa: continue
                    q = o.setdefault('sess', {}).setdefault(ip, [0, 0]); q[1] += 1; q[0] += z.get('connection_state') == 'ESTABLISHED'
            except Exception as e: o['sess_err'] = neterr.short(e, 100)      # 세션을 읽지 못함: 판정은 광고 경로로만, 화면에 '세션 상태를 읽지 못함' 표시(QA c523851-4)
            for n in N:
                ip = n.get('neighbor_address'); o['nb'].append(ip); got = set()
                try:
                    for z in (f.nsx.get('/policy/api/v1%s/locale-services/%s/bgp/neighbors/%s/advertised-routes' % (t0, l['id'], n['id'])) or {}).get('results') or []:
                        for e in z.get('edge_node_routes') or []: got |= {r.get('network') for r in e.get('routes') or [] if r.get('network')}
                    o['adv'][ip] = got
                except Exception as e: o['err'] = 'Advertised routes to %s: %s' % (ip, neterr.short(e, 100))
        return o
    return edgesr.cached(f, 'adv:' + t0, ADV_TTL, go)


def _net(x):
    try: return ipaddress.ip_network(str(x).strip(), strict=False)
    except Exception: return None


def _covered(n, S):
    """n 이 S 의 어떤 네트워크와 같거나 그 안에 있으면(요약 경로 포함) True"""
    for z in S:
        m = _net(z)
        if m is not None and n.version == m.version and n.subnet_of(m): return True
    return False


def adv_one(A, prefixes, t1_adv=None):
    """세그먼트 서브넷 목록 하나의 광고 판정: ok(모든 이웃에 광고) · warn(일부 이웃 · 일부 서브넷) · bad(아무 이웃에도 안 됨) · off(Tier-1 광고 꺼짐) · unk(읽지 못함)"""
    N = [n for n in (_net(p) for p in prefixes) if n is not None]
    if not N: return None
    if t1_adv is not None and 'TIER1_CONNECTED' not in t1_adv:
        return {'st': 'off', 'why': 'Not advertised: Tier-1 route advertisement does not include connected segments', 'n': len(N), 'miss': [str(n) for n in N]}
    if not A or (A.get('err') and not A.get('adv')): return {'st': 'unk', 'why': 'Advertised routes could not be read' + (': ' + A['err'] if A and A.get('err') else ''), 'n': len(N)}
    t0 = [n for n in N if _covered(n, A['rt'])]
    per = {ip: [n for n in N if _covered(n, S)] for ip, S in A['adv'].items()}
    nb = len(per); full = [ip for ip, L in per.items() if len(L) == len(N)]
    miss = sorted({str(n) for n in N for ip, L in per.items() if n not in L})
    o = {'n': len(N), 't0': len(t0), 'nb': nb, 'full': len(full), 'miss': miss[:8], 'to': sorted(full)}
    if not nb: o.update(st='unk' if not t0 else 'ok', why='No BGP neighbor on this Tier-0' if t0 else 'Not in the Tier-0 routing table')
    elif len(full) == nb: o.update(st='ok', why='Advertised to every BGP neighbor (%d)' % nb)
    elif not any(per.values()): o.update(st='bad', why='Not advertised to any BGP neighbor' + ('' if t0 else ' (not in the Tier-0 routing table)'))
    else: o.update(st='warn', why='Advertised to %d of %d BGP neighbors; missing %s' % (len(full), nb, ', '.join(miss[:3])))
    S = A.get('sess') or {}
    dn = [ip for ip in per if ip in S and not S[ip][0]]; pt = [ip for ip in per if ip in S and 0 < S[ip][0] < S[ip][1]]
    if dn and o.get('st') in ('warn', 'bad'): o['why'] += ' · BGP session not Established: ' + ', '.join(dn[:3])
    elif dn and o.get('st') == 'ok': o.update(st='warn', why=o['why'] + ' · BGP session not Established: ' + ', '.join(dn[:3]))      # 광고 목록은 있어도 세션이 모두 끊긴 이웃 = 초록 아님(QA c523851-3)
    elif pt and o.get('st') == 'ok': o.update(st='warn', why=o['why'] + ' · BGP session down on some Edges for: ' + ', '.join(pt[:3]))
    if A.get('sess_err'): o['sess_unk'] = A['sess_err']; o['why'] += ' · BGP session state could not be read'
    if S: o['sess'] = {ip: S[ip] for ip in per if ip in S}
    return o


def adv_mark(f, c, d, S):
    """구성도의 세그먼트 · Tier-1 에 '주소가 실제로 위(BGP)로 광고되는가' 를 단다. Tier-0 구성도: 바로 붙은 세그먼트와 아래 Tier-1 마다(그 Tier-1 의 세그먼트 서브넷).
    Tier-1 구성도: 아래 세그먼트 · 서비스 인터페이스 서브넷마다(위 Tier-0 기준)"""
    if d.get('kind') == 't0': t0 = d.get('path')
    elif d.get('kind') == 't1' and d.get('up'): t0 = d['up'].get('path')
    else: return
    if not t0: return
    A = adv_state(f, t0); d['adv_t'] = A.get('t'); d['adv_nb'] = A.get('nb') or []
    sub = lambda s: [b or a for a, b in sub_txt(s)]
    byp = {z.get('path'): z for z in S}
    if d['kind'] == 't0':
        for z in d.get('segs') or []: z['advst'] = adv_one(A, sub(byp.get(z.get('path')) or {}))
        gp = {v.get('path'): v for v in c['gws'].values()}
        for k in d.get('t1s') or []:
            P = [p for z in S if z.get('connectivity_path') == k.get('path') for p in sub(z)]
            ta = (gp.get(k.get('path')) or {}).get('adv')      # 검색 결과에 있는 값(Tier-1 마다 따로 묻지 않음 — Tier-1 수천)
            k['advst'] = adv_one(A, P, ta)
    else:
        ta = d.get('adv') or []
        for z in d.get('segs') or []: z['advst'] = adv_one(A, sub(byp.get(z.get('path')) or {}), ta)
        for z in d.get('svcif') or []: z['advst'] = adv_one(A, [str(_net(x.split(',')[0]) or '') for x in [z.get('ip') or ''] if x], ta)


PEER_SEGS = 40      # 한 번 열 때 같은 세그먼트의 다른 게이트웨이를 찾는 세그먼트 수 상한(엔터프라이즈: 세그먼트 수천)


def seg_peers(f, c, me, items, byp):
    """STRUCT-SI: 이 게이트웨이의 서비스 인터페이스 세그먼트 · 아래 세그먼트에 함께 붙은 다른 게이트웨이(예: VPC T1 ↔ TGW T1, VPC T1 ↔ LB T1 one-arm).
    세그먼트의 연결 게이트웨이(connectivity_path = Downlink)와 그 세그먼트의 Tier-0 · Tier-1 인터페이스(Service interface)를 찾는다. 각 항목에 peers 를 단다"""
    gp = {v.get('path'): v for v in c['gws'].values()}
    ix = {}      # 세그먼트 경로 → 게이트웨이 인터페이스. 종류마다 검색 한 번(60초 보관), 세그먼트마다 묻지 않는다(세그먼트 수천)
    for rt in ('Tier1Interface', 'Tier0Interface'):
        try:
            for i in _all(f, SRCH + urllib.parse.quote('resource_type:%s' % rt)):
                if i.get('segment_path'): ix.setdefault(i['segment_path'], []).append(i)
        except Exception: pass
    for z in items[:PEER_SEGS]:
        sp = z.get('seg_path') or z.get('path')
        if not sp: continue
        seen, out = {me}, []
        def add(g, how, ip=''):
            if not g or g in seen: return
            seen.add(g); v = gp.get(g) or {}
            out.append({'name': v.get('name') or g.rsplit('/', 1)[-1], 'path': g, 'type': v.get('type') or ('Tier-0' if '/tier-0s/' in g else 'Tier-1'), 'svc': svc_keys_(v), 'how': how, 'ip': ip})
        add((byp.get(sp) or {}).get('connectivity_path'), 'Downlink')
        for i in ix.get(sp) or []:
            add(str(i.get('parent_path') or i.get('path') or '').split('/locale-services/')[0], 'Service interface', ifip(i))
        if out: z['peers'] = out


def svc_keys_(v):
    try: return __import__('ectopo').svc_keys(v.get('svc'))
    except Exception: return []


def seg_index(f):
    """Policy 경로 → 세그먼트(목록과 같은 60초 보관)"""
    S = segs(f); return _c(f, 'segp:%d' % id(S), lambda: {z.get('path'): z for z in S})


def seg_ports(f, s):
    """이 세그먼트의 포트만: GET /api/v1/logical-ports?logical_switch_id=<id>(NSX 4.2.3 시험 환경 확인). 예전에는 모든 세그먼트의 포트를 읽었다"""
    u = s.get('unique_id') or s.get('realization_id')
    if not u: return ports_by_ls(f).get(u) or []
    return _all(f, '/api/v1/logical-ports?logical_switch_id=' + urllib.parse.quote(u))


def _search_in(f, rt, field, ids):
    """Policy search: resource_type:<rt> AND <field>:(a OR b …) 를 CHUNK 개씩. 같은 값만 남긴다(검색은 낱말로 맞출 수 있다)"""
    out, ids = [], sorted({i for i in ids if i})
    for k in range(0, len(ids), CHUNK):
        part = ids[k:k + CHUNK]; q = 'resource_type:%s AND %s:(%s)' % (rt, field, ' OR '.join(part)); want = set(part)
        out += [x for x in _all(f, SRCH + urllib.parse.quote(q)) if x.get(field) in want]
    return out


def seg_vms(f, att):
    """VIF(포트 attachment id) → vNIC, VM: 이 세그먼트의 것만 Policy search 로(VirtualNetworkInterface · VirtualMachine, NSX 4.2.3 시험 환경에서 fabric/vifs · virtual-machines 와 같은 값 확인).
    검색이 되지 않으면(옛 버전 · 권한) 예전처럼 전체 목록(60초 보관)"""
    try:
        vif = {v.get('lport_attachment_id'): v for v in _search_in(f, 'VirtualNetworkInterface', 'lport_attachment_id', att)}
        vmm = {v.get('external_id'): v for v in _search_in(f, 'VirtualMachine', 'external_id', [v.get('owner_vm_id') for v in vif.values()])}
        return vif, vmm
    except Exception:
        vif = {v.get('lport_attachment_id'): v for v in _all(f, '/api/v1/fabric/vifs') if v.get('lport_attachment_id')}
        vmm = {v.get('external_id'): v for v in _all(f, '/api/v1/fabric/virtual-machines')}
        return vif, vmm


def seg_svcif(f, c, path):
    """이 세그먼트에 붙은 Tier-1 서비스 인터페이스(one-arm LB 가 있는 Tier-1 만, 예전과 같은 대상): Policy search Tier1Interface AND segment_path:"<경로>"(NSX 4.2.3 시험 환경 확인).
    검색이 되지 않으면 예전처럼 LB 가 있는 Tier-1 마다 locale-services · interfaces"""
    lbgw = {v['path']: v for v in c['gws'].values() if '/tier-1s/' in str(v.get('path')) and any('Load balancer' in z for z in v.get('svc') or [])}
    if not lbgw: return []
    out = []
    try:
        for i in _all(f, SRCH + urllib.parse.quote('resource_type:Tier1Interface AND segment_path:"%s"' % path)):
            if i.get('segment_path') != path: continue
            v = lbgw.get(str(i.get('parent_path') or i.get('path') or '').split('/locale-services/')[0])
            if v: out.append({'type': 'Service interface', 'name': '%s · %s %s' % (v.get('name'), i.get('display_name'), ifip(i)), 'gw': v.get('path')})
        return out
    except Exception: out = []
    for v in lbgw.values():
        try: L = _all(f, '/policy/api/v1%s/locale-services' % v['path'])
        except Exception: continue
        for l in L:
            try:
                for i in _all(f, '/policy/api/v1%s/locale-services/%s/interfaces' % (v['path'], l['id'])):
                    if i.get('segment_path') == path: out.append({'type': 'Service interface', 'name': '%s · %s %s' % (v.get('name'), i.get('display_name'), ifip(i)), 'gw': v.get('path')})
            except Exception: pass
    return out


def segment(f, path):
    c = edgesr.config(f); notes = list(c['err'])
    try: s = _get(f, '/policy/api/v1' + path)      # 이 세그먼트 하나(예전: 세그먼트 전체 검색에서 찾기)
    except Exception:
        s = seg_index(f).get(path)
        if not s: raise
    try: ps = seg_ports(f, s)
    except Exception as e: ps = []; notes.append('Segment ports could not be read: %s' % neterr.short(e, 120))
    gw = next((gw_brief(c, v, k) for k, v in c['gws'].items() if v.get('path') == s.get('connectivity_path')), None) if s.get('connectivity_path') else None
    if gw: gw['place'] = placement(f, c, gw['lr'])
    tz = {}
    if s.get('transport_zone_path'):
        try: z = _get(f, '/policy/api/v1' + s['transport_zone_path']); tz = {'name': z.get('display_name'), 'type': 'VLAN' if 'VLAN' in str(z.get('tz_type')) else 'Overlay' if z.get('tz_type') else ''}
        except Exception as e: notes.append('Transport zone could not be read: %s' % neterr.short(e, 120))
    vms, svc = {}, []
    att = [(p.get('attachment') or {}).get('id') for p in ps if (p.get('attachment') or {}).get('attachment_type') == 'VIF']
    try: vif, vmm = seg_vms(f, att) if att else ({}, {})
    except Exception as e: vif, vmm = {}, {}; notes.append('VMs could not be read: %s' % neterr.short(e, 120))
    idx = getattr(f, 'idx', None) or {}; px = getattr(f, 'px', '') or ''; vmix = inv_ix(f)['vm']
    for p in ps:
        a = p.get('attachment') or {}; t = a.get('attachment_type')
        if t == 'VIF':
            v = vif.get(a.get('id')) or {}; m = vmm.get(v.get('owner_vm_id')) or {}
            nmv = m.get('display_name') or re.sub(r'\.vmx@.*$', '', p.get('display_name') or '')
            hn = ((m.get('source') or {}).get('target_display_name')) or ''; hid = m.get('host_id') or v.get('host_id') or ''
            ho = idx.get(px + 'host:' + hid); vo = next((y['id'] for y in (ho or {}).get('children') or [] if y.get('kind') == 'vm' and y.get('name') == nmv), None) if ho else None
            if not vo: vo = vmix.get(nmv)
            vms.setdefault(hn or 'Host not known', {'host': hn or '', 'host_obj': (ho or {}).get('id'), 'vms': []})['vms'].append({'name': nmv, 'ip': [i for z in v.get('ip_address_info') or [] for i in z.get('ip_addresses') or [] if ':' not in i][:4], 'mac': v.get('mac_address') or '', 'nic': v.get('device_name') or '',
                'on': {'VM_RUNNING': True, 'VM_STOPPED': False}.get(m.get('power_state')), 'state': str(p.get('admin_state') or '').title(), 'obj': vo})
        elif t: svc.append({'type': {'LOGICALROUTER': 'Gateway port', 'DHCP_SERVICE': 'DHCP', 'L2BRIDGEENDPOINT': 'L2 bridge', 'METADATA_PROXY': 'Metadata proxy'}.get(t, t.replace('_', ' ').title()), 'name': p.get('display_name') or ''})
    # Tier-1 서비스 인터페이스(one-arm LB)가 이 세그먼트에 붙어 있으면
    svc += seg_svcif(f, c, path)
    br = [{'profile': str(b.get('bridge_profile_path') or '').rsplit('/', 1)[-1], 'vlan': ','.join(map(str, b.get('vlan_ids') or []))} for b in s.get('bridge_profiles') or []]
    groups = sorted(vms.values(), key=lambda z: z['host'] or '~')
    for gr in groups: gr['vms'].sort(key=lambda z: z['name'].lower())
    st = sub_txt(s)
    return {'lstruct': 1, 'kind': 'seg', 'name': s.get('display_name'), 'path': path, 'seg_type': s.get('type') or '', 'net': 'VLAN' if s.get('vlan_ids') and not s.get('connectivity_path') else 'Overlay',
            'vlan': ','.join(map(str, s.get('vlan_ids') or [])), 'gw_ip': ', '.join(a for a, _ in st if a), 'cidr': ', '.join(b for _, b in st if b), 'tz': tz, 'gw': gw, 'hosts': groups, 'n_vms': sum(len(z['vms']) for z in groups),
            'svc': svc, 'bridges': br, 'dhcp': bool(s.get('dhcp_config_path')), 'notes': notes, 't': time.time(), 'inst': px}


def of_obj(f, x):
    """개체(SR · LIF)의 Policy 경로: SR 이름(SR-<게이트웨이>) · T0/T1 으로 Policy 게이트웨이를 찾는다"""
    c = edgesr.config(f); n = re.sub(r'^SR-', '', x.get('name') or x.get('router') or '')
    rt = 'tier-0s' if x.get('rtype') == 'T0' else 'tier-1s' if x.get('rtype') == 'T1' else ''
    L = [v['path'] for v in c['gws'].values() if v.get('name') == n and v.get('path') and (not rt or '/%s/' % rt in v['path'])]
    return L[0] if len(L) == 1 else ''


def of_path(F, path):
    """inst 없이 경로만 온 요청: 동기화한 구성에서 그 Policy 경로를 가진 인스턴스. 둘 이상이거나 없으면 첫 NSX(예전과 같음)"""
    fabs = getattr(F, 'fabs', None)
    if not fabs: return F
    if len(fabs) == 1: return fabs[0]
    hit = []
    for g in fabs:
        try: t = g.topo()
        except Exception: continue
        if path in t.names: hit.append(g)
    return hit[0] if len(hit) == 1 else fabs[0]


def build(f, path='', x=None):
    """구조도. 기한 GW_DEADLINE 초(QA UX7-N3: NSX 무응답 때 300초 뒤 ReadTimeout 원문이던 것) — 넘으면 고정 문장 · 할 일"""
    d, why = edgesr.bounded(_build, edgesr.GW_DEADLINE, f, path, x)
    if why: raise RuntimeError('NSX Manager did not answer within %d s, so this structure could not be read. %s' % (edgesr.GW_DEADLINE, edgesr.NSX_ACT))
    return d


# Policy 경로 검사(QA B-6): 경로 전체를 정규식으로 일치시키고, 부분 문자열('/segments/' in path)로 종류를 정하지 않는다.
# ID 글자는 NSX 화면이 만드는 ID(표시 이름 · 공백 포함)를 받되 '/', '?', '%', '#', 따옴표, 역슬래시, 제어 문자는 받지 않고 '.', '..' 조각도 거부한다.
_PID = r'[A-Za-z0-9_.:@~()+, -]{1,200}'
PPATH = re.compile(r'(?:/infra|/orgs/[A-Za-z0-9_.-]{1,100}/projects/[A-Za-z0-9_.-]{1,100}/infra)/(tier-0s|tier-1s|segments)/(' + _PID + r')')
_PBAD = ('..', '?', '%', '#', '"', "'", '\\', '//')


def policy_kind(path):
    """세그먼트 · Tier-0 · Tier-1 Policy 경로면 'seg' · 't0' · 't1', 아니면 ValueError. 장비로 보내는 경로는 모두 이 검사를 거친다"""
    p = path if isinstance(path, str) else ''
    m = PPATH.fullmatch(p)
    if not m or any(z in p for z in _PBAD) or m.group(2).strip(' ') in ('', '.') or p != p.strip(): raise ValueError('Not a segment or gateway path')
    return {'tier-0s': 't0', 'tier-1s': 't1', 'segments': 'seg'}[m.group(1)]


def _build(f, path='', x=None):
    try: return _build_(f, path, x)
    except (ValueError, KeyError): raise
    except Exception as e: raise RuntimeError('NSX Manager could not be read (%s). %s' % (neterr.short(e), edgesr.NSX_ACT)) from e      # 원문 예외(ReadTimeout 등) 대신 고정 문장


def _build_(f, path='', x=None):
    if x is not None:
        path = of_obj(f, x)
        if not path: raise ValueError('The gateway of this object was not found in NSX Policy')
    d = segment(f, path) if policy_kind(path) == 'seg' else gateway(f, path)
    d['notes'] = neterr.group(d.get('notes'))      # 같은 원인으로 생긴 여러 줄을 한 줄로(QA VIS-03)
    return d


def routes(app, need, ctx):
    J, off = ctx['J'], ctx['off']

    @need('viewer')
    async def one(r):
        F = ctx['fab'](); q = r.query
        if q.get('obj'):
            x = F.idx.get(q['obj'])
            if not x: raise ValueError('Object not found. Sync the inventory')
            return J(await off(build, F.of(x), '', x))
        # 여러 NSX: 화면이 인스턴스 표시(inst, 첫 NSX 는 빈 값)를 함께 보낸다. 없으면(옛 화면 · 북마크) 그 경로를 가진 인스턴스가 하나일 때만 그 인스턴스, 아니면 첫 NSX
        if 'inst' in q:
            f = F.by_px(q['inst']) if hasattr(F, 'by_px') else F
            if f is None: raise ValueError('NSX instance not found. Sync the inventory')
        else: f = await off(of_path, F, q.get('path', ''))
        return J(await off(build, f, q.get('path', '')))

    app.router.add_get('/api/lstruct', one)
