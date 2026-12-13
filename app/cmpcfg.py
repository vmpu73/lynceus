"""State Compare: NSX Policy configuration snapshot and cause linking.

A saved state used to hold only what the devices showed (forwarding table, BGP, LB state ...).
A change made by a person (a segment connected to a gateway, a static route added) then appeared
only as anonymous forwarding rows with interface UUID fragments. This module
  - read(): saves the NSX Policy configuration of the gateways on the selected Edges next to the
    device state (gateway, static routes, connected segments, NAT, gateway firewall rules, LB
    virtual servers and pools), with who and when from _last_modified_user · _last_modified_time.
  - cfg_diff(): what was created, changed and deleted between two snapshots.
  - annotate(): explains each forwarding and route row (connected subnet of segment X, static
    route, SR-DR internal link, loopback, transit link), links it to the configuration change that
    caused it and groups the rows; changes with no configuration change behind them are marked.
Only GET requests are sent. Nothing is changed on NSX.
"""
import ipaddress as ipa, re, time, math, datetime as dt, concurrent.futures as cf

# 비교할 필드(설정 개체 종류별). 나머지(_revision, status, unique_id …)는 바뀌어도 변경이 아니다
FIELDS = {
    'gateway': ('ha_mode', 'failover_mode', 'tier0_path', 'route_advertisement_types', 'disable_firewall', 'enable_standby_relocation'),
    'segment': ('subnets', 'connectivity_path', 'type', 'admin_state', 'vlan_ids', 'transport_zone_path'),
    'static_route': ('network', 'next_hops', 'enabled_on_secondary'),
    'nat': ('action', 'source_network', 'destination_network', 'translated_network', 'translated_ports', 'service', 'enabled', 'firewall_match', 'rule_priority', 'scope', 'logging'),
    'gfw_rule': ('action', 'source_groups', 'destination_groups', 'services', 'scope', 'disabled', 'direction', 'sequence_number', 'logged'),
    'vs': ('ip_address', 'ports', 'pool_path', 'enabled', 'application_profile_path', 'lb_persistence_profile_path'),
    'pool': ('members', 'algorithm', 'active_monitor_paths', 'snat_translation', 'min_active_members'),
    # Tier-0 경로 광고(BGP): 재분배 규칙 · BGP 설정 · 이웃별 경로 필터
    'redist': ('bgp_enabled', 'rules'),
    'bgp': ('enabled', 'local_as_num', 'ecmp', 'route_aggregations'),
    'bgp_nbr': ('neighbor_address', 'remote_as_num', 'route_filtering'),
    # 호스트: 전송 노드의 호스트 스위치 · 업링크 프로필 · 전송 노드 프로필 · TEP · VM 네트워크 어댑터(VIF)
    'tn_sw': ('uplink_profile', 'uplinks', 'ip_assignment', 'transport_zones'),
    'uplink_prof': ('mtu', 'teaming', 'named_teamings', 'transport_vlan'),
    'tnp': ('uplink_profile', 'uplinks', 'ip_assignment', 'clusters'),
    'tep': ('ip', 'subnet_mask', 'mac'),
    'vif': ('vm', 'adapter', 'segment', 'mac', 'ip'),
}
TYPE_NAME = {'gateway': 'Gateway', 'segment': 'Segment', 'static_route': 'Static route', 'nat': 'NAT rule', 'gfw_rule': 'Gateway firewall rule', 'vs': 'Virtual server', 'pool': 'Pool',
             'redist': 'Route redistribution', 'bgp': 'BGP', 'bgp_nbr': 'BGP neighbor', 'tn_sw': 'Host switch', 'uplink_prof': 'Uplink profile', 'tnp': 'Transport node profile', 'tep': 'Host TEP', 'vif': 'VM network adapter'}
FIELD_NAME = {'subnets': 'Subnets', 'connectivity_path': 'Connected gateway', 'admin_state': 'Admin state', 'network': 'Network', 'next_hops': 'Next hops', 'action': 'Action',
              'enabled': 'Enabled', 'disabled': 'Disabled', 'members': 'Members', 'ip_address': 'IP address', 'ports': 'Ports', 'pool_path': 'Pool', 'ha_mode': 'HA mode',
              'failover_mode': 'Failover mode', 'tier0_path': 'Connected Tier-0', 'route_advertisement_types': 'Route advertisement', 'disable_firewall': 'Gateway firewall off',
              'source_network': 'Source', 'destination_network': 'Destination', 'translated_network': 'Translated', 'translated_ports': 'Translated ports', 'service': 'Service',
              'firewall_match': 'Firewall match', 'rule_priority': 'Priority', 'scope': 'Applied to', 'source_groups': 'Sources', 'destination_groups': 'Destinations',
              'services': 'Services', 'sequence_number': 'Sequence', 'algorithm': 'Algorithm', 'active_monitor_paths': 'Health monitor', 'snat_translation': 'SNAT',
              'vlan_ids': 'VLAN', 'type': 'Type', 'transport_zone_path': 'Transport zone', 'logging': 'Logging', 'logged': 'Logging', 'direction': 'Direction',
              'application_profile_path': 'Application profile', 'lb_persistence_profile_path': 'Persistence profile', 'min_active_members': 'Minimum active members',
              'enabled_on_secondary': 'Enabled on secondary', 'enable_standby_relocation': 'Standby relocation',
              'bgp_enabled': 'Redistribute to BGP', 'rules': 'Redistribution rules', 'local_as_num': 'Local AS', 'ecmp': 'ECMP', 'route_aggregations': 'Route aggregation',
              'neighbor_address': 'Neighbor', 'remote_as_num': 'Remote AS', 'route_filtering': 'Route filter', 'uplink_profile': 'Uplink profile', 'uplinks': 'Uplinks',
              'ip_assignment': 'TEP IP assignment', 'transport_zones': 'Transport zones', 'mtu': 'MTU', 'teaming': 'Teaming', 'named_teamings': 'Named teamings',
              'transport_vlan': 'Transport VLAN', 'clusters': 'Clusters', 'ip': 'IP address', 'subnet_mask': 'Subnet mask', 'mac': 'MAC', 'vm': 'VM', 'adapter': 'Adapter',
              'segment': 'Segment'}


def gw_of(obj):
    """'SR-Test-T1' → 'Test-T1' (Edge의 서비스 라우터 이름 = 'SR-' + 게이트웨이 이름)"""
    return re.sub(r'^(SR|DR)-', '', obj or '')


def _short(v):
    """설정 값을 화면에 보일 짧은 글로: 경로는 끝 이름, 목록은 쉼표, 딕셔너리는 주요 값"""
    if isinstance(v, str): return v.rsplit('/', 1)[-1] if v.startswith('/infra/') or v.startswith('/global-infra/') else v
    if isinstance(v, bool): return 'Yes' if v else 'No'
    if isinstance(v, list): return ', '.join(_short(x) for x in v) if v else '(none)'
    if isinstance(v, dict):
        for k in ('ip_address', 'gateway_address', 'network'):
            if k in v: return str(v[k]) + (':%s' % v['port'] if v.get('port') else '') + (' (%s)' % v['admin_state'] if v.get('admin_state') not in (None, 'ENABLED') else '')
        return ', '.join('%s=%s' % (k, _short(x)) for k, x in sorted(v.items()))
    return '' if v is None else str(v)


def _norm(t, x):
    v = {k: x.get(k) for k in FIELDS[t] if k in x}
    if t == 'static_route': v['next_hops'] = [{'ip_address': h.get('ip_address'), 'admin_distance': h.get('admin_distance', 1)} for h in x.get('next_hops') or []]
    if t == 'segment': v['subnets'] = [{'gateway_address': s.get('gateway_address'), 'network': s.get('network')} for s in x.get('subnets') or []]
    if t == 'pool': v['members'] = sorted(({'ip_address': m.get('ip_address'), 'port': m.get('port'), 'admin_state': m.get('admin_state')} for m in x.get('members') or []), key=lambda m: (str(m['ip_address']), str(m['port'])))
    return v


def _obj(t, x, gw):
    return {'type': t, 'path': x.get('path', ''), 'name': x.get('display_name') or x.get('id', ''), 'gw': gw, 'v': _norm(t, x),
            'who': x.get('_last_modified_user', ''), 'when': (x.get('_last_modified_time') or 0) / 1000, 'cwho': x.get('_create_user', ''), 'cwhen': (x.get('_create_time') or 0) / 1000}


def _mk(t, name, gw, path, v, x=None):
    """API 원문이 아니라 정리한 값(v)으로 만든 설정 개체(호스트 · BGP 등). x가 있으면 누가 · 언제를 x의 기록에서"""
    x = x or {}
    return {'type': t, 'path': path, 'name': name, 'gw': gw, 'v': v, 'who': x.get('_last_modified_user', ''), 'when': (x.get('_last_modified_time') or 0) / 1000,
            'cwho': x.get('_create_user', ''), 'cwhen': (x.get('_create_time') or 0) / 1000}


def _teaming(t):
    if not t: return ''
    f = lambda L: ', '.join(u.get('uplink_name', '') for u in L or [])
    return '%s (active %s%s)' % (t.get('policy', ''), f(t.get('active_list')), '; standby ' + f(t.get('standby_list')) if t.get('standby_list') else '')


RA = {'TIER1_CONNECTED': ('segment',), 'TIER1_STATIC_ROUTES': ('static_route',), 'TIER1_LB_VIP': ('vs',)}      # Tier-1 경로 광고 종류 → 광고되는 설정 개체
RD = {'segment': ('TIER1_CONNECTED', 'TIER1_SEGMENT'), 'static_route': ('TIER1_STATIC',), 'vs': ('TIER1_LB_VIP',)}      # Tier-0 재분배 종류(Tier-1에서 온 것)
RD0 = {'segment': ('TIER0_SEGMENT', 'TIER0_CONNECTED'), 'static_route': ('TIER0_STATIC',)}      # Tier-0 자기 것


def read(nsx, names, step=lambda *a: None, hosts=()):
    """names: 게이트웨이 표시 이름(선택한 Edge의 SR 이름에서 'SR-'를 뗀 것). hosts: [{name, node}] 선택한 호스트(전송 노드 ID).
    결과는 상태 파일의 'cfg'에 둔다. 조회(GET)만 한다."""
    errs, objs, gws, unk = [], {}, [], []
    # 읽지 못한 목록: 그 아래 개체는 '없음'이 아니라 '확인하지 못함'이다(cfg_diff가 삭제 · 생성 · 변경으로 세지 않는다).
    # t: 영향을 받는 개체 종류(빈 목록 = 모든 종류), pre: 개체 경로 앞부분(빈 글 = 모든 경로), gw: 게이트웨이 · 호스트 이름(None = 모두)
    def miss(p, e, t=(), pre=None, gw=None, more=()):
        w = '%s: %s' % (p.split('?')[0], str(e)[:160]); errs.append(w)
        unk.append({'t': list(t), 'pre': _pre(p) if pre is None else pre, 'gw': gw, 'why': w})
        for m in more: unk.append({'t': list(m.get('t') or ()), 'pre': m.get('pre') or '', 'gw': m.get('gw'), 'why': w})
    def ga(p, **k):
        try: return nsx.all(p)
        except Exception as e: miss(p, e, **k); return []
    def g1(p, **k):
        try: return nsx.get(p)
        except Exception as e: miss(p, e, **k); return {}
    S = lambda q, t=(): ga('/policy/api/v1/search/query?query=' + q, t=t, pre='')
    want = set(names)
    T0, T1 = S('resource_type:Tier0'), S('resource_type:Tier1')      # 게이트웨이 목록을 못 읽으면 범위 전체를 확인하지 못한다(t 비움)
    t0sel = {x['path'] for x in T0 if x.get('display_name') in want}
    for rt, L in (('Tier0', T0), ('Tier1', T1)):
        for x in L:
            # 선택한 Edge의 게이트웨이 + 선택한 Tier-0에 붙은 Tier-1(서비스 라우터가 없어도 Tier-0가 BGP로 광고하는 경로의 출처)
            o = _obj('gateway', x, x['display_name']); objs[o['path']] = o      # 게이트웨이 개체는 모두(작다): Tier-1이 Tier-0에 붙거나 떨어진 것도 '변경'으로 보이게
            if x.get('display_name') in want or rt == 'Tier1' and x.get('tier0_path') in t0sel:
                gws.append({'name': x['display_name'], 'path': x['path'], 'type': 'Tier-0' if rt == 'Tier0' else 'Tier-1', 'extra': x.get('display_name') not in want})
    by = {g['path']: g['name'] for g in gws}
    step('cfg', 1)
    segn = {}
    for x in S('resource_type:Segment', ('segment', 'vif')):      # VM 어댑터의 세그먼트 이름도 이 목록에서 온다
        segn[x.get('path', '')] = x.get('display_name') or x.get('id', '')
        g = by.get(x.get('connectivity_path') or '')
        if g: o = _obj('segment', x, g); objs[o['path']] = o
    step('cfg', 2)
    def per_gw(g):
        out = []
        for x in ga('/policy/api/v1%s/static-routes' % g['path'], t=('static_route',)): out.append(_obj('static_route', x, g['name']))
        if not g['extra']:
            for x in ga('/policy/api/v1%s/nat/USER/nat-rules' % g['path'], t=('nat',)): out.append(_obj('nat', x, g['name']))
        if g['type'] == 'Tier-0':      # 재분배 · BGP · 이웃(경로 필터): BGP로 광고하는 경로 수를 바꾸는 설정
            for ls in ga('/policy/api/v1%s/locale-services' % g['path'], t=('redist', 'bgp', 'bgp_nbr')):
                rc = ls.get('route_redistribution_config') or {}
                rules = sorted('%s: %s%s' % (r.get('name') or '-', ', '.join(sorted(r.get('route_redistribution_types') or [])), ' (route map %s)' % r['route_map_path'].rsplit('/', 1)[-1] if r.get('route_map_path') else '')
                               for r in rc.get('redistribution_rules') or [] if 'BGP' in (r.get('destinations') or ['BGP']))
                types = sorted({t for r in rc.get('redistribution_rules') or [] if 'BGP' in (r.get('destinations') or ['BGP']) for t in r.get('route_redistribution_types') or []})
                o = _mk('redist', ls.get('display_name') or ls.get('id', ''), g['name'], ls['path'] + '#redistribution', {'bgp_enabled': rc.get('bgp_enabled'), 'rules': rules}, ls); o['types'] = types; out.append(o)
                b = g1('/policy/api/v1%s/bgp' % ls['path'], t=('bgp',))
                if b:
                    ag = sorted('%s%s' % (a.get('prefix'), ' summary-only' if a.get('summary_only', True) else '') for a in b.get('route_aggregations') or [])
                    out.append(_mk('bgp', 'BGP', g['name'], ls['path'] + '/bgp', {'enabled': b.get('enabled'), 'local_as_num': b.get('local_as_num'), 'ecmp': b.get('ecmp'), 'route_aggregations': ag}, b))
                for nb in ga('/policy/api/v1%s/bgp/neighbors' % ls['path'], t=('bgp_nbr',)):
                    rf = sorted('%s%s%s' % (f.get('address_family', ''), ' out ' + ','.join(z.rsplit('/', 1)[-1] for z in f['out_route_filters']) if f.get('out_route_filters') else '', ' in ' + ','.join(z.rsplit('/', 1)[-1] for z in f['in_route_filters']) if f.get('in_route_filters') else '') + ('' if f.get('enabled', True) else ' (off)')
                                for f in nb.get('route_filtering') or [])
                    out.append(_mk('bgp_nbr', nb.get('neighbor_address', ''), g['name'], nb['path'], {'neighbor_address': nb.get('neighbor_address'), 'remote_as_num': nb.get('remote_as_num'), 'route_filtering': rf}, nb))
        return out
    with cf.ThreadPoolExecutor(4) as p:
        for L in p.map(per_gw, gws):
            for o in L: objs[o['path']] = o
    step('cfg', 3)
    svc = {x['path']: by[x['connectivity_path']] for x in S('resource_type:LBService', ('vs', 'pool')) if x.get('connectivity_path') in by}
    pools = set()
    for x in S('resource_type:LBVirtualServer', ('vs', 'pool')):
        g = svc.get(x.get('lb_service_path') or '')
        if g: o = _obj('vs', x, g); objs[o['path']] = o; x.get('pool_path') and pools.add((x['pool_path'], g))
    if pools:
        pp = {x['path']: x for x in S('resource_type:LBPool', ('pool',))}
        for p_, g in pools:
            if p_ in pp: o = _obj('pool', pp[p_], g); objs[o['path']] = o
    step('cfg', 4)
    # 게이트웨이 방화벽: 적용 대상(scope)에 이 게이트웨이가 들어 있는 규칙(정책 scope도 본다)
    gp = {x['path']: x for x in S('resource_type:GatewayPolicy', ('gfw_rule',))}
    sel = {g['path'] for g in gws if not g['extra']}
    for x in S('resource_type:Rule', ('gfw_rule',)):
        pol = gp.get(x.get('parent_path') or '')
        if pol is None: continue
        sc = (x.get('scope') or []) + (pol.get('scope') or [])
        hit = [by[s] for s in sc if s in sel]
        if hit: o = _obj('gfw_rule', x, hit[0]); o['name'] = '%s / %s' % (pol.get('display_name', ''), o['name']); objs[o['path']] = o
    step('cfg', 5)
    if hosts:
        for o in read_hosts(nsx, hosts, ga, g1, S, segn): objs[o['path']] = o
        step('cfg', 6)
    return {'v': 2, 'gws': gws, 'objs': objs, 'err': errs, 'unk': unk, 'hosts': [h['name'] for h in hosts]}


def read_hosts(nsx, hosts, ga, g1, S, segn):
    """선택한 호스트의 NSX 구성: 호스트 스위치(업링크 프로필 · 업링크 · TEP IP 할당) · 업링크 프로필(MTU · teaming) · 전송 노드 프로필 · TEP IP · VM 네트워크 어댑터(세그먼트 포트)"""
    out, prof = [], {}
    for h in hosts:
        tn = g1('/api/v1/transport-nodes/%s' % h['node'], t=('tn_sw',), pre='tn:%s/' % h['node'], more=[{'t': ('uplink_prof',)}])      # 이 호스트가 쓰는 업링크 프로필도 모른다
        for sw in ((tn.get('host_switch_spec') or {}).get('host_switches') or []):
            up = [z['value'] for z in sw.get('host_switch_profile_ids') or [] if z.get('key') == 'UplinkHostSwitchProfile']
            for u in up: prof.setdefault(u, []).append(h['name'])
            ia = sw.get('ip_assignment_spec') or {}
            out.append(_mk('tn_sw', '%s / %s' % (h['name'], sw.get('host_switch_name', '')), h['name'], 'tn:%s/%s' % (h['node'], sw.get('host_switch_name', '')),
                           {'uplink_profile': up, 'uplinks': sorted('%s=%s' % (u.get('vds_uplink_name') or u.get('uplink_name'), u.get('uplink_name')) for u in sw.get('uplinks') or []),
                            'ip_assignment': '%s %s' % (ia.get('resource_type', '').replace('Spec', ''), (ia.get('ip_pool_id') or '')[:8]), 'transport_zones': len(sw.get('transport_zone_endpoints') or [])}, tn))
        st = g1('/api/v1/transport-nodes/%s/state' % h['node'], t=('tep',), pre='tep:%s/' % h['node'])
        for s_ in st.get('host_switch_states') or []:
            for e in s_.get('endpoints') or []:
                out.append(_mk('tep', '%s %s' % (h['name'], e.get('device_name', '')), h['name'], 'tep:%s/%s' % (h['node'], e.get('device_name', '')),
                               {'ip': e.get('ip'), 'subnet_mask': e.get('subnet_mask'), 'mac': e.get('mac'), 'device': e.get('device_name')}))
        vifs = [v for v in ga('/api/v1/fabric/vifs?host_id=%s' % h['node'], t=('vif',), pre='', gw=h['name']) if v.get('lport_attachment_id')]
        vms = {v.get('external_id'): v.get('display_name') for v in ga('/api/v1/fabric/virtual-machines?host_id=%s' % h['node'], t=('vif',), pre='', gw=h['name'])} if vifs else {}
        port = {}
        for i in range(0, len(vifs), 40):      # 세그먼트 포트: attachment ID 40개씩 한 번에 찾는다
            q = '%20OR%20'.join(v['lport_attachment_id'] for v in vifs[i:i + 40])
            for x in S('resource_type:SegmentPort%20AND%20attachment.id:(' + q + ')', ('vif',)): port[(x.get('attachment') or {}).get('id')] = x
        for v in vifs:
            x = port.get(v['lport_attachment_id']) or {}; ip = next((a for i_ in v.get('ip_address_info') or [] for a in i_.get('ip_addresses') or [] if '.' in a), '')
            o = _mk('vif', '%s / %s' % (vms.get(v.get('owner_vm_id'), v.get('owner_vm_id', '')[:8]), v.get('device_name', '')), h['name'], 'vif:' + v['lport_attachment_id'],
                    {'vm': vms.get(v.get('owner_vm_id'), ''), 'adapter': v.get('device_name', ''), 'segment': segn.get(x.get('parent_path', ''), (x.get('parent_path') or '').rsplit('/', 1)[-1]), 'mac': v.get('mac_address'), 'ip': ip}, x)
            out.append(o)
    pn = {}
    for u, hs in prof.items():
        x = g1('/api/v1/host-switch-profiles/%s' % u, t=('uplink_prof', 'tn_sw', 'tnp'), pre='')      # 호스트 스위치 · 전송 노드 프로필의 업링크 프로필 이름도 여기서 온다
        if not x: continue
        pn[u] = x.get('display_name', u)
        o = _mk('uplink_prof', x.get('display_name', u), '', '/infra/host-switch-profiles/' + u,
                {'mtu': x.get('mtu') or '(VDS)', 'teaming': _teaming(x.get('teaming')), 'named_teamings': sorted('%s: %s' % (t.get('name'), _teaming(t)) for t in x.get('named_teamings') or []), 'transport_vlan': x.get('transport_vlan')}, x)
        o['hosts'] = sorted(set(hs)); out.append(o)
    for o in out:
        if o['type'] == 'tn_sw': o['v']['uplink_profile'] = ', '.join(pn.get(u, u[:8]) for u in o['v']['uplink_profile'])
    # 전송 노드 프로필(클러스터 단위로 호스트 스위치를 정하는 설정): 바뀌면 그 클러스터 호스트 전체의 호스트 스위치가 바뀐다
    col = g1('/policy/api/v1/infra/sites/default/enforcement-points/default/transport-node-collections', t=('tnp',), pre='').get('results') or []
    tp = {}
    for c in col:
        if c.get('transport_node_profile_id'): tp.setdefault(c['transport_node_profile_id'], []).append((c.get('compute_collection_id') or '').rsplit(':', 1)[-1])
    for path, cl in tp.items():
        x = g1('/policy/api/v1' + path, t=('tnp',), pre=path)
        if not x: continue
        sw = ((x.get('host_switch_spec') or {}).get('host_switches') or [{}])[0]
        up = [z.get('value', '') for z in sw.get('host_switch_profile_ids') or [] if z.get('key') == 'UplinkHostSwitchProfile']
        ia = sw.get('ip_assignment_spec') or {}
        out.append(_mk('tnp', x.get('display_name', path.rsplit('/', 1)[-1]), '', path, {'uplink_profile': ', '.join(pn.get(u.rsplit('/', 1)[-1], u.rsplit('/', 1)[-1]) for u in up),
                       'uplinks': sorted('%s=%s' % (u.get('vds_uplink_name') or u.get('uplink_name'), u.get('uplink_name')) for u in sw.get('uplinks') or []),
                       'ip_assignment': '%s %s' % (ia.get('resource_type', '').replace('Spec', ''), (ia.get('ip_pool_id') or '').rsplit('/', 1)[-1][:8]), 'clusters': sorted(cl)}, x))
    return out


def _pre(p):
    """읽기 경로 → 그 목록에서 나온 개체 경로의 앞부분(/policy/api/v1/infra/tier-1s/T1/nat/USER/nat-rules?x → /infra/tier-1s/T1/nat/USER/nat-rules)"""
    p = p.split('?')[0]
    return p[len('/policy/api/v1'):] if p.startswith('/policy/api/v1/infra/') else p


HOST_T = ('tn_sw', 'tep', 'vif', 'uplink_prof', 'tnp')


def unread(X):
    """스냅샷에서 읽지 못한 범위 [{t, pre, gw, why}]. 이 고침 전에 저장한 스냅샷('unk' 없음)은 오류 문구(err)의 경로로 짐작한다:
    검색(search/query) 실패는 어느 종류인지 모르므로 모든 개체, /api/v1 호스트 경로는 호스트 쪽 개체 전부"""
    if not X: return []
    if 'unk' in X: return X.get('unk') or []
    out = []
    for w in X.get('err') or []:
        p = str(w).split(': ', 1)[0]
        if p.startswith('/policy/api/v1/search/'): out.append({'t': [], 'pre': '', 'gw': None, 'why': w})
        elif p.startswith('/policy/api/v1/infra/sites/'): out.append({'t': ['tnp'], 'pre': '', 'gw': None, 'why': w})
        elif p.startswith('/policy/api/v1/'): out.append({'t': [], 'pre': _pre(p), 'gw': None, 'why': w})
        else: out.append({'t': list(HOST_T), 'pre': '', 'gw': None, 'why': w})
    return out


def _hit(U, o):
    """개체 o가 읽지 못한 범위 U 안에 있으면 그 이유(없으면 '')"""
    for u in U:
        if u.get('t') and o['type'] not in u['t']: continue
        if u.get('pre') and not str(o.get('path') or '').startswith(u['pre']): continue
        if u.get('gw') is not None and o.get('gw') != u['gw']: continue
        return u.get('why') or 'not read'
    return ''


def cfg_diff(A, B):
    """두 설정 스냅샷의 차이. 반환: [{act: created|deleted|modified|unk, type, type_name, name, gw, path, fields:[[이름, 전, 후]], who, when}]
    unk: 한쪽 스냅샷에서 그 개체가 들어 있는 목록을 읽지 못했다(시간 초과 · 권한 · NSX 오류). 없어졌는지 · 생겼는지 · 바뀌었는지 모르므로
    삭제 · 생성 · 변경으로 세지 않고 '확인하지 못함'으로 돌려준다(why: 읽기 오류)"""
    a, b = (A or {}).get('objs') or {}, (B or {}).get('objs') or {}
    ua, ub = unread(A), unread(B)
    # 읽은 범위: 게이트웨이는 선택한 Edge의 것과 선택한 Tier-0에 붙은 Tier-1, 호스트는 선택한 호스트.
    # 한쪽에서만 범위 안이었던 개체(그 사이 Tier-0에 새로 붙은 Tier-1의 세그먼트 등)는 생성 · 삭제로 세지 않는다
    ra, rb = ({g['name'] for g in (X or {}).get('gws') or []} | set((X or {}).get('hosts') or []) for X in (A, B))
    ha, hb = bool((A or {}).get('hosts')), bool((B or {}).get('hosts'))
    def inside(o):
        if o['type'] == 'gateway':      # 판 2부터 게이트웨이 개체를 모두 저장한다. 판이 다르면 두 쪽 모두 범위 안인 것만
            return (o['gw'] in ra or o['gw'] in rb) if (A or {}).get('v') == (B or {}).get('v') else o['gw'] in ra and o['gw'] in rb
        if o['type'] in ('uplink_prof', 'tnp'): return ha and hb
        return o['gw'] in ra and o['gw'] in rb
    def mine(o, r, h):      # 개체가 있는 쪽 스냅샷의 범위 안인가(다른 쪽은 읽지 못해 범위조차 모를 수 있다)
        if o['type'] == 'gateway': return o['gw'] in r
        if o['type'] in ('uplink_prof', 'tnp'): return h
        return o['gw'] in r
    out = []
    for p in sorted(set(a) | set(b)):
        x, y = a.get(p), b.get(p); o = y or x
        why = _hit(ub, x) if y is None else _hit(ua, y) if x is None else (_hit(ua, x) or _hit(ub, y))
        if why and (x is None or y is None or any(x['v'].get(k) != y['v'].get(k) for k in FIELDS[o['type']])):
            if not (mine(x, ra, ha) if y is None else mine(y, rb, hb) if x is None else inside(o)): continue
            out.append({'act': 'unk', 'fields': [], 'who': '', 'when': 0, 'why': why, 'side': 'a' if x is None else 'b' if y is None else 'ab'})
            out[-1].update(type=o['type'], type_name=TYPE_NAME[o['type']], name=o['name'], gw=o['gw'], path=p, v=o['v'])
            continue
        if not inside(o): continue
        if x is None: out.append({'act': 'created', 'fields': [[FIELD_NAME.get(k, k), '', _short(v)] for k, v in y['v'].items() if v not in (None, [], '')], 'who': y['cwho'] or y['who'], 'when': y['cwhen'] or y['when']})
        elif y is None: out.append({'act': 'deleted', 'fields': [], 'who': '', 'when': 0})
        else:
            f = [[FIELD_NAME.get(k, k), _short(x['v'].get(k)), _short(y['v'].get(k))] for k in FIELDS[o['type']] if x['v'].get(k) != y['v'].get(k)]
            if not f: continue
            out.append({'act': 'modified', 'fields': f, 'who': y['who'], 'when': y['when']})
        out[-1].update(type=o['type'], type_name=TYPE_NAME[o['type']], name=o['name'], gw=o['gw'], path=p, v=o['v'], **({'hosts': o['hosts']} if o.get('hosts') else {}))
    o = {'deleted': 0, 'created': 1, 'modified': 2, 'unk': 3}
    return sorted(out, key=lambda z: (z['gw'], o[z['act']], z['type'], z['name']))


def _net(s):
    try: return ipa.ip_network(s, False)
    except ValueError: return None


def meaning(prefix, gw, cfg, nh=''):
    """포워딩 · 경로 한 줄의 뜻. 반환 {k, name?, nh?} 또는 None"""
    n = _net(prefix)
    if n is None: return None
    if n.version == 4 and n.subnet_of(ipa.ip_network('169.254.0.0/16')): return {'k': 'bp'}
    if n.is_loopback: return {'k': 'lo'}
    if n.version == 4 and n.subnet_of(ipa.ip_network('100.64.0.0/16')): return {'k': 'transit'}
    for o in ((cfg or {}).get('objs') or {}).values():
        if o['gw'] != gw: continue
        if o['type'] == 'static_route' and _net(o['v'].get('network') or '') == n:
            return {'k': 'static', 'name': o['name'], 'nh': ', '.join(h.get('ip_address') or '' for h in o['v'].get('next_hops') or []), 'path': o['path']}
        if o['type'] == 'segment':
            for s in o['v'].get('subnets') or []:
                g = s.get('gateway_address') or ''
                if not g: continue
                i = ipa.ip_interface(g) if '/' in g else None
                if i is None: continue
                if n == i.network: return {'k': 'seg_net', 'name': o['name'], 'path': o['path']}
                if n.prefixlen == n.max_prefixlen and n.network_address == i.ip: return {'k': 'seg_gw', 'name': o['name'], 'path': o['path']}
    # 다른 게이트웨이(보통 Tier-1)의 설정이 광고되어 이 게이트웨이(보통 Tier-0)에 나타난 경로
    for o in ((cfg or {}).get('objs') or {}).values():
        if o['type'] == 'vs' and o['v'].get('ip_address') and n.prefixlen == n.max_prefixlen and str(n.network_address) == o['v']['ip_address']: return dict({'k': 'vip', 'name': o['name'], 'path': o['path']}, **({'gw': o['gw']} if o['gw'] != gw else {}))
        if o['gw'] == gw: continue
        if o['type'] == 'static_route' and _net(o['v'].get('network') or '') == n: return {'k': 'adv_static', 'name': o['name'], 'gw': o['gw'], 'path': o['path']}
        if o['type'] == 'segment' and any(_net(s.get('network') or '') == n for s in o['v'].get('subnets') or []): return {'k': 'adv_seg', 'name': o['name'], 'gw': o['gw'], 'path': o['path']}
    return None


def lb_cause(c, cfg):
    """LB 상태 줄(가상 서버 · 풀 · 풀 멤버)을 같은 이름 · 같은 멤버의 설정 개체 경로 목록으로"""
    objs = ((cfg or {}).get('objs') or {}).values(); it = str(c['item'] or '')
    if c['cat'] == 'Virtual servers': return [o['path'] for o in objs if o['type'] == 'vs' and o['name'] == it]
    if c['cat'] == 'Pools': return [o['path'] for o in objs if o['type'] == 'pool' and o['name'] == it]
    if c['cat'] == 'Pool members':
        m = it.split(' ')[0]; ip = m.rsplit(':', 1)[0] if m.endswith(':0') else None      # ICMP 상태 점검 멤버는 포트 0으로 보인다
        return [o['path'] for o in objs if o['type'] == 'pool' and any('%s:%s' % (x.get('ip_address'), x.get('port')) == m or ip and str(x.get('ip_address')) == ip for x in o['v'].get('members') or [])]
    return []


HOSTCAT = ('Host TEP tunnels', 'TEP tunnels', 'VMkernel interfaces', 'Physical NICs', 'Distributed switches', 'DFW filters on vNICs')


def _vals(path, key, *cfgs):
    return {str(((c or {}).get('objs') or {}).get(path, {}).get('v', {}).get(key) or '') for c in cfgs} - {''}


def host_cause(c, C, ca, cb):
    """호스트 · Edge 터널 줄을 호스트 쪽 설정 변경과 잇는다. 반환 (원인 번호 또는 None, 뜻)"""
    dev, cat, it, what = c['dev'], c['cat'], str(c['item'] or ''), c['what']
    tok = set(it.split())
    tep = [(i, z) for i, z in enumerate(C) if z['type'] == 'tep']
    if cat in ('Host TEP tunnels', 'TEP tunnels'):
        for i, z in tep:      # 터널 양 끝 TEP IP가 바뀐(생긴 · 없어진) 호스트
            ips = _vals(z['path'], 'ip', ca, cb)
            if ips & tok: return i, {'k': 'tep', 'name': z['name'], 'ip': ', '.join(sorted(ips & tok))}
    if cat == 'VMkernel interfaces':
        for i, z in tep:
            if z['gw'] == dev and z['name'].endswith(' ' + it.split()[0]): return i, {'k': 'tep', 'name': z['name']}
    if cat == 'DFW filters on vNICs' and what in ('Added', 'Removed'):
        act = 'created' if what == 'Added' else 'deleted'
        for i, z in enumerate(C):      # 필터 이름(nic-<world ID>-ethN)과 VIF를 바로 잇는 값은 NSX API에 없다: 같은 호스트에서 연결 · 해제된 VM 어댑터로 잇는다
            if z['type'] == 'vif' and z['gw'] == dev and z['act'] == act: return i, {'k': 'vif', 'name': z['name'], 'seg': (z.get('v') or {}).get('segment', ''), 'approx': 1}
    if cat in ('Host TEP tunnels', 'VMkernel interfaces', 'Physical NICs', 'Distributed switches') and dev in set((ca or {}).get('hosts') or []) | set((cb or {}).get('hosts') or []):
        prof = {      # 이 호스트가 쓰는 업링크 프로필 이름
           u.strip() for X in (ca, cb) for o in ((X or {}).get('objs') or {}).values() if o['type'] == 'tn_sw' and o['gw'] == dev for u in str(o['v'].get('uplink_profile') or '').split(',')}
        mtu = what == 'MTU' or 'MTU' in it
        for i, z in enumerate(C):
            if z['type'] == 'uplink_prof' and z['name'] in prof and (not mtu or any(f[0] == 'MTU' for f in z.get('fields') or [])): return i, {'k': 'uplink', 'name': z['name']}
            if z['type'] == 'tn_sw' and z['gw'] == dev and not mtu: return i, {'k': 'tn_sw', 'name': z['name']}
    return None, None


def bgp_link(c, C, ca, cb, gwt):
    """BGP 이웃에 광고한 경로 수의 변화를 설정 변경과 잇는다.
    Tier-0 재분배 규칙에 들어 있고 Tier-1이 광고하도록 켠 종류의 개체가 생기거나 없어지면 경로 하나가 늘거나 준다고 보고 수를 맞춘다.
    반환 (원인 번호 목록, 뜻, 수가 맞는지)"""
    t0 = gw_of(c['obj']); m, n = (int(x) if re.match(r'-?\d+$', str(x or '')) else None for x in (c['a'], c['b']))
    if m is None or n is None: return [], None, False
    obs = n - m; exp, known, policy = 0, [], []
    def side(z):
        return cb if z['act'] != 'deleted' else ca
    def objv(X, path): return ((X or {}).get('objs') or {}).get(path) or {}
    def gwobj(X, name): return next((o for o in ((X or {}).get('objs') or {}).values() if o['type'] == 'gateway' and o['gw'] == name), {})
    def redist(X): return {t for o in ((X or {}).get('objs') or {}).values() if o['type'] == 'redist' and o['gw'] == t0 for t in o.get('types') or []}
    def aggr(X): return [a.split()[0] for o in ((X or {}).get('objs') or {}).values() if o['type'] == 'bgp' and o['gw'] == t0 for a in o['v'].get('route_aggregations') or [] if 'summary-only' in a]
    t0p = gwobj(cb, t0).get('path') or gwobj(ca, t0).get('path')
    for i, z in enumerate(C):
        if z['type'] in ('redist', 'bgp', 'bgp_nbr') and z['gw'] == t0: policy.append(i); continue
        if z['type'] == 'gateway' and z['gw'] != t0 and z['act'] == 'modified' and any(f[0] in ('Connected Tier-0', 'Route advertisement') for f in z.get('fields') or []):
            if t0p in (objv(ca, z['path']).get('v', {}).get('tier0_path'), objv(cb, z['path']).get('v', {}).get('tier0_path')): policy.append(i)
            continue
        if z['type'] not in ('segment', 'static_route', 'vs') or z['act'] == 'modified': continue
        X = side(z); g = gwobj(X, z['gw']); gv = g.get('v') or {}; rd = redist(X)
        if z['gw'] == t0: ok = bool(set(RD0.get(z['type'], ())) & rd)
        elif gv.get('tier0_path') == t0p: ok = any(z['type'] in RA.get(t, ()) for t in gv.get('route_advertisement_types') or []) and bool(set(RD.get(z['type'], ())) & rd)
        else: continue
        if not ok: continue
        v = z.get('v') or {}
        nets = [s_.get('network') or (str(ipa.ip_interface(s_['gateway_address']).network) if s_.get('gateway_address') else '') for s_ in v.get('subnets') or []] if z['type'] == 'segment' else [v.get('network')] if z['type'] == 'static_route' else [str(v.get('ip_address')) + '/32'] if v.get('ip_address') else []
        ag = [_net(a) for a in aggr(X)]
        k = sum(1 for x in nets if _net(x or '') and not any(a and _net(x).version == a.version and _net(x).subnet_of(a) for a in ag))
        if k: exp += k if z['act'] == 'created' else -k; known.append(i)
    if policy: return policy + known, {'k': 'bgp_policy', 'gw': t0, 'exp': exp, 'obs': obs}, True
    if known and exp == obs: return known, {'k': 'bgp_adv', 'gw': t0, 'exp': exp, 'obs': obs}, True
    if known: return known, {'k': 'bgp_gap', 'gw': t0, 'exp': exp, 'obs': obs}, False
    return [], {'k': 'bgp_none', 'gw': t0, 'obs': obs, 't0': gwt.get(t0) == 'Tier-0'}, False


def annotate(d, A, B):
    """cmpstate.diff 결과 d에 설정 변경(cfg), 줄마다 뜻(mean) · 원인(cause), 원인별 묶음(groups), 설정 변경 없이 나타난 변화 수(nocfg)를 더한다.
    A, B: 앞 · 뒤 상태 파일 전체(dict). 설정 스냅샷이 없는 예전 상태는 cfg_known=False로 알린다."""
    ca, cb = A.get('cfg'), B.get('cfg')
    d['cfg_known'] = bool(ca is not None and cb is not None)
    allc = cfg_diff(ca, cb) if d['cfg_known'] else []
    # 읽지 못한 목록 아래의 개체(act 'unk')는 설정 변경이 아니다: 원인으로 잇지 않고 '확인하지 못함'으로 따로 보인다
    d['cfg'] = [z for z in allc if z['act'] != 'unk']; d['cfg_unk'] = [z for z in allc if z['act'] == 'unk']
    d['cfg_err'] = sorted(set((ca or {}).get('err', []) + (cb or {}).get('err', [])))[:10]
    d['cfg_part'] = bool(d['cfg_known'] and (d['cfg_err'] or d['cfg_unk']))      # 설정 일부를 읽지 못함: 결과 요약을 '정상'으로 보이지 않는다
    idx = {c['path']: i for i, c in enumerate(d['cfg'])}
    gwt = {g['name']: g['type'] for c in (ca, cb) for g in (c or {}).get('gws', [])}
    groups = {}
    for j, c in enumerate(d['changes']):
        gw = gw_of(c['obj']); m = None
        if c['cat'] in ('Forwarding table', 'Routes') and c['what'] in ('Added', 'Removed'):
            pf = c['item'].split(' ')[0]
            m = meaning(pf, gw, cb if c['what'] == 'Added' else ca) or meaning(pf, gw, ca if c['what'] == 'Added' else cb)
        if m: c['mean'] = {k: v for k, v in m.items() if k != 'path'}
        cause = idx.get((m or {}).get('path'))
        if cause is None and c['cat'] in ('Virtual servers', 'Pools', 'Pool members'):
            cause = next((idx[q] for q in lb_cause(c, cb) + lb_cause(c, ca) if q in idx), None)      # 바뀐 설정 개체만(같은 멤버가 있는 예전 풀은 원인이 아니다)
        if cause is None and d['cfg_known'] and c['cat'] in HOSTCAT:
            cause, hm = host_cause(c, d['cfg'], ca, cb)
            if hm: c['mean'] = hm
        if c['cat'] == 'BGP neighbors' and c['what'] == 'Advertised prefixes' and d['cfg_known']:
            L, bm, ok = bgp_link(c, d['cfg'], ca, cb, gwt)
            if bm: c['mean'] = dict(bm, names=[d['cfg'][i]['name'] for i in L][:6])
            if ok: cause = L[0]; c['causes'] = L
            elif L: c['part'] = L      # 수가 맞지 않는다: 원인 후보만 알리고 '설정 변경 없이 나타난 변화'에 둔다
        if cause is None and m and m['k'] == 'bp':      # SR-DR 내부 연결: 게이트웨이에 처음 세그먼트가 붙거나 마지막 세그먼트가 떨어질 때 함께 생기거나 사라진다
            act = 'created' if c['what'] == 'Added' else 'deleted'
            cause = next((i for i, z in enumerate(d['cfg']) if z['gw'] == gw and z['type'] == 'segment' and z['act'] == act), None)
            if cause is not None: c['side'] = 1
        if cause is not None:
            c['cause'] = cause; g = groups.setdefault(cause, {'cfg': cause, 'rows': [], 'devs': [], 'side': 0, 'what': {}})
            g['rows'].append(j); g['side'] += c.get('side', 0)
            if c['dev'] not in g['devs']: g['devs'].append(c['dev'])
            g['what'][c['what']] = g['what'].get(c['what'], 0) + 1
        elif d['cfg_known']: c['nocfg'] = 1      # 앞뒤 설정 스냅샷에서 원인이 되는 설정 변경을 찾지 못한 변화(BGP Down, 포트 Down, 멤버 Down, BGP로 받은 경로 …)
    d['groups'] = [groups[k] for k in sorted(groups)]
    d['nocfg'] = sum(1 for c in d['changes'] if c.get('nocfg'))
    # Tier-1 서비스 라우터는 Edge CLI가 경로 표(get route)를 보여 주지 않는다: 포워딩 테이블로 비교했다고 표에 적는다
    t1 = {gw for gw, t in gwt.items() if t == 'Tier-1'}
    for c in d['cats']:
        if c['name'] == 'Routes' and (t1 or not gwt):
            c['note'] = 'Tier-1: compared with the forwarding table. The Edge does not list the routes of a Tier-1 service router'
    return d


# ── NSX 감사 로그(누가 · 어디서 · 무엇을). 공식: POST /api/v1/administration/audit-logs (권한 read, 본문 AuditLogRequest
#    {log_filter, log_filter_type TEXT|REGEX, log_age_limit 일}, page_size 최대 100, cursor). 조회 요청이며 설정을 바꾸지 않는다.
#    메시지 예: UserName="admin", Src="192.0.2.11", ModuleName="PolicyConnectivity", Operation="PatchInfraSegment", Operation status="success", New value=["lynceus-cmp-test" {...}]
AUD_RE = {k: re.compile(r'%s="([^"]*)"' % k) for k in ('UserName', 'Src', 'ModuleName', 'Operation', 'Operation status')}
READ_OP = re.compile(r'^(Get|List|Read|Search|Query|Check|Validate|Count|Fetch|Describe|Export)', re.I)
NO_AUD = ('tep', 'vif')
# 작업 이름(Operation)에 들어 있는 개체 종류: 같은 이름의 세그먼트와 정적 경로처럼 이름만으로는 작업을 가르지 못한다.
# 계층형 API 한 번으로 여러 개체를 바꾼 작업(PatchInfra 등)은 종류를 가리지 않고 받는다
OP_HINT = {'segment': ('Segment',), 'static_route': ('StaticRoute',), 'gateway': ('Tier0', 'Tier1'), 'nat': ('Nat',), 'gfw_rule': ('Rule', 'GatewayPolic'),
           'vs': ('VirtualServer',), 'pool': ('Pool',), 'redist': ('LocaleService', 'Tier0'), 'bgp': ('Bgp',), 'bgp_nbr': ('Neighbor',),
           'uplink_prof': ('HostSwitchProfile',), 'tnp': ('TransportNodeProfile',), 'tn_sw': ('TransportNode',)}
OP_ANY = re.compile(r'^(Patch|Update|Put)Infra$|^(Patch|Update|Put)Org', re.I)      # 상태 값(TEP IP) · vCenter에서 붙인 VM 어댑터: NSX 감사 로그에 작업이 남지 않는다


def _ts(x):
    try: return dt.datetime.fromisoformat(str(x).replace('Z', '+00:00')).timestamp()
    except ValueError: return 0


def audit(nsx, C, ta, tb, pages=5, now=None):
    """설정 변경 C에 감사 로그 기록(aud: who · src · op · at · ok)을 붙인다. 두 상태 사이(앞뒤 2분 여유)의 쓰기 작업만 본다.
    반환 {'n': 읽은 기록 수, 'err': 오류 또는 '', 'sec': 걸린 초}"""
    now = now or time.time(); t0 = time.time()
    names = sorted({z['name'] for z in C if z['type'] not in NO_AUD and z['name']})[:30]
    if not names: return {'n': 0, 'err': '', 'sec': 0}
    days = min(30, max(1, math.ceil((now - ta) / 86400) + 1))      # log_age_limit: 일 단위
    body = {'log_age_limit': days, 'log_filter': names[0] if len(names) == 1 else '|'.join(re.escape(n) for n in names), 'log_filter_type': 'TEXT' if len(names) == 1 else 'REGEX'}
    recs, cur, err = [], '', ''
    for _ in range(pages):
        try:
            r = nsx.send('POST', '/api/v1/administration/audit-logs?page_size=100' + ('&cursor=' + cur if cur else ''), json=body)
            if r.status_code != 200: err = 'NSX audit log %s' % r.status_code; break
            j = r.json()
        except Exception as e: err = str(e)[:160]; break
        for x in j.get('results') or []:
            m = x.get('message') or ''; f = {k: (rx.search(m) or [None, ''])[1] for k, rx in AUD_RE.items()}; at = _ts(x.get('timestamp'))
            if not f['Operation'] or READ_OP.match(f['Operation']) or not (ta - 120 <= at <= tb + 120): continue
            recs.append({'who': f['UserName'] or (x.get('struct_data') or {}).get('username', ''), 'src': f['Src'], 'op': f['Operation'], 'mod': f['ModuleName'], 'ok': f['Operation status'] == 'success', 'at': at, 'm': m})
        cur = str(j.get('cursor') or '')
        if not cur: break
    for z in C:
        if z['type'] in NO_AUD: continue
        q = '"%s"' % z['name']; dl = z['act'] == 'deleted'
        hn = OP_HINT.get(z['type'], ())
        hit = [r_ for r_ in recs if q in r_['m'] and ('Delete' in r_['op']) == dl and (z['type'] != 'static_route' or '"%s"' % z['gw'] in r_['m']) and (any(h in r_['op'] for h in hn) or OP_ANY.match(r_['op']))]
        if hit:
            h = max(hit, key=lambda r_: (r_['ok'], r_['at'])); z['aud'] = {k: h[k] for k in ('who', 'src', 'op', 'ok', 'at')}
            z['who'], z['when'] = h['who'], h['at']      # 감사 로그가 있으면 그것이 기준(개체의 마지막 수정 기록은 그 뒤 다른 변경 · system 작업일 수 있다)
    return {'n': len(recs), 'err': err, 'sec': round(time.time() - t0, 1)}

