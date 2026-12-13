"""서비스 경로 → 개체 집합(공용). 시작점(VM · IP · LB 가상 서버)에서 의존 개체를 따라 내려가 모은다.

VM → vNIC · 포트 → 세그먼트 → Tier-1(SR · Edge) → Tier-0(SR · Edge · BGP) → Edge가 올라간 호스트 → VM이 올라간 호스트 · TEP → vCenter → NSX Manager.
LB 가상 서버면 가상 서버 → Pool 멤버(VM) → 같은 길. 적용된 DFW 그룹은 VM의 그룹 소속으로 따로 구한다(events.py 가 룰 변경을 고를 때 쓴다).

읽는 것: 동기화해 둔 NSX 구성(diag.Topo — 흐름도 · 통신 진단과 같은 것)과 인벤토리 트리. 장비 목록 전체를 새로 조회하지 않는다.
VM 의 그룹 소속만 NSX API 한 번(GET /policy/api/v1/infra/virtual-machine-group-associations?vm_external_id=…)으로 읽는다."""
import ipaddress as ipa

MEMBERS_MAX = 8


def _ip(v):
    try: ipa.ip_address(str(v)); return True
    except ValueError: return False


def _host_of_vm(tree, vm_id=None, mo=None, vc=None, name=None):
    """트리에서 VM 이 올라간 호스트"""
    for h in tree.get('hosts') or []:
        for c in h.get('children') or []:
            if c.get('kind') == 'vm' and (c.get('id') == vm_id or (mo and c.get('mo') == mo and c.get('vc') == vc) or (name and c.get('name') == name)): return h, c
    return None, None


def _vm_by_ip(tree, ip):
    for h in tree.get('hosts') or []:
        for c in h.get('children') or []:
            if c.get('kind') == 'vm' and (c.get('ip') == ip or ip in (c.get('ips') or [])): return h, c
    return None, None


def path(F, start):
    """start: 트리 id(vm:… · vs:…) 또는 IP. 반환 {'start', 'steps': [{'n', 'role', 'name', 'ids', 'paths', 'edge'}], 'vm_ext': [VM 외부 id], 'notes'}"""
    tree = getattr(F, 'tree_', None) or {}; idx = getattr(F, 'idx', None) or {}; notes = []
    t = F.topo()
    if t is None: raise ValueError('The NSX configuration has not been synced yet. Sync the inventory first')
    start = str(start or '').strip(); x = idx.get(start)
    steps = []; vms = []      # [(VM 이름, 호스트 트리 항목, VM 트리 항목, locate 결과)]
    def add(role, name, ids=(), paths=(), **k):
        steps.append(dict({'role': role, 'name': name, 'ids': [i for i in ids if i], 'paths': [p for p in paths if p]}, **k))
    vs_list = []
    if x and x.get('kind') == 'vm':
        h, _ = _host_of_vm(tree, vm_id=x['id']); ips = [i for i in [x.get('ip')] + list(x.get('ips') or []) if i and _ip(i) and ':' not in i]
        z = t.locate(ips[0], nat=False) if ips else {}
        vms.append((x['name'], h, x, z))
        if not ips: notes.append('%s has no IP address in the inventory (VMware Tools), so the segment and gateways could not be worked out.' % x['name'])
        label = x['name']
    elif str(start).startswith('vs:') or (x and x.get('kind') == 'vs'):
        p = start[3:]; vs_list = [v for v in t.vs if v.get('path') == p]
        if not vs_list: raise ValueError('The virtual server is not in the synced NSX configuration')
        label = vs_list[0].get('display_name') or p
    elif _ip(start):
        z = t.locate(start, nat=False); label = start
        if z.get('vs'): vs_list = z['vs']
        elif z.get('vm'):
            h, vx = _host_of_vm(tree, name=z['vm']) if z.get('vm') else (None, None)
            if not vx: h, vx = _vm_by_ip(tree, start)
            vms.append((z['vm'], h, vx, z))
        elif z.get('lif'): notes.append('%s is an Edge interface address (%s).' % (start, z.get('lif_name')))
        if not z.get('vm') and not z.get('vs') and not z.get('seg') and not z.get('lif'): raise ValueError('%s is not found in the synced NSX configuration (no VM, virtual server or segment uses it)' % start)
        if z.get('seg') and not z.get('vm') and not vs_list: vms.append((None, None, None, z))
    else: raise ValueError('Start from a VM, an IP address or a load balancer virtual server')

    gws = []      # 게이트웨이 정책 경로(순서: T1 → T0)
    for v in vs_list[:2]:
        lbs = t.lbp.get(v.get('lb_service_path')) or {}; po = t.poolp.get(v.get('pool_path')) or {}
        add('Virtual server', v.get('display_name') or '', paths=[v.get('path'), v.get('pool_path'), v.get('lb_service_path')], vip=v.get('ip_address') or '')
        if lbs.get('connectivity_path'): gws.append(lbs['connectivity_path'])
        mem = [m for m in po.get('members') or [] if m.get('ip_address')]
        if len(mem) > MEMBERS_MAX: notes.append('Pool %s has %d members; the first %d are followed.' % (po.get('display_name'), len(mem), MEMBERS_MAX))
        for m in mem[:MEMBERS_MAX]:
            z = t.locate(m['ip_address'], nat=False)
            h, vx = _host_of_vm(tree, name=z.get('vm')) if z.get('vm') else _vm_by_ip(tree, m['ip_address'])
            vms.append((z.get('vm') or m['ip_address'], h, vx, z))
    for nm, h, vx, z in vms:
        if vx: add('VM', vx['name'], ids=[vx['id']], ip=(z or {}).get('ip', ''), ext=next((k for k, m in t.vm.items() if m.get('display_name') == vx['name']), ''))
        if z and z.get('port'): add('Port', next((p.get('display_name') for p in t.ports if p.get('path') == z['port'] and p.get('display_name') and not str(p.get('display_name')).startswith('default:') and '.vmx@' not in str(p.get('display_name'))), '') or '%s vNIC' % (vx or {}).get('name', nm or ''), paths=[z['port']])
        if z and z.get('seg'): add('Segment', z['seg'], paths=[next((s.get('path') for s in t.seg if s.get('display_name') == z['seg']), '')])
        if z and z.get('gw'): gws.append(z['gw'])
    seen = set(); G = []
    for g in gws:
        if g and g not in seen: seen.add(g); G.append(g)
        t0 = t.t0of(g)
        if t0 and t0 not in seen: seen.add(t0); G.append(t0)
    edges_on = []
    for g in sorted(G, key=lambda p: '/tier-0s/' in p):
        n = t.names.get(g, g.rsplit('/', 1)[-1]); srs, eds = [], []
        for e in tree.get('edges') or []:
            for c in e.get('children') or []:
                if c.get('kind') == 'sr' and c.get('name') == 'SR-' + n: srs.append(c); eds.append(e)
        add('Tier-0' if '/tier-0s/' in g else 'Tier-1', n, ids=[srs[0]['id']] if srs else [], paths=[g], edges=[e['name'] for e in eds], ha={e['name']: c.get('ha') for e, c in zip(eds, srs)})
        if not srs: notes.append('%s has no service router on an Edge (distributed routing only).' % n)
        for e in eds:
            if e not in edges_on: edges_on.append(e)
    if edges_on: add('Edge', ', '.join(e['name'] for e in edges_on), ids=[e['id'] for e in edges_on])
    try:
        import edgefo
        eh = []
        for e in edges_on:
            v = edgefo.edge_vm(F, e)
            h, _ = _host_of_vm(tree, vm_id=v['id']) if v else (None, None)
            if h and h not in eh: eh.append(h)
        if eh: add('Edge host', ', '.join(h['name'] for h in eh), ids=[h['id'] for h in eh])
    except Exception as e: notes.append('The hosts of the Edge VMs could not be worked out: %s' % str(e)[:120])
    vh = [h for _, h, _, _ in vms if h]
    vh = [h for i, h in enumerate(vh) if h not in vh[:i]]
    if vh: add('VM host · TEP', ', '.join(h['name'] for h in vh), ids=[h['id'] for h in vh])
    vcs = sorted({h.get('vc') for h in vh + [] if h.get('vc')})
    for v in vcs: add('vCenter', ((tree.get('vc') or {}).get(v) or {}).get('name') or v, ids=[], vc=v)
    mg = (tree.get('mgr') or [])
    if mg: add('NSX Manager', tree.get('manager') or 'NSX Manager', ids=[mg[0]['id']])
    for i, s in enumerate(steps): s['n'] = i + 1
    return {'start': start, 'label': label, 'steps': steps, 'notes': notes}
