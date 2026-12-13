"""Health Check: Edge · 호스트 안의 개체 하나만 점검한다.

넣은 개체의 범위만 읽는다. 상위 장비(Edge · 호스트)로 바꿔 점검하지 않는다. 모두 읽기 전용(Edge CLI get · ESX vsish/localcli · NSX GET · vCenter 읽기).

  종류       결과 종류 이름                점검 키(화면 static/app.js HCK와 같다)
  sr  T0     Tier-0 gateway · VRF gateway  t0.ha t0.if t0.rt t0.bgp t0.fw t0.nat t0.svc t0.ses t0.edge
  sr  T1     Tier-1 gateway                t1.ha t1.if t1.rt t1.fw t1.nat t1.svc t1.ses t1.edge
  lif        Gateway interface             i.st i.cnt i.fw
  pport      Edge physical port            p.link p.drop
  lb         Load balancer                 l.st l.vs l.pool
  vmnic      Physical NIC                  n.link n.drop
  vnic       vNIC                          v.con v.drop
  vmk        VMkernel adapter              k.con k.drop
  vm         VM                            m.st m.res m.net

읽는 곳(NSX 4.2.3 실측 출력 형식):
  get logical-routers | json                                 SR 상태(ha_resource_bits), Manager 라우터 ID(mp_router_id)
  get logical-router <SR> high-availability status           state · mode(A/S · A/A) · failover mode · HA 포트 · 상대 SR의 HA state
  get logical-router <SR> interfaces | json                  포트별 admin · op_state · ptype · peer · 드롭 카운터(누적)
  get logical-router <SR> forwarding                         IPv4 전달 표(기본 경로 · 경로 수). Tier-1은 'route' 명령이 없다(4.2.3)
  get logical-router <SR> bgp neighbor summary | json        Tier-0 · VRF의 BGP 이웃과 BFD 상태
  get firewall interfaces | json                             라우터 단위 세션 수 · TCP half-open · UDP · ICMP · Other · NAT Active/Max
  get firewall <ifuuid> ruleset rules | json, ... stats      실현된 GFW · NAT 룰과 적중 수
  get load-balancer <uuid> status                            LB-State · LR-HA-State · VS · Pool 수
  GET /api/v1/logical-routers/<id>/status                    노드별 high_availability_status(Manager 관점)
  GET /policy/api/v1/search/query (Tier0 · Tier1 · PolicyNatRule · LBService · VPN · DNS forwarder)
  GET /api/v1/alarms?status=OPEN|ACKNOWLEDGED                이 게이트웨이 · LB에 열린 알람
"""
import hclive
import re, threading, time
import edgesr, inspect_ as V
from devices import js, num

KINDS = ('sr', 'lif', 'pport', 'lb', 'vmnic', 'vnic', 'vmk', 'vm')
MAXOBJ = 40      # 한 번에 점검하는 개체 수(Edge · 호스트 제외)
ZERO = '00000000-0000-0000-0000-000000000000'

# 인터페이스 드롭 카운터 분류. NSX에 알람 기준이 없는 값이라 '점검하는 2초 동안 늘었는가'로만 본다
#   전달 문제(경고): 경로 · ARP · 메모리 · 속도 제한 · 조각화 · 잘못된 패킷 · RPF · IPsec
#   정책(정보): 방화벽 · blocked 는 룰이 정한 결과
#   그 밖(판정 안 함): 이 라우터가 처리하지 않는 프로토콜 · 목적지 · IPv6 · KNI 등 평소에도 늘어나는 값
PROB = re.compile(r'_(no_route|no_arp|no_mem|rate_limit|frag_needed|frag_error|frag_timeout|malformed|rpf_check|no_linked|ipsec\w*|service_insert)$')
POLICY = re.compile(r'_(firewall|blocked)$')

_RT, _RTL = {}, threading.Lock()      # 경로 수 기록: (px, Edge ip, SR) → (시각, 수). 다음 점검과 비교한다


def kind_name(x, gtype=''):
    k = x.get('kind')
    if k == 'sr': return gtype or ('Tier-0 gateway' if x.get('rtype') == 'T0' else 'Tier-1 gateway')
    return {'lif': 'Gateway interface', 'pport': 'Edge physical port', 'lb': 'Load balancer', 'vmnic': 'Physical NIC', 'vnic': 'vNIC', 'vmk': 'VMkernel adapter', 'vm': 'VM'}.get(k, k)


def parents(f):
    """개체 id → (장비, VM). 장비 = 이 개체가 있는 Edge 또는 호스트"""
    o = {}
    for d in (f.tree_ or {}).get('edges', []) + (f.tree_ or {}).get('hosts', []):
        st = [(c, None) for c in d.get('children', [])]
        while st:
            c, vm = st.pop(); o[c['id']] = (d, vm)
            st += [(z, c if c['kind'] == 'vm' else vm) for z in c.get('children', [])]
    return o


def why(f, x):
    """점검할 수 없는 개체의 이유(화면도 같은 규칙: static/app.js hcWhy). 점검할 수 있으면 ''"""
    k = x.get('kind')
    if k not in KINDS: return 'Health Check does not read this kind of object'
    if k == 'vm' and not x.get('mo'): return 'VM values come from vCenter and this VM is not in a registered vCenter. Add its vNICs instead'
    return ''


# ── 공통 해석
def ha_text(t):
    """'get logical-router <SR> high-availability status' 텍스트 → {'state','type','mode','failover','rank','ports':[{uuid,op}], 'peers':[{sr,node,state}]}"""
    d, ports, peers, sec, cur = {}, [], [], '', None
    for l in (t or '').splitlines():
        s = l.strip()
        if s == 'HA ports state': sec = 'p'; continue
        if s == 'Peer Routers': sec = 'r'; continue
        k, sep, v = s.partition(':')
        if not sep: continue
        k, v = k.strip(), v.strip()
        if sec == 'p':
            if k == 'UUID': cur = {'uuid': v}; ports.append(cur)
            elif cur is not None and k == 'op_state': cur['op'] = v
        elif sec == 'r':
            if k == 'SR UUID': cur = {'sr': v}; peers.append(cur)
            elif cur is not None and k == 'Node UUID': cur['node'] = v
            elif cur is not None and k == 'HA state': cur['state'] = v
        elif k in ('state', 'type', 'mode', 'failover mode', 'rank', 'service count'): d[k.replace('failover mode', 'failover')] = v
    if not d.get('state'): raise RuntimeError('The Edge did not return the HA state of this gateway')
    d['ports'], d['peers'] = ports, peers
    return d


def ports_of(j, sr):
    """'get logical-router <SR> interfaces | json' → 이 SR의 포트만(같은 출력에 DR 포트도 들어 있다). cpu · blackhole · loopback 제외"""
    o = []
    for v in (j.values() if isinstance(j, dict) else []):
        for p in (v.get('ports') or []) if isinstance(v, dict) else []:
            if p.get('lrouter') == sr and p.get('ptype') not in ('cpu', 'blackhole', 'loopback', None): o.append(p)
    return o


def all_ports(j):
    return [p for v in (j.values() if isinstance(j, dict) else []) for p in ((v.get('ports') or []) if isinstance(v, dict) else [])]


def drops(a, b):
    """두 번 읽은 stats 사전 → {카운터: 증가}. 합계 칸(rx_drops · tx_drops)은 빼고 항목별로"""
    return {k: b[k] - a.get(k, b[k]) for k in b if 'drop' in k and k not in ('rx_drops', 'tx_drops') and isinstance(b[k], (int, float)) and b[k] - a.get(k, b[k]) > 0}


def judge_drops(c, o, label, d, tid, view):
    """증가한 드롭 카운터를 분류해 남긴다. 반환: 전달 문제 증가 합"""
    bad = {k: v for k, v in d.items() if PROB.search(k)}; pol = {k: v for k, v in d.items() if POLICY.search(k)}
    for k, v in sorted(bad.items()): c.add('warn', o['kind'], label, '%s +%d in 2 s' % (k, v), tid, view, 'Forwarding drop (no route, no ARP, no memory, rate limit, fragmentation, malformed packet or RPF check)')
    if pol: c.add('info', o['kind'], label, 'Firewall drops +%d in 2 s (%s). These are rule decisions, not faults' % (sum(pol.values()), ', '.join(sorted(pol))), tid, view)
    return sum(bad.values())


def fw_counts(f, ip, name):
    """'get firewall interfaces | json'에서 라우터 이름(parent-name)이 name인 행의 값. 라우터 단위 값이 인터페이스마다 반복되므로 최댓값"""
    o = {}
    for i in js(f.cli(ip, 'get firewall interfaces | json', timeout=120)):
        if i.get('parent-name') != name: continue
        o.setdefault('ifs', []).append((i.get('ifuuid'), i.get('name') or str(i.get('ifuuid'))[:8], i.get('iftype', '')))
        o['conn'] = max(o.get('conn', 0), num(i.get('connection-count')))
        for k in ('TCP Half Opened', 'UDP', 'ICMP', 'Other', 'NAT'):
            a, _, m = str(i.get('%s Active/Max' % k) or '').partition('/')
            if a.strip().isdigit() and m.strip().isdigit():
                p = o.get(k)
                if not p or int(a) > p[0]: o[k] = (int(a), int(m))
    return o


def rules(f, ip, lif):
    """실현된 룰과 적중 수: {'fw': [(id, 동작, 룰)], 'nat': [(id, 종류, 룰)], 'hits': {id: 적중}}"""
    j = js(f.cli(ip, 'get firewall %s ruleset rules | json' % lif)); st, cur = {}, None
    for l in f.cli(ip, 'get firewall %s ruleset stats' % lif).splitlines():
        m = re.match(r'\s*(Rule ID|Hits)\s*:\s*(\d+)', l)
        if m:
            if m.group(1) == 'Rule ID': cur = m.group(2); st.setdefault(cur, 0)
            elif cur is not None: st[cur] = int(m.group(2))
    act = lambda r: (re.search(r'\b(accept|drop|reject|block|pass)\b', r) or [None, ''])[1]
    return {'fw': [(str(r.get('ruleid')), act(r.get('rule', '')), r.get('rule', '')) for r in j.get('firewall') or []],
            'nat': [(str(r.get('ruleid')), k.upper(), r.get('rule', '')) for k in ('dnat', 'snat') for r in j.get(k) or [] if "tag 'loadbalancer'" not in (r.get('rule') or '')],
            'lbnat': sum(1 for k in ('dnat', 'snat') for r in j.get(k) or [] if "tag 'loadbalancer'" in (r.get('rule') or '')), 'hits': st}


def open_alarms(f, ids, feats=None):
    """열린(확인만 한 것 포함) NSX 알람 중 entity_id가 ids에 있는 것"""
    ids = {i for i in ids if i}
    # 한 번의 점검에서 개체마다 전체 알람을 다시 읽지 않게 15초 캐시(개체 40개면 알람 목록을 80번 읽었다)
    al = edgesr.cached(f, 'hcalarm', 15, lambda: [a for z in ('OPEN', 'ACKNOWLEDGED') for a in f.nsx.all('/api/v1/alarms?status=%s' % z)])
    return [a for a in al if a.get('entity_id') in ids and (not feats or a.get('feature_name') in feats)]


SEVR = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
_FAM = re.compile(r'_(approaching|exceeded|high|very_high|low|very_low)$')


def alarm_basis(c, o, x):
    """QA COV-01: 열린 알람이 없다는 것으로 정상을 판정하는 항목 — 알람 서비스가 과부하(또는 확인 못 함)면 ok 대신 unk.
    새 알람이 목록에 오지 않으므로 '알람 없음'을 정상 근거로 쓸 수 없다. 결과 목록에는 같은 문장을 한 번만 남긴다(diag.add once)"""
    ov = hclive.overload_msg(hclive.overload(c.f))
    if not ov: return
    try: c.add(ov[0], o['kind'], x['name'], ov[1], x['id'], once=True)
    except TypeError: c.add(ov[0], o['kind'], x['name'], ov[1], x['id'])      # once 를 모르는 호출자


def edge_alarms(f, node, en):
    """게이트웨이를 실행하는 Edge의 열린 알람(gateway_firewall · edge_health)을 알람 종류마다 가장 심한 것 하나로 줄인 한 줄 요약.
    반환: [(요약 문장, NSX 원문)]. 원문은 화면에서 기술 정보 표시 스위치를 켰을 때만 보인다(같은 종류의 90% · 98% 알람이 둘 다 열려 있으면 98% 하나만)"""
    best = {}
    for a in open_alarms(f, [node], ('gateway_firewall', 'edge_health')):
        k = _FAM.sub('', str(a.get('event_type', '')))
        if k not in best or SEVR.get(a.get('severity'), 0) > SEVR.get(best[k].get('severity'), 0): best[k] = a
    o = []
    for k, a in sorted(best.items()):
        d = V._un(f, a.get('description') or a.get('event_type', '')); ev = str(a.get('event_type', ''))
        m = re.search(r'Service routers (\d+) or bridges (\d+) .*?threshold of (\d+)%.*?enabled is (\d+)', d)
        if k == 'service_router_limit_per_edge' and m:
            n = int(m.group(1)) + int(m.group(2))
            t = ('%s: %d of %d service routers and bridges with Gateway Firewall, over the NSX alarm threshold of %s%%' if ev.endswith('exceeded') else
                 '%s: %d of %d service routers and bridges with Gateway Firewall, approaching the NSX alarm threshold of %s%%') % (en, n, int(m.group(4)), m.group(3))
        else: t = '%s: NSX alarm %s (%s)' % (en, ev, a.get('severity', ''))
        o.append((t, '%s: %s' % (en, d)))
    return o

def _nat_conf(f):
    """Policy NAT 룰 수: 게이트웨이 경로 → {'on': {동작: 수}, 'off': 수}. 60초 캐시"""
    def go():
        o = {}
        for x in f.nsx.all('/policy/api/v1/search/query?query=resource_type:PolicyNatRule'):
            g = o.setdefault(edgesr.gwpath(x.get('path')), {'on': {}, 'off': 0})
            if x.get('enabled') is False: g['off'] += 1
            else: a = str(x.get('action') or 'NAT'); g['on'][a] = g['on'].get(a, 0) + 1
        return o
    return edgesr.cached(f, 'hcnat', edgesr.TTL_CONF, go)


# ── 게이트웨이(SR)
def sr(c, x):
    f, P = c.f, parents(c.f); e = P.get(x['id'], (None,))[0] or {}; ip = x['edge']; en = e.get('name') or ip
    srs, why_ = edgesr.edge_srs(f, e) if e else (None, 'Edge not found')
    me = next((s for s in srs or [] if s['sr'] == x['sr']), None)
    if srs is None or not me:
        o = c.obj(kind_name(x), x['name'], x['id']); o['sub'] = en
        def gone(): raise RuntimeError(why_ or 'This gateway is no longer on %s. Sync the inventory' % en)
        return c.item(o, 'Gateway on the Edge', 'Present', gone)
    conf = edgesr.config(f); lr = me['lr']; g = conf['gws'].get(lr) or {}
    gt = g.get('type') or ('Tier-0' if x.get('rtype') == 'T0' else 'Tier-1')
    p = 't0' if x.get('rtype') == 'T0' else 't1'
    o = c.obj(kind_name(x, {'Tier-0': 'Tier-0 gateway', 'VRF': 'VRF gateway'}.get(gt, 'Tier-1 gateway')), x['name'], x['id'])
    b = {'gt': gt}; W = lambda k: c.W(p + '.' + k)
    names = edgesr.edges_by_node(f); nm = lambda n: (names.get(n) or {}).get('name') or (n or '')[:8]

    def ha():
        h = b['h'] = ha_text(f.cli(ip, 'get logical-router %s high-availability status' % x['sr']))
        st = h['state']; mode = h.get('mode', ''); fo = h.get('failover', '')
        api = (edgesr.statuses(f, [lr]).get(lr) or {}) if lr else {}
        per = api.get('per_node_status') or []
        meapi = next((z for z in per if z.get('service_router_id') == x['sr'] and z.get('transport_node_id') == e.get('node')), None) or next((z for z in per if z.get('transport_node_id') == e.get('node')), None)
        peers = [(nm(z.get('node')), z.get('state', '')) for z in h['peers']]
        if not peers and per: peers = [(nm(z.get('transport_node_id')), edgesr.st_norm(z.get('high_availability_status'))) for z in per if z.get('transport_node_id') != e.get('node')]
        b['active'] = [en] if st == 'Active' else []
        b['active'] += [n for n, s in peers if str(s).lower() == 'active']
        b['state'] = st
        if st not in ('Active', 'Standby'): c.add('bad', o['kind'], x['name'], 'HA state on %s: %s' % (en, st), x['id'])
        aa = mode == 'A/A' or edgesr.ha_mode(g.get('ha_mode')) == 'Active-Active'
        if not aa and len(b['active']) > 1: c.add('bad', o['kind'], x['name'], 'Active on more than one Edge (%s) for an Active-Standby gateway. Both Edges forward and answer for the same addresses (split-brain). Check the Edge HA channels (BFD) between them' % ', '.join(b['active']), x['id'], 'live')
        if not b['active']: c.add('bad', o['kind'], x['name'], 'No Edge is Active for this gateway (%s %s%s)' % (en, st, ''.join(', %s %s' % z for z in peers)), x['id'])
        if meapi:
            ms = edgesr.st_norm(meapi.get('high_availability_status'))
            if ms in ('Active', 'Standby') and ms != st: c.add('info', o['kind'], x['name'], 'The Edge reports %s, NSX Manager reports %s (NSX Manager updates about once a minute)' % (st, ms), x['id'])
        fm = edgesr.fo_mode(api and (conf['lrs'].get(lr) or {}).get('failover_mode') or g.get('failover_mode')) or fo
        lrc = conf['lrs'].get(lr) or {}; pref = lrc.get('preferred_edge_cluster_member_index')
        if pref is not None and str(fm).lower().startswith('preempt'):
            ec, _, mn = edgesr.membership(conf, e.get('node'))
            pn = next((m.get('transport_node_id') for m in (ec or {}).get('members') or [] if m.get('member_index') == pref), None)
            if pn and b['active'] and nm(pn) not in b['active']: c.add('warn', o['kind'], x['name'], 'Preemptive failover is set with %s as the preferred Edge, but %s is Active. The preferred Edge may be down or not ready' % (nm(pn), ', '.join(b['active'])), x['id'])
        for a in open_alarms(f, [lr], ('high_availability',)): c.add('warn', o['kind'], x['name'], V._un(f, a.get('description') or a.get('event_type', '')), x['id'], '', '', True)
        alarm_basis(c, o, x)
        txt = '%s %s' % (en, st) + ''.join(', %s %s' % (n, s) for n, s in peers)      # 'edge-b Active, edge-a Standby': Edge 이름 · NSX HA 상태 그대로
        return txt + ' (%s%s)' % ({'A/S': 'Active-Standby', 'A/A': 'Active-Active'}.get(mode, mode), ', ' + fm if fm and not aa else '')
    if W('ha'): c.item(o, 'HA state', 'One Edge Active (Active-Standby), no split-brain', ha)
    if 'state' not in b:      # HA를 고르지 않았어도 아래 판정에 Active · Standby가 필요하다
        try: b['h'] = ha_text(f.cli(ip, 'get logical-router %s high-availability status' % x['sr'])); b['state'] = b['h']['state']
        except Exception as e:      # FO-12: 지금 읽지 못한 HA 상태를 지금 값처럼 쓰지 않는다. 출처 · 시각을 붙이고, 동기화 값으로는 Standby 건너뛰기를 하지 않는다
            why = str(e)[:160] or type(e).__name__
            if me.get('edge_ha'):
                b['state'] = me['edge_ha']; b['ha_src'] = 'HA state not read now (%s). Using %s from the router list this Edge returned at %s (ha_resource_bits), not the HA status command' % (why, me['edge_ha'], time.strftime('%H:%M:%S'))
            else:
                v = x.get('ha') or ''; b['state'] = ''; t = c.syn()
                b['ha_src'] = 'HA state not read now (%s). The inventory value %s%s is not current, so Standby is not assumed and every check below runs' % (why, v or 'unknown', ' (synced %s)' % t if t else '')
            if not W('ha'):
                def ha_unk(): c.add('unk', o['kind'], x['name'], b['ha_src'], x['id']); return b['state'] or 'Not read'
                c.item(o, 'HA state', 'Read now for the checks below', ha_unk)
    stby = b['state'] == 'Standby'
    act_on = lambda: next((n for n in b.get('active', []) if n != en), '') or 'the other Edge'
    def standby(name, what):
        c.skip(o, name, 'Standby on %s. %s on %s, where this gateway is Active. Add %s on %s to check this' % (en, what, act_on(), x['name'], act_on()))
    o['sub'] = '%s · %s' % (en, b['state'] or '?')

    def ifr():
        j0 = js(f.cli(ip, 'get logical-router %s interfaces | json' % x['sr'])); b['p0'] = ports_of(j0, x['sr'])
        if not b['p0']: raise RuntimeError('The Edge returned no interfaces for this gateway')
        if not stby: time.sleep(2); b['p1'] = ports_of(js(f.cli(ip, 'get logical-router %s interfaces | json' % x['sr'])), x['sr'])
        up, n, nu, kinds = 0, 0, [], {}
        for q in b['p0']:
            t = q.get('ptype'); nme = q.get('name') or q.get('ifuuid', '')[:8]
            if t == 'mcast-transit': continue
            if t == 'backplane' and q.get('peer') in (ZERO, None, ''): nu.append(nme); continue      # 분산 라우터와 연결되지 않은 게이트웨이(단독 Tier-1)는 백플레인을 쓰지 않는다
            n += 1; kinds[t] = kinds.get(t, 0) + 1; ok = q.get('op_state') == 'up'; up += ok
            if q.get('admin') == 'down': c.add('info', o['kind'], x['name'], '%s (%s) is administratively down' % (nme, t), x['id'])
            elif not ok and not stby: c.add('bad', o['kind'], x['name'], '%s (%s) operational state %s on the Active Edge' % (nme, t, q.get('op_state')), x['id'])
        v = 'Up %d/%d (%s)' % (up, n, ', '.join('%s %d' % z for z in sorted(kinds.items())))
        if nu: v = '%s; backplane not used: no distributed router' % v      # 덧붙이는 문장도 한 틀(%s …)로 만들어 화면 번역이 맞게
        if stby: v = '%s. Standby: Tier-1 interfaces and the HA port are down on the Standby Edge by design, so their state is not judged' % v
        return v
    def ifd():
        a = {q.get('ifuuid'): q.get('stats') or {} for q in b['p0']}; t = 0
        for q in b['p1']:
            d = drops(a.get(q.get('ifuuid'), {}), q.get('stats') or {})
            if d: t += judge_drops(c, o, '%s %s' % (x['name'], q.get('name') or q.get('ptype')), d, x['id'], '')
        return '+%d forwarding drops in 2 s' % t
    if W('if'):
        c.item(o, 'Interfaces', 'Up on the Active Edge', ifr)
        if 'p1' in b: c.item(o, 'Interface drops', 'No increase in forwarding drops in 2 s (firewall drops shown as Info)', ifd)
        elif stby: standby('Interface drops', 'Traffic passes')

    def rt():
        L, cut, dflt, cur, hdr = 0, False, [], '', False
        raw = f.cli(ip, 'get logical-router %s forwarding' % x['sr'], timeout=90)
        for l in raw.splitlines():
            if V.FWD_HDR.match(l): hdr = True; continue
            if l.startswith('IPv6 Forwarding'): break
            m = re.match(r'(\S+/\d+)\s+(\S*)\s*(route|\S+)?\s+([0-9a-f-]{36})', l)
            m2 = re.match(r'\s{8,}(\S*)\s+([0-9a-f-]{36})', l)
            if m: cur = m.group(1); L += 1
            if m and cur == '0.0.0.0/0': dflt.append(m.group(4))
            elif m2 and cur == '0.0.0.0/0': dflt.append(m2.group(2))
        if not hdr:      # FO-12: 표 머리('IPv4 Forwarding Table')가 없으면 0줄로 보지 않는다(오류 문장 · 형식 변화 → 'No default route' 오판, 경로 수 기록 오염)
            raise RuntimeError('Forwarding table not recognized (no IPv4 Forwarding Table header): %s' % ((raw.strip().splitlines() or ['empty output'])[0][:120]))
        ps = {q.get('ifuuid'): q for q in b.get('p0') or ports_of(js(f.cli(ip, 'get logical-router %s interfaces | json' % x['sr'])), x['sr'])}
        via = [ps.get(u, {}).get('name') or u[:8] for u in dflt]
        k = (getattr(f, 'px', ''), ip, x['sr'])
        with _RTL: old = _RT.get(k); _RT[k] = (time.time(), L)
        if old and max(old[1], L) >= 10 and abs(L - old[1]) >= .5 * max(old[1], 1): c.add('warn', o['kind'], x['name'], 'IPv4 route count changed from %d to %d since the check at %s' % (old[1], L, time.strftime('%H:%M', time.localtime(old[0]))), x['id'], 'fwd')
        if gt in ('Tier-0', 'VRF'):
            if not dflt: c.add('info', o['kind'], x['name'], 'No default route. Normal if the upstream routers advertise only specific routes', x['id'], 'fwd')
        elif g.get('parent'):
            rl = [q for q in ps.values() if q.get('ptype') == 'uplink']      # Tier-1 SR의 uplink = Tier-0과 잇는 router link
            if not dflt: c.add('bad' if not stby else 'info', o['kind'], x['name'], 'No default route towards the Tier-0 (router link %s)' % (rl[0].get('name') if rl else 'not found'), x['id'], 'fwd')
            elif rl and not set(dflt) & {q.get('ifuuid') for q in rl}: c.add('info', o['kind'], x['name'], 'The default route does not use the router link to the Tier-0: %s' % ', '.join(via), x['id'], 'fwd')
        elif not dflt: c.add('info', o['kind'], x['name'], 'No default route. This Tier-1 is not linked to a Tier-0; a one-arm load balancer needs a static default route on its service interface', x['id'], 'fwd')
        return ('%d IPv4 routes, default route via %s' % (L, ', '.join(via))) if via else ('%d IPv4 routes, no default route' % L)
    if W('rt'): c.item(o, 'Routes', 'Default route present (Tier-1 linked to a Tier-0: via the router link), no sudden change in route count', rt, 'fwd')

    def bgp():
        l = V.bgp_rows(f, ip, x['sr'])
        if not l: c.add('info', o['kind'], x['name'], 'No BGP neighbor. Normal if this gateway uses only static routes', x['id'], 'bgp'); return 'No BGP neighbors'
        bf = 0
        for z in l:
            if z[3] not in ('Established', 'Estab'): c.add('bad', o['kind'], x['name'], 'BGP neighbor %s (%s) %s' % (z[1], z[0], z[3]), x['id'], 'bgp')
            if z[5] not in ('unused', None, '') and str(z[5]).lower() != 'up': bf += 1; c.add('bad', o['kind'], x['name'], 'BFD for BGP neighbor %s %s' % (z[1], z[5]), x['id'], 'bgp')
        for a in open_alarms(f, [lr], ('routing',)): c.add('bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', o['kind'], x['name'], V._un(f, a.get('description') or a.get('event_type', '')), x['id'], 'bgp', '', True)
        alarm_basis(c, o, x)
        nb = sum(z[5] not in ('unused', None, '') for z in l)
        ne = sum(z[3] in ('Established', 'Estab') for z in l)
        return ('Established %d/%d, BFD up %d/%d' % (ne, len(l), nb - bf, nb)) if nb else ('Established %d/%d, BFD not used' % (ne, len(l)))
    if p == 't0' and W('bgp'): c.item(o, 'BGP and BFD neighbors', 'All established, BFD up where used', bgp, 'bgp')

    NOFW = 'No interface of this gateway is a gateway firewall point on this Edge. The gateway firewall applies on uplinks, service interfaces and the link to the Tier-0'
    def fwz():
        if 'fz' not in b: b['fz'] = fw_counts(f, ip, x['name'])      # 이 SR의 방화벽 적용 지점(라우터 이름 = parent-name)과 흐름 수
        return b['fz']
    def rs():
        if 'rs' not in b:
            b['rs'] = {}
            for u, n_, _ in (fwz().get('ifs') or [])[:8]:
                try: b['rs'][n_] = rules(f, ip, u)
                except Exception as e_: b['rs'][n_] = {'err': str(e_)[:160]}
        return b['rs']
    def fw():
        if not g.get('gfw', True): return 'Gateway firewall is disabled on this gateway'
        if not fwz().get('ifs'): c.add('info', o['kind'], x['name'], NOFW, x['id']); return 'No gateway firewall point'
        R = {k: v for k, v in rs().items() if 'fw' in v}
        if not R: raise RuntimeError('Gateway firewall rules could not be read from the interfaces of this gateway: %s' % '; '.join(v.get('err', '') for v in rs().values()))
        ids, dr, dh, dflt = set(), set(), 0, set()
        for k, v in R.items():
            if v['fw']: dflt.add(v['fw'][-1][1] or '?')
            for i, a, _ in v['fw']:
                ids.add(i)
                if a in ('drop', 'reject', 'block') and i not in dr: dr.add(i); dh += v['hits'].get(i, 0)
        if dh: c.add('info', o['kind'], x['name'], '%d drop or reject rules were hit %d times since they were applied (rule hit counts on the Edge)' % (len(dr), dh), x['id'], '')
        return '%d rules on %d interfaces, last rule (default) %s, drop or reject rules %d' % (len(ids), len(R), '/'.join(sorted(dflt)) or '?', len(dr))
    if W('fw'):
        if stby: standby('Gateway firewall', 'Rules are applied to traffic')
        else: c.item(o, 'Gateway firewall', 'Rules applied on the Edge. For reference: default rule action and drop hits', fw, '')

    def nat():
        nc = _nat_conf(f).get(g.get('path') or '', {'on': {}, 'off': 0}); on = sum(nc['on'].values())
        R = {k: v for k, v in rs().items() if 'nat' in v}; real = {i for v in R.values() for i, _, _ in v['nat']}
        if on and not R and fwz().get('ifs'): raise RuntimeError('NAT rules are configured, but no rules were read from the interfaces of this gateway')
        if on and not real: c.add('warn', o['kind'], x['name'], '%d NAT rules are enabled in NSX, but none are applied on this Edge' % on, x['id'])
        elif on != len(real): c.add('info', o['kind'], x['name'], 'Enabled NAT rules in NSX: %d. NAT rules applied on this Edge: %d. NO SNAT, NO DNAT and reflexive rules can be counted differently on the Edge' % (on, len(real)), x['id'])
        for a in open_alarms(f, [lr], ('nat',)): c.add('warn', o['kind'], x['name'], V._un(f, a.get('description') or a.get('event_type', '')), x['id'], '', '', True)
        alarm_basis(c, o, x)
        if not on and not nc['off']: return 'No NAT rules'
        return 'Enabled %d (%s), disabled %d, applied on this Edge %d' % (on, ', '.join('%s %d' % z for z in sorted(nc['on'].items())) or '-', nc['off'], len(real))
    if W('nat'):
        if stby: standby('NAT rules', 'NAT is applied')
        else: c.item(o, 'NAT rules', 'Enabled rules applied on the Edge', nat, '')

    def svc():
        L = list(g.get('svc') or []); lbs = [k for k, v in conf.get('lbgw', {}).items() if v == lr]; out = []
        for y in e.get('children') or []:
            if y['kind'] == 'lb' and y.get('lb') in lbs:
                t = f.cli(ip, 'get load-balancer %s status' % y['lb']); d = dict((k.strip(), v.strip()) for k, _, v in (l.partition(':') for l in t.splitlines()) if v)
                vs, uv, pl, up = (int(d.get(k, '0') or 0) if str(d.get(k, '0')).isdigit() else 0 for k in ('Virtual Servers', 'Up Virtual Servers', 'Pools', 'Up Pools'))
                if d.get('Enabled') == 'True' and d.get('LB-State') != 'ready': c.add('bad', o['kind'], x['name'], 'Load balancer %s state %s' % (y['name'], d.get('LB-State')), y['id'])
                if not stby and d.get('Enabled') == 'True' and uv < vs: c.add('bad', o['kind'], x['name'], 'Load balancer %s: %d of %d virtual servers up' % (y['name'], uv, vs), y['id'], 'vs', 'Add the load balancer to see which virtual servers and pool members are down')
                out.append('LB %s %s, VS up %d/%d' % (y['name'], d.get('LB-State', '?'), uv, vs))
        al = open_alarms(f, [lr] + lbs, ('load_balancer', 'dns', 'dhcp', 'vpn', 'service_insertion'))
        alarm_basis(c, o, x)
        for a in al: c.add('bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', o['kind'], x['name'], V._un(f, a.get('description') or a.get('event_type', '')), x['id'], '', '', True)
        return ('; '.join(L) or 'No services') + ('. ' + '; '.join(out) if out else '') + ('. Open alarms %d' % len(al) if al else '')
    if W('svc'): c.item(o, 'Services on this gateway', 'Services up, no open service alarms', svc)

    def ses():
        if not g.get('gfw', True): return 'Gateway firewall is disabled on this gateway, so it keeps no session table'
        z = fwz()
        if not z.get('ifs'): return 'No session table: %s' % NOFW[0].lower() + NOFW[1:]
        r = []
        for k, nk in (('TCP Half Opened', 'gfw.half'), ('UDP', 'gfw.udp'), ('ICMP', 'gfw.icmp'), ('Other', 'gfw.ip')):
            if k not in z: continue
            a, m = z[k]; pc = 100.0 * a / m if m else 0; sv = c.njudge(nk, pc)
            if sv: c.add(sv, o['kind'], x['name'], '%s flows %d of %d (%.1f%%)' % ({'TCP Half Opened': 'TCP half-open'}.get(k, k), a, m, pc), x['id'], 'live')
            r.append('%s %d' % ({'TCP Half Opened': 'TCP half-open', 'Other': 'other IP'}.get(k, k), a))
        if 'NAT' in z: r.append('NAT %d' % z['NAT'][0])
        for a in open_alarms(f, [lr], ('gateway_firewall',)): c.add('bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', o['kind'], x['name'], V._un(f, a.get('description') or a.get('event_type', '')), x['id'], '', '', True)
        alarm_basis(c, o, x)
        return '%d connections (%s)' % (z.get('conn', 0), ', '.join(r))
    if W('ses'): c.item(o, 'Firewall session table', 'Each flow type below the NSX alarm thresholds. %s' % c.nlim('gfw.udp')['text'], ses, 'live')

    def edge():
        # 이 게이트웨이가 쓰는 Edge 공용 자원. 게이트웨이 문제의 원인이 Edge일 수 있음을 알리기만 한다(Edge 자체 판정은 Edge를 넣어서)
        s_ = (f.nsx.get('/api/v1/transport-nodes/%s/status' % e['node']).get('node_status') or {}).get('system_status') or {}
        cu = s_.get('cpu_usage') or {}; r = []; vv = {}
        for k, nk, t in (('highest_cpu_core_usage_dpdk', 'edge.dpdk', 'DPDK core'), ('highest_cpu_core_usage_non_dpdk', 'edge.service', 'service core')):
            if cu.get(k) is None: continue
            v = float(cu[k]); r.append(t); vv[t] = '%.0f%%' % v
            if c.njudge(nk, v): c.add('info', o['kind'], x['name'], 'The Edge %s that runs this gateway has its busiest %s at %.0f%% (NSX alarm threshold reached). Slow or dropped traffic on this gateway can come from the Edge. Add %s to check the Edge' % (en, t, v, en), e.get('id', ''))
        if s_.get('mem_total') and s_.get('mem_used') is not None:      # QA OPS9-N2: 사용량이 없으면 0%로 판정하지 않는다(문장에는 '-')
            v = 100.0 * s_['mem_used'] / s_['mem_total']; r.append('memory'); vv['memory'] = '%.0f%%' % v
            if c.njudge('edge.mem', v): c.add('info', o['kind'], x['name'], 'The Edge %s that runs this gateway uses %.0f%% of its memory. Add %s to check the Edge' % (en, v, en), e.get('id', ''))
        ea = edge_alarms(f, e.get('node'), en)
        if hasattr(c, 'ealarm'): c.ealarm(en, e.get('id', ''), ea)      # Edge 알람은 결과 위 Edge 머리에 한 번만(같은 Edge의 SR 카드마다 되풀이하지 않는다)
        else:
            for m, raw in ea: c.add('info', o['kind'], x['name'], m, e.get('id', ''), tech=raw)
        if not r: raise RuntimeError('NSX did not return the CPU and memory usage of %s' % en)
        # 한 틀로 만들어 화면 번역(ko.js 패턴)이 문장 전체에 맞게. 못 읽은 값은 '-'
        return '%s (NSX API, about 1 minute old): busiest DPDK core %s, busiest service core %s, memory %s' % (en, vv.get('DPDK core', '-'), vv.get('service core', '-'), vv.get('memory', '-'))
    if W('edge'): c.item(o, 'Edge resources this gateway uses', 'For reference: an Edge over the NSX alarm thresholds is shown as Info. Add the Edge to check it', edge)


# ── 게이트웨이 인터페이스
def lif(c, x):
    f, ip = c.f, x['edge']; en = x.get('edge_name') or ip
    o = c.obj('Gateway interface', '%s / %s' % (x.get('router', ''), x['name']), x['id']); b = {}
    srs, hwhy = edgesr.edge_srs(f, {'ip': ip})
    st = next((s for s in (srs or []) if s['sr'] == x.get('sr')), {}); own = x.get('ha') == 'Distributed'
    stby = not own and st.get('edge_ha') == 'Standby'
    hunk = '' if own or st.get('edge_ha') else (hwhy or 'this gateway is not in the router list of %s' % en)      # FO-12 같은 부류: HA 상태를 못 읽었으면 Standby가 아니라고 단정하지 않는다
    o['sub'] = '%s · %s' % (en, 'Distributed' if own else st.get('edge_ha') or '?')
    def state():
        q = next((p for p in all_ports(js(f.cli(ip, 'get logical-router %s interfaces | json' % x['sr']))) if p.get('ifuuid') == x['lif']), None)
        if not q: raise RuntimeError('The interface is no longer on %s. Sync the inventory' % en)
        if q.get('admin') == 'down': c.add('info', o['kind'], o['name'], 'Administratively down', x['id'])
        elif q.get('op_state') != 'up' and not stby and not (q.get('ptype') == 'backplane' and q.get('peer') in (ZERO, None)):
            if hunk: c.add('unk', o['kind'], o['name'], 'Operational state %s, but the HA state of %s could not be read (%s), so it is not known whether this is the Standby Edge, where Tier-1 interfaces are down by design' % (q.get('op_state'), en, str(hunk)[:160]), x['id'], 'drop')
            else: c.add('bad', o['kind'], o['name'], 'Operational state %s' % q.get('op_state'), x['id'], 'drop')
        ips = [z for z in q.get('ipns') or [] if ':' not in z]
        return '%s, admin %s, operational %s%s%s' % (q.get('ptype'), q.get('admin'), q.get('op_state'), ', ' + ', '.join(ips) if ips else '', ' (Standby: down by design on the Standby Edge, not judged)' if stby and q.get('op_state') != 'up' else '')
    def cnt():
        g0, c0 = f.sample(x); time.sleep(2); g1, c1 = f.sample(x)
        d = {k[2:]: c1[k] - c0.get(k, c1[k]) for k in c1 if k.startswith('d:') and k[2:] not in ('rx_drops', 'tx_drops') and c1[k] - c0.get(k, c1[k]) > 0}
        n = judge_drops(c, o, o['name'], d, x['id'], 'drop')
        return '+%d forwarding drops in 2 s, Rx +%d, Tx +%d packets' % (n, c1.get('rx_packets', 0) - c0.get('rx_packets', 0), c1.get('tx_packets', 0) - c0.get('tx_packets', 0))
    def fw():
        r = rules(f, ip, x['lif']); z = fw_counts(f, ip, x.get('router', ''))
        dr = [i for i, a, _ in r['fw'] if a in ('drop', 'reject', 'block')]
        return '%d firewall rules (last %s), %d NAT rules, %d load balancer rules, %d connections on %s' % (len(r['fw']), r['fw'][-1][1] if r['fw'] else 'none', len(r['nat']), r['lbnat'], z.get('conn', 0), x.get('router', '')) + (', drop or reject rules %d (hits %d)' % (len(dr), sum(r['hits'].get(i, 0) for i in dr)) if dr else '')
    if c.W('i.st'): c.item(o, 'Interface state', 'Up (not judged on the Standby Edge)', state, 'drop')
    if c.W('i.cnt'):
        if stby: c.skip(o, 'Interface drops', 'Standby on %s. Traffic passes on the Edge where %s is Active' % (en, x.get('router', '')))
        else: c.item(o, 'Interface drops', 'No increase in forwarding drops in 2 s (firewall drops shown as Info)', cnt, 'drop')
    if c.W('i.fw'):
        if not x.get('gfw'): c.skip(o, 'Firewall and NAT on this interface', 'Gateway firewall and NAT are not applied to this interface')
        else: c.item(o, 'Firewall and NAT on this interface', 'For reference: rules applied on the Edge and their hits', fw, 'rules')


# ── Edge 물리 포트
def pport(c, x):
    f, P = c.f, parents(c.f); e = P.get(x['id'], (None,))[0] or {}; ip = x['edge']; en = e.get('name') or ip
    o = c.obj('Edge physical port', x['name'], x['id']); o['sub'] = en; b = {}
    def link():
        p = next((z for z in js(f.cli(ip, 'get physical-ports | json')) if z.get('name') == x['name']), None)
        if not p: raise RuntimeError('%s is no longer on %s' % (x['name'], en))
        b['p'] = p; use = not (p.get('interface_in_use') == 'no' or p.get('polling_status') == 'inactive'); lk = str(p.get('link', p.get('link_status', '?'))).lower()
        if use and lk != 'up': c.add('bad', o['kind'], x['name'], 'Link %s' % lk, x['id'], 'ports')
        return ('Link %s, %s, %s duplex, MTU %s' % (lk, p.get('speed', '?'), p.get('duplex', '?'), p.get('mtu', '?'))) if use else 'Not in use (link %s)' % lk
    def drop():
        s0 = f.pstat(ip, {'name': x['name']}); time.sleep(2); s1 = f.pstat(ip, {'name': x['name']}); t = 0
        for k in ('rx_errors', 'tx_drops', 'rx_misses', 'rx_nombufs'):
            d = num(s1.get(k, 0)) - num(s0.get(k, 0))
            if d > 0: t += d; c.add('bad', o['kind'], x['name'], '%s +%d in 2 s' % (k, d), x['id'], 'ports', 'rx_misses and rx_nombufs mean the DPDK cores did not take packets in time')
        return '+%d in 2 s (Rx errors, Rx missed, no buffer, Tx drops)' % t
    if c.W('p.link'): c.item(o, 'Link, speed and duplex', 'Up when in use', link, 'ports')
    if c.W('p.drop'): c.item(o, 'Drops and errors', 'No increase in 2 s', drop, 'ports')


# ── 로드 밸런서
def lb(c, x):
    f, P = c.f, parents(c.f); e = P.get(x['id'], (None,))[0] or {}; ip = x['edge']; en = e.get('name') or ip
    o = c.obj('Load balancer', x['name'], x['id']); b = {}
    t = f.cli(ip, 'get load-balancer %s status' % x['lb']); t = '' if str(t or '').strip().startswith('%') else t; d = b['d'] = dict((k.strip(), v.strip()) for k, _, v in (l.partition(':') for l in t.splitlines()) if v)
    ha = str(d.get('LR-HA-State', '')).capitalize(); stby = ha == 'Standby'; o['sub'] = '%s · %s' % (en, ha or '?')
    def st():
        if not d.get('LB-State'): raise RuntimeError('The Edge did not return the load balancer state')
        if d.get('Enabled') == 'True' and d.get('LB-State') != 'ready': c.add('bad', o['kind'], x['name'], 'LB state %s' % d.get('LB-State'), x['id'])
        for a in open_alarms(f, [x.get('lb')], ('load_balancer',)): c.add('bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', o['kind'], x['name'], V._un(f, a.get('description') or a.get('event_type', '')), x['id'], '', '', True)
        alarm_basis(c, o, x)
        return '%s, LB-State %s, %s %s' % ('Enabled' if d.get('Enabled') == 'True' else 'Disabled', d.get('LB-State'), en, ha)
    def vs():
        L = V.lb_vs(f, x)['rows']
        for v in L:
            if str(v[3]['v']).lower() not in ('up', 'disabled'): c.add('bad', o['kind'], x['name'], 'Virtual server %s (%s:%s) %s' % (v[0], v[1], v[2], v[3]['v']), x['id'], 'vs')
        return 'Up %d/%d' % (sum(str(v[3]['v']).lower() == 'up' for v in L), len(L)) if L else V.lb_none(f, x, 'virtual servers')      # 0개 읽음 = 구성에도 없을 때만 정상
    def pool():
        L = V.lb_pool(f, x)['rows']; I = lambda v: int(v) if str(v).isdigit() else None
        for p in L:
            dn = str(p[1]['v']).lower() not in ('up', 'disabled')
            if dn or I(p[2]) is not None and I(p[3]) is not None and I(p[3]) < I(p[2]): c.add('bad' if dn else 'warn', o['kind'], x['name'], 'Pool %s %s: of %s members, %s are Up' % (p[0], p[1]['v'], p[2], p[3]), x['id'], 'hc')
        return 'Pools up %d/%d, members up %d/%d' % (sum(str(p[1]['v']).lower() == 'up' for p in L), len(L), sum(I(p[3]) or 0 for p in L), sum(I(p[2]) or 0 for p in L)) if L else V.lb_none(f, x, 'pools')
    if c.W('l.st'): c.item(o, 'Load balancer state', 'Enabled, LB-State ready', st)
    for k, n, fn, vw in (('l.vs', 'Virtual servers', vs, 'vs'), ('l.pool', 'Pools and members', pool, 'hc')):
        if not c.W(k): continue
        if stby: c.skip(o, n, 'Standby on %s. Virtual servers and pools run on the Edge where this load balancer is Active. Add %s on that Edge to check this' % (en, x['name']))
        else: c.item(o, n, 'All up (disabled ones are not faults)', fn, vw)


# ── 호스트 쪽 개체
def _hostof(c, x):
    P = parents(c.f); h = P.get(x['id'], (None,))[0] or {}
    if h.get('nossh'): raise RuntimeError(h['nossh'])
    return h


def vmnic(c, x):
    f = c.f; h = _hostof(c, x); o = c.obj('Physical NIC', x['name'], x['id']); o['sub'] = h.get('name', x.get('host', ''))
    def link():
        r = [l.split() for l in f.ssh('host', x['host']).run('localcli network nic list').splitlines()[2:]]; z = next((l for l in r if l and l[0] == x['name']), None)
        if not z or len(z) < 7: raise RuntimeError('%s was not in the NIC list' % x['name'])
        if z[4] != 'Up': c.add('bad', o['kind'], x['name'], 'Link %s (uplink of a switch)' % z[4], x['id'], 'nic')
        return 'Admin %s, link %s, %s Mbit/s, %s duplex' % (z[3], z[4], z[5], z[6])
    def drop():
        _, a = f.sample(x); time.sleep(3); _, b_ = f.sample(x); t = 0
        for k in ('d:Rx drops', 'd:Tx drops', 'd:Errors'):
            d = b_.get(k, 0) - a.get(k, 0)
            if d > 0: t += d; c.add('warn', o['kind'], x['name'], '%s +%d in 3 s' % (k[2:], d), x['id'], 'nic')
        return '+%d in 3 s, Rx +%d, Tx +%d packets' % (t, b_.get('rx_packets', 0) - a.get('rx_packets', 0), b_.get('tx_packets', 0) - a.get('tx_packets', 0))
    if c.W('n.link'): c.item(o, 'Link, speed and duplex', 'Up', link, 'nic')
    if c.W('n.drop'): c.item(o, 'Drops and errors', 'No increase in 3 s', drop, 'nic')


def port(c, x, pre, kind):
    f = c.f; h = _hostof(c, x); nme = '%s.%s' % (x['vm'], x['name']) if x.get('vm') else x['name']
    o = c.obj(kind, nme, x['id']); o['sub'] = h.get('name', x.get('host', ''))
    def con():
        t = f.ssh('host', x['host']).run('vsish -e cat /net/portsets/%s/ports/%s/status' % (x['portset'], x['port']))
        m = re.search(r'flags:\s*0x[0-9a-f]+\s*->\s*([A-Z_ ]+)', t)
        if not m: raise RuntimeError('The host did not return the switch port status of %s' % nme)
        fl = m.group(1).split()
        if 'CONNECTED' not in fl: c.add('bad', o['kind'], nme, 'Not connected to the switch port (%s)' % ' '.join(fl), x['id'], 'port')
        elif 'ENABLED' not in fl: c.add('bad', o['kind'], nme, 'Switch port not enabled (%s)' % ' '.join(fl), x['id'], 'port')
        pg = re.search(r'portCfg:(.*)', t)
        return '%s, port group %s' % ('Connected' if 'CONNECTED' in fl else 'Not connected', pg.group(1).strip() if pg else '?')
    def drop():
        _, a = f.sample(x); time.sleep(3); _, b_ = f.sample(x); t = 0
        for k in [k for k in b_ if k.startswith('d:')]:
            d = b_[k] - a.get(k, b_[k])
            if d > 0: t += d; c.add('warn', o['kind'], nme, '%s +%d in 3 s' % (k[2:], d), x['id'], 'port', 'Receive buffer shortage means the guest did not take packets in time. Check the guest CPU and the vNIC ring size' if 'buffer' in k or 'ring' in k else '')
        return '+%d in 3 s, Rx +%d, Tx +%d packets' % (t, b_.get('rx_packets', 0) - a.get('rx_packets', 0), b_.get('tx_packets', 0) - a.get('tx_packets', 0))
    if c.W(pre + '.con'): c.item(o, 'Port connection', 'Connected and enabled', con, 'port')
    if c.W(pre + '.drop'): c.item(o, 'Drops and receive buffers' if kind == 'vNIC' else 'Drops', 'No increase in 3 s', drop, 'port')


def nv(v, f):
    """값 하나를 문장에 넣는다. 읽지 못한 값(None)은 0이 아니라 '—'(QA OPS9-N2)"""
    return '—' if v is None else f % v


def vm(c, x):
    f = c.f; o = c.obj('VM', x['name'], x['id']); h = parents(f).get(x['id'], (None,))[0] or {}; o['sub'] = h.get('name', ''); b = {}
    def st():
        t = c.syn()
        if x.get('on') is False: c.add('info', o['kind'], x['name'], 'Powered off', x['id'])
        return ('Powered on' if x.get('on') is not False else 'Powered off') + (' (synced %s)' % t if t else '')
    def rd():
        if 'g' not in b: b['g'] = f.vcsample(x)
        return b['g']
    def res():
        g = rd(); r = g.get('CPU Ready/vCPU %')
        if r is not None and r >= 10: c.add('bad', o['kind'], x['name'], 'CPU ready %.1f%% per vCPU' % r, x['id'])
        elif r is not None and r >= 5: c.add('warn', o['kind'], x['name'], 'CPU ready %.1f%% per vCPU' % r, x['id'])
        if g.get('CPU used %') is None and g.get('Memory used %') is None and r is None: raise RuntimeError('vCenter returned no CPU or memory value for this object')      # QA FO-05(같은 부류): 0%로 보이지 않게
        if o['kind'] == 'VM' and r is None: c.add('unk', o['kind'], x['name'], 'CPU ready could not be read from vCenter, so it is not judged', x['id'])      # QA OPS9-N2: 값이 없으면 0%(정상)가 아니라 확인하지 못함
        return 'CPU used %s, CPU ready %s per vCPU, memory used %s (vCenter, last 20 s)' % (nv(g.get('CPU used %'), '%.0f%%'), nv(r, '%.1f%%'), nv(g.get('Memory used %'), '%.0f%%'))      # QA OPS9-N2: 읽지 못한 값은 0이 아니라 '—'
    def net():
        g = rd()
        if all(g.get(k) is None for k in ('Rx Mbps', 'Tx Mbps', 'Rx dropped pps', 'Tx dropped pps')): raise RuntimeError('vCenter returned no network value for this object')
        dr, dt = g.get('Rx dropped pps'), g.get('Tx dropped pps'); d = None if dr is None and dt is None else (dr or 0) + (dt or 0)
        if d is None: c.add('unk', o['kind'], x['name'], 'vCenter did not provide drop counters, so dropped packets are not judged', x['id'])      # QA OPS12-N2: 드롭 카운터가 없으면(없음 · -1) 정상이 아니라 확인하지 못함
        if d: c.add('warn', o['kind'], x['name'], 'Dropped packets: Rx %s, Tx %s per second' % (nv(dr, '%.1f'), nv(dt, '%.1f')), x['id'])
        return 'Rx %s, Tx %s, dropped %s packets per second (vCenter, last 20 s)' % (nv(g.get('Rx Mbps'), '%.1f Mbit/s'), nv(g.get('Tx Mbps'), '%.1f Mbit/s'), nv(d, '%.1f'))      # QA OPS9-N2: 읽지 못한 값은 0이 아니라 '—'
    if c.W('m.st'): c.item(o, 'Power state', 'Powered on', st)
    if x.get('on') is False:
        for k, n in (('m.res', 'CPU ready and memory'), ('m.net', 'Network drops')):
            if c.W(k): c.skip(o, n, 'The VM is powered off')
        return
    if c.W('m.res'): c.item(o, 'CPU ready and memory', 'CPU ready below 5% per vCPU (VMware performance guidance, not a vCenter alarm)', res)
    if c.W('m.net'): c.item(o, 'Network drops', 'No dropped packets in the last 20 s', net)


def run(c, x):
    k = x['kind']
    if k == 'sr': return sr(c, x)
    if k == 'lif': return lif(c, x)
    if k == 'pport': return pport(c, x)
    if k == 'lb': return lb(c, x)
    if k == 'vmnic': return vmnic(c, x)
    if k == 'vnic': return port(c, x, 'v', 'vNIC')
    if k == 'vmk': return port(c, x, 'k', 'VMkernel adapter')
    if k == 'vm': return vm(c, x)
    raise ValueError('Health Check does not read this kind of object')
