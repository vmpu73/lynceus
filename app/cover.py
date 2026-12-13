"""개체 범위 넓히기(cover-n1): 한 종류 장비만 받던 진단을 같은 서비스를 이루는 개체 전체로.

모두 읽기 전용이다(GET · get 명령 · esxcfg-vmknic -l · nsxdp-cli … list · vCenter 성능 값). 장비 설정을 바꾸는 명령 · API는 없다.
  VMkernel 'TEP · overlay'   ESX  esxcfg-vmknic -l · nsxdp-cli bfd sessions list(이 TEP 의 세션만)  + NSX transport node 상태(상대 이름)
  Gateway 'HA · failover'   NSX  Manager HA 상태(edgesr.ha_now) · Edge 'get logical-router <SR> high-availability history state details'(이 게이트웨이가 있는 Edge 전부, edgesr.history)
  Gateway 'BFD'             Edge get bfd-sessions | json — 이 게이트웨이 인터페이스 주소에서 시작하는 세션만
  세그먼트 · Tier-0 · Tier-1  NSX  GET <path>/state · realized-state/realized-entities?intent_path · search SegmentPort(페이지, 세는 것은 result_count) · /api/v1/alarms
  Edge VM 의 호스트           vCenter  VM runtime.host · 20초 실시간 값(VM cpu.ready · cpu.costop, 호스트 cpu.usage · cpu.coreUtilization)
  NSX Manager CLI            Manager SSH(admin, NSX 계정) get 명령 — Edge CLI 와 같은 검사(cmdlib.nsx_get)
규모: 세그먼트 포트 수천 개는 수를 API 가 센 값(result_count)으로 보이고 행은 앞 PORT_ROWS 개만, 실현 상태 행 · 알람 행도 상한이 있다."""
import concurrent.futures as cf
import re
import time
import urllib.parse

import edgesr
import inspect_ as I
import neterr

PORT_ROWS, REAL_ROWS, ALARM_ROWS, EH_MAX = 500, 300, 300, 8
V = lambda s, v: {'!': s, 'v': v}
OKS = ('success', 'in_sync', 'realized', 'up', 'connected')


def _st(s):
    s0 = str(s or '')
    return V('ok' if s0.lower() in OKS else 'unk' if s0.lower() in ('', 'unknown', 'in_progress', 'pending', 'uninitialized') else 'bad', s0.replace('_', ' ').title() if s0 else 'Unknown')


def _names(f):
    """transport node ID(노드 UUID) · TEP 주소 → 트리 개체(이름 · ID)"""
    en = {}
    for k in ('edges', 'hosts', 'mgr'):
        for d in (getattr(f, 'tree_', None) or {}).get(k, []):
            if d.get('node'): en[d['node']] = d
    return en


def tep_peers(f):
    """TEP 주소 → {'id', 'name', 'kind'} (NSX transport node 상태, tools2.tn_teps 60초 보관)"""
    import tools2
    en = _names(f); o = {}
    try: m = tools2.tn_teps(f)
    except Exception: return o
    for nd, L in m.items():
        x = en.get(nd)
        for _, a, _ in L: o[a] = {'id': x['id'], 'name': x['name'], 'kind': x.get('kind')} if x else {'id': '', 'name': nd[:8], 'kind': ''}
    return o


# ───────────────────────── VMkernel: TEP · overlay
VMK_RE = re.compile(r'^(vmk\d+)\s+(.*?)\s+(IPv4|IPv6)\s+(\S+)\s+(\S+)\s+(?:(\S+)\s+)?([0-9a-fA-F:]{17})\s+(\d+)\s+(\d+)\s+(true|false)\s+(\S+(?:,\s*\S+)*)\s+(\S+)\s*$')


def parse_vmknic(t):
    """esxcfg-vmknic -l → [{'vmk','pg','fam','ip','mask','mtu','on','type','stack'}] (ESX 8.0.3 형식, IPv6 줄은 브로드캐스트 칸이 없다)"""
    o = []
    for l in (t or '').splitlines():
        m = VMK_RE.match(l.strip())
        if m: o.append({'vmk': m.group(1), 'pg': m.group(2).strip(), 'fam': m.group(3), 'ip': m.group(4), 'mask': m.group(5), 'mtu': int(m.group(8)), 'on': m.group(10) == 'true', 'type': m.group(11), 'stack': m.group(12)})
    return o


def vmk_tep(f, x):
    """VMkernel 개체 탭 'TEP · overlay': 이 vmk 가 오버레이 TEP(vxlan netstack)인지, 주소 · MTU, 이 TEP 에서 시작하는 BFD 세션(상대 장비 이름 · 상태).
    화면은 결과의 'tep' 로 'MTU 시험' · 'Geneve 캡처' 바로가기를 만든다"""
    sh = f.ssh('host', x['host']); out = sh.run('esxcfg-vmknic -l', timeout=30)
    L = [z for z in parse_vmknic(out) if z['vmk'] == x['name']]
    if not L: raise RuntimeError('%s is not in esxcfg-vmknic -l on %s (removed, or the output format is not recognised)' % (x['name'], x.get('host_name') or x['host']))
    info = [[z['vmk'], z['fam'], z['ip'], z['mask'], z['mtu'], z['stack'], 'Yes' if z['on'] else 'No', z['pg']] for z in L]
    sec = [{'title': 'Interface', 'cols': ['Interface', 'Family', 'IP address', 'Netmask', 'MTU', 'Network stack', 'Enabled', 'Port group or port'], 'rows': info, 'num': [4], 'note': 'esxcfg-vmknic -l on the host'}]
    tep = [z for z in L if z['stack'] == 'vxlan']
    if not tep:
        return {'sections': sec, 'tep': None, 'find': [('info', '%s is on the %s network stack, not the overlay (vxlan) stack: it is not an NSX TEP, so tunnel BFD and the TEP MTU test do not apply.' % (x['name'], L[0]['stack']))]}
    ips = {z['ip'] for z in tep}; P = tep_peers(f); rows, peers, F = [], [], []
    b = I.hbfd(f, {'ip': x['host']})
    for r in b['rows']:
        if r[0] not in ips: continue
        p = P.get(r[1]) or {}; st = r[2] if isinstance(r[2], dict) else V('unk', str(r[2]))
        rows.append([r[1], p.get('name') or 'Not in this NSX inventory', st, r[3], r[4], r[5], r[6]])
        peers.append({'ip': r[1], 'id': p.get('id') or '', 'name': p.get('name') or r[1], 'state': st.get('v')})
        if st.get('!') != 'ok': F.append(('bad', 'Tunnel BFD from %s to %s (%s) is %s, diagnostic %s' % (r[0], r[1], p.get('name') or 'unknown device', st.get('v'), r[3] or '-')))
    sec.append({'title': 'Tunnel BFD sessions from this TEP', 'cols': ['Remote TEP', 'Peer', 'State', 'Diagnostic', 'Flaps', 'Rx', 'Tx'], 'rows': rows, 'num': [4, 5, 6],
                'note': b.get('note') or ('nsxdp-cli bfd sessions list on the host, sessions whose local TEP is %s. A host keeps a tunnel only to TEPs it shares an overlay segment with.' % ', '.join(sorted(ips)))})
    if not rows: F.append(('info', 'No tunnel BFD session starts at this TEP: the host has no running VM on an overlay segment shared with other transport nodes, or the tunnels are not up.'))
    return {'sections': sec, 'tep': {'ip': sorted(ips)[0], 'ips': sorted(ips), 'vmk': x['name'], 'mtu': tep[0]['mtu'], 'host': _vmk_host(x.get('id', '')), 'peers': peers}, 'find': F}


def _vmk_host(i):
    """'[px]vmk:<node>:vmk10' → '[px]host:<node>'"""
    m = re.match(r'^(.*?)vmk:([^:]+):(vmk\d+)$', i or '')
    return '%shost:%s' % (m.group(1), m.group(2)) if m else ''


# ───────────────────────── Gateway(SR): HA · failover, BFD
def _edge(f, x):
    return next((y for y in (getattr(f, 'tree_', None) or {}).get('edges', []) if y.get('ip') == x.get('edge')), None)


def sr_ha(f, x):
    """Gateway 개체 탭 'HA · failover': 이 게이트웨이의 HA 상태를 Edge 마다(NSX Manager 지금 값) + 이 게이트웨이의 HA 이력(이 게이트웨이가 있는 Edge 전부 · Edge 노드 이력 · NSX HA 알람).
    운영자는 Edge 가 아니라 게이트웨이 단위로 'HA 가 언제 왜 넘어갔나'를 묻는다. Edge Failover analysis 가 켜져 있으면 화면이 그 Edge 로 가는 단추를 만든다(결과의 'fo')"""
    e = _edge(f, x)
    if not e: raise RuntimeError('The Edge of this gateway is not in the inventory. Sync the inventory')
    h = edgesr.ha_now(f, x); lr = h.get('lr') or edgesr.lr_of(f, x)
    now = [[n['name'], _st_ha(n['state']), 'NSX Manager'] for n in h.get('nodes') or []]
    if not now: now = [[e['name'], _st_ha(h.get('now') or x.get('ha') or ''), 'Last inventory sync' + (' (%s)' % h['why'] if h.get('why') else '')]]
    sec = [{'title': 'HA state now', 'cols': ['Edge', 'HA state', 'Read from'], 'rows': now, 'num': [], 'note': 'State of this gateway on every Edge that hosts it.' if h.get('src') == 'manager' else 'NSX Manager could not be read, so the state at the last inventory sync is shown.'}]
    F = []
    if lr:
        d = edgesr.history_b(f, e, gw=lr)
        R = [r for r in d.get('rows') or [] if r.get('kind') in ('state', 'alarm', 'observed', 'node')][:400]
        sec.append({'title': 'HA history of this gateway', 'cols': ['Time', 'Edge', 'State', 'Event', 'Reason', 'Source'], 'num': [],
                    'rows': [[time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['t'])), r.get('edge') or '', _st_ha(r.get('state') or r.get('to') or ''), r.get('event') or ('%s → %s' % (r.get('from'), r.get('to')) if r.get('from') else ''), r.get('reason') or '', r.get('src') or ''] for r in R],
                    'note': ' '.join([d.get('unread') or ''] + list(d.get('notes') or [])).strip() or 'Edge HA history of this gateway on all its Edges, Edge node history and NSX HA alarms, newest first (Edge time, shown in the Lynceus time zone).'})
        if d.get('unread'): F.append(('unk', d['unread']))
        ch = [r for r in R if r.get('kind') == 'state' and r['t'] > time.time() - 86400]
        if ch: F.append(('warn', '%d HA state changes of this gateway in the last 24 hours. Open Failover analysis on the Edge to see what changed first.' % len(ch)))
    else: F.append(('unk', 'The NSX router of this gateway is not known from the last sync, so its HA history could not be read. Sync the inventory'))
    eds = [{'id': n.get('edge_id'), 'name': n['name'], 'state': n['state']} for n in h.get('nodes') or [] if n.get('edge_id')] or [{'id': e['id'], 'name': e['name'], 'state': h.get('now') or ''}]
    return {'sections': sec, 'find': F, 'fo': {'on': __import__('edgefo').enabled(), 'edges': eds, 'lr': lr}}


def _st_ha(s):
    s = str(s or '')
    return V('ok' if s == 'Active' else 'idle' if s == 'Standby' else 'unk' if s in ('', 'Unknown', 'Sync', 'Init') else 'bad', s or 'Unknown')


def sr_bfd(f, x):
    """Gateway 개체 탭 'BFD': 이 Edge 의 BFD 세션 가운데 이 게이트웨이 인터페이스(업링크 · 서비스 인터페이스) 주소에서 시작하는 것 — BGP · 정적 경로 BFD.
    인터페이스 주소를 인벤토리에서 모두 알지 못하면 세션을 이 게이트웨이에 붙이지 못하므로 'BFD 를 쓰지 않는다'고 단정하지 않고,
    붙이지 못한 down 세션을 숨기지 않는다(QA S-1)"""
    lifs = [c for c in x.get('children') or [] if c.get('kind') == 'lif']
    ips = {str(c.get('ip') or '').split('/')[0] for c in lifs if c.get('ip')} - {''}
    noip = [c.get('name') or c.get('id') or '?' for c in lifs if not str(c.get('ip') or '').split('/')[0]]
    t = I.bfd(f, {'ip': x['edge']}); rows = [r for r in t['rows'] if r[1] in ips]
    down = lambda r: isinstance(r[3], dict) and r[3].get('!') != 'ok'
    F = [('bad', 'BFD to %s from %s is %s (%s)' % (r[2], r[1], (r[3] or {}).get('v') if isinstance(r[3], dict) else r[3], r[6] or '-')) for r in rows if down(r)]
    note = 'get bfd-sessions on %s, sessions that start at the interfaces of this gateway (%s).' % ((_edge(f, x) or {}).get('name') or x['edge'], ', '.join(sorted(ips)) or 'none')
    other = [r for r in t['rows'] if r[1] not in ips]
    if noip or not lifs:
        F.append(('unk', 'The address of interface %s of this gateway is not in the inventory, so BFD sessions could not be matched to this gateway. Sync the inventory, or see the BFD tab of the Edge.' % ', '.join(noip[:5]) if noip else
                  'The interfaces of this gateway are not in the inventory, so BFD sessions could not be matched to this gateway. Sync the inventory, or see the BFD tab of the Edge.'))
        od = [r for r in other if down(r)]
        if od: F.append(('warn', '%d BFD sessions on this Edge are not up and could not be matched to an interface of this gateway: %s.' % (len(od), '; '.join('%s → %s %s' % (r[1], r[2], (r[3] or {}).get('v')) for r in od[:5]))))
    if not rows: note += ' No BFD session on this Edge starts at these addresses. BFD is used only where it is enabled for a BGP neighbor or a static route. Tunnel (TEP) BFD of the Edge is on the BFD tab of the Edge.'
    return {'cols': t['cols'], 'rows': rows, 'num': t['num'], 'note': note, 'find': F}


# ───────────────────────── 세그먼트 · Tier-0 · Tier-1 진단 탭
def _kind(path):
    """경로 전체 일치(lstruct.policy_kind). 부분 문자열로 고르면 '/../../api/v1/node/users?x=/segments/' 같은 값이 NSX 임의 GET 이 된다(QA B-6)"""
    import lstruct
    try: return lstruct.policy_kind(path)
    except ValueError: return ''


def _lucene(v):
    """NSX search 질의의 따옴표 안 값: 역슬래시 · 큰따옴표를 이스케이프한다"""
    return str(v).replace('\\', '\\\\').replace('"', '\\"')


def _q(f, p): return edgesr.cached(f, 'cov:' + p, 20, lambda: f.nsx.get(p))


def realized(f, path):
    """실현 상태(realized state): 의도(intent) 경로 하나가 만든 실현 개체마다 상태 · 런타임 상태 · 오류"""
    j = _q(f, '/policy/api/v1/infra/realized-state/realized-entities?intent_path=' + urllib.parse.quote(path, safe='/'))
    R = j.get('results') or []
    rows = [[re.sub(r'^Realized', '', z.get('entity_type') or ''), z.get('display_name') or z.get('id') or '', _st(z.get('state')), (_st(z.get('runtime_status')) if str(z.get('runtime_status') or '').upper() in ('SUCCESS', 'ERROR', 'FAILED', 'FAILURE') else str(z.get('runtime_status') or '').replace('_', ' ').title()),
             time.strftime('%Y-%m-%d %H:%M:%S', time.localtime((z.get('last_realization_timestamp') or 0) / 1000)) if z.get('last_realization_timestamp') else '',
             '; '.join(str(e.get('error_message') or e) for e in z.get('alarms') or [])[:300]] for z in R[:REAL_ROWS]]
    bad = [r for r in rows if r[2]['!'] == 'bad' or r[5]]
    return rows, len(R), bad


def lobj(f, path, tab):
    """세그먼트 · Tier-0 · Tier-1 개체 화면의 진단 탭. tab: status · ports · alarms. 열 때만 NSX Manager 를 읽는다(GET만, 20초 보관)"""
    k = _kind(path)
    if not k: raise ValueError('Not a segment or gateway path')
    if tab not in ('status', 'ports', 'alarms'): raise ValueError('Unknown query item')
    if tab == 'status': return _status(f, path, k)
    if tab == 'ports': return _ports(f, path, k)
    if tab == 'alarms': return _alarms(f, path, k)
    raise ValueError('Unknown query item')


def _status(f, path, k):
    sec, F = [], []
    st = None
    try:
        st = _q(f, '/policy/api/v1%s/state' % path)
        s = st.get('tier1_state') or st.get('tier0_state') or st
        top = s.get('state') or (st.get('tier0_status') or {}).get('state') or ''
        det = s.get('details') or []
        M = _htn(f) if any('/host-transport-nodes/' in str(z.get('sub_system_id')) for z in det) else None
        rows = [['Overall', '', _st(top)]] + [[str(z.get('sub_system_type') or '').replace('TransportNode', 'Transport node'), _tn_name(f, z.get('sub_system_id') or '', M), _st(z.get('state'))] for z in det[:REAL_ROWS]]
        sec.append({'title': 'Configuration state on transport nodes', 'cols': ['Scope', 'Node', 'State'], 'rows': rows, 'num': [],
                    'note': 'GET %s/state: whether NSX pushed this configuration to every transport node that needs it.%s' % (path, ' First %d of %d nodes.' % (REAL_ROWS, len(det)) if len(det) > REAL_ROWS else '')})
        if str(top).lower() not in OKS + ('',): F.append(('bad', 'The configuration of this object is %s on some transport nodes' % str(top).replace('_', ' ')))
    except Exception as e: F.append(('unk', 'The configuration state could not be read: %s' % neterr.short(e, 140)))
    try:
        rows, n, bad = realized(f, path)
        sec.append({'title': 'Realized state', 'cols': ['Realized object', 'Name', 'State', 'Runtime status', 'Last realized', 'Errors'], 'rows': rows, 'num': [],
                    'note': 'NSX Manager realized-entities for this intent path.%s' % (' First %d of %d.' % (REAL_ROWS, n) if n > REAL_ROWS else '')})
        if bad: F.append(('bad', '%d realized objects are in error or carry an error' % len(bad)))
    except Exception as e: F.append(('unk', 'The realized state could not be read: %s' % neterr.short(e, 140)))
    if k in ('t0', 't1'):
        try:
            import lstruct
            d = lstruct.build(f, path)
            pl = d.get('place') or []
            sec.append({'title': 'Edges of this gateway (service router)', 'cols': ['Edge', 'HA state'], 'rows': [[{'v': p['edge'], 'obj': p.get('obj') or p.get('id') or ''}, _st_ha(p.get('state'))] for p in pl], 'num': [],
                        'note': 'HA mode %s%s. Select an Edge to open it.' % (d.get('ha_mode') or '-', ' · ' + d['failover'] if d.get('failover') else '') if pl else 'This gateway has no service router on an Edge (distributed only).'})
            if pl and not any(p.get('state') == 'Active' for p in pl): F.append(('bad', 'No Edge is Active for this gateway'))
            return {'sections': sec, 'find': F, 'place': [{'edge': p['edge'], 'id': p.get('id'), 'obj': p.get('obj'), 'state': p.get('state')} for p in pl]}
        except Exception as e: F.append(('unk', 'The Edges of this gateway could not be read: %s' % neterr.short(e, 140)))
    return {'sections': sec, 'find': F}


def _tn_name(f, sid, M=None):
    """configuration state 의 sub_system_id(Policy transport node 경로) → 인벤토리 이름. Edge: Edge 클러스터 멤버 번호로, 호스트: Policy host transport node 의 unique_id 로"""
    if '/edge-nodes/' in sid:
        try:
            import lstruct
            r = lstruct.edge_names(f, edgesr.config(f), sid)(sid)
            if r and r.get('name'): return r['name']
        except Exception: pass
        return 'Edge ' + sid.rsplit('/', 1)[-1]
    v = sid.rsplit('/', 1)[-1]
    if M is not None and v in M: return M[v]
    return re.sub(r'-[0-9a-f]{8}-[0-9a-f-]{27,}.*$', '', v) or v


def _htn(f):
    """Policy host transport node ID → 인벤토리 호스트 이름(60초 보관, 호스트 수천 대여도 페이지 몇 번)"""
    def rd():
        en = _names(f)
        return {h.get('id'): (en.get(h.get('unique_id')) or {}).get('name') or h.get('display_name') or h.get('id') for h in f.nsx.all('/policy/api/v1/infra/sites/default/enforcement-points/default/host-transport-nodes')}
    try: return edgesr.cached(f, 'cov:htn', 60, rd)
    except Exception: return {}


def _ports(f, path, k):
    if k == 'seg':
        q = '/policy/api/v1/search/query?query=' + urllib.parse.quote('resource_type:SegmentPort AND parent_path:"%s"' % _lucene(path)) + '&page_size=1000'
        j = _q(f, q); L = j.get('results') or []; n = j.get('result_count') if isinstance(j.get('result_count'), int) else len(L)
        att = {}
        for p in L:
            t = 'VM' if '.vmx@' in (p.get('display_name') or '') else 'Gateway or service' if (p.get('attachment') or {}).get('type') or not (p.get('attachment') or {}).get('id') else 'VM or container'
            att[t] = att.get(t, 0) + 1      # 화면 번역(QA S-7): 종류 이름을 문장 틀 안에 고정으로 둔다
        rows = [[re.sub(r'\.vmx@.*$', '', p.get('display_name') or p.get('id') or ''), _st(p.get('admin_state')), (p.get('attachment') or {}).get('type') or ('VIF' if (p.get('attachment') or {}).get('id') else ''), p.get('id') or ''] for p in L[:PORT_ROWS]]
        down = [r for r in rows if r[1]['!'] != 'ok']
        return {'sections': [{'title': 'Ports', 'cols': ['Port (VM)', 'Admin state', 'Attachment', 'Port ID'], 'rows': rows, 'num': [],
                              'note': 'Total %d ports (NSX search result_count)%s. Attached to: VM %d, gateway or service %d, VM or container %d.' % (n, '; the first %d are listed' % PORT_ROWS if n > PORT_ROWS else '', att.get('VM', 0), att.get('Gateway or service', 0), att.get('VM or container', 0))}],
                'count': n, 'find': [('warn', '%d ports are administratively down' % len(down))] if down else []}
    import lstruct
    d = lstruct.build(f, path)
    S = d.get('segs') or []; K = (d.get('t1s') or []) + (d.get('vrfs') or [])
    sec = []
    if K: sec.append({'title': 'Connected gateways', 'cols': ['Gateway', 'Type', 'Active on', 'Services'], 'rows': [[{'v': z.get('name'), 'lst': z.get('path')}, z.get('type') or ('VRF' if z.get('vrf') else ''), ', '.join(z.get('active') or []) or ('Distributed only' if z.get('dr_only') else 'No Active Edge'), ', '.join(z.get('svc') or [])] for z in K[:PORT_ROWS]], 'num': [], 'note': '%d gateways' % len(K)})
    sec.append({'title': 'Connected segments', 'cols': ['Segment', 'Type', 'Gateway address', 'VMs'], 'rows': [[{'v': s['name'], 'lst': s.get('path')}, (s.get('kind') or '') + (' ' + s['vlan'] if s.get('vlan') else ''), s.get('gw_ip') or s.get('cidr') or '', s.get('vms')] for s in S[:PORT_ROWS]], 'num': [3],
                'note': '%d segments%s, %d VMs attached. Select a name to open it.' % (len(S), ' (first %d listed)' % PORT_ROWS if len(S) > PORT_ROWS else '', sum(s.get('vms') or 0 for s in S))})
    if d.get('svcif'): sec.append({'title': 'Service interfaces', 'cols': ['Interface', 'Address', 'Segment'], 'rows': [[z['name'], z['ip'], z['seg']] for z in d['svcif']], 'num': [], 'note': ''})
    return {'sections': sec, 'count': len(S), 'find': []}


def _alarms(f, path, k):
    """이 개체(그리고 게이트웨이면 그 서비스 라우터가 있는 Edge)의 열린 NSX 알람"""
    ids, names = set(), set()
    try:
        g = _q(f, '/policy/api/v1' + path); ids |= {g.get('unique_id'), g.get('realization_id'), g.get('id')}; names.add(g.get('display_name') or '')
    except Exception: pass
    try:
        for z in (_q(f, '/policy/api/v1/infra/realized-state/realized-entities?intent_path=' + urllib.parse.quote(path, safe='/')).get('results') or []): ids |= {z.get('unique_id'), z.get('realization_id')}
    except Exception: pass
    ids -= {None, ''}; names -= {''}
    edges = {}
    if k in ('t0', 't1'):
        try:
            import lstruct
            for p in lstruct.build(f, path).get('place') or []:
                e = next((y for y in (getattr(f, 'tree_', None) or {}).get('edges', []) if y.get('id') == p.get('id')), None)
                if e and e.get('node'): edges[e['node']] = e['name']
        except Exception: pass
    L = edgesr.cached(f, 'cov:alarms', 20, lambda: f.nsx.all('/api/v1/alarms?status=OPEN'))
    rows = []
    for a in L:
        me = a.get('entity_id') in ids or any(n and n in (a.get('description') or '') for n in names)
        on = a.get('node_id') in edges or a.get('entity_id') in edges
        if not (me or on): continue
        sev = a.get('severity') or ''
        rows.append([V('bad' if sev in ('CRITICAL', 'HIGH') else 'warn', sev), 'This object' if me else 'Hosting Edge %s' % edges.get(a.get('node_id') or a.get('entity_id'), ''), a.get('feature_display_name') or a.get('feature_name') or '', a.get('event_type_display_name') or a.get('event_type') or '',
                     time.strftime('%Y-%m-%d %H:%M', time.localtime((a.get('_create_time') or a.get('last_reported_time') or 0) / 1000)), {'raw': a.get('description') or '', 'v': (a.get('description') or '')[:300]}, {'raw': a.get('recommended_action') or '', 'v': (a.get('recommended_action') or '')[:300]}])
    rows.sort(key=lambda r: (r[0]['!'] != 'bad', r[1] != 'This object'))
    return {'cols': ['Severity', 'Raised on', 'Feature', 'Alarm', 'Since', 'Details', 'Recommended action'], 'rows': rows[:ALARM_ROWS], 'num': [],
            'note': 'Open NSX alarms whose object is this %s%s.%s' % ({'seg': 'segment', 't0': 'gateway', 't1': 'gateway'}[k], ', and alarms of the Edges that host it' if edges else '', ' First %d of %d.' % (ALARM_ROWS, len(rows)) if len(rows) > ALARM_ROWS else '' if rows else ' None open.')}


# ───────────────────────── Edge VM ↔ ESX 호스트
EVC = ('cpu.ready.summation', 'cpu.costop.summation', 'cpu.usage.average')
EHC = ('cpu.usage.average', 'cpu.coreUtilization.average')


def edge_hosts(f, ids):
    """Edge VM 마다 그 VM 이 올라간 ESX 호스트의 CPU 사용 · 코어 사용과 Edge VM 의 CPU ready · co-stop(vCenter 20초 실시간 값, 최근 1분 = 3개).
    Edge 의 DPDK 코어가 바쁜데 Edge 안에서 원인이 안 보이면 호스트가 vCPU 를 제때 주지 못하는지(ready) 함께 본다. Bare Metal Edge 는 해당 없음"""
    import edgefo
    E = [e for e in (getattr(f, 'tree_', None) or {}).get('edges', []) if e['id'] in ids][:EH_MAX]
    out, byvc = [], {}
    for e in E:
        if e.get('etype') == 'Bare Metal': out.append({'id': e['id'], 'edge': e['name'], 'why': 'Bare Metal Edge: no ESX host'}); continue
        v = edgefo.edge_vm(f, e)
        if not v: out.append({'id': e['id'], 'edge': e['name'], 'why': 'Not found as a VM in the synced vCenter inventory (vCenter not registered, or the VM name differs from the Edge name)'}); continue
        byvc.setdefault(v['vc'], []).append((e, v))
    for vid, L in byvc.items():
        try:
            owner = f.vc_owner(vid) if hasattr(f, 'vc_owner') else f; vc = owner.vcs.get(vid)
            if not vc: raise RuntimeError('vCenter is not registered or stopped')
            pr = vc.objprops('VirtualMachine', [v['mo'] for _, v in L], ['runtime.host', 'config.hardware.numCPU', 'runtime.powerState'])
            hm = sorted({(pr.get(v['mo']) or {}).get('runtime.host') for _, v in L} - {None, ''})
            hp = vc.objprops('HostSystem', hm, ['name', 'summary.hardware.numCpuCores', 'summary.hardware.numCpuThreads']) if hm else {}
            vp = vc.perf('VirtualMachine', [v['mo'] for _, v in L], list(EVC), 3); hpf = vc.perf('HostSystem', hm, list(EHC), 3) if hm else {}
            for e, v in L:
                d = pr.get(v['mo']) or {}; h = d.get('runtime.host'); hd = hp.get(h) or {}; n = int(_num(d.get('config.hardware.numCPU')) or 1)
                ps = vp.get(v['mo']) or {}; hs = hpf.get(h) or {}
                avg = lambda L_: round(sum(L_) / len(L_), 2) if L_ else None
                rdy = avg([z / 20000 * 100 / n for z in ps.get('cpu.ready.summation') or [] if z >= 0]); cst = avg([z / 20000 * 100 / n for z in ps.get('cpu.costop.summation') or [] if z >= 0])
                hu = avg([z / 100 for z in hs.get('cpu.usage.average') or [] if z >= 0]); hc = avg([z / 100 for z in hs.get('cpu.coreUtilization.average') or [] if z >= 0])
                hid = next((y['id'] for y in (getattr(f, 'tree_', None) or {}).get('hosts', []) if y.get('name') == hd.get('name') or y.get('mo') == h), '')
                out.append({'id': e['id'], 'edge': e['name'], 'vm': v['name'], 'power': d.get('runtime.powerState'), 'vcpu': n, 'host': hd.get('name') or h or '', 'host_id': hid,
                            'cores': _num(hd.get('summary.hardware.numCpuCores')), 'threads': _num(hd.get('summary.hardware.numCpuThreads')),
                            'ready': rdy, 'costop': cst, 'host_cpu': hu, 'host_core': hc,
                            'sev': 'bad' if (rdy or 0) >= 10 or (hu or 0) >= 95 else 'warn' if (rdy or 0) >= 5 or (cst or 0) >= 3 or (hu or 0) >= 85 or (hc or 0) >= 90 else 'ok'})
        except Exception as x:
            for e, _ in L: out.append({'id': e['id'], 'edge': e['name'], 'why': 'vCenter could not be read: %s' % neterr.short(x, 140)})
    return {'rows': out, 't': time.time()}


def _num(v):
    try: return float(v.text if hasattr(v, 'text') else v)
    except Exception: return None


# ───────────────────────── NSX Manager CLI(읽기 전용 get)
def mgr_cli(f, x, cmd):
    import cmdlib
    import tools2
    c = cmdlib.nsx_get(cmd)
    s = tools2._mgr_ssh(f, x['ip']); t = time.time()
    o = s.cli(c, timeout=60)
    return {'out': o[-2000000:], 'cost': round(time.time() - t, 2), 'via': 'manager', 'cmd': c}


# ───────────────────────── 등록
def _views():
    """inspect_.VIEWS 에 탭을 더한다(가져올 때 한 번). sr: BGP · Forwarding table 다음에 HA · BFD"""
    sr = I.VIEWS['sr']
    if not any(k == 'ha' for k, _, _ in sr):
        at = next((i + 1 for i, (k, _, _) in enumerate(sr) if k == 'fwd'), len(sr))
        sr[at:at] = [('ha', 'HA · failover', sr_ha), ('bfd', 'BFD', sr_bfd)]
    if not any(k == 'tep' for k, _, _ in I.VIEWS['vmk']): I.VIEWS['vmk'].insert(0, ('tep', 'TEP · overlay', vmk_tep))


_views()


def routes(app, need, ctx):
    """ctx: fab · off · J · audit"""
    fab, off, J, audit = ctx['fab'], ctx['off'], ctx['J'], ctx['audit']

    def ready():
        F = fab()
        if not F.tree_: raise ValueError('Read the inventory first')
        return F

    @need('viewer')
    async def lobj_h(r):
        q = r.query; F = ready(); path = q.get('path', '')
        f = (F.by_px(q.get('inst', '')) if hasattr(F, 'by_px') and q.get('inst') else None) or (F.fabs[0] if hasattr(F, 'fabs') else F)
        return J(await off(lambda: _bounded(lobj, f, path, q.get('tab', 'status'))))

    @need('viewer')
    async def edgehost_h(r):
        F = ready(); ids = [i for i in r.query.get('ids', '').split(',') if i][:EH_MAX]
        if not ids: raise ValueError('Select an Edge')
        return J(await off(edge_hosts, F.of(ids[0]), ids))

    @need('viewer')
    async def teps_h(r):
        """캡처 화면: TEP 인 VMkernel 개체 ID(transport node 상태에서, 장비 접속 없음)"""
        import tools2
        F = ready(); o = []
        for f in (F.fabs if hasattr(F, 'fabs') else [F]):
            try: o += ['%svmk:%s:%s' % (getattr(f, 'px', '') or '', nd, v) for nd, L in (await off(tools2.tn_teps, f)).items() for v, _, _ in L if v.startswith('vmk')]
            except Exception: pass
        return J({'vmk': o})

    @need('operator')
    async def mgrcli_h(r):
        b = await r.json(); F = ready(); x = F.idx.get(str(b.get('id') or ''))
        if not x or x.get('kind') != 'mgr': raise ValueError('Select an NSX Manager node')
        audit(r['u']['name'], 'mgr.cli', node=x['name'], cmd=str(b.get('cmd') or '')[:200])
        return J(await off(mgr_cli, F.of(x), x, b.get('cmd', '')))

    app.router.add_get('/api/cover/lobj', lobj_h); app.router.add_get('/api/cover/edgehost', edgehost_h)
    app.router.add_get('/api/cover/teps', teps_h); app.router.add_post('/api/cover/mgrcli', mgrcli_h)


def _bounded(fn, *a):
    d, why = edgesr.bounded(fn, edgesr.GW_DEADLINE, *a)
    if why: raise RuntimeError('NSX Manager did not answer within %d s. %s' % (edgesr.GW_DEADLINE, edgesr.NSX_ACT))
    return d
