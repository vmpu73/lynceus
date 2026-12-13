"""Drop Reasons(패킷 폐기 원인) — 대상 종류별 방식. 2026-12-07 NSX 4.2.3 · ESX 8.0.3 시험 실측으로 정한 것만 쓴다.

대상            방식                                     근거(NSX 4.2.3 시험)
host            pktcap-uw --capture Drop (호스트 전체)    tools2.drops
vmnic           --capture Drop --uplink <vmnic>          uplink 하나 지정 → 그 uplink 의 SourcePort 만 남음
vmk             --capture Drop --vmk <vmk>               허용됨(시작 문구 'The name of the vmk is vmk0.')
vnic            --capture Drop --switchport <port>       VM vNIC 포트 지정 → 그 포트의 폐기만('VXLAN Module Drop')
  + DFW         vsipioctl getfilterstat · getrules -s    DFW가 버린 패킷은 Drop 지점에 잡히지 않는다(룰 3117이 5개 버리는 동안 --capture Drop 0개,
                                                         PreDVFilter 5개 · PostDVFilter 0개). 그래서 DFW는 룰별 · 사유별 카운터 증가로 보인다
edge · sr · lif · pport   카운터 두 번 읽기(패킷 캡처 아님)  Edge(DPDK)에는 Drop 캡처 지점이 없다: admin CLI 'start capture'와 dpd.ctl 명령 목록에 폐기 지점이 없음.
                                                         ping 으로 ARP 없는 주소에 3개 → 그 세그먼트의 downlink 인터페이스 tx_drop_no_arp +3
"""
import concurrent.futures as cf
import re
import time
import urllib.parse

import tools2
from devices import js

HOSTK = ('host', 'vmnic', 'vmk', 'vnic')
EDGEK = ('edge', 'sr', 'lif', 'pport')
KINDS = HOSTK + EDGEK + ('vm',)
EDGE_SECS = (3, 30)
MAX_GFW = 20          # Edge 전체를 고르면 Gateway Firewall 카운터를 읽는 인터페이스 수 상한(인터페이스마다 CLI 한 번)
MAX_FILTERS = 64      # 호스트 전체를 고르면 DFW 카운터를 읽는 vNIC 수 상한
MAX_RULES = 50        # vNIC 하나의 DROP · REJECT 룰을 NSX에서 찾는 수 상한(고객 환경은 룰이 수만 개: 이 vNIC에 실제 적용된 룰만, 그것도 상한까지)
MAX_RSTAT = 20        # NSX Manager 룰 통계 API를 부르는 룰 수 상한


# ───────────── 대상
def resolve(f, x):
    """트리 개체 → 실행 방식. vm 은 vNIC 이 하나일 때만 그 vNIC 으로"""
    k = x.get('kind')
    if k == 'vm':
        v = [c for c in x.get('children') or [] if c.get('kind') == 'vnic']
        if len(v) != 1: raise ValueError('This VM has %d vNICs. Select one vNIC in the tree' % len(v))
        x = v[0]; k = 'vnic'
    if k not in HOSTK + EDGEK: raise ValueError('Select an ESX host, an uplink (vmnic), a VMkernel port, a vNIC, an Edge, a gateway, an interface or an Edge physical port')
    if k in EDGEK:
        if not x.get('ip') and not x.get('edge'): raise ValueError('The Edge of %s is not known. Read the inventory again' % x.get('name'))
        return {'mode': 'counters', 'x': x, 'edge': x.get('ip') if k == 'edge' else x['edge']}
    hip = x['ip'] if k == 'host' else x.get('host')
    if k in ('vmnic', 'vmk') and not re.match(r'^[A-Za-z0-9_.:-]{1,64}$', str(x.get('name') or '')): raise ValueError('Unexpected device name %r from the inventory' % str(x.get('name'))[:40])      # C-04
    sel = {'host': '', 'vmnic': '--uplink %s' % x['name'], 'vmk': '--vmk %s' % x['name'], 'vnic': '--switchport %s' % x.get('port', '')}[k]
    if k == 'vnic' and not str(x.get('port', '')).isdigit(): raise ValueError('The switch port of %s is not known. Read the host again' % x.get('name'))
    return {'mode': 'capture', 'x': x, 'host': hip, 'sel': sel}


def label(f, x):
    k = x.get('kind')
    if k == 'vnic': return '%s.%s' % (x.get('vm', ''), x.get('name', ''))
    if k in ('vmnic', 'vmk'): return '%s %s' % (x.get('host_name') or x.get('host', ''), x['name'])
    if k in ('lif', 'pport', 'sr'):
        e = next((z for z in (getattr(f, 'tree_', None) or {}).get('edges', []) if z.get('ip') == x.get('edge')), {})
        return '%s %s' % (e.get('name') or x.get('edge', ''), x['name'])
    return x.get('name', '')


# ───────────── 카운터 설명: 무엇이 · 왜 · 무엇을 확인
#  (공식) 이름 그대로 뜻이 드러나는 카운터. (추론) 표시한 것은 이름과 시험 관찰로 쓴 뜻이다
HINT = [
    (r'tx_drop_no_arp$', 'No ARP reply for the next hop or the destination, so the gateway could not send the packet. Check that the destination or next hop is up and answers ARP on this segment (for example, when pinging an unused address).'),
    (r'rx_drop_no_route$', 'No route matched the destination. Check the forwarding table of this gateway and route advertisement from Tier-1 to Tier-0.'),
    (r'_drop_firewall$', 'The gateway firewall dropped the packet. This is a rule decision, not a fault: check the gateway firewall rules and their hit counts.'),
    (r'_drop_blocked$', 'The interface is blocked. On an Active/Standby gateway the Standby Edge blocks its interfaces, so increases there are expected; on the Active Edge check the interface admin state.'),
    (r'rx_drop_dst_unsupported$', 'The packet was addressed to the gateway itself for a service it does not offer (inference from the counter name). Usually harmless background traffic.'),
    (r'rx_drop_ipv6$', 'IPv6 packets arrived on an interface without IPv6 forwarding. Harmless unless IPv6 is expected here.'),
    (r'rx_drop_proto_unsupported$', 'A protocol the gateway does not handle arrived for the gateway itself. Usually harmless.'),
    (r'rx_drop_l4port_unsupported$', 'A packet to a TCP or UDP port the gateway does not listen on. Usually harmless (scans, stale sessions).'),
    (r'rx_drop_ttl_exceeded$', 'TTL reached zero: a routing loop or a path longer than the TTL. Check for a loop with traceroute.'),
    (r'tx_drop_frag_needed$', 'The packet was larger than the MTU of the next interface and had Don\'t Fragment set. Check the MTU on the path (TEP MTU test).'),
    (r'_frag_(error|timeout)$', 'Fragments could not be put back together. Check the MTU on the path.'),
    (r'rx_drop_rpf_check$', 'Unicast reverse path forwarding: the source address is not reachable back through this interface. Check asymmetric routing or the uRPF mode of the interface.'),
    (r'rx_drop_malformed$', 'Malformed packets. Check the sender.'),
    (r'_drop_no_mem$', 'The datapath ran out of packet memory. Check the Edge memory pool and CPU.'),
    (r'_drop_rate_limit$', 'A rate limit dropped the packet (for example the punt rate to the slow path). Check the Edge CPU and the traffic sent to the gateway itself.'),
    (r'_drop_ipsec', 'IPsec dropped the packet (no SA, no VTI or a policy). Check the IPsec session state.'),
    (r'rx_drop_no_receiver$', 'Multicast without a receiver. Harmless unless multicast is expected.'),
    (r'tx_drop_no_linked$', 'No linked router port to send to (inference from the counter name). Check the Tier-1 to Tier-0 link.'),
    (r'tx_drop_non_ip$', 'A non-IP frame could not be sent on a routed port. Usually harmless.'),
    (r'tx_drop_service_insert$', 'Service insertion dropped the packet. Check the partner service.'),
    (r'^rx_misses$', 'The receive ring of the port was full: packets arrived faster than the datapath cores took them. Check Edge CPU (Per-core processing) and the ring size.'),
    (r'^rx_nombufs$', 'No packet buffer was free when a packet arrived. Check the Edge memory pool.'),
    (r'^rx_errors$', 'Receive errors reported by the driver. Check the virtual or physical NIC.'),
    (r'^tx_drops$', 'Transmit queue full: the port could not send fast enough. Check link speed and congestion.'),
    (r'^rx_drop_no_match$', 'Frames whose destination MAC belongs to no interface on this Edge (flooded traffic). Usually harmless background traffic.'),
    (r'^Rx (Dropped|Missed Errors)$', 'The NIC dropped received frames, usually because its receive ring was full. Check the ring size and CPU of the host.'),
    (r'^Rx (CRC|Frame|Length|Fifo|Over) Errors$', 'Frame errors on the wire. Check the cable, transceiver and physical switch port.'),
    (r'^Rx Errors$', 'Receive errors reported by the driver. Check the cable, transceiver and physical switch port.'),
    (r'^Tx (Dropped|Errors|Aborted Errors|Carrier Errors|Fifo Errors)$', 'The NIC could not send frames. Check the link and the physical switch port.'),
    (r'^dropped(Rx|Tx)$', 'The virtual switch port dropped packets. Run the Drop capture on this port to see the reason.'),
    (r'(1st|2nd) ring is full$|running out of buffers$', 'The receive ring of the vNIC was full: the guest did not take packets fast enough. Check the vmxnet3 ring size in the guest and the VM CPU ready time.'),
    (r'dropped|discarded|failure', 'The vNIC backend dropped packets. See the counter name for the cause.'),
    (r'^match drop rule', 'A DFW rule with the action Drop matched. The rule table below shows which rule.'),
    (r'^state-mismatch$|^  ?3wh error$|^ *seqno', 'The DFW dropped TCP packets that did not fit the connection state (handshake or sequence number). Look for asymmetric paths, long idle sessions or a stale connection.'),
    (r'^memory$', 'The DFW could not allocate memory for a connection. Check DFW memory (host tab DFW memory).'),
    (r'^icmp error$', 'The DFW dropped ICMP errors that match no connection.'),
    (r'^Failed TCP sequence number$|^Failed TCP handshake match$|^Failed TCP strict flags$|^Failed expected (syn )?state$', 'The gateway firewall dropped TCP packets that did not fit the connection state. Look for asymmetric routing through different Edges.'),
    (r'^Failed (maximum|connection limit|state limit|NAT connection limit)', 'A connection or state limit was reached. Check the gateway firewall flood protection and connection counts.'),
    (r'^Drop by LB$', 'The load balancer dropped the packet. Check the virtual server state and the LB error log.'),
    (r'^(Input|Output) packets dropped$', 'Packets dropped by the gateway firewall (rule Drop or Reject, or a state failure above).'),
    (r'^Failed', 'The gateway firewall dropped the packet for the reason in its name.'),
]
POLICY = re.compile(r'_drop_firewall$|^match drop rule|^(Input|Output) packets dropped$|^v[46] (drop|reject)')
QUIET = re.compile(r'_drop_blocked$|rx_drop_dst_unsupported$|rx_drop_ipv6$|rx_drop_proto_unsupported$|rx_drop_l4port_unsupported$|rx_drop_no_receiver$|tx_drop_non_ip$|^rx_drop_no_match$')


def hint(name):
    for rx, t in HINT:
        if re.search(rx, name): return t
    return ''


def cls(name):
    """forward(전달 문제) · policy(정책 결정) · quiet(대개 배경 트래픽)"""
    return 'policy' if POLICY.search(name) else 'quiet' if QUIET.search(name) else 'forward'


# ───────────── ESX 쪽 카운터
PNIC = re.compile(r'^\s*((?:Rx|Tx) (?:Dropped|Errors|Missed Errors|CRC Errors|Frame Errors|Length Errors|Fifo Errors|Over Errors|Aborted Errors|Carrier Errors))\s*:\s*(\d+)\s*$')
KV = re.compile(r'^\s*([^:]+?)\s*:\s*(\d+)\s*$')
VMX = re.compile(r'drop|ring is full|out of buffers|fail|discarded|receive error|stopped', re.I)
RULE_S = re.compile(r'^rule\s+(\d+)\s+at\s+\d+,\s*(\d+)\s+evals,\s*(\d+)\s+hits,\s*(\d+)\s+sessions,\s*in\s+(\d+)\s+out\s+(\d+)\s+pkts')
RULE_T = re.compile(r"^\s*rule\s+(\d+)\s+at\s+\d+\s+(in|out|inout)\s+.*?\s(accept|drop|reject|punt|redirect|do_not_redirect)(\s+with log)?(?:\s+tag\s+'([^']*)')?;\s*$")


def host_cmd(x, rules=False):
    """한 번에 읽는 카운터 명령. 구역마다 '@@종류:이름' 머리"""
    k, P = x['kind'], []
    if k == 'vmnic': P.append(('pnic', x['name'], 'vsish -e cat /net/pNics/%s/stats' % x['name']))
    if k in ('vmk', 'vnic'): P.append(('port', x['name'], 'vsish -e cat /net/portsets/%s/ports/%s/clientStats' % (x['portset'], x['port'])))
    if k == 'vnic':
        for z in ('rxSummary', 'txSummary'): P.append(('vmx', z, 'vsish -e cat /net/portsets/%s/ports/%s/vmxnet3/%s' % (x['portset'], x['port'], z)))
        if x.get('filter'):
            P.append(('fs', x['filter'], 'vsipioctl getfilterstat -f %s' % x['filter'])); P.append(('rs', x['filter'], 'vsipioctl getrules -f %s -s' % x['filter']))
            if rules: P.append(('rt', x['filter'], 'vsipioctl getrules -f %s' % x['filter']))
    if k == 'host':
        for c in x.get('children') or []:
            if c.get('kind') == 'vmnic': P.append(('pnic', c['name'], 'vsish -e cat /net/pNics/%s/stats' % c['name']))
        for v in vnics(x)[:MAX_FILTERS]: P.append(('fs', v['filter'], 'vsipioctl getfilterstat -f %s' % v['filter']))
    return '; '.join('echo "@@%s:%s"; %s 2>&1' % (a, b, c) for a, b, c in P)


def vnics(h):
    return [c for v in h.get('children') or [] if v.get('kind') == 'vm' for c in v.get('children') or [] if c.get('kind') == 'vnic' and c.get('filter')]


def filterstat(txt):
    """vsipioctl getfilterstat → {카운터: 값}. PACKETS 구역의 v4/v6/L2 drop · reject(IN/OUT)와 DROP REASON 구역"""
    o, sec = {}, ''
    for l in (txt or '').splitlines():
        s = l.strip()
        m = re.match(r'^(PACKETS|BYTES|DROP REASON|MISCELLANEOUS|FILTER INFO)\b', s)
        if m and not KV.match(l): sec = m.group(1); continue      # 'PACKETS    IN    OUT' 처럼 머리 뒤에 열 이름이 붙는다(NSX 4.2.3 시험 출력)
        if sec == 'PACKETS':
            m = re.match(r'^(v4|v6|L2) (drop|reject):\s+(\d+)\s+(\d+)$', s)
            if m: o['%s %s in' % (m.group(1), m.group(2))] = int(m.group(3)); o['%s %s out' % (m.group(1), m.group(2))] = int(m.group(4))
        elif sec == 'DROP REASON':
            m = KV.match(l)
            if m: o[m.group(1).strip()] = int(m.group(2))
    return o


def rulestat(txt):
    """vsipioctl getrules -s → {룰 ID: [hits, in, out]}(같은 룰이 여러 줄이면 더한다)"""
    o = {}
    for l in (txt or '').splitlines():
        m = RULE_S.match(l.strip())
        if m:
            a = o.setdefault(m.group(1), [0, 0, 0]); a[0] += int(m.group(3)); a[1] += int(m.group(5)); a[2] += int(m.group(6))
    return o


def ruletext(txt):
    """vsipioctl getrules → {룰 ID: {'dir','action','log','tag'}}"""
    o = {}
    for l in (txt or '').splitlines():
        m = RULE_T.match(l)
        if m and m.group(1) not in o: o[m.group(1)] = {'dir': m.group(2), 'action': m.group(3), 'log': bool(m.group(4)), 'tag': m.group(5) or ''}
    return o


def host_parse(txt):
    """'@@종류:이름' 구역 → {(종류, 이름): {카운터: 값}}. rs 는 룰 통계, rt 는 룰 본문"""
    o, cur, buf = {}, None, []
    def put():
        if not cur: return
        t = '\n'.join(buf); a, b = cur
        if a == 'pnic': o[cur] = {m.group(1): int(m.group(2)) for m in map(PNIC.match, buf) if m}
        elif a == 'port': o[cur] = {m.group(1).strip(): int(m.group(2)) for m in map(KV.match, buf) if m and 'dropped' in m.group(1).lower()}
        elif a == 'vmx': o[cur] = {m.group(1).strip(): int(m.group(2)) for m in map(KV.match, buf) if m and VMX.search(m.group(1)) and 'size' not in m.group(1)}
        elif a == 'fs': o[cur] = filterstat(t)
        elif a == 'rs': o[cur] = rulestat(t)
        elif a == 'rt': o[cur] = ruletext(t)
    for l in (txt or '').splitlines():
        m = re.match(r'^@@(\w+):(.*)$', l)
        if m: put(); cur, buf = (m.group(1), m.group(2)), []
        else: buf.append(l)
    put(); return o


def delta(a, b, where, src):
    """두 번 읽은 {카운터: 값} → 늘어난 것만 행으로(줄었으면 재시작: 넣지 않는다)"""
    o = []
    for k, v in (b or {}).items():
        if not isinstance(v, int) or k not in (a or {}): continue
        d = v - a[k]
        if d > 0: o.append({'where': where, 'src': src, 'name': k, 'd': d, 'total': v, 'cls': cls(k), 'hint': hint(k)})
    return o


SRC = {'pnic': 'Physical NIC (vsish pNics stats)', 'port': 'Switch port (vsish clientStats)', 'vmx': 'vNIC backend (vsish vmxnet3)', 'fs': 'DFW filter (vsipioctl getfilterstat)'}


def host_counters(f, x, A, B, secs):
    rows, unread = [], []
    for key, b in B.items():
        a = A.get(key)
        if key[0] in ('rs', 'rt'): continue
        if a is None: continue
        if key[0] in ('pnic', 'port', 'vmx', 'fs') and not b: unread.append({'what': '%s %s' % (SRC[key[0]], key[1]), 'why': 'No counter was returned'}); continue
        w = key[1]
        if key[0] == 'fs': w = _fname(x, key[1])
        elif key[0] in ('port', 'vmx'): w = label(f, x)
        rows += delta(a, b, w, SRC[key[0]])
    return rows, unread


def _fname(x, flt):
    if x.get('kind') == 'vnic': return '%s.%s' % (x.get('vm', ''), x.get('name', ''))
    for v in vnics(x):
        if v['filter'] == flt: return '%s.%s' % (v.get('vm', ''), v.get('name', ''))
    return flt


def dfw_rules(f, x, A, B):
    """vNIC 한 개의 DFW: 이 vNIC 필터에 실제 적용된 룰 중 DROP · REJECT 룰만(vsipioctl getrules). 창 안 증가(호스트 실시간)와
    NSX Manager 룰 통계(누적, Manager가 모아 두는 값이라 늦게 바뀐다)를 붙인다. 상한을 넘으면 '확인하지 못함'"""
    flt = x.get('filter')
    if not flt: return {'none': 'This vNIC has no DFW filter (DFW does not apply to it, for example an Edge VM or a VM in the exclusion list)'}
    rt, r0, r1 = B.get(('rt', flt)) or {}, A.get(('rs', flt)) or {}, B.get(('rs', flt)) or {}
    if not rt or not r1: return {'unread': 'The DFW rules of this vNIC could not be read (vsipioctl getrules returned no rules)'}
    blk = [i for i, r in rt.items() if r['action'] in ('drop', 'reject')]
    out = {'filter': flt, 'applied': len(rt), 'block': len(blk), 'rules': [], 'notes': []}
    for i in blk:
        b, a = r1.get(i), r0.get(i)
        if not b: continue
        d = [max(0, b[n] - a[n]) for n in range(3)] if a else [0, 0, 0]
        out['rules'].append({'id': i, 'action': rt[i]['action'].upper(), 'dir': rt[i]['dir'], 'log': rt[i]['log'], 'tag': rt[i]['tag'], 'd_hits': d[0], 'd_in': d[1], 'd_out': d[2], 'hits': b[0], 'in': b[1], 'out': b[2]})
    out['rules'].sort(key=lambda r: (-(r['d_in'] + r['d_out']), -(r['in'] + r['out'])))
    look = out['rules'][:MAX_RULES]
    if len(out['rules']) > MAX_RULES: out['notes'].append('Names were looked up for the first %d of %d Drop or Reject rules; the rest are shown by ID only' % (MAX_RULES, len(out['rules'])))
    try:
        meta = rule_meta(f, [r['id'] for r in look])
        for r in look: r.update(meta.get(r['id'], {}))
    except Exception as e: out['notes'].append('Rule names were not read from NSX Manager: %s' % (str(e)[:160] or type(e).__name__))
    st = [r for r in look if r.get('path')][:MAX_RSTAT]
    if len([r for r in look if r.get('path')]) > MAX_RSTAT: out['notes'].append('NSX Manager rule statistics were read for %d rules (limit); the others are not checked' % MAX_RSTAT)
    def one(r):
        try:
            j = f.nsx.get('/policy/api/v1%s/statistics' % r['path'])
            s = ((j.get('results') or [{}])[0].get('statistics') or {})
            r['nsx_hits'], r['nsx_pkts'] = s.get('hit_count'), s.get('packet_count')
        except Exception as e: r['nsx_err'] = str(e)[:120] or type(e).__name__
    if st:
        with cf.ThreadPoolExecutor(4) as p: list(p.map(one, st))
    return out


def rule_meta(f, ids):
    """룰 ID → 이름 · 정책(섹션) · 경로. NSX 검색 한 번에 25개씩(전체 룰을 훑지 않는다)"""
    o = {}
    for n in range(0, len(ids), 25):
        q = 'resource_type:Rule AND rule_id:(%s)' % ' OR '.join(str(int(i)) for i in ids[n:n + 25])
        j = f.nsx.get('/policy/api/v1/search/query?query=%s&included_fields=path,display_name,rule_id,action,parent_path,logged' % urllib.parse.quote(q))
        for r in j.get('results') or []:
            pp = r.get('parent_path') or ''
            o[str(r.get('rule_id'))] = {'name': r.get('display_name', ''), 'policy': pp.rsplit('/', 1)[-1], 'path': r.get('path', ''), 'nsx_action': r.get('action', '')}
    return o


def host_run(f, x, h, b, jobs=None, who=''):
    """ESX 쪽: 카운터(전) → Drop 캡처 → 카운터(후). 캡처 자체는 tools2.drops"""
    t = resolve(f, x); x = t['x']; s = f.ssh('host', t['host'])
    cmd = host_cmd(x); A, B, cerr = {}, {}, ''
    try: A = host_parse(s.run(cmd, timeout=40, ok=None))
    except Exception as e: cerr = str(e)[:200] or type(e).__name__
    j = tools2.drops(f, h, b, jobs, who, t['sel'])
    if not cerr:
        try: B = host_parse(s.run(host_cmd(x, rules=True), timeout=40, ok=None))
        except Exception as e: cerr = str(e)[:200] or type(e).__name__
    j['target'] = {'kind': x['kind'], 'id': x.get('id'), 'name': label(f, x), 'host': h['name'], 'sel': t['sel']}
    j['mode'] = 'capture'
    if t['sel']: j['ports_note'] = 'Only drops whose source port is this port (pktcap-uw %s). A packet on its way to this port that is dropped earlier carries the port it came in on, so also run on the whole host when nothing is found here' % t['sel']
    if cerr: j['cunread'] = [{'what': 'Drop counters', 'why': cerr}]; j['counters'] = []
    else: j['counters'], j['cunread'] = host_counters(f, x, A, B, j.get('elapsed') or 0)
    if x['kind'] == 'vnic' and not cerr: j['dfw'] = dfw_rules(f, x, A, B)
    if x['kind'] == 'host':
        n = len(vnics(x)); j['dfw_scope'] = {'n': n, 'read': min(n, MAX_FILTERS)}
    j['dfw_note'] = 'Packets dropped by the distributed firewall (DFW) do not appear at the Drop capture point. DFW drops are shown from the DFW counters below.'
    if any(r['cls'] != 'policy' and r['cls'] != 'quiet' for r in j['counters']) and j.get('sev') == 'ok': j['sev'] = 'warn'
    if j.get('dfw') and any(r['d_in'] + r['d_out'] for r in j['dfw'].get('rules') or []) and j.get('sev') == 'ok': j['sev'] = 'info'
    return j


# ───────────── Edge 쪽 카운터(패킷 캡처 아님)
def _ports(txt):
    t = js(txt)
    return t if isinstance(t, list) else [p for v in (t.values() if isinstance(t, dict) else []) for p in ((v.get('ports') or []) if isinstance(v, dict) else [])]


def edge_snap(f, ip, x, lifs, pps, gfws):
    o, err = {}, []
    try:
        for p in _ports(f.cli(ip, 'get logical-router interfaces stats | json', timeout=90)):
            u = p.get('ifuuid')
            if lifs is not None and u not in lifs: continue
            if p.get('ptype') in ('cpu', 'blackhole'): continue
            o[('lif', u)] = ({k: v for k, v in (p.get('stats') or {}).items() if isinstance(v, int) and ('drop' in k or k.endswith(('frag_error', 'frag_timeout'))) and k not in ('rx_drops', 'tx_drops')}, p.get('name') or '', p.get('ptype') or '', p.get('lrouter') or '')
    except Exception as e: err.append({'what': 'Interface counters', 'why': str(e)[:200] or type(e).__name__})
    for n in pps:
        try:
            s = js(f.cli(ip, 'get physical-port %s stats verbose | json' % n, timeout=40)); q = s.get('queues') or []
            c = {k: s[k] for k in ('rx_misses', 'rx_nombufs', 'rx_errors', 'rx_drop_no_match') if isinstance(s.get(k), int)}
            c['tx_drops'] = sum(z.get('tx_drops', 0) for z in q) if q else s.get('tx_drops', 0)
            o[('pp', n)] = (c, n, 'physical port', '')
        except Exception as e: err.append({'what': 'Physical port %s' % n, 'why': str(e)[:200] or type(e).__name__})
    for u, nm in gfws:
        try:
            s = js(f.cli(ip, 'get firewall %s interface stats | json' % u, timeout=40)).get('total-stats') or {}
            o[('gfw', u)] = ({k: v for k, v in s.items() if isinstance(v, int) and (k.startswith('Failed') or k in ('Drop by LB', 'Drop by IPsec policy', 'Input packets dropped', 'Output packets dropped', 'Input IPv6 packets dropped', 'Output IPv6 packets dropped'))}, nm, 'gateway firewall', '')
        except Exception as e: err.append({'what': 'Gateway firewall %s' % nm, 'why': str(e)[:200] or type(e).__name__})
    return o, err


WHAT = {'lif': 'Counters of interface %s', 'pp': 'Counters of physical port %s', 'gfw': 'Counters of gateway firewall %s'}
SRCE = {'lif': 'Interface counter (get logical-router interfaces stats)', 'pp': 'Physical port (get physical-port stats verbose)', 'gfw': 'Gateway firewall (get firewall interface stats)'}


def edge_run(f, x, b):
    t = resolve(f, x); x = t['x']; ip = t['edge']; k = x['kind']
    secs = max(EDGE_SECS[0], min(EDGE_SECS[1], int(b.get('secs') or 10)))
    idx = getattr(f, 'idx', {}) or {}
    L = [z for z in list(idx.values()) if z.get('kind') == 'lif' and z.get('edge') == ip]
    if k == 'lif': L = [x]
    elif k == 'sr': L = [z for z in L if z.get('sr') == x.get('sr')]
    lifs = None if k == 'edge' else ({z['lif'] for z in L} if k in ('lif', 'sr') else set())
    if k == 'pport': pps = [x['name']]
    elif k == 'edge':
        try: pps = [p.get('name') for p in js(f.cli(ip, 'get physical-ports | json', timeout=40)) if p.get('name') and (p.get('interface_in_use') != 'no')]
        except Exception: pps = [z['name'] for z in idx.values() if z.get('kind') == 'pport' and z.get('edge') == ip]
    else: pps = []
    G = [(z['lif'], z['name']) for z in L if z.get('gfw') and k != 'pport']
    notes = []
    if len(G) > MAX_GFW: notes.append('Gateway firewall counters were read for %d of %d interfaces (limit). Select a gateway or an interface to see the others' % (MAX_GFW, len(G))); G = G[:MAX_GFW]
    names = {z['lif']: z for z in L}
    t0 = time.time(); A, e0 = edge_snap(f, ip, x, lifs, pps, G); t1 = time.time()
    time.sleep(max(0, secs - (t1 - t0)))
    B, e1 = edge_snap(f, ip, x, lifs, pps, G); el = round(time.time() - t0, 1)
    rows, cmp_ = [], set()
    for key, (c, nm, pt, lr) in B.items():
        if key not in A: continue
        cmp_.add(key)
        z = names.get(key[1]) or {}
        w = '%s (%s%s)' % (nm or key[1][:8], pt, ', ' + z['router'] if z.get('router') else '') if key[0] == 'lif' else nm if key[0] == 'pp' else '%s (gateway firewall)' % nm
        rows += [dict(r, lif=key[1] if key[0] in ('lif', 'gfw') else '') for r in delta(A[key][0], c, w, SRCE[key[0]])]
    rows.sort(key=lambda r: ({'forward': 0, 'policy': 1, 'quiet': 2}[r['cls']], -r['d']))
    fw = sum(r['d'] for r in rows if r['cls'] == 'forward'); pol = sum(r['d'] for r in rows if r['cls'] == 'policy')
    unread = e0 + [e for e in e1 if e not in e0]
    # QA B-5: 비교하지 못한 것(고른 인터페이스가 Edge 출력에 없음 · 한 번만 읽힘)은 '증가 없음 ok'가 아니라 '못 읽음'
    want = ({('lif', u) for u in lifs} if lifs else set()) | {('pp', n) for n in pps} | {('gfw', u) for u, _ in G}
    for key in sorted(want - cmp_):
        nm = (names.get(key[1]) or {}).get('name') or key[1]
        if key not in A and key not in B and key[0] == 'lif' and not e0 and not e1: unread.append({'what': WHAT[key[0]] % nm, 'why': 'Not in the Edge output (get logical-router interfaces stats). The interface may have been removed or moved; sync the inventory'})
        elif (key in A) != (key in B): unread.append({'what': WHAT[key[0]] % nm, 'why': 'Read only once of the two readings, so no increase could be computed'})
    for key in sorted((set(A) ^ set(B)) - want):
        unread.append({'what': WHAT[key[0]] % ((A.get(key) or B.get(key))[1] or key[1]), 'why': 'Read only once of the two readings, so no increase could be computed'})
    ename = next((z.get('name') for z in (getattr(f, 'tree_', None) or {}).get('edges', []) if z.get('ip') == ip), ip)
    sev = 'warn' if fw else 'info' if pol else 'unknown' if unread or not cmp_ else 'ok'
    return {'mode': 'counters', 'target': {'kind': k, 'id': x.get('id'), 'name': label(f, x), 'edge': ename}, 'secs': secs, 'elapsed': el, 'counters': rows, 'cunread': unread,
            'sev': sev, 'forward': fw, 'policy': pol, 'read': len(cmp_), 'notes': notes, 't': time.time(),
            'note': 'Counters read twice, %d s apart. The Edge datapath (DPDK) has no drop capture point, so these are the reasons the Edge counts, not captured packets.' % secs}


def run(f, x, b, jobs=None, who='', host=None):
    t = resolve(f, x)
    if t['mode'] == 'counters': return edge_run(f, x, b)
    return host_run(f, x, host, b, jobs, who)
