"""대상별 상세 조회. 명령은 모두 읽기 전용이며 대상 값은 NSX · 장비에서 읽어 검증한 것만 쓴다."""
import re
import threading
import weakref
from devices import js, num


def T(cols, rows, n=(), note=''): return {'cols': cols, 'rows': rows, 'num': list(n), 'note': note}
def R(text, note=''): return {'raw': text.strip() or '(no output)', 'note': note}
def up(s): return {'!': 'ok' if str(s).lower() in ('up', 'estab', 'established', 'active', 'connected', 'running', 'stable', 'reach', 'perm') else 'bad', 'v': str(s)}


def bgp_rows(f, ip, sr):
    out = []
    for af, v in js(f.cli(ip, 'get logical-router %s bgp neighbor summary | json' % sr)).items():
        if not isinstance(v, dict): continue
        for n, p in (v.get('peers') or {}).items(): out.append((af, n, p.get('remoteAs'), p.get('state'), p.get('peerUptime'), (p.get('peerBfdStatus') or {}).get('status', 'unused'), p.get('pfxRcd'), p.get('pfxSnt'), v.get('as')))
    return out


def bgp(f, x):
    r = bgp_rows(f, x['edge'], x['sr']); return T(['AF', 'Neighbor', 'Remote AS', 'State', 'Uptime', 'BFD', 'Received prefixes', 'Advertised prefixes', 'Local AS'], [[a, n, b, up(s), t, up(d) if d != 'unused' else d, i, o, l] for a, n, b, s, t, d, i, o, l in r], (6, 7))


def routes(f, x):
    rows = []
    for p, v in js(f.cli(x['edge'], 'get logical-router %s route | json' % x['sr'], timeout=90)).items():
        if not isinstance(v, list): continue
        for e in v:
            for h in e.get('nexthops') or [{}]: rows.append([p, {'b': 'BGP', 'c': 'Connected', 's': 'Static', 't0s': 'T0 Static', 't1s': 'T1 Static', 't1d': 'T1 DNS forwarder', 't1ipsec': 'T1 IPsec local IP', 'isr': 'Inter-SR', 'ivs': 'Inter-VRF static', 't0c': 'T0 Connected', 't1c': 'T1 Connected', 't1l': 'T1 LB VIP', 't1n': 'T1 NAT', 't0n': 'T0 NAT', 't1ls': 'T1 LB SNAT', 'o': 'OSPF'}.get(e.get('protocol'), e.get('protocol')), h.get('ip', ''), h.get('interfaceName', ''), e.get('distance', ''), e.get('metric', ''), 'Selected' if e.get('destSelected') else ''])
            if len(rows) > 5000: return T(['Prefix', 'Type', 'Next Hop', 'Interface', 'AD', 'Metric', ''], rows, (4, 5), 'Truncated at 5,000')
    return T(['Prefix', 'Type', 'Next Hop', 'Interface', 'AD', 'Metric', ''], rows, (4, 5))


_LIF = weakref.WeakKeyDictionary()   # Fabric -> ((id(idx), len(idx)), {lif uuid: name})
_LIFLOCK = threading.Lock()


def lif_names(f):
    """LIF uuid -> interface name, built once per inventory generation instead of scanning the whole
    inventory for every row (Fabric.lif_name walks every object; a forwarding table has thousands of rows).
    index() and restore() replace f.idx and load_host() adds to it, so (id, len) changes whenever the LIFs can change.
    Same result as Fabric.lif_name: the first LIF with that uuid wins, unknown uuids show the first 8 characters."""
    idx = getattr(f, 'idx', None) or {}
    sig = (id(idx), len(idx))
    if callable(getattr(f, 'lifs', None)) and hasattr(f, '_lifg'):      # devices.Fabric keeps the same map itself (built at index time)
        return f._lifm if f._lifg == sig and isinstance(getattr(f, '_lifm', None), dict) else f.lifs()
    with _LIFLOCK:
        c = _LIF.get(f)
        if c and c[0] == sig: return c[1]
    m = {}
    for o in list(idx.values()):
        if o.get('kind') == 'lif' and o.get('lif'): m.setdefault(o['lif'], o['name'])
    with _LIFLOCK: _LIF[f] = (sig, m)
    return m


def lif_name(m, u): u = u or ''; return m.get(u, u[:8])


FWD_MAX = 5000
# 표 머리는 줄 머리에서만 인식한다(CD-N5): 'IPv4 Forwarding Table' 한 줄 그대로, 또는 열 머리 'IP Prefix  Gateway IP'.
# 오류 문장 속의 낱말('% Failed to read IPv4 Forwarding Table: …')은 머리가 아니다. hcobj.rt 도 이 정규식을 쓴다
FWD_HDR = re.compile(r'^[ \t]*(IPv4 Forwarding Table[ \t]*:?[ \t]*$|(IP )?Prefix[ \t]+Gateway IP)', re.M)


UNPARSED = 'unparsed: the output has lines but none could be read in the expected format'      # QA FO-13: 상태 비교가 '항목 없음 · 삭제됨'이 아니라 '비교하지 못함'으로 센다(cmpstate.parse)
PARTLY = 'partly unparsed: %d lines could not be read in the expected format; only the rows read are shown'      # QA OPS10-N2: 일부만 읽은 표의 나머지를 '삭제됨'으로 세지 않게


NOROWS = 'no rows read: the output has no row in the expected format (empty output or header only); rows missing now are not counted as removed'      # QA OPS11-N3: 0행을 '알려진 빈 표'로 보지 않는다(비교에서 이전 행이 전부 삭제로 나오지 않게)
IP4 = r'\b\d{1,3}(?:\.\d{1,3}){3}\b'
def isip(t):
    """IPv4 또는 IPv6 주소 한 개인가(QA OPS11-N3). 시각 14:03:30 은 IPv6 가 아니다"""
    import ipaddress
    try: ipaddress.ip_address(t or ''); return True
    except ValueError: return False
has_ip = lambda l: bool(re.search(IP4, l)) or any(isip(z) for z in re.findall(r'[0-9A-Fa-f]*:[0-9A-Fa-f:]*', l) if z.count(':') >= 2)      # 줄에 TEP 주소(IPv4 · IPv6)가 있는가


def unparsed(rows, miss, any_out=False):
    """표 보기의 읽기 표시(QA FO-13 · OPS10-N1 · N2). miss: 데이터처럼 보이는데(주소 · 접두어가 있는 줄) 행으로 읽지 못한 줄 수.
    any_out: 출력이 있으면 0행만으로도 읽지 못함으로 본다(전달 표처럼 비지 않는 표)"""
    if not rows and (miss or any_out): return UNPARSED
    return PARTLY % miss if miss else ''


def fwd(f, x):
    rows, pre, cut = [], '', False
    o = raw = f.cli(x['edge'], 'get logical-router %s forwarding' % x['sr'], timeout=90)
    if not FWD_HDR.search(raw[:4000]):      # FO-12 같은 부류: 표 머리가 없으면 0행 표가 아니라 읽지 못함
        raise RuntimeError('Forwarding table not recognized (no IPv4 Forwarding Table header): %s' % ((raw.strip().splitlines() or ['empty output'])[0][:120]))
    miss = 0
    for l in raw.splitlines():
        m = re.match(r'(\S*/\d+|\s{8,})\s*([0-9a-f.:]*)\s+(\w+)?\s+([0-9a-f-]{36})\s*(\S*)', l)
        if not m:
            miss += bool(re.match(r'\s*[0-9a-f.:]+/\d{1,3}\b', l)); continue      # 접두어로 시작하는 줄인데 형식이 다르다
        if len(rows) >= FWD_MAX: cut = True; break      # stop parsing at the display limit (a full Internet table has ~1M lines)
        pre = m.group(1).strip() or pre; rows.append([pre, m.group(2), m.group(4), m.group(5)])
    names = lif_names(f)                                  # names only for the rows that are shown
    for r in rows: r[2] = lif_name(names, r[2])
    return T(['Prefix', 'Gateway', 'Interface', 'Gateway MAC'], rows, note='Truncated at 5,000' if cut else unparsed(rows, miss, bool(o.strip())))      # SR 의 전달 표는 비지 않는다(연결 경로가 늘 있다)


def neigh(f, x):
    rows, names = [], lif_names(f)
    for v in js(f.cli(x['edge'], 'get logical-router %s neighbor | json' % x['sr'])).values():
        for a in (v.get('arp') or []) if isinstance(v, dict) else []: rows.append([a.get('ip'), a.get('mac'), a.get('state'), lif_name(names, a.get('ifuuid', '')), (a.get('stats') or {}).get('solicit_out_fail', ''), a.get('last event', '')])
    return T(['IP', 'MAC', 'State', 'Interface', 'ARP request failed', 'Last change (UTC)'], rows, (4,))


def bfd(f, x):
    r = js(f.cli(x['ip'], 'get bfd-sessions | json')); return T(['Type', 'Local', 'Remote', 'State', 'Encapsulation', 'Interval (ms)', 'Diagnostic', 'Last down (UTC)', 'Last up (UTC)'], [[b.get('session_type') or b.get('intf_type'), b.get('local_address'), b.get('remote_address'), up(b.get('state')), b.get('encap') if b.get('encap') not in (None, 'null') else '', b.get('rx_interval'), b.get('diag'), b.get('last_down_time', ''), b.get('last_up_time', '')] for b in r], (5,))


def tunnels(f, x): return T(['Encap', 'Local TEP', 'Remote TEP', 'MTU', 'Admin state', 'Rx packets', 'Tx packets', 'Rx drops', 'Tx drops'], [[t.get('encap'), t.get('local-vtep-ip'), t.get('remote-vtep-ip'), t.get('mtu'), up(t.get('admin')), t['stats'].get('rx_pkts'), t['stats'].get('tx_pkts'), t['stats'].get('rx_drops'), t['stats'].get('tx_drops')] for t in js(f.cli(x['ip'], 'get tunnel-ports | json'))], (3, 5, 6, 7, 8), 'Drops are cumulative since boot')


def ecluster(f, x):
    j = js(f.cli(x['ip'], 'get edge-cluster status | json')); rows = [['Node status', up(j.get('node_status'))], ['Edge HA', '%s (since %s UTC)' % (j.get('ha_state'), j.get('ha_state_since'))], ['Admin state', up(j.get('admin_state'))], ['VTEP', up(j.get('vtep_state'))], ['Overlay', up(j.get('overlay_network'))]] + [[k, up(v)] for k, v in (j.get('service_status') or {}).items()]
    for p in j.get('peers', []): rows += [['Peer Edge %s' % s.get('remote_ip'), up(s.get('state'))] for s in p.get('sessions', [])] + ([['Peer Edge last down (UTC)', p['last_down_time']]] if p.get('last_down_time') else [])
    return T(['Item', 'Value'], rows)


def perf(f, x):
    p = js(f.cli(x['ip'], 'get dataplane perfstats 2')); c = next((z['CpuStats'] for z in p if 'CpuStats' in z), [])
    return T(['Core', 'Utilization', 'Rx pps', 'Tx pps', 'slowpath pps', 'crypto pps', 'intercore pps', 'kni pps', 'Packets per poll'], [[z.get('core')] + [num(z.get(k)) if str(z.get(k))[:1].isdigit() else 'n/a' for k in ('usage', 'rx', 'tx', 'slowpath', 'crypto', 'intercore', 'kni', 'rx_pkts/pollround')] for z in c], range(1, 9), '2-second measurement. slowpath is packets not handled by the fast path, such as new connections')


def flowc(f, x):
    rows = []
    for k, v in js(f.cli(x['ip'], 'get dataplane flow-cache stats | json')).items():
        for z in v if isinstance(v, list) else []: rows.append([k, z.get('core'), z.get('active'), z.get('hit_rate'), z.get('hits'), z.get('misses'), z.get('insertions'), z.get('skipped'), z.get('max_seen_percentage') and round(z['max_seen_percentage'], 1)])
    return T(['Cache', 'Core', 'Used', 'Hit rate', 'Hits', 'Misses', 'Insertions', 'Skipped', 'Max used %'], rows, (4, 5, 6, 7, 8), 'Hits and misses are cumulative')


def mempool(f, x): return T(['Memory pool', 'Size', 'In use', 'Used %', 'Description'], [[z['name'], z['size'], z['in_use_count'], round(100 * z['in_use_count'] / z['size'], 1) if z.get('size') else 0, z.get('description', '')] for z in js(f.cli(x['ip'], 'get dataplane memory stats | json'))], (1, 2, 3))
def efs(f, x):
    """메모리 · 디스크: 요약 카드와 파일 시스템 표(화면 edgesr.js). 원문은 'raw'로 함께 보낸다(상태 비교 · 기간 수집은 이 탭을 쓰지 않는다)"""
    import edgesr
    th = {}
    for k in ('edge.disk', 'edge.mem'):      # 기준 = NSX 알람 정의(edge_disk_usage_* · edge_memory_usage_*), 못 읽으면 문서 기본값 80 / 90
        try:
            import nsxdefs; L = nsxdefs.DEFS.lim(k, nsxdefs.px_of(x.get('id'))); th[k] = (L['w'], L['b'])      # None = NSX 에서 끈 단계 → 판정하지 않음(QA UX4-07, ectopo · envmap · objparse 와 같다)
        except Exception: th[k] = (80, 90)
    d = edgesr.memdisk(f.cli(x['ip'], 'get memory-stats'), f.cli(x['ip'], 'get filesystem-stats'), *th['edge.disk']); d['mw'], d['mb'] = th['edge.mem']
    return d
def ectl(f, x): return R('[Manager]\n' + f.cli(x['ip'], 'get managers') + '\n[Controller]\n' + f.cli(x['ip'], 'get controllers'))
def elog(f, x): return R(f.ssh('edgeroot', x['ip']).run("tail -n 300 /var/log/syslog | grep -vE 'level=\"(INFO|DEBUG)\"'", ok=None), 'Last 300 lines without INFO · DEBUG (UTC)')
def eports(f, x): return T(['Port', 'Link', 'Speed', 'Duplex', 'MAC', 'Rx errors', 'Rx missed', 'No buffer', 'Tx drops'], [[p.get('name'), 'Not in use' if p.get('interface_in_use') == 'no' or p.get('polling_status') == 'inactive' else up(p.get('link', p.get('link_status', '?'))), p.get('speed', ''), p.get('duplex', ''), p.get('mac', '')] + [s.get(k, '') for k in ('rx_errors', 'rx_misses', 'rx_nombufs', 'tx_drops')] for p in js(f.cli(x['ip'], 'get physical-ports | json')) for s in [f.pstat(x['ip'], p)]], (5, 6, 7, 8), 'Errors · drops are cumulative')


def gfw_rules(f, x):
    if not x.get('gfw'): return T(['Rules'], [], (), 'Gateway firewall and NAT are not applied to this interface')
    j = js(f.cli(x['edge'], 'get firewall %s ruleset rules | json' % x['lif'])); st, cur = {}, None
    for l in f.cli(x['edge'], 'get firewall %s ruleset stats' % x['lif']).splitlines():
        m = re.match(r'\s*(Rule ID|Hits|Active connections|Input packets|Output packets|Evaluations)\s*:\s*(\d+)', l)
        if m:
            if m.group(1) == 'Rule ID': cur = st.setdefault(m.group(2), {})
            elif cur is not None: cur[m.group(1)] = int(m.group(2))
    rows = []
    for k, t in (('dnat', 'DNAT'), ('snat', 'SNAT'), ('firewall', 'FW')):
        for r in j.get(k) or []: s = st.get(str(r.get('ruleid')), {}); a = re.search(r'\b(accept|drop|reject|block|pass)\b', r.get('rule', '')); rows.append([t, r.get('ruleid'), r.get('rule'), {'!': 'bad', 'v': a.group(1)} if a and a.group(1) in ('drop', 'reject', 'block') else (a.group(1) if a else ''), s.get('Hits', ''), s.get('Active connections', ''), s.get('Input packets', ''), s.get('Output packets', '')])
    return T(['Type', 'Rule ID', 'Rules', 'Action', 'Hits', 'Active connections', 'Rx packets', 'Tx packets'], rows, (4, 5, 6, 7), 'Rules actually applied on the Edge')


def lifdrop(f, x):
    for v in js(f.cli(x['edge'], 'get logical-router %s interfaces | json' % x['sr'])).values():
        for p in v.get('ports', []):
            if p.get('ifuuid') == x['lif']: return T(['Counter', 'Cumulative'], [[k, {'!': 'bad', 'v': n} if 'drop' in k and n else n] for k, n in sorted(p['stats'].items(), key=lambda z: (not ('drop' in z[0] and z[1]), z[0])) if n or 'drop' not in k], (1,), 'Zero drop counters are omitted')
    return T(['Counter', 'Cumulative'], [])


def blocks(t, head): return [dict((k.strip(), v.strip()) for k, _, v in (l.partition(':') for l in b.splitlines()) if v) for b in re.split(r'(?m)^%s\s*$' % head, t)[1:]]
def cli_ok(t, what):
    """NSX CLI 결과를 해석하기 전에: 오류 문장('% ...')이면 예외. 오류 문장을 '행 0개'로 해석하면 장애가 정상으로 보인다"""
    s = str(t or '').strip()
    if s.startswith('%'): raise RuntimeError('The Edge returned an error for %s: %s' % (what, s.splitlines()[0][:160]))
    return t


def lb_cfg(f, name):
    """NSX 구성(동기화한 목록)에서 이 LB의 가상 서버 수와 그 가상 서버가 쓰는 Pool 수. 구성을 못 읽으면 None"""
    try:
        t = f.topo(); p = next((s.get('path') for s in t.lbs if s.get('display_name') == name), None)
        if not p: return None
        V_ = [v for v in t.vs if v.get('lb_service_path') == p]
        return len(V_), len({v.get('pool_path') for v in V_ if v.get('pool_path')})
    except Exception: return None


def lb_none(f, x, kind):
    """Edge에서 가상 서버 · Pool을 0개 읽었을 때: 구성에도 없으면 정상(그 문장), 구성에 있거나 구성을 모르면 예외(= 확인하지 못함)"""
    n = lb_cfg(f, x.get('name'))
    k = 0 if kind == 'virtual servers' else 1
    if n is None: raise RuntimeError('The Edge returned no %s for load balancer %s, and the NSX configuration of this load balancer was not found, so their status was not checked. Sync the inventory and check again' % (kind, x.get('name')))
    if n[k]: raise RuntimeError('NSX has %d %s on load balancer %s, but the Edge returned none, so their status was not read. Check that the load balancer is Active on this Edge and check again' % (n[k], kind, x.get('name')))
    return 'No virtual servers' if not k else 'No pools'


def lb_vs(f, x): return T(['Virtual Servers', 'VIP', 'Port', 'State'], [[b.get('Display-Name'), b.get('IP'), b.get('Port'), up(b.get('Status'))] for b in blocks(cli_ok(f.cli(x['edge'], 'get load-balancer %s virtual-servers status' % x['lb']), 'the virtual server status'), 'Virtual Server')])
def lb_pool(f, x): return T(['Pool', 'State', 'Member', 'Up', 'Backup Up'], [[b.get('Display-Name'), up(b.get('Status')), b.get('Members'), b.get('Primary-UP-No'), b.get('Backup-UP-No')] for b in blocks(cli_ok(f.cli(x['edge'], 'get load-balancer %s pools status' % x['lb']), 'the pool status'), 'Pool')], (2, 3, 4))
def lb_hc(f, x):
    rows = []; miss = 0; o = f.cli(x['edge'], 'get load-balancer %s health-check-table' % x['lb'])
    for l in o.splitlines():
        miss += 1; m = re.match(r'\w+\s+\S+\s+(\w+)\s+(\S+:\d+)\s+(up|down|\w+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\w{3} +\d+ \S+)\s+(\w{3} +\d+ \S+)\s*(.*)', l)
        if m: miss -= 1; rows.append([m.group(2), m.group(1), up(m.group(3)), m.group(4), m.group(5), m.group(7), m.group(8), m.group(9).strip()])
        elif not re.search(r'(\d+\.\d+\.\d+\.\d+|\])[:.]\d{1,5}\b', l): miss -= 1      # 멤버 주소:포트가 없는 줄(머리글 · 시각)은 세지 않는다
    return T(['Member', 'Check', 'State', 'Success count', 'Fail count', 'Checked at (UTC)', 'State change (UTC)', 'Reason · response code'], rows, (3, 4),
             unparsed(rows, miss))      # 멤버 주소:포트가 있는 줄을 읽지 못함: 0행이면 읽지 못함, 일부면 일부만 읽음
SES_MAX = 2000      # 브라우저로 보내는 세션 행 수의 상한(세션 수십만 개에서 화면이 멈추지 않게). 전체는 CSV 내려받기(/api/viewcsv)
SES_COLS = ['Table', 'Protocol', 'Client', 'VIP', 'SNAT (source the server sees)', 'Server']


def ses_read(f, x):
    """get load-balancer <lb> session-tables 를 한 번 읽는다. 90초 안에 끝나지 않으면 그 사실을 분명히 적은 예외"""
    try: return f.cli(x['edge'], 'get load-balancer %s session-tables' % x['lb'], timeout=90)
    except Exception as e:
        if 'timed out' in str(e) or isinstance(e, TimeoutError):
            raise RuntimeError('The session table did not finish within 90 seconds on %s, so no session is shown (the Edge may be handling very many sessions). Try again later or read it on the Edge (get load-balancer session-tables): %s' % (x['edge'], str(e)[:200])) from e
        raise


def ses_parse(o):
    """session-tables 원문 → 행 [표, 프로토콜, 클라이언트, VIP, SNAT, 서버] 전체. 머리글이 없으면 None(원문으로 보인다)"""
    L = o.splitlines()
    h = next((i for i, l in enumerate(L) if l.split()[:2] == ['TABLE', 'ID']), None)
    if h is None: return None
    k = L[h].split(); rows = []; n = len(k)
    ix = {c: i for i, c in enumerate(k)}; g = lambda v, c: v[ix[c]] if c in ix else ''
    ap = lambda v, a, p: '%s:%s' % (g(v, a), g(v, p)) if g(v, a) not in ('', '-') else ''
    for l in L[h + 1:]:
        v = l.split()
        if len(v) < n: continue
        rows.append([g(v, 'TABLE'), g(v, 'PROTO'), ap(v, 'CADDR', 'CPORT'), ap(v, 'VADDR', 'VPORT'), ap(v, 'SADDR', 'SPORT'), ap(v, 'DADDR', 'DPORT')])
    # L7(l7lb): NSX는 클라이언트 쪽 연결만 이 표에 보여 주고 서버 쪽(SNAT · 서버)은 '-'로 둔다. LB가 서버로 따로 연결을 연다(2026-12-06 NSX 4.2.3 실측).
    # 그래서 빈 칸을 '아직 서버로 보내지 않음'으로 세지 않는다. L4(l4lb)는 SNAT · 서버가 채워진다
    for r_ in rows:
        if r_[0].startswith('l7') and not r_[5]: r_[4] = r_[5] = 'Not shown for L7'
    return rows


def ses_match(rows, vip, ports):
    """가상 서버 하나(VIP · 포트)의 세션 행. 포트 범위('8000-8010')가 있으면 VIP만 본다"""
    rng = any('-' in str(p) for p in ports); P_ = {str(p) for p in ports}
    return [r for r in rows if str(r[3]).rsplit(':', 1)[0] == vip and (not ports or rng or str(r[3]).rsplit(':', 1)[-1] in P_)]


def lb_ses(f, x, cap=SES_MAX):
    """LB가 지금 처리 중인 세션: 클라이언트 → VIP → (SNAT) → 서버. cap: 화면으로 보내는 행 수(None = 전체, 구조 탭 · CSV가 쓴다)"""
    o = ses_read(f, x); rows = ses_parse(o)
    if rows is None: return R(o, 'Sessions the LB is handling now')
    n = len(rows); l7 = sum(1 for r_ in rows if r_[5] == 'Not shown for L7'); by = {}
    for r_ in rows:
        if r_[5] == 'Not shown for L7': continue
        a = r_[5].rsplit(':', 1)[0]; by[a] = by.get(a, 0) + 1
    per = ', '.join('%s %d' % (a or 'not yet sent to a server', c) for a, c in sorted(by.items(), key=lambda z: -z[1])[:8])
    cut = cap is not None and n > cap
    more = ('Showing the first %s of %s rows. Download CSV has every row. ' % (format(cap, ','), format(n, ','))) if cut else ''      # 앞에 둔다(뒤 문장은 기존 번역 틀이 그대로 잡는다)
    if l7 and l7 == n:
        t = T(SES_COLS, rows[:cap] if cut else rows, (), more +
              'L7 (HTTP · HTTPS) sessions this LB is handling now: %d. For L7, NSX lists only the client side: the load balancer opens a separate connection to a pool member, which this table does not show. The source address the servers see (SNAT) is on the virtual server card of Path Diagnosis. Read from the Edge where the LB is active (get load-balancer session-tables).' % n)
    else:
        t = T(SES_COLS, rows[:cap] if cut else rows, (), more +
              'Sessions this LB is handling now: %d. %s Read from the Edge where the LB is active (get load-balancer session-tables).' % (n, ('By server: ' + per + '.') if by else 'No session at the moment the table was read.'))
    t['ka'] = str(x.get('id') or '')      # KEEPALIVE-N1: 화면이 행마다 'Check keep-alive'(캡처 준비)를 단다
    t['total'] = n; t['shown'] = min(n, cap) if cap is not None else n; t['dl'] = '/api/viewcsv/%s/ses' % __import__('urllib.parse').parse.quote(str(x.get('id') or ''), safe='')      # dl: 화면이 전체 CSV 내려받기 단추를 단다
    return t


def lb_vscur(f, x):
    """가상 서버마다 현재 세션 수(Cur): 실시간 값과 같은 명령 · 같은 해석기(devices.vs_cur). 구조 탭이 카드에 쓴다"""
    import devices
    return devices.vs_cur(cli_ok(f.cli(x['edge'], 'get load-balancer %s virtual-servers stats' % x['lb']), 'the virtual server statistics'))


def ses_csv(f, x, vip='', ports=()):
    """CSV 내려받기용: 세션 표를 한 번 읽어 전체 행(가상 서버 하나로 거를 수 있다)"""
    rows = ses_parse(ses_read(f, x))
    if rows is None: raise RuntimeError('The session table output was not in the expected format (no TABLE ID header), so no CSV was made')
    return SES_COLS, ses_match(rows, vip, list(ports)) if vip else rows

def lb_err(f, x): return R(f.ssh('edge', x['edge']).run('get load-balancer %s error-log' % x['lb'], timeout=60)[-20000:])
PER_COLS = ['Virtual servers', 'Persistence profile', 'Client', 'Member', 'Time left (s)', 'Sessions', 'Table']
PER_ROW = re.compile(r'^\s*([0-9a-fA-F-]{36})_(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s*$')      # KEY(<지속성 프로필 unique_id>_<클라이언트>) DADDR DPORT LIFE_TIME(s) NUM_SESSIONS
UUID_RE = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')


def per_parse(o):
    """persistence-tables 원문 → (행 [표 UUID, 프로필 UUID, 클라이언트, 멤버 주소, 포트, 남은 시간, 세션 수], 읽지 못한 데이터 줄 수).
    NSX 4.2.3 Edge 실측(2026-12-07): 'TABLE   :<uuid>' 다음 'KEY DADDR DPORT LIFE_TIME(s) NUM_SESSIONS' 머리글과 행. LIFE_TIME '-' = 활성 세션이 잡고 있어 시간이 줄지 않음"""
    rows, miss, tb = [], 0, ''
    for l in o.splitlines():
        m = re.match(r'\s*TABLE\s*:\s*(\S+)', l)
        if m: tb = m.group(1); continue
        m = PER_ROW.match(l)
        if m: rows.append([tb, m.group(1).lower(), m.group(2), m.group(3), m.group(4), m.group(5), int(m.group(6))]); continue
        if has_ip(l) or UUID_RE.search(l) and not l.strip().startswith(('TABLE', 'KEY')): miss += 1      # 주소 · UUID가 있는데 형식이 다른 줄
    return rows, miss


def per_cfg(f, x):
    """이 LB의 가상 서버와 지속성 프로필(unique_id → 이름 · 종류 · 쓰는 가상 서버), 표 UUID와 맞춰 볼 개체 unique_id → 이름.
    구성 탭(lbdiag.config)과 같이 NSX에서 바로 읽고, 못 읽으면 동기화한 구성"""
    import lbdiag
    t, svc, vss, poolp, Rd, src, note = lbdiag.config(f, x)
    if Rd is not None:
        try: profs = f.nsx.all(lbdiag.P + '/infra/lb-persistence-profiles')
        except Exception as e: profs = []; note = 'Persistence profiles could not be read now (%s)' % str(e)[:120]
    else: profs = [p for p in (getattr(t, 'profp', {}) or {}).values() if 'Persistence' in str(p.get('resource_type'))]
    bypath = {p.get('path'): p for p in profs if p.get('path')}
    pu = {}      # 프로필 unique_id → {name, type, vs[]}
    for v in vss:
        pp = v.get('lb_persistence_profile_path')
        if not pp: continue
        pr = bypath.get(pp) or {}; u = str(pr.get('unique_id') or '').lower()
        e = pu.setdefault(u or pp, {'name': pr.get('display_name') or pp.rsplit('/', 1)[-1], 'type': lbdiag.PER_T.get(pr.get('resource_type'), '?'), 'vs': [], 'known': bool(u)})
        e['vs'].append(v.get('display_name') or v.get('id'))
    for pr in profs:      # 이 LB의 가상 서버가 쓰지 않는 프로필도 이름은 알 수 있다
        u = str(pr.get('unique_id') or '').lower()
        if u and u not in pu: pu[u] = {'name': pr.get('display_name') or '', 'type': lbdiag.PER_T.get(pr.get('resource_type'), '?'), 'vs': [], 'known': True}
    objs = {}      # 표 UUID 후보: 이 LB 서비스 · 가상 서버 · Pool 의 unique_id(정확히 같을 때만 이름으로 바꾼다)
    for kind, L in (('Load balancer', [svc]), ('Virtual server', vss), ('Pool', list(poolp.values()))):
        for o in L:
            u = str((o or {}).get('unique_id') or '').lower()
            if u: objs[u] = '%s %s' % (kind, o.get('display_name') or o.get('id'))
    return {'prof': pu, 'objs': objs, 'vs': vss, 'src': src, 'note': note, 'cookie': sorted({n for e in pu.values() if e['type'] == 'Cookie' for n in e['vs']})}


def lb_persist(f, x):
    """지속성 표: 클라이언트 → 멤버(이 클라이언트를 같은 멤버로 보내는 기록). 원문은 rawtext 로 함께"""
    o = f.cli(x['edge'], 'get load-balancer %s persistence-tables' % x['lb'], timeout=60)
    rows, miss = per_parse(cli_ok(o, 'the persistence table'))
    try: c = per_cfg(f, x); cerr = ''
    except Exception as e: c = {'prof': {}, 'objs': {}, 'cookie': [], 'src': '', 'note': ''}; cerr = 'The NSX configuration could not be read, so persistence profile names are not shown (%s).' % str(e)[:120]
    out, unk_t = [], set()
    for tb, pu, cl, ip, port, life, n in rows:
        p = c['prof'].get(pu); tn = c['objs'].get(tb.lower())
        if not tn: unk_t.add(tb)
        out.append([', '.join(p['vs']) if p and p['vs'] else ('Not used by this load balancer' if p else 'Not found'), '%s (%s)' % (p['name'], p['type']) if p else pu[:8],
                    cl, '%s:%s' % (ip, port), life, n, tn or tb[:8]])
    note = ['Clients the load balancer keeps sending to the same pool member: %d entries. Time left "-" means active sessions (the Sessions column) are holding the entry; the countdown shows when no session uses it (NSX 4.2.3 Edge output).' % len(out) if out
            else 'No persistence entry at the moment the table was read.']
    if c['cookie']: note.append('Cookie persistence keeps no entry in this table: the load balancer reads the cookie in each request (virtual servers using cookie persistence: %s).' % ', '.join(c['cookie'][:8]))
    if unk_t: note.append('The Table column shows the first 8 characters of the TABLE ID from the Edge. It did not match the ID of this load balancer, its virtual servers or pools in the NSX configuration, so it is not named.')
    if any(r[0] == 'Not found' for r in out): note.append('Some entries use a persistence profile ID that was not found in the NSX configuration (shown as the first 8 characters).')
    if c.get('src') == 'sync': note.append('The NSX configuration was not read now; profile names come from the synced configuration.')
    if cerr: note.append(cerr)
    note.append('Read from the Edge where the LB is active (get load-balancer persistence-tables).')
    u = unparsed(out, miss)
    t = T(PER_COLS, out, (4, 5), ((u + '. ') if u else '') + ' '.join(note))      # 읽지 못한 줄 표시는 lb_hc 처럼 맨 앞(unparsed · partly unparsed)
    t['rawtext'] = o.strip() or '(no output)'      # 화면의 '원문 보기'
    return t


# ── LB SNAT 포트(SNATMON-N1) ─────────────────────────────────────────────
# NSX 4.2.3 Edge 실측: SNAT 풀마다 'SNAT : nat_…', Min Port 4096, Max Port 65535, Port Overload Factor 32, Random Port, 그리고 SNAT IP마다
# 'Snat IP : 192.0.2.2 Allocated Port: 10'. LB 전체 명령(get load-balancer <lb> snat-pools)은 Pool마다 한 블록이라 같은 SNAT 풀(Automap 공유)이 여러 번 나온다.
# 용량: 사용률 = 할당된 포트 ÷ 포트 범위(Max − Min + 1), SNAT IP마다. 포트 과다 사용 계수(Port Overload Factor)는 같은 SNAT IP · 포트를 목적지가 다른 연결에
# 다시 쓰게 한다(NSX 4.2 API LBSnatAutoMap.port_overload: "allows the same SNAT IP and port to be used for multiple backend connections as long as the tuple
# (source IP, source port, destination IP, destination port, IP protocol) after SNAT is performed is unique ... This is a deprecated property. The port overload factor
# is fixed to 32 in load balancer engine." https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/4.2/types_LBSnatAutoMap.html).
# 계수를 곱한 용량 식은 공식 문서에서 확인하지 못했으므로 쓰지 않는다(목적지가 하나뿐이면 재사용되지 않는다). 시험 환경 실측: 연결 1,500개 유지 → Allocated Port 1,506
SNAT_ROW = re.compile(r'^\s*Snat IP\s*:\s*(\S+)\s+Allocated Port\s*:\s*(\d+)\s*$', re.I)
SNAT_KV = re.compile(r'^\s*(SNAT|Min Port|Max Port|Port Overload Factor|Random Port)\s*:\s*(.*?)\s*$')
SNAT_KEY = {'Min Port': 'min', 'Max Port': 'max', 'Port Overload Factor': 'factor'}
SNAT_POOL_MAX = 30      # 구조 탭이 Pool마다 읽는 SNAT 명령 수의 상한(넘으면 주소로 맞춘다)
SNAT_NOTE = ' SNAT usage = ports allocated on a SNAT IP ÷ its port range (Max Port − Min Port + 1); the highest SNAT IP counts. With the port overload factor (fixed to 32 in the NSX load balancer engine, NSX 4.2 API) a port can be reused for connections to different destinations, so this is the conservative view.'


def snat_parse(o):
    """snat-pools 원문 → ([{name, min, max, factor, random, ips:[{ip, alloc, pct}], range, alloc, pct}], 읽지 못한 줄 수). 주소 · 포트 · SNAT 낱말이 있는데 형식이 다른 줄만 센다"""
    pools, miss, cur = [], 0, None
    for l in str(o or '').splitlines():
        if not l.strip(): continue
        m = SNAT_ROW.match(l)
        if m:
            if cur is None: miss += 1
            else: cur['ips'].append({'ip': m.group(1), 'alloc': int(m.group(2))})
            continue
        m = SNAT_KV.match(l)
        if m:
            k, v = m.groups()
            if k == 'SNAT': cur = {'name': v, 'min': None, 'max': None, 'factor': None, 'random': None, 'ips': []}; pools.append(cur)
            elif cur is None: miss += 1
            elif k == 'Random Port': cur['random'] = v.lower() == 'true'
            elif v.isdigit(): cur[SNAT_KEY[k]] = int(v)
            else: miss += 1
            continue
        if has_ip(l) or re.search(r'(?i)\bport\b|\bsnat\b', l): miss += 1
    for p in pools: snat_use(p)
    return pools, miss


def snat_use(p):
    """SNAT 풀 하나: 포트 범위, SNAT IP마다 사용률(%), 풀 합계 · 가장 높은 IP의 사용률"""
    rng = p['max'] - p['min'] + 1 if isinstance(p.get('min'), int) and isinstance(p.get('max'), int) and p['max'] >= p['min'] else None
    for z in p['ips']: z['pct'] = round(100.0 * z['alloc'] / rng, 2) if rng else None
    p['range'] = rng; p['alloc'] = sum(z['alloc'] for z in p['ips'])
    p['pct'] = max((z['pct'] for z in p['ips'] if z['pct'] is not None), default=None)
    return p


def snat_sum(pools):
    """LB 전체: 같은 SNAT 풀(이름)은 한 번만 센다. 사용률 = 가장 높은 SNAT IP"""
    u = {}
    for p in pools: u.setdefault(p['name'], p)
    L = list(u.values())
    return {'pools': L, 'ips': sum(len(p['ips']) for p in L), 'alloc': sum(p['alloc'] for p in L),
            'pct': max((p['pct'] for p in L if p['pct'] is not None), default=None), 'factor': next((p['factor'] for p in L if p['factor']), None)}


def snat_read(f, x, uid=''):
    """Edge CLI 한 번: LB 전체(uid 없음) 또는 Pool 하나(unique_id)의 SNAT 풀. 읽지 못하면 예외"""
    what = 'the SNAT pools of pool %s' % uid if uid else 'the SNAT pools'
    o = cli_ok(f.cli(x['edge'], 'get load-balancer %s %ssnat-pools' % (x['lb'], 'pool %s ' % uid if uid else '')), what)
    pools, miss = snat_parse(o)
    if miss and not pools: raise RuntimeError('%s: %s' % (UNPARSED, (o.strip().splitlines() or [''])[0][:120]))
    return {'pools': pools, 'miss': miss}


def lb_snat_all(f, x): return snat_read(f, x)


def lb_snat_pools(f, x, uids):
    """Pool unique_id마다 SNAT 풀(차례로 — 같은 Edge 세션을 한 번에 하나만 쓴다). {uid: {'pools': [...]} 또는 {'err': 이유}}"""
    out = {}
    for u in list(uids)[:SNAT_POOL_MAX]:
        try: out[u] = snat_read(f, x, u)
        except Exception as e: out[u] = {'err': str(e)[:200]}
    return out


def lb_snat(f, x):
    """LB 탭 'SNAT ports': SNAT 풀 · SNAT IP마다 할당된 포트와 사용률(Edge CLI 한 번)"""
    r = snat_read(f, x); s = snat_sum(r['pools']); rows = []
    for p in s['pools']:
        for z in p['ips']: rows.append([p['name'], z['ip'], z['alloc'], p['range'] or '', z['pct'] if z['pct'] is not None else '', p['factor'] or '', 'Yes' if p['random'] else 'No'])
    u = unparsed(rows, r['miss'])
    hu = ('%s%%' % s['pct']) if s['pct'] is not None else 'not read'      # 사용률을 읽지 못하면 0 % 나 None % 가 아니라 '읽지 못함'
    head = ('SNAT pools of this load balancer: %d, SNAT IPs: %d, allocated ports: %s, highest usage: %s.' % (len(s['pools']), s['ips'], format(s['alloc'], ','), hu)) if rows else 'No SNAT pool on this load balancer (SNAT disabled on every pool, or no pool).'
    return T(['SNAT pool', 'SNAT IP', 'Allocated ports', 'Port range', 'Usage %', 'Port overload factor', 'Random port'], rows, (2, 3, 4, 5),
             ((u + '. ') if u else '') + head + SNAT_NOTE + ' Read from the Edge where the LB is active (get load-balancer snat-pools).')


# ── 게이트웨이 NAT 규칙(NATGW-N1) ─────────────────────────────────────────
# Policy API: <게이트웨이>/nat(섹션 목록: USER · DEFAULT · INTERNAL · NAT64) → <섹션>/nat-rules, 규칙마다 <규칙 경로>/statistics(rule_statistics: total_packets · total_bytes · active_sessions).
# 게이트웨이 합계 <게이트웨이>/nat/statistics 에는 규칙별 값이 없다(NSX 4.2.3 시험 환경 실측, <섹션>/statistics · <섹션>/nat-rules/statistics 는 404) — 규칙별 값은 규칙마다 읽는다(NAT_STAT_MAX까지, 동시에 NAT_STAT_N개).
# 순서: rule_priority가 작은 규칙이 먼저. sequence_number와 rule_priority는 1:1, 섹션마다 예약 범위(INTERNAL 0–1023 · USER 1024– · DEFAULT 2147482624–)
#   https://developer.broadcom.com/xapis/nsx-t-data-center-rest-api/4.2/types_PolicyNatRule.html
# 같은 우선순위의 No SNAT · No DNAT는 적용되지 않을 수 있다: KB 390801 https://knowledge.broadcom.com/external/article/390801
NAT_COLS = ['Sequence', 'Name', 'Action', 'Source', 'Destination', 'Translated address', 'Translated ports', 'Service', 'Firewall', 'Applied to', 'Enabled', 'Logging', 'Hits (packets)', 'Bytes', 'Active sessions', 'Section']
NAT_STAT_MAX, NAT_STAT_N = 300, 6
NAT_FW = {'MATCH_EXTERNAL_ADDRESS': 'Match external address', 'MATCH_INTERNAL_ADDRESS': 'Match internal address', 'BYPASS': 'Bypass'}


def nat_gw(f, x):
    """SR 개체 → Policy 게이트웨이(경로 · 이름 · 종류). Edge SR 이름 = 'SR-' + 게이트웨이 표시 이름. NSX에서 바로 읽고, 못 읽으면 동기화한 구성"""
    P_ = '/policy/api/v1'; n = re.sub(r'^SR-', '', x.get('name') or ''); t0 = x.get('rtype') == 'T0'
    import edgesr
    def ix():      # 이름 · id → 게이트웨이(목록 순서). NAT 화면을 열 때마다 Tier-1 전체를 읽지 않게 60초 보관(edgesr.cached, 실패는 15초)
        L = f.nsx.all(P_ + ('/infra/tier-0s' if t0 else '/infra/tier-1s')); by, bi = {}, {}
        for g in L:
            by.setdefault(g.get('display_name'), []).append(g); bi.setdefault(g.get('id'), []).append(g)
        return by, bi, L
    try: by, bi, L = edgesr.cached(f, 'natgw:' + ('t0' if t0 else 't1'), 60, ix)
    except Exception:
        t = f.topo(); L = getattr(t, 't0' if t0 else 't1', []) or []; by, bi = {}, {}
        for g in L:
            by.setdefault(g.get('display_name'), []).append(g); bi.setdefault(g.get('id'), []).append(g)
    nv = re.sub(r'^VRF-', '', n)      # 예전: 이름이 같은 것, 없으면 VRF- 를 뗀 이름 또는 id 가 같은 것(목록 순서)
    cand = list(by.get(n) or [])
    if not cand:
        w = {id(z) for z in (by.get(nv) or []) + (bi.get(n) or [])}; cand = [g for g in L if id(g) in w] if w else []
    if not cand: return None
    g = cand[0]
    return {'path': g.get('path') or '', 'name': g.get('display_name') or n, 'type': ('VRF' if g.get('vrf_config') else 'Tier-0') if t0 else 'Tier-1', 'many': len(cand) > 1}


def nat_stat(f, path):
    """규칙 하나의 통계(Enforcement point · 노드 값을 더한다). 못 읽으면 None"""
    try: j = f.nsx.get('/policy/api/v1' + path + '/statistics')
    except Exception: return None
    s = {'packets': 0, 'bytes': 0, 'sessions': 0}; seen = False
    for r in (j.get('results') or []) if isinstance(j, dict) else []:
        for z in r.get('rule_statistics') or []:
            seen = True; s['packets'] += int(z.get('total_packets') or 0); s['bytes'] += int(z.get('total_bytes') or 0); s['sessions'] += int(z.get('active_sessions') or 0)
    return s if seen else None


def nat_cell(v, empty='Any'):
    v = str(v or '').strip(); return v if v else empty


def gw_nat(f, x):
    """게이트웨이 'NAT' 탭: 이 게이트웨이의 NAT 규칙(NSX가 적용하는 순서)과 규칙마다 적중 · 활성 세션. 읽기 전용(GET만)"""
    import concurrent.futures as cf
    import diag
    P_ = '/policy/api/v1'; g = nat_gw(f, x)
    if not g: raise RuntimeError('The gateway of %s was not found in the NSX configuration (Tier-0, VRF or Tier-1 with this name), so its NAT rules were not read. Sync the inventory and check again' % (x.get('name') or '?'))
    try: secs = [s.get('id') for s in f.nsx.all(P_ + g['path'] + '/nat') if s.get('id')]
    except Exception: secs = []
    secs = sorted(set(secs) | {'USER'}, key=lambda s: (diag.NAT_SECT.get(s, 1024), s))
    rules, unread = [], []
    for s in secs:
        try: rules += [dict(r, _sec=s) for r in f.nsx.all(P_ + g['path'] + '/nat/%s/nat-rules' % s)]
        except Exception as e: unread.append('%s (%s)' % (s, str(e)[:100]))
    rules.sort(key=lambda r: (diag.nat_prio(r), str(r.get('display_name') or '')))
    st = {}
    with cf.ThreadPoolExecutor(NAT_STAT_N) as ex:
        for r, s in zip(rules[:NAT_STAT_MAX], ex.map(lambda r: nat_stat(f, r.get('path') or ''), rules[:NAT_STAT_MAX])): st[r.get('path')] = s
    tot = None
    try:
        for r in (f.nsx.get(P_ + g['path'] + '/nat/statistics').get('results') or []):
            z = r.get('statistics') or {}; tot = tot or [0, 0, 0]; tot[0] += int(z.get('total_packets') or 0); tot[1] += int(z.get('total_bytes') or 0); tot[2] += int(z.get('active_sessions') or 0)
    except Exception: tot = None
    rows, prio = [], {}
    for r in rules:
        a = r.get('action') or ''; s = st.get(r.get('path')); on = r.get('enabled', True)
        if on: prio.setdefault(diag.nat_prio(r), []).append(r.get('display_name') or r.get('id'))
        rows.append([r.get('sequence_number', 0), r.get('display_name') or r.get('id'), a, nat_cell(r.get('source_network')), nat_cell(r.get('destination_network')),
                     r.get('translated_network') or '-', nat_cell(r.get('translated_ports'), '-'), nat_cell(str(r.get('service') or '').rsplit('/', 1)[-1]), NAT_FW.get(r.get('firewall_match'), r.get('firewall_match') or '-'),
                     ', '.join(str(z).rsplit('/', 1)[-1] for z in r.get('scope') or []) or '-', 'Yes' if on else {'!': 'warn', 'v': 'No'}, 'Yes' if r.get('logging') else 'No',
                     s['packets'] if s else '', s['bytes'] if s else '', s['sessions'] if s else '', r['_sec']])
    note = ['No NAT rules on this gateway.' if not rows else 'NAT rules of %s %s: %d, read from NSX now (sections %s).' % (g['type'], g['name'], len(rows), ', '.join(secs)),
            'NSX applies the rule with the lowest rule priority first; the rows are in that order. The sequence number maps 1:1 to the rule priority within a reserved range per section: INTERNAL 0–1023, USER from 1024, DEFAULT the last 1024 (NSX 4.2 API PolicyNatRule).']
    dup = [L for L in prio.values() if len(L) > 1]
    if dup: note.append('Rules with the same priority: %s. A No SNAT or No DNAT rule with the same priority as an SNAT or DNAT rule may not take effect (KB 390801).' % '; '.join(', '.join(L) for L in dup[:5]))
    if any(r.get('action') == 'REFLEXIVE' for r in rules): note.append('REFLEXIVE translates one to one in both directions: NSX rejects a REFLEXIVE rule whose source and translated network have a different number of addresses.')
    if any(not r.get('enabled', True) for r in rules): note.append('Disabled rules stay in their place in the list but are not applied.')
    if rows: note.append('Hits, bytes and active sessions are cumulative NSX rule statistics (empty = not read).')
    if rows and tot: note.append('Gateway total: %s packets, %s bytes, %s active sessions.' % tuple(format(v, ',') for v in tot))
    if len(rules) > NAT_STAT_MAX: note.append('Statistics were read for the first %d rules only.' % NAT_STAT_MAX)
    if g['many']: note.append('More than one gateway has this name; the first one is shown.')
    if unread: note.append('Not read: %s.' % '; '.join(unread))
    t = T(NAT_COLS, rows, (0, 12, 13, 14), ' '.join(note)); t['gw'] = g['path']
    return t


def H(cmd, note='', key='ip', ok=(0,)): return lambda f, x: R(f.ssh('host', x[key]).run(cmd, timeout=60, ok=ok), note)


STOR_RE = re.compile(r'^   (Runtime Name|Device|State|Adapter)')


def HS(parts, note='', key='ip'):
    """호스트 원문 보기를 명령마다 따로 읽는다(QA RK-OPS-05 · 상태 비교): parts = [(명령, 꼭 필요한지, 줄 거르기)].
    꼭 필요한 명령(상태 비교가 읽는 부분)이 실패하면 보기 전체를 CmdError로 — 저장본에 오류로 남아 비교가 'Could not be read now'로 보인다.
    예전에는 ';'로 이어 마지막 명령의 종료 코드만 봐서, 앞 명령이 실패하면 그 부분이 빈 채로 비교되어 'Removed'(기본 경로 등 거짓 경보)나 무변화로 보였다.
    꼭 필요하지 않은 명령이 실패하면 그 자리에 'Not read: 명령: 이유' 한 줄만 남기고 나머지는 예전 형식 그대로 잇는다(비교 해석기가 읽는 형식)"""
    def fn(f, x):
        import devices
        P = [('p%d' % i, c) for i, (c, *_) in enumerate(parts)]
        S = devices.run_sections(f.ssh('host', x[key]), P, (0,), timeout=60)
        miss = ['%s: %s' % (c, S.bad.get(n, 'no output')) for (n, c), (_, need, *_) in zip(P, parts) if need and n not in S]
        if miss: raise devices.CmdError('Part of the host view could not be read on %s, so it is not used: %s' % (x[key], '; '.join(miss)[:400]))
        out = []
        for (n, c), (_, need, *flt) in zip(P, parts):
            if n not in S: out.append('Not read: %s: %s\n' % (c, S.bad.get(n, 'no output'))); continue
            t = S[n]
            if flt and flt[0]: t = ''.join(l for l in t.splitlines(True) if flt[0].match(l))
            out.append(t if t.endswith('\n') or not t else t + '\n')
        return R(''.join(out), note)
    return fn


def hbfd(f, x):
    rows = []; miss = 0
    for l in f.ssh('host', x['ip']).run('nsxdp-cli bfd sessions list').splitlines():
        c = re.split(r'\s{2,}', l.strip())
        if len(c) >= 10 and isip(c[0]) and isip(c[1]): rows.append([c[1], c[0], up(c[6]), c[7], c[9], c[4], c[5]])      # QA OPS11-N3: IPv6 TEP도 행으로 읽는다
        elif has_ip(l): miss += 1      # TEP 주소(IPv4 · IPv6)가 있는 줄인데 형식이 다르다(QA OPS10-N1 · OPS11-N3)
    return T(['Local TEP', 'Remote TEP', 'State', 'Diagnostic', 'Flap', 'Rx', 'Tx'], rows, (4, 5, 6), unparsed(rows, miss) or ('' if rows else NOROWS))      # 0행: 빈 출력 · 머리글만 · '세션 없음' 문구도 확인된 빈 표로 보지 않는다(실제 장비의 '세션 없음' 문구를 확인하지 못함)


def dfw_rules(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getrules -f %s' % x['filter']), 'DFW rules actually applied to this vNIC') if x.get('filter') else R('This vNIC has no DFW filter')
def secR(f, host, cmds, note='', ok=(0,)):
    """명령 여러 개를 구역(run_sections)으로 보내 명령마다 종료 코드를 본다(QA RK-OPS-05: ';'로 이으면 마지막 명령의 코드만 보여 앞 명령 실패가 빈 값으로 숨었다).
    원문 화면: 명령마다 '# 명령' 줄 + 출력, 읽지 못한 명령은 'Not read: 이유'. 모두 실패하면 CmdError(화면 '확인하지 못함')"""
    import devices
    parts = [('p%d' % i, c) for i, c in enumerate(cmds)]; S = devices.run_sections(f.ssh('host', host), parts, ok, timeout=60)
    return R('\n\n'.join('# %s\n%s' % (c, S[n].rstrip() if n in S else 'Not read: %s' % S.bad.get(n, 'no output')) for n, c in parts), note)
def dfw_stat(f, x): return secR(f, x['host'], ['vsipioctl getfilterstat -f %s' % x['filter'], 'vsipioctl getconncount -f %s' % x['filter']]) if x.get('filter') else R('This vNIC has no DFW filter')
def dfw_set(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getaddrsets -f %s' % x['filter'])) if x.get('filter') else R('This vNIC has no DFW filter')
def vport(f, x): b = '/net/portsets/%s/ports/%s/' % (x['portset'], x['port']); return secR(f, x['host'], ['vsish -e cat %s%s' % (b, z) for z in ('status', 'stats', 'clientStats')] + (['vsish -e cat %s%s' % (b, z) for z in ('vmxnet3/rxSummary', 'vmxnet3/txSummary')] if x.get('kind') != 'vmk' else []), 'Cumulative')      # vmxnet3 항목은 vNIC에만(vmk 포트에는 없다 — 예전 2>/dev/null로 숨기던 것)
def _ctab(rows, note):
    """누적 폐기 · 오류 카운터 표: 0이 아닌 것을 위로, 설명(무엇이 · 왜 · 무엇을 확인)을 붙인다"""
    import dropx
    rows = sorted(rows, key=lambda z: (not z[1], z[0]))
    return T(['Counter', 'Cumulative', 'What it means'], [[k, {'!': 'warn', 'v': v} if v and dropx.cls(k) == 'forward' else v, dropx.hint(k) if v else ''] for k, v in rows], (1,), note)


def pport_stat(f, x):
    """Edge 물리 포트(fp-eth): 폐기 · 오류 카운터(누적). 늘어나는지는 Tools › Drop Reasons 에서 두 번 읽어 본다"""
    s = js(f.cli(x['edge'], 'get physical-port %s stats verbose | json' % x['name'])); q = s.get('queues') or []
    if not isinstance(s, dict) or not any(k in s for k in ('rx_packets', 'rx_misses', 'rx_errors')): raise RuntimeError('No port counters were returned for %s' % x['name'])
    rows = [[k, s[k]] for k in ('rx_misses', 'rx_nombufs', 'rx_errors', 'rx_drop_no_match') if isinstance(s.get(k), int)]
    rows.append(['tx_drops', sum(z.get('tx_drops', 0) for z in q) if q else s.get('tx_drops', 0)])
    rows += [[k, s[k]] for k in ('rx_packets', 'tx_packets') if isinstance(s.get(k), int)]
    return _ctab(rows, 'Cumulative since the datapath started. Tools › Drop Reasons reads them twice to show which ones increase now')


def vmnic_drop(f, x):
    """호스트 업링크(vmnic): 드라이버 Rx/Tx 폐기 · 오류 카운터(누적). 상태 점검 h.drop 과 같은 경로(vsish pNics stats)"""
    import dropx
    o = f.ssh('host', x['host']).run('vsish -e cat /net/pNics/%s/stats' % x['name'], timeout=60)
    c = {m.group(1): int(m.group(2)) for m in map(dropx.PNIC.match, o.splitlines()) if m}
    if not c: raise RuntimeError('No drop or error counters were returned for %s' % x['name'])
    pk = {k: int(v) for k, v in re.findall(r'^\s*((?:Rx|Tx) Packets)\s*:\s*(\d+)', o, re.M)}
    return _ctab(list(c.items()) + list(pk.items()), 'Cumulative since the driver loaded. Tools › Drop Reasons captures the dropped packets of this uplink and shows which counters increase')


def nic(f, x): return secR(f, x['host'], ['localcli network nic %s -n %s' % (c, x['name']) for c in ('get', 'stats get', 'ring current get', 'ring preset get')], 'Cumulative')
def _nn(f, v):
    """알람의 노드 표시가 UUID 이면 인벤토리 이름(nsx-a 등)으로 바꾼다"""
    try:
        for k in ('mgr', 'edges', 'hosts'):
            for d in (getattr(f, 'tree_', None) or {}).get(k, []):
                if v and v in (d.get('node'), d.get('id', '').split(':', 1)[-1], d.get('uuid')): return d['name']
    except Exception: pass
    return v


def _un(f, t):
    """알람 설명 안의 노드 UUID 를 이름으로(예: 3ea33a18-… → nsx-c)"""
    try:
        for k in ('mgr', 'edges', 'hosts'):
            for d in (getattr(f, 'tree_', None) or {}).get(k, []):
                u = d.get('node') or ''
                if u and u in t: t = t.replace(u, d['name'])
    except Exception: pass
    return t


def alarms(f, x=None): return T(['Severity', 'Feature', 'Alarm', 'Object', 'Details', 'Recommended action'], [[{'!': 'bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', 'v': a.get('severity') + (' (acknowledged)' if a.get('status') == 'ACKNOWLEDGED' else '')}, a.get('feature_display_name'), a.get('event_type_display_name'), _nn(f, a.get('node_display_name') or a.get('node_id') or a.get('entity_id', '')), {'raw': _un(f, a.get('description', '')), 'v': _un(f, a.get('description', ''))}, {'raw': a.get('recommended_action', ''), 'v': a.get('recommended_action', '')}] for a in f.nsx.all('/api/v1/alarms?status=OPEN') + f.nsx.all('/api/v1/alarms?status=ACKNOWLEDGED')], (), 'All open NSX alarms, on every Manager node, Edge and host, not only this node. The Object column shows where each alarm is' if x else '')      # 확인(ACK)만 한 알람도 아직 해결되지 않은 알람이다


def mcluster(f, x):
    j, rows = f.nsx.get('/api/v1/cluster/status'), []
    for k in ('mgmt_cluster_status', 'control_cluster_status'): rows.append([k, up(j.get(k, {}).get('status')), ''])
    for g in (j.get('detailed_cluster_status') or {}).get('groups', []): rows.append([g.get('group_type'), up(g.get('group_status')), ', '.join('%s=%s' % (m.get('member_fqdn') or m.get('member_ip'), m.get('member_status')) for m in g.get('members', []))])
    return T(['Component', 'State', 'Member'], rows)


VIEWS = {
    'mgr': [('cluster', 'Cluster status', mcluster), ('alarms', 'All open NSX alarms', alarms)],
    'edge': [('cl', 'Edge cluster · HA', ecluster), ('gw', 'Gateways · HA', lambda f, x: __import__('edgesr').gateways(f, x)), *([('fo', 'Failover analysis', lambda f, x: __import__('edgefo').tab(f, x))] if __import__('edgefo').enabled() else []), ('numa', 'NUMA', lambda f, x: __import__('numa').edge(f, x)), ('perf', 'Per-core processing', perf), ('flow', 'Flow cache', flowc), ('pool', 'Memory pool', mempool), ('ports', 'Physical ports', eports), ('bfd', 'BFD', bfd), ('tun', 'TEP tunnels', tunnels), ('fs', 'Memory · Disk', efs), ('ctl', 'Manager · Controller connection', ectl), ('log', 'System log', elog)],
    'sr': [('bgp', 'BGP', bgp), ('fwd', 'Forwarding table', fwd), ('rt', 'Route', routes), ('arp', 'ARP', neigh), ('nat', 'NAT', gw_nat), ('snat', 'SNAT ports', lambda f, x: __import__('gwsnat').tab(f, x))],
    'lif': [('rules', 'GFW · NAT rules', gfw_rules), ('drop', 'Interface counters', lifdrop)],
    'lb': [('struct', 'Structure', lambda f, x: __import__('lbdiag').struct(f, x)), ('vs', 'Virtual Servers', lb_vs), ('pool', 'Pool', lb_pool), ('hc', 'Member health checks', lb_hc), ('ses', 'Session table', lb_ses), ('per', 'Persistence', lb_persist), ('snat', 'SNAT ports', lb_snat), ('err', 'Error log', lb_err), ('fws', 'FW connection sync', lambda f, x: __import__('fwsync').tab(f, x))],
    'host': [('netmap', 'Network layout', lambda f, x: __import__('hostnet').view(f, x)), ('bfd', 'TEP tunnels (BFD)', hbfd), ('xperf', 'Performance', lambda f, x: __import__('esxperf').summary(f, x)), ('xstor', 'Storage · APD/PDL', lambda f, x: __import__('esxperf').stor_summary(f, x)), ('numa', 'NUMA', lambda f, x: __import__('numa').host(f, x)), ('nic', 'NICs', H('localcli network nic list')), ('vmk', 'VMkernel', HS([('esxcfg-vmknic -l', True), ('localcli network ip netstack list', False)])), ('route', 'Routing · ARP', HS([('localcli network ip route ipv4 list', True), ('echo; echo "TEP netstack (vxlan):"', True), ('( n=$(localcli network ip netstack list) || exit 1; case "$n" in *vxlan*) localcli network ip route ipv4 list -N vxlan;; esac )', True), ('localcli network ip neighbor list', False)])), ('dvs', 'VDS', H('localcli network vswitch dvs vmware list')), ('seg', 'NSX segments', H('nsxcli -c "get logical-switches"')), ('filter', 'DFW filters', H('summarize-dvfilter')), ('vsip', 'DFW memory', H('vsipioctl getmeminfo')), ('conn', 'Host connection', H('localcli network ip connection list')), ('net', 'Network statistics', H('net-stats -A -t WicQv -i 2', '2-second measurement')), ('stor', 'Storage paths', HS([('localcli storage core path list', True, STOR_RE), ('localcli storage nfs list', False), ('localcli iscsi session list', False)])), ('fs', 'File systems', HS([('df -h', False), ('vdf -h | tail -25', False)])), ('sys', 'Version · time · load', HS([('vmware -vl', True)] + [(c, False) for c in ('localcli system ntp get', 'localcli system time get', 'localcli system process stats load get', 'uptime', 'localcli system maintenanceMode get')])), ('vmklog', 'vmkernel.log', H('tail -n 300 /var/log/vmkernel.log', 'Last 300 lines (UTC)')), ('dfwlog', 'DFW log', H('tail -n 300 /var/log/dfwpktlogs.log', 'Only rules with logging enabled are recorded (UTC)'))],
    'vm': [],
    'vnic': [('rules', 'DFW rules', dfw_rules), ('fstat', 'DFW pass · drop', dfw_stat), ('sets', 'DFW address sets', dfw_set), ('port', 'Port details', vport)],
    'vmk': [('port', 'Port details', vport)], 'vmnic': [('nic', 'NIC details', nic), ('nicd', 'Rx/Tx drops · errors', vmnic_drop)], 'pport': [('pstat', 'Drops · errors', pport_stat)],
}


import vmview as _vm
VIEWS['vm'] = _vm.VIEWS


LB_DEV = ('vs', 'pool', 'hc', 'ses', 'per', 'snat', 'err')      # LB 탭 중 Edge CLI로 읽는 것(Structure 는 lbdiag 가 Edge 를 따로 고른다)


def lb_active(f, x):
    """LBACTIVE-N1: LB 정보는 그 LB가 Active인 Edge에만 있다(Standby Edge 의 session-tables 는 비어 있다, 2026-12-07 실측).
    이 개체의 Edge가 지금 Standby이면 같은 LB(같은 LB ID)의 Active Edge 개체를 돌려준다. (읽을 개체, 화면에 붙일 문장)
    지금 HA는 Manager 값(edgesr.ha_now), 못 읽으면 마지막 동기화 값. Active 쪽을 하나로 정하지 못하면 이 개체 그대로(문장으로 밝힌다)"""
    if x.get('kind') != 'lb' or not x.get('lb'): return x, ''
    import edgesr
    try: h = edgesr.ha_now(f, x)
    except Exception: h = {'now': x.get('ha') or '', 'src': 'sync'}
    now = h.get('now') or x.get('ha') or ''
    if now == 'Active': return x, ''
    idx = getattr(f, 'idx', None) or {}
    peers = [y for y in list(idx.values()) if y.get('kind') == 'lb' and y.get('lb') == x['lb'] and y.get('id') != x.get('id')]
    if h.get('src') == 'manager' and h.get('nodes'):
        ips = {(idx.get(n.get('edge_id')) or {}).get('ip') for n in h['nodes'] if n.get('state') == 'Active'}
        act = [y for y in peers if y.get('edge') in ips]
    else:
        act = [y for y in peers if y.get('ha') == 'Active']
    me = edge_name(f, x)
    if len(act) != 1:
        return x, ('On this Edge (%s) the HA state of the gateway of this load balancer is %s, and the Edge where it is Active could not be identified, so the values below are read on this Edge. A Standby Edge holds no load balancer sessions, so empty tables here do not show that there are none.' % (me, now or 'Unknown'))
    y = act[0]
    if h.get('src') == 'manager': return y, 'Read on %s, where the gateway of this load balancer is Active now (NSX Manager). On this Edge (%s) its HA state is %s.' % (edge_name(f, y), me, now or 'Unknown')
    return y, 'Read on %s, where the gateway of this load balancer was Active at the last inventory sync. NSX Manager could not be read, so this may have changed since. On this Edge (%s) its HA state is %s.' % (edge_name(f, y), me, now or 'Unknown')


def edge_name(f, x):
    e = next((y for y in list((getattr(f, 'idx', None) or {}).values()) if y.get('kind') == 'edge' and y.get('ip') == x.get('edge')), None)
    return (e or {}).get('name') or x.get('edge') or '?'


def view(f, x, key):
    for k, t, fn in VIEWS.get(x['kind'], []):
        if k == key:
            y, why = lb_active(f, x) if key in LB_DEV else (x, '')
            o = __import__('objparse').decorate(f, y, key, fn(f, y))      # 화면용 그림 · 판정 구조(od)를 붙인다. 상태 비교 · 기간 수집은 VIEWS 를 직접 불러 붙지 않는다
            if why and isinstance(o, dict): o['readon'] = why; o['read_on'] = {'id': y.get('id'), 'edge': edge_name(f, y), 'moved': y is not x}      # note 와 따로: note 는 문장 전체로 번역된다
            return o
    raise ValueError('Unknown query item')


# Edge 코어 — DPDK(Datapath) 코어와 서비스 코어를 나누고, 서비스 코어를 쓰는 프로세스를 이름으로 묶는다
import time
CORE_CMD = r'''cat /proc/cmdline; echo @@; p() { grep "^cpu[0-9]" /proc/stat; echo @P; cat /proc/[0-9]*/stat 2>/dev/null; echo @@; }; FIRSTp; for i in $(pgrep -f 'bin/nginx -u'); do echo $i $(tr '\0' ' ' < /proc/$i/cmdline); done; echo @@; grep -E "^Mem(Total|Available)" /proc/meminfo'''
GROUP = [(r'^dp-fp', 'dp'), (r'^nginx', 'NSX LB (nginx)'), (r'^(lb-disp|nsx\.disp|W#\d)', 'NSX LB dispatcher'), (r'^(bgpd|zebra|watchfrr|bfdd|staticd|ospfd|mgmtd)', 'Routing (FRR)'), (r'^datapathd|^dp-', 'datapathd control threads'), (r'^(nsxa|nsx-edge|nsd|local-|nestdb|nsx-proxy|nsx-opsagent|nsx-agg|netopa|nsx-sha|python)', 'NSX agents'), (r'^(kni|ksoftirqd|kworker|rcu|migration|irq)', 'Kernel')]


def cores(f, x):
    import re as _r
    d = {'dp': [], 'svc': [], 'proc': [], 'root': False, 'why': ''}
    for z in next((w['CpuStats'] for w in js(f.cli2(x['ip'], 'get dataplane perfstats 1')) if 'CpuStats' in w), []):
        if str(z.get('usage'))[:1].isdigit(): d['dp'].append(dict({k: num(z.get(k)) for k in ('usage', 'rx', 'tx', 'slowpath', 'crypto', 'intercore', 'kni')}, core=int(z['core'])))
    dp = {z['core'] for z in d['dp']}
    old = f.snap.get(x['ip']); use = old and 3 < time.time() - old[0] < 90      # 앞 조회부터의 평균. 처음 한 번만 2초를 잰다
    try: o = f.ssh('edgeroot', x['ip']).run(CORE_CMD.replace('FIRST', '' if use else 'p; sleep 2; '), ok=None).split('@@\n')
    except Exception as e:
        d['why'] = str(e)
        try: from devices import svc_why; d['ws'] = svc_why(e)[0]      # 화면이 이유별 문구를 고른다(rejected · timeout · unreachable · login)
        except Exception: pass
        if 'login required' in d['why'] and 'rejected' not in d['why']: d['ws'] = 'login'
        return d
    if len(o) != (4 if use else 5) or not all('@P\n' in z and _r.search(r'^cpu\d', z, _r.M) for z in o[1:2 if use else 3]) or 'MemTotal' not in o[-1]:      # QA RK-OPS-03: 이은 명령의 한 구역이 비거나 잘리면 0이 아니라 '읽지 못함'
        d['why'] = 'The Edge root output was incomplete (%d of %d parts, /proc/stat or /proc/meminfo missing). Read again' % (len(o), 4 if use else 5); return d
    iso = _r.search(r'isolcpus=([\d,-]+)', o[0]); d['root'] = True; d['iso'] = iso.group(1) if iso else ''
    def part(t):
        a, _, b = t.partition('@P\n'); c = {int(m[0]): list(map(int, m[1].split()[:8])) for m in _r.findall(r'^cpu(\d+)\s+(.*)$', a, _r.M)}; p = {}
        for l in b.splitlines():
            m = _r.match(r'(\d+) \((.*)\) \S (\d+) (.*)', l)
            if m: w = m.group(4).split(); p[int(m.group(1))] = (m.group(2), int(m.group(3)), int(w[9]) + int(w[10]), int(w[34]), int(w[19]))
        return c, p
    if use: c0, p0 = old[1]; c1, p1 = part(o[1])
    else: (c0, p0), (c1, p1) = part(o[1]), part(o[2])
    if not old or time.time() - old[0] > 3: f.snap[x['ip']] = (time.time(), (c1, p1))
    o = ['', '', ''] + o[2 if use else 3:]; d['span'] = round(time.time() - old[0]) if use else 2; tick = 0
    for k in sorted(c1):
        v = [b - a for a, b in zip(c0.get(k, c1[k]), c1[k])]; t = sum(v) or 1; tick = max(tick, t)
        if k not in dp: d['svc'].append({'core': k, 'usage': round(100 * (1 - (v[3] + v[4]) / t), 1), 'user': round(100 * (v[0] + v[1]) / t, 1), 'sys': round(100 * v[2] / t, 1), 'irq': round(100 * (v[5] + v[6]) / t, 1)})
    lbname = {y['lb']: y['name'] for y in x['children'] if y['kind'] == 'lb'}; owner = {}
    for l in o[3].splitlines():
        m = _r.match(r'(\d+) .*-u ([0-9a-f-]{36})', l)
        if m: owner[int(m.group(1))] = lbname.get(m.group(2), m.group(2)[:8])
    g = {}
    for i, (n, pp, t, cpu, st) in p1.items():
        if n in ('cat', 'sleep', 'bash', 'sh', 'grep', 'pgrep', 'tr') and i not in p0: continue
        b = p0.get(i); u = 100 * (t - (b[2] if b and b[4] == st else t)) / (tick or 1)
        if u <= 0: continue
        if cpu in dp: k = 'dp'
        elif n == 'datapathd': n, k = 'datapathd (including DPDK)', 'dp'
        else: k = next((v for e, v in GROUP if _r.match(e, n)), 'Other')
        o_ = owner.get(i) or owner.get(pp)
        d['proc'].append({'pid': i, 'name': n + (' — ' + o_ if o_ else ''), 'group': k, 'cpu': round(u, 1), 'core': cpu})
        if k != 'dp': g[k] = g.get(k, 0) + u
    d['proc'].sort(key=lambda z: -z['cpu']); d['proc'] = d['proc'][:40]; d['group'] = sorted(([k, round(v, 1)] for k, v in g.items()), key=lambda z: -z[1])
    rest = sum(z['usage'] for z in d['svc']) - sum(v for k, v in g.items())
    if rest > 1: d['group'].append(['Short-lived commands (including reads)', round(rest, 1)])
    m = dict(_r.findall(r'Mem(Total|Available):\s+(\d+)', o[4])); d['mem'] = round(100 * (1 - int(m['Available']) / int(m['Total'])), 1) if len(m) == 2 else None
    return d
