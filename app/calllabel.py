"""장비 호출을 화면에 보일 이름으로 바꾼다. 진행 화면은 원문 명령 · API 경로 대신 무엇을 읽는지만 보여 준다.
원문은 Device Commands · Device API · Terminal · 감사 로그와 '기술 정보 표시'(사용자 메뉴, 기본 꺼짐)에서만 보인다.
표 하나(RULES)에서 고친다: 위에서부터 처음 맞는 줄. 맞는 줄이 없으면 경로(via)별 기본 이름."""
import re

_ID = re.compile(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', re.I)

# (경로 종류, 정규식, 이름). 경로 종류: api = NSX API · vCenter API, cli = 장비 명령(NSX CLI · ESX · Edge root). 정규식은 소문자 원문에 맞춘다
RULES = [
    # NSX API
    ('api', r'/alarms', 'Open alarms'),
    ('api', r'/cluster/status', 'Cluster status'),
    ('api', r'/cluster/nodes/[^/]+/status', 'Manager node status'),
    ('api', r'/cluster/nodes', 'Manager nodes'),
    ('api', r'/node/logs', 'Log files'),
    ('api', r'/api/v1/node$', 'Appliance information'),
    ('api', r'/transport-nodes/[^/]+/status', 'Transport node status'),
    ('api', r'/tunnels', 'Tunnels'),
    ('api', r'pnic-bond', 'Bonds'),
    ('api', r'/nat', 'NAT rules'),
    ('api', r'forwarding-table', 'Forwarding table'),
    ('api', r'route-table|routing-table|/routes', 'Routing table'),
    ('api', r'physical-ports/.*/stats|interfaces/.*/stats', 'Interface counters'),
    ('api', r'/dataplane', 'Datapath'),
    ('api', r'/interfaces', 'Interfaces'),
    ('api', r'/node/services', 'Services'),
    ('api', r'/transport-nodes|/edge-nodes|host-transport-nodes', 'Transport nodes'),
    ('api', r'compute-managers', 'Compute managers'),
    ('api', r'transport-zones', 'Transport zones'),
    ('api', r'ipfix', 'IPFIX settings'),
    ('api', r'realized|realization', 'Realization status'),
    ('api', r'backups', 'Backups'),
    ('api', r'/edge-clusters', 'Edge clusters'),
    ('api', r'/fabric/vifs', 'VM network interfaces'),
    ('api', r'/fabric/virtual-machines', 'Virtual machines'),
    ('api', r'/firewall/status', 'Firewall status'),
    ('api', r'/logical-routers/[^/]+/status', 'Gateway HA status'),
    ('api', r'bgp/neighbors', 'BGP neighbors'),
    ('api', r'/bgp', 'BGP settings'),
    ('api', r'/logical-routers', 'Gateways'),
    ('api', r'traceflow', 'Traceflow'),
    ('api', r'/search/', 'Object search'),
    ('api', r'detailed-status|/state$', 'Realization status'),
    ('api', r'locale-services', 'Gateway services'),
    ('api', r'/rules/[^/]+/statistics', 'Firewall rule hit counts'),
    ('api', r'(gateway|security)-policies/.*/rules', 'Firewall rules'),
    ('api', r'gateway-policies', 'Gateway firewall policies'),
    ('api', r'security-policies', 'Distributed firewall policies'),
    ('api', r'gateway-firewall', 'Gateway firewall'),
    ('api', r'/groups/[^/]+/members', 'Group members'),
    ('api', r'/groups', 'Groups'),
    ('api', r'lb-.*(statistics|service-usage)', 'Load balancer statistics'),
    ('api', r'lb-|load-balancer', 'Load balancer settings'),
    ('api', r'static-routes', 'Static routes'),
    ('api', r'tier-[01]s', 'Gateway settings'),
    ('api', r'/segments', 'Segments'),
    ('api', r'/services', 'Services'),
    ('api', r'/vpcs', 'VPCs'),
    ('api', r'/projects', 'Projects'),
    ('api', r'/ports', 'Segment ports'),
    ('api', r'/statistics', 'Statistics'),
    ('api', r'/api/v1/node', 'Appliance information'),
    ('api', r'support-bundle', 'Support bundle'),
    ('api', r'/cis/tasks', 'Task progress'),
    ('api', r'/api/session', 'Sign-in'),
    ('api', r'/events', 'Event definitions'),
    ('api', r'certificate|trust-management', 'Certificates'),
    ('api', r'/appliance/', 'Appliance status'),
    # vCenter API (SOAP 메서드 이름)
    ('api', r'^queryperf', 'Performance counters'),
    ('api', r'event', 'Events'),
    ('api', r'retrieveproperties|containerview|destroyview', 'Inventory'),
    # 장비 명령
    ('cli', r'numa|sched-stats', 'NUMA placement'),
    ('cli', r'esxtop', 'Performance counters'),
    ('cli', r'pktcap|tcpdump|capture session', 'Packet capture'),
    ('cli', r'vm-support', 'Support bundle'),
    ('cli', r'vmkping', 'TEP MTU test'),
    ('cli', r'coredump|/var/core', 'Core dumps'),
    ('cli', r'filesystem-stats|\bdf\b|vdf', 'Disk usage'),
    ('cli', r'tail -[ff]|/var/log|/var/run/log|\.log\b', 'Logs'),
    ('cli', r'firewall .*connection|vsipioctl getflows', 'Firewall connections'),
    ('cli', r'firewall interfaces', 'Firewall interfaces'),
    ('cli', r'ruleset rules|vsipioctl getrules', 'Firewall rules'),
    ('cli', r'ruleset stats|getfilterstat|getconncount', 'Firewall counters'),
    ('cli', r'vsipioctl getaddrsets', 'Firewall address sets'),
    ('cli', r'vsipioctl getmeminfo', 'Firewall memory'),
    ('cli', r'vsipioctl getfilters', 'Firewall filters'),
    ('cli', r'summarize-dvfilter', 'Filters on VM ports'),
    ('cli', r'virtual-servers stats', 'Virtual server statistics'),
    ('cli', r'virtual-servers', 'Virtual server status'),
    ('cli', r'health-check-table', 'Health check table'),
    ('cli', r'pools', 'Pool status'),
    ('cli', r'persistence-tables', 'Persistence table'),
    ('cli', r'session-tables', 'Session table'),
    ('cli', r'load-balancer .*error-log', 'Load balancer error log'),
    ('cli', r'load-balancers', 'Load balancers'),
    ('cli', r'logical-router .*interface .*stats', 'Gateway interface counters'),
    ('cli', r'logical-router .*interfaces', 'Gateway interfaces'),
    ('cli', r'bgp', 'BGP neighbors'),
    ('cli', r'logical-router .*route', 'Routing table'),
    ('cli', r'logical-router .*forwarding', 'Forwarding table'),
    ('cli', r'logical-router .*neighbor', 'ARP table'),
    ('cli', r'high-availability|ha-history|history state', 'High availability'),
    ('cli', r'logical-routers', 'Gateways'),
    ('cli', r'physical[-_]port.*(stats|xstats)|/net/pnics/', 'Physical NIC counters'),
    ('cli', r'physical[-_]ports?\b', 'Physical ports'),
    ('cli', r'clientstats|vmxnet3|rxsummary', 'vNIC counters'),
    ('cli', r'perfstats|cpuusage', 'Datapath performance'),
    ('cli', r'flow[-_]cache', 'Flow cache'),
    ('cli', r'dataplane memory|mempool|mbuf|malloc_heap|memory/show', 'Datapath memory'),
    ('cli', r'bfd', 'BFD sessions'),
    ('cli', r'tunnel[-_]ports?|vtep', 'Tunnels'),
    ('cli', r'edge-cluster', 'Edge cluster status'),
    ('cli', r'dataplane|edge-appctl', 'Datapath'),
    ('cli', r'memory-stats|/memory/|\bfree\b', 'Memory usage'),
    ('cli', r'processes|\bps\b|\btop\b', 'Processes'),
    ('cli', r'controllers', 'Controller connections'),
    ('cli', r'managers', 'Manager connections'),
    ('cli', r'logical-switches', 'Segments'),
    ('cli', r'bridge', 'Bridges'),
    ('cli', r'bonds?\b', 'Bonds'),
    ('cli', r'net-stats -l', 'Switch ports'),
    ('cli', r'net-stats', 'Network statistics'),
    ('cli', r'ip connection', 'Network connections'),
    ('cli', r'ip neighbor', 'ARP table'),
    ('cli', r'ip route', 'Routing table'),
    ('cli', r'net-vdl2', 'Overlay status'),
    ('cli', r'/proc/|/sys/class/net', 'System information'),
    ('cli', r'vswitch|portsets', 'Virtual switches'),
    ('cli', r'nic list|nic get|nic stats|nic ring', 'Physical NICs'),
    ('cli', r'vm process', 'Running VMs'),
    ('cli', r'vmknic|netstack', 'VMkernel interfaces'),
    ('cli', r'vmware -v|system (ntp|time|maintenance)|uptime', 'Host information'),
    ('cli', r'get version', 'Version'),
    ('cli', r'interfaces?\b', 'Interfaces'),
]
_R = [(k, re.compile(p), t) for k, p, t in RULES]
DEFAULT = {'NSX API': 'NSX Manager data', 'vCenter API': 'vCenter data', 'CLI': 'Device status', 'SSH (ESX)': 'Host data', 'SSH (Edge root)': 'Edge system data'}
# 짧은 장비 쪽 객체 이름(포트 · NIC)은 이름 뒤에 붙인다. UUID는 붙이지 않는다
_OBJ = re.compile(r'\b(fp-eth\d+|vmnic\d+|vmk\d+)\b')


def label(via, what):
    """장비 호출 하나 → (화면 이름, 장비 쪽 대상). 예: ('CLI', 'get physical-port fp-eth0 stats | json') → ('Physical NIC counters', 'fp-eth0')"""
    w = (what or '').strip(); k = 'api' if 'API' in (via or '') else 'cli'
    if k == 'api': w = re.sub(r'^(GET|POST|PUT|PATCH|DELETE)\s+', '', w).split('?')[0]
    s = _ID.sub('{id}', w).lower()
    for kk, rx, t in _R:
        if kk == k and rx.search(s):
            o = _OBJ.search(w) if k == 'cli' else None
            return t, o.group(1) if o else ''
    return DEFAULT.get(via, 'Device data'), ''


# Running Tasks의 장비 쪽 작업 이름(jobs.begin의 what) → 화면 이름. 판단에 쓰는 원래 값(what)은 바꾸지 않는다
def job(what):
    w = what or ''
    if w == 'esxtop': return 'Live performance counters'
    if w == 'vm-support bundle': return 'Support bundle collection'
    if w.startswith('Log stream '):
        n = [p.rsplit('/', 1)[-1] for p in w[11:].split() if p]
        return 'Log stream' + (' · ' + ', '.join(n[:3]) + (' +%d' % (len(n) - 3) if len(n) > 3 else '') if n else '')
    return w
