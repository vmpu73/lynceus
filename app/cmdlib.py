"""Device Commands — Edge root(edge-appctl)와 ESX root에서 실행하는 조회 명령 목록과 허용 규칙.
목록에 없는 명령도 입력할 수 있지만, 허용한 프로그램의 읽기 동작만 통과한다. 셸 기호(; | & > ` $ 따옴표)는 막는다.
명령 이름과 출력 형식은 NSX 4.2.3 Edge VM, ESX 8.0.3에서 실측했다(tools/cmdlib/)."""
import json, os, re

E = '/var/run/vmware/edge/'
A = lambda s, rest: 'edge-appctl -t %s%s.ctl %s' % (E, s, rest)
D = lambda rest: A('dpd', rest)

# (기기, 분류, 명령, 설명). {이름}은 선택한 장비에서 읽은 값으로 채운다.
CAT = [
    ('edge', 'Datapath cores', D('cpuusage/show'), 'Usage, packets per second and poll rounds of each DPDK core'),
    ('edge', 'Datapath cores', D('lcore_conf/get'), 'Which NIC receive queues each DPDK core polls'),
    ('edge', 'Datapath cores', D('packet_queue/show'), 'Packets received per core, port and queue'),
    ('edge', 'Datapath cores', D('interrupt_stats/show'), 'How often each core switched between polling and interrupt mode'),
    ('edge', 'Datapath cores', D('slowpath/show stats'), 'Packets sent from the fast path to the slow path, per core'),
    ('edge', 'Datapath cores', D('intercore/show stats'), 'Packets handed between cores and enqueue errors'),
    ('edge', 'Flow cache and memory', D('flow_cache/mega/show'), 'Mega flow cache hits, misses and hit rate per core'),
    ('edge', 'Flow cache and memory', D('flow_cache/micro/show'), 'Micro flow cache hits, misses and hit rate per core'),
    ('edge', 'Flow cache and memory', D('flow_cache/config/show'), 'Flow cache settings'),
    ('edge', 'Flow cache and memory', D('mempool/show'), 'Packet buffer pools: size, in use and available'),
    ('edge', 'Flow cache and memory', D('mbuf_usage/show'), 'Packet buffers queued on each receive and transmit ring'),
    ('edge', 'Flow cache and memory', D('memory/show malloc_heap'), 'Datapath heap memory per NUMA socket'),
    ('edge', 'Ports and NICs', D('physical_port/show'), 'Fast path ports: link, speed, driver, MAC, offloads'),
    ('edge', 'Ports and NICs', D('physical_port/show {pport} stats'), 'Packet, byte, error and drop counters of one port'),
    ('edge', 'Ports and NICs', D('physical_port/show {pport} xstats'), 'Extended driver counters of one port, including queue drops'),
    ('edge', 'Ports and NICs', D('physical_port/show {pport} rss load'), 'How received traffic is spread over the queues of one port'),
    ('edge', 'Ports and NICs', D('bond/show'), 'Bonds and their member ports (Bare Metal Edge)'),
    ('edge', 'Ports and NICs', D('bond/stats'), 'Bond counters (Bare Metal Edge)'),
    ('edge', 'Overlay and BFD', D('vtep/show'), 'TEPs known to this Edge, local and remote'),
    ('edge', 'Overlay and BFD', D('tunnel_port/show'), 'Geneve tunnels: remote TEP, MTU, state'),
    ('edge', 'Overlay and BFD', D('bfd/show sessions'), 'BFD sessions of tunnels and routers with their state and diagnostics'),
    ('edge', 'Overlay and BFD', D('bfd/show sessions stats'), 'BFD sessions with packet counters'),
    ('edge', 'Overlay and BFD', D('pmtu_cache/show'), 'Path MTU learned per destination'),
    ('edge', 'Routing and HA', A('rcpm', 'bgp-neigh/show'), 'BGP neighbors configured on this Edge'),
    ('edge', 'Routing and HA', A('rcpm', 'ha-op-state/show'), 'Tier-0 HA operational state of this Edge'),
    ('edge', 'Routing and HA', A('rcpm', 'routing-state/show'), 'Routing state of this Edge'),
    ('edge', 'Routing and HA', A('nsxa', 'edge-cluster/show'), 'Edge cluster peers and the sessions between them'),
    ('edge', 'Routing and HA', D('neigh/show'), 'ARP and neighbor table of the datapath'),
    ('edge', 'Firewall and services', D('fw/show {lif} connections'), 'Gateway firewall connections on one interface'),
    ('edge', 'Firewall and services', D('fw/show {lif} rulestat'), 'Gateway firewall rule hit counters on one interface'),
    ('edge', 'Firewall and services', D('fw/show {lif} stats'), 'Gateway firewall counters on one interface'),
    ('edge', 'Firewall and services', D('dp/version'), 'Datapath version'),
    ('host', 'NUMA', 'sched-stats -t numa-pnode', 'Each NUMA node: memory, free memory and CPU load'),
    ('host', 'NUMA', 'sched-stats -t numa-clients', 'Each VM: home node and local and remote memory'),
    ('host', 'NUMA', 'sched-stats -t numa-migration', 'Each VM: how many times it moved between nodes, by reason'),
    ('host', 'NUMA', 'sched-stats -t numa-cnode', 'Each VM: time spent on each node'),
    ('host', 'NUMA', 'sched-stats -t numa-latency', 'Memory latency between NUMA nodes (hosts with more than one node)'),
    ('host', 'NUMA', 'sched-stats -t vcpu-node-run-times', 'Time each vCPU ran on each node'),
    ('host', 'NUMA', 'sched-stats -t ncpus', 'Packages, NUMA nodes, cores and threads'),
    ('host', 'NUMA', 'vsish -e get /config/Numa/intOpts/{numaopt}', 'Current and default value of one NUMA scheduler setting'),
    ('host', 'CPU and memory', 'sched-stats -t pcpu-load', 'Load of each physical CPU'),
    ('host', 'CPU and memory', 'sched-stats -t llc-load', 'Last level cache load'),
    ('host', 'CPU and memory', 'sched-stats -t vcpu-state-times', 'Run, ready, wait and co-stop time of each vCPU'),
    ('host', 'CPU and memory', 'sched-stats -t sys-service-stats', 'CPU used by host system services'),
    ('host', 'CPU and memory', 'sched-stats -t power-pstates', 'CPU power states (P-states)'),
    ('host', 'CPU and memory', 'memstats -r vm-stats', 'Memory of each VM: granted, consumed, ballooned, swapped'),
    ('host', 'CPU and memory', 'memstats -r comp-stats', 'Host memory: free, compressed, swapped'),
    ('host', 'NICs and ports', 'localcli network nic list', 'Physical NICs: driver, link, speed, MTU'),
    ('host', 'NICs and ports', 'localcli network nic stats get -n {vmnic}', 'Packet, error and drop counters of one NIC'),
    ('host', 'NICs and ports', 'localcli network nic ring current get -n {vmnic}', 'Current receive and transmit ring sizes of one NIC'),
    ('host', 'NICs and ports', 'localcli network nic ring preset get -n {vmnic}', 'Largest ring sizes the NIC supports'),
    ('host', 'NICs and ports', 'vsish -e get /net/pNics/{vmnic}/stats', 'Driver counters of one NIC, including ring full drops'),
    ('host', 'NICs and ports', 'net-stats -l', 'Ports on the host switches and what is connected to each'),
    ('host', 'NICs and ports', 'net-stats -p {port} -t WwQqih -i 5 -n 1', 'Rates, queue and interrupt stats of one port over 5 seconds'),
    ('host', 'NICs and ports', 'net-stats -A -t vW -i 5 -n 1', 'Rates of every port over 5 seconds'),
    ('host', 'Distributed firewall', 'summarize-dvfilter', 'Filters attached to each VM port, including the DFW filter names'),
    ('host', 'Distributed firewall', 'vsipioctl getfilters', 'DFW filters on this host'),
    ('host', 'Distributed firewall', 'vsipioctl getrules -f {filter}', 'DFW rules applied to one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getaddrsets -f {filter}', 'Address sets used by the rules of one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getflows -f {filter}', 'Connections tracked by the DFW on one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getfilterstat -f {filter}', 'DFW counters of one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getmeminfo', 'DFW memory use on this host'),
    ('host', 'Overlay and TEP', 'localcli network ip interface list', 'VMkernel interfaces with their netstack, MTU and port group'),
    ('host', 'Overlay and TEP', 'localcli network ip interface ipv4 get', 'VMkernel IPv4 addresses'),
    ('host', 'Overlay and TEP', 'localcli network ip route ipv4 list -N vxlan', 'Routes of the TEP netstack'),
    ('host', 'Overlay and TEP', 'localcli network ip neighbor list -N vxlan', 'ARP table of the TEP netstack'),
    ('host', 'Overlay and TEP', 'vmkping -I {tep} -S vxlan -d -s 1572 -c 3 {ip}', 'Geneve MTU test to another TEP: 1572 bytes without fragmentation'),
    ('host', 'Overlay and TEP', 'nsxdp-cli bfd sessions list', 'BFD sessions of the host tunnels'),
    ('host', 'Overlay and TEP', 'nsxdp-cli vswitch instance list', 'NSX switches on the host and their ports'),
]

ARGS = {'pport': 'Edge fast path port', 'lif': 'Gateway interface', 'vmnic': 'Physical NIC', 'port': 'Switch port', 'filter': 'DFW filter of a vNIC',
        'tep': 'TEP VMkernel interface', 'ip': 'IP address of another TEP', 'numaopt': 'NUMA setting'}
NUMAOPT = ['LocalityWeightActionAffinity', 'LocalityWeightMem', 'MigThreshold', 'MigImbalanceThreshold', 'MinMigInterval', 'RebalanceEnable', 'PageMigEnable', 'MonMigEnable', 'PreferHT', 'CoreCapRatioPct']

SAFE = re.compile(r'^[A-Za-z0-9_.:/,=@+%-]{1,200}$')
READ = re.compile(r'^(show|get|list|stats|xstats|version|status|state|table|lookup|match|help)([-_]?\w*)$')
BAD = re.compile(r'set|clear|reset|start|stop|dump|add|del|remove|flush|load|push|update|trigger|inject|enable|disable|quit|exit|test|notify|garp|span|walk', re.I)
ARGBAD = {'set', 'clear', 'reset', 'start', 'stop', 'add', 'del', 'delete', 'remove', 'flush', 'enable', 'disable', 'dump'}
SOCK = ('dpd', 'nsxa', 'rcpm', 'dhcp')
SCHED = {'vcpu-state-times', 'vcpu-run-times', 'vcpu-state-counts', 'vcpu-run-states', 'vcpu-alloc', 'vcpu-migration-stats', 'vcpu-load', 'vcpu-comminfo', 'vcpu-node-run-times', 'ncpus', 'cpu', 'pcpu-stats', 'pcpu-load', 'llc-load', 'qos-monitor', 'qos-enforcement', 'overhead-histo', 'sys-service-stats', 'run-state-histo', 'wait-state-histo', 'groups', 'power-pstates', 'power-cstates', 'numa-clients', 'numa-migration', 'numa-cnode', 'numa-pnode', 'numa-latency', 'numa-global'}
MEMR = {'group-stats', 'vm-stats', 'uw-stats', 'buddy-stats', 'pshare-stats', 'swap-stats', 'comp-stats', 'lpool-stats', 'heap-stats', 'slab-stats', 'guest-stats', 'zip-stats', 'lpage-stats', 'mpage-stats', 'hw-stats'}
VSIP = {'getfilters', 'getfwconfig', 'getrules', 'getrule', 'getmpsrules', 'getaddrsets', 'getaddrset', 'getcontainers', 'getcontainer', 'getflows', 'getdiscoveredips', 'getconncount', 'getconnections', 'getmeminfo', 'getfilterstat', 'getfilterstats', 'getfloodstat', 'getsisvmstats', 'getsistatus', 'help'}
NSXDP_VERB = {'get', 'list', 'stats', 'status', 'get-counters', 'processed-get'}
try: NSXDP = {p for p, _ in json.load(open(os.path.join(os.path.dirname(__file__), 'nsxdp_leaves.json')))}
except (OSError, ValueError): NSXDP = set()
EDGE_FIXED = {'top -b -n 1', 'free -m', 'df -h', 'uptime', 'cat /proc/meminfo', 'cat /proc/cpuinfo', 'ip -s link', 'ip addr'}
HOST_FIXED = {'vmware -v', 'uptime', 'vdf -h', 'summarize-dvfilter'}


def _flags(w, ok, num=None):
    """ok: 값이 없는 옵션, num: 값을 받는 옵션 {이름: (최소, 최대)} 또는 None(아무 값)"""
    i = 0; num = num or {}
    while i < len(w):
        x = w[i]
        if x in ok: i += 1
        elif x in num:
            if i + 1 >= len(w): raise ValueError('%s needs a value' % x)
            r = num[x]
            if r and not (w[i + 1].isdigit() and r[0] <= int(w[i + 1]) <= r[1]): raise ValueError('%s takes a number from %d to %d' % (x, r[0], r[1]))
            i += 2
        else: raise ValueError('Option not allowed: %s' % x)


# 비밀값(복구 키 · SNMP community · IPsec 키 · iSCSI CHAP 암호 · 키 저장소)을 출력하는 localcli 네임스페이스. Device API의 /snmp 차단과 같은 정책
SECRETNS = (('system', 'settings', 'encryption', 'recovery'), ('system', 'settings', 'encryption'), ('system', 'snmp'), ('network', 'ip', 'ipsec'),
            ('iscsi', 'adapter', 'auth'), ('iscsi', 'adapter', 'target', 'portal', 'auth'), ('system', 'security', 'keypersistence'), ('system', 'account'),
            ('system', 'security', 'certificatestore'), ('software', 'acceptance'), ('vsan', 'encryption'))
# SEC-09: vsish 와 localcli 는 허용 목록으로만(차단 목록 방식은 모르는 노드 · 네임스페이스를 통과시킨다).
# vsish: 진단에 쓰는 트리(네트워크 · 스케줄러 · 메모리 · 하드웨어 · 전원 · NUMA · NSX 데이터 경로 모듈 · 저장소)와 탐색용 ls 몇 곳
VSISH_OK = ('/net/', '/sched/', '/memory/', '/hardware/', '/power/', '/numa/', '/storage/', '/perf/', '/system/heaps/', '/config/Numa/', '/config/Net/',
            '/config/Mem/', '/config/Cpu/', '/config/Disk/', '/config/Misc/', '/vmkModules/vsip/', '/vmkModules/nsxt-vdl2/', '/vmkModules/vdl2/',
            '/vmkModules/vdrb/', '/vmkModules/nsx-vdrb/', '/vmkModules/nsxt-lb/', '/vmkModules/lacp/', '/vmkModules/netsched/')
VSISH_LS = ('/', '/config/', '/vmkModules/')
# localcli: 읽기 네임스페이스(앞부분 일치). 맨 끝 동사는 get · list 만(아래 검사), 비밀 네임스페이스(SECRETNS)는 이 안에서도 막는다
LOCALCLI_OK = (('network',), ('storage',), ('hardware',), ('vm', 'process'), ('iscsi', 'session'), ('iscsi', 'adapter'), ('iscsi', 'networkportal'),
               ('iscsi', 'logicalnetworkportal'), ('iscsi', 'physicalnetworkportal'), ('nvme',), ('vsan', 'network'), ('vsan', 'cluster'), ('vsan', 'storage'),
               ('vsan', 'health'), ('vsan', 'debug'), ('system', 'time'), ('system', 'ntp'), ('system', 'process'), ('system', 'maintenancemode'),
               ('system', 'coredump'), ('system', 'uuid'), ('system', 'version'), ('system', 'hostname'), ('system', 'module'), ('system', 'visorfs'),
               ('system', 'stats'), ('system', 'boot'), ('system', 'syslog'), ('system', 'settings', 'advanced'), ('system', 'settings', 'kernel'),
               ('software', 'vib'), ('software', 'profile'), ('software', 'component'), ('software', 'baseimage'), ('sched',), ('device',), ('graphics',))
# edge-appctl · Edge CLI에서 키 · 세션 비밀 · 계정을 보여 줄 수 있는 동작(장비 확인 전이라 이름으로 넓게 막는다)
# dpd ipsec/show sad 는 SA의 암호화 키를 출력한다(도움말 tools/cmdlib/dpd_help.txt)
EDGESECRET = re.compile(r'(\bsad\b|psk|pre-?shared|secret|passw|private|\bkeys?\b|certificate|snmp|\busers?\b|peer-?code|radius|tacacs|credential)', re.I)


def check(dev, cmd):
    """허용하면 정리한 명령을, 아니면 ValueError"""
    c = ' '.join(cmd.split())
    if not c: raise ValueError('Enter a command, or pick one from the list')
    w = c.split(' ')
    if any(not SAFE.match(x) for x in w): raise ValueError('Quotes, pipes, redirection and other shell characters are not allowed. Use the terminal for those')
    if '{' in c: raise ValueError('Fill in the value marked with { }')
    if dev == 'edge':
        if c in EDGE_FIXED: return c
        if w[0] != 'edge-appctl': raise ValueError('Only edge-appctl and a few system commands (top, free, df) are allowed on the Edge here')
        if len(w) < 4 or w[1] != '-t' or not re.match(r'^%s(%s)\.ctl$' % (re.escape(E), '|'.join(SOCK)), w[2]): raise ValueError('Use edge-appctl -t /var/run/vmware/edge/<dpd|nsxa|rcpm|dhcp>.ctl <command>')
        a = w[3].rsplit('/', 1)[-1]
        if not READ.match(a) or BAD.search(w[3]) or any(x.lower() in ARGBAD for x in w[4:]): raise ValueError('Only read actions (show, get, stats, version) are allowed here: %s' % w[3])
        if EDGESECRET.search(' '.join(w[3:])): raise ValueError('This action can show keys, certificates, accounts or VPN secrets and is not allowed here')
        return c
    if c in HOST_FIXED: return c
    p, r = w[0], w[1:]
    if p == 'sched-stats':
        if len(r) < 2 or r[0] != '-t' or r[1] not in SCHED: raise ValueError('Use sched-stats -t <type>, for example numa-clients')
        _flags(r[2:], (), {'-w': None, '-g': None, '-p': None, '-l': None}); return c
    if p == 'memstats':
        if len(r) < 2 or r[0] != '-r' or r[1] not in MEMR: raise ValueError('Use memstats -r <report>, for example vm-stats')
        _flags(r[2:], ('-v',), {'-s': None, '-u': None}); return c
    if p == 'vsish':
        if len(r) != 3 or r[0] != '-e' or r[1] not in ('get', 'cat', 'ls') or '..' in r[2] or not r[2].startswith('/'): raise ValueError('Use vsish -e get|cat|ls /path')
        v = r[2]
        if not re.fullmatch(r'/[A-Za-z0-9_.:/-]*', v) or '//' in v: raise ValueError('The vsish path can contain letters, digits and _ . : - / only')
        if not (v.startswith(VSISH_OK) or (r[1] == 'ls' and v in VSISH_LS)):
            raise ValueError('This vsish node is not in the allowed list (network, scheduler, memory, hardware, power, NUMA, NSX datapath modules, storage). Use the terminal for others')
        return c
    if p == 'net-stats':
        _flags(r, ('-l', '-L', '-a', '-A', '-F', '-s', '-I'), {'-i': (1, 30), '-n': (1, 5), '-t': None, '-p': None, '-S': None, '-N': None, '-V': None, '-D': None}); return c
    if p == 'vsipioctl':
        if not r or r[0] not in VSIP: raise ValueError('Only vsipioctl get commands are allowed here')
        return c
    if p == 'localcli':
        ns = [x for x in r if not x.startswith('-')]
        k = next((i for i, x in enumerate(r) if x.startswith('-')), len(r))
        if not k or r[k - 1] not in ('get', 'list'): raise ValueError('Only localcli get and list commands are allowed here')
        bad = {'set', 'add', 'remove', 'kill', 'reboot', 'shutdown', 'down', 'up', 'enable', 'disable', 'reset', 'restart', 'start', 'stop', 'clear', 'delete', 'mount', 'unmount', 'load', 'unload', 'install', 'update', 'rescan', 'reload', 'register', 'unregister', 'apply', 'flush', 'move', 'rename', 'create', 'destroy', 'detach', 'attach', 'claim', 'unclaim', 'wipe', 'format'}
        if any(x in bad for x in ns) or ns.count('get') + ns.count('list') != 1: raise ValueError('Only localcli get and list commands are allowed here')
        # 전역 옵션(플러그인 폴더 · 형식 설정 파일 · 다른 서버 · 설정 파일)은 대소문자 · 줄임(접두) 형태도 막는다(QA 재검 N-8)
        if any(x.startswith('-') and len(x.split('=')[0]) > 2 and _badopt('--' + x.split('=')[0].lstrip('-').lower()) for x in r): raise ValueError('This localcli option is not allowed here')      # -plugin-dir · ---plugin-dir 같은 대시 수 변형도
        if any(x.split('=')[0] in ('-s', '-c', '-u', '-p') for x in r): raise ValueError('This localcli option is not allowed here')      # 전역 옵션 짧은 형태(-s 서버 · -c 설정 · -u · -p 계정, C-01)
        if any(tuple(ns[:len(z)]) == z for z in SECRETNS) or any(tuple(x.lower() for x in ns[:len(z)]) == z for z in SECRETNS): raise ValueError('This localcli command shows keys, communities or secrets and is not allowed here')
        if not any(tuple(x.lower() for x in ns[:len(z)]) == z for z in LOCALCLI_OK):
            raise ValueError('This localcli namespace is not in the allowed list (network, storage, hardware, vm process, iscsi session and adapter, nvme, vsan status, system status, software list). Use the terminal for others')
        return c
    if p == 'nsxdp-cli':
        k = next((i for i, x in enumerate(r) if x.startswith('-')), len(r)); path = ' '.join(r[:k])
        if not NSXDP: raise ValueError('The nsxdp-cli command list could not be loaded, so nsxdp-cli is refused')      # 목록이 없으면 막는다(C-03)
        if path not in NSXDP or not r[:k] or r[k - 1] not in NSXDP_VERB: raise ValueError('Only nsxdp-cli get, list and stats commands are allowed here')
        return c
    if p == 'vmkping':
        ip = r[-1] if r else ''
        if not re.match(r'^[0-9a-fA-F:.]+$', ip): raise ValueError('Put the destination IP address last')
        _flags(r[:-1], ('-d', '-4', '-6'), {'-I': None, '-S': None, '-s': (1, 9000), '-c': (1, 5), '-W': (1, 5)}); return c
    raise ValueError('This program is not in the allowed list: %s. Allowed: sched-stats, memstats, vsish, net-stats, vsipioctl, localcli, nsxdp-cli, vmkping, summarize-dvfilter. Use the terminal for others' % p)


LOCALCLI_BADOPT = ('--plugin-dir', '--formatter-config', '--server', '--config', '--plugin')
LOCALCLI_OKOPT = ('--formatter', '--format-param', '--debug')      # 읽기 전용 전역 옵션(출력 형식). 제품 안에서도 --formatter=xml을 쓴다(fsguard)


def _badopt(o):
    """o(소문자, '=' 앞 부분)가 금지 전역 옵션이거나 그 줄임 형태인가. 허용 옵션과 정확히 같거나 허용 옵션의 앞부분이면 막지 않는다
    (QA 재검 SEC2-N1: '--formatter'는 '--formatter-config'의 앞부분이지만 허용 옵션이다)"""
    o = o.split('=', 1)[0]
    if len(o) <= 2 or o in LOCALCLI_OKOPT or any(a.startswith(o) for a in LOCALCLI_OKOPT): return False
    return any(f == o or f.startswith(o) for f in LOCALCLI_BADOPT)

NSXP = ('vsipioctl', 'nsxdp-cli', 'net-vdl2', 'nsxcli')


def needs_nsx(dev, cmd):
    """NSX가 준비된 호스트에만 있는 명령: NSX 프로그램(vsipioctl, nsxdp-cli …)과 TEP netstack(vxlan). 화면 static/app.js dpNsx와 같은 규칙"""
    w = str(cmd or '').split()
    return dev == 'host' and bool(w) and (w[0] in NSXP or any(a in ('-N', '-S') and b == 'vxlan' for a, b in zip(w, w[1:])))


GATHER = 'localcli network nic list; echo @@; localcli network ip interface list; echo @@; localcli network ip interface ipv4 get; echo @@; summarize-dvfilter; echo @@; net-stats -l; echo @@; localcli network ip neighbor list -N vxlan'


def host_args(out):
    """인자 자동 채움: GATHER 출력에서 vmnic, vmk, 포트, DFW 필터"""
    p = (out.split('@@') + [''] * 6)[:6]
    nic = [[w[0], '%s · %s · %s Mbps · MTU %s' % (w[2], w[4], w[5], w[8])] for w in (l.split() for l in p[0].splitlines()) if w and w[0].startswith('vmnic') and len(w) > 8]
    ns = dict(re.findall(r'^(vmk\d+):\s*\n(?:.*\n)*?\s+Netstack Instance: (\S+)', p[1], re.M))
    ip4 = {w[0]: w[1] for w in (l.split() for l in p[2].splitlines()) if w and w[0].startswith('vmk') and len(w) > 1}
    tep = [[k, '%s · %s' % (ip4.get(k, ''), v)] for k, v in ns.items() if v == 'vxlan']
    flt, world = [], ''
    for l in p[3].splitlines():
        m = re.match(r'^world (\d+) vmm0:(\S+)', l)
        if m: world = m.group(2); continue
        m = re.match(r'^\s+name: (nic-\d+-eth\d+-vmware-sfw\.\d+)', l)
        if m and world: flt.append([m.group(1), world])
    port = [[w[0], '%s · %s' % (w[-1], w[3])] for w in (l.split() for l in p[4].splitlines()) if w and w[0].isdigit() and len(w) >= 6]
    return {'vmnic': nic, 'tep': tep, 'filter': flt, 'port': port, 'numaopt': [[o, ''] for o in NUMAOPT], 'ip': [[w[0], 'Remote TEP · %s' % w[-1]] for w in (l.split() for l in p[5].splitlines()) if w and re.match(r'^\d+\.\d+\.\d+\.\d+$', w[0])]}


# Edge NSX CLI(get만). 단어는 SAFE와 같은 글자만, 셸 · CLI 메타 문자(; & ` $ > < ( ) 따옴표 줄바꿈 등)는 받지 않는다.
# 파이프는 NSX CLI 필터 하나만: 정확히 "<get 명령> | find <글자>" 형식. "| json" 등 다른 파이프 · 두 번째 파이프는 받지 않는다
NSXGET = re.compile(r'^get(?: [A-Za-z0-9_.:/,@=+%-]{1,80}){0,20}$')
NSXFIND = re.compile(r'^find [A-Za-z0-9_.:/,@=+%-]{1,60}$')
NSXBAD = re.compile(r'\b(support-bundle|core-dump|core|capture|tech-support|file|files|diag|follow|watch)\b', re.I)      # follow · watch: 끝나지 않고 계속 출력하는 형식(장비에서 60초 제한까지 돈다)      # 장비에 파일을 만들거나 무거운 get 명령


def nsx_get(cmd):
    """Edge CLI 화면의 명령을 검사해 정리한 명령을 돌려준다. 허용하지 않으면 ValueError"""
    c = str(cmd or '')
    if len(c) > 200 or re.search(r'[\x00-\x1f\x7f]', c.strip()): raise ValueError('Enter one command on one line')
    c = ' '.join(c.split()); head, bar, tail = c.partition('|'); head, tail = head.strip(), tail.strip()
    if EDGESECRET.search(head): raise ValueError('This command can show keys, certificates, accounts or VPN secrets and is not allowed here')
    if not NSXGET.match(head) or NSXBAD.search(head): raise ValueError('Only read-only commands that start with get are allowed. Commands that create files or run long on the Edge (support bundle, core, capture) are not allowed here')
    if bar and not NSXFIND.match(tail): raise ValueError('Only one filter of the form | find <text> is allowed after the command. Letters, digits and . : / , - _ only')
    return head + (' | ' + tail if bar else '')
