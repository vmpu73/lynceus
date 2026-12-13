"""Device API — NSX Manager · Edge · vCenter · ESXi의 읽기 전용 API를 Device Commands처럼 고르고 실행한다.

- 목록 두 가지: 증상별로 고른 조회 API(CAT)와, 장비가 스스로 내주는 명세로 만든 전체 GET 목록(spec).
  NSX Manager: GET /api/v1/spec/openapi/nsx_api.json · nsx_policy_api.json (장비 버전 그대로, 문서를 싣지 않는다)
  vCenter: GET /api/vapi/metadata/metamodel/component(/{id}) 의 GET 매핑(vSphere Automation API 메타데이터)
  ESXi: 일반 REST API가 없어 vCenter의 vSphere Web Services(PropertyCollector)로 HostSystem 속성을 읽는다.
- 실행은 GET만. 경로 · 쿼리 검증, 비밀이나 큰 덤프를 내주는 경로 차단(DENY), 응답 5 MB 상한, 시간 제한, NSX cursor 다음 쪽.
- 장비 연결은 등록한 계정 · 인증서 규칙(검증 · 지문 고정)을 그대로 쓴다. 호출마다 감사 로그(장비 · 경로, 응답 본문은 남기지 않음)."""
import asyncio, json, os, re, threading, time, urllib.parse
import requests
import neterr      # 연결 · TLS 실패 이유를 고정 문구로(화면 번역)
import devices      # 장비별 호출 한도(NSX_RATE · VC_RATE) · NSX 세션 인증
from xml.sax.saxutils import escape

MAXB = 5 << 20                  # 화면으로 보내는 응답 상한
SPECMAX = 64 << 20              # 명세 내려받기 상한(NSX 4.2.3 실측: 5.5 MB + 9.5 MB)
TMO = (8, 60)                   # (연결, 읽기) 초. vCenter /api/appliance/system/storage는 30초를 넘기기도 한다(실측)
SRCS = {'nsx': 'NSX Manager', 'edge': 'NSX Edge', 'vc': 'vCenter', 'esx': 'ESXi'}
UUIDR = r'^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
IDR = r'^[A-Za-z0-9_.:@~()+, -]{1,200}$'      # 경로 한 칸(슬래시 없음)
PPR = r'^/(infra|orgs/[A-Za-z0-9_.-]+/projects/[A-Za-z0-9_.-]+/infra)(/[A-Za-z0-9_.:@~()+, -]{1,200}){1,12}$'      # 정책 개체 경로
MOR = r'^[a-z][a-z]*(-[a-z]*)?-?[a-z]?[0-9]+$'       # vCenter 개체 ID(host-77, vm-12, domain-c9, datastore-15, network-o20 …)

# 인자 종류: 이름 → (화면 이름, 검증 정규식, 'path'(정책 경로를 그대로) 또는 'seg'(한 칸, URL 인코딩))
PT = {
    'edge': ('Edge transport node', UUIDR, 'seg'), 'tn': ('Transport node (Edge or host)', UUIDR, 'seg'), 'node': ('NSX Manager node', UUIDR, 'seg'),
    'ecl': ('Edge cluster', UUIDR, 'seg'), 'cm': ('Compute manager', UUIDR, 'seg'), 'lr': ('Logical router (gateway)', UUIDR, 'seg'), 'epath': ('This Edge in policy (edge path)', PPR, 'path'),
    'pport': ('Fast path port', r'^[A-Za-z0-9_.:-]{1,64}$', 'seg'), 'eif': ('Edge interface', r'^[A-Za-z0-9_.:-]{1,64}$', 'seg'),
    't0': ('Tier-0 gateway', PPR, 'path'), 't1': ('Tier-1 gateway', PPR, 'path'), 'gw': ('Gateway (Tier-0 or Tier-1)', PPR, 'path'),
    't0ls': ('Tier-0 locale service', PPR, 'path'), 'seg': ('Segment', PPR, 'path'), 'lbs': ('Load balancer service', PPR, 'path'),
    'lbvs': ('Virtual server (with its LB service)', PPR, 'path'), 'lbpool': ('Pool (with its LB service)', PPR, 'path'),
    'group': ('Group', PPR, 'path'), 'dfwpol': ('DFW policy', PPR, 'path'),
    'vm': ('VM', MOR, 'seg'), 'host': ('Host', MOR, 'seg'), 'cluster': ('Cluster', MOR, 'seg'), 'ds': ('Datastore', MOR, 'seg'),
}
AUTO = {'edge': 'edge', 'esx': 'host'}      # 이 출처에서는 고른 장비가 곧 이 인자다

EP = 'enforcement_point_path=/infra/sites/default/enforcement-points/default'
# (출처, 증상 묶음, 제목, 설명, 경로). {인자}는 인벤토리에서 채운다. 경로는 NSX 4.2.3 · vCenter 8.0U3 명세와 실제 장비에서 대조했다(tests/test_devapi.py · tools/devapi_e2e.py)
CAT = [
    # ── NSX Manager
    ('nsx', 'Manager cluster', 'Cluster status', 'Management and control cluster status and the state of each group', '/api/v1/cluster/status'),
    ('nsx', 'Manager cluster', 'Cluster nodes', 'Manager nodes, their roles and API listen addresses', '/api/v1/cluster'),
    ('nsx', 'Manager cluster', 'One manager node status', 'Status of one manager node: services, disk and memory', '/api/v1/cluster/nodes/{node}/status'),
    ('nsx', 'Manager cluster', 'Version', 'NSX version of the node that answered', '/api/v1/node/version'),
    ('nsx', 'Manager cluster', 'Node status', 'CPU, memory, file systems and uptime of the node that answered', '/api/v1/node/status'),
    ('nsx', 'Manager cluster', 'Node services', 'Services of the node that answered and their run state', '/api/v1/node/services'),
    ('nsx', 'Manager cluster', 'Node interfaces', 'Network interfaces of the node that answered', '/api/v1/node/network/interfaces'),
    ('nsx', 'Manager cluster', 'Name servers', 'DNS servers configured on the node that answered', '/api/v1/node/network/name-servers'),
    ('nsx', 'Manager cluster', 'NTP service', 'NTP servers and service state of the node that answered', '/api/v1/node/services/ntp'),
    ('nsx', 'Manager cluster', 'Backup history', 'Result of the last cluster, inventory and node backups', '/api/v1/cluster/backups/history'),
    ('nsx', 'Alarms', 'Open alarms', 'All open alarms', '/api/v1/alarms?status=OPEN'),
    ('nsx', 'Alarms', 'Open critical alarms', 'Open alarms with Critical severity', '/api/v1/alarms?status=OPEN&severity=CRITICAL'),
    ('nsx', 'Transport nodes and tunnels', 'Transport node states', 'Realized state of every transport node', '/api/v1/transport-nodes/state'),
    ('nsx', 'Transport nodes and tunnels', 'Transport node status', 'Tunnel, control and management connection status of one transport node', '/api/v1/transport-nodes/{tn}/status'),
    ('nsx', 'Transport nodes and tunnels', 'Transport node tunnels', 'Geneve tunnels of one transport node with BFD state', '/api/v1/transport-nodes/{tn}/tunnels'),
    ('nsx', 'Transport nodes and tunnels', 'Transport node state', 'Realized state and errors of one transport node', '/api/v1/transport-nodes/{tn}/state'),
    ('nsx', 'Transport nodes and tunnels', 'Host transport nodes', 'Host transport nodes and their configuration', '/policy/api/v1/infra/sites/default/enforcement-points/default/host-transport-nodes'),
    ('nsx', 'Transport nodes and tunnels', 'Transport zones', 'Transport zones', '/api/v1/transport-zones'),
    ('nsx', 'Transport nodes and tunnels', 'Edge clusters', 'Edge clusters and their members', '/api/v1/edge-clusters'),
    ('nsx', 'Transport nodes and tunnels', 'Edge cluster state', 'Realized state of one Edge cluster', '/api/v1/edge-clusters/{ecl}/state'),
    ('nsx', 'Transport nodes and tunnels', 'Edge cluster allocation', 'Services and gateways placed on each member of one Edge cluster', '/api/v1/edge-clusters/{ecl}/allocation-status'),
    ('nsx', 'Transport nodes and tunnels', 'Compute managers', 'Registered vCenters', '/api/v1/fabric/compute-managers'),
    ('nsx', 'Transport nodes and tunnels', 'Compute manager status', 'Connection and registration status of one vCenter', '/api/v1/fabric/compute-managers/{cm}/status'),
    ('nsx', 'Routing', 'Tier-0 gateways', 'Tier-0 gateways', '/policy/api/v1/infra/tier-0s'),
    ('nsx', 'Routing', 'Tier-1 gateways', 'Tier-1 gateways', '/policy/api/v1/infra/tier-1s'),
    ('nsx', 'Routing', 'Tier-0 routing table', 'Routing table of one Tier-0 on every Edge', '/policy/api/v1{t0}/routing-table?' + EP),
    ('nsx', 'Routing', 'Tier-0 forwarding table', 'Forwarding table of one Tier-0 on every Edge', '/policy/api/v1{t0}/forwarding-table?' + EP),
    ('nsx', 'Routing', 'Tier-1 static routes', 'Static routes of one Tier-1', '/policy/api/v1{t1}/static-routes'),
    ('nsx', 'Routing', 'Tier-1 forwarding table', 'Forwarding table of one Tier-1', '/policy/api/v1{t1}/forwarding-table?' + EP),
    ('nsx', 'Routing', 'Tier-0 static routes', 'Static routes of one Tier-0', '/policy/api/v1{t0}/static-routes'),
    ('nsx', 'Routing', 'Tier-0 locale services', 'Locale services (Edge cluster placement) of one Tier-0', '/policy/api/v1{t0}/locale-services'),
    ('nsx', 'Routing', 'Tier-0 interfaces', 'Uplink and service interfaces of one Tier-0 locale service', '/policy/api/v1{t0ls}/interfaces'),
    ('nsx', 'BGP', 'BGP configuration', 'BGP settings of one Tier-0 locale service', '/policy/api/v1{t0ls}/bgp'),
    ('nsx', 'BGP', 'BGP neighbors', 'Configured BGP neighbors of one Tier-0 locale service', '/policy/api/v1{t0ls}/bgp/neighbors'),
    ('nsx', 'BGP', 'BGP neighbor status', 'Session state, uptime and prefix counts of every BGP neighbor on every Edge', '/policy/api/v1{t0ls}/bgp/neighbors/status'),
    ('nsx', 'Segments and ports', 'Segments', 'All segments', '/policy/api/v1/infra/segments'),
    ('nsx', 'Segments and ports', 'Segment ports', 'Ports of one segment and what is attached', '/policy/api/v1{seg}/ports'),
    ('nsx', 'Segments and ports', 'Segment state', 'Realized state of one segment', '/policy/api/v1{seg}/state'),
    ('nsx', 'Segments and ports', 'Segment statistics', 'Packet and byte counters of one segment', '/policy/api/v1{seg}/statistics?' + EP),
    ('nsx', 'Segments and ports', 'Segment realization', 'Realized entities and errors behind one segment', '/policy/api/v1/infra/realized-state/realized-entities?intent_path={seg}'),
    ('nsx', 'NAT', 'NAT rules', 'User NAT rules of one gateway', '/policy/api/v1{gw}/nat/USER/nat-rules'),
    ('nsx', 'NAT', 'NAT statistics', 'Hit, packet and byte counters of the NAT rules of one gateway', '/policy/api/v1{gw}/nat/statistics?' + EP),
    ('nsx', 'Load balancer', 'LB services', 'Load balancer services', '/policy/api/v1/infra/lb-services'),
    ('nsx', 'Load balancer', 'LB service status', 'Operational status of one LB service, its virtual servers and pools', '/policy/api/v1{lbs}/detailed-status'),
    ('nsx', 'Load balancer', 'LB service statistics', 'Counters of one LB service, its virtual servers and pools', '/policy/api/v1{lbs}/statistics'),
    ('nsx', 'Load balancer', 'LB service usage', 'Capacity used by one LB service', '/policy/api/v1{lbs}/service-usage'),
    ('nsx', 'Load balancer', 'Virtual server status', 'Operational status of one virtual server', '/policy/api/v1{lbvs}/detailed-status'),
    ('nsx', 'Load balancer', 'Virtual server statistics', 'Counters of one virtual server', '/policy/api/v1{lbvs}/statistics'),
    ('nsx', 'Load balancer', 'Pool member status', 'Status of each member of one pool', '/policy/api/v1{lbpool}/detailed-status'),
    ('nsx', 'Load balancer', 'Virtual servers', 'All virtual servers', '/policy/api/v1/infra/lb-virtual-servers'),
    ('nsx', 'Load balancer', 'Pools', 'All pools and their members', '/policy/api/v1/infra/lb-pools'),
    ('nsx', 'Distributed firewall', 'DFW policies', 'DFW security policies', '/policy/api/v1/infra/domains/default/security-policies'),
    ('nsx', 'Distributed firewall', 'DFW policy rules', 'Rules of one DFW policy', '/policy/api/v1{dfwpol}/rules'),
    ('nsx', 'Distributed firewall', 'DFW rule statistics', 'Hit, packet, byte and session counters of the rules of one policy', '/policy/api/v1{dfwpol}/statistics?' + EP),
    ('nsx', 'Distributed firewall', 'Firewall status', 'Whether the distributed and gateway firewalls are on', '/api/v1/firewall/status'),
    ('nsx', 'Groups', 'Groups', 'Groups in the default domain', '/policy/api/v1/infra/domains/default/groups'),
    ('nsx', 'Groups', 'Group VM members', 'VMs that are effective members of one group', '/policy/api/v1{group}/members/virtual-machines?' + EP),
    ('nsx', 'Groups', 'Group IP members', 'IP addresses that are effective members of one group', '/policy/api/v1{group}/members/ip-addresses?' + EP),
    ('nsx', 'Groups', 'Group segment members', 'Segments that are effective members of one group', '/policy/api/v1{group}/members/segments?' + EP),
    ('nsx', 'Groups', 'Group VIF members', 'VM interfaces that are effective members of one group', '/policy/api/v1{group}/members/vifs?' + EP),
    ('nsx', 'IPFIX', 'IPFIX collectors', 'IPFIX collector profiles for switching', '/policy/api/v1/infra/ipfix-l2-collector-profiles'),
    ('nsx', 'IPFIX', 'IPFIX DFW collectors', 'IPFIX collector profiles for the distributed firewall', '/policy/api/v1/infra/ipfix-dfw-collector-profiles'),
    ('nsx', 'IPFIX', 'IPFIX switch profiles', 'IPFIX profiles for switching', '/policy/api/v1/infra/ipfix-l2-profiles'),
    ('nsx', 'IPFIX', 'IPFIX DFW profiles', 'IPFIX profiles for the distributed firewall', '/policy/api/v1/infra/ipfix-dfw-profiles'),
    ('nsx', 'Certificates', 'Certificates', 'Certificates in the trust store: subject, issuer and expiry', '/api/v1/trust-management/certificates'),
    ('nsx', 'Certificates', 'CRLs', 'Certificate revocation lists', '/api/v1/trust-management/crls'),
    ('nsx', 'Certificates', 'Cluster certificate', 'Certificate used by the cluster virtual IP', '/api/v1/cluster/api-certificate'),
    # ── NSX Edge (Manager 경유. {edge}는 고른 Edge)
    ('edge', 'State and tunnels', 'Transport node', 'Configuration of this Edge as a transport node', '/api/v1/transport-nodes/{edge}'),
    ('edge', 'State and tunnels', 'Status', 'Tunnel, control and management connection status', '/api/v1/transport-nodes/{edge}/status'),
    ('edge', 'State and tunnels', 'Realized state', 'Realized state and configuration errors', '/api/v1/transport-nodes/{edge}/state'),
    ('edge', 'State and tunnels', 'Tunnels', 'Geneve tunnels with BFD state and remote TEP', '/api/v1/transport-nodes/{edge}/tunnels'),
    ('edge', 'State and tunnels', 'Bond status', 'Uplink bonds and member state (Bare Metal Edge)', '/api/v1/transport-nodes/{edge}/pnic-bond-status'),
    ('edge', 'Node', 'Node status', 'CPU, memory, file systems and uptime', '/api/v1/transport-nodes/{edge}/node/status'),
    ('edge', 'Node', 'Node services', 'Services on the Edge and their run state', '/api/v1/transport-nodes/{edge}/node/services'),
    ('edge', 'Node', 'NTP status', 'NTP synchronization of the Edge', '/api/v1/transport-nodes/{edge}/node/services/ntp/status'),
    ('edge', 'Node', 'Syslog exporters', 'Syslog servers the Edge sends to', '/api/v1/transport-nodes/{edge}/node/services/syslog/exporters'),
    ('edge', 'Interfaces', 'Interfaces', 'Management and datapath interfaces', '/api/v1/transport-nodes/{edge}/node/network/interfaces'),
    ('edge', 'Interfaces', 'Interface statistics', 'Packet, byte, error and drop counters of one interface', '/api/v1/transport-nodes/{edge}/node/network/interfaces/{eif}/stats'),
    ('edge', 'Interfaces', 'Management routes', 'Routes of the management network stack', '/api/v1/transport-nodes/{edge}/node/network/routes'),
    ('edge', 'Datapath', 'Datapath status', 'Datapath service state', '/api/v1/transport-nodes/{edge}/node/services/dataplane/status'),
    ('edge', 'Datapath', 'Fast path port statistics', 'Counters of one fast path port, including drops', '/api/v1/transport-nodes/{edge}/node/services/dataplane/physical-ports/{pport}/stats'),
    ('edge', 'Datapath', 'Flow cache', 'Flow cache settings and state', '/api/v1/transport-nodes/{edge}/node/services/dataplane/flow-cache'),
    ('edge', 'Datapath', 'Ring sizes', 'Receive and transmit ring sizes', '/api/v1/transport-nodes/{edge}/node/services/dataplane/ring-size'),
    ('edge', 'Datapath', 'Queues per port and core', 'How many queues each port has on each core', '/api/v1/transport-nodes/{edge}/node/services/dataplane/queue-num-per-port-per-core'),
    ('edge', 'Datapath', 'Router service status', 'State of the routing daemon', '/api/v1/transport-nodes/{edge}/node/services/router/status'),
    ('edge', 'Routing', 'Tier-0 routes on this Edge', 'Routing table of one Tier-0 on this Edge (Policy API)', '/policy/api/v1{t0}/routing-table?' + EP + '&edge_path={epath}'),
    ('edge', 'Routing', 'Tier-0 forwarding on this Edge', 'Forwarding table of one Tier-0 on this Edge (Policy API)', '/policy/api/v1{t0}/forwarding-table?' + EP + '&edge_path={epath}'),
    ('edge', 'Routing', 'Route table', 'Routes of one gateway service router on this Edge', '/api/v1/logical-routers/{lr}/routing/route-table?transport_node_id={edge}&source=realtime'),
    ('edge', 'Routing', 'Forwarding table', 'Forwarding table of one gateway service router (realtime)', '/api/v1/logical-routers/{lr}/routing/forwarding-table?transport_node_id={edge}&source=realtime'),
    ('edge', 'Routing', 'BGP neighbor status', 'BGP sessions of one Tier-0 service router on this Edge', '/api/v1/logical-routers/{lr}/routing/bgp/neighbors/status?transport_node_id={edge}&source=realtime'),
    ('edge', 'Routing', 'Gateway HA status', 'HA state of one gateway service router on each Edge', '/api/v1/logical-routers/{lr}/status?source=realtime'),
    ('edge', 'Services', 'NAT rule statistics', 'NAT rule hit counters on this Edge', '/api/v1/transport-nodes/{edge}/statistics/nat-rules'),
    # ── vCenter (/api)
    ('vc', 'Appliance health', 'Overall health', 'Overall health of the vCenter appliance', '/api/appliance/health/system'),
    ('vc', 'Appliance health', 'CPU load health', 'CPU load health', '/api/appliance/health/load'),
    ('vc', 'Appliance health', 'Memory health', 'Memory health', '/api/appliance/health/mem'),
    ('vc', 'Appliance health', 'Storage health', 'Disk space health', '/api/appliance/health/storage'),
    ('vc', 'Appliance health', 'Swap health', 'Swap health', '/api/appliance/health/swap'),
    ('vc', 'Appliance health', 'Database storage health', 'Health of the database storage', '/api/appliance/health/database-storage'),
    ('vc', 'Appliance health', 'Appliance management health', 'Health of the appliance management service', '/api/appliance/health/applmgmt'),
    ('vc', 'Appliance health', 'Update packages health', 'Health of the software packages', '/api/appliance/health/software-packages'),
    ('vc', 'Appliance', 'Version', 'Version and build', '/api/appliance/system/version'),
    ('vc', 'Appliance', 'Uptime', 'Seconds since the appliance started', '/api/appliance/system/uptime'),
    ('vc', 'Appliance', 'vCenter services', 'vCenter services with state and health', '/api/vcenter/services'),
    ('vc', 'Appliance', 'Appliance services', 'Operating system services of the appliance and their state', '/api/appliance/services'),
    ('vc', 'Appliance', 'Disk partitions', 'Appliance disks and partitions', '/api/appliance/system/storage'),
    ('vc', 'Appliance', 'Networking', 'Appliance network settings', '/api/appliance/networking'),
    ('vc', 'Appliance', 'DNS servers', 'DNS servers of the appliance', '/api/appliance/networking/dns/servers'),
    ('vc', 'Appliance', 'Time sync mode', 'Whether time is synced with NTP or the host', '/api/appliance/timesync'),
    ('vc', 'Appliance', 'NTP servers', 'NTP servers of the appliance', '/api/appliance/ntp'),
    ('vc', 'Appliance', 'Deployment', 'Deployment state and type', '/api/vcenter/deployment'),
    ('vc', 'Appliance', 'Machine certificate', 'TLS certificate of vCenter: issuer and expiry', '/api/vcenter/certificate-management/vcenter/tls'),
    ('vc', 'Inventory', 'Datacenters', 'Datacenters', '/api/vcenter/datacenter'),
    ('vc', 'Inventory', 'Clusters', 'Clusters with DRS and HA', '/api/vcenter/cluster'),
    ('vc', 'Inventory', 'Cluster', 'One cluster', '/api/vcenter/cluster/{cluster}'),
    ('vc', 'Inventory', 'Hosts', 'Hosts with connection and power state', '/api/vcenter/host'),
    ('vc', 'Inventory', 'Hosts in a cluster', 'Hosts of one cluster', '/api/vcenter/host?clusters={cluster}'),
    ('vc', 'Inventory', 'Datastores', 'Datastores with type, capacity and free space', '/api/vcenter/datastore'),
    ('vc', 'Inventory', 'Datastore', 'One datastore', '/api/vcenter/datastore/{ds}'),
    ('vc', 'Inventory', 'Networks', 'Port groups and NSX segments', '/api/vcenter/network'),
    ('vc', 'Inventory', 'Resource pools', 'Resource pools', '/api/vcenter/resource-pool'),
    ('vc', 'Inventory', 'Storage policies', 'VM storage policies', '/api/vcenter/storage/policies'),
    ('vc', 'VMs', 'VMs', 'VMs with power state, vCPU and memory (up to 4,000)', '/api/vcenter/vm'),
    ('vc', 'VMs', 'VMs on a host', 'VMs on one host', '/api/vcenter/vm?hosts={host}'),
    ('vc', 'VMs', 'VM details', 'Hardware, disks, NICs and boot settings of one VM', '/api/vcenter/vm/{vm}'),
    ('vc', 'VMs', 'VM power', 'Power state of one VM', '/api/vcenter/vm/{vm}/power'),
    ('vc', 'VMs', 'VM NICs', 'Virtual NICs of one VM: MAC, backing and connection', '/api/vcenter/vm/{vm}/hardware/ethernet'),
    ('vc', 'VMs', 'VM Tools', 'VMware Tools state of one VM', '/api/vcenter/vm/{vm}/tools'),
    ('vc', 'VMs', 'VM guest identity', 'Guest OS, host name and IP reported by VMware Tools', '/api/vcenter/vm/{vm}/guest/identity'),
    ('vc', 'VMs', 'VM guest interfaces', 'Guest NICs, IP addresses and DNS reported by VMware Tools', '/api/vcenter/vm/{vm}/guest/networking/interfaces'),
    ('vc', 'VMs', 'VM guest routes', 'Guest routing table reported by VMware Tools', '/api/vcenter/vm/{vm}/guest/networking/routes'),
]
# ESXi: HostSystem 속성(vSphere Web Services). 경로 모양 /vim25/HostSystem/{host}?props=a,b
ESX = [
    ('Summary', 'Product', 'Version, build and API version of ESXi', 'summary.config.product'),
    ('Summary', 'Runtime', 'Connection, power, maintenance mode and boot time', 'runtime.connectionState,runtime.powerState,runtime.inMaintenanceMode,runtime.bootTime,runtime.dasHostState'),
    ('Summary', 'Quick stats', 'CPU and memory use, uptime', 'summary.quickStats'),
    ('Summary', 'Hardware summary', 'Vendor, model, CPU and memory', 'summary.hardware'),
    ('Hardware', 'System', 'Vendor, model, serial and UUID', 'hardware.systemInfo'),
    ('Hardware', 'BIOS', 'BIOS version and release date', 'hardware.biosInfo'),
    ('Hardware', 'CPU', 'Packages, cores, threads and speed', 'hardware.cpuInfo'),
    ('Hardware', 'NUMA', 'NUMA nodes', 'hardware.numaInfo'),
    ('Hardware', 'Power management', 'CPU power policy', 'config.powerSystemInfo,hardware.cpuPowerManagementInfo'),
    ('Hardware', 'Hyperthreading', 'Hyperthreading availability and state', 'config.hyperThread'),
    ('Hardware', 'Sensor health', 'Hardware sensors and their state', 'runtime.healthSystemRuntime.systemHealthInfo'),
    ('Networking', 'Physical NICs', 'Driver, link speed, MAC and PCI address of each NIC', 'config.network.pnic'),
    ('Networking', 'VMkernel NICs', 'VMkernel adapters: IP, MTU, port group, netstack', 'config.network.vnic'),
    ('Networking', 'VMkernel services', 'Which VMkernel adapter carries management, vMotion and other traffic', 'config.virtualNicManagerInfo.netConfig'),
    ('Networking', 'Standard switches', 'Standard switches and their uplinks', 'config.network.vswitch'),
    ('Networking', 'Port groups', 'Standard port groups and VLANs', 'config.network.portgroup'),
    ('Networking', 'Distributed and NSX switches', 'Host proxy switches of VDS and NSX, with uplinks and MTU', 'config.network.proxySwitch'),
    ('Networking', 'Network stacks', 'TCP/IP stacks such as default, vmotion and vxlan', 'config.network.netStackInstance'),
    ('Networking', 'DNS and routes', 'DNS settings, default gateway and route table', 'config.network.dnsConfig,config.network.ipRouteConfig,config.network.routeTableInfo'),
    ('Storage', 'Storage adapters', 'HBAs and their driver, model and status', 'config.storageDevice.hostBusAdapter'),
    ('Storage', 'Multipathing', 'Paths of each LUN and their state', 'config.storageDevice.multipathInfo'),
    ('Storage', 'LUNs', 'SCSI devices', 'config.storageDevice.scsiLun'),
    ('Storage', 'Mounted volumes', 'Mounted file systems and their state', 'config.fileSystemVolume.mountInfo'),
    ('Storage', 'vSAN', 'vSAN host settings', 'config.vsanHostConfig'),
    ('Services and security', 'Services', 'Host services, policy and whether running', 'config.service'),
    ('Services and security', 'Firewall', 'Host firewall rulesets', 'config.firewall'),
    ('Services and security', 'Lockdown mode', 'Lockdown mode', 'config.lockdownMode'),
    ('Services and security', 'Time', 'NTP and PTP settings and time zone', 'config.dateTimeInfo'),
    ('Services and security', 'Advanced settings', 'Every advanced setting of the host', 'config.option'),
    ('Objects', 'VMs', 'VMs registered on the host', 'vm'),
    ('Objects', 'Datastores', 'Datastores mounted on the host', 'datastore'),
    ('Objects', 'Capabilities', 'What the host supports', 'capability'),
]
CAT += [('esx', g, t, d, '/vim25/HostSystem/{host}?props=' + p) for g, t, d, p in ESX]
# All GET APIs의 ESXi 목록: 위 속성에 더해 HostSystem의 주요 속성(vSphere Web Services API 참조 HostSystem · HostConfigInfo · HostRuntimeInfo)
ESXP = sorted({z for *_, p in ESX for z in p.split(',')} | {'name', 'summary', 'summary.runtime', 'summary.config', 'config.network', 'config.network.dnsConfig', 'config.network.consoleVnic', 'config.network.opaqueSwitch', 'config.network.opaqueNetwork', 'config.storageDevice', 'config.storageDevice.plugStoreTopology', 'config.storageDevice.softwareInternetScsiEnabled', 'config.fileSystemVolume', 'config.virtualNicManagerInfo', 'config.product', 'config.adminDisabled', 'config.featureVersion', 'config.sriovDevicePool', 'config.graphicsInfo', 'config.pciPassthruInfo', 'config.cacheConfigurationInfo', 'config.systemResources', 'config.dateTimeInfo', 'hardware', 'hardware.memorySize', 'hardware.cpuPkg', 'hardware.pciDevice', 'runtime', 'runtime.healthSystemRuntime', 'runtime.networkRuntimeInfo', 'runtime.vsanRuntimeInfo', 'runtime.cryptoState', 'network', 'licensableResource', 'systemResources', 'configManager'})
PROPR = re.compile(r'^[a-z][A-Za-z0-9]{0,60}(\.[a-z][A-Za-z0-9]{0,60}){0,6}$')

# 차단: 비밀(암호 · 키 · 토큰 · 라이선스 키 · 계정)을 내주거나, 크고 무거운 덤프(지원 번들 · 코어 · 로그 원문 · 명세 · 정책 전체 트리)를 내주는 경로.
# 경로는 소문자로 바꾸고 인코딩을 푼 뒤 비교한다. (정규식, 이유) — 이유는 화면에 그대로 보인다
DENY = [
    (r'support-?bundle', 'Support bundles are large archives of logs and configuration. Use Support Bundles'),
    (r'core-?dumps?|tech-?support', 'Core dumps and tech support dumps are large binary files'),
    (r'/file-store', 'Files in the node file store can hold backups, keys and images'),
    (r'/logs/[^/]+/data', 'Log file contents are large. Use Live Logs'),
    (r'/node/users|ssh-keys|/local-accounts|/aaa/', 'Local accounts, password expiry, SSH keys and authentication settings'),
    (r'passw|passphrase|secret|private-?key|credential|token|(^|/)api/session(/|$)', 'Passwords, keys, credentials, tokens and sessions'),
    (r'/licen[cs]e', 'License keys'),
    (r'/backups/config|/recovery/|/backup/(job|schedule)', 'Backup settings include the backup server account'),
    (r'/snmp', 'SNMP communities and v3 users'),
    (r'/spec/', 'The API specification is read by the All GET APIs list'),
    (r'^/policy/api/v1(/orgs/[^/]+/projects/[^/]+)?/(global-)?infra/?$', 'Reads the whole policy configuration tree in one response'),      # global-infra 포함(SEC2-N4)
    (r'kubeconfig|/identity/|/vcenter/tokenservice', 'Identity provider, token and Kubernetes access settings'),
    (r'/download|/exports?(/|$)|/ovf/', 'Downloads and exports of files'),
    (r'/console|/tickets?', 'Console and access tickets'),
    (r'peer-?config|peer-?codes?', 'L2VPN peer codes contain the tunnel pre-shared key'),
    (r'^/api/esx/settings/.*/configuration', 'Host configuration documents can include account settings'),
    (r'/networking/proxy|/network/proxy|/proxy/config', 'Proxy settings include the proxy account'),      # vCenter, NSX node, NSX (SEC-04)
    (r'ldap-identity-sources?|identity-sources?(/|$)', 'Directory (LDAP) identity sources include the bind account'),      # NSX policy ldap-identity-sources (SEC-04)
    (r'/data-sets/[^/]+/entries', 'VM data set entries can hold any content written by guest software'),
    (r'/enforcement-points(/[^/]+)?$', 'Enforcement point settings include the connection account'),      # 하나 · 목록 모두(목록 응답도 같은 개체, QA 재검 N-6)
    (r'/psk|pre-?shared|/ipsec-vpn-services/[^/]+/sessions/[^/]+/show-sensitive', 'IPSec pre-shared keys'),
]
# 검색 API(/search, /search/query, /search/aggregate …)는 개체를 원래 GET과 같은 모양으로 돌려준다: 위에서 막은 개체 종류를 찾는 검색도 막는다(SEC2-N4).
# 질의 값을 여러 번 풀고 소문자로 만든 뒤 영문자 · 숫자만 남겨 본다(대소문자 · 인코딩 · 따옴표 · 공백 변형)
SEARCH_DENY = ('enforcementpoint', 'ldapidentitysource', 'identitysource', 'ipsecvpnsession', 'l2vpnsession', 'snmp')
DENYQ = re.compile(r'(^|&)(action|show_sensitive_data|include_sensitive[^=]*)=', re.I)
DENYK = re.compile(r'action|show_sensitive_data|include_sensitive.*', re.I)
DENYP = re.compile(r'ipmi|passw|secret|credential|privatekey|authenticationmanager', re.I)      # ESXi 속성
QKEY = re.compile(r'^[A-Za-z0-9_.\-]{1,64}$')
CURSOR = re.compile(r'^[A-Za-z0-9+/=_.:\-]{1,1024}$')
PH = re.compile(r'\{([A-Za-z0-9_-]{1,64})\}')


def cat():
    """화면용 목록. id는 경로 해시가 아니라 순서와 무관한 짧은 이름(출처-제목)"""
    out = []
    for s, g, t, d, p in CAT:
        i = '%s.%s' % (s, re.sub(r'[^a-z0-9]+', '-', (g + ' ' + t).lower()).strip('-'))
        out.append({'id': i, 'src': s, 'grp': g, 't': t, 'd': d, 'path': p, 'ph': [z for z in dict.fromkeys(PH.findall(p))]})
    return out


def denied(src, path):
    """차단 이유(없으면 '')"""
    p, _, q = path.partition('?')
    low = re.sub(r';[^/]*', '', urllib.parse.unquote(p).lower())      # 경로 매개변수(;x)를 떼고 본다: 서블릿 계열은 ;부터 다음 /까지를 떼고 경로를 맞춘다
    if src == 'esx':
        props = urllib.parse.parse_qs(q).get('props', [''])[0]
        return 'This property can hold passwords or keys' if DENYP.search(props) else ''
    # 끝 '/' · 점 · 공백, 접미사(.json)를 뗀 값으로도 본다: 끝 '/'를 같은 개체로 처리하는 서버(Spring 등)와 접미사 패턴 매칭을 하는 서버 대비(SEC-03)
    low2 = re.sub(r'\.[a-z0-9]{1,8}$', '', low.rstrip(' ./~*')).rstrip(' ./~*')      # 끝 ~ · * 도(SEC2-N4: enforcement-points~ · default/*)
    for rx, why in DENY:
        if re.search(rx, low) or re.search(rx, low2): return why
    if re.search(r'/search(/|$)', low2 + '/'):
        v = q or ''
        for _ in range(3): v = urllib.parse.unquote_plus(v)
        flat = re.sub(r'[^a-z0-9]', '', v.lower())
        if any(t in flat for t in SEARCH_DENY): return 'Search for objects that hold accounts or keys (enforcement points, identity sources, VPN sessions, SNMP) is not allowed'
    try: keys = [k for k, _ in urllib.parse.parse_qsl(q or '', keep_blank_values=True)]
    except ValueError: keys = []
    if DENYQ.search(q or '') or DENYQ.search(urllib.parse.unquote(q or '')) or any(DENYK.fullmatch(k.strip()) for k in keys):      # 인코딩한 이름(act%69on)도 푼 값으로 본다
        return 'Query parameters that run actions or reveal sensitive fields are not allowed'
    return ''


def check_method(m):
    if str(m or 'GET').upper() != 'GET': raise ValueError('Only GET is allowed. Device API never changes anything on a device')
    return 'GET'


def check(src, path):
    """실행 전 검증. 통과하면 정규화한 경로를 돌려준다. 틀리면 ValueError(화면에 보이는 이유)"""
    if src not in SRCS: raise ValueError('Unknown source')
    if not isinstance(path, str) or not path or len(path) > 4096: raise ValueError('Enter a path')
    if re.search(r'%25', path.partition('?')[0]): raise ValueError('The path must not contain encoded percent signs (%25)')
    if re.search(r'%00|(%(20|09|0a|0d))+$', path.partition('?')[0], re.I): raise ValueError('The path contains spaces, #, ;, backslashes or control characters')
    if re.search(r'[\s#;\\\x00-\x1f\x7f]', path) or re.search(r'%3b', path, re.I): raise ValueError('The path contains spaces, #, ;, backslashes or control characters')
    if PH.search(path): raise ValueError('Fill in every value marked with { }')
    p, _, q = path.partition('?')
    if src in ('nsx', 'edge'):
        if not (p.startswith('/api/v1/') or p.startswith('/policy/api/v1/')): raise ValueError('NSX paths start with /api/v1/ or /policy/api/v1/')
    elif src == 'vc':
        if not p.startswith('/api/'): raise ValueError('vCenter paths start with /api/')
    else:
        m = re.match(r'^/vim25/HostSystem/([a-z]+-[0-9]+)$', p)
        if not m: raise ValueError('ESXi paths look like /vim25/HostSystem/host-12?props=config.network.pnic')
        props = urllib.parse.parse_qs(q, keep_blank_values=True)
        if set(props) != {'props'} or len(props['props']) != 1: raise ValueError('ESXi paths take one props= list')
        L = props['props'][0].split(',')
        if not 1 <= len(L) <= 12 or not all(PROPR.match(z) for z in L): raise ValueError('Property names look like config.network.pnic (up to 12, separated by commas)')
    raw = urllib.parse.unquote(p)
    if re.search(r'%2f|%5c|%00|%2e%2e', p, re.I) or '//' in p or any(z in ('.', '..') for z in raw.split('/')): raise ValueError('The path must not contain encoded slashes or . and .. parts')
    if q and src != 'esx':
        try: pairs = urllib.parse.parse_qsl(q, keep_blank_values=True, strict_parsing=True)
        except ValueError: raise ValueError('The query string is not valid')
        if len(pairs) > 30: raise ValueError('Too many query parameters')
        if any('%' in z.partition('=')[0] for z in q.split('&')): raise ValueError('Query parameter names must not be percent-encoded')
        for k, v in pairs:
            if not QKEY.match(k): raise ValueError('Query parameter name not allowed: %s' % k[:40])
            if len(v) > 1024 or re.search(r'[\x00-\x1f\x7f]', v): raise ValueError('Query value too long or not printable: %s' % k)
    why = denied(src, path)
    if why: raise PermissionError('Blocked: %s' % why)
    return path


def fill(tpl, vals):
    """{인자}를 값으로 채운다. 알려진 인자는 그 규칙, 명세 경로의 인자는 한 칸 규칙으로 검증하고 인코딩한다"""
    def one(m):
        k = m.group(1); v = vals.get(k)
        if v is None or v == '': raise ValueError('Choose a value for %s' % (PT[k][0] if k in PT else k))
        v = str(v); lab, rx, how = PT.get(k, (k, IDR, 'seg'))
        if not re.match(rx, v) or '..' in v.split('/'): raise ValueError('%s: value not allowed' % lab)
        if how == 'path': return '/'.join(urllib.parse.quote(z, safe='-_.~:@()+,') for z in v.split('/'))
        return urllib.parse.quote(v, safe='-_.~:@()+,')
    p, s, q = tpl.partition('?')
    p = PH.sub(one, p)
    if q:      # 쿼리 안의 {인자}(intent_path={seg}, transport_node_id={edge})는 쿼리 값으로 인코딩
        def oneq(m):
            k = m.group(1); v = vals.get(k)
            if v is None or v == '': raise ValueError('Choose a value for %s' % (PT[k][0] if k in PT else k))
            lab, rx, how = PT.get(k, (k, IDR, 'seg'))
            if not re.match(rx, str(v)): raise ValueError('%s: value not allowed' % lab)
            return urllib.parse.quote(str(v), safe='/-_.~:@')
        q = PH.sub(oneq, q)
    return p + s + q


def _sess(c, extra=None):
    """등록한 인증서 규칙: 검증 켬 = 시스템 + 신뢰 CA, 지문이 있으면 고정"""
    from vsphere import Pin, _verify
    s = devices.OneShot(); s.verify = _verify() if c.get('verify') else False      # QA OPS-N5: 요청마다 연결을 닫는다(스레드마다 둔 묶음이 CLOSE_WAIT를 쥐지 않게)
    if c.get('fp'): s.mount('https://', Pin(c['fp']))
    s.headers.update({'Accept': 'application/json', 'User-Agent': 'Lynceus-DeviceAPI', 'Connection': 'close'}); s.headers.update(extra or {})      # QA OPS-N5: 스레드마다 둔 묶음이 쉬는 연결을 쥐고 있으면 장비가 끊은 뒤 CLOSE_WAIT로 남는다 — 요청마다 연결을 닫는다
    return s


def _read(r, cap):
    """본문을 cap까지만 읽는다. 넘으면 (앞부분, True)"""
    b = bytearray()
    for ch in r.iter_content(65536):
        b += ch
        if len(b) > cap: return bytes(b[:cap]), True
    return bytes(b), False

SENS = 'The API specification marks a field of this response as a password or secret'


def _oasens(schema, defs, seen=None, depth=0):
    """OpenAPI(Swagger 2) 응답 스키마에 비밀 필드(format: password, x-vmw-sensitive, 이름이 secret · private_key · psk · peer_code)가 있는지"""
    if not isinstance(schema, dict) or depth > 12: return False
    seen = seen if seen is not None else set()
    ref = schema.get('$ref')
    if ref:
        n = ref.rsplit('/', 1)[-1]
        if n in seen: return False
        seen.add(n); return _oasens(defs.get(n) or {}, defs, seen, depth + 1)
    if schema.get('format') == 'password' or schema.get('x-vmw-sensitive') or schema.get('x-vmw-sensitive-data'): return True
    for k, v in (schema.get('properties') or {}).items():
        if re.fullmatch(r'(?i)(.*_)?(passphrase|secret|private_?key|psk|pre_?shared_?key|peer_?codes?)', str(k)): return True
        if _oasens(v, defs, seen, depth + 1): return True
    for k in ('items', 'additionalProperties'):
        if isinstance(schema.get(k), dict) and _oasens(schema[k], defs, seen, depth + 1): return True
    return any(_oasens(z, defs, seen, depth + 1) for k in ('allOf', 'anyOf', 'oneOf') for z in (schema.get(k) or []))


def _vsecret(t, structs, seen=None, depth=0):
    """vAPI 메타모델 형식에 SECRET 형이 있는지(구조체 참조는 structs로 따라간다)"""
    if depth > 12: return False
    seen = seen if seen is not None else set()
    if isinstance(t, dict):
        if t.get('builtin_type') == 'SECRET' or t.get('category') == 'BUILTIN' and t.get('builtin_type') == 'SECRET': return True
        ur = t.get('user_reference') or {}
        n = ur.get('name') if isinstance(ur, dict) else None
        if n and n in structs and n not in seen:
            seen.add(n)
            if any(_vsecret(f.get('type'), structs, seen, depth + 1) for f in structs[n]): return True
        return any(_vsecret(v, structs, seen, depth + 1) for k, v in t.items() if k != 'user_reference')
    if isinstance(t, list): return any(_vsecret(z, structs, seen, depth + 1) for z in t)
    return False


def _tmplrx(p):
    """명세 경로 /a/{x}/b → 정규식(값 자리는 / 없는 아무 글자)"""
    return re.compile('^' + PH.sub('[^/]+', re.escape(p).replace(r'\{', '{').replace(r'\}', '}')) + '$', re.I)


def _first(s, n=180):
    s = re.sub(r'\s+', ' ', s or '').strip(); m = re.match(r'(.+?[.!?])(\s|$)', s)
    return (m.group(1) if m else s)[:n]


XT = '{http://www.w3.org/2001/XMLSchema-instance}type'


def x2j(e):
    """vSphere 응답 XML 한 요소 → JSON. ArrayOf… 는 목록, 같은 이름이 여럿이면 목록"""
    k = list(e); t = e.get(XT) or ''
    if not k:
        v = e.text or ''
        if v in ('true', 'false'): return v == 'true'
        if re.match(r'^-?[0-9]{1,17}$', v) and not t.endswith('string'): return int(v)
        return v
    if t.startswith('ArrayOf'): return [x2j(z) for z in k]
    d = {}
    for z in k:
        v = x2j(z)
        if z.tag in d:
            if not isinstance(d[z.tag], list) or not d.get('_l_' + z.tag): d[z.tag] = [d[z.tag]]; d['_l_' + z.tag] = 1
            d[z.tag].append(v)
        else: d[z.tag] = v
    for z in [z for z in d if z.startswith('_l_')]: d.pop(z)
    if t and not t.startswith('ArrayOf'): d = dict({'_type': t}, **d)
    return d


class Denied(Exception): pass


INSTANCES = []      # devices.Fabric.reap가 쓰지 않는 vCenter REST 세션을 끝낼 수 있게


def reap_all(sec, force=False):
    for d in list(INSTANCES): d.reap(sec, force)


INST = None


class DevApi:
    def __init__(self, store, fab):
        INSTANCES.append(self); self.S, self.fab = store, fab; self.tl = threading.local(); self.vcr = {}; self.lk = threading.Lock(); self.spec_ = {}; self.slk = {}; self.sdeny = {}      # sdeny: 명세가 비밀 필드를 돌려준다고 표시한 경로(장비 종류별 정규식 목록)
        self.dir = os.path.join(store.root, 'devapi'); os.makedirs(self.dir, mode=0o700, exist_ok=True)

    # ── 대상
    def target(self, src, dev):
        """화면이 보낸 장비 ID → 실행 문맥. NSX는 인스턴스(관리 VIP), Edge · 호스트는 인벤토리 개체, vCenter는 등록 ID"""
        F = self.fab()
        if not F: raise ValueError('Register NSX in Integrations first')
        dev = str(dev or '')
        if src == 'nsx':
            x = F.idx.get(dev)
            if x and x.get('kind') == 'mgr': f = F.of(x) if hasattr(F, 'of') else F
            elif dev.startswith('nsx:'):
                px = dev[4:]; f = (F.by_px(px if px not in ('', '1') else '') if hasattr(F, 'by_px') else F) or (F.by_px('n%s~' % px) if hasattr(F, 'by_px') else None)
                if not f: raise ValueError('NSX Manager not found')
            else: raise ValueError('Select an NSX Manager')
            return {'kind': 'nsx', 'f': f, 'name': f.c.get('name') or f.c['manager'], 'addr': f.c['manager']}
        if src in ('edge', 'esx'):
            x = F.idx.get(dev); want = 'edge' if src == 'edge' else 'host'
            if not x or x.get('kind') != want: raise ValueError('Select an Edge' if want == 'edge' else 'Select an ESXi host')
            f = F.of(x) if hasattr(F, 'of') else F
            if src == 'edge': return {'kind': 'nsx', 'f': f, 'name': x['name'], 'addr': f.c['manager'], 'x': x, 'auto': {'edge': x.get('node')}}
            if not x.get('vc') or not x.get('mo'): raise ValueError('%s is not in a registered vCenter. ESXi properties are read through vCenter' % x['name'])
            v = F.vcs.get(x['vc'])
            if not v: raise ValueError('The vCenter of %s is not registered or is turned off' % x['name'])
            return {'kind': 'esx', 'v': v, 'name': x['name'], 'addr': v.c['addr'], 'x': x, 'auto': {'host': x['mo']}}
        if src == 'vc':
            vid = dev[3:] if dev.startswith('vc:') else dev; v = F.vcs.get(vid)
            if not v: raise ValueError('Select a vCenter')
            return {'kind': 'vc', 'v': v, 'vid': vid, 'name': v.c['addr'], 'addr': v.c['addr']}
        raise ValueError('Unknown source')

    def devices(self):
        """NSX 인스턴스와 vCenter(Edge · 호스트는 화면의 인벤토리 트리에서)"""
        F = self.fab()
        if not F: return {'nsx': [], 'vc': []}
        fs = getattr(F, 'fabs', [F]); vc = (F.tree_ or {}).get('vc') or {} if hasattr(F, 'tree_') else {}
        return {'nsx': [{'id': 'nsx:' + (f.px.strip('~')[1:] if f.px else '1'), 'name': f.c.get('name') or f.c['manager'], 'addr': f.c['manager'], 'ver': (f.tree_ or {}).get('version') or ''} for f in fs],
                'vc': [{'id': 'vc:' + i, 'name': v.c['addr'], 'addr': v.c['addr'], 'ver': ' '.join(z for z in ((vc.get(i) or {}).get('ver'), (vc.get(i) or {}).get('build')) if z)} for f in fs for i, v in list(f.vcs.items())]}

    # ── HTTP
    def _nsx(self, f):
        d = self.tl.__dict__.setdefault('nsx', {}); k = (f.c['manager'], f.c.get('fp'), bool(f.c.get('verify')), f.c['nsx_user'])
        if k not in d:
            s = _sess(f.c); d.clear(); d[k] = s      # 계정은 붙이지 않는다: NSX 세션 인증(devices.NSX.send)이 헤더로 붙인다
        return d[k]

    def _vcs(self, v):
        """vCenter REST 세션(POST /api/session — 인증만 하는 호출, 조회 전용 계정이면 된다). 같은 vCenter는 한 세션을 같이 쓴다"""
        with self.lk:
            o = self.vcr.get(v.c['id'])
            if o and o['c'] is v.c: return o
            old, o = o, {'c': v.c, 's': None, 'lk': threading.Lock()}; self.vcr[v.c['id']] = o
        if old and old.get('s'): threading.Thread(target=self._end, args=(old, 60), daemon=True, name='vcr-end').start()      # QA OPS-20: 설정이 바뀌어 덮은 옛 세션도 DELETE 한다(쓰는 중이면 끝날 때까지 기다림)
        return o

    def _end(self, o, wait=2):
        """세션 하나를 끝낸다(DELETE /api/session, 연결 닫기). 잠금을 wait초 안에 못 잡으면(쓰는 중) 그대로 둔다"""
        if not o['lk'].acquire(timeout=wait): return
        try:
            s, o['s'] = o['s'], None
            if s:
                try:
                    with devices.VC_RATE(o['c']['addr']): s.delete('https://%s/api/session' % o['c']['addr'], timeout=8)
                except Exception: pass
                devices.close_pools(s); s.close()      # QA OPS-N5: Session.close()만으로는 연결이 닫히지 않는다(urllib3 2.x)
        finally: o['lk'].release()

    def reap(self, sec, force=False):
        """쓰지 않는 vCenter REST 세션을 끝낸다(DELETE /api/session). vCenter에 세션이 남아 쌓이지 않게(예전에는 만료될 때까지 남았다)"""
        for o in list(self.vcr.values()):
            if not o.get('s') or not (force or time.time() - o.get('t', 0) > sec): continue
            self._end(o)

    def _vlogin(self, v, o):
        with o['lk']:
            if o['s']: return o['s']
            if time.time() < getattr(v, 'bad', 0): raise RuntimeError('Waiting to retry after vCenter authentication failure')
            s = _sess(v.c)
            try:
                with devices.VC_RATE(v.c['addr']): r = s.post('https://%s/api/session' % v.c['addr'], auth=(v.c['user'], v.c['pw']), timeout=TMO)
            except requests.RequestException as e: raise RuntimeError('Could not connect to %s (%s)' % (v.c['addr'], neterr.why(e)))
            if r.status_code in devices.LIMIT_CODES: devices.VC_RATE.limit(v.c['addr'], r.status_code, r.headers.get('Retry-After')); raise devices.VC_RATE.limited(v.c['addr'])
            if r.status_code == 401: v.bad = time.time() + 120; raise RuntimeError('vCenter rejected the username or password')      # 반복 실패로 계정이 잠기지 않게(vsphere.VC와 같은 규칙)
            if r.status_code not in (200, 201): raise RuntimeError('vCenter login failed (HTTP %s)' % r.status_code)
            s.headers['vmware-api-session-id'] = r.json(); o['s'] = s; return s

    def _get(self, t, path, cap=MAXB, via='Device API'):
        """GET 한 번. 반환 {status, ms, ctype, body(bytes), cut}"""
        import devices
        t0 = time.time()
        if t['kind'] == 'nsx':
            f = t['f']
            if time.time() < getattr(f.nsx, 'bad', 0): raise RuntimeError('Waiting to retry after NSX authentication failure')
            s = self._nsx(f)
            with devices.call(f.c['manager'], 'NSX API', 'GET ' + path):
                for n in (0, 1):      # 쉬던 연결을 NSX가 닫았으면(ConnectionError) GET이니 한 번 더
                    try:      # 세션 인증 · 속도 한도 · 인증 실패 대기는 다른 기능과 같은 devices.NSX.send
                        with f.nsx.send('GET', path, sess=s, timeout=TMO, stream=True, allow_redirects=False) as r: b, cut = _read(r, cap); st, ct = r.status_code, r.headers.get('Content-Type', '')
                        break
                    except requests.ConnectionError as e:
                        if n: raise RuntimeError('Could not read from %s (%s)' % (f.c['manager'], neterr.why(e)))
                    except requests.RequestException as e: raise RuntimeError('Could not read from %s (%s)' % (f.c['manager'], neterr.why(e)))
        else:
            v = t['v']; o = self._vcs(v); devices.hit('vc')
            with devices.call(v.c['addr'], 'vCenter API', 'GET ' + path):
                n = k = 0
                while True:
                    s = self._vlogin(v, o); o['t'] = time.time()
                    try:
                        with devices.VC_RATE(v.c['addr']), s.get('https://' + v.c['addr'] + path, timeout=TMO, stream=True, allow_redirects=False) as r: b, cut = _read(r, cap); st, ct, ra = r.status_code, r.headers.get('Content-Type', ''), r.headers.get('Retry-After')
                    except requests.ConnectionError as e:
                        if n: raise RuntimeError('Could not read from %s (%s)' % (v.c['addr'], neterr.why(e)))
                        n += 1; continue      # 쉬던 연결이 닫혔으면 한 번 더(GET)
                    except requests.RequestException as e: raise RuntimeError('Could not read from %s (%s)' % (v.c['addr'], neterr.why(e)))
                    if st == 401 and not n: o['s'] = None; n += 1; continue      # 세션 만료: 한 번만 다시 로그인
                    if st in devices.LIMIT_CODES:      # 요청 한도: 이 vCenter로 가는 요청을 모두 멈추고 다시 보낸다. 끝내 한도면 그 응답을 그대로 보인다
                        devices.VC_RATE.limit(v.c['addr'], st, ra, k); k += 1
                        if k <= devices.LIMIT_TRIES: continue
                    break
        return {'status': st, 'ms': int(1000 * (time.time() - t0)), 'ctype': ct, 'body': b, 'cut': cut}

    def _esx(self, t, props):
        """HostSystem 속성 읽기(PropertyCollector.RetrievePropertiesEx). 쓰는 호출 없음"""
        v, mo = t['v'], t['x']['mo']; t0 = time.time()
        with v.lock:
            if not v.s: v.login()
            q = '<specSet><propSet><type>HostSystem</type>%s</propSet><objectSet><obj type="HostSystem">%s</obj></objectSet></specSet><options/>' % (''.join('<pathSet>%s</pathSet>' % escape(p) for p in props), escape(mo))
            r = v.call('RetrievePropertiesEx', v.sc['propertyCollector'], q)
        out, miss = {}, {}
        for z in r.iter('objects'):
            for p in z.findall('propSet'): out[p.findtext('name')] = x2j(p.find('val')) if p.find('val') is not None else None
            for m in z.findall('missingSet'): miss[m.findtext('path')] = (m.find('fault/fault').get(XT) if m.find('fault/fault') is not None else '') or 'missing'
        body = {k: out.get(k) for k in props if k in out}
        if miss: body['_missing'] = miss
        return {'status': 200, 'ms': int(1000 * (time.time() - t0)), 'ctype': 'application/json', 'body': json.dumps(body, ensure_ascii=False).encode(), 'cut': False}

    # ── 실행
    def run(self, user, src, dev, path, cursor='', method='GET'):
        check_method(method); path = check(src, path); t = self.target(src, dev)
        why = self.spec_denied(t.get('kind') or src, path)
        if why: raise PermissionError('Blocked: %s' % why)
        for k, v in (t.get('auto') or {}).items():      # 고른 장비가 곧 이 인자: 경로의 다른 장비를 읽지 않게
            if src == 'edge' and '/transport-nodes/' in path and not re.search(r'/transport-nodes/(%s)(/|\?|$)' % re.escape(v), path) and re.search(r'/transport-nodes/[0-9a-f-]{36}', path): raise ValueError('The path names another transport node. Select that Edge instead')
            if src == 'esx' and not path.startswith('/vim25/HostSystem/%s?' % v): raise ValueError('The path names another host. Select that host instead')
        if cursor:
            if src not in ('nsx', 'edge') or not CURSOR.match(str(cursor)): raise ValueError('Invalid page cursor')
            path = re.sub(r'([?&])cursor=[^&]*&?', r'\1', path).rstrip('?&'); path += ('&' if '?' in path else '?') + 'cursor=' + urllib.parse.quote(str(cursor), safe='')
        try:
            r = self._esx(t, urllib.parse.parse_qs(path.partition('?')[2])['props'][0].split(',')) if src == 'esx' else self._get(t, path)
        finally: pass
        self.S.audit(user, 'devapi.get', source=src, device=t['name'], addr=t['addr'], path=path[:600], status=r['status'], ms=r['ms'])
        o = {'status': r['status'], 'ms': r['ms'], 'bytes': len(r['body']), 'cut': r['cut'], 'path': path, 'device': t['name'], 'addr': t['addr']}
        if r['cut']: o['error'] = 'The response is larger than %d MB and was not shown. Add filters or page_size to the query' % (MAXB >> 20); return o
        txt = r['body'].decode('utf-8', 'replace')
        if 'json' in r['ctype'] or txt[:1] in '[{':
            try: o['json'] = json.loads(txt)
            except ValueError: o['text'] = txt
        else: o['text'] = txt
        j = o.get('json')
        if isinstance(j, dict) and j.get('cursor') and src in ('nsx', 'edge'): o['next'] = str(j['cursor'])
        return o

    # ── 인자 값
    def args(self, src, dev, k):
        """{인자} 고르기 목록 [[값, 표시]]. 동기화한 인벤토리를 먼저, 없으면 장비에서 한 번 읽는다(GET만)"""
        if k not in PT: raise ValueError('Unknown value')
        t = self.target(src, dev); F = self.fab()
        if t['kind'] in ('vc', 'esx'):
            vid = t.get('vid') or t['x']['vc']; inv = None
            for f in getattr(F, 'fabs', [F]):
                if vid in getattr(f, 'vcinv', {}): inv = f.vcinv[vid]
            inv = inv or {}
            m = {'vm': ('vms', lambda z: z['name'] + (' · ' + z['ip'] if z.get('ip') else '')), 'host': ('hosts', lambda z: z['name'] + (' · ' + z['cluster'] if z.get('cluster') else '')), 'cluster': ('clusters', lambda z: z['name']), 'ds': ('ds', lambda z: z['name'] + (' · ' + z['type'] if z.get('type') else ''))}
            if k not in m: raise ValueError('This value is not used by vCenter APIs')
            return sorted([[z['mo'], m[k][1](z)] for z in inv.get(m[k][0], [])], key=lambda z: z[1].lower())
        f = t['f']; raw = f.raw or {}; tr = f.tree_ or {}
        nm = lambda L: sorted([[z['path'], z.get('display_name') or z['path'].rsplit('/', 1)[-1]] for z in L if z.get('path')], key=lambda z: z[1].lower())
        if k == 'edge': return [[x['node'], x['name']] for x in tr.get('edges', []) if x.get('node')]
        if k == 'tn': return [[x['node'], '%s · %s' % (x['name'], 'Edge' if x['kind'] == 'edge' else 'host')] for x in tr.get('edges', []) + tr.get('hosts', []) if x.get('node') and not x.get('nonsx')]
        if k == 'node': return [[x['node'], '%s · %s' % (x['name'], x.get('ip', ''))] for x in tr.get('mgr', []) if x.get('node')]
        if k in ('lr', 'pport'):
            x = t.get('x')
            if not x: raise ValueError('Select an Edge')
            if k == 'pport': return [[c['name'], 'Fast path port'] for c in x.get('children', []) if c.get('kind') == 'pport']
            return sorted([[z['id'], '%s · %s' % (z.get('display_name') or z['id'], z.get('router_type', ''))] for z in self._list(t, '/api/v1/logical-routers') if z.get('id') and z.get('router_type') in ('TIER0', 'TIER1', 'VRF')], key=lambda z: z[1].lower())      # SR 개체 ID는 Manager API의 라우터 ID와 다르다(실측)
        if k == 'epath':      # 이 Edge의 정책 경로(edge-clusters/<id>/edge-nodes/<번호>): nsx_id가 전송 노드 ID
            e = (t.get('auto') or {}).get('edge')
            if not e: raise ValueError('Select an Edge')
            o = []
            for c in self._list(t, '/policy/api/v1/infra/sites/default/enforcement-points/default/edge-clusters'):
                o += [[z['path'], '%s · %s' % (z.get('display_name') or z['id'], c.get('display_name') or c['id'])] for z in self._list(t, '/policy/api/v1%s/edge-nodes' % c['path']) if z.get('nsx_id') == e and z.get('path')]
            return o
        if k in ('t0', 't1', 'seg', 'lbs'): return nm(raw.get({'t0': 't0', 't1': 't1', 'seg': 'seg', 'lbs': 'lbs'}[k], []))
        if k == 'gw': return nm(raw.get('t0', [])) + nm(raw.get('t1', []))
        if k == 'lbvs': return sorted([['%s/lb-virtual-servers/%s' % (z['lb_service_path'], z['id']), '%s · %s' % (z.get('display_name') or z['id'], z['lb_service_path'].rsplit('/', 1)[-1])] for z in raw.get('vs', []) if z.get('lb_service_path') and z.get('id')], key=lambda z: z[1].lower())
        if k == 'lbpool': return sorted({('%s/lb-pools/%s' % (z['lb_service_path'], z['pool_path'].rsplit('/', 1)[-1]), '%s · %s' % (z['pool_path'].rsplit('/', 1)[-1], z['lb_service_path'].rsplit('/', 1)[-1])) for z in raw.get('vs', []) if z.get('lb_service_path') and z.get('pool_path')}, key=lambda z: z[1].lower())
        live = {'ecl': ('/api/v1/edge-clusters', 'id'), 'cm': ('/api/v1/fabric/compute-managers', 'id'), 'group': ('/policy/api/v1/infra/domains/default/groups', 'path'), 'dfwpol': ('/policy/api/v1/infra/domains/default/security-policies', 'path')}
        if k in live:
            p, key = live[k]; L = self._list(t, p)
            if k == 'dfwpol': L = sorted(L, key=lambda z: z.get('category') == 'Ethernet')      # 규칙 통계는 Ethernet(L2) 정책에 없다(NSX 오류 500209)
            return ([[z[key], '%s · %s' % (z.get('display_name') or z[key], z.get('category'))] for z in L if z.get(key)] if k == 'dfwpol' else
                    sorted([[z[key], z.get('display_name') or z.get('server') or z[key]] for z in L if z.get(key)], key=lambda z: str(z[1]).lower()))
        if k == 't0ls':
            o = []
            for z in raw.get('t0', []):
                try: o += [[y['path'], '%s · %s' % (z.get('display_name') or z['id'], y.get('display_name') or y['id'])] for y in self._list(t, '/policy/api/v1%s/locale-services' % z['path']) if y.get('path')]
                except Exception: pass
            return o
        if k == 'eif':
            e = (t.get('auto') or {}).get('edge')
            if not e: raise ValueError('Select an Edge')
            return [[z['interface_id'], ', '.join(a.get('ip_address', '') for a in z.get('ip_addresses') or []) or z.get('link_status', '')] for z in self._list(t, '/api/v1/transport-nodes/%s/node/network/interfaces' % e) if z.get('interface_id')]
        raise ValueError('This value is not used by NSX APIs')

    def _list(self, t, p):
        """목록 GET(cursor 끝까지, 최대 20쪽)"""
        out, cur = [], ''
        for _ in range(20):
            r = self._get(t, p + (('&' if '?' in p else '?') + 'cursor=' + urllib.parse.quote(cur, safe='') if cur else ''))      # page_size를 붙이면 노드 API는 404(실측)
            if r['status'] != 200 or r['cut']: raise RuntimeError('HTTP %s %s' % (r['status'], p.split('?')[0]))
            j = json.loads(r['body']); out += j.get('results', []); cur = j.get('cursor') or ''
            if not cur: break
        return out

    # ── 전체 GET 목록(장비 명세)
    def spec(self, src, dev):
        """장비 버전별로 한 번 만들어 메모리와 디스크(data/devapi/)에 둔다. 행: p 경로 · s 요약 · t 분류 · q 쿼리 인자 · dep 사용 중단 · deny 차단 이유"""
        t = self.target(src, dev)
        if src == 'esx':
            return {'src': src, 'from': 'vSphere Web Services API (HostSystem properties)', 'ver': '', 'rows': [{'p': '/vim25/HostSystem/{host}?props=' + p, 's': p, 't': 'HostSystem › ' + p.split('.')[0], 'q': [], 'deny': denied('esx', '?props=' + p)} for p in ESXP]}
        if t['kind'] == 'nsx':
            r = self._get(t, '/api/v1/node/version', via='spec'); ver = json.loads(r['body']).get('product_version', '?') if r['status'] == 200 else '?'
            key = 'nsx-%s-%s' % (t['addr'], ver)
        else:
            r = self._get(t, '/api/appliance/system/version'); j = json.loads(r['body']) if r['status'] == 200 else {}; ver = '%s %s' % (j.get('version', '?'), j.get('build', ''))
            key = 'vc-%s-%s' % (t['addr'], ver)
        key = re.sub(r'[^A-Za-z0-9_.-]+', '_', key)
        with self.lk: lk = self.slk.setdefault(key, threading.Lock())
        with lk:
            rows = self.spec_.get(key)
            fn = os.path.join(self.dir, key + '.json')
            if rows is None:
                try: rows = json.load(open(fn))
                except (OSError, ValueError): rows = None
            if rows is None:
                rows = self._nsxspec(t) if t['kind'] == 'nsx' else self._vcspec(t)
                with open(fn + '.tmp', 'w') as h: json.dump(rows, h)
                os.replace(fn + '.tmp', fn)
            self.spec_[key] = rows
            self._learn(t['kind'], rows)
        if src == 'edge':      # Edge: Manager 명세 중 전송 노드 하나를 대상으로 하는 경로. 첫 노드 인자를 {edge}로 바꿔 고른 Edge로 채운다
            E = []
            for z in rows:
                m = re.match(r'^/api/v1/transport-nodes/\{[^}]+\}(.*)$', z['p'])
                if m: E.append(dict(z, p='/api/v1/transport-nodes/{edge}' + m.group(1)))
            rows = E
        return {'src': src, 'from': ('NSX Manager OpenAPI (GET /api/v1/spec/openapi/nsx_api.json, nsx_policy_api.json)' if t['kind'] == 'nsx' else 'vCenter API metadata (GET /api/vapi/metadata/metamodel/component)'), 'ver': ver, 'rows': rows}

    def _learn(self, kind, rows):
        """명세 행 중 비밀 필드를 돌려주는 경로(deny가 SENS)를 run()이 막도록 기억한다"""
        cat_ = [_tmplrx(c[4].partition('?')[0]) for c in CAT]      # 화면 목록(CAT)은 사람이 확인한 경로라 명세 표시로 막지 않는다
        L = []
        for z in rows:
            if z.get('deny') != SENS: continue
            if any(rx.match(PH.sub('x', z['p'])) for rx in cat_): z['deny'] = ''; continue
            L.append((_tmplrx(z['p']), z['deny']))
        with self.lk: self.sdeny[kind] = L

    def spec_denied(self, kind, path):
        p = urllib.parse.unquote(path.partition('?')[0])
        for rx, why in self.sdeny.get(kind, ()):
            if rx.match(p): return why
        return ''

    def _nsxspec(self, t):
        rows = []
        for name, base in (('nsx_api.json', '/api/v1'), ('nsx_policy_api.json', '/policy/api/v1')):
            r = self._get(t, '/api/v1/spec/openapi/' + name, cap=SPECMAX)
            if r['status'] != 200 or r['cut']: raise RuntimeError('NSX did not return its API specification (%s, HTTP %s)' % (name, r['status']))
            j = json.loads(r['body']); base = j.get('basePath') or base; gp = j.get('parameters') or {}; defs = j.get('definitions') or (j.get('components') or {}).get('schemas') or {}
            for p, v in (j.get('paths') or {}).items():
                op = v.get('get') if isinstance(v, dict) else None
                if not op or '?' in p: continue
                prm = [gp.get(z['$ref'].rsplit('/', 1)[-1], {}) if '$ref' in z else z for z in (op.get('parameters') or []) + (v.get('parameters') or [])]
                full = base + p
                ok = (op.get('responses') or {}).get('200') or (op.get('responses') or {}).get(200) or {}
                sch = ok.get('schema') or ((ok.get('content') or {}).get('application/json') or {}).get('schema') or {}
                rows.append({'p': full, 's': _first(op.get('summary') or op.get('description')), 't': ' › '.join(op.get('tags') or [])[:200] or 'Other',
                             'q': sorted({z.get('name') for z in prm if z.get('in') == 'query' and z.get('name')})[:40], 'dep': bool(op.get('deprecated')), 'deny': denied('nsx', full) or (SENS if _oasens(sch, defs) else '')})
        rows.sort(key=lambda z: (z['t'], z['p'])); return rows

    def _vcspec(self, t):
        r = self._get(t, '/api/vapi/metadata/metamodel/component')
        if r['status'] != 200: raise RuntimeError('vCenter did not return its API metadata (HTTP %s)' % r['status'])
        rows = []
        for c in json.loads(r['body']):
            if not re.match(r'^[A-Za-z0-9_.]{1,120}$', str(c)): continue
            z = self._get(t, '/api/vapi/metadata/metamodel/component/' + c, cap=SPECMAX)
            if z['status'] != 200 or z['cut']: continue
            info = json.loads(z['body']).get('info') or {}
            structs = {}
            for pk in (info.get('packages') or {}).values():
                for sv in [pk] + list((pk.get('services') or {}).values()):
                    for st in (sv.get('structures') or {}).values():
                        if isinstance(st, dict) and st.get('name'): structs[st['name']] = st.get('fields') or []
            for pn, pk in (info.get('packages') or {}).items():
                for sn, sv in (pk.get('services') or {}).items():
                    for on, o in (sv.get('operations') or {}).items():
                        md = o.get('metadata') or {}
                        if 'GET' not in md: continue
                        try: path = md['GET']['elements']['path']['string_value']
                        except (KeyError, TypeError): continue
                        full = '/api' + path; inpath = set(PH.findall(path))
                        rows.append({'p': full, 's': _first(o.get('documentation')) or on, 't': ' › '.join(sn.replace('com.vmware.', '').split('.')[:-1] or ['other']) + ' › ' + sn.rsplit('.', 1)[-1],
                                     'q': sorted(x['name'] for x in o.get('params') or [] if x.get('name') not in inpath)[:40], 'dep': bool((o.get('lifecycle') or {}).get('deprecated')) if isinstance(o.get('lifecycle'), dict) else False, 'deny': denied('vc', full) or (SENS if _vsecret(o.get('output'), structs) else '')})
        seen, out = set(), []
        for z in sorted(rows, key=lambda z: (z['t'], z['p'])):
            if z['p'] in seen: continue
            seen.add(z['p']); out.append(z)
        return out


# ── 서버 연결(app/server.py 가 routes(...)를 부른다)
def routes(a, need, S, fab, off, J):
    from aiohttp import web
    global INST
    D = INST = DevApi(S, fab); g, p = a.router.add_get, a.router.add_post      # INST: 다른 도구(Control Plane and Clock)가 같은 vCenter REST 세션을 쓴다

    @need('viewer')
    async def dapi_cat(r): return J({'cat': cat(), 'params': {k: v[0] for k, v in PT.items()}, 'srcs': SRCS, 'auto': AUTO, 'max_mb': MAXB >> 20, 'devs': D.devices()})

    @need('operator')
    async def dapi_args(r): return J({'values': await off(D.args, r.query.get('src', ''), r.query.get('dev', ''), r.query.get('p', ''))})

    @need('operator')
    async def dapi_spec(r):      # 장비에서 전체 API 명세를 읽으므로(수십 MB) 감사 로그에 남긴다
        x = await off(D.spec, r.query.get('src', ''), r.query.get('dev', ''))
        S.audit(r['u']['name'], 'devapi.spec', source=r.query.get('src', ''), device=r.query.get('dev', ''), ver=(x or {}).get('ver'), rows=len((x or {}).get('rows') or []))
        b = await asyncio.get_running_loop().run_in_executor(None, lambda: json.dumps(x, ensure_ascii=False).encode())      # 수천 행: 직렬화를 루프 밖에서(P8)
        z = web.Response(body=b, content_type='application/json'); z.enable_compression(); return z

    async def filled(src, dev, tpl, vals):
        """{인자}를 채운 경로. edge_path({epath})는 장비마다 다르므로 비어 있으면 서버가 찾는다(여러 Edge 실행에서도 각자)"""
        vals = {str(k): v for k, v in (vals or {}).items()}
        if src == 'edge' and '{epath}' in tpl and not vals.get('epath'):
            e = await off(D.args, src, dev, 'epath')
            if not e: raise ValueError('This Edge is not in an Edge cluster, so it has no policy edge path')
            vals['epath'] = e[0][0]
        return fill(tpl, dict(D.target(src, dev).get('auto') or {}, **vals))

    @need('operator')
    async def dapi_run(r):
        b = await r.json()
        try: check_method(b.get('method', 'GET'))
        except ValueError as e: return J({'error': str(e)}, 405)
        src, dev = str(b.get('src', '')), str(b.get('dev', ''))
        try:
            path = await filled(src, dev, str(b.get('path', '')), b.get('vals')) if b.get('vals') is not None else str(b.get('path', ''))
            return J(await off(D.run, r['u']['name'], src, dev, path, str(b.get('cursor') or ''), 'GET'))
        except PermissionError as e:
            S.audit(r['u']['name'], 'devapi.blocked', source=src, device=dev, path=str(b.get('path', ''))[:600], why=str(e)); return J({'error': str(e), 'blocked': True}, 403)

    @need('operator')
    async def dapi_curated(r):
        """고른 목록(CAT)의 API만 id로 실행한다(AI 도구 device_api가 쓰는 GET 경로). id가 없으면 목록. 값은 v_<인자>=값"""
        q = r.query; C = {c['id']: c for c in cat()}; cid = q.get('id', '')
        if not cid: return J({'apis': [{'id': c['id'], 'source': c['src'], 'group': c['grp'], 'title': c['t'], 'what': c['d'], 'values': [z for z in c['ph'] if z != AUTO.get(c['src']) and not (c['src'] == 'edge' and z == 'epath')]} for c in C.values() if not q.get('src') or c['src'] == q.get('src')]})
        c = C.get(cid)
        if not c: raise ValueError('Not a curated Device API id. Call without id to list them')
        src = c['src']; devs = D.devices(); dev = q.get('dev', '') or (devs['nsx'][0]['id'] if src == 'nsx' and devs['nsx'] else devs['vc'][0]['id'] if src == 'vc' and devs['vc'] else '')
        try:
            path = await filled(src, dev, c['path'], {k[2:]: v for k, v in q.items() if k.startswith('v_')})
            o = await off(D.run, r['u']['name'], src, dev, path, str(q.get('cursor') or ''), 'GET')
        except PermissionError as e: return J({'error': str(e), 'blocked': True}, 403)
        return J(dict(o, id=cid, title=c['t']))

    g('/api/devapi/cat', dapi_cat); g('/api/devapi/args', dapi_args); g('/api/devapi/spec', dapi_spec); p('/api/devapi/run', dapi_run); g('/api/devapi/curated', dapi_curated)
    return D
