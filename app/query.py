"""Lynceus Search: structured queries (vRNI style) over data Lynceus already holds.

  [<projection> of] <entity> [where <cond> ((and|or) <cond>)*] [group by <prop>[, <prop>]]
      [order by <prop|count|agg(prop)> [asc|desc]] [limit N] [in last N minutes|hours|days]
  projection : prop[, prop ...] | agg(prop)[, ...] | count          agg = count | sum | avg | max | min
  cond       : prop (= | != | > | < | >= | <= | like | not like | in (...) | not in (...) | matches | is set | is not set) value
               not <cond>, (<cond> or <cond>)
Keywords are English and case-insensitive. Read-only:
  - inventory entities are evaluated over the synced inventory tree and NSX configuration held in memory (Sync Inventory);
  - firewall rules and groups are read with NSX Policy GET calls (cached 2 minutes);
  - sessions, changes, alarms and recordings come from this appliance's own read APIs, called with the user's session
    (the same permission checks as the screens: Find Connections, Changes & Alarms, Alert Rules, All Results).
Nothing is written to any device. Limits: 5,000 rows, 10 s of evaluation; live reads have their own timeout (LIVE_SEC).
"""
import asyncio, calendar, fnmatch, ipaddress, json, re, secrets, threading, time
from concurrent.futures import ThreadPoolExecutor
import neterr      # 연결 · TLS 실패 이유를 고정 문구로(화면 번역)


def _wk():
    """지금 요청의 세계 키(world.W). 세계가 없으면 None"""
    try:
        import world
        return world.W.get()
    except ImportError: return None

MAX_ROWS, EVAL_SEC, LIVE_SEC, SES_CAP, RECENT_N, SAVED_MAX, QMAX = 5000, 10, 60, 2000, 20, 200, 2000
RECENT_DAYS = 30      # 최근 검색 보관 기간(일). 사용자를 지우면 저장된 검색 · 최근 검색도 지운다(store.edit_user, 적용기가 넣는다)
NSX_ROLE = 'operator'      # 방화벽 규칙 · 그룹(dfw rule, gfw rule, group)은 operator 이상만
RULES_TTL, NCAND = 120, 21
STATS_POL_MAX, NOT_READ = 300, 'not read'      # 룰 통계를 읽는 정책 수(넘거나 읽지 못한 정책의 룰은 hit 값이 NOT_READ)


class QueryError(ValueError):
    """Error with the character position in the query (pos is 0-based, None if it applies to the whole query)."""
    def __init__(self, msg, pos=None, length=0):
        super().__init__(msg); self.pos, self.len = pos, length
    status = 400      # 검색어 · 입력 오류: 400


class DeviceError(QueryError):
    """NSX · 내부 읽기 API가 답하지 않거나 실패했다: 사용자 입력 오류(400)가 아니라 장비 쪽 실패(502, server.py 의 장비 오류 관례)"""
    status = 502


# NSX 읽기 실패 문구: 이유(nsx_why) 종류마다 할 일이 다르다(nsx_fail이 고른다). 주소 · 경로 · 응답 본문은 넣지 않는다
NSX_FAIL = 'Could not read NSX (%s). Check the NSX address and network from Administration › Integrations, then search again'
NSX_CERT = 'Could not read NSX (%s). Accept the NSX certificate in Administration › Integrations, or add its issuing CA in Administration › Certificates, then search again'
NSX_AUTH = 'NSX rejected the user name or password of Lynceus (%s). Check the NSX account in Administration › Integrations. A rejected password is not sent again for 5 minutes, so that the account is not locked'
NSX_DENY = 'NSX refused the request (%s). Give the NSX account used by Lynceus a role that can read firewall rules and groups (for example Auditor), then search again'
NSX_NOAPI = 'NSX does not provide this API (%s). Check that this NSX version is supported by Lynceus'
NSX_LIMIT = 'NSX is limiting requests (%s). Search again in %d seconds'
NSX_MGR = 'NSX Manager returned an error (%s). Check the NSX Manager cluster and service status, then search again'
NSX_CERTCHG = 'The NSX Manager certificate changed, so Lynceus did not send the password. An administrator verifies and accepts the new fingerprint in Administration › Certificates, then search again'      # PIN(지문 고정): 자체 할 일이 있어 이유 자리를 두지 않는다
NSX_ODD = 'NSX returned an answer that could not be read (%s). Search again, and if this repeats check the NSX Manager status'
_REASONS = {r for _, r in neterr.REASONS}


def nsx_why(x):
    """NSX 읽기 실패 → 짧은 고정 이유(화면 번역 키). 'HTTP nnn' · neterr.why 의 고정 문구 · 'Connection failed' · 'unexpected answer' 중 하나.
    devices.NSX 는 HTTP 오류를 .response 없는 RuntimeError('NSX API 401 /경로: …')로, 요청 한도를 Limited('Rate limit reached … (HTTP 429) … Try again in N s')로,
    잠금 보호를 'Waiting to retry after NSX authentication failure' · '… (account lockout protection)'로 올린다. 원문(주소 · 경로 · 본문)은 내보내지 않는다"""
    t = str(x)
    m = re.match(r'NSX API (\d{3})\b', t) or re.match(r'Rate limit reached on .*?\(HTTP (\d{3})\)', t)
    if m: return 'HTTP ' + m.group(1)
    if 'after NSX authentication failure' in t or 'account lockout protection' in t: return 'Authentication failed.'
    r = neterr.why(x)
    if r in _REASONS or re.fullmatch(r'HTTP \d{3}', r): return r
    st = getattr(getattr(x, 'response', None), 'status_code', None)
    if isinstance(st, int): return 'HTTP %d' % st
    return 'Connection failed' if isinstance(x, OSError) and not isinstance(x, ValueError) else 'unexpected answer'      # requests 예외는 OSError(IOError)의 하위다. JSONDecodeError(응답 본문이 JSON이 아님)는 ValueError이기도 하다


def nsx_fail(x):
    """NSX 읽기 실패 → 이유와 그 이유에 맞는 할 일 한 문장(SRCH-N1 · SRCH9-N1)"""
    r, t = nsx_why(x), str(x)
    if r.startswith('certificate changed') or 'CertChanged' in type(x).__name__: return NSX_CERTCHG      # PIN: vsphere.CertChanged · CertChangedConn(주소 · 네트워크 확인 · 다시 검색이 아니다)
    if r in ('HTTP 401', 'Authentication failed.') or 'incorrect username or password' in t: return NSX_AUTH % r      # 기본 인증 403 + credential 도 devices._fail 의 암호 거부
    if r == 'HTTP 403': return NSX_DENY % r
    if r == 'HTTP 404': return NSX_NOAPI % r
    if r == 'HTTP 429' or t.startswith('Rate limit reached'):
        n = re.search(r'Try again in (\d+) s', t); return NSX_LIMIT % (r, int(n.group(1)) if n else 60)
    if r.startswith('HTTP 5'): return NSX_MGR % r
    if r.startswith('HTTP '): return NSX_ODD % r
    if r.startswith('certificate verify failed'): return NSX_CERT % r
    if r == 'unexpected answer': return NSX_ODD % r
    return NSX_FAIL % r


class Need(Exception):
    """Completion mode: the parser reached the cursor. items = [(kind, payload, start)]"""
    def __init__(self, items): super().__init__('need'); self.items = items


# ── schema ──────────────────────────────────────────────────────────────────────────────────────────
def P(key, label, t='s', alias=(), desc='', vals=None, lazy=''):
    """t: s string · n number · ip one address · ipl list of addresses · l list of strings · t time (epoch s)"""
    return {'key': key, 'label': label, 't': t, 'alias': [key] + list(alias), 'desc': desc, 'vals': vals, 'lazy': lazy}


ONOFF, YESNO = ['On', 'Off'], ['Yes', 'No']
ENT = {}


def E(key, label, alias, props, cols, desc, src='inv', time_=None, order=None, page=None):
    ENT[key] = {'key': key, 'label': label, 'alias': [key] + list(alias), 'props': {p['key']: p for p in props}, 'plist': props, 'cols': cols,
                'desc': desc, 'src': src, 'time': time_, 'order': order or ([time_, -1] if time_ else [cols[0], 1]), 'page': page}
    m = {}
    for p in props:
        for a in p['alias']: m.setdefault(a.lower(), p['key'])
    ENT[key]['amap'] = m


E('vm', 'VM', ['vms', 'virtual machine', 'virtual machines'], [
    P('name', 'Name'), P('ip', 'IP address', 'ipl', ['ip address', 'ips', 'address']), P('power', 'Power', vals=ONOFF, alias=['power state', 'state']),
    P('host', 'Host'), P('cluster', 'Cluster'), P('segment', 'Segment', 'l', ['segments', 'network']), P('cpu', 'vCPU', 'n', ['vcpu', 'cpus'], 'Number of vCPUs'),
    P('memory', 'Memory GB', 'n', ['ram', 'memory gb'], 'Configured memory in GB'), P('mac', 'MAC', 'l', ['mac address']), P('dfw', 'DFW filter', vals=YESNO, alias=['dfw filter'], desc='Yes when a vNIC of the VM has a DFW filter (read on the host)'),
    P('vcenter', 'vCenter', alias=['vc']), P('nsx', 'NSX Manager', alias=['nsx manager'])],
    ['name', 'ip', 'power', 'host', 'cluster', 'segment', 'cpu', 'memory'], 'Virtual machines in the synced inventory (vCenter and NSX)')
E('host', 'Host', ['hosts', 'esx', 'esxi', 'esx host', 'esx hosts', 'transport node', 'transport nodes'], [
    P('name', 'Name'), P('ip', 'Management IP', 'ip', ['management ip', 'ip address', 'address']), P('vmk ip', 'All IP addresses', 'ipl', ['ips', 'all ip', 'vmkernel ip'], 'Every address of the host (vCenter)'),
    P('cluster', 'Cluster'), P('state', 'State', vals=['Connected', 'Maintenance']),
    P('cpu', 'CPU %', 'n', ['cpu usage', 'cpu %'], 'CPU used, % (vCenter)'), P('memory', 'Memory %', 'n', ['memory usage', 'memory %', 'mem'], 'Memory used, % (vCenter)'),
    P('cores', 'Cores', 'n', ['cpu cores']), P('ram', 'Memory GB', 'n', ['memory gb'], 'Installed memory in GB'), P('vms', 'VMs', 'n', ['vm count'], 'Number of VMs on the host'),
    P('version', 'Version'), P('build', 'Build'), P('maintenance', 'Maintenance', vals=YESNO, alias=['maintenance mode']), P('nsx', 'NSX', vals=['Prepared', 'Not prepared'], alias=['nsx state']),
    P('vcenter', 'vCenter', alias=['vc']), P('read method', 'Read method', alias=['via'])],
    ['name', 'ip', 'cluster', 'state', 'cpu', 'memory', 'vms', 'version'], 'ESX hosts (vCenter and NSX transport nodes)')
E('edge', 'Edge', ['edges', 'edge node', 'edge nodes', 'edge vm', 'edge vms'], [
    P('name', 'Name'), P('ip', 'Management IP', 'ip', ['management ip', 'ip address']), P('edge cluster', 'Edge cluster', alias=['cluster']), P('size', 'Size'), P('type', 'Type', vals=['VM', 'BM'], alias=['form factor']),
    P('version', 'Version'), P('state', 'State', vals=['OK', 'Error', 'Not read']), P('nsx status', 'NSX status', vals=['UP', 'DEGRADED', 'DOWN', 'UNKNOWN'], alias=['status', 'node status'], desc='Edge status reported by NSX Manager (read even when the Edge CLI cannot be reached)'), P('srs', 'Service routers', 'n', ['service routers', 'sr count']), P('lbs', 'Load balancers', 'n', ['load balancers', 'lb count']),
    P('active', 'Active on', 'l', ['active gateways', 'active sr'], 'Gateways whose service router is Active on this Edge'), P('standby', 'Standby for', 'l', ['standby gateways', 'standby sr'])],
    ['name', 'ip', 'edge cluster', 'size', 'version', 'state', 'active', 'standby'], 'NSX Edge nodes')
SEGP = [P('name', 'Name'), P('type', 'Type', vals=['Overlay', 'VLAN']), P('subnet', 'Gateway address', 'l', ['gateway address', 'cidr', 'subnets']), P('gateway', 'Connected gateway', alias=['connected gateway', 't1', 'tier-1']),
        P('vlan', 'VLAN', alias=['vlan id', 'vlans']), P('ports', 'Ports', 'n', ['port count']), P('vms', 'VMs', 'l', ['vm', 'connected vms'], 'VMs with a port on the segment'),
        P('admin state', 'Admin state', vals=['UP', 'DOWN']), P('transport zone', 'Transport zone', alias=['tz']), P('replication', 'Replication'), P('nsx', 'NSX Manager', alias=['nsx manager'], desc='NSX Manager that holds this object (several NSX instances)')]
E('segment', 'Segment', ['segments', 'logical switch', 'logical switches', 'network', 'networks', 'l2 network', 'l2 networks'], SEGP,
  ['name', 'type', 'subnet', 'gateway', 'vlan', 'ports', 'vms'], 'NSX segments', page='pseg')
GWP = [P('name', 'Name'), P('ha mode', 'HA mode', alias=['ha']), P('failover', 'Failover'), P('edge cluster', 'Edge cluster', 'l', ['cluster']),
       P('active edge', 'Active Edge', 'l', ['active']), P('standby edge', 'Standby Edge', 'l', ['standby']), P('ha state', 'HA state', 'l', ['state'], 'Edge: Active or Standby, read from the Edges'),
       P('segments', 'Segments', 'n', ['segment count']), P('nsx', 'NSX Manager', alias=['nsx manager'], desc='NSX Manager that holds this object (several NSX instances)')]
E('t0', 'Tier-0 gateway', ['t0s', 'tier-0', 'tier-0s', 'tier0', 't0 gateway', 't0 gateways', 'tier-0 gateway', 'tier-0 gateways'], GWP + [
    P('t1s', 'Tier-1 gateways', 'n', ['tier-1s', 't1 count']), P('transit subnets', 'Transit subnets', 'l')],
    ['name', 'ha mode', 'active edge', 'standby edge', 'edge cluster', 't1s', 'segments'], 'NSX Tier-0 gateways', page='pgw')
E('t1', 'Tier-1 gateway', ['t1s', 'tier-1', 'tier-1s', 'tier1', 't1 gateway', 't1 gateways', 'tier-1 gateway', 'tier-1 gateways'], GWP + [
    P('t0', 'Tier-0', alias=['tier-0', 'tier0']), P('load balancers', 'Load balancers', 'n', ['lbs', 'lb count']), P('advertisement', 'Route advertisement', 'l', ['route advertisement']),
    P('firewall', 'Gateway firewall', vals=['Enabled', 'Disabled'], alias=['gateway firewall'])],
    ['name', 't0', 'ha mode', 'active edge', 'standby edge', 'edge cluster', 'segments', 'load balancers'], 'NSX Tier-1 gateways', page='pgw')
E('lb', 'Virtual server', ['lbs', 'virtual server', 'virtual servers', 'lb virtual server', 'lb virtual servers', 'vip', 'vips', 'vs'], [
    P('name', 'Name'), P('ip', 'VIP', 'ip', ['vip', 'ip address']), P('port', 'Port', 'l', ['ports']), P('type', 'Type', vals=['L4 TCP', 'L4 UDP', 'L7 HTTP'], alias=['protocol']),
    P('state', 'State', vals=ONOFF, alias=['enabled']), P('pool', 'Pool'), P('members', 'Pool members', 'n', ['member count']), P('lb service', 'LB service', alias=['service', 'load balancer']),
    P('gateway', 'Gateway', alias=['t1', 'tier-1']), P('active edge', 'Active Edge', 'l', ['edge', 'active']), P('profile', 'Application profile', alias=['application profile']), P('access log', 'Access log', vals=YESNO), P('nsx', 'NSX Manager', alias=['nsx manager'], desc='NSX Manager that holds this object (several NSX instances)')],
    ['name', 'ip', 'port', 'type', 'state', 'pool', 'members', 'gateway', 'active edge'], 'NSX load balancer virtual servers', page='pvs')
E('pool', 'Pool', ['pools', 'lb pool', 'lb pools', 'server pool', 'server pools'], [
    P('name', 'Name'), P('members', 'Members', 'n', ['member count']), P('member ip', 'Member addresses', 'ipl', ['member ips', 'ip', 'members ip']), P('algorithm', 'Algorithm'),
    P('virtual servers', 'Virtual servers', 'l', ['virtual server', 'vs', 'lb']), P('monitor', 'Health monitor', 'l', ['monitors', 'health monitor']), P('min active', 'Minimum active', 'n'), P('snat', 'SNAT'), P('nsx', 'NSX Manager', alias=['nsx manager'], desc='NSX Manager that holds this object (several NSX instances)')],
    ['name', 'members', 'member ip', 'algorithm', 'virtual servers', 'monitor'], 'NSX load balancer server pools', page='ppool')
E('pool member', 'Pool member', ['pool members', 'member', 'members', 'lb member', 'lb members'], [
    P('name', 'Name'), P('ip', 'IP address', 'ip', ['ip address']), P('port', 'Port'), P('pool', 'Pool'), P('admin state', 'Admin state', vals=['ENABLED', 'DISABLED', 'GRACEFUL_DISABLED'], alias=['state']),
    P('weight', 'Weight', 'n'), P('backup', 'Backup member', vals=YESNO), P('vm', 'VM', desc='VM that uses the member address'), P('virtual servers', 'Virtual servers', 'l', ['virtual server', 'vs']), P('nsx', 'NSX Manager', alias=['nsx manager'], desc='NSX Manager that holds this object (several NSX instances)')],
    ['name', 'ip', 'port', 'pool', 'admin state', 'weight', 'vm', 'virtual servers'], 'Members of NSX load balancer pools', page='ppool')
E('nat rule', 'NAT rule', ['nat rules', 'nat'], [
    P('name', 'Name'), P('action', 'Action', vals=['SNAT', 'DNAT', 'REFLEXIVE', 'NO_SNAT', 'NO_DNAT']), P('source', 'Source', alias=['source network', 'src']), P('destination', 'Destination', alias=['destination network', 'dst']),
    P('translated', 'Translated', alias=['translated network', 'translated ip']), P('translated port', 'Translated port', alias=['translated ports']), P('service', 'Service'), P('gateway', 'Gateway'),
    P('state', 'State', vals=ONOFF, alias=['enabled']), P('logging', 'Logging', vals=YESNO), P('priority', 'Priority', 'n', ['sequence']), P('firewall match', 'Firewall match'), P('nsx', 'NSX Manager', alias=['nsx manager'], desc='NSX Manager that holds this object (several NSX instances)')],
    ['name', 'action', 'source', 'destination', 'translated', 'translated port', 'gateway', 'state'], 'NSX NAT rules', page='pnat')
RULEP = [P('name', 'Name'), P('rule id', 'Rule ID', 'n', ['id']), P('policy', 'Policy', alias=['section', 'security policy', 'gateway policy']), P('category', 'Category'),
         P('action', 'Action', vals=['ALLOW', 'DROP', 'REJECT', 'JUMP_TO_APPLICATION']), P('source', 'Source', 'l', ['source groups', 'src', 'sources']), P('destination', 'Destination', 'l', ['destination groups', 'dst', 'destinations']),
         P('services', 'Services', 'l', ['service']), P('scope', 'Applied to', 'l', ['applied to']), P('direction', 'Direction', vals=['IN_OUT', 'IN', 'OUT']), P('protocol', 'IP protocol', vals=['IPV4_IPV6', 'IPV4', 'IPV6'], alias=['ip protocol']),
         P('state', 'State', vals=ONOFF, alias=['enabled']), P('logging', 'Logging', vals=YESNO, alias=['logged']), P('sequence', 'Sequence', 'n', ['sequence number']), P('project', 'Project'),
         P('hits', 'Hits', 'n', ['hit count'], 'Hit count from NSX rule statistics', lazy='stats'), P('sessions', 'Sessions', 'n', ['session count'], 'Session count from NSX rule statistics', lazy='stats'),
         P('packets', 'Packets', 'n', ['packet count'], lazy='stats'), P('bytes', 'Bytes', 'n', ['byte count'], lazy='stats')]
E('dfw rule', 'DFW rule', ['dfw rules', 'firewall rule', 'firewall rules', 'distributed firewall rule', 'distributed firewall rules', 'rule', 'rules'], RULEP,
  ['rule id', 'name', 'policy', 'category', 'source', 'destination', 'services', 'action', 'scope', 'state'], 'Distributed firewall rules (NSX Policy, read with GET)', src='nsx')
E('gfw rule', 'Gateway firewall rule', ['gfw rules', 'gateway rule', 'gateway rules', 'gateway firewall rule', 'gateway firewall rules'], RULEP,
  ['rule id', 'name', 'policy', 'source', 'destination', 'services', 'action', 'scope', 'state'], 'Gateway firewall rules (NSX Policy, read with GET)', src='nsx')
E('group', 'Group', ['groups', 'security group', 'security groups', 'nsgroup', 'nsgroups'], [
    P('name', 'Name'), P('criteria', 'Membership criteria', alias=['membership', 'expression']), P('members', 'Member VMs', 'n', ['member count', 'vm count'], 'Number of member VMs (NSX, read per group)', lazy='members'),
    P('vm', 'VMs', 'l', ['vms', 'member vms', 'member vm'], 'Member VMs (NSX, read per group)', lazy='members'), P('ip', 'IP addresses', 'ipl', ['ips', 'member ip', 'ip address'], 'Effective IP addresses (NSX, read per group)', lazy='ips'),
    P('rules', 'Used by rules', 'n', ['used by', 'rule count'], 'Number of DFW and gateway rules that use the group'), P('tags', 'Tags', 'l', ['tag']), P('system', 'System owned', vals=YESNO, alias=['system owned']),
    P('project', 'Project'), P('description', 'Description'), P('id', 'ID')],
    ['name', 'criteria', 'members', 'vm', 'ip', 'rules', 'system'], 'NSX groups (security groups)', src='nsx')
E('session', 'Session', ['sessions', 'connection', 'connections', 'flow', 'flows', 'firewall session', 'firewall sessions'], [
    P('ip', 'IP address', 'ip', ['address'], 'Required: the address to search (source or destination)'), P('src ip', 'Source IP', 'ip', ['source ip', 'source']), P('src port', 'Source port', 'n', ['source port']),
    P('dst ip', 'Destination IP', 'ip', ['destination ip', 'destination']), P('dst port', 'Destination port', 'n', ['destination port']), P('port', 'Port', 'n', [], 'Source or destination port'),
    P('protocol', 'Protocol', vals=['TCP', 'UDP', 'ICMP'], alias=['proto']), P('direction', 'Direction', vals=['in', 'out']), P('state', 'State'), P('rule id', 'Rule ID', alias=['rule']), P('rule name', 'Rule name'),
    P('firewall', 'Firewall', vals=['DFW', 'GFW'], alias=['where', 'layer']), P('at', 'Read at', alias=['point', 'device']), P('src vm', 'Source VM', alias=['source vm']), P('dst vm', 'Destination VM', alias=['destination vm']),
    P('nat', 'NAT'), P('rtt', 'RTT', 'n', ['rtt us']), P('retrans', 'Retransmits')],
    ['firewall', 'at', 'protocol', 'src ip', 'src port', 'dst ip', 'dst port', 'direction', 'state', 'rule id', 'rule name'],
    'Current DFW and gateway firewall connections, read live with Find Connections (needs ip = <address>)', src='live')
E('alarm', 'Alarm', ['alarms', 'alert', 'alerts'], [
    P('time', 'Time', 't'), P('severity', 'Severity', vals=['Critical', 'Warning', 'Info']), P('status', 'Status', vals=['Open', 'Resolved']), P('source', 'Source', alias=['src', 'from']),
    P('object', 'Object', alias=['entity', 'node']), P('message', 'Message', alias=['msg', 'text', 'summary'])],
    ['time', 'severity', 'status', 'source', 'object', 'message'], 'NSX and vCenter alarms (Changes & Alarms) and Lynceus alert events', src='live', time_='time', page='chg')
E('change', 'Change', ['changes', 'event', 'events'], [
    P('time', 'Time', 't'), P('source', 'Source', alias=['src', 'from']), P('kind', 'Kind', vals=['Change', 'Event', 'Action'], alias=['type']), P('object', 'Object', alias=['entity']),
    P('message', 'Message', alias=['msg', 'text']), P('user', 'User', alias=['who', 'by']), P('severity', 'Severity', vals=['Critical', 'Warning', 'Info'])],
    ['time', 'source', 'kind', 'object', 'message', 'user'], 'Configuration changes and events (Changes & Alarms)', src='live', time_='time', page='chg')
E('recording', 'Recording', ['recordings', 'record', 'records', 'result', 'results'], [
    P('time', 'Start', 't', ['start']), P('end', 'End', 't'), P('name', 'Name', alias=['note']), P('object', 'Object'), P('kind', 'Kind'), P('duration', 'Duration s', 'n', ['seconds']),
    P('samples', 'Samples', 'n'), P('size', 'Size bytes', 'n', ['bytes']), P('user', 'User', alias=['who', 'by']), P('expires', 'Expires', 't')],
    ['time', 'name', 'object', 'kind', 'duration', 'samples', 'size', 'user'], 'Saved recordings (Collected Data › All Results)', src='live', time_='time', page='rec')

EMAP = {}
for _k, _e in ENT.items():
    for _a in _e['alias']: EMAP.setdefault(_a.lower(), _k)
AGG = ('count', 'sum', 'avg', 'max', 'min')
STOP = {'where', 'and', 'or', 'not', 'like', 'in', 'is', 'group', 'order', 'limit', 'of', 'by', 'asc', 'desc', 'matches'}
CLAUSES = ['where', 'group by', 'order by', 'limit', 'in last']
OPS = ['=', '!=', '>', '<', '>=', '<=', 'like', 'not like', 'in (', 'not in (', 'matches', 'is set', 'is not set']
UNITS = {'minute': 60, 'minutes': 60, 'min': 60, 'mins': 60, 'm': 60, 'hour': 3600, 'hours': 3600, 'h': 3600, 'hr': 3600, 'hrs': 3600, 'day': 86400, 'days': 86400, 'd': 86400, 'week': 604800, 'weeks': 604800}

# ── tokenizer ───────────────────────────────────────────────────────────────────────────────────────
TOK = re.compile(r"""\s*(?:(?P<s>'(?:[^']|'')*'|"(?:[^"]|"")*")|(?P<o>>=|<=|!=|<>|==|=|>|<)|(?P<p>[(),])|(?P<w>[^\s(),=!<>'"]+)|(?P<bad>\S))""")


class Tok:
    __slots__ = ('k', 'text', 'pos', 'end', 'low', 'v')

    def __init__(self, k, text, pos, end):
        self.k, self.text, self.pos, self.end, self.low = k, text, pos, end, text.lower()
        self.v = text[1:-1].replace(text[0] * 2, text[0]) if k == 's' else text


def tokenize(s, partial=False):
    out, i = [], 0
    while i < len(s):
        m = TOK.match(s, i)
        if not m or m.end() == i: break
        k = m.lastgroup
        if k is None: break
        st = m.start(k)
        if k == 'bad':
            if s[st] in '\'"':
                if partial: out.append(Tok('pq', s[st:], st, len(s))); return out      # 닫지 않은 따옴표: 입력 중인 값
                raise QueryError('This quote is not closed', st, 1)
            raise QueryError("Unexpected character '%s'" % s[st], st, 1)
        out.append(Tok(k, m.group(k), st, m.end(k))); i = m.end()
    return out


def qv(v):
    """값을 쿼리에 넣을 모양: 단순한 값은 그대로, 나머지는 작은따옴표"""
    s = str(v)
    return s if re.fullmatch(r"[\w.:/*@-]+", s) and s.lower() not in STOP else "'" + s.replace("'", "''") + "'"


# ── parser ──────────────────────────────────────────────────────────────────────────────────────────
class Q:
    def __init__(self):
        self.ent, self.sel, self.where, self.group, self.order, self.limit, self.last = None, [], None, [], [], None, None
        self.wspan = None; self.text = ''; self.epos = 0


class Parser:
    def __init__(self, text, complete=False):
        self.s, self.C = text, complete
        self.t = tokenize(text, complete); self.partial = None
        if complete and self.t and (self.t[-1].k == 'pq' or self.t[-1].k == 'w' and not text[-1:].isspace()): self.partial = self.t.pop()
        self.t = [x for x in self.t if x.k != 'pq']
        self.i, self.n, self.tail, self.depth = 0, len(self.t), [], 0
        self.cur = self.partial.pos if self.partial else len(text)

    # 기본 동작
    def end(self): return self.i >= self.n
    def peek(self, k=0): return self.t[self.i + k] if self.i + k < self.n else None
    def kw(self, w, k=0):
        x = self.peek(k); return bool(x and x.k == 'w' and x.low == w)
    def take(self): x = self.t[self.i]; self.i += 1; return x
    def need(self, items):
        raise Need([(a, b, self.cur) for a, b in items] + self.tail)
    def err(self, msg, x=None):
        if x is None: raise QueryError(msg, len(self.s), 0)
        raise QueryError(msg, x.pos, x.end - x.pos)
    def want(self, what, items):
        """여기서 끝났으면: 완성 모드는 제안, 아니면 오류"""
        if self.end():
            if self.C: self.need(items)
            self.err('The query is incomplete: %s is expected here' % what)

    def phrase(self, amap, what, ent=None):
        """여러 단어 이름(엔터티 · 속성)을 가장 긴 것부터 맞춘다"""
        toks, j = [], self.i
        while j < self.n and len(toks) < 5 and self.t[j].k == 'w' and not (toks and self.t[j].low in STOP): toks.append(self.t[j]); j += 1
        for k in range(len(toks), 0, -1):
            ph = ' '.join(t.low for t in toks[:k])
            if ph in amap:
                self.i += k; self.tail = []
                if self.C and self.i == self.n: self.tail = [(what, ent, toks[0].pos)]      # 'pool' 다음에 'pool member'가 될 수도 있다
                return amap[ph], toks[0], toks[k - 1].end
        if self.C and toks and j == self.n:
            raise Need([(what, ent, toks[0].pos)])
        if not toks:
            self.want(('an ' if what[0] in 'aeiou' else 'a ') + what, [(what, ent)])
            self.err('Expected a %s here' % what, self.peek())
        if what == 'entity':
            self.err("Unknown entity '%s'. Use one of: %s" % (toks[0].text, ', '.join(ENT)), toks[0])
        self.err("Unknown property '%s' for %s. Properties: %s" % (toks[0].text, ent, ', '.join(ENT[ent]['props'])), toks[0])

    def number(self, what, lo, hi, items):
        self.want(what, items); x = self.take()
        try: v = int(x.text)
        except ValueError: self.err('%s must be a whole number' % what.capitalize(), x)
        if not lo <= v <= hi: self.err('%s must be between %d and %d' % (what.capitalize(), lo, hi), x)
        return v

    # 문장
    def query(self):
        q = Q(); q.text = self.s
        if self.end():
            if self.C: self.need([('entity', None), ('agg', None), ('template', None)])
            self.err('Type an entity, for example vm, or a query such as vm where ip = 10.1.1.5')
        if self.kw('top'):
            self.take(); q.limit = self.number('the number after top', 1, MAX_ROWS, [('num', 'top')])
        of = None
        for j in range(self.i, self.n):
            x = self.t[j]
            if x.k == 'w' and x.low in ('where', 'group', 'order', 'limit'): break
            if x.k == 'w' and x.low == 'of': of = j; break
        if of is not None:
            s0 = self.i; self.i = of + 1; q.ent, x, q.epos = self.phrase(EMAP, 'entity'); e1 = self.i
            self.i, keep = s0, self.n; self.n = of; q.sel = self.select(q.ent); self.n = keep; self.i = e1
        else:
            x = self.peek()
            nx = self.peek(1)
            if x.k == 'w' and x.low in AGG and (nx and nx.text == '(' or x.low == 'count'):
                if self.C and self.n <= self.i + 4: raise Need([('template', None, x.pos)])
                self.err("Add 'of <entity>' after %s, for example: %s" % (x.text, 'count of vm' if x.low == 'count' else '%s(memory) of vm' % x.low), x)
            if self.C and not (x.low in EMAP or any(a.startswith(x.low) for a in EMAP)): raise Need([('entity', None, x.pos), ('template', None, x.pos)])
            q.ent, x, q.epos = self.phrase(EMAP, 'entity')
        self.clauses(q); return q

    def select(self, ent):
        out = []
        while True:
            if self.end(): self.err('Expected a property or an aggregate before of', self.t[self.n] if self.n < len(self.t) else None)
            x = self.peek()
            if x.k == 'w' and x.low in AGG and self.peek(1) and self.peek(1).text == '(':
                self.take(); self.take()
                if self.peek() and self.peek().text == '*': self.take(); p = None
                else:
                    p, px, _ = self.phrase(ENT[ent]['amap'], 'property', ent)
                    if x.low in ('sum', 'avg') and ENT[ent]['props'][p]['t'] != 'n': self.err('%s needs a number property; %s is not a number' % (x.low, p), px)
                if not (self.peek() and self.peek().text == ')'): self.err("Expected ')'", self.peek())
                self.take(); out.append(('agg', x.low, p))
            elif x.k == 'w' and x.low == 'count': self.take(); out.append(('agg', 'count', None))
            else:
                p, px, _ = self.phrase(ENT[ent]['amap'], 'property', ent); out.append(('prop', None, p))
            if self.end(): return out
            if self.peek().text != ',': self.err("Expected ',' or of", self.peek())
            self.take()

    def clauses(self, q):
        used = set()
        while True:
            left = [c for c in CLAUSES if c not in used]
            if self.end():
                if self.C: self.need([('kw', left)])
                break
            x = self.peek(); w = x.low if x.k == 'w' else ''
            if w == 'where' and 'where' not in used:
                self.take(); used.add('where'); s0 = self.peek().pos if self.peek() else len(self.s)
                q.where = self.orx(q, used); q.wspan = (s0, self.t[self.i - 1].end)
            elif w == 'group' and 'group by' not in used:
                self.take(); used.add('group by'); self.by()
                while True:
                    p, px, _ = self.phrase(ENT[q.ent]['amap'], 'property', q.ent); q.group.append(p)
                    if len(q.group) > 2: self.err('group by supports up to 2 properties', px)
                    if self.peek() and self.peek().text == ',': self.take(); continue
                    break
            elif w == 'order' and 'order by' not in used:
                self.take(); used.add('order by'); self.by()
                while True:
                    it = self.oitem(q); d = 1
                    if self.kw('desc'): self.take(); d = -1
                    elif self.kw('asc'): self.take()
                    elif self.end() and self.C: self.need([('kw', ['desc', 'asc'] + [c for c in CLAUSES if c not in used])])
                    q.order.append((it, d))
                    if self.peek() and self.peek().text == ',' and len(q.order) < 3: self.take(); continue
                    break
            elif w == 'limit' and 'limit' not in used:
                self.take(); used.add('limit'); q.limit = self.number('the row limit', 1, MAX_ROWS, [('num', 'limit')])
            elif w == 'in' and 'in last' not in used:
                self.take(); used.add('in last')
                self.want('last', [('kw', ['last'])])
                if not self.kw('last'): self.err("Expected 'last' after in, for example: in last 2 hours", self.peek())
                self.take(); n = self.number('the time amount', 1, 100000, [('num', 'last')])
                self.want('a time unit', [('unit', None)]); u = self.take()
                if u.low not in UNITS: self.err('Unknown time unit %s. Use minutes, hours or days' % u.text, u)
                q.last = n * UNITS[u.low]; q.lastx = u
            else:
                hint = ', '.join(left)
                if w in ('where', 'group', 'order', 'limit', 'in'): self.err('%s is used twice' % x.text, x)
                if w == 'and' or w == 'or': self.err('%s needs a where clause before it' % x.text, x)
                self.err('Expected %s here' % hint, x)

    def by(self):
        self.want('by', [('kw', ['by'])])
        if not self.kw('by'): self.err("Expected 'by'", self.peek())
        self.take()

    def oitem(self, q):
        x = self.peek()
        if x and x.k == 'w' and x.low in AGG and self.peek(1) and self.peek(1).text == '(':
            self.take(); self.take(); p, px, _ = self.phrase(ENT[q.ent]['amap'], 'property', q.ent)
            if not (self.peek() and self.peek().text == ')'): self.err("Expected ')'", self.peek())
            self.take(); return ('agg', x.low, p)
        if x and x.k == 'w' and x.low == 'count':
            self.take(); return ('agg', 'count', None)
        if self.end() and self.C: self.need([('property', q.ent), ('kw', ['count'])])
        p, px, _ = self.phrase(ENT[q.ent]['amap'], 'property', q.ent); return ('prop', None, p)

    def after_cond(self, used):
        if self.end() and self.C: self.need([('kw', ['and', 'or'] + ([')'] if self.depth else [c for c in CLAUSES if c not in used and c != 'where']))])

    def orx(self, q, used):
        a = self.andx(q, used)
        while self.kw('or'): self.take(); a = ('or', a, self.andx(q, used))
        return a

    def andx(self, q, used):
        a = self.notx(q, used)
        while self.kw('and'): self.take(); a = ('and', a, self.notx(q, used))
        return a

    def notx(self, q, used):
        if self.end():
            self.want('a condition', [('property', q.ent), ('kw', ['not', '('])])
        if self.kw('not'): self.take(); return ('not', self.notx(q, used))
        x = self.peek()
        if x.text == '(':
            self.take(); self.depth += 1; e = self.orx(q, used)
            self.want("')'", [('kw', [')', 'and', 'or'])])
            if self.peek().text != ')': self.err("Expected ')' or and/or", self.peek())
            self.take(); self.depth -= 1; self.after_cond(used); return e
        return self.cond(q, used)

    def cond(self, q, used):
        ent = ENT[q.ent]; p, px, _ = self.phrase(ent['amap'], 'property', q.ent); pt = ent['props'][p]['t']
        self.want('an operator after %s' % p, [('op', (q.ent, p))])
        x = self.take(); op = None
        if x.k == 'o': op = {'==': '=', '<>': '!='}.get(x.text, x.text)
        elif x.low in ('like', 'in', 'matches'): op = x.low
        elif x.low == 'not':
            self.want('like, in or matches', [('kw', ['like', 'in (', 'matches'])]); y = self.take()
            if y.low not in ('like', 'in', 'matches'): self.err('Expected like, in or matches after not', y)
            op = 'not ' + y.low
        elif x.low == 'is':
            self.want('set or not set', [('kw', ['set', 'not set'])]); y = self.take()
            if y.low == 'not':
                self.want('set', [('kw', ['set'])]); y = self.take(); op = 'is not set'
            else: op = 'is set'
            if y.low != 'set': self.err("Expected 'set'", y)
            self.after_cond(used); return ('c', p, op, None, px.pos, x.end - px.pos)
        if not op: self.err('Expected an operator (=, !=, >, <, >=, <=, like, in, matches, is set) after %s' % p, x)
        if op in ('>', '<', '>=', '<=') and pt in ('ip', 'ipl', 'l'): self.err('%s cannot be compared with %s. Use = or like' % (p, op), x)
        if op in ('in', 'not in'):
            self.want("'('", [('kw', ['('])])
            if self.peek().text != '(': self.err("Expected '(' after %s, for example: in ('a', 'b')" % op, self.peek())
            self.take(); vals = []
            while True:
                self.want('a value', [('value', (q.ent, p, op))]); y = self.take()
                if y.k not in ('w', 's'): self.err('Expected a value', y)
                vals.append(self.val(p, pt, y))
                self.want("',' or ')'", [('kw', [',', ')'])]); z = self.take()
                if z.text == ')': break
                if z.text != ',': self.err("Expected ',' or ')'", z)
            self.after_cond(used); return ('c', p, op, vals, px.pos, z.end - px.pos)
        self.want('a value after %s' % op, [('value', (q.ent, p, op))])
        y = self.peek()
        if y.k == 's': self.take(); v = y.v; last = y
        elif y.k == 'w':
            ws = []
            while self.peek() and self.peek().k == 'w' and self.peek().low not in STOP:
                ws.append(self.take())
            if not ws: self.err('Expected a value after %s' % op, y)
            v = ' '.join(w.text for w in ws); last = ws[-1]
            if self.C and self.end(): raise Need([('value', (q.ent, p, op), ws[0].pos)] + [(k, v, self.cur) for k, v in [('kw', ['and', 'or'] + ([')'] if self.depth else [c for c in CLAUSES if c not in used and c != 'where']))]])
        else: self.err('Expected a value after %s' % op, y)
        v = self.val(p, pt, y, v, op)
        self.after_cond(used); return ('c', p, op, v, px.pos, last.end - px.pos)

    def val(self, p, pt, tok, v=None, op='='):
        v = tok.v if v is None else v
        if op in ('matches', 'not matches'):
            try: re.compile(v)
            except re.error as e: self.err('The pattern is not a valid regular expression: %s' % e, tok)
        if op in ('like', 'not like', 'matches', 'not matches'): return v
        if pt == 'n':
            try: return float(v)
            except ValueError: self.err('%s is a number; %s is not a number' % (p, v), tok)
        if pt == 't': return ptime(v, lambda m: self.err(m, tok))
        return v


def ptime(v, fail):
    try: return float(v)
    except ValueError: pass
    for f in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%dT%H:%M', '%Y-%m-%d'):
        try: return time.mktime(time.strptime(v, f))
        except ValueError: pass
    try: h, m = time.strptime(v, '%H:%M')[3:5]; d = time.localtime(); return time.mktime((d.tm_year, d.tm_mon, d.tm_mday, h, m, 0, 0, 0, -1))
    except ValueError: pass
    fail('Use a time such as 2026-12-05 14:30 or 14:30'); return 0


def parse(text):
    text = str(text or '')
    if len(text) > QMAX: raise QueryError('The query is longer than %d characters' % QMAX, QMAX)
    if not text.strip(): raise QueryError('Type an entity, for example vm, or a query such as vm where ip = 10.1.1.5')
    q = Parser(text).query(); check(q); return q


def check(q):
    """문법 뒤 의미 검사: 위치를 붙인 오류"""
    e = ENT[q.ent]
    if q.last is not None:
        if not e['time']: raise QueryError("'in last' applies to changes, alarms and recordings; %s has no time" % q.ent, q.lastx.pos, q.lastx.end - q.lastx.pos)
        if q.ent in ('change', 'alarm') and q.last > 7 * 86400: raise QueryError('Changes and alarms can be read for up to 7 days', q.lastx.pos, q.lastx.end - q.lastx.pos)
    aggs = [s for s in q.sel if s[0] == 'agg']
    if q.group:
        bad = [s for s in q.sel if s[0] == 'prop' and s[2] not in q.group]
        if bad: raise QueryError('With group by, put aggregates (count, sum, avg, max, min) or the grouped properties before of: %s is neither' % bad[0][2], 0, len(q.text.split(' of ')[0]))
    elif aggs and any(s[0] == 'prop' for s in q.sel): raise QueryError('Mix properties and aggregates only with group by', 0, len(q.text.split(' of ')[0]))
    for it, d in q.order:
        if it[0] == 'prop' and q.group and it[2] not in q.group: raise QueryError('With group by, order by a grouped property, count or an aggregate', 0)
    if q.ent == 'session' and not ses_args(q)[0]:
        raise QueryError('Sessions are read live from the firewalls, so the query needs the address: sessions where ip = 10.1.1.5 (src ip or dst ip also work)', 0, q.epos)


def ses_args(q):
    """sessions 의 실시간 검색 인자: 최상위 and 안의 ip = · port = 조건"""
    ip, port = None, None
    def walk(x):
        nonlocal ip, port
        if not x: return
        if x[0] == 'and': walk(x[1]); walk(x[2])
        elif x[0] == 'c' and x[2] == '=':
            if x[1] in ('ip', 'src ip', 'dst ip') and not ip:
                try: ipaddress.ip_address(str(x[3])); ip = str(x[3])
                except ValueError: pass
            if x[1] in ('port', 'dst port', 'src port') and not port: port = str(int(x[3]))
    walk(q.where); return ip, port


# ── evaluation ──────────────────────────────────────────────────────────────────────────────────────
def _num(v):
    try: return float(v)
    except (TypeError, ValueError): return None


def _like(pat):
    if '*' in pat or '?' in pat: r = re.compile(fnmatch.translate(pat.lower()), re.S); return lambda s: bool(r.match(s.lower()))
    p = pat.lower(); return lambda s: p in s.lower()


def _eq(v, x, t):
    if v is None or v == '': return False
    if t in ('ip', 'ipl') and isinstance(x, str) and '/' in x:
        try: return ipaddress.ip_address(str(v).split('/')[0]) in ipaddress.ip_network(x, False)
        except ValueError: return False
    if t in ('ip', 'ipl') and isinstance(x, str) and ('*' in x): return _like(x)(str(v))
    a, b = _num(v), _num(x)
    if t in ('n', 't') and a is not None and b is not None: return a == b
    s = str(v)
    if t in ('ip', 'ipl'): s = s.split('/')[0]
    return s.lower() == str(x).lower()


def _cmp(v, op, x, t):
    a, b = _num(v), _num(x)
    if a is None or b is None:
        if t == 'n' or v is None or v == '': return False
        a, b = str(v).lower(), str(x).lower()
    return {'>': a > b, '<': a < b, '>=': a >= b, '<=': a <= b}[op]


def compile_where(x, ent):
    if x is None: return lambda r: True
    if x[0] == 'and': a, b = compile_where(x[1], ent), compile_where(x[2], ent); return lambda r: a(r) and b(r)
    if x[0] == 'or': a, b = compile_where(x[1], ent), compile_where(x[2], ent); return lambda r: a(r) or b(r)
    if x[0] == 'not': a = compile_where(x[1], ent); return lambda r: not a(r)
    _, p, op, val, _, _ = x; t = ENT[ent]['props'][p]['t']
    many = lambda r: (lambda v: v if isinstance(v, list) else [v])(r.get(p))
    if op == 'is set': return lambda r: any(z not in (None, '') for z in many(r))
    if op == 'is not set': return lambda r: not any(z not in (None, '') for z in many(r))
    if op in ('like', 'not like'):
        f = _like(str(val)); g = lambda r: any(z not in (None, '') and f(str(z)) for z in many(r))
        return g if op == 'like' else (lambda r: not g(r))
    if op in ('matches', 'not matches'):
        rx = re.compile(str(val), re.I); g = lambda r: any(z not in (None, '') and rx.search(str(z)) for z in many(r))
        return g if op == 'matches' else (lambda r: not g(r))
    if op in ('in', 'not in'):
        g = lambda r: any(_eq(z, v, t) for z in many(r) for v in val)
        return g if op == 'in' else (lambda r: not g(r))
    if op == '=': return lambda r: any(_eq(z, val, t) for z in many(r))
    if op == '!=': return lambda r: not any(_eq(z, val, t) for z in many(r))
    return lambda r: any(_cmp(z, op, val, t) for z in many(r))


def props_used(q):
    s = set(q.group) | {x[2] for x in q.sel if x[2]} | {it[2] for it, _ in q.order if it[2]}
    def w(x):
        if not x: return
        if x[0] in ('and', 'or'): w(x[1]); w(x[2])
        elif x[0] == 'not': w(x[1])
        else: s.add(x[1])
    w(q.where); return s


def agg_label(a, p, ent):
    return 'Count' if a == 'count' and not p else '%s(%s)' % (a, ENT[ent]['props'][p]['label'] if p else '*')


def aggregate(a, p, rows):
    if a == 'count': return len(rows) if not p else sum(1 for r in rows if r.get(p) not in (None, '', []))
    vals = []
    for r in rows:
        v = r.get(p)
        for z in (v if isinstance(v, list) else [v]):
            n = _num(z)
            if n is not None: vals.append(n)
    if not vals: return None
    if a == 'sum': return round(sum(vals), 3)
    if a == 'avg': return round(sum(vals) / len(vals), 3)
    return max(vals) if a == 'max' else min(vals)


def bucket(rows, p):
    ts = [r.get(p) for r in rows if isinstance(r.get(p), (int, float))]
    if not ts: return 3600
    sp = max(ts) - min(ts)
    return 300 if sp <= 3 * 3600 else 3600 if sp <= 3 * 86400 else 86400


def sortkey(v):
    if isinstance(v, list): v = v[0] if v else None
    n = _num(v)
    return (0, n, '') if n is not None else (1, 0, str(v).lower()) if v not in (None, '') else (2, 0, '')


def evaluate(q, rows, deadline=None):
    """rows → {'cols', 'rows', 'links', 'total', 'grouped', 'chart'}"""
    ent = ENT[q.ent]; deadline = deadline or time.time() + EVAL_SEC; f = compile_where(q.where, q.ent); out = []
    for i, r in enumerate(rows):
        if not i % 500 and time.time() > deadline: raise QueryError('The query took longer than %d seconds. Add conditions to narrow it' % EVAL_SEC)
        if f(r): out.append(r)
    total = len(out); col = lambda k: {'k': k, 'l': ent['props'][k]['label'], 't': ent['props'][k]['t']}
    aggs = [x for x in q.sel if x[0] == 'agg']
    if q.group or aggs:
        A = ([('agg', 'count', None)] if q.group and ('agg', 'count', None) not in aggs else []) + aggs
        A += [it for it, _ in q.order if it[0] == 'agg' and it not in A]
        G, tb = {}, {}
        for g in q.group:
            if ent['props'][g]['t'] == 't': tb[g] = bucket(out, g)
        for i, r in enumerate(out):
            if not i % 500 and time.time() > deadline: raise QueryError('The query took longer than %d seconds. Add conditions to narrow it' % EVAL_SEC)
            keys = [[]]
            for g in q.group:
                v = r.get(g)
                if g in tb and isinstance(v, (int, float)): v = int(v // tb[g] * tb[g])
                vs = v if isinstance(v, list) and v else [v if v not in (None, [], '') else '']
                keys = [k + [z] for k in keys for z in vs]
            for k in keys: G.setdefault(tuple(k), []).append(r)
        if not q.group: G = {(): out}
        cols = [col(g) for g in q.group] + [{'k': '%s(%s)' % (a, p or '*'), 'l': agg_label(a, p, q.ent), 't': ent['props'][p]['t'] if p and a in ('max', 'min') else 'n'} for _, a, p in A]
        if q.group and tb:
            for c in cols[:len(q.group)]:
                if c['k'] in tb: c['l'] += ' (per %s)' % {300: '5 minutes', 3600: 'hour', 86400: 'day'}[tb[c['k']]]
        res = []
        for k, rs in G.items():
            res.append(list(k) + [aggregate(a, p, rs) for _, a, p in A])
        order = q.order or ([(('agg', 'count', None), -1)] if q.group and not tb else [(('prop', None, q.group[0]), 1)] if q.group else [])
        for it, d in reversed(order):
            idx_ = q.group.index(it[2]) if it[0] == 'prop' else len(q.group) + A.index(it)
            res = sorted([z for z in res if z[idx_] not in (None, '')], key=lambda z: sortkey(z[idx_]), reverse=d < 0) + [z for z in res if z[idx_] in (None, '')]
        if q.limit: res = res[:q.limit]
        res = res[:MAX_ROWS]
        base = q.text[q.wspan[0]:q.wspan[1]] if q.wspan else ''
        links = []
        for z in res:
            if not q.group: links.append(None); continue
            cs = []
            for g, v in zip(q.group, z):
                if g in tb: cs.append('%s >= %d and %s < %d' % (g, v, g, v + tb[g])) if v != '' else cs.append('%s is not set' % g)
                else: cs.append('%s = %s' % (g, qv(v)) if v != '' else '%s is not set' % g)
            tail = (' in last %d minutes' % (q.last // 60)) if q.last else ''
            links.append({'query': '%s where %s%s%s' % (q.ent, ' and '.join(cs), ' and (%s)' % base if base else '', tail)})
        chart = None
        if q.group and res:
            vi = len(q.group) + next((i for i, x in enumerate(A) if x[1] != 'count'), 0) if aggs else len(q.group)
            if q.group[0] in tb:
                ser = {}
                for z in res:
                    nm = str(z[1]) if len(q.group) > 1 else cols[vi]['l']
                    ser.setdefault(nm, []).append([z[0] * 1000, z[vi]])
                top = sorted(ser, key=lambda s: -sum(v or 0 for _, v in ser[s]))[:8]
                chart = {'kind': 'time', 'label': cols[vi]['l'], 'step': tb[q.group[0]], 'series': [{'name': n, 'data': sorted(ser[n])} for n in top]}
            elif len(q.group) == 1 and len(res) >= 2:
                items = sorted([[str(z[0]) if z[0] != '' else '(not set)', z[vi] or 0, links[i]] for i, z in enumerate(res)], key=lambda x: -x[1])[:20]
                chart = {'kind': 'bar', 'label': cols[vi]['l'], 'by': cols[0]['l'], 'items': items}
        return {'cols': cols, 'rows': res, 'links': links, 'total': total, 'groups': len(G), 'grouped': True, 'chart': chart}
    keys = [x[2] for x in q.sel] if q.sel else list(ent['cols'])
    if not q.sel:
        keys += sorted(props_used(q) - set(keys) - ({'ip', 'port'} if q.ent == 'session' else set()), key=lambda k: list(ent['props']).index(k))      # 조건에 쓴 속성도 열로 보인다(세션의 검색 주소는 빼고)
    order = q.order or [((('prop', None, ent['order'][0])), ent['order'][1])]
    for it, d in reversed(order):      # 값 없는 행은 오름차순 · 내림차순 모두 맨 뒤
        k = it[2]; has = [r for r in out if r.get(k) not in (None, '', [])]
        out = sorted(has, key=lambda r: sortkey(r.get(k)), reverse=d < 0) + [r for r in out if r.get(k) in (None, '', [])]
    if q.limit: out = out[:q.limit]
    out = out[:MAX_ROWS]
    return {'cols': [col(k) for k in keys], 'rows': [[r.get(k) for k in keys] for r in out], 'links': [r.get('_link') for r in out], 'total': total, 'grouped': False, 'chart': None}


# ── inventory rows (in memory, read only) ───────────────────────────────────────────────────────────
def _last(p): return (p or '').rstrip('/').split('/')[-1]


def _walk(n):
    s = list(n)
    while s: x = s.pop(); yield x; s += x.get('children', [])


class Inventory:
    """동기화한 인벤토리(트리 + NSX 구성)에서 엔터티별 행을 만든다. 트리가 바뀔 때만 다시 만든다."""
    def __init__(self, fab):
        self.fab, self.key, self.c = fab, None, {}
        self.lk = threading.RLock(); self._st = (None, {})      # 만들기는 잠금 안에서 한 번만(동시에 들어온 요청은 기다렸다가 같은 결과를 쓴다, WED-04)

    def _cur(self, T):
        """잠금 안에서: 트리(동기화 판)가 바뀌었으면 캐시를 비운다"""
        k = (id(T), T.get('t'))
        if k != self.key: self.key, self.c = k, {}
        self._st = (self.key, self.c)
        return self.c

    def rows(self, ent):
        f = self.fab(); T = f.tree_ if f else None
        if not T: raise QueryError('The inventory is not synced yet. Run Sync Inventory first')
        k, c = self._st
        if k == (id(T), T.get('t')) and ent in c: return c[ent]
        with self.lk:
            c = self._cur(T)
            if ent not in c: c[ent] = getattr(self, 'r_' + ent.replace(' ', '_'))(f, T)
            return c[ent]

    def hay(self, ent, keys):
        """이름 · IP 찾기용 색인(트리 판마다 한 번): [(소문자 검색 글, 값 목록, 행)].
        색인은 (만든 행 목록, 색인) 으로 저장하고, 쓰기 직전 그 행이 지금 판 캐시의 행인지 비교한다(WED2-N6):
        동기화와 겹친 요청이 옛 판 행으로 만든 색인을 새 판 캐시에 남기면 다음 동기화까지 새 개체가 검색되지 않는다"""
        rows = self.rows(ent); ck = ('hay', ent, keys); k, c = self._st
        h = c.get(ck)
        if h and h[0] is rows and c.get(ent) is rows: return h[1]
        with self.lk:
            rows = self.rows(ent)      # 잠금 안에서 지금 판의 행을 다시 얻는다(잠금 밖에서 받은 행은 동기화 전 판일 수 있다)
            c = self.c; h = c.get(ck)
            if h and h[0] is rows: return h[1]
            out = []
            for r in rows:
                vals = [z for kk in keys for z in (r.get(kk) if isinstance(r.get(kk), list) else [r.get(kk)]) if z not in (None, '')]
                out.append((' '.join(str(z) for z in vals).lower(), vals, r))
            if c.get(ent) is rows: c[ck] = (rows, out)      # 판이 같을 때만 저장(옛 판 쓰기는 버린다)
            return out

    def topo(self, f):
        """인스턴스마다 (Fabric, Topo, 이름) — 여러 NSX 의 구성을 한 Topo 로 합치지 않는다(같은 Policy 경로의 이름 · Tier-0 연결이 섞이지 않게)"""
        if 'topo' not in self.c:
            import diag
            try: self.c['topo'] = diag.topo_parts(f)
            except Exception as e: raise QueryError('NSX configuration is not available: %s. Run Sync Inventory' % e)
        return self.c['topo']

    def base(self, f, T):
        with self.lk:
            c = self._cur(T)
            if 'base' not in c: c['base'] = self._base(f, T)
            return c['base']

    def _base(self, f, T):
        P = self.topo(f); vmseg, vmip, vmname = {}, {}, {}
        for _, t, _ in P:
            segp = {s['path']: s.get('display_name', '') for s in t.seg}
            for v in t.vif:
                m = t.vm.get(v.get('owner_vm_id'), {}); n = m.get('display_name')
                if not n: continue
                p = t.byport.get(v.get('lport_attachment_id'), {})
                if p.get('parent_path') in segp: vmseg.setdefault(n, set()).add(segp[p['parent_path']])
                for y in v.get('ip_address_info', []):
                    for i in y.get('ip_addresses', []):
                        if not i.startswith('fe80'): vmip.setdefault(n, []).append(i); vmname.setdefault(i, n)
        vmid = {}
        for h in T.get('hosts', []):
            for c in h.get('children', []):
                if c['kind'] == 'vm': vmid.setdefault(c['name'], c['id'])
        multi = len(P) > 1
        def cnt(L, k):
            d = {}
            for x in L:
                if x.get(k): d[x[k]] = d.get(x[k], 0) + 1
            return d
        parts = []
        for g, t, nm in P:
            px = getattr(g, 'px', '') or ''
            # SR 이름 SR-<게이트웨이> → Edge별 HA 상태(이 인스턴스의 Edge 만 — 다른 NSX 의 같은 이름 게이트웨이와 섞지 않는다)
            E_ = [e for e in T.get('edges', []) if not multi or (e.get('inst') or '') == px]
            gwha, lbha, lbhu = {}, {}, {}
            for e in E_:
                for c in e.get('children', []):
                    if c['kind'] == 'sr': gwha.setdefault(c['name'][3:] if c['name'].startswith('SR-') else c['name'], []).append((e['name'], c.get('ha', ''), c['id'], e.get('cluster', '')))
                    elif c['kind'] == 'lb':      # LB 서비스: Edge CLI 의 LB uuid = Policy LBService unique_id(NSX 4.2.3 시험 환경 녹화로 확인) → uuid 로 묶고, 없을 때만 이름(WED-07)
                        z = (e['name'], c.get('ha', ''), c['id']); lbha.setdefault(c['name'], []).append(z)
                        if c.get('lb'): lbhu.setdefault(c['lb'], []).append(z)
            # 게이트웨이 SR 은 Edge CLI 이름(SR-<표시 이름>)뿐이라 이름으로 묶는다. 같은 표시 이름이 둘 이상이면 어느 게이트웨이의 HA 인지 모른다 → 보이지 않고 안내
            nc = {}
            for x in list(t.t0) + list(t.t1): nc[x.get('display_name', '')] = nc.get(x.get('display_name', ''), 0) + 1
            lc = {}
            for x in t.lbs: lc[x.get('display_name', '')] = lc.get(x.get('display_name', ''), 0) + 1
            # 색인(사전, 동기화 판마다 한 번): 풀 → 가상 서버 이름, 연결 경로 → 세그먼트 · LB 서비스 수, Tier-0 → Tier-1 수. 예전 풀 × 가상 서버 이중 순회 대신(WED-04)
            vsp = {}
            for v in t.vs:
                if v.get('pool_path'): vsp.setdefault(v['pool_path'], []).append(v.get('display_name', ''))
            for L in vsp.values(): L.sort()
            parts.append({'t': t, 'multi': multi, 'nsx': nm if multi else (T.get('manager') or ''), 'gwha': gwha, 'lbha': lbha, 'lbhu': lbhu, 'gwdup': sorted(n for n, k in nc.items() if k > 1 and n), 'lbdup': {n for n, k in lc.items() if k > 1},
                          'vs_by_pool': vsp, 'seg_n': cnt(t.seg, 'connectivity_path'), 'lbs_n': cnt(t.lbs, 'connectivity_path'), 't1_n': cnt(t.t1, 'tier0_path')})
        return {'parts': parts, 'vmseg': vmseg, 'vmip': vmip, 'vmname': vmname, 'vmid': vmid, 'inst': {i['px']: i['name'] for i in T.get('insts', [])}}

    def r_vm(self, f, T):
        b = self.base(f, T); vc = T.get('vc') or {}; out, seen = [], set()
        for h in T.get('hosts', []):
            nics = {}
            for c in h.get('children', []):
                if c['kind'] == 'vnic': nics.setdefault(c.get('vm'), []).append(c)
            for c in h.get('children', []):
                if c['kind'] != 'vm': continue
                n = c['name']; seen.add(n); ns = nics.get(n, [])
                ips = list(dict.fromkeys(([c['ip']] if c.get('ip') else []) + b['vmip'].get(n, [])))
                out.append({'name': n, 'ip': ips, 'host': h['name'], 'cluster': h.get('cluster', ''), 'power': 'Off' if c.get('on') is False else 'On', 'cpu': c.get('vcpu'),
                            'memory': round(c['ram'] / 1024, 1) if c.get('ram') else None, 'segment': sorted(b['vmseg'].get(n, [])), 'mac': [x.get('mac') for x in ns if x.get('mac')],
                            'dfw': ('Yes' if any(x.get('filter') for x in ns) else 'No') if ns else '', 'vcenter': (vc.get(c.get('vc')) or {}).get('name', ''),
                            'nsx': b['inst'].get(h.get('inst', ''), '') if len(b['inst']) > 1 else (T.get('manager') or ''), '_link': {'obj': c['id']}})
        for B in b['parts']:
            for m in B['t'].vms:
                n = m.get('display_name')
                if n and n not in seen:
                    seen.add(n); out.append({'name': n, 'ip': b['vmip'].get(n, []), 'host': (m.get('source') or {}).get('target_display_name', ''), 'cluster': '', 'power': 'On' if m.get('power_state') == 'VM_RUNNING' else 'Off',
                                             'segment': sorted(b['vmseg'].get(n, [])), 'mac': [], 'dfw': '', 'vcenter': '', 'nsx': B['nsx'], '_link': None})
        return out

    def r_host(self, f, T):
        vc = T.get('vc') or {}; vh = {(k, h.get('mo')): h for k, v in vc.items() for h in v.get('hosts', [])}; out = []
        for h in T.get('hosts', []):
            x = vh.get((h.get('vc'), h.get('mo'))) or {}
            ips = list(dict.fromkeys([i for i in [h.get('ip')] + list(x.get('ips') or []) if i and not i.startswith('fe80')]))
            out.append({'name': h['name'], 'ip': h.get('ip', ''), 'vmk ip': ips, 'cluster': h.get('cluster', ''), 'state': h.get('down') or ('Maintenance' if h.get('mm') else 'Connected'), 'cpu': h.get('cpu'), 'memory': h.get('mem'),
                        'cores': h.get('cores'), 'ram': h.get('ram'), 'vms': sum(1 for c in h.get('children', []) if c['kind'] == 'vm'), 'version': h.get('version', ''), 'build': x.get('build', ''),
                        'maintenance': 'Yes' if h.get('mm') else 'No', 'nsx': 'Not prepared' if h.get('nonsx') else 'Prepared', 'vcenter': (vc.get(h.get('vc')) or {}).get('name', ''),
                        'read method': 'SSH' if h.get('via') == 'ssh' else (h.get('via') or ''), '_link': {'obj': h['id']}})
        return out

    def r_edge(self, f, T):
        out = []
        for e in T.get('edges', []):
            ch = e.get('children', []); srs = [c for c in ch if c['kind'] == 'sr']; nm = lambda c: c['name'][3:] if c['name'].startswith('SR-') else c['name']
            out.append({'name': e['name'], 'ip': e.get('ip', ''), 'edge cluster': e.get('cluster', ''), 'size': e.get('size', ''), 'type': e.get('etype', ''), 'version': e.get('version', ''),
                        'state': 'Not read' if e.get('cli') == 'unread' else 'Error' if e.get('error') else 'OK', 'nsx status': e.get('nsx_status', ''),
                        'srs': None if e.get('cli') == 'unread' else len(srs), 'lbs': None if e.get('cli') == 'unread' else sum(1 for c in ch if c['kind'] == 'lb'),      # MSYNC-N1: Edge CLI 를 읽지 못한 Edge는 0 이 아니라 값 없음
                        'active': sorted(nm(c) for c in srs if c.get('ha') == 'Active'), 'standby': sorted(nm(c) for c in srs if c.get('ha') == 'Standby'), '_link': {'obj': e['id']}})
        return out

    def r_segment(self, f, T):
        b = self.base(f, T); out = []
        for B in b['parts']:
            t = B['t']; ports, vms = {}, {}
            for p in t.ports:
                pp = p.get('parent_path'); ports[pp] = ports.get(pp, 0) + 1
                dn = p.get('display_name') or ''
                if '.vmx@' in dn: vms.setdefault(pp, set()).add(dn.split('.vmx@')[0])
            for s in t.seg:
                out.append({'name': s.get('display_name', ''), 'type': 'VLAN' if s.get('vlan_ids') else 'Overlay', 'subnet': [u.get('gateway_address', '') for u in s.get('subnets') or [] if u.get('gateway_address')],
                            'gateway': t.names.get(s.get('connectivity_path'), _last(s.get('connectivity_path'))) if s.get('connectivity_path') else '',
                            'vlan': ','.join(s.get('vlan_ids') or []), 'ports': ports.get(s['path'], 0), 'vms': sorted(vms.get(s['path'], [])), 'admin state': s.get('admin_state', ''),
                            'transport zone': _last(s.get('transport_zone_path')), 'replication': s.get('replication_mode', ''), 'nsx': B['nsx'], '_link': {'page': 'inv', 'inv': 'pseg', 'q': s.get('display_name', '')}})
        return out

    def gw(self, B, x, kind):
        dup = x.get('display_name', '') in B['gwdup']
        ha = [] if dup else B['gwha'].get(x.get('display_name', ''), [])
        r = {'name': x.get('display_name', ''), 'ha mode': x.get('ha_mode', ''), 'failover': x.get('failover_mode', ''), 'edge cluster': sorted({c for _, _, _, c in ha if c}),
             'active edge': sorted(e for e, h, _, _ in ha if h == 'Active'), 'standby edge': sorted(e for e, h, _, _ in ha if h == 'Standby'), 'ha state': ['Not known: another gateway has the same name'] if dup else ['%s: %s' % (e, h) for e, h, _, _ in sorted(ha)],
             'segments': B['seg_n'].get(x['path'], 0), 'nsx': B['nsx']}
        act = next((i for _, h, i, _ in ha if h == 'Active'), None) or (ha[0][2] if ha else None)
        r['_link'] = {'obj': act} if act else {'page': 'inv', 'inv': 'pgw', 'q': ('%s %s' % (r['name'], B['nsx'])) if B.get('multi') else r['name']}      # 여러 NSX: 목록 검색어에 NSX 이름을 더해 그 인스턴스의 게이트웨이만
        return r

    def r_t0(self, f, T):
        out = []
        for B in self.base(f, T)['parts']:
            for x in B['t'].t0:
                r = self.gw(B, x, 't0'); r['t1s'] = B['t1_n'].get(x['path'], 0); r['transit subnets'] = x.get('transit_subnets') or []; out.append(r)
        return out

    def r_t1(self, f, T):
        out = []
        for B in self.base(f, T)['parts']:
            t = B['t']
            for x in t.t1:
                r = self.gw(B, x, 't1'); r['t0'] = t.names.get(x.get('tier0_path'), _last(x.get('tier0_path'))) if x.get('tier0_path') else ''
                r['load balancers'] = B['lbs_n'].get(x['path'], 0); r['advertisement'] = x.get('route_advertisement_types') or []
                r['firewall'] = 'Disabled' if x.get('disable_firewall') else 'Enabled'; out.append(r)
        return out

    def r_lb(self, f, T):
        out = []
        for B in self.base(f, T)['parts']:
            t = B['t']
            for v in t.vs:
                sv = t.lbp.get(v.get('lb_service_path')) or {}; pl = t.poolp.get(v.get('pool_path')) or {}; prof = _last(v.get('application_profile_path')); pl_ = prof.lower()
                u = sv.get('unique_id'); ha = B['lbhu'][u] if u in B['lbhu'] else [] if sv.get('display_name', '') in B['lbdup'] else B['lbha'].get(sv.get('display_name', ''), [])
                act = next((i for _, h, i in ha if h == 'Active'), None)
                out.append({'name': v.get('display_name', ''), 'ip': v.get('ip_address', ''), 'port': v.get('ports') or [], 'type': 'L7 HTTP' if 'http' in pl_ else 'L4 UDP' if 'udp' in pl_ else 'L4 TCP' if 'tcp' in pl_ or 'fast' in pl_ else '',
                            'state': 'On' if v.get('enabled', True) else 'Off', 'pool': pl.get('display_name', ''), 'members': len(pl.get('members') or []), 'lb service': sv.get('display_name', ''),
                            'gateway': t.names.get(sv.get('connectivity_path'), _last(sv.get('connectivity_path'))) if sv.get('connectivity_path') else '', 'active edge': sorted(e for e, h, _ in ha if h == 'Active'),
                            'profile': prof, 'access log': 'Yes' if v.get('access_log_enabled') else 'No', 'nsx': B['nsx'], '_link': {'obj': act} if act else {'page': 'inv', 'inv': 'pvs', 'q': v.get('display_name', '')}})
        return out

    def r_lb_service(self, f, T):
        """MSYNC-N1: LB 서비스(Policy LBService) — Edge CLI 로 읽은 LB가 없어도 모든 LB 서비스가 이름으로 찾아진다. Active Edge 는 Edge 에서 읽었을 때만"""
        out = []
        for B in self.base(f, T)['parts']:
            t = B['t']; nv = {}
            for v in t.vs: nv[v.get('lb_service_path')] = nv.get(v.get('lb_service_path'), 0) + 1
            for x in t.lbs:
                u = x.get('unique_id'); nm = x.get('display_name', ''); ha = B['lbhu'][u] if u in B['lbhu'] else [] if nm in B['lbdup'] else B['lbha'].get(nm, [])
                act = next((i for _, h, i in ha if h == 'Active'), None)
                out.append({'name': nm, 'size': x.get('size', ''), 'state': 'On' if x.get('enabled', True) else 'Off', 'virtual servers': nv.get(x['path'], 0),
                            'gateway': t.names.get(x.get('connectivity_path'), _last(x.get('connectivity_path'))) if x.get('connectivity_path') else '', 'active edge': sorted(e for e, h, _ in ha if h == 'Active'),
                            'nsx': B['nsx'], '_link': {'obj': act} if act else {'page': 'inv', 'inv': 'pvs', 'q': ('%s %s' % (nm, B['nsx'])) if B.get('multi') else nm}})
        return out

    def r_pool(self, f, T):
        out = []
        for B in self.base(f, T)['parts']:
            for p in B['t'].pool:
                ms = p.get('members') or []
                out.append({'name': p.get('display_name', ''), 'members': len(ms), 'member ip': [m.get('ip_address') for m in ms if m.get('ip_address')], 'algorithm': p.get('algorithm', ''),
                            'virtual servers': list(B['vs_by_pool'].get(p['path'], [])), 'monitor': [_last(m) for m in p.get('active_monitor_paths') or []],
                            'min active': p.get('min_active_members'), 'snat': (p.get('snat_translation') or {}).get('type', ''), 'nsx': B['nsx'], '_link': {'page': 'inv', 'inv': 'ppool', 'q': p.get('display_name', '')}})
        return out

    def r_pool_member(self, f, T):
        b = self.base(f, T); out = []
        for B in b['parts']:
            for p in B['t'].pool:
                vs = B['vs_by_pool'].get(p['path'], [])
                for m in p.get('members') or []:
                    vm = b['vmname'].get(m.get('ip_address'), '')
                    out.append({'name': m.get('display_name', ''), 'ip': m.get('ip_address', ''), 'port': m.get('port', ''), 'pool': p.get('display_name', ''), 'admin state': m.get('admin_state', ''),
                                'weight': m.get('weight'), 'backup': 'Yes' if m.get('backup_member') else 'No', 'vm': vm, 'virtual servers': vs, 'nsx': B['nsx'],
                                '_link': {'obj': b['vmid'][vm]} if vm in b['vmid'] else {'page': 'inv', 'inv': 'ppool', 'q': p.get('display_name', '')}})
        return out

    def r_nat_rule(self, f, T):
        out = []
        for B in self.base(f, T)['parts']:
            t = B['t']
            for x in t.nat:
                gp = x['path'].split('/nat/')[0]
                out.append({'name': x.get('display_name', ''), 'action': x.get('action', ''), 'source': x.get('source_network') or '', 'destination': x.get('destination_network') or '',
                            'translated': x.get('translated_network') or '', 'translated port': x.get('translated_ports') or '', 'service': _last(x.get('service')), 'gateway': t.names.get(gp, _last(gp)),
                            'state': 'On' if x.get('enabled', True) else 'Off', 'logging': 'Yes' if x.get('logging') else 'No', 'priority': x.get('sequence_number'), 'firewall match': x.get('firewall_match', ''),
                            'nsx': B['nsx'], '_link': {'page': 'inv', 'inv': 'pnat', 'q': x.get('display_name', '')}})
        return out

    def values(self, ent, prop):
        """제안용 값: 많이 나온 순"""
        try: rows = self.rows(ent)
        except Exception: return []
        c = {}
        for r in rows:
            v = r.get(prop)
            for z in (v if isinstance(v, list) else [v]):
                if z not in (None, ''): c[z] = c.get(z, 0) + 1
        return [k for k, _ in sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0]).lower()))]


# ── NSX firewall rules and groups (GET only) ────────────────────────────────────────────────────────
def criteria(ex):
    out = []
    for e in ex or []:
        k = e.get('resource_type')
        if k == 'Condition': out.append('%s %s %s %s' % (e.get('member_type', ''), e.get('key', ''), e.get('operator', ''), e.get('value', '')))
        elif k == 'ConjunctionOperator': out.append(e.get('conjunction_operator', ''))
        elif k == 'IPAddressExpression': a = e.get('ip_addresses') or []; out.append('IP %s%s' % (', '.join(a[:4]), ' +%d' % (len(a) - 4) if len(a) > 4 else ''))
        elif k == 'MACAddressExpression': out.append('MAC %d' % len(e.get('mac_addresses') or []))
        elif k == 'PathExpression': a = e.get('paths') or []; out.append('Members %s%s' % (', '.join(_last(p) for p in a[:4]), ' +%d' % (len(a) - 4) if len(a) > 4 else ''))
        elif k == 'ExternalIDExpression': out.append('%s %d' % (e.get('member_type', 'VM'), len(e.get('external_ids') or [])))
        elif k == 'NestedExpression': out.append('(%s)' % criteria(e.get('expressions')))
        elif k == 'IdentityGroupExpression': out.append('AD groups %d' % len(e.get('identity_groups') or []))
        elif k: out.append(k)
    return ' '.join(out)


class NsxConf:
    """NSX Policy 의 방화벽 규칙과 그룹. 읽기(GET)만 하고 2분 동안 기억한다."""
    def __init__(self, fab):
        self.fab, self.lk, self.c = fab, threading.Lock(), {}

    def _fabs(self):
        f = self.fab()
        if not f: raise QueryError('Register NSX in Integrations first')
        return list(getattr(f, 'fabs', [f]))

    def base(self, deadline):
        with self.lk:
            c = self.c.get('base')
            if c and time.time() - c['t'] < RULES_TTL: return c
            R, Pm, Gm = [], {}, {}
            for f in self._fabs():
                if time.time() > deadline: raise DeviceError('NSX did not answer in time. Try again')
                S = lambda t: f.nsx.all('/policy/api/v1/search/query?query=resource_type:' + t)
                for p in S('SecurityPolicy') + S('GatewayPolicy'): Pm[p['path']] = p
                for g in S('Group'): Gm[g['path']] = dict(g, _f=f)
                R += [dict(r, _f=f) for r in S('Rule')]
            c = self.c['base'] = {'t': time.time(), 'rules': R, 'pol': Pm, 'grp': Gm, 'stats': None, 'members': {}, 'ips': {}}
            return c

    def name(self, c, p):
        if p in ('ANY', None, ''): return 'Any'
        g = c['grp'].get(p) or c['pol'].get(p)
        return g.get('display_name', _last(p)) if g else _last(p)

    def stats(self, c, deadline):
        if c['stats'] is not None: return c['stats']
        st = {}; allp = list(c['pol'].values())
        pols = allp[:STATS_POL_MAX]; fo = {}; bad = {p['path'] for p in allp[STATS_POL_MAX:]}; why = []
        for r in c['rules']: fo.setdefault(r.get('parent_path'), r['_f'])      # 정책 → 그 정책 룰의 NSX(처음 것). 정책마다 전체 룰을 훑지 않게(정책 300 × 룰 수만 개)
        def one(p):
            f = fo.get(p['path'])
            if not f: return []      # 룰이 없는 정책: 읽을 것이 없다
            if time.time() > deadline: return None
            try: j = f.nsx.get('/policy/api/v1' + p['path'] + '/statistics')
            except Exception as e: why.append((p.get('display_name') or _last(p['path']), nsx_why(e))); return None      # 주소 · URL 없는 고정 이유
            return [z for x in j.get('results', []) for z in (x.get('statistics') or {}).get('results', [])]
        with ThreadPoolExecutor(4) as ex:
            for p, L in zip(pols, ex.map(one, pols)):
                if L is None: bad.add(p['path']); continue      # 읽지 못한 정책의 룰은 hit 0이 아니라 'not read'로 보인다(안 쓰는 룰로 오해하지 않게)
                for z in L:
                    k = str(z.get('internal_rule_id')); o = st.setdefault(k, {'hits': 0, 'sessions': 0, 'packets': 0, 'bytes': 0})
                    o['hits'] += z.get('hit_count', 0); o['sessions'] += z.get('session_count', 0); o['packets'] += z.get('packet_count', 0); o['bytes'] += z.get('byte_count', 0)
        nt = []
        if len(allp) > STATS_POL_MAX: nt.append('Rule statistics are read for the first %d of %d policies (limit %d). Rules in the other policies show not read for hits' % (STATS_POL_MAX, len(allp), STATS_POL_MAX))
        nr = len(bad) - max(0, len(allp) - STATS_POL_MAX)
        if nr:      # 정책마다 한 줄(SRCH9-N3): '; '로 이어 붙이면 화면 번역이 이유를 번역하지 못한다
            nt.append('Policies whose statistics could not be read: %d. Their rules show not read for hits' % nr)
            nt += ['Statistics of policy %s were not read: %s' % w for w in why[:3]] if why else ['NSX did not answer in time']
        c['stats_bad'], c['stats_note'] = bad, nt; c['stats'] = st; return st

    def rules(self, kind, need, deadline):
        c = self.base(deadline); st = self.stats(c, deadline) if 'stats' in need else {}; out = []
        for r in c['rules']:
            gw = '/gateway-policies/' in r['path']
            if gw != (kind == 'gfw rule'): continue
            pol = c['pol'].get(r.get('parent_path')) or {}; pj = re.search(r'/projects/([^/]+)/', r['path']); s = st.get(str(r.get('rule_id')), {})
            if 'stats' in need and r.get('parent_path') in c.get('stats_bad', ()): s = dict.fromkeys(('hits', 'sessions', 'packets', 'bytes'), NOT_READ)
            nm = lambda L, x: (['NOT'] if x else []) + [self.name(c, p) for p in L or []]
            out.append({'name': r.get('display_name', ''), 'rule id': r.get('rule_id'), 'policy': pol.get('display_name', _last(r.get('parent_path'))), 'category': pol.get('category', ''),
                        'action': r.get('action', ''), 'source': nm(r.get('source_groups'), r.get('sources_excluded')), 'destination': nm(r.get('destination_groups'), r.get('destinations_excluded')),
                        'services': ['Any' if x == 'ANY' else _last(x) for x in r.get('services') or []], 'scope': ['Any' if x == 'ANY' else self.name(c, x) for x in r.get('scope') or []],
                        'direction': r.get('direction', ''), 'protocol': r.get('ip_protocol', ''), 'state': 'Off' if r.get('disabled') else 'On', 'logging': 'Yes' if r.get('logged') else 'No',
                        'sequence': r.get('sequence_number'), 'project': pj.group(1) if pj else '', 'hits': s.get('hits'), 'sessions': s.get('sessions'), 'packets': s.get('packets'), 'bytes': s.get('bytes'), '_link': None})
        return out

    def groups(self, need, deadline):
        c = self.base(deadline); use = {}
        for r in c['rules']:
            for p in set((r.get('source_groups') or []) + (r.get('destination_groups') or []) + (r.get('scope') or [])): use[p] = use.get(p, 0) + 1
        G = list(c['grp'].values())
        def mem(g, what):
            box = c['members' if what == 'vm' else 'ips']
            if g['path'] in box: return box[g['path']]
            if time.time() > deadline: return None
            try:
                if what == 'vm': v = [x.get('display_name', '') for x in g['_f'].nsx.all('/policy/api/v1' + g['path'] + '/members/virtual-machines')]
                else: v = [x for x in g['_f'].nsx.all('/policy/api/v1' + g['path'] + '/members/ip-addresses')]
            except Exception: v = None
            box[g['path']] = v; return v
        for what in ('vm', 'ip'):
            if what in need:
                with ThreadPoolExecutor(6) as ex: list(ex.map(lambda g: mem(g, what), G[:300]))
        out = []
        for g in G:
            pj = re.search(r'/projects/([^/]+)/', g['path']); vms = c['members'].get(g['path']) if 'vm' in need else None
            out.append({'name': g.get('display_name', ''), 'criteria': criteria(g.get('expression')), 'members': len(vms) if vms is not None else None, 'vm': sorted(vms or []),
                        'ip': c['ips'].get(g['path']) or [] if 'ip' in need else [], 'rules': use.get(g['path'], 0), 'tags': ['%s|%s' % (t.get('scope', ''), t.get('tag', '')) for t in g.get('tags') or []],
                        'system': 'Yes' if g.get('_system_owned') else 'No', 'project': pj.group(1) if pj else '', 'description': g.get('description', ''), 'id': g.get('id', ''), '_link': None})
        return out

    def cached_values(self, ent, prop):
        c = self.c.get('base')
        if not c: return []
        try: rows = self.rules(ent, set(), time.time() + 2) if ent != 'group' else self.groups(set(), time.time() + 2)
        except Exception: return []
        vals = {}
        for r in rows:
            v = r.get(prop)
            for z in (v if isinstance(v, list) else [v]):
                if z not in (None, ''): vals[z] = vals.get(z, 0) + 1
        return [k for k, _ in sorted(vals.items(), key=lambda kv: -kv[1])]


# ── useful searches (built-in examples; tests/search/test_e2e.py runs every one) ────────────────────
USEFUL = [
    ['Inventory', [
        ['vm', 'All VMs'],
        ['vm where power = Off', 'VMs that are powered off'],
        ['vm where memory >= 8 order by memory desc', 'VMs with 8 GB of memory or more, largest first'],
        ['vm where ip = 10.0.0.0/8', 'VMs with an address in a subnet'],
        ['vm where segment is not set', 'VMs that are not on an NSX segment'],
        ['count of vm group by host', 'Number of VMs per host'],
        ['sum(memory), sum(cpu) of vm group by cluster', 'Configured memory and vCPUs per cluster'],
        ['host order by cpu desc', 'Hosts by CPU usage'],
        ['host where state != Connected', 'Hosts that are not connected or in maintenance'],
        ['edge', 'Edge nodes with their active and standby gateways'],
        ['segment group by gateway', 'Segments per connected gateway'],
        ['segment where ports = 0', 'Segments without ports'],
        ['t1 where load balancers > 0', 'Tier-1 gateways with a load balancer'],
    ]],
    ['Security', [
        ['dfw rule', 'All DFW rules'],
        ['dfw rule where action != ALLOW', 'DFW rules that drop or reject'],
        ['dfw rule where source = Any and destination = Any', 'DFW rules from any to any'],
        ['dfw rule where logging = No and action != ALLOW', 'Blocking DFW rules without logging'],
        ['dfw rule where hits = 0', 'DFW rules that were never hit (statistics from NSX)'],
        ['dfw rule order by hits desc limit 10', 'Top 10 DFW rules by hits'],
        ['gfw rule', 'Gateway firewall rules'],
        ['group where rules = 0 and system = No', 'User groups that no rule uses'],
        ['group where members = 0 and ip is not set and system = No', 'Empty user groups (no member VM and no address)'],
        ['vm where dfw = No', 'VMs whose vNICs have no DFW filter'],
    ]],
    ['Load balancing', [
        ['lb', 'All virtual servers'],
        ['lb where state = Off', 'Disabled virtual servers'],
        ['lb where members = 0', 'Virtual servers whose pool has no members'],
        ['pool member where admin state != ENABLED', 'Pool members that are not enabled'],
        ['pool member where vm is not set', 'Pool members whose address is not a known VM'],
        ['count of pool member group by pool', 'Members per pool'],
        ['nat rule where action = DNAT', 'DNAT rules'],
    ]],
    ['Impact & tenants', [
        ['t0 where active edge = {Edge}', 'Tier-0 gateways whose service router is Active on an Edge'],
        ['t1 where active edge = {Edge}', 'Tier-1 gateways whose service router is Active on an Edge'],
        ['lb where active edge = {Edge}', 'Virtual servers (VIPs) whose load balancer is Active on an Edge'],
        ['t1 where active edge is set and standby edge is not set', 'Tier-1 gateways with an Active service router and no Standby'],
        ['t0 where active edge is set and standby edge is not set and ha mode != ACTIVE_ACTIVE', 'Active-Standby Tier-0 gateways with no Standby service router'],
        ['segment where gateway = {Tier-1}', 'Segments of a tenant (Tier-1 gateway)'],
        ['count of lb group by gateway', 'Virtual servers per tenant (Tier-1 gateway)'],
        ['lb where gateway = {Tier-1}', 'Virtual servers of a tenant (Tier-1 gateway)'],
    ]],
    ['Sessions', [
        ['sessions where ip = {IP}', 'Current DFW and gateway firewall connections of an address'],
        ['sessions where ip = {IP} and firewall = GFW', 'Gateway firewall connections of an address'],
        ['count of sessions where ip = {IP} group by dst port', 'Connections of an address per destination port'],
    ]],
    ['Changes & alarms', [
        ['alarm where status = Open in last 24 hours', 'Open alarms of the last 24 hours'],
        ['alarm where severity = Critical in last 7 days', 'Critical alarms of the last 7 days'],
        ['change where source like NSX* in last 24 hours', 'NSX configuration changes of the last 24 hours'],
        ['count of change group by object order by count desc limit 10 in last 24 hours', 'Objects with the most changes and events'],
        ['count of change group by time in last 24 hours', 'Changes and events over time'],
    ]],
    ['Capacity', [
        ['host where memory > 80', 'Hosts using more than 80% of memory'],
        ['avg(cpu), max(cpu), avg(memory) of host group by cluster', 'CPU and memory usage per cluster'],
        ['count of vm group by power', 'VMs by power state'],
        ['recording order by size desc limit 10', 'Largest recordings'],
        ['sum(size) of recording group by user', 'Recording space per user'],
    ]],
]


# Active · Standby 열은 인벤토리 동기화 때 읽은 값이다(검색은 장비를 읽지 않는다). 결과에 동기화 시각과 이 안내를 함께 보인다
HA_PROPS = {'edge': {'active', 'standby'}, 't0': {'active edge', 'standby edge', 'ha state'}, 't1': {'active edge', 'standby edge', 'ha state'}, 'lb': {'active edge'}}
DUP_NOTE = ('Gateway names used by more than one gateway: %s. Their Active and Standby are not shown, and a search by gateway name '
            'includes every gateway with that name. Open the Edge placement diagram of the Edge cluster to tell them apart.')
HA_NOTE = ('Active and Standby are from the last inventory sync, not read now. For the current HA state, open the Edge in Object Browser '
           'and select the Edge cluster · HA tab.')


def inv_synced(fab):
    """인벤토리를 동기화한 시각(epoch 초). 모르면 None"""
    try: f = fab(); T = f.tree_ if f else None
    except Exception: return None
    return (T or {}).get('t') or None


# ── engine ──────────────────────────────────────────────────────────────────────────────────────────
class Engine:
    def __init__(self, store, fab, base, off=None, ai=None):
        self.s, self.fab, self.base_url, self.ai = store, fab, base.rstrip('/'), ai or (lambda: None)
        self.off = off or (lambda f, *a: asyncio.get_running_loop().run_in_executor(None, f, *a))
        self.inv, self.nsx, self.lk, self.lc = Inventory(fab), NsxConf(fab), threading.Lock(), {}

    # 사용자별 저장(Saved · Recent): 설정 저장소 한 칸
    def prefs(self, u):
        d = self.s.get('search:' + u) or {'saved': [], 'recent': []}; cut = time.time() - RECENT_DAYS * 86400
        d['recent'] = [x for x in d.get('recent', []) if x.get('t', 0) >= cut]      # 30일이 지난 최근 검색은 읽을 때 뺀다
        return d
    def put_prefs(self, u, d): self.s.put('search:' + u, d)

    def remember(self, u, q, n):
        with self.lk:
            d = self.prefs(u); d['recent'] = [{'q': q, 't': time.time(), 'n': n}] + [x for x in d['recent'] if x['q'] != q][:RECENT_N - 1]; self.put_prefs(u, d)

    def saved_op(self, u, b):
        with self.lk:
            d = self.prefs(u); op = b.get('op')
            nm = lambda: (str(b.get('name') or '').strip() or str(b.get('q') or '').strip())[:120]
            if op == 'save':
                q = str(b.get('q') or '').strip()
                if not q: raise QueryError('Type a query to save')
                parse(q)
                if len(d['saved']) >= SAVED_MAX: raise QueryError('You can keep up to %d saved searches. Delete some first' % SAVED_MAX)
                if any(x['name'].lower() == nm().lower() for x in d['saved']): raise QueryError('A saved search with this name exists. Use another name')
                d['saved'].insert(0, {'id': secrets.token_hex(6), 'name': nm(), 'q': q, 't': time.time()})
            elif op == 'rename':
                x = next((x for x in d['saved'] if x['id'] == b.get('id')), None)
                if not x: raise QueryError('Saved search not found')
                n = str(b.get('name') or '').strip()[:120]
                if not n: raise QueryError('Type a name')
                if any(y['name'].lower() == n.lower() and y is not x for y in d['saved']): raise QueryError('A saved search with this name exists. Use another name')
                x['name'] = n
            elif op == 'delete': d['saved'] = [x for x in d['saved'] if x['id'] != b.get('id')]
            elif op == 'clear_recent': d['recent'] = []
            elif op == 'forget_recent': d['recent'] = [x for x in d['recent'] if x['q'] != b.get('q')]
            else: raise QueryError('Unknown operation')
            self.put_prefs(u, d); return d

    # 실시간 원본: 이 어플라이언스의 읽기 API를 사용자 세션으로 부른다(권한 검사가 그대로 적용된다)
    async def lget(self, tok, path, **q):
        import aiohttp
        H = {'Cookie': 'nt=' + tok}; w_ = _wk()
        if w_ is not None: H['X-Lyn-W'] = w_      # QA A-3: 이 요청의 세계 그대로(없으면 서버가 세션의 마지막 세계 — 다른 탭의 세계를 쓴다)
        try:
            async with aiohttp.ClientSession(headers=H, connector=aiohttp.TCPConnector(ssl=False), timeout=aiohttp.ClientTimeout(total=LIVE_SEC)) as s:
                async with s.get(self.base_url + path, params={k: v for k, v in q.items() if v not in (None, '')}) as r:
                    try: j = await r.json(content_type=None)
                    except Exception: raise QueryError('Lynceus answered HTTP %d for %s' % (r.status, path.split('?')[0]))
                    if r.status >= 400: raise (DeviceError if r.status >= 500 else QueryError)((j or {}).get('error') or 'HTTP %d' % r.status)      # 장비 실패(5xx)는 502 그대로
                    return j
        except asyncio.TimeoutError: raise DeviceError('No answer within %d seconds (%s). Narrow the query or try again' % (LIVE_SEC, path.split('?')[0]))

    async def cached(self, key, ttl, fn):
        key = (_wk(),) + tuple(key)      # 세계마다 따로(QA A-3)
        x = self.lc.get(key)
        if x and time.time() - x[0] < ttl: return x[1]
        v = await fn(); self.lc[key] = (time.time(), v)
        if len(self.lc) > 200: self.lc = dict(sorted(self.lc.items(), key=lambda kv: -kv[1][0])[:100])
        return v

    async def live(self, q, tok, user):
        e, notes = q.ent, []
        if e in ('change', 'alarm'):
            mn = max(5, min(10080, int((q.last or 3600) // 60)))
            j = await self.cached(('chg', user, mn), 60, lambda: self.lget(tok, '/api/changes', min=mn))
            notes += j.get('err') or []
            if not q.last: notes.append('Last 60 minutes. Add in last N hours or in last N days for a longer range (up to 7 days).')
            sev = {'bad': 'Critical', 'warn': 'Warning', 'info': 'Info', 'ok': 'Info'}; rows = []
            for x in j.get('rows', []):
                al = x.get('kind') == 'Alarm'
                if al != (e == 'alarm'): continue
                r = {'time': x.get('t'), 'source': x.get('src', ''), 'severity': sev.get(x.get('sev'), 'Info'), 'object': x.get('obj', ''), 'message': ((x.get('pre') or '') + ' ' + (x.get('msg') or '')).strip(), '_link': {'page': 'chg'}}
                if al: r['status'] = 'Resolved' if x.get('sev') == 'ok' else 'Open'
                else: r.update(kind=x.get('kind', ''), user=x.get('who', ''))
                rows.append(r)
            if e == 'alarm':
                a = await self.lget(tok, '/api/alerts', n=1000); t0 = time.time() - mn * 60
                for x in a.get('events', []):
                    if x.get('t', 0) >= t0:
                        rows.append({'time': x['t'], 'source': 'Lynceus alert', 'severity': 'Warning' if x.get('state') == 'fired' else 'Info', 'status': 'Open' if x.get('state') == 'fired' else 'Resolved',
                                     'object': x.get('name', ''), 'message': '%s %s %s (value %s)' % (x.get('metric', '').lstrip('@'), x.get('op', ''), x.get('val', ''), x.get('value', '')), '_link': {'page': 'alerts'}})
            return rows, notes
        if e == 'recording':
            j = await self.lget(tok, '/api/rec'); t0 = time.time() - q.last if q.last else 0
            return [{'time': x.get('t0'), 'end': x.get('t1'), 'name': x.get('note', ''), 'object': x.get('name', ''), 'kind': x.get('kind', ''), 'duration': round((x.get('t1') or 0) - (x.get('t0') or 0), 1),
                     'samples': x.get('n'), 'size': x.get('bytes'), 'user': x.get('who', ''), 'expires': x.get('exp'), '_link': {'page': 'rec', 'rec': x.get('id')}} for x in j.get('rows', []) if (x.get('t0') or 0) >= t0], notes
        if e == 'session':
            ip, port = ses_args(q)
            j = await self.cached(('ses', user, ip, port), 20, lambda: self.lget(tok, '/api/find', ip=ip, port=port))
            notes += (j.get('errors') or []) + ([j['why']] if j.get('why') else [])
            if j.get('scope'): notes.append('Searched: ' + '; '.join(j['scope']))
            vmname = {}
            try: vmname = self.inv.base(self.fab(), self.fab().tree_)['vmname']
            except Exception: pass
            rows = []
            for s in (j.get('rows') or [])[:SES_CAP]:
                si, sp = (s.get('src') or '').rsplit(':', 1) if ':' in (s.get('src') or '') else (s.get('src') or '', '')
                di, dp = (s.get('dst') or '').rsplit(':', 1) if ':' in (s.get('dst') or '') else (s.get('dst') or '', '')
                pn = lambda x: int(x) if str(x).isdigit() else None
                rows.append({'ip': [si, di], 'src ip': si, 'src port': pn(sp), 'dst ip': di, 'dst port': pn(dp), 'port': [pn(sp), pn(dp)], 'protocol': (s.get('proto') or '').upper(),
                             'direction': s.get('dir', ''), 'state': s.get('state', ''), 'rule id': s.get('rule', ''), 'rule name': s.get('rule_name', ''), 'firewall': s.get('where', ''), 'at': s.get('at', ''),
                             'src vm': vmname.get(si, ''), 'dst vm': vmname.get(di, ''), 'nat': s.get('nat', ''), 'rtt': _num(s.get('rtt')), 'retrans': s.get('retrans', ''), '_link': {'obj': s.get('id'), 'tab': 'ses'}})
            if (j.get('total') or 0) > SES_CAP: notes.append('Only the first %d of %d connections are used' % (SES_CAP, j['total']))
            return rows, notes
        raise QueryError('Unknown entity')

    async def run(self, user, tok, text, remember=True, role='admin'):
        t0 = time.time(); q = parse(text); e = ENT[q.ent]; notes = []
        if e['src'] == 'nsx' and not role_ok(role): raise QueryError('DFW rules, gateway rules and groups need the operator role. Ask an administrator for the operator role', 0, q.epos)
        need = props_used(q) | set(e['cols'] if not q.sel and not q.group else [])
        synced = None
        if e['src'] == 'inv':
            rows = await self.off(self.inv.rows, q.ent); synced = inv_synced(self.fab)
            if need & HA_PROPS.get(q.ent, set()): notes.append(HA_NOTE)
            if need & (HA_PROPS.get(q.ent, set()) | {'gateway', 't0', 'name'}) and q.ent in ('t0', 't1', 'lb', 'segment', 'nat rule'):
                try: dup = await self.off(lambda: sorted({n for B in self.inv.base(self.fab(), self.fab().tree_)['parts'] for n in B['gwdup']}))      # 인스턴스별(scalefix-n1 이후 base 맨 위에는 gwdup 이 없다)
                except Exception: dup = []
                if dup: notes.append(DUP_NOTE % (', '.join(dup[:10]) + (' +%d' % (len(dup) - 10) if len(dup) > 10 else '')))
        elif e['src'] == 'nsx':
            dl = time.time() + LIVE_SEC; lz = {ENT[q.ent]['props'][p]['lazy'] for p in need} - {''}
            lz = {'vm' if z == 'members' else 'ip' if z == 'ips' else z for z in lz}      # 그룹: 멤버 VM · IP, 규칙: 통계
            fn = (lambda: self.nsx.groups(lz, dl)) if q.ent == 'group' else (lambda: self.nsx.rules(q.ent, lz, dl))
            try: rows = await asyncio.wait_for(self.off(fn), LIVE_SEC + 5); notes += (self.nsx.c.get('base') or {}).get('stats_note') or [] if 'stats' in lz and q.ent != 'group' else []
            except asyncio.TimeoutError: raise DeviceError('NSX did not answer within %d seconds. Try again' % LIVE_SEC)
            except QueryError: raise
            except Exception as x: raise DeviceError(nsx_fail(x))      # 주소 · URL · 예외 원문 없이 이유와 그 이유의 할 일(SRCH-N1 · SRCH9-N1)
        else: rows, notes = await self.live(q, tok, user)
        if q.last and e['time']:
            cut = time.time() - q.last; rows = [r for r in rows if (r.get(e['time']) or 0) >= cut]
        try: res = await asyncio.wait_for(self.off(evaluate, q, rows, time.time() + EVAL_SEC), EVAL_SEC + 1)
        except asyncio.TimeoutError: raise QueryError('The query took longer than %d seconds. Add conditions to narrow it' % EVAL_SEC)
        res.update(query=text, entity=q.ent, label=e['label'], notes=notes, ms=int((time.time() - t0) * 1000), truncated=(not res['grouped'] and res['total'] > len(res['rows'])) or (res['grouped'] and res['groups'] > len(res['rows'])),
                   page=e['page'], synced=synced)
        if remember: await self.off(self.remember, user, text, res['total'])
        return res

    # ── 이름 · 주소로 찾기: 트리에 없는 NSX 개체(가상 서버 이름 · VIP, 풀, 세그먼트, NAT 규칙). 동기화한 인벤토리만 읽는다(장비 호출 없음)
    # MSYNC-N1: Tier-0 · Tier-1 게이트웨이와 LB 서비스는 NSX Policy 기준(Edge SR 이 없거나 Edge CLI 에 닿지 못해도 찾아진다). 여러 NSX 면 설명에 NSX 이름
    OBJ_ENTS = (('t1', ('name',), ('t0', 'active edge', 'nsx')), ('t0', ('name',), ('ha mode', 'active edge', 'nsx')), ('lb service', ('name',), ('gateway', 'active edge', 'nsx')),
                ('lb', ('name', 'ip', 'lb service'), ('ip', 'port', 'gateway', 'nsx')), ('pool', ('name', 'member ip'), ('members', 'virtual servers', 'nsx')),
                ('segment', ('name', 'subnet'), ('gateway', 'subnet', 'nsx')), ('nat rule', ('name', 'translated', 'destination'), ('action', 'gateway', 'nsx')))
    OBJ_LABEL = {'lb service': 'Load balancer'}
    OBJ_QUERY = {'lb service': 'lb where lb service = %s'}

    def find_objs(self, text, cap=500):
        W = [w for w in str(text).lower().split() if w]
        if not W: return [], 0
        out, n = [], 0
        T = (self.inv.fab() or None) and self.inv.fab().tree_; multi = len((T or {}).get('insts') or []) > 1
        for ent, keys, sub in self.OBJ_ENTS:
            if not multi: sub = tuple(k for k in sub if k != 'nsx')      # NSX 하나: 설명에 Manager 주소를 되풀이하지 않는다
            try: H = self.inv.hay(ent, keys)      # 동기화 판마다 한 번 만든 색인만 읽는다(WED-04)
            except Exception: continue
            for h, vals, r in H:
                if not all(w in h for w in W): continue
                n += 1
                nm = str(r.get('name') or ''); ex = nm.lower() == ' '.join(W) or any(str(z).split('/')[0].lower() == ' '.join(W) for z in vals)
                if len(out) < cap or ex:
                    out.append({'name': nm, 'kind': self.OBJ_LABEL.get(ent) or ENT[ent]['label'], 'ent': ent, 'exact': ex, 'link': r.get('_link'),
                                'sub': ' · '.join(str(', '.join(map(str, v)) if isinstance(v, list) else v) for v in (r.get(k) for k in sub) if v not in (None, '', [])),
                                'query': (self.OBJ_QUERY[ent] % qv(nm) if ent in self.OBJ_QUERY else '%s where name = %s' % (ent, qv(nm))) if nm else ''})
        out.sort(key=lambda x: (not x['exact'], x['name'].lower()))
        return out[:cap], n

    # ── completions ──
    def values(self, ent, prop):
        p = ENT[ent]['props'][prop]; vals = list(p['vals'] or [])
        if ENT[ent]['src'] == 'inv': vals += [v for v in self.inv.values(ent, prop) if v not in vals]
        elif ENT[ent]['src'] == 'nsx' and getattr(self, '_role_ok', True): vals += [v for v in self.nsx.cached_values(ent, prop) if v not in vals]
        elif ent == 'session' and p['t'] == 'ip': vals += self.inv.values('vm', 'ip')
        if p['t'] == 'n': vals = [int(v) if isinstance(v, float) and v.is_integer() else v for v in vals]
        return vals

    def suggest(self, user, text, role='admin', allobj=False):
        self._role_ok = role_ok(role)
        text = str(text or '')[:QMAX]; out = {'valid': False, 'error': '', 'pos': None, 'len': 0, 'items': [], 'entity': None, 'looks': looks_like_query(text)}
        if text.strip():
            try: q = parse(text); out.update(valid=True, entity=q.ent)
            except QueryError as e: out.update(error=str(e), pos=e.pos, len=e.len)
        items, seen = [], {text.strip().lower()}
        def add(qs, kind, hint='', label=''):
            k = qs.strip().lower()
            if k in seen or len(items) >= 40: return
            seen.add(k); items.append({'q': qs, 'kind': kind, 'hint': hint, 'label': label})
        pr = self.prefs(user); low = text.lower().strip()
        for x in pr['saved']:
            if low and x['q'].lower().startswith(low) or low and low in x['name'].lower(): add(x['q'], 'saved', label=x['name'])
        for x in pr['recent'][:RECENT_N]:
            if x['q'].lower().startswith(low): add(x['q'], 'recent')
            if sum(1 for i in items if i['kind'] == 'recent') >= (5 if low else 6): break
        ents, exact = [], False
        def comp(tx):
            nonlocal exact
            try: Parser(tx, True).query()
            except Need as n:
                for kind, pay, start in n.items:
                    base, pre = tx[:start], tx[start:].lower()
                    if base and not base[-1].isspace() and base[-1] not in '(': base += ' '      # 'cpu >' 다음 값은 띄어 쓴다
                    for c, hint in self.cands(kind, pay):
                        cl = c.lower()
                        if not cl.startswith(pre): continue
                        if cl == pre.strip():
                            exact = True
                            if kind != 'value': continue
                        if kind == 'entity': ents.append(EMAP.get(cl, c)); continue      # 엔터티는 ENTITY TYPES 구역에 보인다
                        if kind in ('agg', 'template') and not low: continue
                        add(base + c + ('' if c.endswith('(') else ' '), kind, hint)
            except QueryError: pass
        comp(text)
        if exact and text and not text[-1].isspace(): comp(text + ' ')      # 'vm' 을 다 쳤으면 다음에 올 말(where, group by …)도 보인다
        if not low:
            for g, L in USEFUL[:3]:
                for qq, d in L[:2]:
                    if '{' not in qq: add(qq, 'useful', d)
        out['items'] = items
        if low and not out['looks']: out['objs'], out['objn'] = self.find_objs(text, 500 if allobj else 8)
        ek = list(ENT) if not low else list(dict.fromkeys(e for e in ents if e in ENT))
        out['entities'] = [{'k': k, 'label': ENT[k]['label'], 'desc': ENT[k]['desc']} for k in ek]
        return out

    def cands(self, kind, pay):
        if kind == 'entity': return [(k, ENT[k]['label']) for k in ENT] + [(a, ENT[k]['label']) for a, k in EMAP.items() if a != k and ' ' in a]
        if kind == 'kw': return [(w, '') for w in pay]
        if kind == 'property':
            e = ENT[pay]; return [(p['key'], p['desc'] or p['label']) for p in e['plist']] + [(a, e['props'][k]['label']) for a, k in e['amap'].items() if a != k and ' ' in a]
        if kind == 'op':
            ent, p = pay; t = ENT[ent]['props'][p]['t']
            ops = ['=', '!=', '>', '<', '>=', '<=', 'in (', 'not in (', 'is set', 'is not set'] if t in ('n', 't') else ['=', '!=', 'like', 'not like', 'in (', 'not in (', 'matches', 'is set', 'is not set']
            return [(o, '') for o in ops]
        if kind == 'value':
            ent, p, op = pay; vs = self.values(ent, p)[:200]; return [(qv(v), '') for v in vs][:NCAND * 4]
        if kind == 'num': return [(x, '') for x in (['10', '20', '50', '100'] if pay in ('limit', 'top') else ['15 minutes', '1 hours', '2 hours', '24 hours', '7 days'])]
        if kind == 'unit': return [(x, '') for x in ('minutes', 'hours', 'days')]
        if kind in ('agg', 'template'):
            o = [('count of ' + k, 'Number of %s' % ENT[k]['label']) for k in ENT]
            for k, e in ENT.items():
                o += [('%s(%s) of %s' % (a, p['key'], k), '') for p in e['plist'] if p['t'] == 'n' and not p['lazy'] for a in ('sum', 'avg', 'max', 'min')]
            return o
        return []

    def schema(self):
        return {'entities': [{'k': k, 'label': e['label'], 'alias': e['alias'], 'desc': e['desc'], 'src': e['src'], 'time': bool(e['time']), 'cols': e['cols'],
                              'props': [{'k': p['key'], 'label': p['label'], 't': p['t'], 'alias': p['alias'][1:], 'desc': p['desc'], 'vals': p['vals']} for p in e['plist']]} for k, e in ENT.items()],
                'ops': OPS, 'aggs': list(AGG), 'useful': USEFUL, 'limits': {'rows': MAX_ROWS, 'eval_s': EVAL_SEC, 'live_s': LIVE_SEC, 'sessions': SES_CAP, 'recent': RECENT_N, 'recent_days': RECENT_DAYS, 'saved': SAVED_MAX, 'nsx_role': NSX_ROLE}}

    # ── AI: 자연어 → 쿼리(사용자가 확인한 뒤 실행) ──
    async def ask_ai(self, user, text):
        ai = self.ai()
        if not ai: raise QueryError('The AI Assistant is not installed on this appliance')
        text = str(text or '').strip()[:500]
        if not text: raise QueryError('Describe what you want to find')
        c = ai.conf()
        if not c.get('enabled'): raise QueryError('The AI Assistant is turned off. An administrator turns it on in Settings › AI Assistant')
        from store import ROLES
        if ROLES.get(user['role'], 0) < ROLES.get(c.get('roles'), 2): raise QueryError('The AI Assistant is not available for your role')
        ai.admit(user['name']); t0 = time.time(); res = {'ok': False, 'tries': []}
        try:
            c = ai.eff(c)
            if c.get('backend') == 'builtin': await ai.rt.ensure()
            L = ai.llm(c); msgs = [{'role': 'system', 'content': ai_prompt()}, {'role': 'user', 'content': '<request>%s</request>' % text}]
            for n in range(2):
                o = await L.chat(msgs, None, None, time.time() + c.get('timeout', 60))
                j = _json_obj(o.get('content') or ''); qy = str(j.get('query') or '').strip()[:QMAX]
                try: parse(qy); res.update(ok=True, query=qy, why=str(j.get('why') or '')[:300]); res['tries'].append({'query': qy, 'ok': True}); break
                except QueryError as e:
                    res['tries'].append({'query': qy, 'ok': False, 'error': str(e)})
                    msgs += [{'role': 'assistant', 'content': o.get('content') or ''}, {'role': 'user', 'content': 'Lynceus rejected that query: %s\nReply with a corrected JSON object only.' % e}]
            if not res['ok']: res['error'] = 'The AI did not produce a valid query: %s' % res['tries'][-1].get('error', '')
            return res
        finally:
            ai.release(user['name'])
            try: self.s.audit(user['name'], 'search.ai', question=text[:200], query=res.get('query', ''), ok=res['ok'], ms=int((time.time() - t0) * 1000))
            except Exception: pass


def role_ok(role):
    from store import ROLES
    return ROLES.get(role, 0) >= ROLES[NSX_ROLE]


def looks_like_query(text):
    """이름 · IP 찾기와 쿼리를 구분: 첫 단어가 엔터티 · 집계이거나 where 등이 있으면 쿼리"""
    t = text.strip().lower()
    if not t: return False
    w = re.split(r'[\s(]', t)[0]
    if w in EMAP or w in AGG or w == 'top': return True
    return bool(re.search(r'\b(where|group by|order by|of)\b', t))


def _json_obj(s):
    s = re.sub(r'^```\w*|```$', '', s.strip(), flags=re.M).strip(); i = s.find('{')
    if i < 0: return {}
    try: return json.JSONDecoder().raw_decode(s[i:])[0]
    except ValueError: return {}


def ai_prompt():
    ents = '\n'.join('- %s: %s. Properties: %s' % (k, e['desc'], ', '.join('%s%s' % (p['key'], ' (number)' if p['t'] == 'n' else ' (time)' if p['t'] == 't' else '') for p in e['plist'])) for k, e in ENT.items())
    ex = '\n'.join('- %s => %s' % (d, q) for _, L in USEFUL for q, d in L if '{' not in q)
    return ('You turn a request into one Lynceus search query. Reply with a JSON object only: {"query": "...", "why": "one short sentence"}.\n'
            'Grammar: [<prop>, ... of | count of | sum|avg|max|min(<prop>) of] <entity> [where <prop> <op> <value> (and|or ...)] [group by <prop>[, <prop>]] '
            '[order by <prop>|count|agg(<prop>) [asc|desc]] [limit N] [in last N minutes|hours|days].\n'
            'Operators: = != > < >= <= like (use * as wildcard) not like, in (a, b), not in (...), matches (regular expression), is set, is not set. '
            "Quote values that contain spaces with single quotes. ip = 10.0.0.0/24 matches a subnet. 'in last' only for change, alarm, recording. "
            'sessions need "where ip = <address>".\nEntities:\n%s\nExamples:\n%s' % (ents, ex))


# ── HTTP ────────────────────────────────────────────────────────────────────────────────────────────
def routes(app, need, eng):
    """server.py 가 부른다: query.routes(a, need, QX)"""
    from aiohttp import web
    J = lambda x, s=200: web.json_response(x, status=s, dumps=lambda o: json.dumps(o, ensure_ascii=False, default=str))
    def qe(e): return J({'error': str(e), 'pos': e.pos, 'len': e.len}, e.status)      # 입력 오류 400, 장비 실패(DeviceError) 502

    @need('viewer')
    async def run(r):
        b = await r.json() if r.method == 'POST' else dict(r.query)
        try: return J(await eng.run(r['u']['name'], r.cookies.get('nt', ''), b.get('q', ''), remember=str(b.get('remember', '1')) != '0', role=r['u']['role']))
        except QueryError as e: return qe(e)

    @need('viewer')
    async def sugg(r):
        try: return J(await eng.off(eng.suggest, r['u']['name'], r.query.get('q', ''), r['u']['role'], r.query.get('all') == '1'))
        except QueryError as e: return qe(e)

    @need('viewer')
    async def saved(r):
        if r.method == 'POST':
            try: d = await eng.off(eng.saved_op, r['u']['name'], await r.json())
            except QueryError as e: return qe(e)
        else: d = await eng.off(eng.prefs, r['u']['name'])
        return J({'saved': d['saved'], 'recent': d['recent'][:RECENT_N]})

    @need('viewer')
    async def schema(r): return J(dict(eng.schema(), ai=bool(eng.ai())))

    @need('viewer')
    async def ask(r):
        b = await r.json()
        try: return J(await eng.ask_ai(r['u'], b.get('q')))
        except QueryError as e: return qe(e)
        except Exception as e: return J({'error': str(e) or type(e).__name__}, 502)

    g, p = app.router.add_get, app.router.add_post
    g('/api/search', run); p('/api/search', run); g('/api/search/suggest', sugg); g('/api/search/saved', saved); p('/api/search/saved', saved)
    g('/api/search/schema', schema); p('/api/search/ai', ask)
