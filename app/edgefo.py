"""Edge 장애 조치(failover) 원인 분석 — 감지 · 사건 타임라인 · 원인 판정 · 영향 · 증적 · 사후 점검.

모두 읽기 전용이다. 장비에 쓰는 명령 · API는 없다(증적 수집의 지원 번들만 기존 bundles.py 규칙대로 장비에 번들을 만든다).
  감지(상시, 30초)   NSX API만: GET /api/v1/transport-nodes/<id>/status(uptime · 상태 · 터널), /api/v1/logical-routers/<id>/status(노드별 HA),
                     /api/v1/alarms?status=OPEN(HA · Edge 상태 · 라우팅 알람). Edge · ESX · vCenter에는 접속하지 않는다
  분석(누를 때)      Edge CLI   get logical-router <SR> high-availability history state details · get edge-cluster history state(edgesr.history)
                                get edge-cluster status | json · get bfd-sessions | json · get core-dumps · get logical-router <T0 SR> bgp neighbor summary | json
                     Edge root  /proc/uptime · ps(경과 시간) · /var/log/nsx-event.log* · syslog · kern.log · nsx-cli 감사 기록 · dumpcore.log · /var/log/core 목록(내용은 읽지 않음)
                     NSX API    /api/v1/alarms(이 Edge 노드 · 이 Gateway), /api/v1/transport-nodes/<id>/status
                     vCenter    이벤트(시각 범위) · VM runtime.bootTime · runtime.host · 호스트 runtime.bootTime · 연결 상태
                     Lynceus    기록 보관함(Edge 실시간 · Edge Cores 기록)의 그 시각 앞뒤 값, haobs 관측 기록, 저장한 상태(작업 전후 비교)
Edge 시각은 UTC다. 화면은 브라우저 시간대로 보인다.
원인 판정은 '가능성 높음(likely) · 배제됨(excluded) · 판단 불가(unknown)'와 근거 신호, 공식 문서 근거(REFS)를 함께 돌려준다."""
import concurrent.futures as cf
import csv
import datetime
import io
import json
import xlsx      # csv_safe(E4-05)
import os
import re
import secrets
import shlex
import threading
import time
import zipfile

import devices
import edgesr

# ── 공식 근거(2026-12-06 확인). quote = 원문 그대로. official False 는 공식 문서에서 확인하지 못한 것(추론 · 실측)
REFS = {
    'bfd': {'title': 'NSX Edge Status DOWN or DEGRADED As BFD Tunnel(s) are Down (NSX 4.2 Installation Guide)',
            'url': 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/installation-guide/troubleshooting-installation-issues/troubleshooting-nsx-edge-nodes/bfd-tunnels-to-remote-edge-down.html',
            'quote': 'Between two NSX Edge, one BFD session is run on management interface, and one or more BFD session on each VTEP interface. An NSX Edge considers its peer as unreachable only when all BFD sessions to that edges (management one and all VTEP ones) are down.', 'official': True},
    'bgpdown': {'title': 'Configure BGP (NSX 4.2 Administration Guide)',
                'url': 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/tier-0-gateways/configure-bgp-in-nsx.html',
                'quote': "With only BGP configured, if all BGP neighbors go down, the service router's state will be down. With BGP and BFD configured, if all BGP and BFD neighbors go down, the service router's state will be down. With only static routes configured, the service router's state will always be up unless the node is experiencing a failure or in a maintenance mode.", 'official': True},
    'srdown': {'title': 'NSX Edge Router High Availability Status is Down (NSX 4.2 Installation Guide)',
               'url': 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/installation-guide/troubleshooting-installation-issues/troubleshooting-nsx-edge-nodes/edge-router-high-availability-status-is-down.html',
               'quote': 'This issue occurs if all BFP and/or BGP sessions for the router goes down.', 'official': True},
    'preempt': {'title': 'Add an NSX Tier-0 Gateway (NSX 4.2 Administration Guide)',
                'url': 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/tier-0-gateways/add-an-nsx-tier-0-gateway.html',
                'quote': 'Preemptive: If the preferred node fails and recovers, it will preempt its peer and become the active node. The peer will change its state to standby. Non-preemptive: If the preferred node fails and recovers, it will check if its peer is the active node. If so, the preferred node will not preempt its peer and will be the standby node.', 'official': True},
    'mm': {'title': 'Replace an NSX Edge Transport Node Using the NSX Manager UI (NSX 4.2 Administration Guide)',
           'url': 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/operations-and-management/replacing-an-nsx-edge-transport-node-in-an-nsx-edge-cluster/replace-an-nsx-edge-transport-node-using-the-nsx-manager-ui.html',
           'quote': 'Putting NSX Edge node into maintenance mode triggers a HA failover and all Tier-1 or Tier-0 SRs on this NSX Edge Node go into Standby state on this NSX Edge node. This might cause traffic disruption for the active SRs on this NSX Edge node because of failover of Tier-1 or Tier-0 SRs.', 'official': True},
    'automm': {'title': 'NSX Edge Transport Node goes into NSX Maintenance Mode On HA Failover (NSX 4.2 Installation Guide)',
               'url': 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/installation-guide/troubleshooting-installation-issues/troubleshooting-nsx-edge-nodes/edge-transport-node-goes-into-nsx-maintenance-mode-on-ha-failover.html',
               'quote': 'NSX Edge Transport Nodes may go automatically into NSX Maintenance Mode if there are issues with its datapath or with the usage of heap memory.', 'official': True},
    'fo_alarm': {'title': 'NSX Event Catalog: Tier0 Gateway Failover / Tier1 Gateway Failover (High Availability)',
                 'url': 'https://techdocs.broadcom.com/content/dam/broadcom/techdocs/us/en/dita/vmware/nsx/shared-content/PDF/NSX_Event_Catalog.pdf',
                 'quote': 'A tier0 gateway has failed over. The tier0 gateway {entity_id} failover from {previous_gateway_state} to {current_gateway_state}, service-router {service_router_id}. Reason: {failover_reason}.', 'official': True},
    'deadlock': {'title': 'NSX Event Catalog: Datapath Thread Deadlocked (Edge Health)',
                 'url': 'https://techdocs.broadcom.com/content/dam/broadcom/techdocs/us/en/dita/vmware/nsx/shared-content/PDF/NSX_Event_Catalog.pdf',
                 'quote': "Edge node's datapath thread is in deadlock condition. Restart the dataplane service by invoking the NSX CLI command restart service dataplane.", 'official': True},
    'dpcpu': {'title': 'NSX Event Catalog: Edge Datapath CPU Very High (Edge Health)',
              'url': 'https://techdocs.broadcom.com/content/dam/broadcom/techdocs/us/en/dita/vmware/nsx/shared-content/PDF/NSX_Event_Catalog.pdf',
              'quote': 'The datapath CPU usage on Edge node {entity_id} has reached {datapath_resource_usage}% which is at or above the very high threshold for at least two minutes.', 'official': True},
    'routingdown': {'title': 'NSX Event Catalog: Routing Down / BGP Down / BFD Down On External Interface (Routing)',
                    'url': 'https://techdocs.broadcom.com/content/dam/broadcom/techdocs/us/en/dita/vmware/nsx/shared-content/PDF/NSX_Event_Catalog.pdf',
                    'quote': 'Routing Down: The edge is unable to communicate with the external domain. No northbound connectivity from the edge. BGP Down: In Router {lr_id}, BGP neighbor {entity_id} ({bgp_neighbor_ip}) is down. Reason: {failure_reason}.', 'official': True},
    'tunnels': {'title': 'NSX Event Catalog: Edge Tunnels Down (Infrastructure Communication)',
                'url': 'https://techdocs.broadcom.com/content/dam/broadcom/techdocs/us/en/dita/vmware/nsx/shared-content/PDF/NSX_Event_Catalog.pdf',
                'quote': 'The overall tunnel status of Edge node {entity_id} is down.', 'official': True},
    'svc': {'title': 'NSX Event Catalog: Edge Service Status Changed',
            'url': 'https://techdocs.broadcom.com/content/dam/broadcom/techdocs/us/en/dita/vmware/nsx/shared-content/PDF/NSX_Event_Catalog.pdf',
            'quote': "The service {edge_service_name} changed from {previous_service_state} to {current_service_state}. {service_down_reason} … verify the service hasn't exited due to an error by looking for core files in the /var/log/core directory.", 'official': True},
    'core': {'title': 'NSX CLI Reference 4.2.3: get core-dumps',
             'url': 'https://developer.broadcom.com/xapis/nsx-cli-guide/4.2.3/single_page.html',
             'quote': 'Display information about the core dump files in the system.', 'official': True},
    'hacli': {'title': 'NSX CLI Reference 4.2.3: get logical-router <uuid> high-availability history state details',
              'url': 'https://developer.broadcom.com/xapis/nsx-cli-guide/4.2.3/single_page.html',
              'quote': 'Display the high availability state history for the specified logical router. Only service routers have a high availability status.', 'official': True},
    'vmmon': {'title': 'VM and Application Monitoring (vSphere 8.0 Availability)',
              'url': 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-availability/creating-and-using-vsphere-ha-clusters/how-vsphere-ha-works/vm-and-application-monitoring.html',
              'quote': 'VM Monitoring restarts individual virtual machines if their VMware Tools heartbeats are not received within a set time.', 'official': True},
    'dasreset': {'title': 'vSphere Web Services API 8.0U3: VmDasBeingResetEvent',
                 'url': 'https://developer.broadcom.com/xapis/vsphere-web-services-api/8.0U3/vim.event.VmDasBeingResetEvent.html',
                 'quote': 'This event records when a virtual machine is reset by HA VM Health Monitoring on hosts that do not support the create screenshot api or if the createscreenshot api fails.', 'official': True},
    'harestart': {'title': 'vSphere Web Services API 8.0U3: VmRestartedOnAlternateHostEvent',
                  'url': 'https://developer.broadcom.com/xapis/vsphere-web-services-api/8.0U3/vim.event.VmRestartedOnAlternateHostEvent.html',
                  'quote': 'Deprecated. As of vSphere API 5.0, the Server will generate the EventEx event with the eventTypeId property set to "com.vmware.vc.ha.VmRestartedByHAEvent".', 'official': True},
    'vmevents': {'title': 'vSphere Web Services API 8.0U3: VmResettingEvent · VmGuestRebootEvent · VmMigratedEvent · HostConnectionLostEvent',
                 'url': 'https://developer.broadcom.com/xapis/vsphere-web-services-api/8.0U3/vim.event.VmResettingEvent.html',
                 'quote': 'This event records a virtual machine resetting. / This is a virtual machine guest reboot request event. / This event records a virtual machine migration. / This event records the loss of a host connection.', 'official': True},
    'reasons': {'title': 'HA history Reason strings (observed in testing on NSX 4.2.3)', 'url': '',
                'quote': 'No official table that explains each Reason (Tunnels Down, Peer Node … Unreachable, Routing state Down, Sync Channel Up) was found. The meaning shown here is inferred from the official BFD and BGP pages above and from lab reproduction.', 'official': False},
}

PRE, POST = 1800, 1800          # 사건 시각 앞뒤 기본 범위(초)
LOGMAX = 400                    # Edge 로그 한 종류에서 가져올 최대 줄 수
KEYPROC = ('datapathd', 'dp-fp', 'nsd', 'nsxa', 'bgpd', 'bfdd', 'zebra', 'watchfrr', 'frr.py', 'nestdb-server', 'nsx-proxy', 'lb-dispatcher', 'nsx-edge-api', 'opsAgent', 'rcpm')
_C, _CL = {}, threading.Lock()


def cached(k, ttl, fn):
    now = time.time()
    with _CL: v = _C.get(k)
    if v and now - v[0] < ttl: return v[1]
    r = fn()
    with _CL: _C[k] = (time.time(), r)
    return r


def iso(t): return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
def iso_sp(t): return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
TS = re.compile(r'(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:?\d\d)?')


def pts(s):
    """'2026-12-06T11:36:39.755Z' · '2026-12-06 11:37:40' (UTC) → epoch"""
    m = TS.search(str(s or ''))
    if not m: return None
    t = datetime.datetime.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S').replace(tzinfo=datetime.timezone.utc).timestamp() + float(m.group(3) or 0)
    z = m.group(4)
    if z and z != 'Z':
        z = z.replace(':', ''); off = (int(z[1:3]) * 3600 + int(z[3:5]) * 60) * (1 if z[0] == '+' else -1); t -= off
    return t


# ── Edge 하나 읽기
def edge_cmd(a, b):
    """Edge root 셸 명령 하나(조회 전용). 구역은 @@<이름> 으로 나눈다. 시각 범위 a~b(UTC)의 줄만 Edge에서 골라 보낸다"""
    A, B = iso(a), iso(b)
    mins = sorted({datetime.datetime.fromtimestamp(z, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M') for z in range(int(a) // 60 * 60, int(b) + 60, 60)})
    pre_ = 'LC_ALL=C grep -aF -e %s | ' % shlex.quote('\n'.join(mins))      # 분 단위 앞머리로 먼저 거른다(큰 syslog를 gawk로 다 읽지 않는다)
    win = pre_ + ("gawk -v a=%s -v b=%s 'match($0,/[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ][0-9][0-9]:[0-9][0-9]:[0-9][0-9]/){t=substr($0,RSTART,RLENGTH);sub(/ /,\"T\",t);if(t>=a&&t<=b)print}'" % (shlex.quote(A), shlex.quote(B)))
    # 범위에 걸친 파일만: 수정 시각이 a 이후인 파일을 오래된 것부터, b를 넘긴 첫 파일까지(회전된 큰 .gz를 다 풀지 않는다)
    pick = 'pk(){ for f in $(ls -tr $1 2>/dev/null); do m=$(stat -c %%Y "$f"); if [ "$m" -ge %d ]; then echo "$f"; [ "$m" -ge %d ] && break; fi; done; }' % (int(a) - 60, int(b) + 60)
    files = lambda pat: '$(pk "/var/log/%s")' % pat
    return '; '.join([pick,
        'echo @@now; date +%s; cat /proc/uptime',
        'echo @@ps; ps -eo pid=,etimes=,comm= 2>/dev/null',
        'echo @@event; for f in %s; do zcat -f "$f"; done | %s | tail -n %d' % (files('nsx-event.log*'), win, LOGMAX * 2),
        'echo @@syslog; for f in %s; do zcat -f "$f"; done | %s | grep -E \'level="(WARN|WARNING|ERROR|ERR|CRIT|CRITICAL|FATAL|ALERT|EMERG)"|datapathd|dp-fp|watchdog|segfault|Out of memory|oom-kill|panic|hung_task|core dump|has crashed|systemd\\[1\\]: (nsx|Stopp|Start)|reboot|shutdown\' | tail -n %d' % (files('syslog*'), win, LOGMAX),
        'echo @@kern; for f in %s; do zcat -f "$f"; done | %s | grep -vE "getrandom|audit:" | tail -n %d' % (files('kern.log*'), win, LOGMAX // 2),
        'echo @@cli; for f in $(pk "/var/log/nsx-cli/nsxcli.log*"); do zcat -f "$f"; done | %s | grep "cli.audit" | grep -vE "CMD: (get|show|list|exit|ping|traceroute|tcpdump|vrf|clear) " | tail -n 100' % win,
        'echo @@dump; tail -n 50 /var/log/dumpcore.log 2>/dev/null',
        'echo @@core; ls -la --time-style=+%s /var/log/core/ 2>/dev/null | grep -v "lost+found"',
        'echo @@end'])


def split_sec(t):
    o, k = {}, None
    for l in (t or '').splitlines():
        if l.startswith('@@'): k = l[2:].strip(); o[k] = []; continue
        if k: o[k].append(l)
    return o


UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
EVRE = re.compile(r'eventId="(\w+)"')
LVRE = re.compile(r'level="(\w+)"')


def parse_root(t):
    """edge_cmd 출력 → {now, uptime, boot, procs, events, syslog, kern, cli, dump, cores}"""
    s = split_sec(t); o = {'procs': [], 'events': [], 'syslog': [], 'kern': [], 'cli': [], 'dump': [], 'cores': []}
    n = [l.strip() for l in s.get('now', []) if l.strip()]
    try: o['now'] = float(n[0]); o['uptime'] = float(n[1].split()[0]); o['boot'] = o['now'] - o['uptime']
    except (IndexError, ValueError): pass
    for l in s.get('ps', []):
        p = l.split(None, 2)
        if len(p) == 3 and p[1].isdigit() and any(p[2].strip().startswith(k) for k in KEYPROC):
            o['procs'].append({'pid': int(p[0]), 'name': p[2].strip(), 'start': (o.get('now') or time.time()) - int(p[1])})
    for l in s.get('event', []):
        t_ = pts(l); m = EVRE.search(l)
        if not t_ or not m: continue
        j = {}
        i = l.find('] {')
        if i > 0:
            try: j = json.loads(l[i + 2:])
            except ValueError: j = {}
        o['events'].append({'t': t_, 'id': m.group(1), 'level': (LVRE.search(l) or [None, ''])[1], 'state': j.get('event_state'), 'reason': (j.get('event_external_reason') or '').strip(), 'src': j.get('event_sources') or {}})
    for k in ('syslog', 'kern', 'dump'):
        for l in s.get(k, []):
            t_ = pts(l)
            if t_ and l.strip(): o[k].append({'t': t_, 'line': l.strip()[:600]})
    for l in s.get('cli', []):
        t_ = pts(l); m = re.search(r'CMD: (.*?)(?: \(duration|$)', l)
        if t_ and m: o['cli'].append({'t': t_, 'cmd': m.group(1).strip()[:300], 'line': l.strip()[:600]})
    for l in s.get('core', []):
        p = l.split()
        if len(p) >= 7 and p[0][:1] == '-' and p[5].isdigit(): o['cores'].append({'name': ' '.join(p[6:]), 'size': int(p[4]) if p[4].isdigit() else 0, 't': float(p[5])})
    return o


def read_edge(f, e, a, b):
    """Edge 하나: NSX 상태(uptime), CLI(클러스터 상태 · BFD · core 목록 · T0 BGP), root(로그 범위 · 프로세스). 실패는 notes에"""
    o = {'edge': e['name'], 'id': e['id'], 'node': e.get('node'), 'ip': e.get('ip'), 'notes': [], 'bfd': [], 'bgp': [], 'core_cli': '', 'root': None}
    try:
        s = f.nsx.get('/api/v1/transport-nodes/%s/status' % e['node']); ss = (s.get('node_status') or {}).get('system_status') or {}
        o['status'] = s.get('status'); o['tunnels'] = s.get('tunnel_status') or {}
        if ss.get('uptime'): o['api_uptime'] = ss['uptime'] / 1000.0; o['api_boot'] = time.time() - o['api_uptime']
        o['version'] = (s.get('node_status') or {}).get('software_version')
        o['cpu'] = ss.get('cpu_usage') or {}; o['mem'] = (ss.get('edge_mem_usage') or {}).get('system_mem_usage')
    except Exception as x: o['notes'].append('NSX status of %s could not be read: %s' % (e['name'], str(x)[:160]))
    rt = cf.ThreadPoolExecutor(1).submit(lambda: parse_root(f.ssh('edgeroot', e['ip']).run(edge_cmd(a, b), timeout=90, ok=None)))      # 여러 구역을 이은 명령: 구역마다 @@ 표식으로 읽기를 확인한다      # root 셸은 CLI 세션과 따로 돈다
    try: o['cluster'] = edgesr.js(f.cli(e['ip'], 'get edge-cluster status | json', timeout=60))
    except Exception as x: o['notes'].append('Edge cluster status of %s could not be read: %s' % (e['name'], str(x)[:160]))
    try:
        for z in edgesr.js(f.cli(e['ip'], 'get bfd-sessions | json', timeout=60)) or []:
            o['bfd'].append({'type': z.get('session_type') or z.get('intf_type') or '', 'local': z.get('local_address'), 'remote': z.get('remote_address'), 'state': z.get('state'), 'diag': z.get('last_local_down_diag') or z.get('diag'),
                             'rdiag': z.get('last_remote_down_diag') or '', 'down': pts(z.get('last_down_time')), 'up': pts(z.get('last_up_time'))})
    except Exception as x: o['notes'].append('BFD sessions of %s could not be read: %s' % (e['name'], str(x)[:160]))
    try: o['core_cli'] = f.cli(e['ip'], 'get core-dumps', timeout=60)
    except Exception as x: o['notes'].append('Core dump list of %s could not be read: %s' % (e['name'], str(x)[:160]))
    for c in [c for c in e.get('children') or [] if c.get('kind') == 'sr' and c.get('rtype') == 'T0'][:8]:
        try:
            for af, v in (edgesr.js(f.cli(e['ip'], 'get logical-router %s bgp neighbor summary | json' % c['sr'], timeout=60)) or {}).items():
                if not isinstance(v, dict): continue
                for n, p in (v.get('peers') or {}).items():
                    est = p.get('peerUptimeEstablishedEpoch') or (time.time() - p['peerUptimeMsec'] / 1000.0 if p.get('peerUptimeMsec') else None)
                    o['bgp'].append({'sr': c['name'], 'srid': c.get('sr'), 'af': af, 'peer': n, 'state': p.get('state'), 'est': est if str(p.get('state')) == 'Established' else None, 'uptime': p.get('peerUptime'), 'bfd': (p.get('peerBfdStatus') or {}).get('status')})
        except Exception as x: o['notes'].append('BGP neighbors of %s on %s could not be read: %s' % (c['name'], e['name'], str(x)[:160]))
    try: o['root'] = rt.result()
    except Exception as x: o['notes'].append('Edge root login on %s was not available, so its syslog, nsx-event.log, process start times and core file times were not read: %s' % (e['name'], str(x)[:160]))
    o['boot'] = (o['root'] or {}).get('boot')
    if not o['boot'] and o.get('api_boot'):      # EFO-02: Edge root를 못 읽었으면 NSX uptime은 Edge가 지금 UP일 때만 쓴다(꺼진 Edge의 uptime은 NSX가 캐시한 예전 값)
        if str(o.get('status') or '').upper() == 'UP': o['boot'] = o['api_boot']; o['boot_src'] = 'NSX'
        else: o['notes'].append('%s is %s in NSX and its root shell was not read, so the uptime NSX still reports is not used (it can be a cached value).' % (e['name'], o.get('status') or 'not UP'))
    return o


# ── vCenter
VMEV = {  # eventTypeId → (분류, 화면 이름)
    'VmResettingEvent': ('reset', 'VM reset'), 'VmPoweredOffEvent': ('poweroff', 'VM powered off'), 'VmPoweredOnEvent': ('poweron', 'VM powered on'), 'VmStartingEvent': ('poweron', 'VM starting'),
    'VmStoppingEvent': ('poweroff', 'VM stopping'), 'VmGuestRebootEvent': ('guestreboot', 'Guest OS restart requested'), 'VmGuestShutdownEvent': ('guestreboot', 'Guest OS shutdown requested'),
    'VmDasBeingResetEvent': ('hareset', 'vSphere HA reset the VM (VM monitoring)'), 'VmDasBeingResetWithScreenshotEvent': ('hareset', 'vSphere HA reset the VM (VM monitoring)'), 'VmDasResetFailedEvent': ('hareset', 'vSphere HA could not reset the VM'),
    'com.vmware.vc.ha.VmRestartedByHAEvent': ('harestart', 'vSphere HA restarted the VM'), 'VmRestartedOnAlternateHostEvent': ('harestart', 'vSphere HA restarted the VM on another host'), 'com.vmware.vc.HA.HeartbeatDatastoreChanged': ('', ''),
    'VmMigratedEvent': ('vmotion', 'VM migrated'), 'DrsVmMigratedEvent': ('vmotion', 'VM migrated by DRS'), 'VmEmigratingEvent': ('vmotion', 'VM migrating'), 'VmBeingHotMigratedEvent': ('vmotion', 'VM being migrated'),
    'com.vmware.vc.vm.VmHotMigratingWithEncryptionEvent': ('vmotion', 'VM migrating'), 'VmReconfiguredEvent': ('reconfig', 'VM reconfigured'), 'VmSuspendedEvent': ('poweroff', 'VM suspended'),
    'com.vmware.vc.vm.VmStateFailedToRevertToSnapshot': ('', ''), 'VmMessageEvent': ('msg', 'VM message'), 'VmMessageErrorEvent': ('msg', 'VM error message'), 'VmFailoverFailed': ('harestart', 'vSphere HA failover failed'),
    'com.vmware.vc.vmam.VmAppHealthMonitoringStateChangedEvent': ('', ''), 'VmNoNetworkAccessEvent': ('net', 'VM has no network access'), 'VmDisconnectedEvent': ('host', 'VM disconnected'), 'VmOrphanedEvent': ('host', 'VM orphaned'),
}
HOSTEV = {'HostConnectionLostEvent': 'Host connection lost', 'HostNotRespondingEvent': 'Host not responding', 'HostDisconnectedEvent': 'Host disconnected', 'HostReconnectionFailedEvent': 'Host reconnection failed',
          'HostShutdownEvent': 'Host shut down', 'com.vmware.vc.HA.HostFailedEvent': 'vSphere HA detected a host failure', 'DasHostFailedEvent': 'vSphere HA detected a host failure', 'com.vmware.vc.HA.DasHostFailedEvent': 'vSphere HA detected a host failure',
          'com.vmware.vc.HA.HostIsolatedEvent': 'vSphere HA host isolated', 'DasHostIsolatedEvent': 'vSphere HA host isolated', 'EnteringMaintenanceModeEvent': 'Host entering maintenance mode', 'EnteredMaintenanceModeEvent': 'Host entered maintenance mode',
          'ExitMaintenanceModeEvent': 'Host exited maintenance mode', 'HostConnectedEvent': 'Host connected', 'com.vmware.vc.host.problem.DeprecatedVMFSVolumeFound': '', 'esx.problem.vmsyslogd.remote.failure': '',
          'com.vmware.vc.HA.HostStateChangedEvent': 'vSphere HA host state changed', 'esx.problem.net.redundancy.lost': 'Host uplink redundancy lost', 'esx.problem.net.connectivity.lost': 'Host network connectivity lost',
          'esx.clear.net.connectivity.restored': 'Host network connectivity restored', 'esx.clear.net.redundancy.restored': 'Host uplink redundancy restored', 'esx.problem.net.vmnic.linkstate.down': 'Host NIC link down', 'esx.clear.net.vmnic.linkstate.up': 'Host NIC link up'}


def edge_vm(f, e):
    """Edge → vCenter VM(인벤토리의 vm 개체, 이름 + 관리 IP로 찾는다)"""
    for x in list(f.idx.values()):
        if x.get('kind') == 'vm' and x.get('mo') and x.get('vc') and (x.get('name') == e['name'] or x.get('ip') and x.get('ip') == e.get('ip')):
            return x
    return None


def read_vc(f, edges, a, b):
    """Edge VM마다 vCenter 이벤트 · 전원 켠 시각 · 소속 호스트와 호스트 부팅 시각 · 호스트 이벤트. {edge 이름: {...}}, notes"""
    out, notes, byvc = {}, [], {}
    for e in edges:
        v = edge_vm(f, e)
        if not v: notes.append('%s is not found as a VM in the synced vCenter inventory (bare metal Edge, or vCenter is not registered), so vCenter events were not read for it.' % e['name']); continue
        byvc.setdefault(v['vc'], []).append((e, v))
    for vid, L in byvc.items():
        try:
            owner = f.vc_owner(vid) if hasattr(f, 'vc_owner') else f; vc = owner.vcs.get(vid)
            if not vc: raise RuntimeError('vCenter is not registered or stopped')
            pr = vc.objprops('VirtualMachine', [v['mo'] for _, v in L], ['runtime.host', 'runtime.bootTime', 'runtime.powerState', 'name'])
            hosts = {(pr.get(v['mo']) or {}).get('runtime.host') for _, v in L} - {None, ''}
            hp = vc.objprops('HostSystem', sorted(hosts), ['runtime.bootTime', 'runtime.connectionState', 'runtime.inMaintenanceMode', 'name']) if hosts else {}
            ev = vc.events(a, b)
            for e, v in L:
                d = pr.get(v['mo']) or {}; h = d.get('runtime.host'); hd = hp.get(h) or {}; hn = hd.get('name') or h or ''
                me = [z for z in ev if z.get('o') in (v['name'], e['name'])]
                hev = [z for z in ev if hn and z.get('o') == hn]
                out[e['name']] = {'vm': v['name'], 'vc': vid, 'mo': v['mo'], 'power': d.get('runtime.powerState'), 'vm_boot': pts(d.get('runtime.bootTime')), 'host': hn, 'host_mo': h,
                                  'host_boot': pts(hd.get('runtime.bootTime')), 'host_conn': hd.get('runtime.connectionState'), 'host_mm': hd.get('runtime.inMaintenanceMode') == 'true',
                                  'events': [dict(z, t=pts(z['t'] + 'Z'), cls=(VMEV.get(z['k']) or ('', ''))[0], title=(VMEV.get(z['k']) or ('', z['k']))[1] or z['k']) for z in me],
                                  'hevents': [dict(z, t=pts(z['t'] + 'Z'), title=HOSTEV.get(z['k'], '') or z['k']) for z in hev]}
        except Exception as x: notes.append('vCenter events could not be read for %s: %s' % (', '.join(e['name'] for e, _ in L), str(x)[:160]))
    return out, notes


# ── NSX 알람(이 Edge 노드 · 이 Gateway)
FEAT = ('high_availability', 'edge_health', 'edge', 'routing', 'infrastructure_communication', 'tep_health', 'transport_node_health', 'edge_cluster', 'service_insertion', 'load_balancer', 'nat', 'vpn', 'dhcp')


def alarms(f, nodes, lrs, a, b):
    L = cached(('alarms', getattr(f, 'px', '')), 20, lambda: f.nsx.all('/api/v1/alarms'))
    o = []
    for z in L:
        if z.get('node_id') not in nodes and z.get('entity_id') not in nodes and z.get('entity_id') not in lrs: continue
        t0 = (z.get('_create_time') or z.get('last_reported_time') or 0) / 1000.0; t1 = (z.get('resolved_time') or 0) / 1000.0 or None
        if t0 > b or (t1 and t1 < a): continue
        o.append({'t': t0, 'resolved': t1, 'feature': z.get('feature_name'), 'event': z.get('event_type'), 'name': z.get('event_type_display_name') or z.get('event_type'), 'status': edgesr.st_norm(z.get('status')),
                  'sev': z.get('severity'), 'node': z.get('node_id'), 'entity': z.get('entity_id'), 'desc': (z.get('description') or '')[:400], 'reason': re.sub(r'^Reason:\s*', '', z.get('runtime_data') or '')[:300]})
    return o


# ── Lynceus 기록(그 시각 앞뒤 지표)
def metrics(rec, edges, a, b):
    o = []
    if not rec: return o
    for e in edges:
        for kind in ('live', 'core'):
            try: s = rec.series(e['id'], kind, a, b, 600)
            except Exception: continue
            if not s['rows']: continue
            keys = sorted({k for _, d in s['rows'] for k in d if re.search(r'DPDK|Datapath|Memory|Disk|Service', k)})
            for k in keys:
                pts_ = [(t, d[k]) for t, d in s['rows'] if k in d]
                if pts_: o.append({'edge': e['name'], 'kind': kind, 'metric': k, 'n': len(pts_), 'max': max(v for _, v in pts_), 'tmax': max(pts_, key=lambda z: z[1])[0], 'first': pts_[0][0], 'last': pts_[-1][0], 'pts': pts_[-300:]})
    return o


# ── 사건 고르기
def failovers(hist):
    """edgesr.history 결과에서 Active Edge가 바뀐 사건(Edge 이력에서 산출 · NSX 알람 · Lynceus 관측)"""
    return [r for r in hist.get('rows') or [] if r['kind'] == 'failover']      # 관측 · 알람은 from_obs · 판정에서 따로 본다(상태 이름이지 Edge 이름이 아니다)


def one_side(hist, names):
    """한쪽 Edge 이력만으로 전환 만들기: 상대 Edge 이력을 못 읽었거나(유지보수 · 꺼짐 · 접속 불가) 상대 이력이 그 시각을 덮지 못할 때(재부팅하면 HA 이력이 새로 시작된다).
    읽힌 Edge마다 Active 진입 · 이탈을 전환으로 보고, 두 Edge 이력에서 이미 산출한 전환(같은 Gateway, 120초 안)이 있으면 쓰지 않는다.
    상대 이름은 사유의 'Peer Node <이름>'에서, 없으면 클러스터의 다른 Edge로 둔다(추론)."""
    rd = {r['edge'] for r in hist.get('read') or [] if r.get('ok')}
    if not rd or len(names) < 2: return []
    rows = hist.get('rows') or []; have = [r for r in rows if r['kind'] == 'failover']
    by, out = {}, []
    for r in rows:
        if r['kind'] == 'state' and r['edge'] in rd: by.setdefault((r['lr'], r['edge']), []).append(r)
    for (lr, e), L in by.items():
        prev = None
        for r in sorted(L, key=lambda z: z['t']):
            act = r['state'] == 'Active'
            if prev is not None and act != prev and not any(h['lr'] == lr and abs(h['t'] - r['t']) <= 120 for h in have):
                m = re.search(r'Peer Node (\S+)', r.get('reason') or '')
                peer = m.group(1) if m and m.group(1) in names else next(n for n in names if n != e)
                out.append({'t': r['t'], 'kind': 'failover', 'gw': r['gw'], 'lr': lr, 'edge': e, 'from': peer if act else e, 'to': e if act else peer,
                            'reason': ' · '.join(z for z in (r.get('reason'), r.get('event')) if z), 'src': 'Edge HA history of %s only' % e, 'one': 1})
            prev = act
    return out


def from_obs(hist, names=()):
    """Lynceus 관측(같은 시각 · 같은 Gateway의 Edge별 상태 변화)을 Active Edge 변경으로 바꾼다. Edge 이력에 같은 변경이 120초 안에 있으면 쓰지 않는다.
    NSX가 상태를 캐시해 이전 Active의 이탈이 늦게 보이면, 이전 관측에서 Active였던 Edge(없으면 클러스터의 다른 Edge)를 이전 Active로 둔다"""
    rows = hist.get('rows') or []; have = [r for r in rows if r['kind'] == 'failover']
    by = {}
    for r in rows:
        if r['kind'] == 'observed': by.setdefault((r['lr'], round(r['t'], 1)), []).append(r)
    act, out = {}, []      # lr → 관측상 지금 Active인 Edge 집합
    for (lr, t), L in sorted(by.items(), key=lambda z: z[0][1]):
        new = sorted(r['edge'] for r in L if r['to'] == 'Active' and r['from'] != 'Active')
        old = sorted(r['edge'] for r in L if r['from'] == 'Active' and r['to'] != 'Active')
        prev = set(act.get(lr) or ())
        cur = (prev - set(old)) | set(new); act[lr] = cur
        if not new: continue
        if not old: old = sorted(prev - set(new)) or [n for n in names if n not in new][:1]
        if any(h['lr'] == lr and abs(h['t'] - t) <= 120 for h in have): continue
        out.append({'t': L[0]['t'], 'kind': 'failover', 'gw': L[0]['gw'], 'lr': lr, 'edge': new[0], 'from': ', '.join(old) or 'None', 'to': ', '.join(new),
                    'reason': '', 'src': 'Lynceus observed', 'obs': 1})
    return out


def prep(hist, names):
    """Edge 이력 보완(제자리): 한쪽 이력만으로 만든 전환 · Lynceus 관측에서 만든 전환을 더한다. 이전에 더한 줄은 먼저 뺀다. 안내 문장 목록을 돌려준다"""
    notes = []
    hist['rows'] = [r for r in hist.get('rows') or [] if not (r.get('one') or r.get('obs'))]
    extra = one_side(hist, names)
    ob = from_obs({'rows': (hist.get('rows') or []) + extra}, names)
    if extra or ob: hist['rows'] = sorted((hist.get('rows') or []) + extra + ob, key=lambda r: -r['t'])
    miss = sorted(set(names) - {r['edge'] for r in hist.get('read') or [] if r.get('ok')})
    if extra and not miss: notes.append('Some failovers were derived from the HA history of %s alone: the history of the other Edge does not cover that time (an Edge starts a new HA history when it reboots). The other Edge is inferred from the Peer Node reason.' % ', '.join(sorted({r['edge'] for r in extra})))
    if extra and miss:
        notes.append('The HA history of %s could not be read (maintenance mode, powered off or unreachable). Failovers were derived from the history of %s alone; the other Edge is inferred from the Peer Node reason.' % (', '.join(sorted(set(names) - {r['edge'] for r in hist.get('read') or [] if r.get('ok')})), ', '.join(sorted({r['edge'] for r in extra}))))
    return notes


def pick_time(hist, t=None, inc=None):
    F = sorted([r for r in failovers(hist) if r['kind'] == 'failover'] or failovers(hist), key=lambda r: r['t'])
    if t: return min(F, key=lambda r: abs(r['t'] - t))['t'] if F and min(abs(r['t'] - t) for r in F) < 900 else t
    return F[-1]['t'] if F else None


def group(hist, T):
    """T 근처의 전환 묶음: 120초 안에 이어지는 Active 변경을 한 사건으로. (묶음, 사건 시작 시각)"""
    F = sorted([r for r in failovers(hist) if r['kind'] == 'failover'], key=lambda r: r['t'])
    if not F: return sorted([r for r in failovers(hist) if abs(r['t'] - T) <= 120], key=lambda r: r['t']), T
    k = min(range(len(F)), key=lambda i: abs(F[i]['t'] - T))
    if abs(F[k]['t'] - T) > 120: return [], T
    lo = hi = k
    while lo > 0 and F[lo]['t'] - F[lo - 1]['t'] <= 120: lo -= 1
    while hi < len(F) - 1 and F[hi + 1]['t'] - F[hi]['t'] <= 120: hi += 1
    return F[lo:hi + 1], F[lo]['t']


def sides(fo):
    """(장애 쪽 Edge, 지금 Active Edge, 일시적 여부). 처음 Active와 끝 Active가 같으면 일시적: 중간에 Active라고 한 다른 Edge가 장애 쪽"""
    if not fo: return '', '', False
    by = {}
    for r in fo: by.setdefault(r['lr'], []).append(r)
    L = max(by.values(), key=len); a0 = [z for z in L[0]['from'].split(', ') if z and z != 'None']; a1 = [z for z in L[-1]['to'].split(', ') if z and z != 'None']
    if a0 == a1:
        mid = [z for r in L for z in r['to'].split(', ') + r['from'].split(', ') if z and z != 'None' and z not in a1]
        return (mid[0] if mid else ''), (a1[0] if a1 else ''), True
    return next((z for z in a0 if z not in a1), a0[0] if a0 else ''), (a1[0] if a1 else ''), False


# ── 타임라인
def ev(t, lane, cat, title, detail='', sev='info', **k): return dict({'t': t, 'lane': lane, 'cat': cat, 'title': title, 'detail': detail, 'sev': sev}, **k)


NSXEV = {'vmwNSXClusterFailoverStatus': 'SR failover', 'vmwNSXClusterNodeStatus': 'Edge node status', 'vmwNSXRoutingStatus': 'Routing status', 'vmwNSXRoutingBgpNeighborStatus': 'BGP neighbor',
         'vmwNSXProcessStatus': 'Process status', 'vmwNSXPhysicalNicStatus': 'Physical NIC', 'vmwNSXEdgeMpoolUsage': 'Datapath memory pool', 'vmwNSXEdgeArptableUsage': 'ARP table', 'vmwNSXFabricCryptoStatus': 'Crypto',
         'vmwNSXRoutingBfdStatus': 'BFD (routing)', 'vmwNSXEdgeDatapathCpuUsage': 'Datapath CPU', 'vmwNSXEdgeServiceStatus': 'Edge service', 'vmwNSXTunnelStatus': 'Tunnel status'}


def srctxt(src, lrname, E):
    """nsx-event.log의 event_sources → 읽을 수 있는 한 줄(라우터 · 노드 UUID는 이름으로)"""
    nn = {}
    for e in E: nn[e.get('node') or ''] = e['edge']
    def one(v):
        if isinstance(v, dict): return ' '.join(str(x) for x in (lrname.get(v.get('id')) or nn.get(v.get('id')) or (v.get('id') if not v.get('ip_address') else ''), v.get('ip_address')) if x)
        return lrname.get(v) or nn.get(v) or str(v)
    return ' · '.join('%s %s' % (k.replace('_', ' '), one(v)) for k, v in (src or {}).items())[:200]


def timeline(hist, E, VC, AL, M, a, b, lrname):
    nn = {e.get('node'): e['edge'] for e in E if e.get('node')}      # Edge 노드 UUID → 이름(알람 설명)
    o = []
    for r in hist.get('rows') or []:
        if not (a <= r['t'] <= b): continue
        if r['kind'] == 'state': o.append(ev(r['t'], r['edge'], 'ha', '%s: %s' % (r['gw'], r['state']), ' · '.join(z for z in (r.get('event'), r.get('reason')) if z), 'bad' if r['state'] in ('Down',) else 'ok' if r['state'] == 'Active' else 'info', gw=r['gw'], lr=r['lr'], state=r['state'], reason=r.get('reason'), src='Edge HA history'))
        elif r['kind'] == 'node': o.append(ev(r['t'], r['edge'], 'node', 'Edge node: %s' % r['state'], ' · '.join(z for z in (r.get('event'), r.get('reason')) if z), 'warn' if r['state'] in ('Inactive', 'Offline', 'Disabled') else 'info', state=r['state'], reason=r.get('reason'), src='Edge cluster history'))
        elif r['kind'] == 'failover': o.append(ev(r['t'], 'Gateways', 'fo', '%s: Active %s → %s' % (r['gw'], r['from'], r['to']), r.get('reason') or '', 'bad', gw=r['gw'], lr=r['lr'], frm=r['from'], to=r['to'], both=r.get('both'), src='Edge HA history (derived)'))
        elif r['kind'] == 'observed': o.append(ev(r['t'], 'Lynceus', 'obs', '%s on %s: %s → %s' % (r['gw'], r['edge'], r['from'], r['to']), '', 'info', gw=r['gw'], lr=r['lr'], src='Lynceus observed'))
    for e in E:
        n = e['edge']
        if e.get('boot') and a - 3600 <= e['boot'] <= b: o.append(ev(e['boot'], n, 'boot', 'Edge booted (worked out from uptime)', 'Uptime %d s when read' % ((e.get('root') or {}).get('uptime') or e.get('api_uptime') or 0), 'bad', src='Edge uptime'))
        for z in e['bfd']:
            if z['down'] and a <= z['down'] <= b: o.append(ev(z['down'], n, 'bfd', 'BFD %s %s → %s down' % (z['type'], z['local'], z['remote']), 'Local: %s · Remote: %s' % (z['diag'] or '', z['rdiag'] or ''), 'warn', src='get bfd-sessions'))
            if z['up'] and a <= z['up'] <= b: o.append(ev(z['up'], n, 'bfd', 'BFD %s %s → %s up' % (z['type'], z['local'], z['remote']), '', 'ok', src='get bfd-sessions'))
        p = (e.get('cluster') or {}).get('peers') or []
        for q in p:
            t_ = pts(q.get('last_down_time'))
            if t_ and a <= t_ <= b: o.append(ev(t_, n, 'bfd', 'Peer Edge %s last down' % (q.get('node_id') or '')[:8], 'Edge cluster status (all BFD sessions to the peer)', 'warn', src='get edge-cluster status'))
        for z in e['bgp']:
            if z['est'] and a <= z['est'] <= b: o.append(ev(z['est'], n, 'bgp', 'BGP %s established (%s)' % (z['peer'], z['sr']), 'Up for %s when read' % (z['uptime'] or ''), 'ok', src='bgp neighbor summary'))
        R = e.get('root') or {}
        boot = e.get('boot') or 0
        for z in R.get('procs', []):
            if a <= z['start'] <= b and z['start'] - boot > 120: o.append(ev(z['start'], n, 'proc', 'Process %s started (pid %d)' % (z['name'], z['pid']), 'Started %d s after the Edge booted' % (z['start'] - boot), 'warn', proc=z['name'], src='ps'))
        for z in R.get('cores', []):
            if a - 3600 <= z['t'] <= b: o.append(ev(z['t'], n, 'core', 'Core file %s' % z['name'], '%d bytes. Contents are not read' % z['size'], 'bad', src='/var/log/core'))
        for z in R.get('events', []):
            nm = NSXEV.get(z['id'], z['id']); bad = z['level'] in ('ERROR', 'WARN', 'WARNING', 'CRIT')
            o.append(ev(z['t'], n, 'nsxev', '%s%s' % (nm, (': ' + z['reason']) if z['reason'] else ''), srctxt(z['src'], lrname, E), 'warn' if bad else 'info', eid=z['id'], src='nsx-event.log'))
        for z in R.get('syslog', []): o.append(ev(z['t'], n, 'log', z['line'][:160], z['line'], 'warn', src='syslog'))
        for z in R.get('kern', []): o.append(ev(z['t'], n, 'log', z['line'][:160], z['line'], 'info', src='kern.log'))
        for z in R.get('dump', []):
            if a <= z['t'] <= b: o.append(ev(z['t'], n, 'core', z['line'][:160], z['line'], 'bad', src='dumpcore.log'))
        for z in R.get('cli', []): o.append(ev(z['t'], n, 'cli', 'CLI command: %s' % z['cmd'], z['line'], 'warn', src='nsx-cli audit'))
    for n, v in VC.items():
        for z in v['events']:
            if z['t'] and z['cls'] != '' or z['k'] not in VMEV: o.append(ev(z['t'], 'vCenter', 'vc', '%s: %s' % (n, z['title']), z['m'] + ((' · by ' + z['u']) if z['u'] else ''), 'bad' if z['cls'] in ('hareset', 'harestart', 'reset', 'poweroff', 'guestreboot', 'host') else 'info', edge=n, k=z['k'], user=z['u'], cls=z['cls'], src='vCenter event'))
        for z in v['hevents']:
            if z['title']: o.append(ev(z['t'], 'Host ' + v['host'], 'host', z['title'], z['m'] + ((' · by ' + z['u']) if z['u'] else ''), 'bad' if 'lost' in z['title'].lower() or 'fail' in z['title'].lower() or 'not responding' in z['title'].lower() else 'info', k=z['k'], src='vCenter event'))
        if v.get('vm_boot') and a - 3600 <= v['vm_boot'] <= b: o.append(ev(v['vm_boot'], 'vCenter', 'vc', '%s: VM powered on (runtime.bootTime)' % n, '', 'warn', edge=n, cls='poweron', src='vCenter VM property'))
        if v.get('host_boot') and a - 3600 <= v['host_boot'] <= b: o.append(ev(v['host_boot'], 'Host ' + v['host'], 'host', 'Host booted (runtime.bootTime)', 'A host boot without a maintenance or shutdown event suggests a host failure such as a purple diagnostic screen (inference)', 'bad', src='vCenter host property'))
    for z in AL:
        o.append(ev(z['t'], 'NSX alarms', 'alarm', '%s (%s)' % (z['name'], z['status']), (lrname.get(z['entity']) or '') + (' · ' if lrname.get(z['entity']) else '') + UUID.sub(lambda m: lrname.get(m.group(0)) or nn.get(m.group(0)) or m.group(0), z['reason'] or z['desc']), 'bad' if str(z['sev']).upper() in ('CRITICAL', 'HIGH') else 'warn', feature=z['feature'], event=z['event'], src='NSX alarm'))
        if z['resolved'] and a <= z['resolved'] <= b: o.append(ev(z['resolved'], 'NSX alarms', 'alarm', '%s resolved' % z['name'], '', 'ok', feature=z['feature'], event=z['event'], src='NSX alarm'))
    for m in M:
        if m['max'] >= 80: o.append(ev(m['tmax'], m['edge'], 'metric', '%s peak %s' % (m['metric'], round(m['max'], 1)), 'Lynceus %s recording, %d samples in the range' % ('live' if m['kind'] == 'live' else 'Edge Cores', m['n']), 'bad' if m['max'] >= 95 else 'warn', src='Lynceus recording'))
    o.sort(key=lambda z: z['t'])
    return o


# ── 원인 판정
CAUSES = [  # (id, 묶음, 제목)
    ('host', 'Edge VM restarted', 'ESX host failure (vSphere HA restarted the Edge VM)'),
    ('vmha', 'Edge VM restarted', 'vSphere HA VM monitoring reset (guest hang suspected)'),
    ('human', 'Edge VM restarted', 'Restarted or changed by a person (vCenter or Edge CLI)'),
    ('guest', 'Edge VM restarted', 'Guest OS restarted by itself'),
    ('proc', 'Edge process', 'Edge process crash or restart (Edge kept running)'),
    ('dp', 'Datapath', 'Datapath hang or saturation'),
    ('net', 'Network path', 'Network path between the Edges (BFD over TEP and management)'),
    ('routing', 'Routing', 'All northbound BGP neighbors down (Tier-0 Routing Down)'),
    ('admin', 'Management task', 'Maintenance mode, upgrade or administrator change'),
    ('preempt', 'Return', 'Preemptive return to the preferred Edge (second switchover)'),
]


def squash(rows, n=4):
    """같은 Edge · 상태 · 이벤트 · 이유가 Gateway마다 반복되는 줄을 하나로: 'edge-a Down (T0-01, T1-01): Node Down / Tunnels Down at …'"""
    o = []
    for r in sorted(rows, key=lambda r: r['t']):
        k = (r['edge'], r['state'], r.get('event'), r.get('reason'))
        if o and o[-1]['k'] == k and r['t'] - o[-1]['t'] < 3:
            if r.get('gw') and r['gw'] not in o[-1]['gws']: o[-1]['gws'].append(r['gw'])
            continue
        o.append({'k': k, 't': r['t'], 'gws': [r['gw']] if r.get('gw') and r['kind'] == 'state' else []})
    return ['%s %s%s: %s / %s at %s (UTC)' % (z['k'][0], z['k'][1], (' (%s)' % ', '.join(z['gws'])) if z['gws'] else ' (Edge node)', z['k'][2] or '', z['k'][3] or '', iso_sp(z['t'])) for z in o[:n]]


def _near(L, t, s): return [z for z in L if abs(z['t'] - t) <= s]


def judge(T, old, new, E, VC, AL, M, hist, gws, vc_read, src=None):
    """원인마다 {'id','group','title','status','why':[근거], 'refs':[REFS 키]} — status: likely · excluded · unknown.
    src: 읽기 성공 여부 {'gw': Gateway, 'al': NSX 알람}. 판단에 필요한 원천을 못 읽었으면 배제하지 않고 unknown(EFO-03)"""
    src = dict({'gw': True, 'al': True}, **(src or {}))
    by = {e['edge']: e for e in E}; O = by.get(old) or {}; N = by.get(new) or {}
    R = []
    def add(i, st, why, refs=()):
        g, t_ = next((c[1], c[2]) for c in CAUSES if c[0] == i); R.append({'id': i, 'group': g, 'title': t_, 'status': st, 'why': why, 'refs': list(refs)})
    ha = [r for r in hist.get('rows') or [] if r['kind'] in ('state', 'node') and abs(r['t'] - T) <= 180]
    reasons = lambda ed: ['%s %s: %s / %s' % (r['gw'], r['state'], r.get('event') or '', r.get('reason') or '') for r in ha if r['edge'] == ed]
    rtxt = lambda ed: ' | '.join(r.get('reason') or '' for r in ha if r['edge'] == ed) + ' | ' + ' | '.join(r.get('event') or '' for r in ha if r['edge'] == ed)
    hrd = {r['edge']: r for r in hist.get('read') or []}
    h_ok = bool((hrd.get(old) or {}).get('ok')) if hrd else True      # 이전 Active의 HA 이력을 읽었는가(읽기 기록이 없는 옛 입력은 읽은 것으로)
    h_why = 'The HA history of %s could not be read (%s), so this cause cannot be excluded.' % (old, (hrd.get(old) or {}).get('err') or 'not read')
    boot = O.get('boot'); rebooted = bool(boot and T - 120 <= boot <= T + POST)      # 장애로 넘어간 뒤 부팅(멈춤 · 재설정 · HA 재시작)하거나 직전 2분 안에 부팅. 그 전 부팅은 이번 사건과 무관
    root_ok = O.get('root') is not None
    v = VC.get(old) or {}; vev = [z for z in v.get('events', []) if z['t'] and T - 1800 <= z['t'] <= T + 900]
    cls = lambda c: [z for z in vev if z['cls'] == c]
    hev = [z for z in v.get('hevents', []) if z['t'] and T - 1800 <= z['t'] <= T + 900]
    hostboot = bool(v.get('host_boot') and T - 1800 <= v['host_boot'] <= T + POST)
    cli = [z for z in (O.get('root') or {}).get('cli', []) if T - 900 <= z['t'] <= T + 120]
    clim = lambda pat: [z for z in cli if re.search(pat, z['cmd'], re.I)]
    up_txt = 'Uptime of %s when read: %s' % (old, fmt_s(time.time() - boot) if boot else 'not read')
    # Edge VM 재부팅 계열
    if boot is None:
        for i in ('host', 'vmha', 'human', 'guest'): add(i, 'unknown', ['The uptime of %s could not be read, so a reboot cannot be confirmed or excluded.' % old])
    elif not rebooted:
        why = ['%s did not reboot around the failover: it booted at %s (UTC), long before the failover at %s (UTC).' % (old, iso_sp(boot), iso_sp(T))]
        for i in ('host', 'vmha', 'guest'): add(i, 'excluded', why)
        c_ = [z for z in cls('reconfig') + cls('reset') + cls('poweroff') if T - 300 <= z['t'] <= T + 60] + clim(r'^(reboot|shutdown)\b')      # 재부팅이 없었으면: vCenter에서 사람이 바꾼 것(vNIC 등)만. 서비스 재시작 · 유지 보수는 프로세스 · 관리 작업에서 본다
        if c_: add('human', 'likely', ['%s at %s (UTC)%s' % (z.get('title') or 'CLI command: ' + z.get('cmd', ''), iso_sp(z['t']), (' by ' + z['u']) if z.get('u') else '') for z in c_], ('vmevents',))
        else: add('human', 'excluded' if vc_read.get(old) and root_ok else 'unknown', why + (['No vCenter power, reset or reconfigure event and no reboot or shutdown command in the Edge CLI audit log in the range.'] if vc_read.get(old) and root_ok else ['vCenter events or the Edge CLI audit log were not read, so a manual change cannot be excluded.']))
    else:
        why0 = ['%s booted at %s (UTC), %s the failover at %s (UTC). %s' % (old, iso_sp(boot), 'before' if boot <= T else 'after', iso_sp(T), up_txt)]
        if not vc_read.get(old):
            for i in ('host', 'vmha', 'human'): add(i, 'unknown', why0 + ['vCenter events were not read for this Edge, so the reason for the restart is not known.'])
            add('guest', 'unknown', why0)
        else:
            hr, hf = cls('harestart'), [z for z in hev if re.search(r'lost|not responding|fail|isolat|disconnect', z['title'], re.I)]
            if hr or hf or hostboot: add('host', 'likely', why0 + ['%s at %s (UTC)' % (z['title'], iso_sp(z['t'])) for z in hr + hf] + (['Host %s booted at %s (UTC)' % (v['host'], iso_sp(v['host_boot']))] if hostboot else []), ('harestart', 'vmevents'))
            else: add('host', 'excluded', why0 + ['No vSphere HA restart or host failure event for host %s, and the host did not reboot in the range.' % (v.get('host') or '?')])
            hs = cls('hareset')
            if hs: add('vmha', 'likely', why0 + ['%s at %s (UTC)' % (z['title'], iso_sp(z['t'])) for z in hs] + ['vSphere HA resets a VM when VMware Tools heartbeats stop: the Edge guest was probably hung before the reset (inference).'], ('vmmon', 'dasreset'))
            else: add('vmha', 'excluded', why0 + ['No vSphere HA VM monitoring reset event.'])
            hu = [z for z in cls('reset') + cls('poweroff') + cls('guestreboot') + cls('reconfig') if not hs and T - 300 <= z['t'] <= (boot or T) + 60]      # 이번 재부팅 직전 · 직후의 요청만(앞 사건의 요청은 빼고) + clim(r'^(reboot|shutdown)\b')
            if hu: add('human', 'likely', why0 + ['%s at %s (UTC)%s' % (z.get('title') or 'CLI command: ' + z.get('cmd', ''), iso_sp(z['t']), (' by ' + z['u']) if z.get('u') else '') for z in hu], ('vmevents',))
            else: add('human', 'excluded', why0 + ['No reset, power or guest restart request from vCenter and no reboot command in the Edge CLI audit log.' if root_ok else 'No reset, power or guest restart request from vCenter. The Edge CLI audit log was not read.'])
            if not (hr or hf or hostboot or hs or hu): add('guest', 'likely', why0 + ['vCenter shows no power, reset or HA event, so the guest OS restarted by itself (kernel panic or watchdog) — inference. Check kern.log and syslog before the boot.'])
            else: add('guest', 'excluded', why0 + ['The restart is explained by the vCenter event above.'])
    # EFO-02: Edge가 다시 부팅하지 못했거나 uptime을 믿을 수 없어도 호스트 장애 · VM 연결 끊김 이벤트가 있으면 호스트 장애를 배제하지 않는다
    hf0 = [z for z in hev if T - 300 <= z['t'] <= T + 300 and re.search(r'lost|not responding|fail|isolat|disconnect|shut', z['title'], re.I)] + [z for z in vev if z['cls'] == 'host' and T - 300 <= z['t'] <= T + 300]
    hx = next((r for r in R if r['id'] == 'host'), None)
    if hf0 and hx and hx['status'] != 'likely':
        hx.update(status='likely', why=['%s at %s (UTC)' % (z['title'], iso_sp(z['t'])) for z in hf0[:4]] + ['The Edge VM has not booted again, or its boot time could not be read: a host that stops running takes the Edge down without a reboot record.'], refs=['harestart', 'vmevents'])
        for r in R:
            if r['id'] in ('vmha', 'guest') and r['status'] == 'excluded': r.update(status='unknown', why=r['why'] + ['A host failure event is present, so this is not excluded.'])
    # 프로세스
    if not root_ok: add('proc', 'unknown', ['Edge root login on %s was not available, so process start times and core files were not read.' % old] + (['Core dump list (CLI): ' + O['core_cli'].strip().splitlines()[-1]] if O.get('core_cli') else []), ('core',))
    else:
        R_ = O['root']; pr = sorted([z for z in R_.get('procs', []) if T - 180 <= z['start'] <= T + 300 and (not boot or z['start'] - boot > 120)], key=lambda z: abs(z['start'] - T))
        cores = [z for z in R_.get('cores', []) if T - 3600 <= z['t'] <= T + 600]
        crash = [z for z in R_.get('dump', []) if T - 3600 <= z['t'] <= T + 600]
        rc = clim(r'restart service|stop service|start service')
        if pr and not rebooted:
            w = ['Process %s on %s started at %s (UTC), %d s after the Edge booted' % (z['name'], old, iso_sp(z['start']), z['start'] - (boot or 0)) for z in pr[:6]]
            w += ['Core file %s at %s (UTC)' % (z['name'], iso_sp(z['t'])) for z in cores[:4]] + [z['line'][:200] for z in crash[:3]]
            w += ['CLI command: %s at %s (UTC) — restarted on purpose' % (z['cmd'], iso_sp(z['t'])) for z in rc] if rc else (['No restart command in the CLI audit log and a core file exists: the process probably crashed.'] if cores or crash else ['No core file and no restart command in the CLI audit log: restarted by the system (watchdog) or by a command outside the NSX CLI (inference).'])
            add('proc', 'likely', w, ('svc', 'core'))
        elif rebooted: add('proc', 'excluded', ['The whole Edge rebooted, so processes started with it. ' + ('Core files: ' + ', '.join(z['name'] for z in cores) if cores else 'No core file in /var/log/core.')], ('core',))
        else: add('proc', 'excluded', ['No Edge process (%s) started in the range and %s.' % (', '.join(KEYPROC[:6]), 'no core file in /var/log/core' if not cores else 'core files: ' + ', '.join(z['name'] for z in cores))], ('core',))
    # 데이터패스
    dpal = [z for z in AL if re.search(r'deadlock|datapath|dpdk|cpu|mempool|nic_throughput', str(z['event']) + str(z['name']), re.I) and T - 900 <= z['t'] <= T + 300]
    dpm = [m for m in M if m['edge'] == old and re.search(r'DPDK|Datapath', m['metric']) and m['first'] <= T + 60 and m['last'] >= T - 600]
    hot = [m for m in dpm if m['max'] >= 95]
    if dpal or hot: add('dp', 'likely', ['NSX alarm %s at %s (UTC)' % (z['name'], iso_sp(z['t'])) for z in dpal] + ['%s reached %s%% at %s (UTC) (Lynceus recording)' % (m['metric'], round(m['max'], 1), iso_sp(m['tmax'])) for m in hot[:4]], ('deadlock', 'dpcpu'))
    elif dpm: add('dp', 'excluded' if src['al'] else 'unknown', ['Lynceus recorded %s on %s around the failover; the highest value was %s%%.' % (dpm[0]['metric'], old, round(max(m['max'] for m in dpm), 1)), 'No datapath deadlock or datapath CPU alarm.' if src['al'] else 'NSX alarms were not read, so a datapath deadlock alarm cannot be excluded.'], ('deadlock', 'dpcpu'))
    else: add('dp', 'unknown', ['No datapath deadlock or datapath CPU alarm in NSX.' if src['al'] else 'NSX alarms were not read.', 'Lynceus did not record DPDK core usage of %s at that time, so a short saturation cannot be excluded. Record the Edge in Live or Edge Cores to keep these values.' % old], ('deadlock', 'dpcpu'))
    # 관리 작업
    adm_r = [r for r in ha if r['t'] <= T + 5 and re.search(r'admin|maint|config|upgrade|standby relocation|manual|force', (r.get('event') or '') + ' ' + (r.get('reason') or '') + ' ' + r['state'], re.I)]
    adm_c = clim(r'maintenance|set service|upgrade|failover|ha-|high-availability')
    adm_e = [z for z in (O.get('root') or {}).get('events', []) if T - 300 <= z['t'] <= T + 5 and re.search(r'maint|admin|config', z['reason'], re.I)]
    mm_now = (O.get('cluster') or {}).get('admin_state') not in (None, 'Up')
    mm_ev = mm_now or [z for z in adm_e if re.search(r'maint|admin down', z['reason'], re.I)] or [r for r in adm_r if re.search(r'maint|admin', (r.get('event') or '') + ' ' + (r.get('reason') or ''), re.I)]
    if adm_r or adm_c or adm_e or mm_now: add('admin', 'likely', squash(adm_r) + ['CLI command: %s at %s (UTC)' % (z['cmd'], iso_sp(z['t'])) for z in adm_c[:3]] + ['%s: %s' % (NSXEV.get(z['id'], z['id']), z['reason']) for z in adm_e[:3]] + (['Edge admin state is %s now' % O['cluster'].get('admin_state')] if mm_now else []), ('mm',))
    else: add('admin', 'excluded' if root_ok and h_ok else 'unknown', ([] if h_ok else [h_why]) + ['No maintenance mode, admin or configuration reason in the HA history around the failover.'] + (['No maintenance or upgrade command in the Edge CLI audit log.'] if root_ok else ['The Edge CLI audit log was not read.']), ('mm',))
    # 라우팅
    # 첫 신호: 이전 Active Edge가 Active를 잃은 첫 줄(사건 전 3분)의 이유. 라우팅은 Tier-0 · VRF에서만, 터널이 먼저 끊겼으면 그 결과로 본다
    first = sorted([r for r in ha if r['kind'] == 'state' and r['edge'] == old and r['state'] != 'Active' and T - 180 <= r['t'] <= T + 1], key=lambda r: r['t'])
    t0gw = [g for g in gws if g.get('type') in ('Tier-0', 'VRF')]
    t0lr = {g['lr'] for g in t0gw}
    rt = [r for r in first if r['lr'] in t0lr and re.search(r'routing', (r.get('event') or '') + ' ' + (r.get('reason') or ''), re.I)]
    tun_first = [r for r in first if re.search(r'tunnel|node down', (r.get('event') or '') + ' ' + (r.get('reason') or ''), re.I)]
    if tun_first and rt and tun_first[0]['t'] <= rt[0]['t']: rt = []
    rev = [z for z in (O.get('root') or {}).get('events', []) if z['id'] == 'vmwNSXRoutingStatus' and T - 300 <= z['t'] <= T + 2 and re.search(r'down', z['reason'], re.I)] if t0gw and not tun_first else []
    ral = [z for z in AL if re.search(r'routing_down|bgp_down', str(z['event']), re.I) and T - 180 <= z['t'] <= T + 5] if t0gw and not tun_first else []
    if rebooted: add('routing', 'excluded', ['%s rebooted, so its BGP sessions went down with it.' % old], ('bgpdown',))
    elif mm_ev and (rt or rev or ral):
        add('routing', 'excluded', ['%s entered maintenance mode (or was set admin down) first; its routing went down as part of that.' % old], ('mm', 'bgpdown'))
    elif rt or rev or ral:
        add('routing', 'likely' if h_ok else 'unknown', ([] if h_ok else ['The HA history of %s was not read, so it is not known whether its tunnels went down before its routing; routing down can be a result.' % old]) + squash(rt) + ['%s: %s at %s (UTC)' % (NSXEV.get(z['id'], z['id']), z['reason'], iso_sp(z['t'])) for z in rev[:3]] + ['NSX alarm %s at %s (UTC)' % (z['name'], iso_sp(z['t'])) for z in ral[:3]]
            + ['BGP %s re-established at %s (UTC)' % (z['peer'], iso_sp(z['est'])) for z in O.get('bgp', []) if z['est'] and T - 60 <= z['est'] <= T + POST][:4], ('bgpdown', 'srdown', 'routingdown'))
    elif not t0gw: add('routing', 'excluded' if src['gw'] and gws else 'unknown', ['No Tier-0 or VRF gateway took part in this failover, so BGP state does not move the Active Edge.' if src['gw'] and gws else 'The gateways of this Edge were not read, so it is not known whether a Tier-0 or VRF took part.'], ('bgpdown',))
    else: add('routing', 'excluded' if h_ok else 'unknown', ([] if h_ok else [h_why]) + (['%s lost its tunnels first (%s at %s UTC); routing went down as a result.' % (old, tun_first[0].get('reason') or tun_first[0].get('event'), iso_sp(tun_first[0]['t']))] if tun_first else ['The HA history of %s shows no Routing Down before the failover.' % old]) + (['BGP neighbors of %s now: ' % old + ', '.join('%s established since %s UTC' % (z['peer'], iso_sp(z['est'])) for z in O.get('bgp', []) if z['est'])] if any(z['est'] for z in O.get('bgp', [])) else []), ('bgpdown',))
    # 네트워크 경로
    tun = sorted([r for r in ha if re.search(r'tunnel|unreachable|bfd|device down', (r.get('event') or '') + ' ' + (r.get('reason') or ''), re.I)], key=lambda r: r['t'])
    bfdd = [(e['edge'], z) for e in E for z in e['bfd'] if z['down'] and abs(z['down'] - T) <= 300]
    alive = not rebooted and not any(x['id'] == 'proc' and x['status'] == 'likely' for x in R)
    if tun and alive:
        side = [r['edge'] for r in ha if re.search(r'tunnels down', r.get('reason') or '', re.I)]
        w = squash(tun) + ['BFD %s %s → %s went down at %s (UTC), local diagnostic %s' % (n, z['local'], z['remote'], iso_sp(z['down']), z['diag'] or '') for n, z in bfdd[:4]]
        w.append('Both Edges kept running (no reboot, no process restart).')
        dev = sorted({r['edge'] for r in ha if re.search(r'device down', r.get('reason') or '', re.I)})
        if dev: w.append('%s reported Device Down: a datapath interface (fp-eth) of that Edge lost its link. Check the vNIC connection, the port group and the host uplink first (inference).' % ', '.join(dev))
        nic = [z for e in E if e['edge'] in dev for z in ((e.get('root') or {}).get('events') or []) if z['id'] == 'vmwNSXPhysicalNicStatus' and T - 120 <= z['t'] <= T + 60]
        w += ['%s: %s at %s (UTC)' % (NSXEV.get(z['id'], z['id']), z['reason'], iso_sp(z['t'])) for z in nic[:2]]
        if side: w.append('%s reported Tunnels Down for itself: its TEP, uplink, MTU or top-of-rack side is the first place to check (inference).' % ', '.join(sorted(set(side))))
        rc_ = [z for z in cls('reconfig') if T - 300 <= z['t'] <= T + 60]
        if rc_: w.append('vCenter: %s at %s (UTC) by %s — a vNIC change can cut the Edge path.' % (rc_[0]['title'], iso_sp(rc_[0]['t']), rc_[0].get('u') or '?'))
        add('net', 'likely', w, ('bfd', 'tunnels', 'reasons'))
    elif tun: add('net', 'excluded', ['Tunnels went down because the Edge or its datapath restarted (see above), not because of the network path.'] + reasons(old)[:2], ('bfd',))
    else: add('net', 'excluded' if h_ok else 'unknown', ([] if h_ok else [h_why]) + ['No Tunnels Down, Peer Unreachable or Device Down reason in the HA history around the failover.'], ('bfd',))
    # 선점 복귀
    pre = [g for g in gws if g.get('failover') == 'Preemptive']
    if not pre: add('preempt', 'excluded' if gws else 'unknown', ['The gateways in this failover are Non-preemptive: the preferred Edge does not take Active back by itself.' if gws else 'The gateways were not read, so the failover mode is unknown.'], ('preempt',))
    else:
        prev = [r for r in hist.get('rows') or [] if r['kind'] == 'failover' and T - 3600 <= r['t'] < T - 1]
        if prev and any(g.get('pref') == new for g in pre): add('preempt', 'likely', ['%s is Preemptive with preferred Edge %s, and an earlier failover at %s (UTC) moved Active away from it.' % (pre[0]['gw'], pre[0].get('pref'), iso_sp(prev[-1]['t']))], ('preempt',))
        else: add('preempt', 'excluded', ['%s is Preemptive with preferred Edge %s, but this switchover did not return Active to it after an earlier failover.' % (pre[0]['gw'], pre[0].get('pref') or '?')], ('preempt',))
    R.sort(key=lambda r: [c[0] for c in CAUSES].index(r['id']))
    return R


def fmt_s(s):
    s = int(s or 0)
    if s >= 86400: return '%dd %dh' % (s // 86400, s % 86400 // 3600)
    if s >= 3600: return '%dh %dm' % (s // 3600, s % 3600 // 60)
    if s >= 60: return '%dm %ds' % (s // 60, s % 60)
    return '%ds' % s


# ── 영향 · 사후 점검
def impact(T, fo, hist, gws, E):
    """게이트웨이마다 전환 시간(이전 Active가 Active를 잃은 시각 → 새 Active가 된 시각)과 그 게이트웨이의 서비스"""
    rows = hist.get('rows') or []; out = []
    for g in gws:
        f_ = [r for r in fo if r['lr'] == g['lr']]
        if not f_: continue
        r = f_[0]; new = f_[-1]['to'].split(', ')[0]; old = next((z for z in r['from'].split(', ') if z and z != new), r['from'])
        if old == new or r['from'] == f_[-1]['to']:      # 일시적: 다른 Edge가 잠깐 Active라고 했다가 원래대로
            out.append({'gw': g['gw'], 'lr': g['lr'], 'type': g['type'], 'from': r['from'], 'to': f_[-1]['to'], 't': r['t'], 'start': r['t'], 'end': f_[-1]['t'], 'secs': round(f_[-1]['t'] - r['t'], 3), 'transient': True,
                        'how': 'both Edges reported Active for this time; the Active Edge did not change', 'svc': g.get('svc') or [], 'failover': g.get('failover'), 'pref': g.get('pref')})
            continue
        mine = sorted([z for z in rows if z['kind'] == 'state' and z['lr'] == g['lr'] and z['edge'] == old], key=lambda z: z['t'])
        lastA = max([z['t'] for z in mine if z['state'] == 'Active' and z['t'] <= r['t'] + 1] or [r['t'] - 600])
        lost = [z for z in mine if z['state'] != 'Active' and max(lastA, r['t'] - 600) < z['t'] <= r['t'] + 1]      # 마지막으로 Active가 된 뒤에 잃은 줄만(앞 사건의 줄은 빼고)
        gain = [z for z in rows if z['kind'] == 'state' and z['lr'] == g['lr'] and z['edge'] == new and z['state'] == 'Active' and abs(z['t'] - r['t']) <= 5]
        t0 = max(z['t'] for z in lost) if lost else None; t1 = gain[0]['t'] if gain else r['t']
        how = 'from the HA history of both Edges' if t0 else 'the old Active Edge left no record (it was down), so the start is not known'
        late = [z for z in mine if z['state'] != 'Active' and t1 < z['t'] <= t1 + 60] if not t0 else ([z for z in lost if z['t'] > t1] if t0 > t1 else [])
        if late:      # 이전 Active가 새 Active보다 늦게 Active를 놓았다: 두 Edge가 함께 Active였던 시간
            out.append({'gw': g['gw'], 'lr': g['lr'], 'type': g['type'], 'from': old, 'to': new, 't': r['t'], 'start': t1, 'end': late[0]['t'], 'secs': round(late[0]['t'] - t1, 1), 'both': True,
                        'how': '%s took Active while %s still reported Active; this is the time both were Active' % (new, old), 'svc': g.get('svc') or [], 'failover': g.get('failover'), 'pref': g.get('pref')})
            continue
        if not t0:      # 이전 Active의 HA 이력을 못 읽었다(유지보수 · 접속 불가): 그 Edge의 nsx-event.log에서 사건 직전 첫 상태 변화
            ee = [z['t'] for e in E if e['edge'] == old for z in ((e.get('root') or {}).get('events') or []) if z['id'] in ('vmwNSXClusterNodeStatus', 'vmwNSXClusterFailoverStatus', 'vmwNSXRoutingStatus') and t1 - 120 <= z['t'] <= t1]
            if ee: t0 = min(ee); how = 'from the first state change in the nsx-event.log of %s to Active' % old
        if not t0:      # 이전 Active가 기록을 남기지 못했다(재부팅 · 멈춤): 새 Active가 상대를 잃었다고 본 시각 - BFD 감지 시간을 시작으로 쓰지 않고 BFD down 시각을 쓴다
            bd = [z['down'] for e in E if e['edge'] == new for z in e['bfd'] if z['down'] and t1 - 60 <= z['down'] <= t1]
            if bd: t0 = min(bd); how = 'from the first BFD down on %s to Active' % new
        out.append({'gw': g['gw'], 'lr': g['lr'], 'type': g['type'], 'from': old, 'to': new, 't': r['t'], 'start': t0, 'end': t1, 'secs': round(t1 - t0, 1) if t0 else None, 'how': how,
                    'svc': g.get('svc') or [], 'failover': g.get('failover'), 'pref': g.get('pref')})
    return out


def postcheck(f, x, fo, E, gws_now):
    """지금: 원래 Active로 돌아왔는지, BFD · BGP, Edge 상태"""
    o = {'gws': [], 'bfd': [], 'bgp': [], 'edges': []}
    for g in gws_now:
        f_ = next((r for r in fo if r['lr'] == g['lr']), None)
        if not f_: continue
        orig = next((z for z in f_['from'].split(', ') if z and z not in f_['to'].split(', ')), f_['from'].split(', ')[0]); now = g.get('active') or []
        o['gws'].append({'gw': g['gw'], 'orig': orig, 'now': ', '.join(now) or 'None', 'back': orig in now, 'failover': g.get('failover'),
                         'note': '' if orig in now else ('Non-preemptive: Active stays on %s until the next failover or a manual switch. This is expected.' % ', '.join(now) if g.get('failover') == 'Non-preemptive' else 'Preemptive: the preferred Edge has not taken Active back yet.')})
    for e in E:
        o['edges'].append({'edge': e['edge'], 'status': e.get('status'), 'ha': (e.get('cluster') or {}).get('ha_state'), 'admin': (e.get('cluster') or {}).get('admin_state'), 'uptime': fmt_s(time.time() - e['boot']) if e.get('boot') else ''})
        for z in e['bfd']: o['bfd'].append({'edge': e['edge'], 'type': z['type'], 'local': z['local'], 'remote': z['remote'], 'state': z['state'], 'ok': str(z['state']).lower() == 'up'})
        for z in e['bgp']: o['bgp'].append({'edge': e['edge'], 'sr': z['sr'], 'peer': z['peer'], 'state': z['state'], 'ok': z['state'] == 'Established', 'since': z['est']})
    o['ok'] = all(z['back'] or z['failover'] == 'Non-preemptive' for z in o['gws']) and all(z['ok'] for z in o['bfd']) and all(z['ok'] for z in o['bgp']) and all(z['status'] in (None, 'UP') for z in o['edges'])
    return o


def vips(f, gw_paths):
    """경로 재진단 대상: 이 Gateway의 LB VIP와 DNAT 대상 주소"""
    o = []
    try:
        c = edgesr.config(f); raw = getattr(f, 'raw', None) or {}
        lbs = {x.get('path'): x.get('connectivity_path') for x in edgesr._search(f, 'LBService', [])}
        for v in raw.get('vs', []):
            if lbs.get(v.get('lb_service_path')) in gw_paths and v.get('ip_address'): o.append({'ip': v['ip_address'], 'port': (v.get('ports') or [''])[0], 'what': 'LB VIP %s' % (v.get('display_name') or '')})
        for n in edgesr._search(f, 'PolicyNatRule', []):
            if edgesr.gwpath(n.get('path')) in gw_paths and n.get('action') == 'DNAT' and n.get('destination_network') and n.get('enabled', True):
                o.append({'ip': n['destination_network'].split('/')[0], 'port': n.get('translated_ports') or '', 'what': 'DNAT %s' % (n.get('display_name') or '')})
        _ = c
    except Exception: pass
    seen = set(); return [z for z in o if not (z['ip'] in seen or seen.add(z['ip']))][:12]


def last_state(store, edges, T):
    """작업 전후 비교: 사건 전에 저장한 상태 중 이 Edge가 들어 있는 가장 최근 것"""
    d = os.path.join(store.root, 'states') if store else ''; best = None
    try:
        for n in os.listdir(d):
            if not re.match(r'^[0-9a-f]{8}\.json$', n): continue
            p = os.path.join(d, n)
            with open(p) as h: head = h.read(4096)
            m = re.search(r'"t":\s*([0-9.]+)', head); nm = re.search(r'"name":\s*"([^"]*)"', head)
            if not m: continue
            t = float(m.group(1))
            if t >= T: continue
            j = json.load(open(p)); devs = j.get('devs') or []
            if not any(e['name'] in devs for e in edges): continue
            if not best or t > best['t']: best = {'id': n[:8], 'name': (nm.group(1) if nm else j.get('name')), 't': t, 'devs': devs}
    except OSError: pass
    return best


# ── 분석 한 번
def analyze(f, x, t=None, pre=PRE, post=POST, rec=None, store=None, vc=True):
    t0 = time.time(); c = edgesr.config(f); ec, _, mnames = edgesr.membership(c, x['node']); en = edgesr.edges_by_node(f)
    edges = [f.idx[en[n]['id']] for n in mnames if n in en and en[n].get('id') in f.idx] or [x]
    if x not in edges: edges.insert(0, x)
    notes = []
    hist = edgesr.history(f, x)
    notes += hist.get('notes') or []
    notes += prep(hist, [e['name'] for e in edges])
    T = pick_time(hist, t)
    if T is None: notes.append('No failover was found in the Edge HA history, NSX alarms or Lynceus observations. The time range is centred on %s.' % ('the selected time' if t else 'now')); T = t or time.time()
    fo, T = group(hist, T)
    old, new, transient = sides(fo)
    a, b = T - pre, min(time.time(), T + post)
    with cf.ThreadPoolExecutor(6) as p:
        fE = {e['name']: p.submit(read_edge, f, e, a, b) for e in edges}
        fV = p.submit(read_vc, f, edges, a, b) if vc else None
        fG = p.submit(edgesr.gateways, f, x)
        fA = p.submit(lambda: alarms(f, {e['node'] for e in edges}, {r['lr'] for r in hist.get('gws') or []}, a, b))
        E = []
        for n, z in fE.items():
            try: E.append(z.result())
            except Exception as ex: notes.append('%s could not be read: %s' % (n, str(ex)[:160]))
        VC, vn = fV.result() if fV else ({}, ['vCenter was not read.'])
        src = {'gw': True, 'al': True}
        try: AL = fA.result()
        except Exception as ex: AL = []; src['al'] = False; notes.append('NSX alarms could not be read: %s' % str(ex)[:160])
        try: g_ = fG.result()
        except Exception as ex: g_ = {'rows': []}; src['gw'] = False; notes.append('Gateways of %s could not be read: %s' % (x['name'], str(ex)[:160]))
        if g_.get('unknown'): src['gw'] = False
    notes += vn
    for e in E: notes += e['notes']
    M = metrics(rec, edges, a - 600, b)
    gws = [r for r in g_['rows'] if r['kind'] == 'sr']
    lrname = {r['lr']: r['gw'] for r in gws}
    fgw = [g for g in gws if any(r['lr'] == g['lr'] for r in fo)]
    TL = timeline(hist, E, VC, AL, M, a, b, lrname)
    verdict = judge(T, old, new, E, VC, AL, M, hist, fgw, {n: True for n in VC}, src)
    imp = impact(T, fo, hist, fgw, E)
    pc = postcheck(f, x, fo, E, gws)
    # 이 Edge 클러스터에서 고를 수 있는 다른 사건(최근 30일)
    cand = []
    for r in sorted([r for r in failovers(hist) if r['kind'] == 'failover'], key=lambda r: -r['t']):
        if cand and abs(cand[-1]['t'] - r['t']) < 30:
            if r['gw'] not in cand[-1]['gws']: cand[-1]['gws'].append(r['gw'])
            continue
        cand.append({'t': r['t'], 'from': r['from'], 'to': r['to'], 'gws': [r['gw']], 'reason': r.get('reason')})
    st = last_state(store, edges, T)
    return {'edgefo': 1, 'edge': x['name'], 'id': x['id'], 'cluster': (ec or {}).get('display_name') or '', 'edges': [e['name'] for e in edges], 'T': T, 'a': a, 'b': b, 'old': old, 'new': new, 'transient': transient,
            'failovers': fo, 'timeline': TL[-3000:], 'verdict': verdict, 'impact': imp, 'post': pc, 'vips': vips(f, {g['path'] for g in fgw}), 'state': st, 'cand': cand[:40],
            'reads': [{'edge': e['edge'], 'root': e['root'] is not None, 'boot': e.get('boot'), 'status': e.get('status'), 'version': e.get('version'), 'notes': e['notes']} for e in E],
            'vc': {n: {k: v[k] for k in ('vm', 'host', 'power', 'vm_boot', 'host_boot', 'host_conn')} for n, v in VC.items()}, 'refs': REFS, 'notes': list(dict.fromkeys(notes)), 'ms': int((time.time() - t0) * 1000), 't': time.time(),
            '_raw': {'E': E, 'VC': VC, 'AL': AL, 'M': M, 'hist': hist, 'fgw': fgw, 'gws': gws, 'src': src}}


def sr_text(r):
    """SR 첨부용 글: 사건 · 판정 · 근거 · 영향 · 사후 점검(영어 원문, 시각 UTC)"""
    L = ['Edge failover analysis (Lynceus)', 'Edge cluster: %s · Edges: %s' % (r['cluster'], ', '.join(r['edges'])), 'Failover time (UTC): %s · Active %s → %s' % (iso_sp(r['T']), r['old'] or '?', r['new'] or '?'), '']
    L.append('Cause assessment:')
    for v in r['verdict']: L.append('  [%s] %s' % ({'likely': 'Likely', 'excluded': 'Excluded', 'unknown': 'Unknown'}[v['status']], v['title'])); L += ['      - ' + w for w in v['why']]
    L += ['', 'Impact:'] + ['  %s (%s): %s → %s, switchover %s (%s). Services: %s' % (i['gw'], i['type'], i['from'], i['to'], ('%.1f s' % i['secs']) if i['secs'] is not None else 'not measurable', i['how'], ', '.join(i['svc']) or 'none') for i in r['impact']]
    L += ['', 'After the failover (read %s UTC):' % iso_sp(r['t'])] + ['  %s: original Active %s, now %s. %s' % (g['gw'], g['orig'], g['now'], g['note']) for g in r['post']['gws']]
    L.append('  BFD sessions up: %d of %d · BGP neighbors established: %d of %d' % (sum(z['ok'] for z in r['post']['bfd']), len(r['post']['bfd']), sum(z['ok'] for z in r['post']['bgp']), len(r['post']['bgp'])))
    L += ['', 'Timeline (UTC):'] + ['  %s  %-14s %s%s' % (iso_sp(e['t']), e['lane'][:14], e['title'], (' · ' + e['detail'][:200]) if e['detail'] and e['cat'] != 'log' else '') for e in r['timeline'] if e['cat'] not in ('log',)][:400]
    if r['notes']: L += ['', 'Not read or limited:'] + ['  - ' + n for n in r['notes']]
    L += ['', 'References:'] + ['  %s %s%s' % (v['title'], v['url'], '' if v['official'] else ' (not an official statement)') for v in r['refs'].values()]
    return '\n'.join(L)


def tl_csv(r):
    b = io.StringIO(); w = csv.writer(b); w.writerow(['Time (UTC)', 'Lane', 'Category', 'Title', 'Detail', 'Severity', 'Source'])
    for e in r['timeline']: w.writerow([xlsx.csv_safe(v) for v in (iso_sp(e['t']), e['lane'], e['cat'], e['title'], e['detail'], e['sev'], e.get('src', ''))])      # 장비 이벤트 글: 수식 주입 방지(E4-05)
    return b.getvalue()


# ── 감지(상시)
DEF = {'enabled': False, 'interval': 30, 'notify': {'failover': 'critical', 'reboot': 'critical', 'split': 'critical', 'noactive': 'critical', 'preempt': 'warning', 'alarm': 'warning'}, 'group_s': 600, 'max_routers': 200}
KIND_TXT = {'failover': 'Active Edge changed', 'reboot': 'Edge rebooted (uptime reset)', 'split': 'More than one Edge is Active (split brain)', 'noactive': 'No Edge is Active', 'preempt': 'Preemptive return to the preferred Edge', 'alarm': 'NSX alarm'}
ALARM_EV = re.compile(r'gateway_failover|service_group_failover|datapath_thread_deadlocked|edge_datapath_cpu_very_high|routing_down|bgp_down|bfd_down|edge_tunnels_down|failure_domain_down|edge_nic_link_status_down|edge_service_status|application_crashed|edge_node_settings_mismatch|edge_vm_vsphere_settings_mismatch', re.I)


ACK = 'calls-confirmed-1'      # 켜기 확인 표식(설정에 함께 저장)


def paused(host):
    """NSX가 429 · 503(요청 한도)으로 답해 devices.NSX_RATE(QA C05)가 이 Manager로 가는 호출을 멈춘 동안이면 (남은 초, HTTP 코드).
    상시 감지는 그동안 이 Manager를 건너뛴다(Retry-After · 지수 백오프 규칙은 C05 하나만 쓴다)"""
    try: return devices.NSX_RATE.paused(host)
    except Exception: return 0, 0


def estimate(h, c):
    """켜기 전 확인용: 대상 수 · 주기 · 분당 예상 API 호출 수. 사용자가 켜기를 누를 때 한 번 NSX 구성을 읽는다(캐시 60초)"""
    o = {'managers': 0, 'edges': 0, 'routers': 0, 'interval': int(c['interval']), 'per_check': 0, 'per_min': 0, 'notes': []}
    for f in getattr(h, 'fabs', None) or ([h] if h else []):
        en = edgesr.edges_by_node(f)
        if not en: continue
        o['managers'] += 1; o['edges'] += len(en)
        try: cf_ = edgesr.config(f); n = len([u for u, l in cf_['lrs'].items() if l.get('edge_cluster_id') and str(l.get('router_type')) in ('TIER0', 'TIER1', 'VRF')])
        except Exception as e: n = 0; o['notes'].append('Routers could not be counted: %s' % str(e)[:120])
        o['routers'] += min(n, int(c.get('max_routers') or 200))
    per = o['edges'] + o['routers'] + o['managers']      # Edge마다 transport-node status 1 · 라우터마다 status 1 · Manager마다 열린 알람 1(페이지 1개 가정)
    o['per_check'] = per; o['config_per_min'] = 11 * o['managers']      # 구성 읽기(라우터 · Edge 클러스터 · Gateway · NAT · LB · VPN · DNS · bridge 검색)는 60초 캐시, Manager마다 약 11회
    o['per_min'] = round(per * 60.0 / max(10, o['interval']) + o['config_per_min']); return o


class Monitor:
    """NSX API만 읽어 Edge 장애 조치 신호를 잡는다. 신호 → 사건(같은 Edge 클러스터 10분 안은 한 사건) → 알림(규칙별 심각도, 끄기 가능)"""
    def __init__(self, store, fab, send=None):
        self.s, self.fab, self.send = store, fab, send
        self.stop_, self.lock, self.last, self.rot, self.err, self.tread = threading.Event(), threading.Lock(), {}, 0, '', 0
        store.q('create table if not exists foinc(id text primary key, t real, t1 real, px text, cluster text, edges text, gws text, kinds text, summary text, state text)')
        store.q('create table if not exists fosig(id integer primary key autoincrement, t real, inc text, kind text, edge text, gw text, detail text, sent text)')
        store.q('create table if not exists fomon(k text primary key, v text)')
        store.q('create table if not exists foev(id text primary key, t real, who text, inc text, edge text, tfo real, size integer, bundles text, file text, note text)')
        try: self.last = {r['k']: json.loads(r['v']) for r in store.q('select k, v from fomon')}
        except Exception: self.last = {}

    def conf(self):
        c = dict(DEF, **(self.s.get('edgefo') or {})); c['notify'] = dict(DEF['notify'], **(c.get('notify') or {}))
        if c.get('ack') != ACK: c['enabled'] = False      # EFO-07: 관리자가 호출량을 확인하고 켠 설정만 켜짐(확인 전 빌드가 저장한 enabled는 무시)
        return c

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name='edgefo-monitor').start()

    def loop(self):
        n = 0
        while not self.stop_.wait(5):
            n += 1
            c = self.conf()
            if not c['enabled'] or n % max(1, int(c['interval']) // 5): continue
            try:
                h = self.fab()
                if h: self.tick(h, c); self.err = ''
            except Exception as e: self.err = str(e)[:200]
            if n % 720 == 3: self.prune()

    def _put(self, k, v): self.last[k] = v; self.s.q('insert or replace into fomon(k, v) values(?, ?)', k, json.dumps(v))

    def tick(self, h, c, now=None):
        now = now or time.time(); sig = []
        for f in getattr(h, 'fabs', None) or [h]:
            px = getattr(f, 'px', ''); en = edgesr.edges_by_node(f)
            if not en: continue
            rem, code = paused(getattr(getattr(f, 'nsx', None), 'host', ''))
            if rem > 0: self.err = ('NSX Manager did not answer; paused for %d s' % round(rem)) if code == 'unreachable' else 'NSX answered HTTP %s; paused for %d s' % (code or 429, round(rem)); continue      # 'unreachable': 회로 차단(QA PERF10-N4)      # NSX가 429 · 503으로 쉬라고 했다: 이 Manager는 건너뛴다(C05 멈춤 공유)
            for nd, e in en.items():      # 재부팅: uptime이 줄었다(NSX가 상태를 몇 분씩 캐시하므로 '늘지 않음'은 보지 않는다)
                try:
                    ss = ((f.nsx.get('/api/v1/transport-nodes/%s/status' % nd).get('node_status') or {}).get('system_status') or {})
                    up = (ss.get('uptime') or 0) / 1000.0
                except Exception: continue
                if not up: continue
                k = 'up:%s%s' % (px, nd); p = self.last.get(k); boot = now - up
                if p and up + 30 < p['up']:      # EFO-15: uptime 감소는 다음 표본에서 같은 부팅 시각(±90초)이 다시 보일 때만 재부팅으로(캐시가 다른 Manager 노드의 예전 값 한 번은 무시)
                    if p.get('cand') and abs(p['cand'] - boot) < 90:
                        sig.append(('reboot', e['name'], '', 'Booted at %s UTC (uptime %s)' % (iso_sp(boot), fmt_s(up)), boot, px, e)); self._put(k, {'up': up, 't': now})
                    else: self._put(k, dict(p, cand=boot))
                else: self._put(k, {'up': up, 't': now})
            try: cf_ = edgesr.config(f)
            except Exception: continue
            lrs = [u for u, l in cf_['lrs'].items() if l.get('edge_cluster_id') and str(l.get('router_type')) in ('TIER0', 'TIER1', 'VRF')]
            mx = int(c.get('max_routers') or 200)
            if len(lrs) > mx: s0 = self.rot % len(lrs); lrs = (lrs + lrs)[s0:s0 + mx]; self.rot += mx
            st = edgesr.statuses(f, lrs); obs = []
            for u in lrs:
                per = (st.get(u) or {}).get('per_node_status') or []
                if not per: continue
                lr = cf_['lrs'][u]; g = cf_['gws'].get(u) or {}; name = g.get('name') or lr.get('display_name') or u[:8]
                if any(str(p.get('high_availability_status')).upper() not in ('ACTIVE', 'STANDBY') for p in per):
                    continue      # EFO-15: UNKNOWN 등(관리 평면 끊김 · Manager 재시작)은 Active 없음 · 전환이 아니다. 앞 값을 그대로 두고 다음 표본을 기다린다
                act = sorted((en.get(p.get('transport_node_id')) or {}).get('name') or p.get('transport_node_id', '')[:8] for p in per if str(p.get('high_availability_status')).upper() == 'ACTIVE')
                ec = next((z for z in cf_['ecs'] if z.get('id') == lr.get('edge_cluster_id')), {})
                for p in per: obs.append((u, name, p.get('transport_node_id'), (en.get(p.get('transport_node_id')) or {}).get('name') or '', edgesr.st_norm(p.get('high_availability_status'))))
                k = 'act:%s%s' % (px, u); prev = self.last.get(k)
                aa = str(lr.get('high_availability_mode')) == 'ACTIVE_ACTIVE'
                if len(act) > 1 and not aa and not (prev or {}).get('two'):      # EFO-15: 정상 전환 중에도 잠깐 둘이 Active일 수 있다. 다음 표본에서도 둘이면 split brain
                    self._put(k, dict(prev or {'a': act, 't': now, 'fo': None}, two=act)); continue
                if prev is not None and prev['a'] != act and not aa:
                    pref = lr.get('preferred_edge_cluster_member_index'); prefn = next((m.get('display_name') for m in ec.get('members') or [] if m.get('member_index') == pref), None) if pref is not None else None
                    if len(act) > 1: sig.append(('split', ', '.join(act), name, 'Active on %s at the same time' % ', '.join(act), now, px, {'cluster': ec.get('display_name')}))
                    elif not act: sig.append(('noactive', ', '.join(prev['a']), name, 'No Edge reports Active (was %s)' % (', '.join(prev['a']) or 'None'), now, px, {'cluster': ec.get('display_name')}))
                    else:
                        back = str(lr.get('failover_mode')) == 'PREEMPTIVE' and prefn and act == [prefn] and prev.get('fo') and now - prev['fo'] < 3600
                        sig.append(('preempt' if back else 'failover', ', '.join(act), name, 'Active %s → %s' % (', '.join(prev['a']) or 'None', ', '.join(act)), now, px, {'cluster': ec.get('display_name')}))
                if prev is None or prev['a'] != act or prev.get('two'): self._put(k, {'a': act, 't': now, 'fo': now if prev is not None and prev['a'] != act else (prev or {}).get('fo')})
            try: edgesr.observe(getattr(f, 'store', None) or self.s, obs, now)
            except Exception: pass
            try:      # 알람: 새로 열린 것만
                nodes = set(en)
                ln = {u: (cf_['gws'].get(u) or {}).get('name') or l.get('display_name') or u for u, l in cf_['lrs'].items()}
                nice = lambda d: re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', lambda m: ln.get(m.group(0)) or (en.get(m.group(0)) or {}).get('name') or m.group(0), d)      # 라우터 · 노드 UUID → 이름
                for a in f.nsx.all('/api/v1/alarms?status=OPEN'):
                    if not ALARM_EV.search(str(a.get('event_type') or '')) or a.get('node_id') not in nodes and a.get('entity_id') not in nodes and a.get('entity_id') not in cf_['lrs']: continue
                    k = 'al:%s%s' % (px, a.get('id'))
                    if k in self.last: continue
                    self._put(k, {'t': now})
                    if (a.get('_create_time') or 0) / 1000.0 < now - 3600: continue      # 감시를 켜기 전부터 열린 알람은 사건으로 만들지 않는다
                    sig.append(('alarm', a.get('node_display_name') or (en.get(a.get('node_id')) or {}).get('name') or '', '', '%s: %s' % (a.get('event_type_display_name') or a.get('event_type'), nice(a.get('description') or '')[:200]), (a.get('_create_time') or 0) / 1000.0 or now, px, {}))
            except Exception: pass
        if not getattr(self, 'warm', False):      # EFO-15: 서버를 켠 뒤 첫 확인은 기준만 잡는다(꺼져 있던 사이의 변화를 '지금' 시각의 알림으로 보내지 않는다)
            self.warm = True; sig = []
        for z in sig: self.record(*z, conf=c)
        self.tread = now
        return sig

    def record(self, kind, edge, gw, detail, t, px, extra, conf=None):
        c = conf or self.conf(); cl = (extra or {}).get('cluster') or ''
        with self.lock:
            r = self.s.q("select * from foinc where state='open' and px=? and t1>=? and t>=? order by t1 desc limit 1", px, t - c['group_s'], t - 3 * c['group_s'])      # 이어지는 신호도 사건 시작에서 30분까지만 묶는다
            if r and (not cl or not r[0]['cluster'] or r[0]['cluster'] == cl):
                i = r[0]['id']; ks = sorted(set(json.loads(r[0]['kinds']) + [kind])); es = sorted(set(json.loads(r[0]['edges']) + [z for z in edge.split(', ') if z])); gs = sorted(set(json.loads(r[0]['gws']) + ([gw] if gw else [])))
                self.s.q('update foinc set t1=?, kinds=?, edges=?, gws=?, cluster=? where id=?', max(t, r[0]['t1']), json.dumps(ks), json.dumps(es), json.dumps(gs), r[0]['cluster'] or cl, i); new = kind not in json.loads(r[0]['kinds'])
            else:
                i = 'i' + secrets.token_hex(6); new = True
                self.s.q('insert into foinc(id, t, t1, px, cluster, edges, gws, kinds, summary, state) values(?,?,?,?,?,?,?,?,?,?)', i, t, t, px, cl, json.dumps([z for z in edge.split(', ') if z]), json.dumps([gw] if gw else []), json.dumps([kind]), '%s: %s' % (KIND_TXT[kind], detail)[:300], 'open')
            sid = self.s.x('insert into fosig(t, inc, kind, edge, gw, detail, sent) values(?,?,?,?,?,?,?)', t, i, kind, edge, gw, detail[:500], '')
        sev = c['notify'].get(kind)
        if sev and sev != 'off' and new and self.send:      # 같은 사건의 같은 종류는 한 번만 보낸다
            txt = 'Edge failover %s: %s%s%s at %s UTC. Open Edge › Failover analysis in Lynceus.' % (KIND_TXT[kind], (gw + ' · ') if gw else '', edge, (' · ' + detail) if detail else '', iso_sp(t))
            try: res = self.send(txt, {'id': 'edgefo-' + kind, 'obj': '', 'name': 'Edge failover', 'metric': KIND_TXT[kind], 'op': '', 'val': 0, 'hold': 0, 'sev': sev}, 'edgefo.' + kind, {'id': sid, 't': t, 'value': None})
            except Exception as e: res = 'Not sent: %s' % str(e)[:120]
            self.s.q('update fosig set sent=? where id=?', str(res or 'No delivery is set up (Administration › Settings › Alert delivery)')[:300], sid)
        return i

    def close_old(self, now=None):
        now = now or time.time(); self.s.q("update foinc set state='closed' where state='open' and t1<?", now - 3600)

    def incidents(self, n=200):
        self.close_old()
        L = self.s.q('select * from foinc order by t desc limit ?', n)
        for r in L:
            for k in ('edges', 'gws', 'kinds'): r[k] = json.loads(r[k] or '[]')
            r['signals'] = self.s.q('select t, kind, edge, gw, detail, sent from fosig where inc=? order by t limit 50', r['id'])
        return L

    def prune(self, days=90):
        lim = time.time() - 86400 * days
        self.s.q('delete from fosig where t<?', lim); self.s.q('delete from foinc where t1<?', lim)
        for k in [k for k, v in self.last.items() if k.startswith('al:') and v.get('t', 0) < lim]: self.last.pop(k, None); self.s.q('delete from fomon where k=?', k)

    def delete(self, ids=None, all_=False):
        if all_: n = (self.s.q('select count(*) n from foinc') or [{'n': 0}])[0]['n']; self.s.q('delete from foinc'); self.s.q('delete from fosig'); return n
        n = 0
        for i in [str(i) for i in ids or []][:500]:
            if re.match(r'^i[0-9a-f]{12}$', i): n += len(self.s.q('select 1 from foinc where id=?', i)); self.s.q('delete from foinc where id=?', i); self.s.q('delete from fosig where inc=?', i)
        return n


# ── 증적 보존
EVMAX = 200 << 20


def host_logs(f, hosts, a, b):
    """관련 ESX 호스트의 vmkernel · vobd · hostd · fdm 로그 중 시각 범위만(호스트 root SSH, 조회 전용, 파일마다 최대 3,000줄). {호스트 이름: 글}"""
    o = {}; A, B = shlex.quote(iso(a)), shlex.quote(iso(b))
    flt = "awk -v a=%s -v b=%s '{t=substr($0,1,19); if (t>=a && t<=b) print}'" % (A, B)
    for hn, ip in hosts:
        cmd = '; '.join('echo "===== %s"; for f in $(ls -t /var/run/log/%s* 2>/dev/null | head -3); do case $f in *.gz) zcat $f;; *) cat $f;; esac; done | %s | tail -n 3000' % (n, n, flt) for n in ('vmkernel', 'vobd', 'hostd', 'fdm', 'vmksummary'))
        try: o[hn] = f.ssh('host', ip).run(cmd, timeout=120, ok=None)      # 여러 로그 파일을 이은 명령(없는 파일은 정상)
        except Exception as e: o[hn] = 'Not read: %s' % str(e)[:200]
    return o


def ev_dir(store): d = os.path.join(store.root, 'edgefo'); os.makedirs(d, mode=0o700, exist_ok=True); return d


def evidence(f, x, r, store, who, hosts=True):
    """사건 증적 묶음(zip): SR 첨부 글 · 타임라인(CSV · JSON) · 판정 · vCenter 이벤트 · 두 Edge의 로그 범위 · 관련 호스트 로그 범위"""
    raw = r.get('_raw') or {}; i = 'e' + secrets.token_hex(6); p = os.path.join(ev_dir(store), i + '.zip')
    store.room(EVMAX) if hasattr(store, 'room') else None
    hl = {}
    if hosts:
        H = []
        for n, v in (raw.get('VC') or {}).items():
            h = next((z for z in f.idx.values() if z.get('kind') == 'host' and z.get('name') == v.get('host') and z.get('ip')), None)
            if h and (v['host'], h['ip']) not in H: H.append((v['host'], h['ip']))
        hl = host_logs(f, H, r['a'], r['b']) if H else {}
    pub = {k: v for k, v in r.items() if k != '_raw'}
    try:
        with zipfile.ZipFile(p + '.tmp', 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('summary-for-SR.txt', sr_text(pub)); z.writestr('timeline.csv', tl_csv(pub)); z.writestr('analysis.json', json.dumps(pub, ensure_ascii=False, indent=1, default=str))
            z.writestr('vcenter-events.json', json.dumps(raw.get('VC') or {}, ensure_ascii=False, indent=1, default=str)); z.writestr('nsx-alarms.json', json.dumps(raw.get('AL') or [], ensure_ascii=False, indent=1, default=str))
            for e in raw.get('E') or []:
                R = e.get('root') or {}
                L = ['# %s (%s) · range %s – %s UTC' % (e['edge'], e['ip'], iso_sp(r['a']), iso_sp(r['b'])), '# boot %s UTC' % (iso_sp(e['boot']) if e.get('boot') else 'not read')]
                L += ['', '## BFD sessions (get bfd-sessions)'] + ['%s %s -> %s state=%s last_down=%s last_up=%s diag=%s/%s' % (b['type'], b['local'], b['remote'], b['state'], iso_sp(b['down']) if b['down'] else '', iso_sp(b['up']) if b['up'] else '', b['diag'], b['rdiag']) for b in e['bfd']]
                L += ['', '## BGP neighbors'] + ['%s %s %s since %s' % (b['sr'], b['peer'], b['state'], iso_sp(b['est']) if b['est'] else '') for b in e['bgp']]
                L += ['', '## get core-dumps', e.get('core_cli') or '', '', '## /var/log/core (list only)'] + ['%s %d bytes %s' % (c['name'], c['size'], iso_sp(c['t'])) for c in R.get('cores', [])]
                L += ['', '## Key processes (start time UTC)'] + ['%s pid %d started %s' % (c['name'], c['pid'], iso_sp(c['start'])) for c in R.get('procs', [])]
                for k, t in (('events', 'nsx-event.log'), ('syslog', 'syslog (warnings, errors, process and reboot lines)'), ('kern', 'kern.log'), ('cli', 'NSX CLI audit (changes only)'), ('dump', 'dumpcore.log')):
                    L += ['', '## ' + t] + [(json.dumps(z, ensure_ascii=False, default=str) if k == 'events' else z.get('line', '')) for z in R.get(k, [])]
                L += ['', '## Not read'] + e['notes']
                z.writestr('edge-%s.txt' % re.sub(r'[^\w.-]', '_', e['edge']), '\n'.join(L))
            for hn, t in hl.items(): z.writestr('host-%s.txt' % re.sub(r'[^\w.-]', '_', hn), t)
        if os.path.getsize(p + '.tmp') > EVMAX: os.unlink(p + '.tmp'); raise ValueError('The evidence file would be larger than %d MB' % (EVMAX >> 20))
        os.replace(p + '.tmp', p)
    except OSError as e:
        try: os.unlink(p + '.tmp')
        except OSError: pass
        raise ValueError('The evidence could not be saved: %s' % (e.strerror or e))
    store.q('insert into foev(id, t, who, inc, edge, tfo, size, bundles, file, note) values(?,?,?,?,?,?,?,?,?,?)', i, time.time(), who, '', x['name'], r['T'], os.path.getsize(p), '[]', i + '.zip', json.dumps({'hosts': list(hl), 'edges': r['edges']}))
    return i


def ev_list(store):
    L = store.q('select * from foev order by t desc limit 200')
    for z in L: z['bundles'] = json.loads(z['bundles'] or '[]'); z['note'] = json.loads(z['note'] or '{}'); z['T'] = z.pop('tfo', None)
    return L


def ev_delete(store, i):
    if not re.match(r'^e[0-9a-f]{12}$', str(i)): raise ValueError('Evidence not found')
    try: os.unlink(os.path.join(ev_dir(store), i + '.zip'))
    except OSError: pass
    store.q('delete from foev where id=?', i)
    return True


def tab(f, x):
    """Edge 개체 탭 'Failover analysis' — 장비를 읽지 않는다. 화면(edgefo.js)이 분석 API를 부른다"""
    ctl = edgesr.Ctl()      # QA UX7-N3: NSX 무응답 때 275초 뒤 빈 결과 → 기한(45초) 안에 알 수 없음 · 이유 · 할 일
    with ctl.bind(): c = edgesr.config(f, ctl)
    ec, _, mn = edgesr.membership(c, x['node'])
    unk = [{'part': 'NSX Manager', 'why': ctl.nsx or (ctl.why() if ctl.late() or c.get('halted') else (edgesr.squash(c['err']) or ['no answer'])[0]), 'act': edgesr.NSX_ACT}] if c.get('cut') and not ec else []
    return {'edgefo': 1, 'id': x['id'], 'edge': x['name'], 'node': x['node'], 'cluster': (ec or {}).get('display_name') or x.get('cluster') or '', 'members': sorted(mn.values()), 't': time.time(), 'unk': unk, 'partial': bool(unk)}


# ── 서버 경로
MON = None
_AC = {}


def enabled():
    """기능 스위치: 환경 변수 NT_FEATURE_EDGEFO=0(또는 false · off · no)이면 Failover analysis 탭 · #obj/<id>/fo 진입 · /api/edgefo/* 라우트 · 상시 감지를 모두 끈다. 기본 꺼짐(1.0.0.0), 다음 업데이트 예정 — 켜려면 NT_FEATURE_EDGEFO=1(deploy 서비스에도 0)"""
    return os.environ.get('NT_FEATURE_EDGEFO', '0').strip().lower() not in ('0', 'false', 'off', 'no')


def routes(app, need, ctx):
    """server.py: edgefo.routes(a, need, ctx) — ctx: fab(), hub(), off(), store, J, rec, bun(who, targets, admin), send(text, r, state, ev), ai"""
    global MON
    if not enabled(): return      # 스위치 꺼짐: 라우트를 등록하지 않는다(404), 감지도 시작하지 않는다
    J, off, S = ctx['J'], ctx['off'], ctx['store']
    MON = Monitor(S, ctx['hub'], ctx.get('send')); MON.start()

    def obj(r, i=None):
        f = ctx['fab'](); x = f.idx.get(i or r.query.get('id') or '')
        if not x or x.get('kind') != 'edge': raise ValueError('Edge not found. Sync the inventory')
        return f.of(x), x

    def run(fb, x, t, pre, post):
        k = (x['id'], round(t or 0), pre, post)
        z = _AC.get(k)
        if z and time.time() - z[0] < 60: return z[1]
        r = analyze(fb, x, t, pre, post, ctx.get('rec'), S)
        _AC[k] = (time.time(), r)
        for kk in [kk for kk, v in _AC.items() if time.time() - v[0] > 600]: _AC.pop(kk, None)
        return r

    def num(v, d, lo, hi):
        try: return max(lo, min(hi, float(v)))
        except (TypeError, ValueError): return d

    @need('viewer')
    async def an(r):
        fb, x = obj(r); t = num(r.query.get('t'), 0, 0, 4e9) or None
        pre, post = num(r.query.get('pre'), PRE, 300, 6 * 3600), num(r.query.get('post'), POST, 300, 6 * 3600)
        if r.query.get('fresh') == '1': _AC.pop((x['id'], round(t or 0), pre, post), None)
        res = await off(run, fb, x, t, pre, post)
        out = {k: v for k, v in res.items() if k != '_raw'}
        ai = ctx.get('ai')
        if ai and hasattr(ai, 'remember'):      # AI 어시스턴트 SR 요약의 근거로 쓸 수 있게(사용자별 최근 근거)
            try:
                lk = [v['title'] for v in res['verdict'] if v['status'] == 'likely']
                ai.remember(r['u']['name'], {'uid': 'fo%x' % int(res['T']), 'eid': '', 'tool': 'screen:edgefo', 'args': {'edge': x['name']}, 't': time.time(), 'ms': res['ms'], 'nav': {'page': 'obj'}, 'hash': '#obj/%s/fo' % x['id'],
                                                 'summary': 'Edge failover analysis %s at %s UTC: %s' % (res['cluster'], iso_sp(res['T']), '; '.join(lk) or 'no likely cause'), 'ok': True, 'flagged': 0, 'data': {'summary': sr_text(out)[:12000]}})
            except Exception: pass
        return J(out)

    def wpx(): return (ctx.get('wpx') or (lambda: None))()      # 지금 세계의 Fabric 표시(세계가 없으면 None)

    def mine_inc(L):
        px = wpx()
        return L if px is None else [z for z in L if (z.get('px') or '') == px]

    def mine_ev(L, incs=None):
        """지금 세계의 증적: 사건이 있으면 그 사건의 세계, 없으면 Edge 이름으로(server.wrec)"""
        if wpx() is None: return L
        ok = {z['id'] for z in mine_inc(incs if incs is not None else MON.incidents(500))}; al = {z['id'] for z in (incs if incs is not None else MON.incidents(500))}
        wr = ctx.get('wrec') or (lambda d: True)
        return [z for z in L if ((z.get('inc') in ok) if z.get('inc') in al else wr({'edge': z.get('edge')}))]

    @need('viewer')
    async def inc(r):
        c = MON.conf(); I = await off(MON.incidents)      # QA A-12: 지금 세계의 사건 · 증적만
        return J({'incidents': mine_inc(I), 'conf': c, 'kinds': KIND_TXT, 'last': MON.tread, 'err': MON.err, 'evidence': mine_ev(await off(ev_list, S))})

    @need('admin')
    async def conf(r):
        b = await r.json(); c = MON.conf(); u = r['u']['name']; was = c['enabled']
        if 'interval' in b: c['interval'] = int(num(b['interval'], 30, 10, 600))
        if 'enabled' in b:
            on = bool(b['enabled'])
            if on and (not was or 'interval' in b and c['interval'] != MON.conf()['interval']) and not b.get('confirm'):      # 켜기(또는 주기 변경) 전: 대상 수 · 주기 · 분당 호출 수를 보이고 확인을 받는다
                return J({'need_confirm': 1, 'estimate': await off(estimate, ctx['hub'](), c), 'conf': MON.conf()})
            c['enabled'] = on; c['ack'] = ACK if on else c.get('ack')
        for k, v in (b.get('notify') or {}).items():
            if k in KIND_TXT and v in ('off', 'info', 'warning', 'critical'): c['notify'][k] = v
        S.put('edgefo', c); S.audit(u, 'edgefo.settings', enabled=c['enabled'], interval=c['interval'], notify=c['notify']); return J(c)

    @need('operator')
    async def evid(r):
        b = await r.json(); fb, x = obj(r, str(b.get('id') or '')); u = r['u']['name']; adm = r['adm']('trace')
        t = num(b.get('t'), 0, 0, 4e9) or None; pre, post = num(b.get('pre'), PRE, 300, 6 * 3600), num(b.get('post'), POST, 300, 6 * 3600)
        res = await off(run, fb, x, t, pre, post)
        i = await off(evidence, fb, x, res, S, u, bool(b.get('hosts', True)))
        out = {'id': i, 'bundles': [], 'bundle_err': ''}
        if b.get('bundles') and ctx.get('bun'):
            f = ctx['fab'](); tg = [{'kind': 'edge', 'id': f.idx[n]['id']} for n in [z['id'] for z in f.idx.values() if z.get('kind') == 'edge' and z['name'] in res['edges']]]
            try: z = await off(ctx['bun'], u, tg, adm); out['bundles'] = z.get('ids') or []
            except Exception as e: out['bundle_err'] = str(e)[:300]
            S.q('update foev set bundles=? where id=?', json.dumps(out['bundles']), i)
        S.audit(u, 'edgefo.evidence', id=i, edge=x['name'], t=iso_sp(res['T']), bundles=out['bundles'], bundle_error=out['bundle_err'])
        return J(out)

    @need('viewer')
    async def evget(r):
        i = r.match_info['eid']
        if not re.match(r'^e[0-9a-f]{12}$', i): raise ValueError('Evidence not found')
        p = os.path.join(ev_dir(S), i + '.zip')
        if not os.path.exists(p) or not mine_ev([z for z in await off(ev_list, S) if z['id'] == i]): raise ValueError('Evidence not found')
        from aiohttp import web
        S.audit(r['u']['name'], 'edgefo.evidence.download', id=i)
        return web.FileResponse(p, headers={'Content-Disposition': 'attachment; filename="lynceus-edge-failover-%s.zip"' % i})

    @need('operator')
    async def evdel(r):
        b = await r.json(); u = r['u']['name']; i = str(b.get('id') or '')
        row = S.q('select who from foev where id=?', i)
        if not row or not mine_ev([z for z in await off(ev_list, S) if z['id'] == i]): raise ValueError('Evidence not found')
        if row[0]['who'] != u and not r['adm']('trace'): return J({'error': 'Only the person who collected it or an administrator can delete this evidence'}, 403)
        await off(ev_delete, S, i); S.audit(u, 'edgefo.evidence.delete', id=i); return J({'ok': 1})

    @need('admin')
    async def idel(r):
        b = await r.json(); d = b.get('delete')
        if wpx() is not None:      # 세계가 있으면 그 세계의 사건만 지운다(모두 지우기도 지금 세계 것만 — QA A-12)
            vis = {z['id'] for z in mine_inc(await off(MON.incidents, 100000))}; d = sorted(vis) if d == 'all' else [z for z in (d or []) if z in vis]
        n = await off(MON.delete, None if d == 'all' else d, d == 'all'); S.audit(r['u']['name'], 'edgefo.incident.delete', n=n); return J({'ok': 1, 'n': n})

    @need('viewer')
    async def srtxt(r):
        fb, x = obj(r); t = num(r.query.get('t'), 0, 0, 4e9) or None; pre, post = num(r.query.get('pre'), PRE, 300, 6 * 3600), num(r.query.get('post'), POST, 300, 6 * 3600)
        res = await off(run, fb, x, t, pre, post); out = {k: v for k, v in res.items() if k != '_raw'}
        from aiohttp import web
        if r.query.get('fmt') == 'csv': return web.Response(text=tl_csv(out), content_type='text/csv', headers={'Content-Disposition': 'attachment; filename="edge-failover-timeline.csv"'})
        return web.Response(text=sr_text(out), content_type='text/plain', headers={'Content-Disposition': 'attachment; filename="edge-failover-summary.txt"'})

    g, p = app.router.add_get, app.router.add_post
    g('/api/edgefo/analyze', an); g('/api/edgefo/incidents', inc); p('/api/edgefo/settings', conf); p('/api/edgefo/evidence', evid)
    g('/api/edgefo/evidence/{eid}', evget); p('/api/edgefo/evidence/delete', evdel); p('/api/edgefo/incidents/delete', idel); g('/api/edgefo/export', srtxt)
