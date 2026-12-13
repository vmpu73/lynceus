"""Live Logs catalogue — which log files a TAM can stream or load from each kind of device, and the safe way to reach them.

Device kinds and how Lynceus reaches them (all read-only):
  edge  NSX Edge VM / Bare Metal Edge   SSH as root (Edge root login, existing)            files under /var/log
  host  ESXi 8 transport node          SSH as root (ESX root login, existing)             files under /var/run/log (= /var/log = /scratch/log)
  vm    one virtual machine            vCenter API finds its log directory, then ESX root on the host that runs it
  mgr   NSX Manager node               NSX API with the registered NSX account:            GET /api/v1/cluster/<node>/node/logs[/<name>/data]
                                         list + byte Range reads, no shell
  vc    vCenter Server appliance       SSH as root — OFF by default (setting vc_ssh). Needs an owner decision.

Safety rules (unit-tested in tests/logcat/test_logcat.py):
  * Only catalogue entries, files inside the per-kind allowlist (ALLOW), or a VM's own vmware.log can be opened.
  * Paths are checked twice: the requested path against ALLOW (no '..', no shell characters, no binary files),
    then the device's `readlink -f` result against REAL (a symlink cannot lead outside the log directories).
  * Commands are fixed templates (stat, readlink, tail, zcat | tail -c, grep -F, and the two fixed 'cmd' entries).
    Paths always go through shlex.quote. Nothing deletes, truncates or writes on a device.
  * Byte limits: history loads are capped at LOAD_MB_MAX, merged streams at MERGE_MAX sources.

The catalogue is data: add a row to CAT (dev, key, cat, name, path, fmt, desc, v, ref). `v` is
'lab' (seen in a test environment on 2026-12-05), 'doc' (in a Broadcom document, not seen in testing) or 'inference'.
"""
import posixpath, re, shlex, threading, time, zlib

MERGE_MAX, LOAD_MB_MAX, LOAD_MB_DEF, HIST_LINES = 6, 25, 5, 200
MGR_POLL = 5          # s between NSX API polls for Manager logs
INV_TTL = 20          # s an inventory listing is reused

LOGIN = {'edge': 'edgeroot', 'host': 'host', 'vm': 'host', 'mgr': 'nsxapi', 'vc': 'vcroot'}
LOGIN_NAME = {'edgeroot': 'Edge root (SSH)', 'host': 'ESX root (SSH)', 'nsxapi': 'NSX account (NSX API, read-only)', 'vcroot': 'vCenter root (SSH, off by default)'}
CATS = ('Firewall', 'Load balancing', 'Routing', 'Datapath', 'HA', 'Management', 'Security', 'Storage/vSAN', 'System', 'Per-VM', 'Other')

REFS = {
    'nsx-log': ('NSX 4.2 Log Messages and Error Codes', 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/operations-and-management/log-messages-and-error-codes.html'),
    'nsx-bundle': ('NSX 4.2 Understanding Support Bundle File Paths', 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/operations-and-management/understanding-support-bundle-file-paths.html'),
    'kb317683': ('KB 317683 Troubleshooting NSX disk space related issues', 'https://knowledge.broadcom.com/external/article/317683'),
    'kb376813': ('KB 376813 Troubleshooting NSX Installation Operations', 'https://knowledge.broadcom.com/external/article/376813'),
    'kb381955': ('KB 381955 Troubleshooting NSX Host Agents', 'https://knowledge.broadcom.com/external/article/381955'),
    'gfw': ('NSX 4.0 Gateway Firewall Packet Logs', 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-0/administration-guide/security/gateway-firewall/gateway-firewall-packet-logs.html'),
    'dfw': ('NSX 4.1 Distributed Firewall Packet Logs', 'https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-1/administration-guide/security/distributed-firewall/firewall-packet-logs.html'),
    'kb431735': ('KB 431735 Understanding DFW packet logging', 'https://knowledge.broadcom.com/external/article/431735'),
    'kb376344': ('KB 376344 Troubleshooting NSX Native Load Balancer', 'https://knowledge.broadcom.com/external/article/376344'),
    'kb377739': ('KB 377739 NSX IDS/IPS logs on ESXi', 'https://knowledge.broadcom.com/external/article/377739'),
    'esx-loc': ('vSphere 8.0 ESXi Log File Locations', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-security/securing-esxi-hosts/managing-esxi-log-files/esxi-log-file-locations.html'),
    'kb306962': ('KB 306962 Location and Contents of ESXi log files', 'https://knowledge.broadcom.com/external/article/306962'),
    'kb421596': ('KB 421596 ESXi Log File Formats introduced from vSphere ESXi 8.0', 'https://knowledge.broadcom.com/external/article/421596'),
    'kb312194': ('KB 312194 Location and Contents of vCenter Server log files', 'https://knowledge.broadcom.com/external/article/312194'),
    'kb381709': ('KB 381709 Diagnostics for VCF: vCenter Appliance Health: Services', 'https://knowledge.broadcom.com/external/article/381709'),
    'kb313077': ('KB 313077 vCenter log disk full', 'https://knowledge.broadcom.com/external/article/313077'),
}


def E(dev, key, cat, name, path, fmt, desc, v='lab', ref='', **k):
    return dict(dev=dev, key=key, cat=cat, name=name, path=path, fmt=fmt, desc=desc, v=v, ref=[r for r in ref.split() if r], **k)


# ───────────────────────── NSX Edge (root, /var/log). Views with grep= read /var/log/syslog through fixed-string filters.
_SL = '/var/log/syslog'
CAT = [
    E('edge', 'syslog', 'System', 'syslog', _SL, 'nsx5424', 'Use it first: every NSX Edge service (datapath, nsxa, LB, routing agent, nestdb, proxy) logs here.', ref='nsx-log nsx-bundle'),
    E('edge', 'kern', 'System', 'kern.log', '/var/log/kern.log', 'nsx5424', 'Use it when the Edge VM shows NIC, driver, OOM-killer or kernel panic symptoms.'),
    E('edge', 'dmesg', 'System', 'Kernel ring buffer (dmesg)', '', 'plain', 'Use it right after a reboot or a vNIC/DPDK problem; shows messages not yet written to kern.log.', cmd={'follow': "sh -c 'dmesg | tail -n 200; exec dmesg -W'", 'load': 'dmesg'}),
    E('edge', 'nsx_event', 'HA', 'NSX events (nsx-event.log)', '/var/log/nsx-event.log', 'nsx5424pri', 'Use it when an Edge failover, tunnel or service-router state change needs its exact time.'),
    E('edge', 'ha', 'HA', 'Edge HA and failover (syslog view)', _SL, 'nsx5424', 'Use it when the active/standby role of a Tier-0/Tier-1 SR flips.', grep=['s2comp="ha-cluster"', 's2comp="ha-fsm"', 's2comp="app-ha"', 's2comp="appha-']),
    E('edge', 'gfw', 'Firewall', 'Gateway firewall packet log', '/var/log/firewallpkt.log', 'nsxgfw', 'Use it when a gateway firewall rule with logging enabled must show what it passed, dropped or NATed.', ref='gfw'),
    E('edge', 'fw_dp', 'Firewall', 'Gateway firewall datapath events (syslog view)', _SL, 'nsx5424', 'Use it when firewall rules are not realised on the Edge datapath or firewall sync between Edges fails.', grep=['s2comp="firewalldp"', 's2comp="firewall-sync"']),
    E('edge', 'lb_access', 'Load balancing', 'LB access log (syslog view)', _SL, 'nsxlbacc', 'Use it when a virtual server with Access Log enabled must show each request and its HTTP status.', ref='kb376344', grep=['s2comp="access"']),
    E('edge', 'lb_events', 'Load balancing', 'LB service events (syslog view)', _SL, 'nsx5424', 'Use it when a load balancer, pool member or health monitor changes state.', ref='kb376344', grep=['subcomp="lb"', ' LB [', 'LOAD-BALANCER']),
    E('edge', 'lb_acc_all', 'Load balancing', 'LB access log (lb/access.log)', '/var/log/lb/access.log', 'nginx', 'Use it to see the nginx access lines without the syslog header (includes the Edge status polling).'),
    E('edge', 'lb_vs_acc', 'Load balancing', 'LB access log per virtual server', '/var/log/lb/*/logs/access-*.log', 'nginx', 'Use it when the per-virtual-server access file is filled (4.2 support bundle: acess_vipid.log).', ref='nsx-bundle', glob=r'^/var/log/lb/[0-9a-f-]{36}/logs/acc?ess[-_][\w.-]+\.log$'),
    E('edge', 'lb_err', 'Load balancing', 'LB error log (per load balancer)', '/var/log/lb/*/logs/error.log', 'nginxerr', 'Use it for 502/503/504, upstream timeouts and TLS handshake errors; the level is set per load balancer (Info or Debug).', v='doc', ref='kb376344 nsx-bundle', glob=r'^/var/log/lb/[0-9a-f-]{36}/logs/error\.log$'),
    E('edge', 'lb_err_all', 'Load balancing', 'LB error log (lb/error.log)', '/var/log/lb/error.log', 'nginxerr', 'Use it when the per-load-balancer error.log does not exist.'),
    E('edge', 'lb_conf', 'Load balancing', 'LB configuration build (lbconf_gen.log)', '/var/log/lb/*/lbconf_gen.log', 'pylog', 'Use it when an LB change is accepted in NSX but not applied on the Edge.', ref='kb376344', glob=r'^/var/log/lb/[0-9a-f-]{36}/lbconf_gen\.log$'),
    E('edge', 'frr', 'Routing', 'FRR routing (frr.log)', '/var/log/frr/frr.log', 'frr', 'Use it when BGP/OSPF sessions flap or routes are missing on the Tier-0.', ref='nsx-bundle kb317683'),
    E('edge', 'frr_adv', 'Routing', 'BGP advertised routes', '/var/log/frr/bgp_adv_routes.log', 'plain', 'Use it to see which prefixes the Edge advertised to each BGP neighbour.'),
    E('edge', 'frr_conf', 'Routing', 'FRR configuration push (rcpm/frr-config.log)', '/var/log/rcpm/frr-config.log', 'nsx5424', 'Use it when a routing change from NSX does not reach FRR.', ref='nsx-bundle'),
    E('edge', 'frr_reload', 'Routing', 'FRR reload (rcpm/frr-reload.log)', '/var/log/rcpm/frr-reload.log', 'plain', 'Use it when FRR reloads fail or take long after a routing change.', ref='nsx-bundle'),
    E('edge', 'bfd', 'Routing', 'BFD sessions (syslog view)', _SL, 'nsx5424', 'Use it when BFD to a BGP peer or between Edges goes down.', grep=['s2comp="bfd"', 'rcpm-bfd', 'rcpm-active-bfd', 'rcpm-db-bfd']),
    E('edge', 'routing', 'Routing', 'Routing agent (syslog view)', _SL, 'nsx5424', 'Use it when route realisation (rcpm, nsxa routing) lags or fails.', grep=['subcomp="rcpm"', 's2comp="routing"', 'subcomp="frr-config"', ' bgpd ', ' zebra ', ' watchfrr ']),
    E('edge', 'dp', 'Datapath', 'Datapath (datapathd, syslog view)', _SL, 'nsx5424', 'Use it for DPDK datapath events: ARP, neighbour, lrouter, tunnels, flow cache, firewall in the fast path.', grep=['subcomp="datapathd"']),
    E('edge', 'dp_stats', 'Datapath', 'Datapath statistics (dp-stats.log)', '/var/log/vmware/dp-stats.log', 'plain', 'Use it to see datapath core usage and drops over time (periodic JSON blocks).'),
    E('edge', 'top_cpu', 'System', 'Top CPU processes (top-cpu.log)', '/var/log/vmware/top-cpu.log', 'plain', 'Use it when the Edge CPU was high in the past and you need the process at that time.'),
    E('edge', 'top_mem', 'System', 'Top memory processes (top-mem.log)', '/var/log/vmware/top-mem.log', 'plain', 'Use it when the Edge ran out of memory in the past.'),
    E('edge', 'nsxa', 'Management', 'Edge agent nsxa (syslog view)', _SL, 'nsx5424', 'Use it when configuration from the Manager/CCP is not realised on the Edge.', grep=['subcomp="nsxa"']),
    E('edge', 'nestdb', 'Management', 'nestdb (syslog view)', _SL, 'nsx5424', 'Use it when the local configuration database on the Edge reports errors.', grep=['subcomp="nsx-nestdb"']),
    E('edge', 'proxy', 'Management', 'nsx-proxy and MP client (syslog view)', _SL, 'nsx5424', 'Use it when the Edge loses its connection to the Manager or controller (APH).', grep=['subcomp="nsx-proxy"', 'subcomp="mpa-client"']),
    E('edge', 'opsagent', 'Management', 'nsx-opsagent and nsx-sha (syslog view)', _SL, 'nsx5424', 'Use it when alarms or health checks from the Edge are wrong or missing.', grep=['subcomp="opsagent"', 'subcomp="nsx-sha"', 'subcomp="agg-service"']),
    E('edge', 'join_mp', 'Management', 'Join to Manager (join_mp.log)', '/var/log/join_mp.log', 'plain', 'Use it when the Edge failed to register with the NSX Manager.', ref='nsx-bundle kb376813'),
    E('edge', 'api', 'Management', 'Edge local API (nvpapi/api_server.log)', '/var/log/nvpapi/api_server.log', 'pylog', 'Use it when Edge node API calls (services, logging, support bundle) fail.', ref='kb317683'),
    E('edge', 'api_acc', 'Management', 'Edge local API access (nvpapi/api_access.log)', '/var/log/nvpapi/api_access.log', 'plain', 'Use it to see who called the Edge node API and the status returned.'),
    E('edge', 'dns', 'Management', 'DNS forwarder (dns/debug.log)', '/var/log/dns/debug.log', 'pylog', 'Use it when the Tier-1/Tier-0 DNS forwarder does not answer or forwards to the wrong upstream.', ref='nsx-bundle'),
    E('edge', 'dns_cli', 'Management', 'DNS forwarder CLI (dns/cli.log)', '/var/log/dns/cli.log', 'pylog', 'Use it to see DNS forwarder CLI queries (cache, stats) and their results.'),
    E('edge', 'mdproxy', 'Management', 'Metadata proxy (mdproxy/mdproxy.log)', '/var/log/mdproxy/mdproxy.log', 'plain', 'Use it when VMs on an NSX segment cannot reach the metadata proxy.'),
    E('edge', 'dhcp', 'Management', 'DHCP server and relay (syslog view)', _SL, 'nsx5424', 'Use it when VMs on a segment get no DHCP lease from the gateway DHCP server or relay.', v='inference', ref='nsx-bundle', grep=['dhcp', 'DHCP']),
    E('edge', 'vpn', 'Security', 'IPsec and L2 VPN (syslog view)', _SL, 'nsx5424', 'Use it when an IPsec or L2 VPN tunnel does not come up or rekeys fail (IKE daemon iked).', v='inference', ref='nsx-bundle', grep=['iked', 'ipsec', 'IPsec', 'IPSEC', 'l2vpn', 'L2VPN', 'charon']),
    E('edge', 'idps', 'Security', 'IDS/IPS engine (suricata.msg)', '/var/log/suricata.msg', 'plain', 'Use it when gateway IDS/IPS signatures fail to load or the engine restarts.'),
    E('edge', 'cli_audit', 'Security', 'NSX CLI command audit (nsx-cli/nsxcli.log)', '/var/log/nsx-cli/nsxcli.log', 'pylog', 'Use it to see which NSX CLI (admin) commands were run on the Edge and when.', ref='nsx-bundle kb317683'),
    E('edge', 'shell_audit', 'Security', 'Root shell commands (cmdline.log)', '/var/log/cmdline.log', 'nsx5424', 'Use it to see which root shell commands were run on the Edge.'),
    E('edge', 'auth', 'Security', 'auth.log', '/var/log/auth.log', 'nsx5424', 'Use it for SSH/console logins, sudo and PAM failures.'),
    E('edge', 'auditd', 'Security', 'Linux audit (audit/audit.log)', '/var/log/audit/audit.log', 'auditd', 'Use it for OS-level audit records (sent straight to remote syslog, not in syslog).', ref='nsx-log'),
    E('edge', 'core', 'System', 'Core dump events (dumpcore.log)', '/var/log/dumpcore.log', 'plain', 'Use it when a service crashed; lists the core files written to /var/log/core.'),
]

# ───────────────────────── ESXi 8 (root, /var/run/log). nsx-syslog views follow KB 381955 (all NSX host agents log to nsx-syslog.log).
_R, _NS = '/var/run/log/', '/var/run/log/nsx-syslog.log'
def H(key, cat, name, f, fmt, desc, v='lab', ref='kb306962', **k): return E('host', key, cat, name, _R + f if f else '', fmt, desc, v, ref, **k)
CAT += [
    H('vmk', 'System', 'vmkernel.log', 'vmkernel.log', 'esx8', 'Use it first for storage paths, NIC links, uplinks, PSOD warnings and the NSX datapath in the VMkernel.', ref='esx-loc kb306962 kb421596'),
    H('vmkwarn', 'System', 'vmkwarning.log', 'vmkwarning.log', 'esx8', 'Use it to see only the VMkernel warnings and alerts.', ref='esx-loc kb306962'),
    H('vmksum', 'System', 'vmksummary.log', 'vmksummary.log', 'esx8', 'Use it to see host uptime, reboots and the hourly heartbeat with the busiest VMs.', ref='esx-loc kb306962'),
    H('vob', 'System', 'vobd.log', 'vobd.log', 'esx8', 'Use it for VMkernel observations: link down, path lost, APD/PDL, SSH session events.', ref='kb306962'),
    H('syslog', 'System', 'syslog.log', 'syslog.log', 'esx8', 'Use it for general host messages, cron, SSH sessions and CIM/sfcb.', ref='esx-loc kb306962'),
    H('boot', 'System', 'Boot log (boot.gz)', 'boot.gz', 'esx8', 'Use it after a reboot to see the boot-time VMkernel messages (load only).', follow=False),
    H('sysboot', 'System', 'sysboot.log', 'sysboot.log', 'plain', 'Use it when a host fails during boot or Quick Boot.', ref='kb306962'),
    H('loadesx', 'System', 'Quick Boot (loadESX.log)', 'loadESX.log', 'esx8', 'Use it when a Quick Boot (loadESX) restart fails.', ref='esx-loc'),
    H('watchdog', 'System', 'watchdog.log', 'watchdog.log', 'esx8', 'Use it when a host daemon keeps restarting.', ref='kb306962'),
    H('healthd', 'System', 'healthd.log', 'healthd.log', 'esx8', 'Use it when host health reports or core service status are wrong.'),
    H('sensord', 'System', 'Hardware sensors (sensord.log)', 'sensord.log', 'esx8', 'Use it for hardware sensor and IPMI events.', ref='kb306962'),
    H('vmkdevmgr', 'System', 'Device manager (vmkdevmgr.log)', 'vmkdevmgr.log', 'esx8', 'Use it when a device or driver is not claimed at boot.'),
    H('usb', 'System', 'usb.log', 'usb.log', 'esx8', 'Use it for USB arbitrator and passthrough problems.', ref='kb306962'),
    H('dropped', 'System', 'Dropped syslog messages', 'vmsyslogd-dropped.log', 'esx8', 'Use it when log lines seem to be missing (the syslog daemon could not keep up).', ref='kb306962'),
    H('cores', 'System', 'Core dumps on the host (list only)', '', 'plain', 'Use it after a PSOD or a daemon crash: lists /var/core and the configured core dump files.', cmd={'load': 'ls -laL /var/core/ 2>&1; localcli system coredump file list 2>&1; localcli system coredump partition get 2>&1'}, follow=False),
    H('hostd', 'Management', 'hostd.log', 'hostd.log', 'esx8', 'Use it when host management tasks fail: VM power, reconfigure, datastore browse, host API calls.', ref='esx-loc kb306962'),
    H('vpxa', 'Management', 'vpxa.log', 'vpxa.log', 'esx8', 'Use it when vCenter tasks on this host fail or the host disconnects from vCenter (match opID with vpxd).', ref='esx-loc kb306962'),
    H('rhttpproxy', 'Management', 'rhttpproxy.log', 'rhttpproxy.log', 'esx8', 'Use it when HTTPS connections to the host are refused or certificates are rejected.', ref='kb306962'),
    H('envoy', 'Management', 'envoy.log', 'envoy.log', 'esx8', 'Use it when the host reverse proxy (envoy) fails to start or route.'),
    H('envoy_acc', 'Management', 'envoy-access.log', 'envoy-access.log', 'esx8', 'Use it to see every HTTPS request to the host (/sdk, /hbr, ...) with status and client.', ref='kb306962'),
    H('esxupdate', 'Management', 'esxupdate.log', 'esxupdate.log', 'esx8', 'Use it when a VIB or image install, NSX VIB push or patch fails.', ref='kb306962 kb317683'),
    H('lifecycle', 'Management', 'vLCM lifecycle.log', 'lifecycle.log', 'esx8', 'Use it when vSphere Lifecycle Manager remediation on the host fails.'),
    H('clusteragent', 'Management', 'vLCM clusterAgent.log', 'clusterAgent.log', 'esx8', 'Use it for vLCM/cluster agent (image and configuration manager) problems.'),
    H('settingsd', 'Management', 'Configuration manager (settingsd.log)', 'settingsd.log', 'esx8', 'Use it when vSphere Configuration Profiles or ConfigStore changes fail.'),
    H('hostprofile', 'Management', 'hostprofiletrace.log', 'hostprofiletrace.log', 'esx8', 'Use it when host profile compliance checks or remediation fail.'),
    H('localcli', 'Security', 'esxcli audit (localcli.log)', 'localcli.log', 'esx8', 'Use it to see esxcli commands run on the host.'),
    H('shell', 'Security', 'shell.log', 'shell.log', 'esx8', 'Use it to see ESXi Shell commands and who ran them.', ref='esx-loc kb306962'),
    H('auth', 'Security', 'auth.log', 'auth.log', 'esx8', 'Use it for root/SSH login successes and failures.', ref='esx-loc kb306962'),
    H('vmauthd', 'Security', 'vmauthd.log', 'vmauthd.log', 'esx8', 'Use it when console (MKS/VMRC) or vmauthd logins fail.'),
    H('esxtokend', 'Security', 'esxtokend.log', 'esxtokend.log', 'esx8', 'Use it when host token authentication fails.', ref='esx-loc'),
    H('kmxa', 'Security', 'Key management (kmxa.log)', 'kmxa.log', 'esx8', 'Use it for VM/vSAN encryption key provider problems on the host.', ref='esx-loc'),
    H('fdm', 'HA', 'vSphere HA agent (fdm.log)', 'fdm.log', 'esx8', 'Use it when HA reports isolation, master election problems or VM restarts.', ref='kb306962'),
    H('lacp', 'Datapath', 'lacp.log', 'lacp.log', 'esx8', 'Use it when an LACP LAG on a VDS does not form.', ref='kb306962'),
    H('nvme', 'Storage/vSAN', 'NVMe and HBA (vmkernel view)', 'vmkernel.log', 'esx8', 'Use it for NVMe controller, path and queue errors (vmknvme, nvme_pcie).', grep=['nvme', 'NVMe', 'NVME', 'vmhba']),
    H('storagerm', 'Storage/vSAN', 'Storage I/O Control (storagerm.log)', 'storagerm.log', 'esx8', 'Use it when Storage I/O Control throttles or misbehaves.'),
    H('sdrs', 'Storage/vSAN', 'Storage DRS injector (sdrsinjector.log)', 'sdrsinjector.log', 'esx8', 'Use it when Storage DRS I/O statistics are missing.'),
    H('iofilter', 'Storage/vSAN', 'I/O filters (iofiltervpd.log)', 'iofiltervpd.log', 'esx8', 'Use it when I/O filter (VAIO, replication, encryption) providers fail.'),
    H('vvold', 'Storage/vSAN', 'vVols (vvold.log)', 'vvold.log', 'esx8', 'Use it when vVol datastores or VASA providers fail.'),
    H('nfcd', 'Storage/vSAN', 'NFC (nfcd.log)', 'nfcd.log', 'esx8', 'Use it when cold migration, clone or OVF file transfers fail.'),
    H('hbr', 'Storage/vSAN', 'vSphere Replication (hbr-agent.log)', 'hbr-agent.log', 'esx8', 'Use it when vSphere Replication for a VM on this host fails.'),
    H('hbrsrv', 'Storage/vSAN', 'vSphere Replication server (hbrsrv.log)', 'hbrsrv.log', 'esx8', 'Use it when the replication server on this host fails.', ref='kb306962'),
    H('clomd', 'Storage/vSAN', 'vSAN CLOM (clomd.log)', 'clomd.log', 'esx8', 'Use it when vSAN objects cannot be placed or repaired.'),
    H('vsansystem', 'Storage/vSAN', 'vSAN management (vsansystem.log)', 'vsansystem.log', 'esx8', 'Use it when vSAN host management calls from vCenter fail.'),
    H('vsanmgmt', 'Storage/vSAN', 'vSAN management daemon (vsanmgmt.log)', 'vsanmgmt.log', 'esx8', 'Use it for vSAN health and performance service problems on the host.'),
    H('vsandevmon', 'Storage/vSAN', 'vSAN device monitor (vsandevicemonitord.log)', 'vsandevicemonitord.log', 'esx8', 'Use it when vSAN marks a disk unhealthy.'),
    H('osfsd', 'Storage/vSAN', 'vSAN object file system (osfsd.log)', 'osfsd.log', 'esx8', 'Use it when vSAN namespace folders cannot be created or mounted.'),
    H('cmmdsd', 'Storage/vSAN', 'vSAN CMMDS (cmmdsd.log)', 'cmmdsd.log', 'esx8', 'Use it for vSAN cluster membership and directory problems.'),
    H('vsantraced', 'Storage/vSAN', 'vSAN traces (vsantraced.log)', 'vsantraced.log', 'esx8', 'Use it when vSAN trace collection fails.', ref='kb306962'),
    H('vsanvpd', 'Storage/vSAN', 'vSAN VASA provider (vsanvpd.log)', 'vsanvpd.log', 'esx8', 'Use it when the vSAN storage provider is offline in vCenter.', v='inference', ref=''),
    H('smartd', 'Storage/vSAN', 'SMART disk monitor (smartd.log)', 'smartd.log', 'esx8', 'Use it when local disk SMART warnings are reported.', v='inference', ref=''),
    H('dfw', 'Firewall', 'DFW packet log (dfwpktlogs.log)', 'dfwpktlogs.log', 'esxdfw', 'Use it when a DFW rule with logging enabled must show the packets it passed or dropped on this host.', ref='dfw kb431735 kb317683'),
    H('vsipioctl', 'Firewall', 'DFW filter control (vds-vsipioctl.log)', 'vds-vsipioctl.log', 'esx8', 'Use it when DFW filters are not attached to a VM vNIC.', ref='kb306962'),
    H('dlbacc', 'Load balancing', 'Distributed LB access (dlbaccslogs.log)', 'dlbaccslogs.log', 'plain', 'Use it when an NSX Distributed Load Balancer with access logging must show requests.'),
    H('nsx', 'Management', 'nsx-syslog.log (all NSX host agents)', 'nsx-syslog.log', 'esx8', 'Use it first for NSX on the host: nsx-proxy, cfgAgent, opsagent, exporter, nestdb, sfhc and nsx-sha all log here.', ref='kb381955 kb317683'),
    H('nsx_proxy', 'Management', 'nsx-proxy (nsx-syslog view)', 'nsx-syslog.log', 'esx8', 'Use it when the host loses its connection to the NSX Manager or controller.', ref='kb381955', base='nsx-syslog.log', grep=[' nsx-proxy[']),
    H('nsx_cfg', 'Management', 'nsx-cfgagent (nsx-syslog view)', 'nsx-syslog.log', 'esx8', 'Use it when segment, DFW or port configuration is not realised on the host.', ref='kb381955', grep=[' cfgAgent[', ' nsx-cfgagent[']),
    H('nsx_ops', 'Management', 'nsx-opsagent (nsx-syslog view)', 'nsx-syslog.log', 'esx8', 'Use it when host alarms, Traceflow or port mirroring results are missing.', ref='kb381955', grep=[' nsx-opsagent[']),
    H('nsx_exp', 'Management', 'nsx-exporter (nsx-syslog view)', 'nsx-syslog.log', 'esx8', 'Use it when host status (tunnels, pNICs) in the NSX UI is stale.', grep=[' nsx-exporter[']),
    H('nsx_nestdb', 'Management', 'nestdb (nsx-syslog view)', 'nsx-syslog.log', 'esx8', 'Use it when the host-local NSX database reports errors.', ref='kb381955', grep=[' nestdb-server[', ' nsx-nestdb[']),
    H('nsx_sfhc', 'Management', 'nsx-sfhc and nsx-sha (nsx-syslog view)', 'nsx-syslog.log', 'esx8', 'Use it when health checks or the NSX agent watchdog report problems.', grep=[' nsx-sfhc[', ' nsx-sha', ' netopa[']),
    H('nsxcli', 'Security', 'NSX CLI command audit (nsxcli.log)', 'nsxcli.log', 'pylog', 'Use it to see nsxcli commands run on the host.', ref='kb317683'),
    H('nsxavim', 'Management', 'nsxaVim.log', 'nsxaVim.log', 'esx8', 'Use it when NSX install, transport node profile or stateless host preparation fails.', ref='nsx-bundle'),
    H('nsxdavim', 'Management', 'nsxdavim.log', 'nsxdavim.log', 'esx8', 'Use it when NSX on the host fails to read vSphere data (VDS, ports).'),
    H('opslldp', 'Datapath', 'LLDP agent (opslldpvim.log)', 'opslldpvim.log', 'esx8', 'Use it when LLDP neighbour information for pNICs is missing in NSX.'),
    H('idps', 'Security', 'Distributed IDS/IPS events', 'nsx-idps/nsx-idps-events.log', 'plain', 'Use it when distributed IDS/IPS detections must be seen on the host.', ref='kb377739'),
    H('idps_fast', 'Security', 'Distributed IDS/IPS engine (fast.log)', 'nsx-idps/fast.log', 'plain', 'Use it to debug the IDS/IPS engine on the host.', v='doc', ref='kb377739'),
    H('cimsfcb', 'System', 'CIM / sfcb (syslog.log view)', 'syslog.log', 'esx8', 'Use it when hardware status (CIM providers) is missing in vCenter.', grep=['sfcb']),
]

# ───────────────────────── Per-VM (vCenter finds the log directory, ESX root reads it)
CAT += [E('vm', 'vmx', 'Per-VM', 'vmware.log', '{logdir}/vmware.log', 'vmx', 'Use it when this VM fails to power on, vMotion, snapshot, or its vNIC/disk misbehaves.', ref='esx-loc')]

# ───────────────────────── NSX Manager (NSX API, relative log names under /var/log)
def M(key, cat, name, p, fmt, desc, v='lab', ref='nsx-bundle', **k): return E('mgr', key, cat, name, p, fmt, desc, v, ref, **k)
CAT += [
    M('syslog', 'System', 'syslog', 'syslog', 'nsx5424', 'Use it first: every Manager service logs a summary here.', ref='nsx-log nsx-bundle'),
    M('kern', 'System', 'kern.log', 'kern.log', 'nsx5424', 'Use it for disk, memory or kernel problems on the Manager appliance.', ref='nsx-log'),
    M('nsxapi', 'Management', 'Manager and Policy API (proton/nsxapi.log)', 'proton/nsxapi.log', 'java', 'Use it first for API/UI errors, Policy realisation and errorCode lookups (Policy messages are here on 4.2.3).', ref='nsx-bundle kb317683'),
    M('policy', 'Management', 'Policy (policy/policy.log)', 'policy/policy.log', 'java', 'Use it for Policy realisation on releases that still write a separate policy log.', v='doc', absent='Not on NSX 4.2.3: Policy messages are in proton/nsxapi.log (MSGID POLICY).'),
    M('access', 'Management', 'API access (proton/localhost_access_log.txt)', 'proton/localhost_access_log.txt', 'plain', 'Use it to see each API call, its status and duration.'),
    M('ccp', 'Management', 'Controller (cloudnet/nsx-ccp.log)', 'cloudnet/nsx-ccp.log', 'java', 'Use it when the central control plane does not push configuration to hosts and Edges.', ref='nsx-bundle kb317683'),
    M('ccp_tx', 'Management', 'Controller transactions (nsx-ccp-transaction.log)', 'cloudnet/nsx-ccp-transaction.log', 'java', 'Use it to follow configuration updates the controller sent.', ref='nsx-bundle'),
    M('ccp_err', 'Management', 'Controller errors (nsx-ccp-errors.log)', 'cloudnet/nsx-ccp-errors.log', 'java', 'Use it to see only controller errors.'),
    M('cbm', 'HA', 'Cluster boot manager (cbm/cbm.log)', 'cbm/cbm.log', 'java', 'Use it when the Manager cluster is degraded or a node does not join.', ref='nsx-bundle kb317683'),
    M('corfu', 'HA', 'Corfu database (corfu/corfu.9000.log)', 'corfu/corfu.9000.log', 'java', 'Use it when the configuration database is slow, unavailable or loses quorum.', ref='nsx-bundle kb317683'),
    M('corfu_compact', 'HA', 'Corfu compactor audit', 'corfu/corfu-compactor-audit.log', 'java', 'Use it when Corfu compaction fails and disk usage grows.', ref='nsx-bundle'),
    M('corfu_nc', 'HA', 'Corfu non-config (corfu-nonconfig/corfu.9040.log)', 'corfu-nonconfig/corfu.9040.log', 'java', 'Use it when statistics/alarm (non-config) data is unavailable.', ref='nsx-bundle kb376813'),
    M('search', 'Management', 'Search (search/search-manager.log)', 'search/search-manager.log', 'java', 'Use it when the UI search or inventory lists are empty or stale.', ref='nsx-bundle kb317683'),
    M('opensearch', 'Management', 'Search engine (search/opensearch.log)', 'search/opensearch.log', 'java', 'Use it when the search engine itself fails.'),
    M('upgrade', 'Management', 'Upgrade coordinator', 'upgrade-coordinator/upgrade-coordinator.log', 'java', 'Use it during NSX upgrades and pre-checks.', ref='nsx-bundle kb317683'),
    M('migration', 'Management', 'Migration coordinator', 'migration-coordinator/migration-coordinator.log', 'java', 'Use it during NSX-V to NSX migration.', ref='nsx-bundle kb317683'),
    M('rproxy', 'Management', 'Reverse proxy (proxy/reverse-proxy.log)', 'proxy/reverse-proxy.log', 'java', 'Use it when logins, API authentication or certificates fail.', ref='nsx-bundle kb317683'),
    M('envoy', 'Management', 'Envoy proxy (proxy/envoy.log)', 'proxy/envoy.log', 'plain', 'Use it when API calls to the Manager are refused before they reach the API service.', ref='kb317683'),
    M('envoy_acc', 'Management', 'Envoy access (proxy/envoy_access_log.txt)', 'proxy/envoy_access_log.txt', 'plain', 'Use it to see every API request through the Manager proxy.', ref='kb317683'),
    M('nginx_err', 'Management', 'Web server errors (nginx/error.log)', 'nginx/error.log', 'nginxerr', 'Use it when the UI does not load.'),
    M('node_mgmt', 'Management', 'Node management API (nvpapi/api_server.log)', 'nvpapi/api_server.log', 'pylog', 'Use it when appliance-level API calls fail (backup, services, certificates, syslog configuration).', ref='nsx-bundle'),
    M('phonehome', 'Management', 'Alarms and telemetry (phonehome-coordinator.log)', 'phonehome-coordinator/phonehome-coordinator.log', 'java', 'Use it when alarms are not raised or not cleared.', ref='nsx-bundle'),
    M('cm_inv', 'Management', 'Compute manager inventory (cm-inventory.log)', 'cm-inventory/cm-inventory.log', 'java', 'Use it when vCenter inventory (hosts, VMs, VDS) is out of date in NSX.', ref='nsx-bundle kb317683'),
    M('messaging', 'Management', 'Messaging manager (messaging-manager.log)', 'messaging-manager/messaging-manager.log', 'java', 'Use it when the Manager cannot talk to transport nodes (APH messaging).'),
    M('site_mgr', 'Management', 'Site manager (site-manager/sm.log)', 'site-manager/sm.log', 'java', 'Use it for multi-site / Federation site connectivity.'),
    M('ar', 'Management', 'Federation replicator (async-replicator/ar.log)', 'async-replicator/ar.log', 'java', 'Use it for Federation configuration replication between sites.', ref='nsx-bundle'),
    M('idps', 'Security', 'IDS/IPS reporting (idps-reporting/idps.log)', 'idps-reporting/idps.log', 'java', 'Use it when IDS/IPS events or signatures do not show in the UI.'),
    M('audit', 'Security', 'Audit (nsx-audit.log)', 'nsx-audit.log', 'nsx5424pri', 'Use it to see who changed or read what through the API/UI.', ref='nsx-log kb317683'),
    M('audit_w', 'Security', 'Audit, changes only (nsx-audit-write.log)', 'nsx-audit-write.log', 'nsx5424pri', 'Use it to see only configuration changes and who made them.', ref='nsx-log'),
    M('master_audit', 'Security', 'Master audit (master-audit.log)', 'master-audit.log', 'nsx5424pri', 'Use it when the audit trail must include every node in one file.'),
    M('cli_audit', 'Security', 'NSX CLI command audit (nsx-cli/nsxcli.log)', 'nsx-cli/nsxcli.log', 'pylog', 'Use it to see which NSX CLI commands were run on the Manager.'),
    M('auth', 'Security', 'auth.log', 'auth.log', 'nsx5424', 'Use it for SSH/console logins and PAM failures.', ref='nsx-log'),
    M('auditd', 'Security', 'Linux audit (audit/audit.log)', 'audit/audit.log', 'auditd', 'Use it for OS-level audit records.', ref='nsx-log'),
]

# ───────────────────────── vCenter 8 (root SSH — off unless the owner enables it). /var/log/vmware -> /storage/log/vmware.
def V(key, cat, name, p, fmt, desc, v='doc', ref='kb381709', **k): return E('vc', key, cat, name, '/var/log/vmware/' + p, fmt, desc, v, ref, **k)
CAT += [
    V('vpxd', 'Management', 'vpxd.log', 'vpxd/vpxd.log', 'vpxd', 'Use it first for vCenter tasks, host connections and events (match opID with vpxa/hostd).', ref='kb312194 kb381709'),
    V('vpxd_prof', 'Management', 'vpxd-profiler.log', 'vpxd/vpxd-profiler.log', 'plain', 'Use it when vCenter is slow: lock, thread and session statistics.', ref='kb312194'),
    V('vpxd_svcs', 'Management', 'vpxd-svcs.log', 'vpxd-svcs/vpxd-svcs.log', 'java', 'Use it for tagging, authorization and inventory services.'),
    V('sts', 'Security', 'SSO token service (vmware-identity-sts.log)', 'sso/vmware-identity-sts.log', 'java', 'Use it when vCenter logins or SSO tokens fail.'),
    V('sso_admin', 'Security', 'SSO admin server (ssoAdminServer.log)', 'sso/ssoAdminServer.log', 'java', 'Use it when SSO users, groups or identity sources cannot be changed.', ref='kb313077'),
    V('lookup', 'Management', 'Lookup service (lookupserver-default.log)', 'lookupsvc/lookupserver-default.log', 'java', 'Use it when services cannot find each other (lookup service registrations).'),
    V('ui', 'Management', 'vSphere Client (vsphere_client_virgo.log)', 'vsphere-ui/logs/vsphere_client_virgo.log', 'java', 'Use it when the vSphere Client or a plug-in (NSX, vSAN) fails to load.'),
    V('vsan_health', 'Storage/vSAN', 'vSAN health (vsanvcmgmtd.log)', 'vsan-health/vsanvcmgmtd.log', 'plain', 'Use it for vSAN health service and vSAN management in vCenter.'),
    V('eam', 'Management', 'ESX Agent Manager (eam.log)', 'eam/eam.log', 'java', 'Use it when agent VMs or VIBs (NSX, vCLS) are not deployed to hosts.', ref='kb312194'),
    V('vmon', 'System', 'Service lifecycle (vmon.log)', 'vmon/vmon.log', 'plain', 'Use it when a vCenter service does not start or keeps restarting.'),
    V('vlcm', 'Management', 'Lifecycle Manager (vmware-vum-server.log)', 'vmware-updatemgr/vum-server/vmware-vum-server.log', 'plain', 'Use it for vLCM image, compliance and remediation tasks.', v='inference', ref='kb313077'),
    V('wcp', 'Management', 'Workload Management (wcpsvc.log)', 'wcp/wcpsvc.log', 'plain', 'Use it for Supervisor/Workload Management enablement and NSX integration.', ref='kb312194 kb381709'),
    V('sps', 'Storage/vSAN', 'Storage policy service (sps.log)', 'vmware-sps/sps.log', 'java', 'Use it when storage policies or VASA providers fail.', v='inference', ref=''),
    V('cls', 'Storage/vSAN', 'Content Library (cls.log)', 'content-library/cls.log', 'java', 'Use it when Content Library sync, OVF deploy or ISO mounts fail.', v='inference', ref=''),
    V('certmgmt', 'Security', 'Certificate management', 'certificatemanagement/certificatemanagement-svcs.log', 'java', 'Use it when certificate replacement or renewal fails.', v='inference', ref=''),
    V('analytics', 'Management', 'Analytics (analytics.log)', 'analytics/analytics.log', 'java', 'Use it when CEIP/telemetry or Skyline data is missing.', v='inference', ref=''),
    V('applmgmt', 'System', 'Appliance management (applmgmt.log)', 'applmgmt/applmgmt.log', 'plain', 'Use it for VAMI tasks: backup, patching, networking, time.'),
    V('envoy', 'Management', 'Envoy proxy (envoy.log)', 'envoy/envoy.log', 'plain', 'Use it when HTTPS requests to vCenter are refused at the proxy.'),
    V('rhttpproxy', 'Management', 'Reverse proxy (rhttpproxy.log)', 'rhttpproxy/rhttpproxy.log', 'plain', 'Use it for vCenter reverse proxy and certificate errors.'),
    V('vapi', 'Management', 'vAPI endpoint (endpoint.log)', 'vapi/endpoint/endpoint.log', 'java', 'Use it when REST API calls to vCenter fail.'),
    V('vpostgres', 'Management', 'vPostgres database', 'vpostgres/postgresql*.log', 'plain', 'Use it when the vCenter database is full, slow or fails.', v='inference', ref='', glob=r'^/var/log/vmware/vpostgres/postgresql[\w.-]*\.log$'),
    V('license', 'Management', 'License service (license.log)', 'cis-license/license.log', 'java', 'Use it for vCenter license assignment problems.'),
]

KEYS = {(e['dev'], e['key']): e for e in CAT}
assert len(KEYS) == len(CAT), 'duplicate catalogue key'

# ───────────────────────── allowlists
_SEG = r'[A-Za-z0-9_@:+,=][A-Za-z0-9_.@:+,=-]{0,127}'          # no leading '.', so '.' and '..' can never be a segment
_SEGSP = r'[A-Za-z0-9_@+,()\[\]][A-Za-z0-9_.@+,() \[\]-]{0,127}'   # datastore and VM folder names may contain spaces and brackets
ALLOW = {
    'edge': re.compile(r'^/var/log(/%s){1,6}$' % _SEG),
    'host': re.compile(r'^/(?:var/run/log|var/log|scratch/log)(/%s){1,4}$' % _SEG),
    'vc': re.compile(r'^/(?:var/log|storage/log)(/%s){1,7}$' % _SEG),
    'mgr': re.compile(r'^%s(/%s){0,4}$' % (_SEG, _SEG)),
    'vm': re.compile(r'^/vmfs/volumes/%s(/%s){1,3}/vmware(-\d{1,3})?\.log$' % (_SEGSP, _SEGSP)),
}
REAL = {      # what `readlink -f` must return on the device
    'edge': re.compile(r'^/var/log/'),
    'host': re.compile(r'^/(?:var/run/log|scratch/log|var/log|var/lib/vmware/osdata/log|vmfs/volumes/[^/]+/(?:\.locker/)?log)/[^/]+(/[^/]+)?$'),
    'vc': re.compile(r'^/(?:var/log|storage/log)/'),
    'vm': re.compile(r'^/vmfs/volumes/[^/]+(/[^/]+){1,3}/vmware(-\d{1,3})?\.log$'),
}
BINARY = re.compile(r'(\.(pb|bin|tar|tgz|zst|bz2|xz|zip|journal|lck|lock|vmdk|nvram|vswp|vmsn|vmem|dot|stats|report|json)|(^|/)(wtmp|btmp|lastlog|faillog)|metrics[\w.-]*\.log|(^|/)(compactor-)?gc\.log(\.\d+)?|[\w.-]*-gc)$|(^|/)(journal|lbconf-repo|core|metrics|nsx-ods|nsx-nestdb|frr_logs)/')
ROT = re.compile(r'(\.\d+(\.gz)?|\.gz|-\d{8}[-\d]*\.log(\.gz|\.zst)?|\.log\.\d+(\.gz)?|-\d+\.log(\.gz)?|\.\d+\.log(\.gz)?)$')


def allowed(dev, p):
    """요청한 경로가 이 장비 종류의 허용 목록 안에 있는가(구문 검사). 경로 이동 · 셸 문자 · 바이너리는 거부."""
    if not isinstance(p, str) or not p or len(p) > 400 or '\x00' in p or '\n' in p: return False
    r = ALLOW.get(dev)
    if not r or not r.match(p): return False
    if any(s in ('.', '..') for s in p.split('/')): return False
    return not BINARY.search(p)


def real_ok(dev, real):
    """장비에서 readlink -f 가 돌려준 실제 경로가 로그 디렉터리 안인가(심볼릭 링크로 빠져나가지 못하게)"""
    r = REAL.get('vm' if dev == 'vm' else dev)
    return bool(real) and '\n' not in real and bool(r and r.match(real)) and '/../' not in real + '/'


def older_re(dev, path):
    """이 로그의 회전된 이전 파일 이름(같은 디렉터리)을 찾는 정규식"""
    d, b = posixpath.split(path); stem = re.sub(r'\.(log|txt)$', '', b); e = re.escape
    if dev in ('host',): pat = r'^%s\.\d+\.gz$' % e(stem)
    elif dev == 'vm': pat = r'^vmware-\d+\.log$'
    else: pat = r'^(?:%s(?:\.\d+)?(?:\.gz)?|%s[-.]\d[\w.-]*?\.(?:log|txt)(?:\.gz|\.zst)?|%s(?:\.\d+)?\.(?:log|txt)(?:\.\d+)?(?:\.gz)?)$' % (e(b), e(stem), e(stem))
    rx = re.compile(pat)
    return lambda q: posixpath.dirname(q) == d and posixpath.basename(q) != b and bool(rx.match(posixpath.basename(q)))


NSX_KEYS = ('dfw', 'vsipioctl', 'idps', 'idps_fast', 'dlbacc', 'opslldp')      # 호스트에서 NSX가 있어야 생기는 로그(nsx로 시작하는 키 포함)
NONSX_WHY = 'Not applicable: host not prepared for NSX'


def nsx_only(d, key):
    """NSX가 준비된 호스트에만 있는 로그인가(NSX 에이전트 · DFW · IDS 로그). 나머지 ESX 로그(vmkernel, hostd, vpxa, vobd, syslog …)는 NSX와 무관"""
    b = str(key or '').partition(':')[0]
    return d == 'host' and (b.startswith('nsx') or b in NSX_KEYS)


def kind_of(x):
    k = x.get('kind')
    return {'edge': 'edge', 'host': 'host', 'vm': 'vm', 'mgr': 'mgr', 'vcsa': 'vc'}.get(k, '')


# ───────────────────────── device access helpers
def q(p): return shlex.quote(p)


def vc_cred(f, ip):
    """vCenter root 암호 — devices.Fabric.cred 와 같은 순서: 화면 로그인(이 장비) → 장비별 목록(vcroot IP 암호) → 화면 로그인(모든 장비) → 공통(vc_root_pw)"""
    import devices
    now = time.time(); c = f.c
    def cands():
        m = f.mem.get(('vcroot', ip))
        if m and m[2] > now: yield 'screen', m[0], m[1]
        for l in (c.get('overrides') or '').splitlines():
            w = l.split(None, 2)
            if len(w) == 3 and w[0] == 'vcroot' and w[1] == ip: yield 'list', 'root', w[2]; break
        m = f.mem.get(('vcroot', '*'))
        if m and m[2] > now: yield 'screen_all', m[0], m[1]
        if c.get('vc_root_pw'): yield 'common', 'root', c['vc_root_pw']
    rej = False
    for s, u, p in cands():
        if devices.rejected('vcroot', ip, u, p): rej = True; continue
        return s, u, p
    return ('rejected' if rej else 'none'), 'root', ''


def _ssh(hub, x, fresh=False):
    """(ssh, login kind, ip) — edge/host/vm은 앱의 기존 로그인, vc는 vc_ssh 설정이 켜져 있을 때만"""
    d = kind_of(x)
    if d == 'vc':
        import devices
        if not x.get('vc_ssh'): raise PermissionError('vCenter shell access is off. An administrator can turn it on in Settings (vCenter log access).')
        f = hub.vc_owner(x['vcid']) if hasattr(hub, 'vc_owner') else hub
        src, u, p = vc_cred(f, x['ip'])
        if not p: raise RuntimeError(('vCenter root login required (%s): the saved password was rejected. Log in again' if src == 'rejected' else 'vCenter root login required (%s)') % x['ip'])
        s = devices.SSH(f.store, x['ip'], u, p); s.kind = 'vcroot'; return s, 'vcroot', x['ip']
    k = LOGIN[d]; ip = x['hostip'] if d == 'vm' else x['ip']
    return (hub.fresh(k, ip) if fresh else hub.ssh(k, ip)), k, ip


def _napi(nsx, path, rng=None, timeout=40, ok=(200, 206)):
    """NSX API 읽기(GET만). 이미 등록된 NSX 계정 · TLS 설정(검증 · 고정 지문)을 그대로 쓴다.
    세션 인증 · 속도 한도 · 인증 실패 대기는 다른 기능과 같은 devices.NSX.send(요청마다 NSX 세션을 새로 만들지 않는다)"""
    import devices
    h = {'Accept': 'application/octet-stream'} if rng else {}
    if rng: h['Range'] = rng
    with devices.call(nsx.b[8:], 'NSX API', 'GET ' + path.split('?')[0]): r = nsx.send('GET', path, headers=h, timeout=timeout)
    if r.status_code not in ok: raise RuntimeError('NSX API %s %s' % (r.status_code, path.split('?')[0]))
    return r


INV, INVL = {}, threading.Lock()
INV_CMD = {
    'edge': 'for f in /var/log/* /var/log/*/* /var/log/*/*/* /var/log/lb/*/logs/*; do [ -f "$f" ] && stat -c "%s %Y %n" -- "$f"; done 2>/dev/null | grep -v -e /lbconf-repo/ -e /journal/ -e /frr_logs/ | head -n 8000',
    'host': 'for f in /var/run/log/* /var/run/log/*/*; do [ -f "$f" ] && stat -c "%s %Y %n" "$f"; done 2>/dev/null | head -n 8000',
    'vc': 'for f in /var/log/* /var/log/vmware/* /var/log/vmware/*/* /var/log/vmware/*/*/* /var/log/vmware/*/*/*/*; do [ -f "$f" ] && stat -c "%s %Y %n" -- "$f"; done 2>/dev/null | head -n 20000',
}


def inventory(hub, x, fresh=False):
    """장비의 로그 파일 목록 {경로: (크기, 수정 시각)}. 20초 동안 다시 쓴다."""
    d = kind_of(x); ck = (d, x.get('ip') or x.get('node'))
    with INVL:
        z = INV.get(ck)
        if z and not fresh and time.time() - z[0] < INV_TTL: return z[1]
    out = {}
    if d == 'mgr':
        f = hub.of(x) if hasattr(hub, 'of') else hub
        for o in _napi(f.nsx, '/api/v1/cluster/%s/node/logs' % x['node']).json().get('results', []):
            n = o.get('log_name') or ''
            if allowed('mgr', n): out[n] = (int(o.get('log_size') or 0), (o.get('last_modified_time') or 0) / 1000)
    elif d in INV_CMD:
        s, k, ip = _ssh(hub, x)
        try: txt = s.run(INV_CMD[d], timeout=60, ok=None)
        finally:
            if d == 'vc': s.close()
        for l in txt.splitlines():
            w = l.split(' ', 2)
            if len(w) == 3 and w[0].isdigit() and allowed(d, w[2]): out[w[2]] = (int(w[0]), float(w[1]) if w[1].replace('.', '').isdigit() else 0)
    with INVL: INV[ck] = (time.time(), out)
    return out


def vm_resolve(hub, x):
    """VM 하나의 로그 디렉터리와 그 VM이 도는 호스트 IP를 vCenter에서 읽는다 (선택한 VM 하나만)"""
    v = hub.vcs.get(x.get('vc')) if hasattr(hub.vcs, 'get') else None
    if not v: raise RuntimeError('This VM has no vCenter connection in Lynceus')
    o = v.objprops('VirtualMachine', [x['mo']], ['config.files.logDirectory', 'runtime.host']).get(x['mo']) or {}
    m = re.match(r'^\[([^\]/]+)\] ?(.*?)/?$', o.get('config.files.logDirectory') or '')
    if not m: raise RuntimeError('vCenter did not return the log directory of this VM')
    ds, sub = m.group(1), m.group(2).strip('/')
    logdir = '/vmfs/volumes/%s/%s' % (ds, sub) if sub else '/vmfs/volumes/%s' % ds
    hmo = o.get('runtime.host'); hip = ''
    for h in list(hub.idx.values()):
        if h.get('kind') == 'host' and h.get('vc') == x.get('vc') and h.get('mo') == hmo: hip = h.get('ip') or ''; break
    if not hip: raise RuntimeError('The host running this VM is not in the Lynceus inventory')
    p = logdir + '/vmware.log'
    if not allowed('vm', p): raise ValueError('The VM log directory name is not supported: %s' % logdir)
    return {'logdir': logdir, 'hostip': hip, 'path': p}


def vc_target(hub, vid):
    """vCenter 하나를 로그 대상으로: id 'vcsa:<vCenter id>'"""
    v = hub.vcs.get(vid)
    if not v: raise ValueError('vCenter not found. Check Integrations')
    a = v.c['addr']; return {'id': 'vcsa:' + vid, 'kind': 'vcsa', 'name': v.c.get('name') or a, 'ip': a, 'vcid': vid}


def prepare(hub, x, vc_ssh=False):
    """요청 대상에 장비 접근 정보를 붙인다: VM은 로그 디렉터리와 호스트 IP(vCenter에서), vCenter는 vc_ssh 설정"""
    d = kind_of(x)
    if d == 'vm': r_ = vm_resolve(hub, x); return dict(x, hostip=r_['hostip'], logdir=r_['logdir'])
    if d == 'vc': return dict(x, vc_ssh=bool(vc_ssh))
    return dict(x)


# ───────────────────────── catalogue for one device
def entries(dev): return [e for e in CAT if e['dev'] == dev]


def _row(e, **k):
    r = {'key': e['key'], 'name': e['name'], 'cat': e['cat'], 'desc': e['desc'], 'fmt': e['fmt'], 'path': e['path'], 'login': LOGIN[e['dev']],
         'loginName': LOGIN_NAME[LOGIN[e['dev']]], 'verified': e['v'], 'ref': [{'title': REFS[z][0], 'url': REFS[z][1]} for z in e['ref'] if z in REFS],
         'follow': e.get('follow', True), 'view': bool(e.get('grep')), 'grep': e.get('grep') or [], 'ok': True, 'why': '', 'size': None, 't': None, 'older': []}
    r.update(k); return r


def catalog(hub, x, vc_ssh=False):
    """/api/logs/catalog 응답. 파일이 없는 항목도 회색(ok false)과 이유로 돌려준다."""
    d = kind_of(x)
    if not d: raise ValueError('Logs are not available for this object')
    login = LOGIN[d]; rows = []; inv = None; err = ''
    if d == 'vc': x = dict(x, vc_ssh=vc_ssh)
    try:
        if d == 'vm':
            r_ = vm_resolve(hub, x); x = dict(x, hostip=r_['hostip'])
            if not hub.can('host', r_['hostip']): raise RuntimeError('ESX root login required (%s)' % r_['hostip'])
            s = hub.ssh('host', r_['hostip']); ld = r_['logdir']
            txt = s.run('for f in %s/vmware*.log; do [ -f "$f" ] && stat -c "%%s %%Y %%n" "$f"; done 2>/dev/null' % q(ld), timeout=30, ok=None)
            inv = {w[2]: (int(w[0]), float(w[1])) for w in (l.split(' ', 2) for l in txt.splitlines()) if len(w) == 3 and w[0].isdigit() and allowed('vm', w[2])}
            x = dict(x, logdir=ld)
        else:
            if d in ('edge', 'host') and not hub.can(login, x.get('ip')): raise RuntimeError('%s login required (%s)' % ('Edge root' if d == 'edge' else 'ESX root', x.get('ip')))
            inv = inventory(hub, x)
    except Exception as e: err = str(e) or type(e).__name__
    used = set()
    for e in entries(d):
        why = err; nsx_off = bool(x.get('nonsx')) and nsx_only(d, e['key'])
        if nsx_off: why = NONSX_WHY      # 로그인 여부와 관계없이 '해당 없음'(로그인해도 이 로그는 생기지 않는다)
        if e.get('cmd'):
            rows.append(_row(e, ok=not why, why=why, follow='follow' in e['cmd'])); continue
        p = e['path'].format(logdir=x.get('logdir', '')) if d == 'vm' else e['path']
        if inv is None: rows.append(_row(e, path=p, ok=False, why=why)); continue
        if e.get('glob'):
            g = re.compile(e['glob']); hit = sorted(z for z in inv if g.match(z) and not ROT.search(z))
            for z in hit:
                used.add(z); sz, t = inv[z]; old = older_re(d, z)
                rows.append(_row(e, key='%s:%s' % (e['key'], z), name='%s (%s)' % (e['name'], _short(z)), path=z, size=sz, t=t, ok=not why, why=why,
                                 older=[{'file': o, 'size': inv[o][0], 't': inv[o][1]} for o in sorted(inv) if old(o)]))
            if not hit: rows.append(_row(e, ok=False, why=why or 'No such file on this device (no matching %s)' % e['path']))
            continue
        z = p if d != 'mgr' else p
        if z in inv:
            used.add(z); sz, t = inv[z]; old = older_re(d, z)
            ol = [{'file': o, 'size': inv[o][0], 't': inv[o][1]} for o in sorted(inv) if old(o)]
            used.update(o['file'] for o in ol)
            rows.append(_row(e, path=z, size=sz, t=t, ok=not why, why=why or '', older=ol, verified='lab' if not e.get('grep') or e['v'] == 'lab' else e['v'],
                             note='Empty: nothing has been logged yet' if sz == 0 else ''))
        else: rows.append(_row(e, path=z, ok=False, why=why or e.get('absent') or 'No such file on this device'))
    if inv and not err:      # 카탈로그에 없는 다른 텍스트 로그(Other log file…)
        for z in sorted(inv):
            if z in used or ROT.search(z): continue
            if any(older_re(d, u)(z) for u in used if posixpath.dirname(u) == posixpath.dirname(z)): continue
            sz, t = inv[z]; e = E(d, 'other:' + z, 'Other', z if d == 'mgr' else _short(z, 0), z, 'plain', 'Not in the catalogue. Shown because it is a text file in the log directory.', v='lab')
            old = older_re(d, z)
            rows.append(_row(e, size=sz, t=t, older=[{'file': o, 'size': inv[o][0], 't': inv[o][1]} for o in sorted(inv) if old(o)]))
    return {'dev': d, 'login': {'kind': login, 'name': LOGIN_NAME[login], 'ok': not err, 'why': err}, 'logs': rows,
            'limits': {'merge': MERGE_MAX, 'load_mb': LOAD_MB_MAX, 'load_mb_default': LOAD_MB_DEF, 'history_lines': HIST_LINES},
            'other': {'allow': ALLOW[d].pattern, 'note': 'Other log file: any text file inside the allowlist; use log=other:<path>'}}


def _short(p, keep=2):
    s = p.split('/')
    if keep == 0: return re.sub(r'^/(var/run/log|var/log)/', '', p)
    return '/'.join(z[:8] + '…' if re.match(r'^[0-9a-f-]{36}$', z) else z for z in s[-keep - 1:])


# ───────────────────────── resolve keys into sources
def source(hub, x, key, vc_ssh=False):
    """log 키 하나 → {key, name, fmt, path, grep, cmd, follow}. 허용 목록 밖이면 ValueError."""
    d = kind_of(x)
    if not d: raise ValueError('Logs are not available for this object')
    if not isinstance(key, str) or len(key) > 420: raise ValueError('This log is not available')
    if key.startswith('other:'):
        p = key[6:]
        if not allowed(d, p) or d == 'vm': raise ValueError('This file is outside the allowed log directories')
        return {'key': key, 'name': _short(p, 0), 'fmt': 'plain', 'path': p, 'grep': None, 'cmd': None, 'follow': not p.endswith('.gz')}
    base, _, sub = key.partition(':')
    if x.get('nonsx') and nsx_only(d, base): raise ValueError(NONSX_WHY)
    e = KEYS.get((d, base))
    if not e: raise ValueError('This log is not available')
    if e.get('cmd'): return {'key': key, 'name': e['name'], 'fmt': e['fmt'], 'path': '', 'grep': None, 'cmd': e['cmd'], 'follow': 'follow' in e['cmd']}
    if e.get('glob'):
        if not sub or not re.match(e['glob'], sub) or not allowed(d, sub): raise ValueError('This log is not available')
        p = sub
    elif sub: raise ValueError('This log is not available')
    elif d == 'vm':
        if not x.get('logdir'): x.update(prepare(hub, x))
        p = x['logdir'] + '/vmware.log'
    else: p = e['path']
    if not allowed(d, p): raise ValueError('This log is not available')
    return {'key': key, 'name': e['name'], 'fmt': e['fmt'], 'path': p, 'grep': e.get('grep'), 'cmd': None, 'follow': e.get('follow', True) and not p.endswith('.gz')}


def older_ok(d, src, f):
    """'older' 로 고른 파일이 정말 이 로그의 회전 파일인가"""
    return bool(src['path']) and allowed(d, f) and older_re(d, src['path'])(f)


def _realpaths(s, d, paths):
    """readlink -f 를 한 번의 명령으로. 결과가 로그 디렉터리 밖이면 거부"""
    if d == 'mgr': return {p: p for p in paths}
    out = s.run('for p in %s; do readlink -f -- "$p" || echo; done' % ' '.join(q(p) for p in paths), timeout=20).replace('\r', '').split('\n')
    out = [z for z in out if z.strip()]
    if len(out) != len(paths): raise RuntimeError('Could not resolve the log file paths on the device')
    r = dict(zip(paths, out))
    for p, z in r.items():
        if not real_ok(d, z): raise ValueError('%s resolves outside the log directories' % p)
    return r


def _realpath(s, d, p): return _realpaths(s, d, [p])[p]


def _tail_cmd(dev, groups, lim=3600, n=HIST_LINES):
    """한 채널에서 여러 파일: 파일마다 '==> 경로 <==' 머리를 붙인 기록(보기만 고른 파일은 grep으로 거른 기록) 뒤, tail -f 한 번으로 모두 따라간다.
    groups: [(realpath, grep list or None)]. 경로와 grep 문자열은 모두 shlex.quote."""
    esx = dev in ('host', 'vm'); fo = '-f' if esx else '-F'
    h = []
    for p, g in groups:
        h.append('echo %s' % q('==> %s <==' % p))
        # Edge(GNU grep)은 -a: syslog에 NUL 바이트가 섞이면(재부팅 뒤 실제로 생김) grep이 줄 대신 'binary file matches'만 낸다. ESX busybox grep에는 -a가 없을 수 있어 넣지 않는다
        if g: h.append('tail -c 20000000 -- %s | grep %s %s | tail -n %d' % (q(p), '-F' if esx else '-aF', ' '.join('-e %s' % q(z) for z in g), n))
        else: h.append('tail -n %d -- %s' % (n, q(p)))
    body = '; '.join(h) + '; exec tail -n 0 %s -- %s' % (fo, ' '.join(q(p) for p, _ in groups))
    if len(groups) == 1: body = body.replace('exec tail -n 0 %s -- ' % fo, 'echo %s; exec tail -n 0 %s -- ' % (q('==> %s <==' % groups[0][0]), fo), 1)
    return ('timeout -t %d ' if esx else 'timeout %d ') % lim + 'sh -c ' + q(body)


def keep(src, line):
    g = src.get('grep')
    return not g or any(z in line for z in g)


HDR = re.compile(r'^==> (.+) <==$')
ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')


# ───────────────────────── streaming (runs in a worker thread)
def stream(hub, x, srcs, put, st, user='', jobs=None, lim=3600, on_tag=None):
    """여러 로그를 한 흐름으로. 파일은 채널 하나(tail 한 번)로 읽고, 줄을 파일 · 보기(grep)별로 나눠 put({'l': [...], 's': key})"""
    d = kind_of(x)
    put({'meta': {'sources': [{'key': s['key'], 'name': s['name'], 'fmt': s['fmt'], 'path': s['path']} for s in srcs], 'poll': MGR_POLL if d == 'mgr' else 0}})      # poll: 몇 초마다 읽는지(그래프 최소 칸 · 범례)
    if d == 'mgr': return _stream_api(hub, x, srcs, put, st)
    files = {}
    for s in srcs:
        if not s['cmd']: files.setdefault(s['path'], []).append(s)
    cmds = [s for s in srcs if s['cmd']]
    S_, k, ip = _ssh(hub, x, fresh=True); chans = []
    try:
        rp = _realpaths(S_, d, list(files)) if files else {}
        by_real = {rp[p]: L for p, L in files.items()}
        plan = []
        if files:
            gr = [(rp[p], None if any(not z['grep'] for z in L) else sorted({g for z in L for g in z['grep']})) for p, L in files.items()]
            plan.append((_tail_cmd(d, gr, lim), 'Log stream ' + ' '.join(sorted(files))[:200], None))
        for c in cmds: plan.append((('timeout %d ' % lim) + c['cmd']['follow'] if c['follow'] else c['cmd']['load'], 'Log stream ' + c['key'], c))
        for cmd, what, c in plan:
            ch = S_.channel(); ch.get_pty('vt100', 4000, 50); ch.settimeout(0.5)
            tag = jobs.begin(ip, k, what, lim + 30, user) if jobs and k in ('host', 'edgeroot') else None
            if tag and on_tag: on_tag(tag)
            ch.exec_command(jobs.lease(k, tag, cmd) if tag else cmd); chans.append({'ch': ch, 'buf': '', 'tag': tag, 'cmd': c, 'cur': None, 'hb': time.time()})      # lease: 연결이 끊기면 장비 쪽 tail이 약 48초 안에 스스로 끝난다
        t0 = time.time()
        while not st['stop'] and chans:
            got = False
            for c in list(chans):
                ch = c['ch']
                try:
                    if ch.recv_ready(): dd = ch.recv(65536)
                    elif ch.exit_status_ready(): dd = b''
                    else: continue
                except Exception: dd = b''
                if not dd:
                    gw = jobs.why(c['tag']) if jobs and c['tag'] and hasattr(jobs, 'why') else ''      # 장비 디스크 보호가 끝냈으면 그 이유
                    chans.remove(c); _endch(c, jobs, S_)
                    if gw: put({'error': gw})
                    elif time.time() - t0 >= lim - 5: put({'error': 'The log stream reached the %d-minute limit. Start it again to continue.' % (lim // 60)})
                    elif not st['stop'] and (not c['cmd'] or c['cmd']['follow']): put({'info': 'The stream ended on the device'})
                    continue
                got = True; c['buf'] += ANSI.sub('', dd.decode(errors='replace')); *ln, c['buf'] = c['buf'].split('\n')
                out = {}
                for z in ln:
                    z = z.rstrip('\r')
                    if c['cmd']:
                        if z: out.setdefault(c['cmd']['key'], []).append(z[:2000])
                        continue
                    m = HDR.match(z)
                    if m: c['cur'] = by_real.get(m.group(1), c['cur'] if m.group(1) not in by_real else None); continue
                    if z.startswith('tail: ') and ('replaced' in z or 'truncated' in z or 'following' in z or 'inaccessible' in z or 'appeared' in z): put({'info': z[6:200]}); continue
                    if not z or c['cur'] is None: continue
                    for s in c['cur']:
                        if keep(s, z): out.setdefault(s['key'], []).append(z[:2000])
                for key_, L in out.items(): put({'l': L, 's': key_})
            for c in chans:
                if c['tag']: jobs.beat(c['ch'], c)      # 장비 쪽 lease 갱신(15초마다 1바이트)
            if not got: time.sleep(0.15)
    finally:
        for c in chans: _endch(c, jobs, S_)
        try: S_.close()
        except Exception: pass


def _endch(c, jobs, S_):
    ch, tag = c['ch'], c['tag']
    try: ch.send('\x03'); ch.close()
    except Exception: pass
    if tag and jobs:
        try: jobs.end(tag, S_)
        except Exception: pass
    c['tag'] = None


def _stream_api(hub, x, srcs, put, st):
    """NSX Manager: 셸 없이 NSX API Range로 지난번 위치 뒤의 바이트만 읽는다(5초 쉬고 1번 요청)"""
    f = hub.of(x) if hasattr(hub, 'of') else hub; nid = x['node']; pos = {}; rest = {}
    paths = sorted({s['path'] for s in srcs})
    for p in paths:
        r = _napi(f.nsx, '/api/v1/cluster/%s/node/logs/%s/data' % (nid, p), rng='bytes=-131072')
        L = r.text.split('\n'); L = L[1:] if len(r.content) >= 131072 else L
        rest[p] = L.pop() if L else ''
        m = re.search(r'/(\d+)\s*$', r.headers.get('Content-Range') or '')      # 'bytes a-b/전체 크기': 읽은 끝 위치를 그대로 쓴다(크기를 따로 묻지 않고, 두 호출 사이에 쓰인 줄도 놓치지 않는다)
        pos[p] = int(m.group(1)) if m and r.status_code == 206 else int(_napi(f.nsx, '/api/v1/cluster/%s/node/logs/%s' % (nid, p)).json().get('log_size') or 0)
        _emit(srcs, p, L, put, HIST_LINES)
    # 장비에 남는 흔적을 줄인다: 크기 조회(log_size) 없이 Range로 '지금 위치부터'만 요청한다(요청 1번/주기).
    # 206 = 새 바이트(없으면 빈 본문), 400 = 시작 위치가 파일 끝을 넘음(파일이 돌았다) → 그때만 크기를 물어 처음부터 다시 따라간다(실측: NSX 4.2.3)
    while not st['stop']:
        for _ in range(MGR_POLL * 5):
            if st['stop']: return
            time.sleep(.2)
        for p in paths:
            try:
                a, b = pos[p], pos[p] + (4 << 20) - 1
                r = _napi(f.nsx, '/api/v1/cluster/%s/node/logs/%s/data' % (nid, p), rng='bytes=%d-%d' % (a, b), ok=(200, 206, 400, 416))
                if r.status_code in (400, 416):
                    n = int(_napi(f.nsx, '/api/v1/cluster/%s/node/logs/%s' % (nid, p)).json().get('log_size') or 0)
                    if n < pos[p]: pos[p], rest[p] = 0, ''; put({'info': '%s was rotated; following the new file' % p})
                    continue
                raw = r.content if r.status_code == 206 else r.content[a:b + 1]      # 200 = Range를 무시하고 전체를 보냈다
                if not raw: continue
                pos[p] = a + len(raw); L = (rest[p] + raw.decode(errors='replace')).split('\n'); rest[p] = L.pop()
                _emit(srcs, p, L, put)
            except Exception as e: put({'info': 'NSX API read failed, retrying: %s' % (str(e)[:160])})


def _emit(srcs, p, L, put, last=None):
    for s in srcs:
        if s['path'] != p: continue
        o = [z.rstrip('\r')[:2000] for z in L if keep(s, z)]
        if last: o = o[-last:]
        if o: put({'l': o, 's': s['key']})


# ───────────────────────── history load (last N MB of the current or an older file)
def gz_tail(raw, n, cap=256 << 20, step=4 << 20):
    """gzip 앞부분을 조각마다 풀면서 끝 n바이트만 남긴다(전체를 메모리에 풀지 않는다). 풀린 크기는 cap까지(P8)"""
    z = zlib.decompressobj(16 + zlib.MAX_WBITS); keep = bytearray(); total = 0; buf = raw
    while buf and total < cap:
        out = z.decompress(buf, step); buf = z.unconsumed_tail; total += len(out)
        keep += out
        if len(keep) > n: del keep[:len(keep) - n]
        if z.eof: break
    return bytes(keep)


def load(hub, x, src, mb=LOAD_MB_DEF, older=None):
    d = kind_of(x); mb = max(1, min(int(mb or LOAD_MB_DEF), LOAD_MB_MAX)); n = mb << 20
    if older and not older_ok(d, src, older): raise ValueError('This file is not an older copy of the selected log')
    p = older or src['path']
    if d == 'mgr':
        f = hub.of(x) if hasattr(hub, 'of') else hub
        if p.endswith('.gz'):
            raw = _napi(f.nsx, '/api/v1/cluster/%s/node/logs/%s/data' % (x['node'], p), rng='bytes=0-%d' % ((LOAD_MB_MAX << 20) - 1)).content      # 압축 파일은 앞에서부터(최대 25 MB) 받아 풀고 끝 N MB만 남긴다
            data = gz_tail(raw, n)
            txt, trunc = data.decode(errors='replace'), True
        else:
            r = _napi(f.nsx, '/api/v1/cluster/%s/node/logs/%s/data' % (x['node'], p), rng='bytes=-%d' % n); txt, trunc = r.text, len(r.content) >= n
    else:
        s, k, ip = _ssh(hub, x)
        try:
            if src.get('cmd'): txt, trunc = s.run(src['cmd']['load'] + ' | tail -c %d' % n, timeout=60), False
            else:
                rp = _realpath(s, d, p)
                cmd = 'zcat -- %s | tail -c %d' % (q(rp), n) if rp.endswith('.gz') else 'tail -c %d -- %s' % (n, q(rp))
                txt = s.run(cmd, timeout=90); trunc = len(txt.encode(errors='replace')) >= n - 4096
        finally:
            if d == 'vc': s.close()
    L = txt.split('\n')
    if trunc and len(L) > 1: L = L[1:]
    if L and not L[-1]: L.pop()
    o = [z.rstrip('\r')[:4000] for z in L if keep(src, z)]
    return {'lines': o, 'bytes': len(txt), 'truncated': trunc, 'file': p, 'fmt': src['fmt'], 'key': src['key']}


# ───────────────────────── legacy /api/logs list (old picker, collect.py)
def legacy():
    o = {}
    for k in ('edge', 'host'):
        o[k] = [(e['key'], e['name'], e['path']) for e in entries(k) if not e.get('glob') and not e.get('cmd') and not e.get('grep') and e.get('follow', True) and e['v'] == 'lab']
    return o
