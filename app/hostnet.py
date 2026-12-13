"""호스트 네트워크 구성도 — vCenter API만 읽는다(ESX root 불필요, 읽기 전용).
VM vNIC · vmk → 포트 그룹(VLAN · teaming) → VDS · 표준 vSwitch · NSX 스위치 → 업링크 ↔ vmnic → 상단 물리 스위치(CDP · LLDP).

fetch()  : vCenter에서 XML 원문을 읽어 문자열로 돌려준다(시험 fixture로 그대로 저장할 수 있게)
parse()  : 원문 → 화면용 구조(od). 장비를 부르지 않는다
view()   : 개체 탭 'Network layout'. 구성은 60초, CDP · LLDP 힌트는 5분 동안 다시 쓰고 vmnic 링크 상태는 매번 읽는다"""
import re, threading, time
import xml.etree.ElementTree as ET

XT = '{http://www.w3.org/2001/XMLSchema-instance}type'
HP = ['name', 'config.network.pnic', 'config.network.vswitch', 'config.network.proxySwitch', 'config.network.portgroup', 'config.network.vnic',
      'config.network.opaqueSwitch', 'config.network.opaqueNetwork', 'configManager.networkSystem', 'config.virtualNicManagerInfo.netConfig', 'network', 'vm']
PGP = ['name', 'key', 'config.distributedVirtualSwitch', 'config.defaultPortConfig', 'config.uplink', 'config.backingType', 'config.logicalSwitchUuid', 'config.segmentId']
DVSP = ['name', 'uuid', 'config.maxMtu', 'config.productInfo.version', 'config.uplinkPortPolicy', 'config.linkDiscoveryProtocolConfig', 'config.lacpGroupConfig']
VMP = ['name', 'runtime.powerState', 'config.hardware.device']
SVC = {'management': 'Management', 'vmotion': 'vMotion', 'vsan': 'vSAN', 'vsanWitness': 'vSAN witness', 'faultToleranceLogging': 'FT logging', 'vSphereReplication': 'Replication',
       'vSphereReplicationNFC': 'Replication NFC', 'vSphereProvisioning': 'Provisioning', 'vSphereBackupNFC': 'Backup NFC', 'nvmeTcp': 'NVMe/TCP', 'nvmeRdma': 'NVMe/RDMA', 'ptp': 'PTP'}
CACHE, HINT, LOCK = {}, {}, threading.Lock()
CFG_TTL, HINT_TTL = 60, 300


def _s(e): return ET.tostring(e, encoding='unicode') if e is not None else ''


def _objprops(vc, typ, mos, paths):
    """속성 하나가 이 vCenter 버전에 없으면(InvalidProperty) 속성마다 따로 시험해 읽을 수 있는 것만 다시 읽는다"""
    try: return vc.objprops(typ, mos, list(paths), raw=True)
    except RuntimeError as e:
        if 'InvalidProperty' not in str(e): raise
    ok = []
    for p in paths:
        try: vc.objprops(typ, mos[:1], [p], raw=True); ok.append(p)
        except RuntimeError as e:
            if 'InvalidProperty' not in str(e): raise
    return vc.objprops(typ, mos, ok, raw=True) if ok else {}


def fetch(vc, mo):
    """HostSystem moid → {'host': {속성: xml}, 'pg': {moid: {...}}, 'dvs': {...}, 'vm': {...}, 'hint': xml}"""
    h = _objprops(vc, 'HostSystem', [mo], HP).get(mo) or {}
    out = {'host': {k: _s(v) for k, v in h.items()}, 'pg': {}, 'dvs': {}, 'vm': {}, 'net': {}, 'hint': ''}
    refs = list(h['network']) if h.get('network') is not None else []
    pgs = [r.text for r in refs if r.get('type') == 'DistributedVirtualPortgroup']
    if pgs:
        for m, d in _objprops(vc, 'DistributedVirtualPortgroup', pgs, PGP).items(): out['pg'][m] = {k: _s(v) for k, v in d.items()}
    others = [r for r in refs if r.get('type') != 'DistributedVirtualPortgroup']
    for t in {r.get('type') or 'Network' for r in others}:
        try:
            for m, d in vc.objprops(t, [r.text for r in others if (r.get('type') or 'Network') == t], ['name']).items(): out['net'][m] = {'type': t, 'name': d.get('name') or m}
        except RuntimeError: pass
    sw = {}
    for d in out['pg'].values():
        e = ET.fromstring(d['config.distributedVirtualSwitch']) if d.get('config.distributedVirtualSwitch') else None
        if e is not None and e.text: sw[e.text] = e.get('type') or 'VmwareDistributedVirtualSwitch'
    for t in set(sw.values()):
        for m, d in _objprops(vc, t, [k for k, v in sw.items() if v == t], DVSP).items(): out['dvs'][m] = {k: _s(v) for k, v in d.items()}
    vms = [r.text for r in (h['vm'] if h.get('vm') is not None else [])]
    if vms:
        for m, d in vc.objprops('VirtualMachine', vms, VMP, raw=True).items(): out['vm'][m] = {k: _s(v) for k, v in d.items()}
    return out


def fetch_hint(vc, mo, raw):
    e = ET.fromstring(raw['host']['configManager.networkSystem']) if raw['host'].get('configManager.networkSystem') else None
    if e is None or not e.text: return ''
    try: return _s(vc.call('QueryNetworkHint', ('HostNetworkSystem', e.text)))
    except RuntimeError as x: return '<error>%s</error>' % str(x)[:200].replace('<', '(').replace('>', ')')


def fetch_pnic(vc, mo):
    from vmview import vc_el
    return _s(vc_el(vc, 'HostSystem', mo, ['config.network.pnic']).get('config.network.pnic'))


# ── parse
def _x(s):
    if not s: return None
    try: return ET.fromstring(s)
    except ET.ParseError: return None


def _t(e, p, d=''):
    if e is None: return d
    v = e.findtext(p)
    return d if v is None else v


def _vlan(e):
    """VmwareDistributedVirtualSwitchVlanSpec → (표시, 종류)"""
    if e is None: return '', ''
    t = e.get(XT, '')
    if 'TrunkVlanSpec' in t:
        r = ['%s-%s' % (a.findtext('start'), a.findtext('end')) if a.findtext('start') != a.findtext('end') else a.findtext('start') for a in e.findall('vlanId')]
        return 'Trunk ' + ', '.join(r), 'trunk'
    if 'PvlanSpec' in t: return 'PVLAN %s' % _t(e, 'pvlanId'), 'pvlan'
    v = _t(e, 'vlanId')
    return ('VLAN %s' % v if v not in ('', '0') else 'No VLAN (untagged)'), ('vlan' if v not in ('', '0') else 'none')


def _order(tp):
    """uplinkTeamingPolicy / nicTeaming → (active, standby, 정책 이름)"""
    if tp is None: return [], [], ''
    o = tp.find('uplinkPortOrder') if tp.find('uplinkPortOrder') is not None else tp.find('nicOrder')
    act = [z.text for z in (o.findall('activeUplinkPort') + o.findall('activeNic'))] if o is not None else []
    stb = [z.text for z in (o.findall('standbyUplinkPort') + o.findall('standbyNic'))] if o is not None else []
    pol = _t(tp, 'policy/value') or _t(tp, 'policy')
    return act, stb, pol


POL = {'loadbalance_srcid': 'Route based on originating virtual port', 'loadbalance_srcmac': 'Route based on source MAC hash', 'loadbalance_ip': 'Route based on IP hash',
       'loadbalance_loadbased': 'Route based on physical NIC load', 'failover_explicit': 'Use explicit failover order'}


def parse(raw, now=None, tree_vms=None, tep_ips=()):
    """tree_vms: {vm moid: 개체 id}(클릭하면 VM 개체로), tep_ips: 이 호스트의 TEP 주소(NSX 동기화에서 읽은 값)"""
    H = {k: _x(v) for k, v in raw['host'].items()}; warn = []
    pn = {}
    for p in (H.get('config.network.pnic') if H.get('config.network.pnic') is not None else []):
        sp = p.find('linkSpeed'); dev = _t(p, 'device')
        pn[_t(p, 'key')] = {'name': dev, 'up': sp is not None, 'mb': int(float(_t(sp, 'speedMb', '0') or 0)) if sp is not None else 0, 'duplex': _t(sp, 'duplex'), 'driver': _t(p, 'driver'), 'mac': _t(p, 'mac'), 'pci': _t(p, 'pci'),
                           'sw': '', 'uplink': '', 'hint': None, 'vlans': []}
    byname = {v['name']: v for v in pn.values()}
    sws, pgs, ends = [], [], []
    # 표준 vSwitch
    for s in (H.get('config.network.vswitch') if H.get('config.network.vswitch') is not None else []):
        sid = 'vss:' + _t(s, 'name'); ups = []
        for k in s.findall('pnic'):
            n = pn.get(k.text)
            if n: n['sw'], n['uplink'] = sid, n['name']; ups.append({'name': n['name'], 'nic': n['name']})
        a, b, pol = _order(s.find('spec/policy/nicTeaming'))
        sws.append({'id': sid, 'name': _t(s, 'name'), 'type': 'vSwitch', 'mtu': int(_t(s, 'mtu', '0') or 0), 'version': '', 'uplinks': ups, 'nsx': False, 'ports': int(_t(s, 'numPorts', '0') or 0), 'team': [a, b, POL.get(pol, pol)]})
    for g in (H.get('config.network.portgroup') if H.get('config.network.portgroup') is not None else []):
        sp = g.find('spec'); v = _t(sp, 'vlanId', '0'); sw = 'vss:' + _t(sp, 'vswitchName')
        a, b, pol = _order(g.find('computedPolicy/nicTeaming'))
        pgs.append({'id': 'vsspg:' + _t(sp, 'name'), 'name': _t(sp, 'name'), 'sw': sw, 'vlan': 'Trunk all (4095)' if v == '4095' else ('VLAN %s' % v if v != '0' else 'No VLAN (untagged)'), 'vk': 'trunk' if v == '4095' else ('vlan' if v != '0' else 'none'),
                    'active': a, 'standby': b, 'policy': POL.get(pol, pol), 'nsx': False, 'mo': ''})
    # VDS(proxySwitch = 이 호스트에서 본 VDS)
    dvs_by_uuid = {}
    for m, d in raw['dvs'].items():
        D = {k: _x(v) for k, v in d.items()}
        dvs_by_uuid[_t(D.get('uuid'), '.') or (D['uuid'].text if D.get('uuid') is not None else '')] = (m, D)
    for s in (H.get('config.network.proxySwitch') if H.get('config.network.proxySwitch') is not None else []):
        uu = _t(s, 'dvsUuid'); m, D = dvs_by_uuid.get(uu, ('', {})); sid = 'dvs:' + uu
        upn = {_t(u, 'key'): _t(u, 'value') for u in s.findall('uplinkPort')}
        ups = []
        for ps in s.findall('spec/backing/pnicSpec'):
            dev = _t(ps, 'pnicDevice'); un = upn.get(_t(ps, 'uplinkPortKey'), _t(ps, 'uplinkPortKey'))
            if dev in byname: byname[dev]['sw'], byname[dev]['uplink'] = sid, un
            ups.append({'name': un, 'nic': dev})
        for k, un in upn.items():
            if un not in [u['name'] for u in ups]: ups.append({'name': un, 'nic': ''})
        ups.sort(key=lambda u: [int(z) if z.isdigit() else z for z in re.split(r'(\d+)', u['name'] or '')])
        nsx = _t(s, 'hostLag') == '' and bool(re.search(r'nsx', _t(s, 'dvsName') + ' ' + _t(D.get('config.productInfo.version'), '.'), re.I))
        lacp = [(_t(l, 'name'), _t(l, 'mode'), _t(l, 'uplinkNum')) for l in (D.get('config.lacpGroupConfig') if D.get('config.lacpGroupConfig') is not None else [])]
        ld = D.get('config.linkDiscoveryProtocolConfig')
        sws.append({'id': sid, 'name': _t(s, 'dvsName'), 'type': 'VDS', 'mtu': int(_t(s, 'mtu', '0') or 0) or int((D.get('config.maxMtu').text if D.get('config.maxMtu') is not None else 0) or 0), 'version': (D['config.productInfo.version'].text or '') if D.get('config.productInfo.version') is not None else '',
                    'uplinks': ups, 'nsx': False, 'ports': int(_t(s, 'numPorts', '0') or 0), 'mo': m, 'lacp': lacp, 'disc': ('%s %s' % (_t(ld, 'protocol').upper(), _t(ld, 'operation'))).strip() if ld is not None else ''})
    sw_ids = {s['id'] for s in sws}
    # NSX(opaque) 스위치 — N-VDS
    for s in (H.get('config.network.opaqueSwitch') if H.get('config.network.opaqueSwitch') is not None else []):
        sid = 'nvds:' + _t(s, 'key'); ups = []
        for k in s.findall('pnic'):
            n = pn.get(k.text)
            if n: n['sw'], n['uplink'] = sid, n['name']; ups.append({'name': n['name'], 'nic': n['name']})
        sws.append({'id': sid, 'name': _t(s, 'name') or 'N-VDS', 'type': 'N-VDS', 'mtu': 0, 'version': '', 'uplinks': ups, 'nsx': True, 'ports': 0})
    # DV 포트 그룹
    pgkey = {}
    for m, d in raw['pg'].items():
        D = {k: _x(v) for k, v in d.items()}
        sw_e = D.get('config.distributedVirtualSwitch'); sw_m = sw_e.text if sw_e is not None else ''
        uu = next((u for u, (mm, _) in dvs_by_uuid.items() if mm == sw_m), '')
        if 'dvs:' + uu not in sw_ids: continue
        dpc = D.get('config.defaultPortConfig'); vl, vk = _vlan(dpc.find('vlan') if dpc is not None else None)
        a, b, pol = _order(dpc.find('uplinkTeamingPolicy') if dpc is not None else None)
        bt = D['config.backingType'].text if D.get('config.backingType') is not None else ''
        up = D.get('config.uplink') is not None and (D['config.uplink'].text or '') == 'true'
        nsx = bt == 'nsx' or D.get('config.logicalSwitchUuid') is not None
        name = D['name'].text if D.get('name') is not None else m; key = D['key'].text if D.get('key') is not None else m
        pgkey[key] = 'dvpg:' + m
        if nsx:
            for s in sws:
                if s['id'] == 'dvs:' + uu: s['nsx'] = True
        if up: continue      # 업링크 포트 그룹은 업링크 칸으로 그린다
        pgs.append({'id': 'dvpg:' + m, 'name': name, 'sw': 'dvs:' + uu, 'vlan': 'NSX segment' + (' (VNI %s)' % D['config.segmentId'].text if D.get('config.segmentId') is not None and (D['config.segmentId'].text or '').isdigit() else '') if nsx else vl,
                    'vk': 'nsx' if nsx else vk, 'active': [] if nsx else a, 'standby': [] if nsx else b, 'policy': 'Teaming from the NSX uplink profile' if nsx else POL.get(pol, pol), 'nsx': nsx, 'mo': m})
    # vmk
    svc = {}
    for c in (H.get('config.virtualNicManagerInfo.netConfig') if H.get('config.virtualNicManagerInfo.netConfig') is not None else []):
        t = _t(c, 'nicType')
        for s in c.findall('selectedVnic'): svc.setdefault((s.text or '').rsplit('-', 1)[-1], []).append(SVC.get(t, t))
    for v in (H.get('config.network.vnic') if H.get('config.network.vnic') is not None else []):
        dev = _t(v, 'device'); sp = v.find('spec'); ip = _t(sp, 'ip/ipAddress'); stack = _t(sp, 'netStackInstanceKey', 'defaultTcpipStack')
        pg = _t(v, 'portgroup'); dvp = sp.find('distributedVirtualPort') if sp is not None else None; op = sp.find('opaqueNetwork') if sp is not None else None
        if pg: pid = 'vsspg:' + pg
        elif dvp is not None: pid = pgkey.get(_t(dvp, 'portgroupKey')) or ('dvs:' + _t(dvp, 'switchUuid'))
        elif op is not None: pid = 'opq:' + _t(op, 'opaqueNetworkId')
        else: pid = ''
        s = list(svc.get(dev, []))
        if stack in ('vxlan', 'nsx-overlay') or ip in tep_ips: s.append('TEP')
        if stack == 'vmotion' and 'vMotion' not in s: s.append('vMotion')
        if stack == 'hyperbus': s.append('NSX hyperbus')
        if pid.startswith('dvs:'):      # NSX가 만든 포트(TEP · hyperbus)는 포트 그룹 없이 스위치에 직접 붙는다
            q = 'direct:' + pid[4:]
            if not any(p['id'] == q for p in pgs): pgs.append({'id': q, 'name': 'NSX system port (no port group)', 'sw': pid, 'vlan': 'NSX uplink profile', 'vk': 'nsx', 'active': [], 'standby': [], 'policy': 'Teaming from the NSX uplink profile', 'nsx': True, 'mo': '', 'sys': True})
            pid = q
        ends.append({'kind': 'vmk', 'name': dev, 'pg': pid, 'ip': ip, 'mtu': int(_t(sp, 'mtu', '0') or 0), 'svc': s, 'stack': stack, 'mac': _t(sp, 'mac'), 'up': True})
    for m, d in raw.get('net', {}).items():
        if d.get('type') == 'OpaqueNetwork': pgs.append({'id': 'opq:' + m, 'name': d['name'], 'sw': next((s['id'] for s in sws if s['type'] == 'N-VDS'), ''), 'vlan': 'NSX segment', 'vk': 'nsx', 'active': [], 'standby': [], 'policy': '', 'nsx': True, 'mo': m})
    netname = {m: d['name'] for m, d in raw.get('net', {}).items()}
    # VM vNIC
    for m, d in raw['vm'].items():
        D = {k: _x(v) for k, v in d.items()}; vn = D['name'].text if D.get('name') is not None else m; on = D.get('runtime.powerState') is not None and D['runtime.powerState'].text == 'poweredOn'
        for dv in (D.get('config.hardware.device') if D.get('config.hardware.device') is not None else []):
            if dv.find('macAddress') is None or dv.find('backing') is None: continue
            bk = dv.find('backing'); pid = ''
            if bk.find('port') is not None: pid = pgkey.get(_t(bk, 'port/portgroupKey'), '')
            elif bk.find('opaqueNetworkId') is not None: pid = next((p['id'] for p in pgs if p['id'] == 'opq:' + _t(bk, 'opaqueNetworkId')), '') or next((p['id'] for p in pgs if p['nsx'] and p['name'] == netname.get(_t(bk, 'network'), '')), '')
            elif bk.find('deviceName') is not None: pid = 'vsspg:' + _t(bk, 'deviceName')
            ends.append({'kind': 'vnic', 'name': '%s · %s' % (vn, _t(dv, 'deviceInfo/label') or 'NIC'), 'vm': vn, 'vmid': (tree_vms or {}).get(m, ''), 'pg': pid, 'ip': '', 'mac': _t(dv, 'macAddress'),
                         'up': on and _t(dv, 'connectable/connected') == 'true', 'off': not on})
    # CDP · LLDP · 관측 VLAN
    hx = _x(raw.get('hint') or '')
    herr = ''
    if hx is not None and hx.tag == 'error': herr = hx.text or ''
    elif hx is not None:
        for r in hx.findall('returnval'):
            n = byname.get(_t(r, 'device'))
            if not n: continue
            n['vlans'] = sorted({int(z.findtext('vlanId') or 0) for z in r.findall('subnet') if (z.findtext('vlanId') or '').isdigit()})
            c, l = r.find('connectedSwitchPort'), r.find('lldpInfo')
            if c is not None: n['hint'] = {'proto': 'CDP', 'sw': _t(c, 'devId'), 'port': _t(c, 'portId'), 'mgmt': _t(c, 'address') or _t(c, 'mgmtAddr'), 'vlan': _t(c, 'vlan'), 'mtu': _t(c, 'mtu'), 'model': _t(c, 'hardwarePlatform'), 'name': _t(c, 'systemName')}
            elif l is not None:
                P = {_t(q, 'key'): _t(q, 'value') for q in l.findall('parameter')}
                n['hint'] = {'proto': 'LLDP', 'sw': P.get('System Name') or _t(l, 'chassisId'), 'port': _t(l, 'portId'), 'mgmt': P.get('Management Address', ''), 'vlan': P.get('Vlan ID', ''), 'mtu': '', 'model': P.get('System Description', '')[:60], 'name': P.get('System Name', ''), 'pdesc': P.get('Port Description', '')}
    # 판정
    for s in sws:
        up = [u for u in s['uplinks'] if u['nic']]
        if s['type'] != 'vSwitch' or up:
            dn = [u['nic'] for u in up if not byname.get(u['nic'], {}).get('up')]
            if dn: warn.append(('bad', '%s: uplink %s link is down' % (s['name'], ', '.join(dn))))
            if len(up) == 1: warn.append(('warn', '%s has one uplink (no redundancy)' % s['name']))
            if not up: warn.append(('warn', '%s has no physical uplink on this host' % s['name']))
    for p in pgs:
        if p['active'] and all(not any(u['name'] == a and u['nic'] and byname.get(u['nic'], {}).get('up') for s in sws if s['id'] == p['sw'] for u in s['uplinks']) for a in p['active']) and any(s['id'] == p['sw'] and any(u['nic'] for u in s['uplinks']) for s in sws):
            warn.append(('bad', 'Port group %s: no active uplink is up' % p['name']))
    for e in ends:
        if e['kind'] == 'vmk' and e['mtu']:
            s = next((s for s in sws if s['id'] == e['pg'] or any(p['id'] == e['pg'] and p['sw'] == s['id'] for p in pgs)), None)
            if s and s['mtu'] and e['mtu'] > s['mtu']: warn.append(('bad', '%s MTU %d is larger than %s MTU %d' % (e['name'], e['mtu'], s['name'], s['mtu'])))
    for n in pn.values():
        h = n['hint']
        if h and h.get('mtu') and str(h['mtu']).isdigit() and n['sw']:
            s = next((s for s in sws if s['id'] == n['sw']), None)
            if s and s['mtu'] and int(h['mtu']) < s['mtu']: warn.append(('warn', '%s: physical switch port MTU %s is smaller than %s MTU %d' % (n['name'], h['mtu'], s['name'], s['mtu'])))
    used = {e['pg'] for e in ends}
    for p in pgs: p['n'] = sum(1 for e in ends if e['pg'] == p['id'])
    return {'od': 'hostnet', 'sw': sws, 'pg': pgs, 'end': ends, 'nic': sorted(pn.values(), key=lambda n: [int(z) if z.isdigit() else z for z in re.split(r'(\d+)', n['name'])]),
            'warn': warn, 'hint_err': herr, 'hint_ok': hx is not None and not herr, 'unused_pg': len([p for p in pgs if p['id'] not in used])}


def view(f, x):
    if not x.get('vc') or not x.get('mo') or x['vc'] not in getattr(f, 'vcs', {}):
        return {'raw': 'This host is not in a registered vCenter, so the network layout cannot be read. Register vCenter in Integrations.', 'note': ''}
    vc = f.vcs[x['vc']]; now = time.time(); k = (x['vc'], x['mo'])
    with LOCK: c = CACHE.get(k); h = HINT.get(k)
    if c and now - c[0] < CFG_TTL:
        raw = dict(c[1]); raw['host'] = dict(raw['host']); raw['host']['config.network.pnic'] = fetch_pnic(vc, x['mo'])
    else:
        raw = fetch(vc, x['mo'])
        with LOCK: CACHE[k] = (now, raw)
    if not h or now - h[0] > HINT_TTL:
        h = (now, fetch_hint(vc, x['mo'], raw))
        with LOCK: HINT[k] = h
    raw = dict(raw, hint=h[1])
    vms = {c_.get('mo'): c_['id'] for c_ in x.get('children', []) if c_.get('kind') == 'vm' and c_.get('mo')}
    d = parse(raw, now, vms, tuple(x.get('teps') or ()))
    d['read'] = {'cfg': round(now - (CACHE.get(k) or (now,))[0]), 'hint': round(now - h[0])}
    d['host'] = x['name']
    rows = [[e['kind'], e['name'], next((p['name'] for p in d['pg'] if p['id'] == e['pg']), e['pg']), e.get('ip', ''), ', '.join(e.get('svc', []))] for e in d['end']]
    return {'cols': ['Type', 'Name', 'Port group', 'IP', 'Services'], 'rows': rows, 'num': [], 'note': '', 'od': d}
