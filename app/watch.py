"""Focus에 담은 객체의 현재 값만 읽는다. NSX API와 vCenter API만 쓰고 Edge와 ESX에는 접속하지 않는다."""
import neterr      # 읽기 실패 이유를 고정 문구로
import concurrent.futures as cf, datetime, threading, time
from devices import STAT
MAX, PAR, TTL = 100, 4, 8
CACHE, LOCK = {}, threading.Lock()


def logical(f):
    """동기화한 구성에서 만든 논리 객체 목록(장비 조회 없음)."""
    r = f.raw or {}; n = lambda x: x.get('display_name') or x.get('id', ''); lbn = {x['path']: n(x) for x in r.get('lbs', [])}
    o = _logical(f, r, n, lbn); px = getattr(f, 'px', '')
    if px:
        def walk(x):
            x['id'] = px + x['id']
            for y in x.get('children', []): walk(y)
        for x in o: walk(x)
    return o


def _ha(f):
    """MSYNC-N1: Edge 에서 읽은 SR · LB 의 HA(이 인스턴스의 Edge 만). 게이트웨이 이름(SR-<이름>) · LB uuid(= Policy LBService unique_id) → [(Edge 이름, HA, 개체 ID)].
    같은 표시 이름의 게이트웨이가 둘 이상이면 어느 것의 SR 인지 모르므로 붙이지 않는다(query.Inventory.gw 와 같은 규칙)"""
    gw, lb = {}, {}
    for e in ((f.tree_ or {}).get('edges') or []):
        for c in e.get('children') or []:
            if c.get('kind') == 'sr': gw.setdefault(c['name'][3:] if c['name'].startswith('SR-') else c['name'], []).append((e['name'], c.get('ha', ''), c['id']))
            elif c.get('kind') == 'lb' and c.get('lb'): lb.setdefault(c['lb'], []).append((e['name'], c.get('ha', ''), c['id']))
    return gw, lb


def _att(x, ha):
    """논리 개체에 SR 정보를 단다: active · standby(Edge 이름), srs(Edge 위 SR · LB 개체 ID — 실시간 값은 그 개체에서). 읽은 SR 이 없으면 아무것도 달지 않는다"""
    if ha: x.update(active=sorted(e for e, h, _ in ha if h == 'Active'), standby=sorted(e for e, h, _ in ha if h == 'Standby'), srs=[i for _, _, i in ha])
    return x


def _logical(f, r, n, lbn):
    gha, lha = _ha(f); nc = {}
    for x in r.get('t0', []) + r.get('t1', []): nc[n(x)] = nc.get(n(x), 0) + 1
    o = [_att({'id': 'gw:' + x['path'], 'kind': k, 'name': n(x)}, gha.get(n(x)) if nc.get(n(x)) == 1 else None) for k, L in (('t0', r.get('t0', [])), ('t1', r.get('t1', []))) for x in L]      # ID 는 예전 그대로(gw:<Policy 경로>, 두 번째 NSX부터 앞에 인스턴스 표시)
    vs = {}; pl = {x['path']: x for x in r.get('pool', [])}; used = set()
    for v in r.get('vs', []):
        p = pl.get(v.get('pool_path')); used.add(v.get('pool_path'))
        vs.setdefault(v.get('lb_service_path'), []).append({'id': 'vs:' + v['path'], 'kind': 'vs', 'name': n(v), 'ip': v.get('ip_address', ''), 'children': [{'id': 'pool:' + p['path'], 'kind': 'pool', 'name': n(p), 'lb': v.get('lb_service_path')}] if p else []})
    lu = {x['path']: x.get('unique_id') for x in r.get('lbs', [])}
    o += [_att({'id': 'lbs:' + p, 'kind': 'lbs', 'name': t, 'children': vs.get(p, [])}, lha.get(lu.get(p))) for p, t in lbn.items()]
    return o + [{'id': 'vs:' + v['id'][3:], **{k: v[k] for k in ('kind', 'name', 'ip', 'children')}} for v in vs.get(None, [])]


def _up(o, v, hi, *cols):
    """(열, 경고, 위험[, 근거]). 경고 · 위험이 None이면 그 단계는 판정하지 않는다(NSX에서 끈 알람 정의). 근거는 화면 풍선에 보인다"""
    for c, w, b, *why in cols:
        x = o['v'].get(c)
        if why and why[0]: o.setdefault('lim', {})[c] = why[0]
        if not isinstance(x, (int, float)): continue
        s = 'bad' if b is not None and x >= b else 'warn' if w is not None and x >= w else 'ok'
        lv(o, s, c if s != 'ok' else '')


def _nsx(key, x):
    """NSX 알람 정의(nsxdefs) 기준 → _up 열 하나의 (경고, 위험, 근거)"""
    import nsxdefs
    L = nsxdefs.DEFS.lim(key, nsxdefs.px_of(x.get('id')))
    return L['w'], L['b'], L['text']


def lv(o, s, c=''):
    R = ['ok', 'unk', 'warn', 'bad']
    if R.index(s) > R.index(o['st']): o['st'] = s
    if c: o.setdefault('hot', {})[c] = s


def read(f, ids):
    """{id: {st, v, s, hot, t, err}} 와 이번에 쓴 호출 수."""
    ids = list(dict.fromkeys(ids))
    if len(ids) > MAX: raise ValueError('Up to %d objects can be read at once' % MAX)
    now, out, todo, c0 = time.time(), {}, [], dict(STAT); wk = __import__('world').W.get()
    with LOCK:
        for i in [i for i, (t, _) in CACHE.items() if now - t > 300]: CACHE.pop(i, None)
        for i in ids:
            if (wk, i) in CACHE and now - CACHE[(wk, i)][0] < TTL: out[i] = CACHE[(wk, i)][1]      # 캐시는 세계마다: 다른 세계에서 읽은 같은 ID 의 값을 주지 않는다
            else: todo.append(i)
    new = lambda: {'st': 'ok', 'v': {}, 's': {}, 't': time.time()}; jobs, vc, lbs = [], {}, {}
    raw = f.raw or {}; pools = {x['path']: x for x in raw.get('pool', [])}; vss = {x['path']: x for x in raw.get('vs', [])}; tn = {e['node']: e['name'] for e in f.tree_['edges'] if e.get('node')}
    for i in todo:
        p, _, path = (i[len(f.px):] if getattr(f, 'px', '') and i.startswith(f.px) else i).partition(':'); x = f.idx.get(i)
        if x and x['kind'] in ('host', 'vm') and x.get('mo'): vc.setdefault((x['vc'], 'HostSystem' if x['kind'] == 'host' else 'VirtualMachine'), []).append(x)
        elif x and x['kind'] == 'edge' and x.get('node'): jobs.append((i, edge, (f, x)))
        elif x and x['kind'] == 'mgr': jobs.append((i, mgr, (f, x)))
        elif p == 'gw' and path in {g['path'] for k in ('t0', 't1') for g in raw.get(k, [])}: jobs.append((i, gw, (f, path, tn)))
        elif p == 'ds' and path.count(':') == 1: vc.setdefault((path.split(':')[0], 'Datastore'), []).append({'id': i, 'mo': path.split(':')[1]})
        elif p == 'lbs' and any(z['path'] == path for z in raw.get('lbs', [])): lbs.setdefault(path, []).append(i)
        elif p == 'vs' and path in vss and vss[path].get('lb_service_path'): lbs.setdefault(vss[path]['lb_service_path'], []).append(i)
        elif p == 'vs' and path in vss: out[i] = dict(new(), st='unk', err='Not attached to a load balancer, so it has no status')
        elif p == 'pool' and path in pools:
            l = next((v.get('lb_service_path') for v in vss.values() if v.get('pool_path') == path and v.get('lb_service_path')), None)
            if l: lbs.setdefault(l, []).append(i)
            else: out[i] = dict(new(), st='unk', err='Not used by a virtual server')
        else: out[i] = dict(new(), st='unk', err='No summary values for this object. Open it in Object Browser for live values' if x else 'Not in the inventory')
    def run(i, fn, a):
        o = new()
        try: fn(o, *a)
        except Exception as e: o.update(st='unk', err=str(e) or type(e).__name__)
        return {i: o}
    def vrun(k, L):
        try: return vcread(f, k, L, new)
        except Exception as e: return {x['id']: dict(new(), st='unk', err=str(e) or type(e).__name__) for x in L}
    def lrun(path, L):
        try: return lbread(f, path, L, new, vss, pools)
        except Exception as e: return {i: dict(new(), st='unk', err=str(e) or type(e).__name__) for i in L}
    with cf.ThreadPoolExecutor(PAR) as p:
        r = [p.submit(run, *j) for j in jobs] + [p.submit(vrun, *z) for z in vc.items()] + [p.submit(lrun, *z) for z in lbs.items()]
        for z in r: out.update(z.result())
    with LOCK:
        for i in todo: CACHE[(wk, i)] = (time.time(), out[i])
    return {'t': time.time(), 'o': out, 'calls': {k: STAT[k] - c0.get(k, 0) for k in STAT}, 'fresh': len(todo)}


def edge(o, f, x):
    j = f.nsx.get('/api/v1/transport-nodes/%s/status' % x['node']); s = (j.get('node_status') or {}).get('system_status') or {}; c = s.get('cpu_usage') or {}; t = j.get('tunnel_status') or {}
    v = o['v']; v['Status'] = j.get('status', '?'); r = lambda k: None if c.get(k) is None else round(float(c[k]), 1)
    v['DPDK max %'], v['Service max %'] = r('highest_cpu_core_usage_dpdk'), r('highest_cpu_core_usage_non_dpdk')
    if s.get('mem_total') and s.get('mem_used') is not None: v['Memory %'] = round(100 * s['mem_used'] / s['mem_total'], 1)
    else: lv(o, 'unk', 'Memory %')      # QA OPS9-N2: 사용량을 못 읽으면 0%(녹색)가 아니라 확인하지 못함
    if t: v['Tunnels'] = '%s up, %s down' % (t.get('up_count', 0), t.get('down_count', 0))
    if v['Status'] != 'UP': lv(o, 'warn' if v['Status'] == 'DEGRADED' else 'bad', 'Status')
    if t.get('down_count'): lv(o, 'bad', 'Tunnels')
    # 기준 = NSX 알람 정의(GET /api/v1/events, nsxdefs): DPDK · 서비스 코어 · Edge 메모리. 고객이 NSX에서 바꾼 값을 따른다
    _up(o, v, 0, ('DPDK max %',) + _nsx('edge.dpdk', x), ('Service max %',) + _nsx('edge.service', x), ('Memory %',) + _nsx('edge.mem', x))


def mgr(o, f, x):
    s = f.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}; v = o['v']
    la = s.get('load_average') or []
    if la: v['System load (1 / 5 / 15 min)'] = ' / '.join('%.2f' % float(z) for z in la[:3]) + (' · %d vCPU' % s['cpu_cores'] if s.get('cpu_cores') else '')      # NSX 화면의 System Load 와 같은 원래 숫자
    if s.get('mem_total') and s.get('mem_used') is not None: v['Memory %'] = round(100 * s['mem_used'] / s['mem_total'], 1)
    else: lv(o, 'unk', 'Memory %')      # QA OPS9-N2: 같은 부류(Manager)
    d = [100 * z['used'] / z['total'] for z in s.get('file_systems', []) if z.get('total') and z['total'] > 1 << 20 and z.get('mount', '').startswith('/')]
    if d: v['Disk max %'] = round(max(d), 1)
    if not v: raise RuntimeError('NSX Manager returned no values')
    # load average는 CPU 사용률이 아니라 판정하지 않는다(NSX도 load로 알람을 내지 않는다). 메모리 · 디스크는 NSX 알람 정의
    _up(o, v, 0, ('Memory %',) + _nsx('mgr.mem', x), ('Disk max %',) + _nsx('mgr.disk', x))


def gw(o, f, path, tn):
    t = 'tier0' if '/tier-0s/' in path else 'tier1'; j = f.nsx.get('/policy/api/v1%s/state' % path); v = o['v']; s = j.get(t + '_status') or {}; n = s.get('per_node_status') or []
    st = (j.get(t + '_state') or {}).get('state', '?'); v['Realization'] = st; nm = lambda z: tn.get(z.get('transport_node_id'), '?'); w = lambda k: ', '.join(sorted(nm(z) for z in n if z.get('high_availability_status') == k))
    v['Active'], v['Standby'] = w('ACTIVE'), w('STANDBY'); x = [z for z in n if z.get('high_availability_status') not in ('ACTIVE', 'STANDBY')]
    if st not in ('in_sync', 'success'): lv(o, 'warn', 'Realization')
    if n and not v['Active']: v['Active'] = 'None'; lv(o, 'bad', 'Active')
    if x: v['Standby'] = (v['Standby'] + ' ' + ', '.join('%s %s' % (nm(z), z.get('high_availability_status')) for z in x)).strip(); lv(o, 'warn', 'Standby')
    if not n: v['Active'] = 'Distributed only'
    if s.get('last_update_timestamp'): o['t'] = s['last_update_timestamp'] / 1000
    if t == 'tier0':
        up = tot = 0; er = []
        try: L_ = f.nsx.get('/policy/api/v1%s/locale-services' % path).get('results', [])
        except Exception as e: L_ = []; er.append(e)
        for l in L_:
            try: r = f.nsx.get('/policy/api/v1%s/locale-services/%s/bgp/neighbors/status' % (path, l['id'])).get('results', [])
            except Exception as e: er.append(e); continue
            r = [z for z in r if z.get('type', 'USER') != 'INTER_SR']; tot += len(r); up += sum(z.get('connection_state') == 'ESTABLISHED' for z in r)
        if tot: v['BGP'] = '%d of %d established' % (up, tot) + (' (%d locale services not read)' % len(er) if er else '')
        elif er: v['BGP'] = 'Not read: %s' % neterr.short(er[0], 120); lv(o, 'unk', 'BGP')      # 읽기 실패를 "BGP 없음 · 정상"으로 보이지 않는다(QA FO-10)
        if up < tot: lv(o, 'bad', 'BGP')
        elif er and tot: lv(o, 'unk', 'BGP')


def lbread(f, path, L, new, vss, pools):
    j = f.nsx.get('/policy/api/v1%s/detailed-status?source=cached' % path); R = j.get('results') or [{}]; r = R[0]; out = {}
    V = {z['virtual_server_path']: z.get('status', '?') for q in R for z in q.get('virtual_servers', [])}; P = {z['pool_path']: z for q in R for z in q.get('pools', [])}
    def mem(p): m = p.get('members', []); return sum(z.get('status') == 'UP' for z in m), len(m)
    good = lambda s: s in ('UP', 'DISABLED')
    for i in L:
        k, _, q = i.partition(':'); o = out[i] = new(); v = o['v']
        if r.get('last_update_timestamp'): o['t'] = r['last_update_timestamp'] / 1000
        if k == 'lbs':
            v['Status'] = r.get('service_status', '?'); b = [z for z in V.values() if not good(z)]; v['Virtual servers'] = '%d of %d up' % (sum(z == 'UP' for z in V.values()), len(V)); m = [mem(z) for z in P.values()]; v['Pool members'] = '%d of %d up' % (sum(a for a, _ in m), sum(c for _, c in m))
            if v['Status'] != 'UP': lv(o, 'bad', 'Status')
            if b: lv(o, 'bad', 'Virtual servers')
            if any(a < c for a, c in m): lv(o, 'warn', 'Pool members')
        elif k == 'vs':
            x = vss[q]; v['Status'] = V.get(q, '?'); v['VIP'] = '%s:%s' % (x.get('ip_address', ''), ','.join(x.get('ports', [])))
            if x.get('pool_path') in P: a, c = mem(P[x['pool_path']]); v['Pool members'] = '%d of %d up' % (a, c); a < c and lv(o, 'warn' if a else 'bad', 'Pool members')
            if v['Status'] == '?': lv(o, 'unk')
            elif not good(v['Status']): lv(o, 'bad', 'Status')
        else:
            if q not in P: o.update(st='unk', err='NSX returned no status for this pool'); continue
            a, c = mem(P[q]); v['Members up'] = '%d of %d' % (a, c); d = ['%s:%s %s' % (z.get('ip_address'), z.get('port'), z.get('status')) for z in P[q].get('members', []) if z.get('status') != 'UP']; v['Not up'] = ', '.join(d[:5]) + (' +%d' % (len(d) - 5) if len(d) > 5 else '')
            if a < c: lv(o, 'warn' if a else 'bad', 'Members up')
    return out


def vcread(f, key, L, new):
    vi, typ = key; v = f.vcs.get(vi); out = {x['id']: new() for x in L}
    if not v: raise RuntimeError('vCenter is not registered or stopped')
    paths = {'HostSystem': ['runtime.connectionState', 'runtime.inMaintenanceMode'], 'VirtualMachine': ['runtime.powerState'], 'Datastore': ['summary.capacity', 'summary.freeSpace', 'summary.accessible', 'summary.type']}[typ]
    pr = v.objprops(typ, [x['mo'] for x in L], paths); pf = {}
    on = [x for x in L if x['mo'] in pr and (pr[x['mo']].get('runtime.connectionState') == 'connected' if typ == 'HostSystem' else pr[x['mo']].get('runtime.powerState') == 'poweredOn')]
    if typ != 'Datastore' and on: pf = v.perf(typ, [x['mo'] for x in on], ('cpu.usage.average', 'mem.usage.average', 'net.received.average', 'net.transmitted.average', 'disk.maxTotalLatency.latest') + (('cpu.ready.summation',) if typ == 'VirtualMachine' else ()), 15)
    for x in L:
        o = out[x['id']]; d = pr.get(x['mo']); w = o['v']
        if d is None: o.update(st='unk', err='Not found in vCenter'); continue
        if typ == 'Datastore':
            c, fr = float(d.get('summary.capacity') or 0), d.get('summary.freeSpace'); c = c if fr not in (None, '') else 0; fr = float(fr or 0); w['State'] = 'Accessible' if d.get('summary.accessible') == 'true' else 'Not accessible'; w['Used %'] = round(100 - 100 * fr / c, 1) if c else ''; w['Free GB'] = round(fr / 2 ** 30) if c else ''; w['Capacity GB'] = round(c / 2 ** 30) if c else ''; w['Type'] = d.get('summary.type', '')      # QA OPS12-N4: 여유 공간을 못 읽으면 100% 사용(위험)이 아니라 확인하지 못함(용량을 못 읽은 것과 같이)
            if w['State'] != 'Accessible': lv(o, 'bad', 'State')
            if not c: lv(o, 'unk', 'Used %')      # QA FO-05 · OPS12-N4: 용량이나 여유 공간을 못 읽으면 0% · 100%가 아니라 확인하지 못함
            _up(o, w, 0, ('Used %', 80, 90)); continue
        p = pf.get(x['mo'], {}); S = lambda k, m: [round(z * m, 2) for z in p.get(k, []) if z >= 0]
        if typ == 'HostSystem':
            w['State'] = d.get('runtime.connectionState', '?')
            if w['State'] != 'connected': lv(o, 'bad', 'State')
            elif d.get('runtime.inMaintenanceMode') == 'true': w['State'] = 'maintenance'; lv(o, 'warn', 'State')
        else:
            w['Power'] = {'poweredOn': 'On', 'poweredOff': 'Off'}.get(d.get('runtime.powerState'), d.get('runtime.powerState', '?'))
        r, t = S('net.received.average', .008), S('net.transmitted.average', .008); s = o['s']
        s['CPU %'], s['Memory %'], s['Network Mbps'], s['Disk latency ms'] = S('cpu.usage.average', .01), S('mem.usage.average', .01), [round(a + b, 2) for a, b in zip(r, t)], S('disk.maxTotalLatency.latest', 1)
        if typ == 'VirtualMachine': s['Ready %'] = S('cpu.ready.summation', 1 / 200 / max(1, x.get('vcpu') or 1))
        for k in list(s):
            if s[k]: w[k] = s[k][-1]
            else: s.pop(k)
        if x['mo'] in {z['mo'] for z in on}:      # QA OPS12-N4: 켜진 VM · 연결된 호스트인데 값이 없으면 녹색이 아니라 확인하지 못함
            if not s: lv(o, 'unk'); o['err'] = 'vCenter returned no real-time value'
            elif typ == 'VirtualMachine' and 'Ready %' not in w: lv(o, 'unk', 'Ready %')
        ts = p.get('_t') or []
        try: o['t'] = datetime.datetime.fromisoformat(ts[-1].replace('Z', '+00:00')).timestamp()
        except (IndexError, ValueError): pass
        _up(o, w, 0, ('CPU %', 80, 95), ('Memory %', 90, 97), ('Ready %', 5, 10), ('Disk latency ms', 25, 50))
    return out
