"""개체 탭 그림 · 판정용 구조(od). 탭이 이미 읽은 결과(표 · 원문)만 다시 쓰고 장비를 더 부르지 않는다.
예외: Edge 물리 포트의 업링크 이름 · 전송 VLAN과 NSX Manager VIP는 NSX API에서 읽어 10분 동안 다시 쓴다(Edge · ESX 장비 호출 없음).

attach(VIEWS) 가 inspect_.VIEWS 의 탭 함수를 감싸 결과에 'od' 를 붙인다. 화면(static/objdiag.js)은 'od' 가 있으면 그림을,
없으면 원래 표 · 원문을 그린다. 원래 결과(표 · 원문)는 그대로 두므로 상태 비교 · 기간 수집 · 내보내기는 바뀌지 않는다."""
import json, re, threading, time

import nsxdefs

V = lambda r: r.get('v') if isinstance(r, dict) else r
NSXC, NSXL = {}, threading.Lock()
NSX_TTL = 600


# ── 공통: 주소 → 개체(호스트 · Edge · Manager). NSX 동기화가 만든 인벤토리 + Edge TEP(NSX transport node 상태, 10분 캐시)
def edge_teps(f):
    out = {}
    for d in (getattr(f, 'tree_', None) or {}).get('edges', []) or []:
        if not d.get('node'): continue
        s, _ = nsx_cached(f, '/api/v1/transport-nodes/%s/state' % d['node'])
        for hs in (s or {}).get('host_switch_states') or [] if isinstance(s, dict) else []:
            for e in hs.get('endpoints') or []:
                if e.get('ip'): out[e['ip']] = d
    return out


def who(f, ip, teps=None):
    if not ip: return None
    t = getattr(f, 'tree_', None) or {}
    for k in ('mgr', 'edges', 'hosts'):
        for d in t.get(k, []) or []:
            if d.get('ip') == ip or ip in (d.get('ips') or []): return {'id': d.get('id'), 'name': d.get('name'), 'kind': d.get('kind')}
    d = (teps if teps is not None else {}).get(ip)
    return {'id': d.get('id'), 'name': d.get('name'), 'kind': d.get('kind')} if d else None


def nsx_cached(f, path):
    """NSX API GET 결과를 10분 동안 다시 쓴다(실패도 1분 기억해 5초 새로 고침마다 다시 부르지 않는다)"""
    k = (id(getattr(f, 'nsx', None)), path); now = time.time()
    with NSXL:
        c = NSXC.get(k)
        if c and now - c[0] < (NSX_TTL if c[2] is None else 60): return c[1], c[2]
    try: v, e = f.nsx.get(path), None
    except Exception as x: v, e = None, str(x)[:200]
    with NSXL: NSXC[k] = (now, v, e)
    return v, e


# ── Edge › Manager · Controller connection
def managers(t):
    """get managers 원문 → [{ip, state, proto, cur}]"""
    out = []
    for l in t.splitlines():
        m = re.match(r'\s*-\s+(\S+)\s+(.*?)\s*(\*)?\s*$', l)
        if not m: continue
        st = m.group(2).strip(); p = re.search(r'\(([^)]*)\)', st)
        out.append({'ip': m.group(1), 'state': re.sub(r'\s*\([^)]*\)', '', st).strip(), 'proto': p.group(1) if p else '', 'cur': bool(m.group(3))})
    return out


def controllers(t):
    """get controllers 원문(표) → [{ip, port, ssl, status, master, session, fqdn, fail}]"""
    L = [l for l in t.splitlines() if l.strip()]
    h = next((i for i, l in enumerate(L) if 'Controller IP' in l), None)
    if h is None: return []
    out = []
    for l in L[h + 1:]:
        c = re.split(r'\s{2,}', l.strip())
        if len(c) < 6 or not re.match(r'[\d.:a-fA-F]+$', c[0]): continue
        c += [''] * (8 - len(c))
        out.append({'ip': c[0], 'port': c[1], 'ssl': c[2], 'status': c[3], 'master': c[4].lower() == 'true', 'session': c[5], 'fqdn': '' if c[6] in ('NA', '') else c[6], 'fail': '' if c[7] in ('NA', '') else c[7]})
    return out


def note(t):
    """읽기 실패 이유 한 줄 — 장비가 돌려준 오류 문장(% … · Error: …)이 있으면 그 줄, 없으면 빈 출력 표시"""
    if t is None: return ''      # 원문이 결과에 없으면(표만 받음) 이유를 지어내지 않는다
    L = [l.strip() for l in str(t or '').splitlines() if l.strip() and not l.strip().startswith('[')]
    e = next((l for l in L if l.startswith('%') or l.lower().startswith(('error', 'failed')) or 'not found' in l.lower()), '')
    return ' (the device answered: %s)' % e[:120] if e else ' (no output)' if not L else ''


def unk(od, what, t='', **k):
    """입력을 하나도 해석하지 못한 판정 — 정상(ok)도 장애(bad)도 아닌 확인하지 못함"""
    return dict({'od': od, 'find': [['unk', what + note(t)]]}, **k)


def ctl_od(f, x, r):
    raw = r.get('raw', ''); a, _, b = raw.partition('[Controller]')
    M, C = managers(a.replace('[Manager]', '')), controllers(b)
    ips = sorted({z['ip'] for z in M} | {z['ip'] for z in C}, key=lambda s: [int(p) if p.isdigit() else p for p in re.split(r'[.:]', s)])
    nodes, find = [], []
    for ip in ips:
        m = next((z for z in M if z['ip'] == ip), None); c = next((z for z in C if z['ip'] == ip), None); o = who(f, ip) or {}
        ms = 'ok' if m and m['state'].lower() == 'connected' else 'bad' if m else 'off'
        if c is None: cs = 'off'
        elif c['status'].lower() == 'connected' and c['session'].lower() == 'up': cs = 'ok'
        elif c['status'].lower() == 'not used': cs = 'idle'
        else: cs = 'bad'
        nodes.append({'ip': ip, 'name': o.get('name', ''), 'id': o.get('id', ''), 'mgr': m, 'ctl': c, 'ms': ms, 'cs': cs})
    up = [n for n in nodes if n['ms'] == 'ok']; act = [n for n in nodes if n['cs'] == 'ok']; ms_ = [n for n in nodes if n['ctl'] and n['ctl']['master']]
    # 읽은 것이 없으면(표 머리 · 행을 하나도 해석하지 못함) 장애로 단정하지 않고 확인하지 못함(QA FO-03, 공통 규칙: 0개 읽음 = unknown)
    if not M: find.append(['unk', 'The Manager connection list could not be read from the Edge%s' % note(a)])
    elif not up: find.append(['bad', 'No NSX Manager connection is up'])
    elif len(up) < len(M): find.append(['warn', 'Manager connection is down: %s' % ', '.join(n['name'] or n['ip'] for n in nodes if n['ms'] == 'bad')])
    if not C: find.append(['unk', 'The controller (CCP) session table could not be read from the Edge%s' % note(b)])
    elif not act: find.append(['bad', 'No controller (CCP) session is up. The Edge does not receive new configuration or forwarding updates'])
    for n in nodes:
        c = n['ctl']
        if c and c['fail']: find.append(['bad', 'Controller %s: %s' % (n['name'] or n['ip'], c['fail'])])
    if ms_ and act and ms_[0]['ip'] != act[0]['ip']: find.append(['warn', 'The connected controller (%s) is not the Physical Master (%s)' % (act[0]['ip'], ms_[0]['ip'])])
    if not find: find.append(['ok', 'Connected to %d of %d Managers, controller session up with %s' % (len(up), len(M), act[0]['name'] or act[0]['ip'])])
    st = re.findall(r'\w{3} \w{3} \d{2} \d{4} UTC [\d:.]+', raw)
    return {'od': 'ctl', 'edge': x.get('name'), 'eid': x.get('id'), 'eip': x.get('ip'), 'nodes': nodes, 'find': find, 'at': st[-1] if st else ''}


# ── TEP · BFD 그물(Edge BFD · TEP tunnels, 호스트 TEP tunnels (BFD))
def bfd_od(f, x, r):
    S, tp = [], edge_teps(f)
    for w in r.get('rows', []):
        t, lo, re_, st, enc, iv, dg, ld, lu = (list(w) + [''] * 9)[:9]
        o = who(f, re_, tp) or {}
        S.append({'type': t, 'local': lo, 'remote': re_, 'state': str(V(st)), 'ok': str(V(st)).lower() == 'up', 'encap': enc, 'iv': iv, 'diag': dg, 'down': ld, 'up': lu, 'name': o.get('name', ''), 'id': o.get('id', '')})
    return mesh(x, S, 'bfd')


def tun_od(f, x, r):
    S, tp = [], edge_teps(f)
    for w in r.get('rows', []):
        enc, lo, re_, mtu, ad, rx, tx, rxd, txd = (list(w) + [''] * 9)[:9]
        o = who(f, re_, tp) or {}
        S.append({'type': 'TUNNEL', 'local': lo, 'remote': re_, 'state': str(V(ad)), 'ok': str(V(ad)).lower() == 'up', 'encap': enc, 'mtu': mtu, 'rx': rx, 'tx': tx, 'rxd': rxd, 'txd': txd, 'name': o.get('name', ''), 'id': o.get('id', '')})
    return mesh(x, S, 'tun')


def hbfd_od(f, x, r):
    S, tp = [], edge_teps(f)
    for w in r.get('rows', []):
        lo, re_, st, dg, fl, rx, tx = (list(w) + [''] * 7)[:7]
        o = who(f, re_, tp) or {}
        S.append({'type': 'TUNNEL', 'local': lo, 'remote': re_, 'state': str(V(st)), 'ok': str(V(st)).lower() == 'up', 'diag': dg, 'flap': fl, 'rx': rx, 'tx': tx, 'name': o.get('name', ''), 'id': o.get('id', '')})
    m = mesh(x, S, 'hbfd'); nt = str(r.get('note') or '')
    if nt.startswith(('partly unparsed', 'unparsed', 'no rows read')):      # QA OPS12-N5: 일부만 읽은 표를 '모두 정상'으로 보이지 않는다
        m['find'] = [['info', '%d sessions read are up' % len(S)] if z[0] == 'ok' else z for z in m['find'] if not (z[0] == 'unk' and z[1] == 'No session was reported')]
        m['find'].insert(0, ['unk', 'Some TEP tunnel lines could not be read, so those tunnels are not judged: %s' % nt])
    return m


# 부팅 뒤 누적 카운터(포트 rx 오류 · no-buffer · tx 드롭, 터널 rx 드롭): 값이 0 이 아니라는 것만으로는 판정하지 않는다(QA ACC-08).
# 오래 돈 Edge 는 거의 항상 0 이 아니므로, 같은 탭을 다시 읽었을 때 늘어난 만큼(구간 증가량)으로 경고하고, 처음 읽은 값 · 늘지 않은 값은 정보로만 보인다.
CNT, CNTL, CNT_TTL = {}, threading.Lock(), 900      # (개체, 포트 · 터널, 카운터) → (시각, 값). 15분 지난 기록은 비교에 쓰지 않는다


def cum(key, v, what, now=None):
    """누적 카운터 하나 → 판정 행. 이전 읽기보다 늘었으면 warn(증가량 · 구간), 아니면 info(누적 값)"""
    now = now or time.time()
    with CNTL:
        p = CNT.get(key); CNT[key] = (now, v)
        if len(CNT) > 20000: [CNT.pop(k) for k in sorted(CNT, key=lambda k: CNT[k][0])[:5000]]
    if p and now - p[0] <= CNT_TTL and v >= p[1]:
        d = v - p[1]
        if d > 0: return ['warn', '%s: +%d in the last %d s (%d since boot)' % (what, d, max(1, round(now - p[0])), v)]
        return ['info', '%s: %d since boot, not increasing in the last %d s' % (what, v, max(1, round(now - p[0])))]
    return ['info', '%s: %d since boot (count since the Edge started; refresh to see whether it is still increasing)' % (what, v)]


def mesh(x, S, src):
    find = []; dn = [s for s in S if not s['ok']]
    if not S: find.append(['unk', 'No session was reported'])
    for s in dn: find.append(['bad', '%s %s → %s is %s%s' % (s['type'].title() if s['type'] else 'Session', s['local'], s['name'] or s['remote'], s['state'] or 'down', (' (%s)' % s['diag']) if s.get('diag') and s['diag'] != 'No Diagnostic' else '')])
    for s in S:
        if src == 'tun' and str(s.get('rxd', '')).isdigit() and int(s['rxd']) > 0: find.append(cum((x.get('id'), 'tun', s.get('remote')), int(s['rxd']), 'Tunnel to %s: packets dropped on receive' % (s['name'] or s['remote'])))
        if src == 'hbfd' and str(s.get('flap', '')).isdigit() and int(s['flap']) >= 10: find.append(['warn', 'Tunnel to %s went down and up %s times (flap count)' % (s['name'] or s['remote'], s['flap'])])
    if S and not dn and not [z for z in find if z[0] in ('bad', 'warn')]: find.insert(0, ['ok', 'All %d sessions are up' % len(S)])
    return {'od': 'mesh', 'src': src, 'me': x.get('name'), 'mid': x.get('id'), 'mkind': x.get('kind'), 'sess': S, 'find': find}


# ── Edge › Physical ports
def edge_uplinks(f, x):
    """fp-eth → (호스트 스위치 이름, 업링크 이름, 전송 VLAN, teaming) — NSX transport node 구성(10분 캐시)"""
    tn, e = nsx_cached(f, '/api/v1/transport-nodes/%s' % x.get('node', ''))
    out = {}
    if not isinstance(tn, dict): return out, e
    for hs in ((tn.get('host_switch_spec') or {}).get('host_switches') or []):
        prof = {}
        for p in hs.get('host_switch_profile_ids') or []:
            if p.get('key') == 'UplinkHostSwitchProfile':
                prof, _ = nsx_cached(f, '/api/v1/host-switch-profiles/%s' % p.get('value'))
                prof = prof or {}
        tm = prof.get('teaming') or {}; act = [u.get('uplink_name') for u in tm.get('active_list') or []]; stb = [u.get('uplink_name') for u in tm.get('standby_list') or []]
        for pn in hs.get('pnics') or []:
            u = pn.get('uplink_name'); out[pn.get('device_name')] = {'sw': hs.get('host_switch_name', ''), 'uplink': u, 'vlan': prof.get('transport_vlan'), 'profile': prof.get('display_name', ''),
                                                                    'role': 'Active' if u in act else 'Standby' if u in stb else '', 'policy': tm.get('policy', ''), 'mtu': prof.get('mtu') or hs.get('mtu')}
    return out, e


def ports_od(f, x, r):
    up, e = edge_uplinks(f, x); P, find = [], []
    for w in r.get('rows', []):
        n, lk, sp, dp, mac, rxe, rxm, nob, txd = (list(w) + [''] * 9)[:9]
        if not str(V(lk)).strip(): continue      # 링크 상태 칸이 없는 행은 해석하지 못한 줄
        use = V(lk) != 'Not in use'; ok = str(V(lk)).lower() == 'up'
        pid = next((c['id'] for c in x.get('children', []) if c.get('kind') == 'pport' and c.get('name') == n), '')
        P.append({'name': n, 'link': str(V(lk)), 'use': use, 'ok': ok, 'speed': sp, 'duplex': dp, 'mac': mac, 'rxe': rxe, 'rxm': rxm, 'nob': nob, 'txd': txd, 'id': pid, 'nsx': up.get(n)})
        if use and not ok: find.append(['bad', '%s link is %s' % (n, V(lk))])
        for k, t in (('rxe', 'receive errors'), ('nob', 'no-buffer drops'), ('txd', 'transmit drops')):
            if use and str(P[-1][k]).isdigit() and int(P[-1][k]) > 0: find.append(cum((x.get('id'), n, k), int(P[-1][k]), '%s: %s' % (n, t)))
    ms = [p for p in P if p['use'] and str(p['rxm']).isdigit() and int(p['rxm']) > 0]
    if ms: find.append(['info', 'Packets missed on receive since boot (the DPDK core did not poll in time): %s. Compare with Per-core processing' % ', '.join('%s %s' % (p['name'], p['rxm']) for p in ms)])
    if not P: find.insert(0, ['unk', 'No physical port could be read from the Edge%s' % note(r.get('raw'))])
    elif not sum(p['use'] for p in P): find.insert(0, ['unk', 'The Edge reported %d ports but none in use by the datapath' % len(P)])
    elif not [z for z in find if z[0] in ('bad', 'warn')]: find.insert(0, ['ok', '%d ports in use, all links up' % sum(p['use'] for p in P)])
    return {'od': 'ports', 'edge': x.get('name'), 'eid': x.get('id'), 'ports': P, 'find': find, 'nsx_err': e if not up else ''}


# ── Edge › NUMA
def rng(t): return [n for a, b in re.findall(r'(\d+)(?:-(\d+))?', str(t or '')) for n in range(int(a), int(b or a) + 1)]


def numa_od(f, x, r):
    S = {s['title']: s for s in r.get('sections', [])}; N = []
    for w in (S.get('NUMA nodes') or {}).get('rows', []):
        N.append({'node': w[0], 'cpus': rng(w[1]), 'dp': rng(w[2]) if w[2] != 'None' else [], 'mem': w[3], 'free': w[4]})
    sm = (S.get('Summary') or {}).get('rows', [[]])[0]
    P = [{'name': w[0], 'node': w[3] if isinstance(w[3], int) else None, 'rxq': w[5], 'txq': w[6], 'res': V(w[7]), 'st': (w[7] or {}).get('!', '') if isinstance(w[7], dict) else ''} for w in (S.get('Ports') or {}).get('rows', [])]
    F = [list(z) for z in r.get('find', [])]
    if not N and not [z for z in F if z[0] in ('bad', 'warn', 'unk')]: F.insert(0, ['unk', 'NUMA nodes could not be read from the Edge%s' % note(r.get('raw'))])
    return {'od': 'numa', 'edge': x.get('name'), 'type': sm[0] if sm else '', 'nodes': N, 'ports': P, 'find': F}


# ── Edge › Per-core processing · Memory pool (표 + 판정)
def num(v):
    try: return float(v)
    except (TypeError, ValueError): return None


def perf_od(f, x, r):
    C = []
    for w in r.get('rows', []):
        C.append({'core': w[0], 'use': num(w[1]), 'rx': num(w[2]), 'tx': num(w[3]), 'slow': num(w[4]), 'cr': num(w[5]), 'ic': num(w[6]), 'kni': num(w[7]), 'ppp': num(w[8])})
    px = nsxdefs.px_of(x.get('id')); find = []      # 기준은 nsxdefs.edge_th(NSX 알람 정의 edge_datapath_cpu_high · very_high) 하나(QA ACC-09)
    for c in C:
        sv, w, b = nsxdefs.edge_sev('dp', c['use'], px)
        if sv: find.append([sv, 'DPDK core %s is %s%% busy (%s from %g%%)' % (c['core'], int(c['use']), 'critical' if sv == 'bad' else 'warning', b if sv == 'bad' else w)])
    sl = [c for c in C if c['slow'] and c['rx'] and c['slow'] > .2 * c['rx'] and c['rx'] > 100]
    for c in sl: find.append(['warn', 'Core %s: %d%% of received packets take the slow path (new connections or not cached)' % (c['core'], 100 * c['slow'] / c['rx'])])
    U = [c['use'] for c in C if c['use'] is not None]
    if not U: find.insert(0, ['unk', 'No DPDK core load could be read from the Edge%s' % note(r.get('raw'))])
    elif not find: find.append(['ok', 'Highest DPDK core load is %s%%' % int(max(U))])
    return {'od': 'perf', 'cores': C, 'find': find}


def pool_od(f, x, r):
    P = [{'name': w[0], 'size': w[1], 'use': w[2], 'pct': w[3], 'desc': w[4]} for w in r.get('rows', [])]
    px = nsxdefs.px_of(x.get('id')); find = []      # 기준은 nsxdefs.edge_th(NSX 알람 정의 edge_datapath_mempool_high) 하나(QA ACC-09)
    for p in P:
        sv, w, b = nsxdefs.edge_sev('pool', p['pct'] if isinstance(p['pct'], (int, float)) else None, px)
        if sv: find.append([sv, '%s is %s%% used (%s of %s, %s from %g%%)' % (p['name'], p['pct'], p['use'], p['size'], 'critical' if sv == 'bad' else 'warning', b if sv == 'bad' else w)])
    Q = [p for p in P if isinstance(p['pct'], (int, float))]
    if not Q: find.insert(0, ['unk', 'No memory pool use could be read from the Edge%s' % note(r.get('raw'))])
    elif not find: find.append(['ok', 'Highest pool use is %s%% (%s)' % (max(Q, key=lambda p: p['pct'])['pct'], max(Q, key=lambda p: p['pct'])['name'])])
    return {'od': 'pool', 'pools': sorted(P, key=lambda p: -(p['pct'] if isinstance(p['pct'], (int, float)) else 0)), 'find': find}


# ── Manager › Cluster status
def mgr_od(f, x, r):
    vip, _ = nsx_cached(f, '/api/v1/cluster/api-virtual-ip')
    G, mem = [], {}
    for w in r.get('rows', []):
        comp, st, mm = w[0], str(V(w[1])), w[2]
        if comp in ('mgmt_cluster_status', 'control_cluster_status'): continue
        ms = dict(z.split('=', 1) for z in str(mm).split(', ') if '=' in z)
        G.append({'g': comp, 'st': st, 'm': ms})
        for k in ms: mem.setdefault(k.split('.')[0], k)
    t = getattr(f, 'tree_', None) or {}
    N = []
    for short in sorted(mem):
        d = next((m for m in t.get('mgr', []) if m.get('name') == short or m.get('name') == mem[short]), {})
        N.append({'name': short, 'fqdn': mem[short], 'ip': d.get('ip', ''), 'id': d.get('id', ''), 'svc': {g['g']: g['m'].get(mem[short], '') for g in G}})
    top = {w[0]: str(V(w[1])) for w in r.get('rows', []) if w[0] in ('mgmt_cluster_status', 'control_cluster_status')}
    find = []
    for g in G:
        bad = [k for k, v in g['m'].items() if v.upper() != 'UP']
        if bad: find.append(['bad', '%s: %s is %s' % (g['g'], ', '.join(bad), ', '.join(g['m'][k] for k in bad))])
        elif g['st'].upper() not in ('STABLE', 'UP'): find.append(['warn', '%s group is %s' % (g['g'], g['st'])])
    for k, v in top.items():
        if v.upper() != 'STABLE': find.append(['bad', '%s is %s' % ('Management cluster' if k.startswith('mgmt') else 'Control cluster', v)])
    if not G and not top: find.append(['unk', 'The cluster status could not be read from the Manager%s' % note(r.get('raw'))])
    elif not G: find.append(['unk', 'No service group status could be read from the Manager'])
    if not find: find.append(['ok', 'Management and control clusters are stable, %d nodes, all %d service groups up' % (len(N), len(G))])
    v = vip if isinstance(vip, dict) else {}
    return {'od': 'mgr', 'nodes': N, 'groups': [g['g'] for g in G], 'gst': {g['g']: g['st'] for g in G}, 'top': top, 'vip': v.get('ip_address') or '', 'vip6': v.get('ip6_address') or '', 'find': find, 'manager': t.get('manager', '')}


# ── 호스트 › Storage paths
def storage(t):
    """'localcli storage core path list' 일부 줄 + nfs list + iscsi session list → 어댑터 · 대상 · LUN · 경로"""
    P = []; cur = None
    for l in t.splitlines():
        m = re.match(r'\s*(Runtime Name|Device|Device Display Name|Adapter|State|Adapter Identifier|Adapter Transport Details|Target Identifier|Target Transport Details):\s*(.*)$', l)
        if not m: continue
        k, v = m.group(1), m.group(2).strip()
        if k == 'Runtime Name': cur = {'rt': v}; P.append(cur)
        elif cur is not None: cur[k] = v
    nfs = []
    for l in t.splitlines():
        c = l.split()
        if len(c) >= 6 and re.match(r'[\w.-]+$', c[0]) and ('/' in c[2] if len(c) > 2 else False) and c[3] in ('true', 'false'): nfs.append({'name': c[0], 'server': c[1], 'share': c[2], 'ok': c[3] == 'true'})
    A, L = {}, {}
    for p in P:
        a = p.get('Adapter') or p['rt'].split(':')[0]; dev = p.get('Device', '')
        mm = re.match(r'(vmhba\d+):C(\d+):T(\d+):L(\d+)', p['rt'])
        ai = p.get('Adapter Identifier', '')
        kind = 'iSCSI' if ai.startswith('iqn.') or ai.startswith('eui.') and 'iscsi' in ai else 'SATA' if ai.startswith('sata') else 'NVMe' if ai.startswith('pcie') or dev.startswith('eui.') else 'FC' if ai.startswith('fc.') else 'SAS' if ai.startswith('sas') else 'Other'
        A.setdefault(a, {'name': a, 'kind': kind, 'id': ai if ai.startswith(('iqn.', 'fc.', 'sas.')) else '', 'paths': 0})['paths'] += 1
        # 로컬: 표시 이름이 Local … 이거나, SAS · SATA · 로컬 PCIe(NVMe) 어댑터. ESX 는 SAS 디스크를 원격(Is Local: false)으로 보고하는 일이 흔해 이름만으로는 오탐(경로 하나 경고)이 난다
        disp = p.get('Device Display Name', dev); local = disp.lower().startswith('local') or 'cd-rom' in disp.lower() or kind in ('SAS', 'SATA') or ai.startswith('pcie')
        l = L.setdefault(dev, {'dev': dev, 'name': re.sub(r'\s*\(%s\)$' % re.escape(dev), '', disp), 'local': local, 'cd': 'cd-rom' in disp.lower(), 'paths': []})
        tg = 'C%s:T%s' % (mm.group(2), mm.group(3)) if mm else ''
        l['paths'].append({'rt': p['rt'], 'a': a, 'tg': tg, 'lun': int(mm.group(4)) if mm else None, 'state': p.get('State', ''), 'tid': p.get('Target Identifier', '')})
    return list(A.values()), list(L.values()), nfs


def stor_od(f, x, r):
    A, L, nfs = storage(r.get('raw', '')); find = []
    for l in L:
        st = [p['state'] for p in l['paths']]; act = sum(s == 'active' for s in st); dead = sum(s == 'dead' for s in st)
        l['act'], l['dead'] = act, dead
        if l['cd']: continue
        if dead: find.append(['bad', '%s: %d of %d paths are dead' % (l['name'] + ' ' + l['dev'][-8:], dead, len(st))])
        if not act and st: find.append(['bad', '%s has no active path' % (l['name'] + ' ' + l['dev'][-8:])])
        if not l['local'] and len(st) == 1: find.append(['warn', '%s has a single path (no redundancy)' % (l['name'] + ' ' + l['dev'][-8:])])
    for n in nfs:
        if not n['ok']: find.append(['bad', 'NFS datastore %s is not accessible' % n['name']])
    if not [l for l in L if not l['cd']] and not nfs: find.append(['unk', 'No storage device or path could be read from the host%s' % note(r.get('raw'))])
    if not [z for z in find if z[0] != 'ok']: find.append(['ok', '%d devices, %d paths, all active%s' % (len([l for l in L if not l['cd']]), sum(len(l['paths']) for l in L if not l['cd']), '' if not [l for l in L if not l['local']] else ', every shared LUN has more than one path' if all(len(l['paths']) > 1 for l in L if not l['local'] and not l['cd']) else '')])
    return {'od': 'stor', 'ad': A, 'lun': L, 'nfs': nfs, 'find': find}


# ── 호스트 › Network statistics (net-stats -A -t WicQv -i 2: 2초 동안의 초당 값)
def num0(v):
    """카운터 값 하나. 없거나 숫자가 아니거나 음수(-1 = 값 없음)면 None(QA OPS12-N8 · OPS13-N3: 0으로 세면 '드롭 없음', -1을 그대로 쓰면 'drops -2/s' 위험이 된다)"""
    if isinstance(v, bool): return None
    if not isinstance(v, (int, float)):
        try: v = float(v) if v is not None and v != '' else None
        except (TypeError, ValueError): return None
    return None if v is None or v != v or v < 0 else v


def qpct(z):
    """수신 큐 하나의 사용률. 값이 없거나 숫자가 아니면 None(QA OPS9-N2: 0%로 세면 평균이 낮아져 '한 큐에 몰림' 경고가 잘못 날 수 있다)"""
    v = z.get('used', z.get('pct')) if isinstance(z, dict) else None
    try: return round(float(v), 1) if v is not None and v != '' else None
    except (TypeError, ValueError): return None


def netstats(t):
    s = t[t.find('{'):] if '{' in t else ''
    try: j = json.loads(s)
    except ValueError:
        try: j = json.loads(s[:s.rfind('}') + 1])
        except ValueError: return None
    st = (j.get('stats') or [{}])[-1] if isinstance(j, dict) else {}
    out = []
    for p in st.get('ports') or []:
        n = str(p.get('name', '')); up = str(p.get('uplink', '')).lower() == 'true' or bool(re.match(r'vmnic\d+$', n))
        kind = 'uplink' if up else 'vmk' if re.match(r'vmk\d+$', n) else 'vm' if re.search(r'\.eth\d+$', n) else 'internal'
        q = lambda d, k: len(d.get(k)) if isinstance(d.get(k), list) else (d.get(k) or {}).get('count') if isinstance(d.get(k), dict) else None
        nic = p.get('vmnic') or {}; ints = (nic.get('intr') or p.get('intr') or {})
        used = ints.get('used') if isinstance(ints, dict) else None
        out.append({'name': n, 'kind': kind, 'sw': p.get('switch', ''), 'id': p.get('id'), 'mac': p.get('mac', ''),
                    'txpps': p.get('txpps', 0) or 0, 'rxpps': p.get('rxpps', 0) or 0, 'txmbps': p.get('txmbps', 0) or 0, 'rxmbps': p.get('rxmbps', 0) or 0,
                    'txeps': num0(p.get('txeps')), 'rxeps': num0(p.get('rxeps')), 'txq': q(nic, 'txqueue') or q(p, 'txqueue'), 'rxq': q(nic, 'rxqueue') or q(p, 'rxqueue'),
                    'qload': [qpct(z) for z in ((nic.get('rxqueue') or {}).get('details') or [])] if isinstance(nic.get('rxqueue'), dict) else [],
                    'intr': round(float(sum(used) / len(used)), 1) if isinstance(used, list) and used else (round(float(used), 1) if isinstance(used, (int, float)) else None)})
    return {'host': (j.get('sysinfo') or {}).get('hostname', '') if isinstance(j, dict) else '', 'ports': out}


def net_od(f, x, r):
    d = netstats(r.get('raw', ''))
    if d is None or not d['ports']: return {'od': 'net', 'ports': [], 'find': [['unk', 'No port statistics could be read from the host%s' % note(r.get('raw'))]]}
    P = sorted(d['ports'], key=lambda p: -(p['txpps'] + p['rxpps'])); find = []; nod = [p['name'] for p in P if p['txeps'] is None and p['rxeps'] is None]
    for p in P:
        de = (p['txeps'] or 0) + (p['rxeps'] or 0)
        if de: find.append(['bad' if p['kind'] in ('uplink', 'vmk') else 'warn', '%s drops %s/s (tx %s, rx %s)' % (p['name'], round(de, 2), '—' if p['txeps'] is None else p['txeps'], '—' if p['rxeps'] is None else p['rxeps'])])
        ql = [z for z in p['qload'] if z is not None]
        if len(ql) > 1 and max(ql) >= 50 and max(ql) > 3 * (sum(ql) / len(ql)): find.append(['warn', '%s: one receive queue carries most of the load (%s)' % (p['name'], ' / '.join('%g' % z for z in ql))])
        if p['intr'] is not None and p['intr'] >= 80: find.append(['warn', '%s interrupt use is %s%%' % (p['name'], p['intr'])])
    if nod: find.append(['unk', '%d of %d ports gave no drop counter, so their drops are not judged: %s' % (len(nod), len(P), ', '.join(nod[:8]))])      # QA OPS12-N8: 카운터가 없으면 '드롭 없음'이 아니라 확인하지 못함
    if not find: find.append(['ok', 'No port dropped packets in the 2-second measurement (%d ports)' % len(P)])
    return {'od': 'net', 'ports': P, 'find': find}


# ── 붙이기
BUILD = {('edge', 'ctl'): ctl_od, ('edge', 'bfd'): bfd_od, ('edge', 'tun'): tun_od, ('edge', 'ports'): ports_od, ('edge', 'numa'): numa_od, ('edge', 'perf'): perf_od, ('edge', 'pool'): pool_od,
         ('host', 'bfd'): hbfd_od, ('host', 'stor'): stor_od, ('host', 'net'): net_od, ('mgr', 'cluster'): mgr_od}


def decorate(f, x, key, r):
    """탭 결과 r 에 'od' 를 붙여 돌려준다. 그림을 못 만들면 원래 표 · 원문만(od_err 에 이유)"""
    b = BUILD.get((x.get('kind'), key))
    if b and isinstance(r, dict) and 'error' not in r and 'od' not in r:
        try:
            o = b(f, x, r)
            if o: r['od'] = o
        except Exception as e: r['od_err'] = '%s: %s' % (type(e).__name__, str(e)[:160])
    return r
