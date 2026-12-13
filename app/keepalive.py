"""KEEPALIVE-N1: TCP keep-alive behaviour of one LB session, read from a packet capture.

NSX session tables (get load-balancer <lb> session-tables) have no idle or timeout column, and TCP keep-alive is a
socket setting of the client and server operating systems, so the load balancer cannot report it. This module looks
only at the packets: per side (client <-> VIP, SNAT <-> server) it reports the keep-alive segments that tshark marks
(tcp.analysis.keep_alive) and their ACKs (tcp.analysis.keep_alive_ack), the idle gaps, plain-text HTTP Connection /
Keep-Alive headers and how the connection closed. Everything is "observed in the capture"; nothing reads OS settings.

The capture itself is the existing multi-point capture (capture.py). The session row action stores the 5-tuples in
the capture record (d['ka']); this module reuses pkt.run (tshark with limits, no shell)."""
import ipaddress, re, statistics
import pkt

DEF_SECS = 120          # 행 동작의 기본 캡처 길이(초). keep-alive 탐침은 흔히 45~75초 이상 간격이라 한두 번은 잡히게
GAP_MIN = 5.0           # 이 길이(초) 이상 패킷이 없는 구간을 '유휴'로 보인다
GAP_SHOW = 5            # 보여 줄 유휴 구간 수(긴 것부터)
HDR = re.compile(r'(?i)(?:^|\|)\s*(connection|keep-alive|proxy-connection)\s*:\s*([^|\r\n\\]*)')
ROLES = {'client': ('Client', 'Load balancer (VIP)'), 'server': ('Load balancer (source the server sees)', 'Server')}
FIELDS = ['frame.time_epoch', 'ip.src', 'ipv6.src', 'tcp.srcport', 'tcp.flags.syn', 'tcp.flags.fin', 'tcp.flags.reset', 'tcp.len',
          'tcp.analysis.keep_alive', 'tcp.analysis.keep_alive_ack', 'http.request.line', 'http.response.line', 'http.request', 'http.response']


def _ep(a, p):
    """주소 · 포트 검증 → (정규화한 주소, 포트). 잘못된 값은 ValueError"""
    a = str(ipaddress.ip_address(str(a).strip().strip('[]'))); p = int(p)
    if not 0 < p < 65536: raise ValueError('Invalid port')
    return a, p


def norm(ka):
    """캡처 시작 요청의 ka({'client': [CADDR, CPORT, VADDR, VPORT], 'server': [SADDR, SPORT, DADDR, DPORT] | None, 'lb': 이름})를
    검증해 저장 형태로. 없으면 None. 주소 · 포트가 아닌 값은 거부(표시 필터에 그대로 들어가므로)"""
    if not ka: return None
    if not isinstance(ka, dict): raise ValueError('Invalid keep-alive check')
    out = {}
    for k in ('client', 'server'):
        v = ka.get(k)
        if not v: continue
        if not isinstance(v, (list, tuple)) or len(v) != 4: raise ValueError('Invalid keep-alive check')
        try: a, b = _ep(v[0], v[1]), _ep(v[2], v[3])
        except (ValueError, TypeError): raise ValueError('Invalid keep-alive check: not an address and port')
        out[k] = [a[0], a[1], b[0], b[1]]
    if 'client' not in out: raise ValueError('Invalid keep-alive check')
    out['lb'] = re.sub(r'[^\w .:()-]', '', str(ka.get('lb') or ''))[:120]
    out['l7'] = bool(ka.get('l7'))
    return out


def bpf(ka):
    """캡처 필터(tcpdump): 두 연결의 양방향만. 캡처 기능이 허용하는 가장 좁은 필터(주소 · 포트 · 방향 모두 고정)"""
    def one(a, ap, b, bp): return '(src host %s and src port %d and dst host %s and dst port %d) or (src host %s and src port %d and dst host %s and dst port %d)' % (a, ap, b, bp, b, bp, a, ap)
    s = [one(*ka[k]) for k in ('client', 'server') if ka.get(k)]
    return 'tcp and (%s)' % ' or '.join(s)


def dfilter(a, ap, b, bp):
    """tshark 표시 필터: 연결 하나(양방향)"""
    v = 'ipv6' if ':' in a else 'ip'
    return '((%s.src==%s && tcp.srcport==%d && %s.dst==%s && tcp.dstport==%d) || (%s.src==%s && tcp.srcport==%d && %s.dst==%s && tcp.dstport==%d))' % (v, a, ap, v, b, bp, v, b, bp, v, a, ap)


def _on(v): return v not in ('', '0', 'False', 'false')


def read(path, a, ap, b, bp):
    """한 pcap에서 연결 하나의 패킷 → [{t, by('a'|'b'), syn, fin, rst, len, ka, kack, http_req, http_resp, hdr}]"""
    args = ['-r', path, '-Y', 'tcp && ' + dfilter(a, ap, b, bp)]
    for p in sorted({ap, bp}):
        if p != 443: args += ['-d', 'tcp.port==%d,http' % p]      # 평문 HTTP가 표준이 아닌 포트에 있어도 머리글을 읽게(443은 TLS)
    args += ['-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=a', '-E', 'aggregator=|'] + [z for f in FIELDS for z in ('-e', f)]
    out = []
    for l in pkt.run(args, timeout=120).splitlines():
        v = l.split('\t')
        if len(v) < len(FIELDS): v += [''] * (len(FIELDS) - len(v))
        try: t = float(v[0])
        except ValueError: continue
        src = v[1] or v[2]; sp = int(v[3] or 0)
        by = 'a' if (src == a and sp == ap) else 'b'
        out.append({'t': t, 'by': by, 'syn': _on(v[4]), 'fin': _on(v[5]), 'rst': _on(v[6]), 'len': int(v[7] or 0), 'ka': _on(v[8]), 'kack': _on(v[9]),
                    'req': _on(v[12]), 'resp': _on(v[13]), 'hdr': [(m.group(1).lower(), m.group(2).strip()) for m in HDR.finditer(v[10] + '|' + v[11])]})
    return out


def _iv(ts):
    """시각 목록 → 간격(초) min · median · max. 두 개 미만이면 None"""
    d = [round(y - x, 3) for x, y in zip(ts, ts[1:])]
    return {'min': min(d), 'med': round(statistics.median(d), 3), 'max': max(d)} if d else None


def _kv(vals):
    """Keep-Alive 머리글 값(timeout=5, max=100) → {'timeout': '5', 'max': '100'}"""
    o = {}
    for v in vals:
        for m in re.finditer(r'(?i)\b(timeout|max)\s*=\s*(\d+)', v): o.setdefault(m.group(1).lower(), m.group(2))
    return o


def side(P, began=None, secs=None):
    """한 연결의 패킷 목록 → 요약(화면이 문장으로 만든다)"""
    s = {'pkts': len(P)}
    if not P: return s
    P = sorted(P, key=lambda z: z['t']); t0 = P[0]['t']; rel = lambda t: round(t - t0, 3)
    s['first'], s['last'] = P[0]['t'], P[-1]['t']; s['span'] = rel(P[-1]['t'])
    ka = []
    for w in ('a', 'b'):
        T = [q['t'] for q in P if q['ka'] and q['by'] == w]
        if not T: continue
        o = 'b' if w == 'a' else 'a'
        ka.append({'by': w, 'n': len(T), 'acks': sum(1 for q in P if q['kack'] and q['by'] == o), 'iv': _iv(T), 'at': [rel(t) for t in T[:20]]})
    s['ka'] = ka
    G = sorted(({'from': rel(x['t']), 'to': rel(y['t']), 'secs': round(y['t'] - x['t'], 3)} for x, y in zip(P, P[1:]) if y['t'] - x['t'] >= GAP_MIN), key=lambda z: -z['secs'])
    s['gaps'] = G[:GAP_SHOW]; s['ngaps'] = len(G); s['idle'] = round(sum(g['secs'] for g in G), 3)
    if began and secs:      # 캡처 시작 · 끝과 첫 · 마지막 패킷 사이(장비 시계가 앱 시계와 크게 어긋나면 쓰지 않는다)
        end = began + secs
        if began - 30 <= P[0]['t'] <= end + 30 and began - 30 <= P[-1]['t'] <= end + 30:
            s['lead'], s['tail'] = round(max(0.0, P[0]['t'] - began), 1), round(max(0.0, end - P[-1]['t']), 1)
    H = {'a': {}, 'b': {}}
    for q in P:
        for k, v in q['hdr']: H[q['by']].setdefault(k, [])
        for k, v in q['hdr']:
            if v and v not in H[q['by']][k]: H[q['by']][k].append(v)
    s['http'] = {w: {'n': sum(1 for q in P if q['by'] == w and (q['req'] or q['resp'])), 'connection': (H[w].get('connection') or []) + (H[w].get('proxy-connection') or []),
                     'keep_alive': H[w].get('keep-alive') or [], 'kv': _kv(H[w].get('keep-alive') or [])} for w in ('a', 'b')}
    s['syn'] = any(q['syn'] for q in P)
    ev = [{'kind': 'RST' if q['rst'] else 'FIN', 'by': q['by'], 'at': rel(q['t'])} for q in P if q['rst'] or q['fin']]
    s['close'] = ev[0] if ev else None      # 먼저 보인 FIN 또는 RST가 닫기를 시작한 쪽
    s['events'] = ev[:10]
    return s


def summary(d, path_of):
    """캡처 기록 d(d['ka'] 있음) → 쪽마다 요약. path_of(n) = 지점 n의 pcap 경로(없으면 None).
    지점이 여러 개면 쪽마다 그 연결의 패킷이 가장 많은 지점 하나를 쓴다(같은 패킷을 두 번 세지 않게)"""
    ka = d.get('ka') or {}
    if not ka.get('client'): raise ValueError('This capture was not started from Check keep-alive')
    out = {'lb': ka.get('lb', ''), 'secs': d.get('secs'), 'state': d.get('state'), 'sides': []}
    for k in ('client', 'server'):
        ra, rb = ROLES[k]
        if not ka.get(k):
            out['sides'].append({'side': k, 'a': {'role': ra}, 'b': {'role': rb}, 'skipped': 'l7' if ka.get('l7') else 'none'}); continue
        a, ap, b, bp = ka[k]; best = None
        for n, p in enumerate(d.get('points') or []):
            f = path_of(n)
            if not f: continue
            P = read(f, a, ap, b, bp)
            if best is None or len(P) > len(best[1]): best = (n, P, p)
        n, P, p = best if best else (None, [], {})
        s = side(P, (p or {}).get('began'), (p or {}).get('secs') or d.get('secs'))
        s.update(side=k, a={'role': ra, 'addr': '%s:%d' % (a, ap)}, b={'role': rb, 'addr': '%s:%d' % (b, bp)}, point=(p or {}).get('name', '') if P else '')
        out['sides'].append(s)
    return out


# ── KEEPALIVE-N2: capture points of an LB from the synced Policy configuration (trees synced before KEEPALIVE-N1 have no sr / lr on LB nodes)
UUIDRX = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
PT_ORDER = {'service': 0, 'uplink': 1, 'routerlink': 2, 'downlink': 3}      # static/keepalive.js points 와 같은 순서


def _uid(o): return str((o or {}).get('unique_id') or (o or {}).get('realization_id') or '')


def _gw_of(t, x):
    """LB 트리 개체 → (LB 서비스, 게이트웨이 경로, 게이트웨이 개체) 또는 이유. 동기화한 Policy 구성만 쓴다(lbdiag.struct 와 같은 연결: connectivity_path).
    LB 서비스는 Edge가 알려 준 UUID(unique_id)로 먼저 찾고, 이름으로는 그 이름이 하나뿐일 때만 찾는다"""
    L = list(getattr(t, 'lbs', None) or []); lb = str(x.get('lb') or '').lower()
    svc = next((s for s in L if lb and _uid(s).lower() == lb), None)
    if not svc:
        nm = x.get('name') or ''
        M = [s for s in L if nm and (s.get('display_name') == nm or s.get('id') == nm)]
        if len(M) > 1: return None, 'The synced configuration has %d load balancer services named %s, so the gateway of this load balancer is not known.' % (len(M), nm)
        if not M: return None, 'The load balancer service %s is not in the synced NSX configuration.' % (nm or lb)
        svc = M[0]
    gw = svc.get('connectivity_path') or ''
    if not gw: return None, 'The load balancer service %s is not attached to a gateway.' % (svc.get('display_name') or svc.get('id') or '')
    g = (getattr(t, 't1p', None) or {}).get(gw) or next((z for z in getattr(t, 't0', None) or [] if z.get('path') == gw), None) or {}
    return (svc, gw, g), ''


def resolve_points(f, lb_id, edge=''):
    """LB 트리 id → Active Edge의 그 게이트웨이 SR 개체 id와 그 SR의 인터페이스(lif) id. 장비 호출 없음(동기화한 트리 · Policy 구성만).
    edge: 화면이 고른 Active Edge(지금 HA 값을 반영한 것). 이 LB가 있는 Edge일 때만 쓴다.
    결과 {'ok': True, 'sr', 'edge', 'lifs', 'gw', 'by': 'id'|'name'} 또는 {'ok': False, 'why'}. 이름이 둘 이상 맞으면 추측하지 않고 이유를 돌려준다"""
    o = f.of(lb_id) if callable(getattr(f, 'of', None)) else None      # 여러 NSX: 이 개체를 가진 인스턴스
    f = o or f
    I = getattr(f, 'idx', None) or {}; x = I.get(lb_id)
    if not x or x.get('kind') != 'lb': return {'ok': False, 'why': 'This load balancer is not in the inventory. Sync the inventory and try again.'}
    try: t = f.topo()
    except Exception: return {'ok': False, 'why': 'The NSX configuration has not been synced yet. Sync the inventory and try again.'}
    r, why = _gw_of(t, x)
    if not r: return {'ok': False, 'why': why}
    svc, gw, g = r
    gname = g.get('display_name') or (getattr(t, 'names', None) or {}).get(gw) or gw.rsplit('/', 1)[-1]
    V = list(I.values())
    LB = [y for y in V if y.get('kind') == 'lb' and y.get('lb') == x.get('lb')]
    eds = {y.get('edge') for y in LB}
    act = edge if edge and edge in eds else next((y.get('edge') for y in LB if (y.get('ha_now') or y.get('ha')) == 'Active'), '')
    SR = [y for y in V if y.get('kind') == 'sr' and y.get('edge') in eds]
    gu = _uid(g)
    byid = [y for y in SR if gu and UUIDRX.match(gu) and str(y.get('lr') or '').lower() == gu.lower()]      # 게이트웨이 unique_id = SR의 Manager 라우터 ID(동기화 값이 있을 때)
    by = 'id'
    if byid: C = byid
    else:
        same = [z for z in (getattr(t, 't1', None) or []) + (getattr(t, 't0', None) or []) if z.get('display_name') == gname]
        if len(same) > 1: return {'ok': False, 'why': 'Two or more gateways (%d) are named %s, so the interfaces of this load balancer cannot be told apart by name. Sync the inventory again with this version so that the gateway ID is recorded.' % (len(same), gname)}
        C = [y for y in SR if y.get('name') == 'SR-' + gname]; by = 'name'
    if not act: act = next((y.get('edge') for y in C if y.get('ha') == 'Active'), '')
    if not act: return {'ok': False, 'why': 'No Edge reports this load balancer as Active, so there is no place to capture. Sync the inventory and try again.'}
    C = [y for y in C if y.get('edge') == act]
    if len(C) > 1: return {'ok': False, 'why': 'The Active Edge has %d service routers for gateway %s, so the right one is not known.' % (len(C), gname)}
    if not C: return {'ok': False, 'why': 'The service router of gateway %s was not found on the Active Edge of this load balancer.' % gname}
    s = C[0]
    P = [y for y in (s.get('children') or []) if y.get('kind') == 'lif'] or [y for y in V if y.get('kind') == 'lif' and y.get('edge') == act and y.get('sr') and y.get('sr') == s.get('sr')]
    P.sort(key=lambda y: (PT_ORDER.get(y.get('ptype'), 4), str(y.get('name') or '')))
    if not P: return {'ok': False, 'why': 'The service router of gateway %s on the Active Edge has no interface in the inventory.' % gname}
    return {'ok': True, 'sr': s['id'], 'edge': act, 'lifs': [y['id'] for y in P], 'gw': gname, 'by': by}
