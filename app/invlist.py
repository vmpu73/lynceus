"""NSX 구성 목록 · 자동 완성 IP · 진단 예시 — 동기화한 구성(Topo)만 읽는다(NSX 호출 없음).

여러 NSX: 인스턴스마다 그 인스턴스의 Topo 로 만든다(diag.topo_parts). Policy 경로는 인스턴스끼리 겹칠 수 있어(/infra/tier-1s/T1-01)
이름 · Tier-0 연결 · LB · Pool 을 인스턴스 안에서만 찾고, 인스턴스가 둘 이상이면 행마다 NSX 이름을 단다.
목록은 한 번에 다 보내지 않는다: 검색어(q, 공백으로 나눈 낱말이 모두 들어 있는 행) · 상한(limit) · 시작(offset).
"""
import ipaddress
import re
import threading

import diag

PMAX, PDEF = 20000, 5000      # /api/policy 한 번에 보내는 행: 상한 · 기본
IMAX, IDEF = 5000, 2000       # /api/ips 한 번에 보내는 항목: 상한 · 기본
_C, _CL = {}, threading.Lock()


def _key(P): return tuple((id(t), id(f)) for f, t, _ in P)


def _rows(t, k):
    n = lambda p: t.names.get(p, (p or '').split('/')[-1]); on = lambda x: 'On' if x.get('enabled', True) else 'Off'
    n2 = lambda d, p: (d.get(p) or {}).get('display_name', '')
    if k == 'seg':
        cnt = {}
        for p in t.ports:
            if p.get('parent_path'): cnt[p['parent_path']] = cnt.get(p['parent_path'], 0) + 1
        return [[s.get('display_name'), ', '.join(u.get('gateway_address', '') for u in s.get('subnets') or []), n(s.get('connectivity_path')) if s.get('connectivity_path') else '', 'VLAN ' + ','.join(s['vlan_ids']) if s.get('vlan_ids') else 'Overlay', s.get('overlay_id', ''), cnt.get(s['path'], 0)] for s in t.seg]
    if k == 'gw':
        c, l = {}, {}
        for s in t.seg: c[s.get('connectivity_path')] = c.get(s.get('connectivity_path'), 0) + 1
        for s in t.lbs: l[s.get('connectivity_path')] = l.get(s.get('connectivity_path'), 0) + 1
        return [[x.get('display_name'), y, n(x.get('tier0_path')) if x.get('tier0_path') else '', x.get('ha_mode') or x.get('failover_mode', ''), c.get(x['path'], 0), l.get(x['path'], 0)] for y, L in (('T0', t.t0), ('T1', t.t1)) for x in L]
    if k == 'vs': return [[v.get('display_name'), v.get('ip_address'), ','.join(v.get('ports', [])), on(v), n2(t.lbp, v.get('lb_service_path')), n2(t.poolp, v.get('pool_path')), n((t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path')) if t.lbp.get(v.get('lb_service_path')) else ''] for v in t.vs]
    if k == 'pool':
        u = {}
        for v in t.vs: u.setdefault(v.get('pool_path'), []).append(v.get('display_name', ''))
        return [[p.get('display_name'), len(p.get('members', [])), ', '.join('%s:%s' % (m.get('ip_address'), m.get('port', '')) for m in p.get('members', [])[:20]), p.get('algorithm', ''), ', '.join(u.get(p['path'], []))] for p in t.pool]
    if k == 'nat': return [[x.get('display_name'), x.get('action'), x.get('source_network') or '', x.get('destination_network') or '', x.get('translated_network') or '', n('/'.join(x['path'].split('/')[:4])), on(x)] for x in t.nat]
    raise ValueError('Unknown list')


def all_rows(f, k):
    """[행], 여러 NSX 인가. 동기화 판마다 한 번 만들어 둔다(검색어를 바꿀 때마다 다시 만들지 않는다)"""
    P = diag.topo_parts(f); ck = ('pol', k, _key(P))
    with _CL: h = _C.get(ck)
    if h is not None: return h
    multi = len(P) > 1; out = []
    for g, t, nm in P: out += [r + [nm] for r in _rows(t, k)] if multi else _rows(t, k)
    with _CL:
        fs = {fid for _, fid in ck[2]}
        for z in [z for z in _C if z[0] == 'pol' and z[1] == k and {fid for _, fid in z[2]} == fs]: _C.pop(z)      # 같은 세계(Fabric 묶음)의 지난 판만 지운다 — 세계끼리 서로 밀어내지 않는다(QA A-15)
        _C[ck] = (out, multi)
    return out, multi


def _hay(r): return ' '.join('' if v is None else str(v) for v in r).lower()


def match(rows, q):
    """화면 검색과 같은 규칙: 공백으로 나눈 낱말이 행의 모든 칸을 이은 글(소문자)에 모두 들어 있다"""
    w = [z for z in str(q or '').lower().split() if z]
    return [r for r in rows if all(z in _hay(r) for z in w)] if w else rows


def num(v, d, lo, hi):
    try: return max(lo, min(hi, int(v)))
    except (TypeError, ValueError): return d


def policy(f, k, q='', offset=0, limit=PDEF):
    """{'rows', 'total'(검색어에 맞은 수), 'all'(목록 전체 수), 'offset', 'limit', 'more'(더 있음), 'multi'(행 끝 칸 = NSX 이름)}"""
    rows, multi = all_rows(f, k); m = match(rows, q)
    offset = num(offset, 0, 0, 10 ** 9); limit = num(limit, PDEF, 1, PMAX)
    return {'rows': m[offset:offset + limit], 'total': len(m), 'all': len(rows), 'offset': offset, 'limit': limit, 'more': offset + limit < len(m), 'multi': multi}


def ips(f):
    """자동 완성 전체 목록: VM IP · VIP · DNAT 공개 IP(인스턴스마다 그 인스턴스의 VM · 호스트 이름). 같은 (값, 글) 은 한 번"""
    o = []
    for g, T, nm in diag.topo_parts(f):
        vm = T.vm; tag = (' · ' + nm) if nm else ''
        for v in T.vif:
            m = vm.get(v['owner_vm_id'], {})
            for y in v.get('ip_address_info', []): o += [{'v': i, 't': m.get('display_name', '') + '  ' + i, 's': 'VM · ' + (m.get('source') or {}).get('target_display_name', '') + tag} for i in y.get('ip_addresses', []) if ':' not in i]
        for v in T.vs: o.append({'v': v['ip_address'], 't': v['display_name'] + '  ' + v['ip_address'], 's': 'VIP · port ' + ','.join(v.get('ports', [])) + ('' if v.get('enabled', True) else ' · Off') + tag, 'p': (v.get('ports') or [''])[0]})
        for n in T.nat:
            if n.get('destination_network') and n.get('action') in ('DNAT', 'REFLEXIVE'): o.append({'v': n['destination_network'].split('/')[0], 't': n['display_name'] + '  ' + n['destination_network'], 's': 'Public IP → ' + str(n.get('translated_network')) + tag})
    seen = set(); return [x for x in o if not ((x['v'], x['t']) in seen or seen.add((x['v'], x['t'])))]


def ip_pick(L, q='', limit=IDEF):
    """검색어(값 · 이름 · 설명에 낱말이 모두 들어 있는 항목) · 상한. 값이 검색어와 꼭 같은 항목을 앞에"""
    limit = num(limit, IDEF, 1, IMAX); w = [z for z in str(q or '').lower().split() if z]
    if w:
        L = [x for x in L if all(z in ('%s %s %s' % (x.get('v', ''), x.get('t', ''), x.get('s', ''))).lower() for z in w)]
        ql = str(q).strip().lower(); L = [x for x in L if str(x.get('v')).lower() == ql] + [x for x in L if str(x.get('v')).lower() != ql]
    return L[:limit]


def _ex_part(T, nm, n_max=8):
    ip4 = lambda a: next((i for i in a if ':' not in i and not i.startswith('169.254')), None)
    vm = T.vm; M = {}
    for v in T.vif[:3000]:
        m = vm.get(v['owner_vm_id'], {}); i = ip4([a for y in v.get('ip_address_info', []) for a in y.get('ip_addresses', [])])
        if i and m.get('power_state') == 'VM_RUNNING' and i not in M:
            try: s = T.seg_of(ipaddress.ip_address(i)) if hasattr(T, 'seg_of') else None
            except ValueError: s = None
            M[i] = (m.get('display_name'), s[1].get('display_name') if s else None)
    ext = next((i for i, (n, g) in M.items() if not g and re.search('client|test|pc|jump', n or '', re.I)), None) or next((i for i, (n, g) in M.items() if not g), None); ins = [i for i in M if M[i][1]]; src = ext or (ins[0] if ins else None); o = []
    tag = (' · ' + nm) if nm else ''
    def add(t, a, b, p, w):
        if a and b and len(o) < n_max: o.append({'t': t, 'src': a, 'dst': b, 'port': str(p or ''), 'proto': 'tcp' if p else 'icmp', 's': w + tag})
    vs = T.vs; on = [v for v in vs if v.get('enabled', True)]; vip = {v['ip_address']: v for v in vs}
    for n in [n for n in T.nat if n.get('action') == 'DNAT' and n.get('enabled', True) and n.get('destination_network')][:20]:
        d = n['destination_network'].split('/')[0]; v = vip.get(str(n.get('translated_network')).split('/')[0])
        if v and v in on: add('Access the public IP from outside', src, d, v['ports'][0], 'Through DNAT and LB to the server'); break
    for v in on[:2]: add('Access the LB VIP', src, v['ip_address'], (v.get('ports') or [''])[0], v['display_name'])
    seg = {}
    for i in ins: seg.setdefault(M[i][1], []).append(i)
    for k in seg.values():
        if len(k) > 1: add('Within the same segment', k[0], k[1], '', '%s → %s' % (M[k[0]][0], M[k[1]][0])); break
    k = list(seg.values())
    for a, b in list(zip(k, k[1:]))[:2]: add('To another segment', a[0], b[0], '', '%s → %s' % (M[a[0]][0], M[b[0]][0]))
    for v in [v for v in vs if not v.get('enabled', True)][:1]: add('Check a disabled VIP', src, v['ip_address'], (v.get('ports') or [''])[0], v['display_name'] + ' is disabled: expected result')
    return o


def examples(f, n_max=8):
    """진단 예시(최대 n_max). 출발지 · 목적지는 같은 NSX 안에서만 짝짓고, 여러 NSX 면 인스턴스를 번갈아 담는다"""
    E = [_ex_part(t, nm, n_max) for _, t, nm in diag.topo_parts(f)]; o = []
    for i in range(n_max):
        for L in E:
            if i < len(L) and len(o) < n_max: o.append(L[i])
    return o
