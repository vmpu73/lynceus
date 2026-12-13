"""Tools — TEP MTU Test 보완 · Drop Reasons · Event Timeline(Edge 이력 읽기, 모으기는 events.py) · Control Plane and Clock.

모두 읽기 전용이다. 장비 설정을 바꾸는 명령 · API는 없다. 근거와 실측은 qa/tools-research.md.
  TEP MTU     ESX  esxcfg-vmknic -l · vmkping ++netstack=vxlan -d -s N -I vmkX           (쌍마다 크기별 ICMP 2개)
              Edge get logical-routers(TUNNEL VRF) · get tunnel-ports · ping <TEP> source <TEP> size N dfbit enable vrfid V repeat 2
              size = ICMP 데이터 크기(실측: Edge 1672 성공 · 1673 실패 = TEP MTU 1700). 실패하면 Edge는 'frag needed and DF set (MTU n)'로 경로 MTU를 알려 준다
  Drops       ESX  timeout -t S pktcap-uw --capture Drop -c N [--ip A] · net-stats -l   (최대 200개 · 30초, 콘솔 출력만 — pcap 파일을 만들지 않는다)
  Timeline    Edge get logical-routers | json · get logical-router <SR> high-availability history state details · get edge-cluster history state
                   get bfd-sessions · get logical-router <SR> bgp neighbor summary · get clock
  Clock       ESX  date -u +%s.%N · ntpq -pn · nsxcli -c get controllers · nsxcli -c get managers
              Edge get clock · get ntp-server associations · get controller · get managers   (Edge 4.2.3에서 'get controllers'는 응답이 없다 — 실측)
              API  GET /api/v1/cluster/status · /api/v1/cluster/<node>/node/status(system_time) · /api/v1/trust-management/certificates"""
import concurrent.futures as cf
import datetime
import json
import re
import time

import edgesr

# 장비 부하 상한
TEP_PAIRS_FIXED, TEP_PAIRS_PROBE, TEP_EDGE_PAIRS = 400, 60, 20      # TEP_EDGE_PAIRS: 옛 이름(역방향 상한) — 지금은 EDGE_RUN_PAIRS(Edge 한 대가 출발하는 쌍)
LADDER = (1500, 1600, 1700, 9000)          # 시험하는 IP 패킷 크기(데이터 = 크기 - 28)
DROP_MAX_PKTS, DROP_MAX_SECS = 200, 30
EVT_EDGES, CLK_DEVS = 10, 20
CLK_WARN, CLK_BAD = 1.0, 5.0               # 시계 차이(초): 1초 넘으면 주의, 5초 넘으면 위험(NSX 알람 · 시간 기반 룰 · 인증서 판정이 흔들리는 수준)
CERT_WARN_D, CERT_BAD_D = 30, 7            # NSX 알람: 만료 30일 전부터 Medium(공식 문서)


# ───────────────────────── TEP MTU
def _host_teps(f, h):
    """[(vmk, TEP IP, vmk MTU)] — esxcfg-vmknic -l 의 vxlan netstack 줄"""
    o = _Teps(); t = f.ssh('host', h['ip']).run('esxcfg-vmknic -l')
    for l in t.splitlines():
        m = re.match(r'(vmk\d+)\s.*IPv4\s+(\d+\.\d+\.\d+\.\d+)\s.*\s(\d{4})\s+\d+\s+true\s+\S+\s+vxlan', l)
        if m: o.append((m.group(1), m.group(2), int(m.group(3))))
    o.raw = 'empty output' if not str(t).strip() else 'output starts: ' + _head(t)[:120]
    return o


class _Teps(list):
    """TEP 목록 + 읽은 원문 머리(0개일 때 이유로 보인다)"""
    raw = ''


def edge_tunnel(f, e):
    """Edge의 TEP 주소들과 TUNNEL VRF. ([로컬 TEP], vrf)"""
    vrf = None
    for l in f.cli(e['ip'], 'get logical-routers').splitlines():
        p = l.split()
        if len(p) >= 4 and re.match(r'^[0-9a-f-]{36}$', p[0]) and 'TUNNEL' in p: vrf = p[1]; break
    loc = sorted(set(re.findall(r'^LOCAL\s*:\s*(\d+\.\d+\.\d+\.\d+)', f.cli(e['ip'], 'get tunnel-ports'), re.M)))
    return loc, vrf


def _vmkping(f, ip, vmk, d, data, n=2):
    o = f.ssh('host', ip).run('vmkping ++netstack=vxlan -d -s %d -c %d -i 0.2 -W 1 -I %s %s 2>&1' % (data, n, vmk, d), timeout=20, ok=None)
    m = re.search(r'(\d+) packets transmitted, (\d+) packets received', o); r = re.search(r'min/avg/max = \S+?/([\d.]+)', o)
    if not m or int(m.group(1)) == 0: return None, None, _head(o), None      # ping이 돌지 않았다(잘못된 vmk · 시간 초과 · 장비 바쁨): MTU 실패가 아니다
    ok = m.group(1) == m.group(2)
    why = '' if ok else ('Message too long' if 'too long' in o else m.group(0))
    return ok, float(r.group(1)) if r else None, why, None


def _eping(f, eip, src, d, data, vrf, n=2):
    o = f.cli(eip, 'ping %s source %s size %d dfbit enable vrfid %s repeat %d' % (d, src, data, vrf, n), timeout=40)
    m = re.search(r'(\d+) packets transmitted, (\d+) packets received', o); r = re.search(r'min/avg/max(?:/stddev)? = \S+?/([\d.]+)', o)
    hint = re.search(r'frag needed and DF set \(MTU (\d+)\)', o)
    if not m or int(m.group(1)) == 0: return None, None, _head(o), None      # 명령이 돌지 않았다(% 오류 · 시간 초과): MTU 실패가 아니다
    ok = m.group(1) == m.group(2)
    why = '' if ok else ('Fragmentation needed (path MTU %s)' % hint.group(1) if hint else m.group(0))
    return ok, float(r.group(1)) if r else None, why, int(hint.group(1)) if hint else None


def _pok(p): return None if p.get('err') else bool(p['max'] and p['max'] >= 1600)


class _NotRun(Exception):
    """시험 명령이 실행되지 않았다(출력에 ping 결과 줄이 없다). 결과는 unknown(Not tested)"""


def _probe(ping, limit, bisect=6):
    """경로 MTU 찾기. limit = 출발 쪽이 보낼 수 있는 최대 IP 크기(vmk MTU, Edge는 9000).
    LADDER 크기를 큰 것부터 시험하고, 성공 · 실패 사이를 이분 탐색(최대 6회)한다. Edge가 알려 준 MTU가 있으면 그 값부터 확인한다.
    반환 {'max': 통과한 최대 크기, 'fail': 실패한 최소 크기, 'steps': [(크기, 결과, rtt, 이유)], 'exact': bool, 'cap': 출발 쪽 한도에 걸림, 'err': 실행되지 않은 이유}"""
    steps, S = [], {'ok': None, 'fail': None}
    def t(sz):
        ok, rtt, why, hint = ping(sz - 28)
        if ok is None: raise _NotRun(why)
        steps.append([sz, ok, rtt, why])
        if ok: S['ok'] = max(S['ok'] or 0, sz)
        else: S['fail'] = min(S['fail'] or 99999, sz)
        return ok, hint
    cand = sorted({s for s in LADDER if s <= limit} | {limit}, reverse=True)
    try:
        for s in cand:
            if S['ok'] and s <= S['ok']: break
            ok, hint = t(s)
            if ok: break
            if hint and 576 <= hint < s and (S['ok'] or 0) < hint:
                ok2, _ = t(hint)
                if ok2: S['fail'] = min(S['fail'], hint + 1); break      # 장비가 알려 준 MTU에서 통과 = 정확한 경로 MTU
        n = 0
        while S['ok'] and S['fail'] and S['fail'] - S['ok'] > 1 and n < bisect:
            n += 1; t((S['ok'] + S['fail']) // 2)
        if not S['ok'] and min(cand) > 1300 and n < 6:      # 1500도 실패: 아래로 한 번 더(1400 → 1280)
            for s in (1400, 1280):
                if t(s)[0]: break
    except _NotRun as e:
        return {'max': None, 'fail': None, 'steps': sorted(steps), 'exact': False, 'cap': False, 'err': str(e)}
    ok_max, fail_min = S['ok'], S['fail']
    return {'max': ok_max, 'fail': fail_min, 'steps': sorted(steps), 'exact': bool(ok_max and (not fail_min or fail_min - ok_max <= 1)), 'cap': bool(ok_max and ok_max >= limit)}


TEP_SRC, TEP_DST, TEP_IPS = 10, 30, 64      # 직접 고르는 출발 · 대상 장비 수, 터널 탭에서 넘어온 TEP 주소 수의 상한
TEP_CL_PER, TEP_CL_MAX, TEP_CL_SRC, TEP_CL_DST = 16, 8, 32, 64      # 클러스터 표본: 클러스터마다 최대 16대, 한 번에 클러스터 8개, 표본을 합친 출발 32대 · 대상 64대
TEP_PAR, TEP_EPAR = 6, 4      # 동시에 도는 호스트 vmkping 수 · 동시에 ping 하는 Edge 수(Edge 한 대 안에서는 CLI 세션 하나로 차례로)
EDGE_RUN_PAIRS = 20      # Edge 한 대가 출발하는 쌍(정방향 + 역방향)의 상한: 실패하는 Edge ping 은 약 11초
PROG, _PL = {}, __import__('threading').Lock()      # 진행 표시: rid → {'done', 'total', 'phase', 't'}


def _prog(rid, **k):
    if not rid: return
    with _PL:
        for r in [r for r, v in PROG.items() if time.time() - v.get('t', 0) > 900]: PROG.pop(r, None)      # 끝난 지 15분 지난 기록은 버린다
        v = PROG.setdefault(rid, {'done': 0, 'total': 0, 'phase': '', 't': time.time()})
        if k.pop('step', 0): v['done'] += 1
        v.update(k); v['t'] = time.time()


def progress(rid):
    with _PL: v = dict(PROG.get(str(rid or '')) or {})
    return v or {'done': 0, 'total': 0, 'phase': ''}


def tn_teps(f):
    """NSX Manager transport node 상태(GET /api/v1/transport-nodes/state, 페이지 단위)에서 TEP 주소: {node uuid: [(장치(vmk10 · nsx-edge-vtep), IP, 넷마스크)]}.
    호스트에 로그인하지 않고도 대상 TEP를 안다 — 호스트 수천 대에서도 API 호출 몇 번이다(60초 보관)"""
    def rd():
        o, L, cur, seen = {}, [], '', set()
        for _ in range(400):      # 이 API 는 page_size 를 받지 않는다(NSX 4.2.3 실측: 400 unknown parameters): cursor 로만 넘긴다
            j = f.nsx.get('/api/v1/transport-nodes/state' + ('?cursor=' + __import__('urllib.parse').parse.quote(cur, safe='') if cur else ''))
            L += j.get('results') or []; cur = j.get('cursor') or ''
            if not cur or cur in seen: break
            seen.add(cur)
        for t in L:
            L = [(e.get('device_name') or '', e['ip'], e.get('subnet_mask') or '') for hs in t.get('host_switch_states') or [] for e in hs.get('endpoints') or [] if e.get('ip')]
            if L: o[t.get('transport_node_id')] = L
        return o
    return edgesr.cached(f, 'tep:tn', 60, rd)


def _subnet(ip, mask):
    try:
        import ipaddress
        return str(ipaddress.ip_network('%s/%s' % (ip, mask), strict=False)) if mask else ''
    except ValueError: return ''


def _spread(n):
    """0 … n-1 을 고르게 펼친 순서(처음 · 끝 · 가운데 · 사분점 …): 앞에서 k개만 써도 이름 순서 전체에 고르게 퍼진다"""
    o, seen, q = [], set(), [(0, n - 1)]
    for i in (0, n - 1):
        if 0 <= i < n and i not in seen: seen.add(i); o.append(i)
    while q:
        a, b = q.pop(0); m = (a + b) // 2
        if m not in seen: seen.add(m); o.append(m)
        if m - a > 1: q.append((a, m))
        if b - m > 1: q.append((m, b))
    return o + [i for i in range(n) if i not in seen]


def sample_hosts(L, per, tn):
    """클러스터 표본 per 대. TEP 대역(서브넷)마다 한 대씩 먼저 — 대역이 다르면 랙 · 물리 경로가 다를 가능성이 크다 — 그다음 대역 안에서 이름 순서로 고르게.
    같은 입력이면 늘 같은 표본이다(다시 돌려 비교할 수 있게). 반환 (표본, {대역: 호스트 수})"""
    L = sorted(L, key=lambda h: h['name']); g = {}
    for h in L: g.setdefault(next((_subnet(a, m) for _, a, m in tn.get(h.get('node')) or [] if _subnet(a, m)), ''), []).append(h)
    if len(L) <= per: return L, {k: len(v) for k, v in g.items()}
    Q = [[z[i] for i in _spread(len(z))] for _, z in sorted(g.items())]
    out = []
    while len(out) < per and any(Q):
        for z in Q:
            if z and len(out) < per: out.append(z.pop(0))
    return sorted(out, key=lambda h: h['name']), {k: len(v) for k, v in g.items()}


def _bfd_map(f, x, kind):
    """출발 장비의 BFD 세션: {(로컬 TEP, 원격 TEP): 상태}. 읽지 못하면 None(결과에 'Not read')"""
    import inspect_ as I
    try:
        if kind == 'host': return {(r[0], r[1]): (r[2] or {}).get('v') if isinstance(r[2], dict) else str(r[2]) for r in I.hbfd(f, {'ip': x['ip']})['rows']}
        return {(r[1], r[2]): (r[3] or {}).get('v') if isinstance(r[3], dict) else str(r[3]) for r in I.bfd(f, {'ip': x['ip']})['rows'] if str(r[0] or '').upper() in ('TUNNEL', 'VLAN')}      # Edge ↔ Edge TEP 사이 BFD 는 VLAN 종류로 보인다(4.2.3 실측)
    except Exception: return None


def tep_req(b):
    """입력 검사(서버 처리기와 함께 쓴다). 반환 (출발 ID, 대상 ID, 출발 클러스터, 대상 클러스터, TEP 주소)"""
    src, dst = [str(i) for i in b.get('src') or []], [str(i) for i in b.get('dst') or []]
    cs, cd = [str(c) for c in b.get('csrc') or []], [str(c) for c in b.get('cdst') or []]
    ips = [str(i).strip() for i in b.get('dst_ips') or [] if str(i).strip()]
    if not (src or cs) or not (dst or cd or ips): raise ValueError('Select source hosts and destinations')
    if len(src) > TEP_SRC or len(dst) > TEP_DST: raise ValueError('Select up to %d source devices and %d destinations. For more hosts, select a cluster: Lynceus tests a sample of each cluster' % (TEP_SRC, TEP_DST))
    if len(cs) + len(cd) > TEP_CL_MAX: raise ValueError('Select up to %d clusters per run' % TEP_CL_MAX)
    if len(ips) > TEP_IPS: raise ValueError('Up to %d TEP addresses per run' % TEP_IPS)
    bad = [i for i in ips if not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', i)]
    if bad: raise ValueError('Not an IPv4 TEP address: %s' % ', '.join(bad[:3]))
    return src, dst, cs, cd, list(dict.fromkeys(ips))


def tep_mtu(f, b):
    """b: {size, src:[host · Edge · vmk ID], dst:[Edge · host · vmk ID], csrc · cdst:[클러스터 이름], per:클러스터 표본 수, dst_ips:[TEP 주소],
    mode:'fixed'|'probe', reverse:bool, bfd:bool(기본 켬), rid:진행 표시 ID}.
    출발: ESX 호스트(vmkping ++netstack=vxlan) · Edge(tunnel VRF 에서 ping … dfbit enable). 역방향: 대상 Edge → 출발 TEP, 출발이 Edge 이면 대상 호스트(root 로그인) → Edge TEP.
    호스트 ↔ 호스트는 두 호스트를 출발과 대상에 함께 넣으면 양쪽이 모두 시험된다"""
    mode = 'probe' if b.get('mode') == 'probe' else 'fixed'; rev = bool(b.get('reverse')); rid = str(b.get('rid') or '')[:40]
    size = int(b.get('size') or 1572)
    if mode == 'fixed' and not 500 <= size <= 8972: raise ValueError('The size must be 500 to 8972')
    src, dst, cs, cd, ips = tep_req(b)
    hosts = {h['id']: h for h in f.tree_['hosts']}; edges = {e['id']: e for e in f.tree_['edges']}
    errs, notes, TN = [], [], {}
    _prog(rid, phase='Reading TEP addresses', done=0, total=0)

    def tnm():
        if 'm' not in TN:
            try: TN['m'] = tn_teps(f)
            except Exception as e: TN['m'] = {}; TN['err'] = str(e)[:140]
        return TN['m']

    def pick(ids, side):
        o = {}
        for i in ids:
            m = re.match(r'^(.*?)vmk:([^:]+):(vmk\d+)$', i)      # '[NSX 표시]vmk:<노드>:vmk10' — 이 호스트의 TEP 를 이 vmk 로 줄인다
            if m:
                hid = '%shost:%s' % (m.group(1), m.group(2)); vmk = m.group(3)
                if hid not in hosts: errs.append({'name': vmk, 'msg': 'The host of this VMkernel interface is not in this NSX inventory'}); continue
                if hid not in o: o[hid] = set()
                if o[hid] is not None: o[hid].add(vmk)
            elif i in hosts or i in edges: o[i] = None
            else: errs.append({'name': i, 'msg': 'Not in the inventory of this NSX Manager (devices of another NSX Manager are tested in a separate run)'})
        return o
    S, D = pick(src, 'src'), pick(dst, 'dst')
    gv = {str(v) for v in b.get('vmks') or [] if re.match(r'^vmk\d+$', str(v))}      # 화면의 'TEP interface (vmk)': 호스트마다 따로 고르지 않은 호스트의 TEP를 이 vmk 로 줄인다
    per = max(1, min(TEP_CL_PER, int(b.get('per') or 4)))
    for side, L, as_src in ((S, cs, True), (D, cd, False)):
        for cn in L:
            mem = [h for h in hosts.values() if (h.get('cluster') or '') == cn and not h.get('error') and not h.get('nonsx')]
            cand = [h for h in mem if not h.get('nossh')] if as_src else [h for h in mem if not h.get('nossh') or tnm().get(h.get('node'))]
            sm, nets = sample_hosts(cand, per, tnm()); nets.pop('', None)
            for h in sm: side.setdefault(h['id'], None)
            if not mem: errs.append({'name': cn, 'msg': 'No NSX-prepared host in this cluster'}); continue
            notes.append('Cluster %s as %s: %d of %d NSX hosts' % (cn, 'source' if as_src else 'destination', len(sm), len(mem)))      # 문장마다 따로(화면 번역 틀이 한 문장씩 맞는다)
            if len(cand) < len(mem): notes.append(('Cluster %s: %d hosts without an ESX root login cannot be a source' if as_src else 'Cluster %s: %d hosts without a TEP address') % (cn, len(mem) - len(cand)))
            if len(nets) > 1: notes.append('Cluster %s: one host per TEP subnet first (%s), then spread by name' % (cn, ', '.join(sorted(nets)[:4])))
            elif len(sm) < len(cand): notes.append('Cluster %s: hosts spread by name' % cn)
    if len(S) > TEP_CL_SRC or len(D) > TEP_CL_DST: raise ValueError('Too many devices after taking the cluster samples (%d sources, %d destinations). Up to %d and %d: lower Hosts per cluster or select fewer clusters' % (len(S), len(D), TEP_CL_SRC, TEP_CL_DST))
    # 어떤 장비가 ping 을 보내는가: 출발 전부, 역방향이면 대상 Edge(+ 출발에 Edge 가 있으면 대상 호스트)
    runs = set(S) | ({i for i in D if i in edges} | ({i for i in D if i in hosts} if any(i in edges for i in S) else set()) if rev else set())
    ep, nodes, etep = {}, {}, {}
    for i in dict.fromkeys(list(S) + list(D)):
        if i in hosts:
            h = hosts[i]
            if h.get('error') or h.get('nonsx'):      # 연결 실패 · NSX 미준비: 클러스터 표본에는 들지 않으므로 여기 오는 것은 직접 고른 장비다 — 조용히 빼지 않는다
                errs.append({'name': h['name'], 'msg': str(h['error'])[:200] if h.get('error') else 'Not prepared for NSX, so it has no overlay TEP'}); continue
            if i in runs and not h.get('nossh'):
                try:
                    if h.get('lazy'): f.load_host(h)
                    L = _host_teps(f, h)
                    if not L: errs.append({'name': h['name'], 'msg': 'No overlay TEP read: esxcfg-vmknic -l has no vxlan netstack interface that Lynceus could read (%s)' % L.raw}); continue      # QA N-2: 조용히 빠지지 않게
                    ep[i] = list(L)
                except Exception as e: errs.append({'name': h['name'], 'msg': str(e)[:200]}); continue
            elif i in S and h.get('nossh'): errs.append({'name': h['name'], 'msg': h['nossh']})
            if i not in ep and i in D:      # 대상만인 호스트: TEP 주소는 NSX Manager 에서(로그인 없이). 못 읽으면 로그인이 있을 때만 호스트에서
                t = [(v, a, None) for v, a, _ in tnm().get(h.get('node')) or []]
                if not t and not h.get('nossh'):
                    try:
                        if h.get('lazy'): f.load_host(h)
                        L = _host_teps(f, h); t = list(L)
                        if not t: errs.append({'name': h['name'], 'msg': 'No overlay TEP read: esxcfg-vmknic -l has no vxlan netstack interface that Lynceus could read (%s)' % L.raw}); continue
                    except Exception as e: errs.append({'name': h['name'], 'msg': str(e)[:200]}); continue
                if not t: errs.append({'name': h['name'], 'msg': 'No TEP address: NSX Manager did not list one%s and there is no ESX root login' % (' (%s)' % TN['err'] if TN.get('err') else '')}); continue
                ep[i] = t
            if i not in ep: continue
            want = (S.get(i) if i in S else None) or (D.get(i) if i in D else None) or gv
            if want:
                k = [z for z in ep[i] if z[0] in want]
                if not k: errs.append({'name': h['name'], 'msg': '%s is not an overlay TEP on this host (TEP interfaces: %s)' % (', '.join(sorted(want)), ', '.join(z[0] for z in ep[i]) or 'none')}); ep.pop(i); continue
                ep[i] = k
            nodes[i] = {'id': i, 'name': h['name'], 'kind': 'host', 'teps': [{'ip': a, 'vmk': v, 'mtu': m} for v, a, m in ep[i]], 'src': i in S, 'run': i in runs and not h.get('nossh') and any(m for _, _, m in ep[i])}
        elif i in edges:
            e = edges[i]
            if e.get('error'): errs.append({'name': e['name'], 'msg': e['error']}); continue
            tn_ = [a for _, a, _ in tnm().get(e.get('node')) or []] if i not in runs else []
            if tn_: etep[i] = (sorted(set(tn_)), None)
            else:
                try: etep[i] = edge_tunnel(f, e)
                except Exception as ex: errs.append({'name': e['name'], 'msg': str(ex)[:200]}); continue
            if not etep[i][0]: errs.append({'name': e['name'], 'msg': 'No TEP found on the Edge (get tunnel-ports returned no LOCAL address)'})
            nodes[i] = {'id': i, 'name': e['name'], 'kind': 'edge', 'teps': [{'ip': a} for a in etep[i][0]], 'vrf': etep[i][1], 'src': i in S, 'run': i in runs}
    # 터널 탭에서 넘어온 TEP 주소: 아는 장비면 그 이름으로, 이미 고른 장비의 TEP 이면 건너뛴다
    own = {t['ip'] for n in nodes.values() for t in n['teps']}; byip = {}
    for nd, L in tnm().items():
        for v, a, _ in L: byip[a] = nd
    for a in ips:
        if a in own and any(a in {t['ip'] for t in n['teps']} for n in nodes.values() if n['id'] in D): continue
        nd = byip.get(a); x = next((y for y in list(hosts.values()) + list(edges.values()) if nd and y.get('node') == nd), None)
        k = 'ip:' + a; D[k] = None
        nodes[k] = {'id': k, 'name': x['name'] if x else a, 'kind': x['kind'] if x and x.get('kind') in ('host', 'edge') else 'tep', 'teps': [{'ip': a}], 'src': False, 'run': False, 'peer_only': True}
    if not any(i in nodes and nodes[i]['run'] and nodes[i]['teps'] for i in S):
        raise ValueError('ESX root login is required on a source host. Select Run again and log in when asked' if not errs else 'No source %s could be read: ' % ('host' if all(i in hosts for i in S) else 'device') + '; '.join('%s: %s' % (z['name'], z['msg']) for z in errs[:3]))
    # 쌍: (출발 장비, 출발 TEP, vmk, 한도, 대상 장비, 대상 TEP, 방향)
    def teps_of(i):
        n = nodes[i]
        return [(t.get('vmk'), t['ip'], t.get('mtu') or 9000 if n['kind'] == 'edge' else t.get('mtu')) for t in n['teps']]
    J = []
    for si in S:
        if si not in nodes or not nodes[si]['run']: continue
        for vmk, a, lim in teps_of(si):
            for di in D:
                if di == si or di not in nodes: continue
                for t in nodes[di]['teps']:
                    if t['ip'] != a: J.append((si, a, vmk, lim, di, t['ip'], 'fwd'))
    rnote = []
    if rev:
        for di in D:
            n = nodes.get(di)
            if not n or n.get('peer_only') or not n['run'] or not n['teps']: continue
            if n['kind'] == 'host' and not any(nodes.get(s, {}).get('kind') == 'edge' for s in S): continue
            for vmk, a, lim in teps_of(di):
                for si in S:
                    if si == di or si not in nodes: continue
                    if n['kind'] == 'host' and nodes[si]['kind'] != 'edge': continue      # 호스트 ↔ 호스트는 정방향 메시가 양쪽을 다 본다
                    for t in nodes[si]['teps']:
                        if t['ip'] != a: J.append((di, a, vmk, lim, si, t['ip'], 'rev'))
    hj = [j for j in J if nodes[j[0]]['kind'] == 'host']; ej = {}
    for j in J:
        if nodes[j[0]]['kind'] == 'edge': ej.setdefault(j[0], []).append(j)
    for ei, L in list(ej.items()):
        if len(L) > EDGE_RUN_PAIRS:
            if all(j[6] == 'rev' for j in L) or ei not in S:
                rnote.append('%s: the first %d of %d pairs that start at this Edge were tested (limit per Edge per run)' % (nodes[ei]['name'], EDGE_RUN_PAIRS, len(L))); ej[ei] = L[:EDGE_RUN_PAIRS]
            else: raise ValueError('Too many TEP pairs start at %s (%d). Up to %d pairs per Edge per run: select fewer destinations' % (nodes[ei]['name'], len(L), EDGE_RUN_PAIRS))
    cap = TEP_PAIRS_PROBE if mode == 'probe' else TEP_PAIRS_FIXED
    if not J: raise ValueError('No TEP pairs to test for this selection%s' % (': ' + '; '.join('%s: %s' % (z['name'], z['msg']) for z in errs[:4]) if errs else ' (the sources and destinations share the same TEP addresses)'))      # QA N-9: 이유를 함께
    if len(hj) > cap: raise ValueError('Too many TEP pairs (%d). Select fewer hosts or destinations: up to %d pairs %s' % (len(hj), cap, 'when finding the path MTU' if mode == 'probe' else 'per run'))
    total = len(hj) + sum(len(L) for L in ej.values())
    _prog(rid, phase='Testing TEP pairs', done=0, total=total)

    def rec(j, **k):
        si, a, vmk, lim, di, d, dr = j
        return dict({'a': si, 'b': di, 'src': a, 'dst': d, 'vmk': vmk, 'lim': lim if nodes[si]['kind'] == 'host' else None, 'dir': dr}, **k)

    def hone(j):
        si, a, vmk, lim, di, d, dr = j; ip = hosts[si]['ip']
        try:
            if mode == 'probe':
                p = _probe(lambda data: _vmkping(f, ip, vmk, d, data), lim)
                return rec(j, **p, ok=_pok(p), why=p.get('err', ''), rtt=next((s[2] for s in p['steps'] if s[1]), None))
            ok, rtt, why, _ = _vmkping(f, ip, vmk, d, size, 3)
            return rec(j, ok=ok, rtt=rtt, why=why, size=size + 28)
        except Exception as ex: return rec(j, ok=None, why=str(ex)[:160], size=size + 28)      # 연결 끊김 · 시간 초과 · 장비 바쁨: 시험하지 못함(unknown), MTU 실패가 아니다
        finally: _prog(rid, step=1)

    def eone(ei):
        out, e = [], edges[ei]; vrf = nodes[ei].get('vrf')
        for j in ej.get(ei, []):
            si, a, vmk, lim, di, d, dr = j
            try:
                if vrf is None: out.append(rec(j, ok=None, why='Tunnel VRF not found on the Edge (get logical-routers)')); continue
                if mode == 'probe':
                    p = _probe(lambda data: _eping(f, e['ip'], a, d, data, vrf), 9000, bisect=0)      # Edge의 실패 ping은 약 11초: 이분 탐색 대신 장비가 알려 주는 MTU를 쓴다
                    out.append(rec(j, **p, ok=_pok(p), why=p.get('err', ''), rtt=next((s[2] for s in p['steps'] if s[1]), None)))
                else:
                    ok, rtt, why, hint = _eping(f, e['ip'], a, d, size, vrf)
                    out.append(rec(j, ok=ok, rtt=rtt, why=why, size=size + 28, hint=hint))
            except Exception as ex: out.append(rec(j, ok=None, why=str(ex)[:160]))      # 시험하지 못함
            finally: _prog(rid, step=1)
        return out
    # BFD: 출발 장비마다 한 번(호스트 nsxdp-cli bfd sessions list · Edge get bfd-sessions). 시험한 쌍에 터널 상태를 붙인다
    BF = {}
    with cf.ThreadPoolExecutor(TEP_PAR) as p:
        if b.get('bfd', True):
            for i, m in zip(sorted({j[0] for j in J}), p.map(lambda i: _bfd_map(f, hosts.get(i) or edges.get(i), 'host' if i in hosts else 'edge'), sorted({j[0] for j in J}))): BF[i] = m
        fe = [p.submit(eone, i) for i in list(ej)[:TEP_EPAR]]
        links = list(p.map(hone, hj))
    for z in fe: links += z.result()
    if len(ej) > TEP_EPAR:      # Edge 가 많으면 4대씩
        with cf.ThreadPoolExecutor(TEP_EPAR) as p:
            for L in p.map(eone, list(ej)[TEP_EPAR:]): links += L
    for l in links:
        m = BF.get(l['a'])
        l['bfd'] = None if m is None else (m.get((l['src'], l['dst'])) or 'No session')
    _prog(rid, phase='Done', done=total, total=total)
    nm = lambda i: nodes[i]['name'] if i in nodes else i
    KN = {'host': 'Host', 'edge': 'Edge', 'tep': 'TEP'}
    dirt = lambda l: '%s → %s' % (KN.get(nodes[l['a']]['kind'], '?'), KN.get(nodes[l['b']]['kind'], '?').lower() if nodes[l['b']]['kind'] != 'tep' else 'TEP')
    bft = lambda l: '' if l.get('bfd') is None else {'!': 'ok' if str(l['bfd']).lower() == 'up' else 'idle' if l['bfd'] == 'No session' else 'bad', 'v': l['bfd']}
    rows = []
    for l in sorted(links, key=lambda l: ({False: 0, None: 1, True: 2}[l['ok']], l['dir'], nm(l['a']), nm(l['b']))):
        res = {'!': 'unk', 'v': 'Not tested'} if l['ok'] is None else {'!': 'ok' if l['ok'] else 'bad', 'v': 'Pass' if l['ok'] else 'Failed'}
        if l['ok'] is None: l['why'] = 'Not tested: %s' % (l.get('why') or 'no ping result')
        if mode == 'probe':
            pm = l.get('max'); pmt = ('%d%s' % (pm, '' if l.get('exact') else '+')) if pm else '—'
            if pm and l.get('cap'): pmt = '%d (source limit)' % pm
            rows.append([nm(l['a']), l['src'], nm(l['b']), l['dst'], dirt(l), l.get('lim') or '', pmt, res, l.get('rtt') or '',
                         l['why'] if l['ok'] is None else (' · '.join('%d %s' % (s[0], '✓' if s[1] else '✗') for s in l.get('steps') or []) or l.get('why', '')), bft(l)])
        else:
            rows.append([nm(l['a']), l.get('vmk') or '', l['src'], nm(l['b']), l['dst'], dirt(l), l.get('lim') or '', res, l.get('rtt') or '', l.get('why') or '', bft(l)])
    bn = ' BFD = state of the Geneve tunnel between the same two TEPs on the source device (No session: no tunnel between them, normal when the two share no overlay segment).'
    if mode == 'probe':
        t = {'cols': ['Source', 'Source TEP', 'Peer', 'Peer TEP', 'Direction', 'vmk MTU', 'Path MTU (bytes)', 'Result', 'Avg RTT (ms)', 'Sizes tested', 'BFD'], 'rows': rows, 'num': [5, 8],
             'note': 'Sizes are IP packet sizes (ICMP data + 28 bytes), DF set. Pass means a 1600-byte packet or larger reached the peer. + means the exact value lies between the last success and the next failure. Not tested means the ping command did not run (wrong interface, timeout, device busy): it says nothing about the MTU.' + bn}
    else:
        t = {'cols': ['Source', 'vmk', 'Source TEP', 'Peer', 'Peer TEP', 'Direction', 'vmk MTU', 'Result', 'Avg RTT (ms)', 'Error', 'BFD'], 'rows': rows, 'num': [6, 8],
             'note': 'ICMP data %d bytes + headers 28 bytes = %d bytes, DF set.%s' % (size, size + 28, '' if rev else ' The direction from destination Edges back to the sources is tested when Reverse is selected.') + bn}
    if TN.get('err'): notes.append('TEP addresses could not be read from NSX Manager (%s): destination hosts were read with the ESX root login where it exists' % TN['err'])
    return {'table': t, 'mesh': {'nodes': list(nodes.values()), 'links': [{k: l.get(k) for k in ('a', 'b', 'src', 'dst', 'dir', 'ok', 'rtt', 'max', 'exact', 'cap', 'size', 'why', 'lim', 'bfd')} for l in links]},
            'sev': 'bad' if any(l['ok'] is False for l in links) else 'unknown' if any(l['ok'] is None for l in links) or errs else 'ok',
            'mode': mode, 'size': size + 28, 'errors': errs, 'notes': notes + rnote, 't': time.time()}


# ───────────────────────── Drop Reasons (pktcap-uw --capture Drop)
_DROP = re.compile(r"^(\d\d:\d\d:\d\d\.\d+)\[(\d+)\] Captured at Drop point, Drop Reason '([^']*)'\. Drop Function '([^']*)'\.(.*)$")


def _hexbytes(L):
    b = bytearray()
    for l in L:      # '\t0x0010:  0020 0000 4000 ...' — 2 · 4자리 묶음만, 뒤에 붙는 다른 글자(ASCII 칸 등)에서 멈춘다
        m = re.match(r'\s*0x[0-9a-f]+:\s+(.*)$', l)
        if not m: continue
        for w in m.group(1).split():
            if not re.fullmatch(r'[0-9a-f]{2}|[0-9a-f]{4}', w): break
            b += bytes.fromhex(w)
    return bytes(b)


def _decode(b):
    """이더넷 앞부분 → {smac, dmac, vlan, etype, src, dst, proto, sport, dport}"""
    if len(b) < 14: return {}
    mac = lambda x: ':'.join('%02x' % c for c in x)
    o = {'dmac': mac(b[0:6]), 'smac': mac(b[6:12])}; et = int.from_bytes(b[12:14], 'big'); off = 14
    if et == 0x8100 and len(b) >= 18: o['vlan'] = int.from_bytes(b[14:16], 'big') & 0xfff; et = int.from_bytes(b[16:18], 'big'); off = 18
    o['etype'] = {0x0800: 'IPv4', 0x86dd: 'IPv6', 0x0806: 'ARP', 0x88cc: 'LLDP', 0x8809: 'LACP'}.get(et, '0x%04x' % et)
    if et == 0x0800 and len(b) >= off + 20:
        ihl = (b[off] & 15) * 4; pr = b[off + 9]; o['src'] = '.'.join(map(str, b[off + 12:off + 16])); o['dst'] = '.'.join(map(str, b[off + 16:off + 20]))
        o['proto'] = {1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 89: 'OSPF'}.get(pr, str(pr))
        if pr in (6, 17) and len(b) >= off + ihl + 4:
            o['sport'] = int.from_bytes(b[off + ihl:off + ihl + 2], 'big'); o['dport'] = int.from_bytes(b[off + ihl + 2:off + ihl + 4], 'big')
            if pr == 17 and o['dport'] == 6081: o['proto'] = 'Geneve'
    elif et == 0x0806 and len(b) >= off + 28: o['src'] = '.'.join(map(str, b[off + 14:off + 18])); o['dst'] = '.'.join(map(str, b[off + 24:off + 28]))
    return o


def parse_drops(txt):
    out, cur = [], None
    for l in (txt or '').splitlines():
        m = _DROP.match(l.strip())
        if m:
            if cur: out.append(cur)
            rest = m.group(5)
            g = lambda k: (re.search(k + r' (\d+)', rest) or [None, None])[1]
            cur = {'t': m.group(1), 'n': int(m.group(2)), 'reason': m.group(3), 'func': m.group(4), 'port': g('SourcePort'), 'vlan_meta': g('VLAN tag'), 'len': int(g('length') or 0), 'hex': []}
        elif cur is not None and re.match(r'\s*0x[0-9a-f]+:', l): cur['hex'].append(l)
    if cur: out.append(cur)
    for d in out:
        hx = d.pop('hex')
        try: d.update(_decode(_hexbytes(hx)))
        except Exception: d['raw'] = ' | '.join(z.strip() for z in hx[:3])[:300]      # 머리를 못 풀어도 이유 · 함수 · 포트는 남기고 원문 앞부분을 보여 준다
    return out


def ports_of(txt):
    """net-stats -l → {포트 번호: (이름, 스위치)}"""
    o = {}
    for l in (txt or '').splitlines():
        p = l.split()
        if len(p) >= 6 and p[0].isdigit(): o[p[0]] = (' '.join(p[5:]), p[3])
    return o


DROP_HINT = {
    'VlanTag Mismatch': 'The frame arrived with a VLAN tag that no port on this switch uses (for example a VLAN that the physical switch trunks but no port group carries). Usually harmless background traffic; check the trunk allowed VLANs if the drops come from a VLAN you expect.',
    'Port Blocked': 'The port is blocked (link down, port disabled or a security policy). Check the port and its NIC teaming state.',
    'Uplink Blocked': 'The uplink is in standby or down for this port group. Check the teaming policy and the link state.',
    'Mac Address Mismatch': 'Forged transmits or MAC address changes policy dropped the frame.',
    'Pkt Dropped By Policy': 'A switch security or filter policy dropped the packet (for example DFW, SpoofGuard or a filter on the port).',
    'Pkt Dropped Due To Rx Ring Full': 'The receive ring of the VM is full: the guest does not take packets fast enough. Check the vmxnet3 ring size and VM CPU ready.',
    'No Matching Port': 'No port matched the destination MAC on this switch (unknown unicast or a moved MAC).',
    'VXLAN Module Drop': 'The NSX overlay module of the host dropped the frame in the switch forwarding check (observed in testing on NSX 4.2.3 on a VM port of an overlay segment, with the note that the frame was not encapsulated). Check the segment of the port and run Traceflow from this VM.',
}


CAP_START = 'The session capture point is Drop'


def _cap_unread(o, dm, el, secs, n):
    """캡처가 실제로 돌았는지. 돌지 않았으면 {'what','why','todo','out'}, 돌았으면 None.
    pktcap-uw는 시작할 때 'The session capture point is Drop.', 끝날 때 'Dumped N packet(s) to console, dropped M packets.'를 쓴다(ESX 8.0.3 실측)"""
    tail = '\n'.join((o or '').strip().splitlines()[-6:])[-600:]
    if CAP_START not in (o or ''):
        return {'what': 'Drop capture', 'why': 'pktcap-uw did not start on the host', 'todo': 'Check the device output below, then run again. Drops were not checked.', 'out': tail}
    if not dm and n == 0 and el < secs * 0.8:
        return {'what': 'Drop capture', 'why': 'The capture ended after %.1f s of %d s without its summary line' % (el, secs), 'todo': 'Run again. Drops were not checked.', 'out': tail}
    nd = int(dm.group(1)) if dm else 0      # QA N-1: 캡처는 돌았는데 드롭 줄을 해석하지 못함(형식이 다른 ESX) — 0건 '정상'이 아니다
    if nd and (n == 0 or n < nd * 0.5 and len(o or '') < 590000):
        return {'what': 'Drop capture', 'why': 'pktcap-uw dumped %d packet(s) but only %d drop line(s) could be read' % (nd, n), 'todo': 'The output format is not recognised. Check the device output below. Drops were not checked.', 'out': _drop_head(o)}
    return None


def _drop_head(o):
    """드롭 줄을 읽지 못했을 때 보일 원문: 시작 표식 다음 몇 줄"""
    L = (o or '').splitlines(); i = next((k for k, l in enumerate(L) if CAP_START in l), -1)
    return '\n'.join(L[i + 1:i + 7] if i >= 0 else L[:6])[:600]


def drops(f, h, b, jobs=None, who='', sel=''):
    """sel: 캡처를 한 지점으로 좁히는 pktcap-uw 인자('--uplink <vmnic>' · '--vmk <vmk>' · '--switchport <포트 번호>'). 2026-12-07 ESX 8.0.3 실측:
    --capture Drop 과 함께 쓸 수 있고, 그 포트에서 들어온(SourcePort) 폐기만 남는다(uplink 하나 지정 → 그 uplink 의 SourcePort 만, 지정 없음 → 여러 포트)"""
    secs = max(3, min(DROP_MAX_SECS, int(b.get('secs') or 10))); cnt = max(10, min(DROP_MAX_PKTS, int(b.get('count') or 100)))
    ipf = str(b.get('ip') or '').strip()
    if ipf and not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ipf): raise ValueError('Enter an IPv4 address to filter on, or leave it blank')
    s = f.ssh('host', h['ip'])
    ports = ports_of(s.run('net-stats -l', timeout=20))
    # busybox timeout(-t)이 없는 ESX도 있다: bundles.py와 같은 감지식으로 고른다
    cmd = 'T="timeout -t %d -s INT"; timeout -t 1 true 2>/dev/null || T="timeout -s INT %d"; $T pktcap-uw --capture Drop%s -c %d%s 2>&1 | head -c 600000' % (secs, secs, ' ' + sel if sel else '', cnt, ' --ip %s' % ipf if ipf else '')
    tag = jobs.begin(h['ip'], 'host', 'Drop capture', secs + 30, who) if jobs else None
    t0 = time.time()
    try: o = s.run(jobs.wrap('host', tag, cmd) if tag else cmd, timeout=secs + 15, ok=None)
    finally:
        if tag:
            try: jobs.end(tag, s)
            except Exception: pass
    el = round(time.time() - t0, 1); L = parse_drops(o)
    for d in L: d['pname'], d['sw'] = ports.get(d.get('port') or '', ('', ''))
    agg = {}
    for d in L:
        k = (d['reason'], d['func'], d['pname'] or d.get('port') or '')
        a = agg.setdefault(k, {'reason': d['reason'], 'func': d['func'], 'port': d['pname'] or d.get('port') or '', 'sw': d['sw'], 'n': 0, 'vlans': set(), 'flows': {}})
        a['n'] += 1
        if d.get('vlan') is not None or d.get('vlan_meta'): a['vlans'].add(str(d.get('vlan', d.get('vlan_meta'))))
        fk = '%s %s → %s' % (d.get('proto') or d.get('etype') or '', d.get('src') or d.get('smac', ''), d.get('dst') or d.get('dmac', ''))
        a['flows'][fk] = a['flows'].get(fk, 0) + 1
    groups = sorted(agg.values(), key=lambda a: -a['n'])
    for a in groups: a['vlans'] = sorted(a['vlans']); a['flows'] = sorted(a['flows'].items(), key=lambda z: -z[1])[:5]; a['hint'] = DROP_HINT.get(a['reason'], '')
    dm = re.search(r'Dumped (\d+) packets? to console, dropped (\d+) packets?', o); dumped = int(dm.group(1)) if dm else len(L); lost = int(dm.group(2)) if dm else 0
    full = dumped >= cnt
    unk = _cap_unread(o, dm, el, secs, len(L))
    if unk: return {'host': h['name'], 'secs': secs, 'count': cnt, 'ip': ipf, 'elapsed': el, 'n': len(L), 'sev': 'unknown', 'unread': unk, 't': time.time(),
                    'groups': groups, 'samples': L[:60], 'ports': len(ports), 'full': False, 'rate': 0, 'dumped': dumped, 'lost': lost, 'note': ''}
    return {'host': h['name'], 'secs': secs, 'count': cnt, 'ip': ipf, 'elapsed': el, 'n': len(L), 'full': full, 'rate': round(len(L) / max(.1, min(el, secs)), 1), 'sev': 'warn' if L else 'ok',
            'groups': groups, 'samples': L[:60], 'ports': len(ports), 't': time.time(), 'dumped': dumped, 'lost': lost,
            'note': ('Stopped at %d drops (the limit you set) after %.1f s.' % (cnt, el)) if full else ('No drops were seen in %d s.' % secs if not L else 'Captured for %d s.' % secs)}


# ───────────────────────── Event Timeline: Edge 이력 읽기(모으기 · 다른 출처는 events.py)
BANNER = re.compile(r'^\s*\w{3} \w{3} \d{1,2} \d{4} \S+ \d\d:\d\d:\d\d(\.\d+)?\s*$')      # Edge CLI가 출력 앞에 붙이는 명령 시각(NSX 4.2.3 실측)


def _body(txt):
    """CLI 출력에서 앞의 명령 시각 줄과 빈 줄을 뺀 본문"""
    L = (txt or '').splitlines()
    while L and (not L[0].strip() or BANNER.match(L[0])): L.pop(0)
    return '\n'.join(L).strip()


def _noread(txt):
    """출력은 받았지만 읽은 것이 없을 때의 이유(QA N-3)"""
    b = _body(txt)
    return 'could not be read (empty output)' if not b else 'could not be read (output not recognised: %s)' % _head(b)[:100]


def _empty(txt):
    """명령은 실행됐는데 돌려준 기록이 없다(QA F-3): Edge CLI는 성공한 명령의 출력 앞에 명령 시각 줄을 붙이므로(NSX 4.2.3 실측),
    그 줄이 있고 본문이 비었으면 기록이 정말 없는 것이다. 시각 줄도 없는 빈 출력은 읽지 못한 것으로 본다(_noread)"""
    L = (txt or '').splitlines()
    return any(BANNER.match(l) for l in L[:3]) and not _body(txt)


ADDR = re.compile(r'^(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F]*:[0-9a-fA-F:]+)$')
BGPST = ('idle', 'connect', 'active', 'opensent', 'openconfirm', 'established', 'estab')      # BGP FSM 상태(RFC 4271) + NSX 줄임 'Estab'
BGPSUM = re.compile(r'^\s*(total number of neighbors|total neighbors|displayed neighbors)\b\D*(\d+)?', re.I)
BFDV = ('up', 'dn', 'down', 'init', 'admindown', '-', 'na', 'n/a', 'none', 'disabled')      # BFD 칸 값(QA TF4-N5: 열이 밀려 다른 값이 들어오면 읽지 못한 줄)      # 표 뒤 요약 줄(이웃 줄 아님, QA TF2-N5)


def _bgpst(s):
    """상태 칸 값이 BGP 상태인가(대소문자 무관, 'Idle(Admin)' · 'Idle (Admin)' 같은 꼬리 허용)(QA TF2-N2)"""
    return re.split(r'[\s(]', (s or '').strip(), 1)[0].lower() in BGPST


def _bgplines(L):
    """IPv6 주소가 길어 주소만 한 줄에 있고 나머지가 다음 줄로 넘어간 형식을 한 줄로 합친다(QA TF2-N5)"""
    o, i = [], 0
    while i < len(L):
        t = L[i].split()
        if len(t) == 1 and ':' in t[0] and ADDR.match(t[0]) and i + 1 < len(L) and L[i + 1].split() and not ADDR.match(L[i + 1].split()[0]):
            o.append(t[0] + ' ' + L[i + 1].strip()); i += 2; continue
        o.append(L[i]); i += 1
    return o


def _bgp(txt):
    """'get logical-router <SR> bgp neighbor summary' → (이웃 줄 [(addr, as, state, uptime, bfd)], 머리글, 읽지 못한 줄 수)(QA F-1 · TF2-N2 · N3 · N5)
    머리글: True = 알아본 머리글, False = 머리글 없음, 'unknown' = 'Neighbor' 머리글은 있는데 필요한 열(AS · State · Up/DownTime)을 모름(읽지 못함).
    열 위치는 머리글(Neighbor · AS · State · Up/DownTime · BFD)로 찾는다: 열이 하나 더 있는 형식(VRF 등)도 읽는다.
    이웃 줄 가운데 필요한 열이 없거나(잘림) 주소 · AS가 맞지 않거나 상태 칸이 BGP 상태가 아닌 줄은 읽지 못한 줄로 센다(Down으로 보지 않는다).
    머리글 없는 형식에서도 주소로 시작하는데 읽지 못한 줄은 버리지 않고 센다. 표 뒤 요약 줄(Total number of neighbors …)은 이웃 줄이 아니다"""
    L = _bgplines(_body(txt).splitlines()); hi = next((i for i, l in enumerate(L) if l.split() and l.split()[0].lower() == 'neighbor'), None)
    rows, bad = [], 0
    if hi is None:      # 머리글이 없으면 예전 위치(주소 AS 상태 시간 BFD)로만 읽는다
        for l in L:
            t = l.split()
            if not t or not ADDR.match(t[0]): continue
            m = re.match(r'^(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F]*:[0-9a-fA-F:]+)\s+(\d+(?:\.\d+)?)\s+(\S+(?:\s+\(\w+\))?)\s+(\S+)\s+(\S+)', l.strip())
            if m and _bgpst(m.group(3)): rows.append(m.groups())
            else: bad += 1      # 주소로 시작하는데 읽지 못함(잘림 · 형식 다름): 조용히 버리지 않는다
        return rows, False, bad
    H = [h.lower() for h in L[hi].split()]
    for i in range(len(H) - 1):      # QA TF4-N5: 'Up/Down Time' 두 낱말 머리글은 한 열
        if H[i] in ('up/down', 'up/dn') and H[i + 1] == 'time': H[i:i + 2] = [H[i] + 'time']; break
    col = lambda *n: next((H.index(h) for h in H if any(h == k or h.startswith(k) for k in n)), None)
    ia, ias, ist, iup, ibf = 0, col('as'), col('state'), col('up/down', 'uptime', 'up'), col('bfd')
    if None in (ias, ist, iup): return [], 'unknown', sum(1 for l in L[hi + 1:] if l.strip() and not BGPSUM.match(l))      # 머리글 형식을 모른다: 줄이 없어도 읽지 못함
    need = max(ias, ist, iup); tot = None
    for l in L[hi + 1:]:
        t = l.split()
        if not t or set(l.strip()) <= set('-= '): continue
        m = BGPSUM.match(l)
        if m:
            if m.group(2): tot = int(m.group(2))
            continue
        if len(t) > ist + 1 and re.match(r'^\(\w+\)$', t[ist + 1]): t = t[:ist] + [t[ist] + ' ' + t[ist + 1]] + t[ist + 2:]      # 'Idle (Admin)'
        if len(t) <= need or not ADDR.match(t[ia]) or not re.match(r'^\d+(\.\d+)?$', t[ias]) or not _bgpst(t[ist]): bad += 1; continue
        up, bf = t[iup], (t[ibf] if ibf is not None and ibf < len(t) else '')
        if (not re.match(r'^(\d+:\d\d:\d\d|(\d+[wdhms])+)$', up) and up.lower() not in ('never', '-')) or (ibf is not None and bf.lower() not in BFDV):      # QA TF4-N5: 열이 밀려 시간 · BFD 칸에 다른 값
            bad += 1; continue
        rows.append((t[ia], t[ias], t[ist], up, bf))
    if tot is not None and tot > len(rows) + bad: bad += tot - len(rows) - bad      # QA TF4-N5: 요약 줄의 이웃 수보다 읽은 줄이 적다
    return rows, True, bad


def _bfd(txt):
    o = []
    for blk in re.split(r'\n\s*\n', txt or ''):
        d = {}
        for l in blk.splitlines():
            k, s, v = l.partition(':')
            if s: d[k.strip()] = v.strip()
        if d.get('Remote_address') and d.get('State'): o.append(d)
    return o


def _clock(txt):
    """Edge · Manager 'get clock' → epoch. 시간대가 UTC가 아니면 'Timezone: Asia/Seoul (KST, +0900)' 줄의 오프셋으로 바꾼다.
    첫 줄은 CLI가 붙이는 명령 시각, 그다음 줄이 시계 값이다(NSX 4.2.3 실측: 두 줄 모두 같은 형식). 해석하지 못하면 None"""
    T = list(re.finditer(r'\w{3} (\w{3}) +(\d{1,2}) (\d{4}) ([A-Za-z][A-Za-z0-9+\-]{1,7}) (\d\d:\d\d:\d\d(?:\.\d+)?)', txt or ''))
    if not T: return None
    m = T[1] if len(T) > 1 else T[0]
    tz = m.group(4).upper(); off = None
    z = re.search(r'Timezone:.*\(\s*([A-Za-z0-9+\-]+)\s*,\s*([+-])(\d\d):?(\d\d)\s*\)', txt or '')
    if z: off = (1 if z.group(2) == '+' else -1) * (int(z.group(3)) * 3600 + int(z.group(4)) * 60)
    elif tz in ('UTC', 'GMT', 'Z'): off = 0
    if off is None: return None      # 시간대를 모르면 추측하지 않는다(시계 차이를 잘못 판정하지 않게)
    try: t = datetime.datetime.strptime('%s %s %s %s' % (m.group(3), m.group(1), m.group(2), m.group(5)), '%Y %b %d %H:%M:%S.%f' if '.' in m.group(5) else '%Y %b %d %H:%M:%S')
    except ValueError: return None
    return t.replace(tzinfo=datetime.timezone.utc).timestamp() - off


def _sync(txt):
    """'NTP Sync Status: yes|no' → 'yes' · 'no' · None(줄 없음)"""
    m = re.search(r'NTP Sync Status:\s*(\w+)', txt or '')
    return m.group(1).lower() if m else None


def _dur(s):
    """BGP Up/DownTime '01:47:40' · '2d03h' · '1w2d' → 초"""
    s = (s or '').strip()
    m = re.match(r'^(\d+):(\d\d):(\d\d)$', s)
    if m: return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
    t = 0
    for n, u in re.findall(r'(\d+)([wdhms])', s): t += int(n) * {'w': 604800, 'd': 86400, 'h': 3600, 'm': 60, 's': 1}[u]
    return t or None


def timeline(f, ids, hours=24):
    E = [x for x in f.tree_['edges'] if x['id'] in set(ids)]
    if not E: raise ValueError('Select one or more Edges')
    if len(E) > EVT_EDGES: raise ValueError('Select up to %d Edges' % EVT_EDGES)
    lim = time.time() - 3600 * max(1, min(24 * 30, float(hours)))
    def one(e):
        ev, cur, err = [], [], []
        try:
            best = None      # 두 번 읽어 왕복이 짧은 쪽(첫 호출은 CLI 세션 준비로 수 초 걸린다 — 실측 15초). Control Plane and Clock 과 같은 방법
            for _ in range(2):
                ta = time.time(); c_ = _clock(f.cli(e['ip'], 'get clock', timeout=30)); tb = time.time()
                if c_ is not None and (best is None or tb - ta < best[0]): best = (tb - ta, c_ - (ta + tb) / 2, c_ + (time.time() - tb))
                if best and best[0] < 2: break
            now = best[2] if best else None
        except Exception as ex: return ev, cur, [str(ex)[:200]], None
        clk = {'edge': e['name'], 'skew': round(best[1], 3), 'err': round(best[0] / 2, 3)} if best else None      # Edge 시계 - 이 장비 시계(초) ± 왕복 절반. 다른 출처와 한 시간축에 놓을 때 쓴다(events.py)
        if now is None: now = time.time(); err.append('get clock could not be read; BGP session start times use the Lynceus clock')
        srs, why = edgesr.edge_srs(f, e)
        if srs is None: err.append(why); srs = []
        srs = sorted(srs, key=lambda z: z['rtype'] != 'T0')      # QA N-6: Tier-0(BGP)를 먼저 읽는다
        if len(srs) > edgesr.HIST_MAX:      # SR마다 CLI 명령 1~2개: 다른 이력 화면(edgesr.history)과 같은 상한
            cut = srs[edgesr.HIST_MAX:]
            notes.append('History was read for %d of %d gateways on %s (limit per Edge, Tier-0 first). Not read: %s' % (edgesr.HIST_MAX, len(srs), e['name'], ', '.join(z['name'] for z in cut[:10]) + (' +%d' % (len(cut) - 10) if len(cut) > 10 else ''))); srs = srs[:edgesr.HIST_MAX]
        for sr in srs:
            try:
                o_ = f.cli(e['ip'], 'get logical-router %s high-availability history state details' % sr['sr'], timeout=60); H = edgesr.parse_hist(o_)
                if not H: (empty.append('HA history of %s on %s' % (sr['name'], e['name'])) if _empty(o_) else err.append('%s HA history: %s' % (sr['name'], _noread(o_))))      # QA N-3: 빈 출력 · 형식 변경은 '이력 없음'이 아니라 읽지 못함
                for h in H:
                    ev.append({'t': h['t'], 'edge': e['name'], 'lane': 'ha', 'obj': sr['name'], 'state': h['state'], 'what': h['event'], 'why': h['reason'], 'sev': 'bad' if h['state'] == 'Down' else 'warn' if h['state'] in ('Sync', 'Init') else 'ok' if h['state'] == 'Active' else 'info'})
            except Exception as ex: err.append('%s HA history: %s' % (sr['name'], str(ex)[:120]))
            if sr['rtype'] == 'T0':
                try:
                    o_ = f.cli(e['ip'], 'get logical-router %s bgp neighbor summary' % sr['sr'], timeout=60); P, hdr, nb = _bgp(o_)
                    if hdr == 'unknown':      # QA TF2-N3: 머리글을 알아보지 못함 = 이웃 줄이 없어도 읽지 못함(조용히 비우지 않는다)
                        err.append('%s BGP: could not be read (neighbor table columns not recognised: %s)' % (sr['name'], _head(next((l for l in _body(o_).splitlines() if l.split() and l.split()[0].lower() == 'neighbor'), ''))[:100]))
                    elif not P and not hdr and not nb:
                        if _empty(o_): empty.append('BGP neighbors of %s on %s' % (sr['name'], e['name']))
                        else: err.append('%s BGP: %s' % (sr['name'], _noread(o_)))      # 머리글도 이웃 줄도 없다
                    elif nb: err.append('%s BGP: %d neighbor line(s) could not be read (%s)' % (sr['name'], nb, 'unknown state, truncated or unknown columns'))      # QA F-1 · TF2-N2 · N3: 읽지 못한 이웃 줄
                    elif hdr and not P: empty.append('No BGP neighbors: %s on %s' % (sr['name'], e['name']))      # QA TF2-N3: 머리글만 있음 = 이웃 없음(명시)
                    for a, as_, st, upt, bf in P:
                        up = _dur(upt)
                        cur.append({'edge': e['name'], 'lane': 'bgp', 'obj': '%s %s' % (sr['name'], a), 'state': 'Established' if st.lower().startswith('estab') else st, 'since': now - up if up is not None else None, 'bfd': bf})
                        if up is not None: ev.append({'t': now - up, 'edge': e['name'], 'lane': 'bgp', 'obj': '%s peer %s (AS %s)' % (sr['name'], a, as_), 'state': 'Established' if st.lower().startswith('estab') else st, 'what': 'Session %s since' % ('established' if st.lower().startswith('estab') else 'down'), 'why': '', 'sev': 'ok' if st.lower().startswith('estab') else 'bad'})
                except Exception as ex: err.append('%s BGP: %s' % (sr['name'], str(ex)[:120]))
        try:
            o_ = f.cli(e['ip'], 'get edge-cluster history state', timeout=60); H = edgesr.parse_hist(o_)
            if not H: (empty.append('Edge cluster history on %s' % e['name']) if _empty(o_) else err.append('Edge cluster history: %s' % _noread(o_)))
            for h in H:
                ev.append({'t': h['t'], 'edge': e['name'], 'lane': 'node', 'obj': 'Edge node', 'state': h['state'], 'what': h['event'], 'why': h['reason'], 'sev': 'bad' if h['state'] in ('Down', 'Offline') else 'ok' if h['state'] == 'Active' else 'info'})
        except Exception as ex: err.append('Edge cluster history: %s' % str(ex)[:120])
        try:
            o_ = f.cli(e['ip'], 'get bfd-sessions', timeout=60); B = _bfd(o_)
            if not B: (empty.append('BFD sessions on %s' % e['name']) if _empty(o_) else err.append('BFD: %s' % _noread(o_)))
            for d in B:
                obj = '%s %s → %s' % ('Tunnel' if d.get('Session_type') == 'TUNNEL' or d.get('Encap') == 'geneve' else 'BFD', d.get('Local_address', ''), d['Remote_address'])
                cur.append({'edge': e['name'], 'lane': 'bfd', 'obj': obj, 'state': d['State'], 'since': edgesr.parse_t(d.get('Last_up_time', '')) if d['State'] == 'up' else edgesr.parse_t(d.get('Last_down_time', '')), 'diag': d.get('Diag', '')})
                for k, st, sev in (('Last_down_time', 'down', 'bad'), ('Last_up_time', 'up', 'ok')):
                    t = edgesr.parse_t(d.get(k, '') or '')
                    if t: ev.append({'t': t, 'edge': e['name'], 'lane': 'bfd', 'obj': obj, 'state': st, 'what': 'BFD %s' % st, 'why': d.get('Last_local_down_diag', '') if st == 'down' else '', 'rwhy': d.get('Last_remote_down_diag', '') if st == 'down' else '', 'sev': sev})
        except Exception as ex: err.append('BFD: %s' % str(ex)[:120])
        return ev, cur, err, clk
    notes, empty = [], []      # empty: 명령은 실행됐고 기록이 정말 없는 것(QA F-3, 읽기 실패와 구분)
    with cf.ThreadPoolExecutor(4) as p: R = list(p.map(one, E))
    allev = sorted([z for r in R for z in r[0]], key=lambda z: z['t'])
    ev = [z for z in allev if z['t'] >= lim]
    prior = {}      # 기간 시작 전 마지막 HA · Edge 노드 상태(기간 첫 구간의 상태를 알기 위해)
    for z in allev:
        if z['t'] < lim and z['lane'] in ('ha', 'node'): prior[(z['edge'], z['lane'], z['obj'])] = z
    # 같은 시각 근처(±90초)에 2개 이상 종류가 겹친 묶음 = 한 사건일 가능성
    bursts, cur_b = [], None
    for z in ev:
        if cur_b and z['t'] - cur_b['t1'] <= 90: cur_b['t1'] = z['t']; cur_b['n'] += 1; cur_b['lanes'].add(z['lane']); cur_b['edges'].add(z['edge'])
        else:
            if cur_b: bursts.append(cur_b)
            cur_b = {'t0': z['t'], 't1': z['t'], 'n': 1, 'lanes': {z['lane']}, 'edges': {z['edge']}}
    if cur_b: bursts.append(cur_b)
    bursts = [dict(b, lanes=sorted(b['lanes']), edges=sorted(b['edges'])) for b in bursts if len(b['lanes']) >= 2 or b['n'] >= 4]
    return {'events': ev[-3000:], 'now': [z for r in R for z in r[1]], 'errors': [{'edge': e['name'], 'msg': m} for e, r in zip(E, R) for m in r[2]], 'bursts': bursts[-50:], 'from': lim, 't': time.time(), 'notes': notes, 'empty': empty,
            'edges': [e['name'] for e in E], 'prior': list(prior.values()), 'clocks': [r[3] for r in R if len(r) > 3 and r[3]]}


# ───────────────────────── Control Plane and Clock
def _ntpq(txt):
    """ntpq -pn / get ntp-server associations → 동기한 서버(*)와 offset(ms)"""
    sel, rows = None, []
    for l in (txt or '').splitlines():
        m = re.match(r'^([*+#o\-x. ]?)(\S+)\s+(\S+)\s+(\d+)\s+\S+\s+\S+\s+\d+\s+(\d+)\s+([\d.]+)\s+([-+]?[\d.]+)\s+([\d.]+)', l)
        if not m: continue
        r = {'mark': m.group(1).strip(), 'server': m.group(2), 'st': int(m.group(4)), 'reach': m.group(5), 'offset_ms': float(m.group(7))}
        rows.append(r)
        if r['mark'] == '*': sel = r
    return sel, rows


def _ctrl(txt):
    """get controller(s) 표 → [{ip, status, master, session}]. 표 줄이 하나도 없으면 None(읽지 못함 — 연결이 없다는 뜻이 아니다)"""
    o = []
    for l in (txt or '').splitlines():
        m = re.match(r'^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+\S+\s+(connected|not used|disconnected|\S+)\s+(true|false)\s+(\S+)', l, re.I)
        if m: o.append({'ip': m.group(1), 'status': m.group(2).lower(), 'master': m.group(3).lower() == 'true', 'session': m.group(4).lower()})      # QA N-5: 대소문자 무시
    return o or None


CTRL_ST, CTRL_SES = {'connected', 'not used', 'disconnected', 'connecting'}, {'up', 'down', 'null', 'connecting'}


def _ctrl_sev(L):
    """컨트롤러 표 판정(QA N-5): ('ok' | 'bad' | 'unknown', 이유). 모르는 값이 있거나 배정된 컨트롤러 줄이 없으면(잘린 출력) 확인하지 못함"""
    if any(c['status'] == 'connected' and c['session'] == 'up' for c in L): return 'ok', ''
    odd = sorted({c['status'] for c in L if c['status'] not in CTRL_ST} | {c['session'] for c in L if c['session'] not in CTRL_SES})
    if odd: return 'unknown', 'Controller state not recognised: %s' % ', '.join(odd)
    if not any(c['master'] or c['status'] in ('connected', 'disconnected', 'connecting') for c in L): return 'unknown', 'The controller table has no assigned controller row (the output may be incomplete)'
    return 'bad', ''


def _mgrs(txt):
    """get managers → [{ip, state}]. 줄이 없으면 None(읽지 못함)"""
    o = [{'ip': m.group(1), 'state': m.group(2).strip()} for m in MGRS.finditer(txt or '')]      # QA N-8: 주소 또는 FQDN, 상태 낱말이 있는 줄만
    return o or None


MGRS = re.compile(r'^-\s+(\d+\.\d+\.\d+\.\d+|[0-9A-Fa-f]*:[0-9A-Fa-f:]+|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)+)\s+((?:Connected|Disconnected|Connecting|Not connected|Standby|Down|Up)\b[^\n]*?)\s*\*?\s*$', re.M | re.I)


def _head(txt): return ' '.join((txt or '').split())[:160] or 'empty output'


# 판정 상태는 ok · warn · bad · unknown 네 가지. 읽기 · 실행 · 해석에 실패한 항목은 unknown이며 '무엇을 · 왜 · 할 일'을 함께 돌려준다
def _verdict(r):
    w, U = [], list(r.get('unread') or [])
    if r.get('msg'): U.append({'what': 'Device', 'why': r['msg'], 'todo': 'Check the connection and login for this device, then check again.'})
    if r.get('skew') is not None:
        a = max(0.0, abs(r['skew']) - (r.get('err') or 0))      # 측정 오차(± 왕복 절반)를 뺀 최소 차이로 판정한다
        if abs(r['skew']) >= CLK_WARN and a < CLK_WARN: w.append(('info', 'Clock offset %.1f s is within the measurement error ±%.1f s' % (r['skew'], r.get('err') or 0)))
        if a >= CLK_BAD: w.append(('bad', 'Clock differs by %.1f s from Lynceus' % r['skew']))
        elif a >= CLK_WARN: w.append(('warn', 'Clock differs by %.1f s from Lynceus' % r['skew']))
    elif not r.get('msg') and not any(u['what'] == 'Clock' for u in U):
        U.append({'what': 'Clock', 'why': 'The device time was not read', 'todo': 'Check again. The clock offset is not known.'})
    if r.get('ntp') == 'no': w.append(('bad', 'Not synchronized to an NTP server'))
    elif r.get('ntp') is None and not r.get('msg') and not r.get('ntp_mode') and not any(u['what'] == 'NTP' for u in U):      # vCenter: API는 동기 방식 · 서버만 알려 준다(동기 여부 없음) — 시계 차이로 판정
        U.append({'what': 'NTP', 'why': 'The NTP synchronization state was not read', 'todo': 'Check again, or run get ntp-server associations on the device.'})
    if r['kind'] not in ('mgr', 'vc') and not r.get('nonsx') and not r.get('msg'):
        if r.get('ctrl') is None:
            if not any(u['what'] == 'Controller' for u in U): U.append({'what': 'Controller', 'why': 'Controller sessions were not read', 'todo': 'Check again, or run get controller(s) on the device.'})
        else:
            cs, cw = _ctrl_sev(r['ctrl'])
            if cs == 'bad': w.append(('bad', 'No controller session is up'))
            elif cs == 'unknown': U.append({'what': 'Controller', 'why': cw, 'todo': 'Check again, or run get controller(s) on the device.'})
        if r.get('mgr') is None:
            if not any(u['what'] == 'Managers' for u in U): U.append({'what': 'Managers', 'why': 'NSX Manager connections were not read', 'todo': 'Check again, or run get managers on the device.'})
        elif not any(m['state'].lower().startswith('connected') for m in r['mgr']): w.append(('bad', 'No NSX Manager connection'))
    sev = 'bad' if any(s == 'bad' for s, _ in w) else 'warn' if any(s == 'warn' for s, _ in w) else 'unknown' if U else 'ok'
    return sev, [t for _, t in w], U


def clock(f, ids):
    ids = [str(i) for i in ids or []]
    M = [m for m in f.tree_.get('mgr') or [] if m['id'] in ids]; E = [x for x in f.tree_['edges'] if x['id'] in ids]; H = [x for x in f.tree_['hosts'] if x['id'] in ids]
    V = [i[5:] for i in ids if i.startswith('vcsa:') and i[5:] in (f.tree_.get('vc') or {})]
    if not (M or E or H or V): raise ValueError('Select NSX Managers, Edges, hosts or vCenter')
    if len(M) + len(E) + len(H) + len(V) > CLK_DEVS: raise ValueError('Select up to %d devices' % CLK_DEVS)
    def vcenter(vid):
        """vCenter 어플라이언스 REST(조회): GET /api/appliance/system/time(seconds_since_epoch) · /api/appliance/timesync · /api/appliance/ntp. Device API 와 같은 세션"""
        nm = ((f.tree_.get('vc') or {}).get(vid) or {}).get('name') or vid
        r = {'id': 'vcsa:' + vid, 'name': nm, 'kind': 'vc', 'ip': nm, 'unread': []}
        try:
            import devapi
            D = devapi.INST
            if D is None: raise RuntimeError('Device API is not ready')
            tg = D.target('vc', 'vc:' + vid)
            def get(p):
                z = D._get(tg, p, via='Control Plane and Clock')
                if z['status'] != 200: raise RuntimeError('%s answered HTTP %s' % (p, z['status']))
                return json.loads(z['body'].decode('utf-8', 'replace') or 'null')
            best = None
            for _ in range(2):
                t0 = time.time(); j = get('/api/appliance/system/time'); t1 = time.time(); v = (j or {}).get('seconds_since_epoch')
                if v and (best is None or t1 - t0 < best[0]): best = (t1 - t0, float(v) - (t0 + t1) / 2)
            if best: r['skew'] = round(best[1], 2); r['err'] = round(best[0] / 2, 2)
            else: r['unread'].append({'what': 'Clock', 'why': '/api/appliance/system/time has no seconds_since_epoch', 'todo': 'Check again.'})
            try:
                mode = get('/api/appliance/timesync'); r['ntp_mode'] = str(mode or '')
                if str(mode).upper() == 'NTP':
                    sv = get('/api/appliance/ntp') or []; r['peer'] = {'mark': '', 'server': ', '.join(sv) or '—', 'st': '?', 'reach': '?'} if sv else None
                    r['ntp_note'] = 'NTP (%s). vCenter does not report whether it is synchronized; the clock offset is measured' % (', '.join(sv) or 'no server')
                elif str(mode).upper() == 'HOST': r['ntp_note'] = 'Synchronized with the ESX host (VMware Tools)'
                else: r['ntp'] = 'no'; r['ntp_note'] = 'Time synchronization is disabled'
            except Exception as ex: r['unread'].append({'what': 'NTP', 'why': str(ex)[:160], 'todo': 'Check again.'})
        except Exception as ex: r['msg'] = str(ex)[:200]
        return r
    def ntp_cli(r, ip):
        """Manager · Edge: 'get clock'의 NTP Sync Status와 'get ntp-server associations'의 선택 서버(*)"""
        try:
            sel, rows = _ntpq(f.cli(ip, 'get ntp-server associations', timeout=30)); r['peer'] = sel; r['peers'] = len(rows)
            if r.get('ntp') is None: r['ntp'] = 'yes' if sel else ('no' if rows else None)
        except Exception as ex: r.setdefault('unread', []).append({'what': 'NTP', 'why': str(ex)[:160], 'todo': 'Check again, or run get ntp-server associations on the device.'})
    def mgr(m):
        r = {'id': m['id'], 'name': m['name'], 'kind': 'mgr', 'ip': m.get('ip'), 'unread': []}
        nid = m['id'].split(':', 1)[1]
        try:
            t0 = time.time(); j = f.nsx.get('/api/v1/cluster/%s/node/status' % nid); t1 = time.time()
            st = j.get('system_time')
            if st: r['skew'] = round(st / 1000 - (t0 + t1) / 2, 2); r['err'] = round((t1 - t0) / 2, 2)
            else: r['unread'].append({'what': 'Clock', 'why': 'node/status has no system_time', 'todo': 'Check again.'})
        except Exception as e: r['unread'].append({'what': 'Clock', 'why': str(e)[:160], 'todo': 'Check the NSX API connection, then check again.'})
        try: r['ntp_svc'] = f.nsx.get('/api/v1/cluster/%s/node/services/ntp/status' % nid).get('runtime_state')
        except Exception: pass
        # 서비스가 돈다(running)는 것은 동기되었다는 뜻이 아니다: Manager CLI의 NTP Sync Status와 선택 서버로 판정한다
        if r.get('ip'):      # QA N-7: Manager에는 Edge 계정을 먼저 시도하지 않고 NSX 계정으로만 붙는다(잠금 횟수에 더하지 않게)
            ms = None
            try: ms = _mgr_ssh(f, r['ip']); r['ntp'] = _sync(_mcli(ms, 'get clock'))
            except Exception as ex: r['unread'].append({'what': 'NTP', 'why': 'NSX Manager CLI: %s' % str(ex)[:140], 'todo': 'Check the NSX Manager admin login (the NSX account in Integrations) and SSH on the Manager, then check again.'})
            if not any(u['what'] == 'NTP' for u in r['unread']):
                try: sel, rows_ = _ntpq(_mcli(ms, 'get ntp-server associations')); r['peer'] = sel; r['peers'] = len(rows_); r['ntp'] = r['ntp'] if r.get('ntp') is not None else ('yes' if sel else ('no' if rows_ else None))
                except Exception as ex: r['unread'].append({'what': 'NTP', 'why': str(ex)[:160], 'todo': 'Check again, or run get ntp-server associations on the device.'})
            if ms is not None:
                try: ms.close()
                except Exception: pass
        if r.get('ntp_svc') and r['ntp_svc'] != 'running': r['ntp'] = 'no'
        return r
    def edge(e):
        r = {'id': e['id'], 'name': e['name'], 'kind': 'edge', 'ip': e.get('ip'), 'unread': []}
        try:
            best, o = None, ''      # 두 번 읽어 왕복이 짧은 쪽을 쓴다(첫 호출은 CLI 세션 준비로 느릴 수 있다)
            for _ in range(2):
                t0 = time.time(); o1 = f.cli(e['ip'], 'get clock', timeout=30); t1 = time.time(); c = _clock(o1); o = o or o1
                if c and (best is None or t1 - t0 < best[0]): best = (t1 - t0, c - (t0 + t1) / 2, o1)
            if best: r['skew'] = round(best[1], 2); r['err'] = round(best[0] / 2, 2); o = best[2]
            else: r['unread'].append({'what': 'Clock', 'why': 'get clock could not be read: %s' % _head(o), 'todo': 'Check again. The clock offset is not known.'})
            r['ntp'] = _sync(o)
            ntp_cli(r, e['ip'])
            t = f.cli(e['ip'], 'get controller', timeout=60); r['ctrl'] = _ctrl(t)
            if r['ctrl'] is None: r['unread'].append({'what': 'Controller', 'why': 'get controller could not be read: %s' % _head(t), 'todo': 'Check again, or run get controller on the Edge.'})
            t = f.cli(e['ip'], 'get managers', timeout=60); r['mgr'] = _mgrs(t)
            if r['mgr'] is None: r['unread'].append({'what': 'Managers', 'why': 'get managers could not be read: %s' % _head(t), 'todo': 'Check again, or run get managers on the Edge.'})
        except Exception as ex: r['msg'] = str(ex)[:200]
        return r
    def host(h):
        r = {'id': h['id'], 'name': h['name'], 'kind': 'host', 'ip': h.get('ip'), 'unread': [], 'nonsx': bool(h.get('nonsx'))}
        if h.get('error'): r['msg'] = str(h['error']); return r
        if h.get('nossh'): r['msg'] = h['nossh']; r['login'] = not h.get('nonsx'); return r
        try:
            s = f.ssh('host', h['ip']); s.run('true', timeout=20)      # 연결 · 로그인을 먼저(시각 측정에 넣지 않는다)
            best, o = None, ''
            for _ in range(2):
                t0 = time.time(); o = s.run('date -u +%s.%N', timeout=20); t1 = time.time()
                c = re.search(r'(\d{9,}\.\d+)', o); c0 = None if c else re.search(r'^\s*(\d{9,})(?:\.%N)?\s*$', o, re.M)      # %N을 모르는 date면 초 단위(오차 +0.5초)
                v, pad = (float(c.group(1)), 0) if c else ((float(c0.group(1)) + .5, .5) if c0 else (None, 0))
                if v is not None and (best is None or t1 - t0 < best[0]): best = (t1 - t0, v - (t0 + t1) / 2, pad)
            if best: r['skew'] = round(best[1], 2); r['err'] = round(best[0] / 2 + best[2], 2)
            else: r['unread'].append({'what': 'Clock', 'why': 'date could not be read: %s' % _head(o), 'todo': 'Check again. The clock offset is not known.'})
            t = s.run('ntpq -pn 2>&1 | head -12', timeout=20); sel, rows = _ntpq(t); r['peer'] = sel; r['peers'] = len(rows)
            r['ntp'] = 'yes' if sel else ('no' if rows else None)
            if r['ntp'] is None: r['unread'].append({'what': 'NTP', 'why': 'ntpq -pn could not be read: %s' % _head(t), 'todo': 'Check NTP on the host (System › Time Configuration), then check again.'})
            if not h.get('nonsx'):
                t = s.run('nsxcli -c get controllers 2>&1 | head -20', timeout=40); r['ctrl'] = _ctrl(t)
                if r['ctrl'] is None: r['unread'].append({'what': 'Controller', 'why': 'nsxcli get controllers could not be read: %s' % _head(t), 'todo': 'Check again, or run nsxcli -c get controllers on the host.'})
                t = s.run('nsxcli -c get managers 2>&1 | head -12', timeout=40); r['mgr'] = _mgrs(t)
                if r['mgr'] is None: r['unread'].append({'what': 'Managers', 'why': 'nsxcli get managers could not be read: %s' % _head(t), 'todo': 'Check again, or run nsxcli -c get managers on the host.'})
        except Exception as ex: r['msg'] = str(ex)[:200]
        return r
    with cf.ThreadPoolExecutor(4) as p: rows = list(p.map(lambda z: z[0](z[1]), [(mgr, m) for m in M] + [(edge, e) for e in E] + [(host, h) for h in H] + [(vcenter, v) for v in V]))
    for r in rows: r['sev'], r['why'], r['unread'] = _verdict(r)
    cl = None
    if M:
        try: j = f.nsx.get('/api/v1/cluster/status'); cl = {'mgmt': (j.get('mgmt_cluster_status') or {}).get('status'), 'ctrl': (j.get('control_cluster_status') or {}).get('status'), 'online': len((j.get('mgmt_cluster_status') or {}).get('online_nodes') or []), 'offline': len((j.get('mgmt_cluster_status') or {}).get('offline_nodes') or [])}
        except Exception as e: cl = {'msg': str(e)[:200]}
    n = {k: sum(1 for r in rows if r['sev'] == k) for k in ('ok', 'warn', 'bad', 'unknown')}
    ct = certs(f); top, tu = _top(cl, ct, bool(M))
    sv = [r['sev'] for r in rows] + [s_ for s_, _ in top] + (['unknown'] if tu else [])
    overall = next((k for k in ('bad', 'warn', 'unknown') if k in sv), 'ok')      # 확인하지 못한 장비 · 클러스터 · 인증서가 있으면 정상이라고 하지 않는다(QA N-4)
    return {'rows': rows, 'cluster': cl, 'certs': ct, 't': time.time(), 'warn': CLK_WARN, 'bad': CLK_BAD, 'counts': n, 'sev': overall, 'top': [{'sev': s_, 'text': t_} for s_, t_ in top], 'top_unread': tu}


def _top(cl, ct, mgr):
    """클러스터 상태 · 인증서 판정(QA N-4) → ([(sev, 문장)], [읽지 못한 것])"""
    w, U = [], []
    if mgr:
        if not cl or cl.get('msg'): U.append({'what': 'Cluster status', 'why': (cl or {}).get('msg') or 'Could not be read', 'todo': 'Check the NSX API connection, then check again.'})
        else:
            for k, nm in (('mgmt', 'Management cluster'), ('ctrl', 'Control cluster')):
                v = str(cl.get(k) or '').upper()
                if not v: U.append({'what': nm, 'why': 'The cluster status answer has no value for %s' % nm, 'todo': 'Check again.'})
                elif v == 'DEGRADED': w.append(('warn', 'Cluster status DEGRADED: %s' % nm))
                elif v != 'STABLE': w.append(('bad', 'Cluster status %s: %s' % (v, nm)))
            if cl.get('offline'): w.append(('warn', 'NSX Manager nodes offline: %d' % cl['offline']))
    if ct.get('msg'): U.append({'what': 'Certificates', 'why': ct['msg'], 'todo': 'Check the NSX API connection and the account role, then check again.'})
    elif ct.get('unread'): U.append({'what': 'Certificates', 'why': 'Expiry not known for %d certificate(s): the certificate could not be parsed' % len(ct['unread']), 'todo': 'Check these certificates in NSX Manager (System › Certificates).'})
    for c in ct.get('rows') or []:
        if c['used'] and c['sev'] in ('bad', 'warn'): w.append((c['sev'], 'Certificate in use expires in %.0f days: %s' % (c['days'], c['name'])))
    return w, U


def _mgr_ssh(f, ip):
    """NSX Manager 노드 CLI(admin): NSX 계정(Integrations)만 쓴다. Edge 계정은 쓰지 않는다(QA N-7)"""
    import devices
    s = devices.SSH(f.store, ip, f.c['nsx_user'], f.c['nsx_pw']); s.kind = 'mgr'; return s


def _mcli(s, cmd):
    """Manager CLI 명령 하나. '% …' 오류 줄은 읽기 실패로 올린다(Edge CLI와 같은 기준)"""
    import devices
    o = s.cli(cmd, timeout=30); e = devices.cli_err(o)
    if e: raise RuntimeError('CLI error on %s: %s' % (s.host, e))
    return o


def certs(f):
    """NSX 인증서 만료(읽기 전용). 사용 중인 것과 쓰지 않는 것을 나눈다"""
    try:
        from cryptography import x509
        L = f.nsx.get('/api/v1/trust-management/certificates').get('results') or []
    except Exception as e: return {'msg': str(e)[:200]}
    o, now, ur = [], time.time(), []
    for c in L:
        try:
            x = x509.load_pem_x509_certificate(c['pem_encoded'].split('-----END CERTIFICATE-----')[0].encode() + b'-----END CERTIFICATE-----\n')
            na = x.not_valid_after_utc.timestamp() if hasattr(x, 'not_valid_after_utc') else x.not_valid_after.replace(tzinfo=datetime.timezone.utc).timestamp()
        except Exception as e: ur.append({'name': c.get('display_name') or c.get('id') or '?', 'why': str(e)[:120] or type(e).__name__}); continue      # 만료일을 모르는 인증서: 세지 않고 버리지 않는다(QA SCN-08 같은 부류)
        d = (na - now) / 86400; used = [s for u in c.get('used_by') or [] for s in u.get('service_types') or []]
        o.append({'name': c.get('display_name') or c.get('id'), 'cat': c.get('category') or '', 'used': sorted(set(used)), 'until': na, 'days': round(d, 1),
                  'sev': 'bad' if d < CERT_BAD_D else 'warn' if d < CERT_WARN_D else 'ok'})
    o.sort(key=lambda z: z['days'])
    return {'rows': o, 'n': len(o), 'soon': sum(1 for z in o if z['sev'] != 'ok' and z['used']), 'unread': ur}


def routes(app, need, ctx):
    """ctx: fab · off · J · audit(user, action, **kw) · jobs · inflight(kind) 데코레이터"""
    fab, off, J, audit, jobs, inflight = ctx['fab'], ctx['off'], ctx['J'], ctx['audit'], ctx['jobs'], ctx['inflight']
    def ready():
        f = fab()
        if not f.tree_: raise ValueError('Read the inventory first')
        return f

    @need('operator')
    @inflight('Drop Reasons')
    async def drops_h(r):
        import dropx      # 대상 종류별 방식(호스트 · vmnic · vmk · vNIC 은 Drop 캡처 + 카운터, Edge · Gateway · 인터페이스 · 물리 포트는 카운터 두 번 읽기)
        b = await r.json(); f = ready(); x = f.idx.get(str(b.get('id') or ''))
        if not x or x.get('kind') not in dropx.KINDS: raise ValueError('Select an ESX host, an uplink (vmnic), a VMkernel port, a vNIC, an Edge, a gateway, an interface or an Edge physical port')
        t = dropx.resolve(f, x); h = None
        if t['mode'] == 'capture':
            h = x if x['kind'] == 'host' else next((z for z in f.tree_.get('hosts', []) if z.get('ip') == t['host']), None)
            if not h: raise ValueError('The host of %s is not in the inventory. Read the inventory again' % x.get('name'))
            if h.get('error'): raise ValueError('%s is unreachable: %s' % (h['name'], h['error']))
        else:
            e = next((z for z in f.tree_.get('edges', []) if z.get('ip') == t['edge']), {})
            if e.get('error'): raise ValueError('%s is unreachable: %s' % (e.get('name'), e['error']))
        audit(r['u']['name'], 'test.drops', target=dropx.label(f, t['x']), kind=t['x']['kind'], secs=b.get('secs'), n=b.get('count'), ip=b.get('ip') or '')
        return J(await off(dropx.run, f.of(t['x']) if hasattr(f, 'of') else f, x, b, jobs, r['u']['name'], h))

    @need('operator')
    @inflight('Event Timeline')
    async def timeline_h(r):
        import events      # Edge · Gateway · 호스트 · NSX Manager · vCenter 를 한 시간축에(app/events.py)
        b = await r.json(); f = ready(); ids = [str(i) for i in b.get('ids') or []]
        st = str(b.get('start') or '').strip()[:300]
        audit(r['u']['name'], 'test.timeline', n=len(ids), hours=b.get('hours'), start=st)
        return J(await off(lambda: events.collect(f, ids, b.get('hours') or 24, start=st or None)))

    @need('operator')
    @inflight('Related events')
    async def related_h(r):
        """공용 '관련 이벤트' 패널: 도구 결과 아래에 붙는다. {ids, hours, t(기준 시각), topic, kinds}"""
        import events
        b = await r.json(); f = ready(); ids = [str(i) for i in b.get('ids') or []][:events.MAX_OBJS]
        kinds = [k for k in b.get('kinds') or [] if k in events.SOURCES] or None
        audit(r['u']['name'], 'test.related', n=len(ids), hours=b.get('hours'), topic=b.get('topic') or '')
        return J(await off(events.collect, f, ids, b.get('hours') or 24, None, kinds, b.get('topic') or None, float(b['t']) if b.get('t') else None))

    @need('operator')
    @inflight('Control Plane and Clock')
    async def clock_h(r):
        b = await r.json(); f = ready(); ids = [str(i) for i in b.get('ids') or []]
        audit(r['u']['name'], 'test.clock', n=len(ids))
        x = next((f.idx.get(i) for i in ids if f.idx.get(i)), None)
        return J(await off(clock, f.of(x) if x else f, ids))

    @need('viewer')
    async def tep_prog(r): return J(progress(r.query.get('rid', '')))      # TEP MTU 시험 진행(쌍 수 · 끝난 수)

    app.router.add_get('/api/tools/tep/progress', tep_prog)
    import cover      # 개체 범위 넓히기(app/cover.py): 개체 탭(vmk TEP · Gateway HA · BFD) 등록과 그 경로. 같은 ctx 를 쓴다
    cover.routes(app, need, ctx)
    app.router.add_post('/api/tools/drops', drops_h); app.router.add_post('/api/tools/timeline', timeline_h); app.router.add_post('/api/tools/related', related_h); app.router.add_post('/api/tools/clock', clock_h)
