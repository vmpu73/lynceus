"""Gateway SNAT 포트 사용률(GWSNAT-N1) — Tier-0 · Tier-1 게이트웨이 NAT 규칙의 SNAT 포트를 얼마나 쓰고 있는지, 알림 지표와 SR 탭 'SNAT ports'.

NSX 4.2.3 시험 Edge VM 실측(2026-12-07, T1 SNAT 규칙 1개 · SNAT IP 1개 · 목적지 VM 1대):
  - 변환된 출발지 포트는 원래 포트를 유지하지 않고 무작위로 고른다(55398 → 45078 등).
  - 같은 SNAT IP에서 같은 포트를 목적지(IP:포트 · 프로토콜)가 다르면 다시 쓴다: 목적지 포트 2개에 3,000개씩 열자 163개 포트가 겹쳤다
    (목적지마다 따로 고른다고 보면 기대값 약 158).
  - 한 목적지(IP:포트 · tcp)로는 57,009개에서 더 열리지 않았다. 그 뒤 연결은 응답 없이 시간 초과(RST 없음), 변환 포트 범위 8528–65535.
    인터페이스 통계 reason-translation 이 실패한 SYN 수(30 연결 × 3회 = 90)만큼 늘었다(edge-appctl fw/show <if> stats, root).
  - Edge 연결 목록(get firewall <if> connection | json, root fw/show connections 모두)은 50,000행에서 잘린다(실제 57,021).
  - NSX API 규칙 통계 /policy/api/v1/<규칙>/statistics 의 active_sessions 는 57,009 로 정확했다(Edge 로그인 불필요).
따라서
  - 알림 지표(보수적) = 규칙 활성 세션 ÷ (SNAT_PORTS × SNAT IP 수). 모든 세션이 한 목적지로 갈 때 실제 사용률과 같고, 목적지가 여럿이면 실제보다 높다
    (먼저 알리는 쪽). 'SNAT usage <SR> %' · 'SNAT sessions <SR>'.
  - 탭은 Edge 연결 표본으로 (SNAT IP, 목적지, 프로토콜)마다 연결 수를 세어 가장 많이 쓴 목적지의 사용률을 함께 보인다(50,000행에서 잘리면 밝힌다).
받은 스크립트(snat-awk)와 다른 점: 연결 줄 형식이 '출발지 -> 목적지 (SNAT IP:포트)' 라서 '출발지 -> SNAT IP:' 로 세면 0 이 된다(실측 20 → 0),
LB 가 만든 규칙(tag 'loadbalancer')은 'snat ip' 가 없어 'to ip'(서버 주소)를 SNAT IP 로 잘못 읽는다, 한도를 SNAT IP 하나에 57,000 으로만 나눈다."""
import ipaddress
import re
import threading
import time

SNAT_PORTS = 57009      # 측정값: NSX 4.2.3 Edge VM, SNAT IP 1개, 목적지(IP:포트 · 프로토콜) 1개로 동시에 유지된 변환 포트 수. 공식 한도 아님. NSX 경보(KB 374440)는 별도 기준
CONN_CAP = 50000        # Edge 연결 목록이 잘리는 행 수(실측)
P_ = '/policy/api/v1'
RULE_TTL, STAT_TTL = 300, 30
_lock = threading.Lock(); _cache = {}
GW = re.compile(r'^\((\d{1,3}(?:\.\d{1,3}){3}):(\d+)\)$')


def cached(k, ttl, fn):
    now = time.time()
    with _lock:
        v = _cache.get(k)
        if v and now - v[0] < ttl: return v[1]
    r = fn()
    with _lock: _cache[k] = (time.time(), r)
    return r


def ip_count(t):
    """translated_network: IP · 범위(a-b) · CIDR → 주소 수. 못 읽으면 None"""
    t = str(t or '').strip()
    try:
        if '-' in t:
            a, b = (ipaddress.ip_address(z.strip()) for z in t.split('-', 1)); return int(b) - int(a) + 1 if int(b) >= int(a) else None
        if '/' in t: return ipaddress.ip_network(t, strict=False).num_addresses
        ipaddress.ip_address(t); return 1
    except Exception: return None


def in_net(ip, t):
    t = str(t or '').strip()
    try:
        x = ipaddress.ip_address(ip)
        if '-' in t:
            a, b = (ipaddress.ip_address(z.strip()) for z in t.split('-', 1)); return a <= x <= b
        return x in ipaddress.ip_network(t, strict=False)
    except Exception: return False


def gw_of(f, x):
    import inspect_
    return inspect_.nat_gw(f, x)


def snat_rules(f, path):
    """게이트웨이의 사용 중인 SNAT 규칙(모든 섹션). LB 가 Edge 에 만드는 규칙은 Policy 규칙이 아니라 여기 나오지 않는다.
    NAT 섹션 목록이나 섹션 하나의 규칙을 읽지 못하면 RuntimeError — '규칙 없음'으로 보이지 않게 하고, 실패는 캐시하지 않는다(QA B-3).
    목록에 없는 USER 섹션을 덧붙여 읽는 것만 실패를 넘긴다(목록을 읽었으니 인증 · 연결 문제가 아니다)"""
    k = ('rules', id(f), path); now = time.time()
    with _lock:
        v = _cache.get(k)
        if v and now - v[0] < RULE_TTL: return v[1]
    try: secs = [s.get('id') for s in f.nsx.all(P_ + path + '/nat') if s.get('id')]
    except Exception as e: raise RuntimeError('The NAT sections of the gateway could not be read from NSX Manager: %s' % str(e)[:160])
    out, bad = [], []
    for s in sorted(set(secs) | {'USER'}):
        try: out += [r for r in f.nsx.all(P_ + path + '/nat/%s/nat-rules' % s) if r.get('action') == 'SNAT' and r.get('enabled', True)]
        except Exception as e:
            if s in secs: bad.append('%s: %s' % (s, str(e)[:120]))
    if bad: raise RuntimeError('The NAT rules of section %s could not be read from NSX Manager' % '; '.join(bad))
    with _lock: _cache[k] = (time.time(), out)
    return out


def sessions(f, r):
    import inspect_
    s = cached(('st', id(f), r.get('path')), STAT_TTL, lambda: inspect_.nat_stat(f, r.get('path') or ''))
    return s['sessions'] if s else None


def usage(f, r):
    """규칙 하나: (활성 세션, SNAT IP 수, 보수적 사용률 %). 못 읽으면 세션 · 사용률 None"""
    n = ip_count(r.get('translated_network')); s = sessions(f, r)
    pct = round(100.0 * s / (SNAT_PORTS * n), 2) if s is not None and n else None
    return s, n, pct


def gw_cached(f, x):
    """SR → 게이트웨이(5분 캐시). 키에 T0/T1 구분을 넣는다 — 이름이 같은 Tier-0 과 Tier-1 이 서로의 값을 쓰지 않게(QA B-7). 못 찾으면 캐시하지 않는다"""
    k = ('gw', id(f), x.get('rtype') or '', x.get('name')); now = time.time()
    with _lock:
        v = _cache.get(k)
        if v and now - v[0] < RULE_TTL: return v[1]
    g = gw_of(f, x)
    if g:
        with _lock: _cache[k] = (time.time(), g)
    return g


UNREAD = {}      # (id(f), Edge 주소) → ['SNAT usage <SR>: 이유'] — 마지막 표본에서 읽지 못한 SR(실시간 화면이 '못 읽음'으로 보인다)


def unread(f, ip): return list(UNREAD.get((id(f), ip)) or [])


def live(f, edge):
    """Edge 실시간 표본에 더할 값: 이 Edge 에서 Active 인 SR 마다 'SNAT usage <SR> %'(규칙 중 최고) · 'SNAT sessions <SR>'(규칙 합).
    읽지 못한 SR 은 값 키를 만들지 않고(0% 로 '정상' 판정되지 않게) UNREAD 에 '못 읽음'과 이유를 남긴다 — 조용히 빠지지 않는다(QA B-3).
    NSX API 만 쓴다(규칙 목록 5분 · 통계 30초 캐시, 실패는 캐시하지 않는다)"""
    g, nr = {}, []; act = active_srs(f, edge)
    for x in edge.get('children') or []:
        if x.get('kind') != 'sr' or (x.get('sr') not in act if act is not None else x.get('ha') != 'Active'): continue
        try:
            gw = gw_cached(f, x)
            if not gw: nr.append('SNAT usage %s: %s' % (x.get('name'), 'The gateway was not found in the NSX configuration')); continue
            if gw.get('many'): nr.append('SNAT usage %s: %s' % (x.get('name'), 'More than one %s gateway has this name, so the values are not assigned to one of them' % (gw.get('type') or ''))); continue
            R = snat_rules(f, gw['path'])
        except Exception as e: nr.append('SNAT usage %s: %s' % (x.get('name'), str(e)[:160])); continue
        if not R: continue
        U = [usage(f, r) for r in R]; P = [u[2] for u in U if u[2] is not None]; S = [u[0] for u in U if u[0] is not None]
        if P: g['SNAT usage %s %%' % x['name']] = max(P)
        if S: g['SNAT sessions %s' % x['name']] = sum(S)
        if len(P) < len(U): nr.append('SNAT usage %s: %s' % (x.get('name'), 'The statistics of %d of %d SNAT rules could not be read' % (len(U) - len(P), len(U))))
    UNREAD[(id(f), edge.get('ip'))] = nr
    return g


def active_srs(f, edge):
    """지금 이 Edge 에서 Active 인 SR UUID 집합(get logical-routers | json 의 ha_resource_bits, 60초 캐시). 못 읽으면 None(인벤토리 HA 를 쓴다)"""
    from devices import js
    def rd():
        L = js(f.cli(edge['ip'], 'get logical-routers | json', timeout=120)); L = L if isinstance(L, list) else [L]
        return {r.get('uuid') for r in L if str(r.get('type', '')).startswith('SERVICE_ROUTER') and str(r.get('ha_resource_bits', '0')).strip('0')}
    try: return cached(('act', id(f), edge.get('ip')), 60, rd)
    except Exception: return None


def edge_sample(f, x):
    """이 SR 의 인터페이스(BACKPLANE 제외) 연결 목록 → ({(SNAT IP, 목적지, 프로토콜): 연결 수}, 잘림 여부, 읽은 행 수)"""
    from devices import js
    rows = js(f.cli(x['edge'], 'get firewall interfaces | json', timeout=180)) or []
    ifs = [r['ifuuid'] for r in (rows if isinstance(rows, list) else [rows]) if r.get('iface-of') == x.get('sr') and r.get('iftype') != 'BACKPLANE' and r.get('ifuuid')]
    cnt, cut, n, seen = {}, False, 0, set()
    for u in ifs:
        c = js(f.cli(x['edge'], 'get firewall %s connection | json' % u, timeout=300)) or []
        c = c if isinstance(c, list) else [c]
        if len(c) >= CONN_CAP: cut = True
        for z in c:
            m = GW.match(str(z.get('gw') or '').strip())
            if not m or str(z.get('nrid') or '0') == '0' or z.get('id') in seen: continue
            seen.add(z.get('id')); n += 1
            k = (m.group(1), str(z.get('to') or ''), str(z.get('proto') or '').lower()); cnt[k] = cnt.get(k, 0) + 1
    return cnt, cut, n, ifs


def drops(f, x, ifs):
    """SNAT 변환 실패로 버린 패킷(reason-translation, 코어 합). Edge root 필요. (값, 이유)"""
    import json as _j
    tot = 0
    try:
        for u in ifs:
            o = f.ssh('edgeroot', x['edge']).run('edge-appctl -t /var/run/vmware/edge/dpd.ctl fw/show %s stats' % u, timeout=60)
            tot += sum(int(c.get('reason-translation') or 0) for c in (_j.loads(o).get('stats') or []))
        return tot, ''
    except Exception as e: return None, str(e)[:200]


def tab(f, x):
    """SR 탭 'SNAT ports'"""
    gw = gw_cached(f, x)
    if not gw: raise RuntimeError('The gateway of %s was not found in the NSX configuration, so its SNAT rules were not read. Sync the inventory and check again' % (x.get('name') or '?'))
    find, rows = [], []
    if gw.get('many'): find.append(['unk', 'More than one %s gateway is named %s. The first one in the NSX list (%s) is shown; it may not be the gateway of this Service Router.' % (gw.get('type') or '', gw.get('name') or '?', gw.get('path') or '-')])
    try: R = snat_rules(f, gw['path'])
    except Exception as e: return {'find': find + [['unk', 'The SNAT rules of this gateway could not be read, so SNAT port usage is not known: %s' % str(e)[:200]]], 'sections': []}
    if not R: return {'find': find + [['ok', 'This gateway has no enabled SNAT rule.']], 'sections': []}
    try: cnt, cut, n, ifs = edge_sample(f, x); serr = ''
    except Exception as e: cnt, cut, n, ifs, serr = {}, False, 0, [], str(e)[:200]
    top, nun = None, 0
    for r in R:
        s, k, pct = usage(f, r); tn = r.get('translated_network') or ''
        mine = {kk: v for kk, v in cnt.items() if in_net(kk[0], tn)}
        b = max(mine.items(), key=lambda z: z[1]) if mine else None
        bp = round(100.0 * b[1] / SNAT_PORTS, 2) if b else None
        for v in (pct, bp):
            if v is not None: top = v if top is None else max(top, v)
        if pct is None: nun += 1
        rows.append([r.get('display_name') or r.get('id'), r.get('source_network') or 'Any', r.get('destination_network') or 'Any', tn, k if k else 'Not read',
                     s if s is not None else 'Not read', (k * SNAT_PORTS) if k else '', pct if pct is not None else '',
                     ('%s → %s %s' % b[0]) if b else '-', b[1] if b else '', bp if bp is not None else ''])
    if top is None: find.append(['unk', 'SNAT port usage could not be read for any rule of this gateway (NSX rule statistics and the Edge connection sample), so it is not judged.'])      # QA B-4: 0% ok 로 보이지 않게
    else:
        lv = 'bad' if top >= 90 else 'warn' if top >= 80 else 'ok'
        find.append([lv if lv != 'ok' or not nun else 'unk', 'Highest SNAT port usage on this gateway: %s%%.' % top + (' The NSX statistics of %d of %d rules could not be read, so the real highest value may be higher.' % (nun, len(R)) if nun else '')])
    act = active_srs(f, {'ip': x.get('edge')})      # 인벤토리 HA 는 동기화 뒤 바뀌었을 수 있다(인벤토리에는 한 Edge 가 Active 인데 실제로는 다른 Edge 가 Active 인 경우) — Edge 에서 지금 값을 읽는다
    on = (x.get('sr') in act) if act is not None else x.get('ha') == 'Active'
    if not on: find.append(['info', 'This Service Router is Standby on this Edge now. Its connection list holds the copies kept by firewall sync, and SNAT translation failures are counted on the Active Edge, so open this tab on the Active Edge to judge failures. The NSX rule statistics are for the whole gateway.'])
    if serr: find.append(['unk', 'The Edge connection sample could not be read: %s' % serr])
    if cut: find.append(['warn', 'The Edge connection list stops at 50,000 rows, so the busiest destination count may be lower than the real value. The NSX rule statistics are not limited.'])
    d, why = drops(f, x, ifs) if ifs else (None, '')
    if d: find.append(['bad', 'SNAT translation failures since the Edge datapath started: %s packets (reason-translation). New connections were dropped because no SNAT port was free.' % format(d, ',')])
    elif d == 0 and on: find.append(['ok', 'No SNAT translation failure since the Edge datapath started (reason-translation 0).'])
    elif why: find.append(['unk', 'SNAT translation failures were not read: %s' % why])
    return {'find': find, 'sections': [
        {'title': 'SNAT rules and port usage', 'cols': ['Rule', 'Source', 'Destination', 'Translated IP', 'SNAT IPs', 'Active sessions (NSX)', 'Ports per destination', 'Usage % (all sessions to one destination)', 'Busiest destination (Edge sample)', 'Connections to it', 'Usage % of that destination'],
         'rows': rows, 'num': [4, 5, 6, 7, 9, 10],
         'note': 'A SNAT IP can hold %s connections to one destination (IP, port and protocol); the same port is reused for different destinations (measured value: NSX 4.2.3 Edge VM, one SNAT IP, one destination; not a documented limit. The NSX alarm SNAT Port Usage On Gateway Is High (KB 374440) uses its own base). Usage %% (all sessions to one destination) = active sessions ÷ (%s × SNAT IPs): this is the value used for alerts. It assumes every session goes to one destination; when sessions go to several destinations the same port can be reused (observed in the NSX 4.2.3 test), so the usage of the busiest destination can be lower. Usage %% of that destination = connections from the Edge sample ÷ %s.' % (format(SNAT_PORTS, ','), format(SNAT_PORTS, ','), format(SNAT_PORTS, ','))}]}
