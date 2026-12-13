"""상태 비교 — 글자가 아니라 뜻을 비교한다. 가동 시간, 누적 카운터, 조회 시각, 동적 ARP는 차이로 보지 않는다."""
import re
S = lambda v: str(v.get('v') if isinstance(v, dict) else v if v is not None else '').strip()
# 보기: (분류, 식별 열, 비교 열{열: 나빠졌을 때 심각도}, 사라졌을 때, 생겼을 때, 열 이름)
R = {
    ('edge', 'cl'): ('Edge and HA state', ['Item'], {'Value': 'bad'}, 'warn', 'info', ['Item', 'Value']),
    ('edge', 'ports'): ('Physical ports', ['Port'], {'Link': 'bad', 'Speed': 'warn', 'Duplex': 'warn'}, 'bad', 'info', ['Port', 'Link', 'Speed', 'Duplex', 'MAC', 'Rx errors', 'Rx missed', 'No buffer', 'Tx drops']),
    ('edge', 'bfd'): ('BFD sessions', ['Type', 'Local', 'Remote'], {'State': 'bad'}, 'bad', 'info', ['Type', 'Local', 'Remote', 'State', 'Encapsulation', 'Interval (ms)', 'Diagnostic', 'Last down (UTC)', 'Last up (UTC)']),
    ('edge', 'tun'): ('TEP tunnels', ['Local TEP', 'Remote TEP'], {'Admin state': 'bad', 'MTU': 'warn'}, 'bad', 'info', ['Encap', 'Local TEP', 'Remote TEP', 'MTU', 'Admin state', 'Rx packets', 'Tx packets', 'Rx drops', 'Tx drops']),
    ('edge', 'ctl'): ('Manager and Controller connections', ['Peer'], {'State': 'bad'}, 'bad', 'info', None),
    ('sr', 'bgp'): ('BGP neighbors', ['AF', 'Neighbor'], {'State': 'bad', 'BFD': 'bad', 'Remote AS': 'warn', 'Local AS': 'warn'}, 'bad', 'info', ['AF', 'Neighbor', 'Remote AS', 'State', 'Uptime', 'BFD', 'Received prefixes', 'Advertised prefixes', 'Local AS']),
    ('sr', 'fwd'): ('Forwarding table', ['Prefix', 'Gateway', 'Interface'], {}, 'warn', 'info', ['Prefix', 'Gateway', 'Interface', 'Gateway MAC']),
    ('sr', 'rt'): ('Routes', ['Prefix', 'Type', 'Next Hop'], {'AD': 'info', 'Metric': 'info', 'Selected': 'warn'}, 'warn', 'info', ['Prefix', 'Type', 'Next Hop', 'Interface', 'AD', 'Metric', 'Selected']),
    ('sr', 'arp'): ('ARP (MAC changes only)', ['IP', 'Interface'], {'MAC': 'warn'}, None, None, ['IP', 'MAC', 'State', 'Interface', 'ARP request failed', 'Last change (UTC)']),
    ('lb', 'vs'): ('Virtual servers', ['Virtual Servers'], {'State': 'bad', 'VIP': 'warn', 'Port': 'warn'}, 'bad', 'info', ['Virtual Servers', 'VIP', 'Port', 'State']),
    ('lb', 'pool'): ('Pools', ['Pool'], {'State': 'bad', 'Up': 'warn', 'Member': 'warn'}, 'bad', 'info', ['Pool', 'State', 'Member', 'Up', 'Backup Up']),
    ('lb', 'hc'): ('Pool members', ['Member', 'Check'], {'State': 'bad'}, 'warn', 'info', ['Member', 'Check', 'State', 'Success count', 'Fail count', 'Checked at (UTC)', 'State change (UTC)', 'Reason · response code']),
    ('host', 'bfd'): ('Host TEP tunnels', ['Local TEP', 'Remote TEP'], {'State': 'bad'}, 'bad', 'info', ['Local TEP', 'Remote TEP', 'State', 'Diagnostic', 'Flap', 'Rx', 'Tx']),
    ('host', 'nic'): ('Physical NICs', ['NIC'], {'Link': 'bad', 'Admin': 'warn', 'Speed': 'warn', 'MTU': 'warn'}, 'bad', 'info', None),
    ('host', 'vmk'): ('VMkernel interfaces', ['Interface'], {'IP': 'bad', 'MTU': 'warn', 'Enabled': 'bad'}, 'bad', 'info', None),
    ('host', 'route'): ('Host routes', ['Network', 'Gateway', 'Interface'], {}, 'warn', 'info', None),
    ('host', 'dvs'): ('Distributed switches', ['Switch', 'Setting'], {'Value': 'warn'}, 'warn', 'info', None),
    ('host', 'filter'): ('DFW filters on vNICs', ['Filter'], {}, 'warn', 'info', None),
    ('host', 'stor'): ('Storage paths', ['Path'], {'State': 'bad'}, 'bad', 'info', None),
    ('host', 'sys'): ('ESX version', ['Item'], {'Value': 'info'}, 'info', 'info', None)}
TITLE = {('edge', 'Edge cluster · HA'): 'cl', ('edge', 'Physical ports'): 'ports', ('edge', 'BFD'): 'bfd', ('edge', 'TEP tunnels'): 'tun', ('edge', 'Manager · Controller connection'): 'ctl', ('sr', 'BGP'): 'bgp', ('sr', 'Forwarding table'): 'fwd', ('sr', 'Route'): 'rt', ('sr', 'ARP'): 'arp', ('lb', 'Virtual Servers'): 'vs', ('lb', 'Pool'): 'pool', ('lb', 'Member health checks'): 'hc',
         ('host', 'TEP tunnels (BFD)'): 'bfd', ('host', 'NICs'): 'nic', ('host', 'VMkernel'): 'vmk', ('host', 'Routing · ARP'): 'route', ('host', 'VDS'): 'dvs', ('host', 'DFW filters'): 'filter', ('host', 'Storage paths'): 'stor', ('host', 'Version · time · load'): 'sys'}
wanted = lambda kind, k: (kind, k) in R


def raw(k, L):
    """텍스트 출력에서 비교할 값만 뽑는다."""
    o = []
    if k == 'ctl':
        sec = ''
        for l in L:
            if re.match(r'\[\w+\]', l): sec = l.strip('[] \n')
            m = re.match(r'\s*-?\s*(\d+\.\d+\.\d+\.\d+)\s+(.*)', l)
            if m: s = re.search(r'\b(not connected|not used|connected|disconnected|standby|down|up)\b', m.group(2), re.I); o.append({'Peer': '%s %s' % (sec, m.group(1)), 'State': s.group(1).lower() if s else m.group(2).strip()[:40]})
    elif k == 'nic':
        for l in L:
            m = re.match(r'(vmnic\d+)\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+(\d+)\s+\S+\s+\S+\s+(\d+)', l)
            if m: o.append(dict(zip(('NIC', 'Admin', 'Link', 'Speed', 'MTU'), m.groups())))
    elif k == 'vmk':
        for l in L:
            m = re.match(r'(vmk\d+)\s.*?IPv4\s+(\d+\.\d+\.\d+\.\d+)\s.*?\s([0-9a-f:]{17})\s+(\d+)\s+\d+\s+(\w+)', l)
            if m: o.append({'Interface': m.group(1), 'IP': m.group(2), 'MTU': m.group(4), 'Enabled': m.group(5)})
    elif k == 'route':
        for l in L:
            if l.startswith('Neighbor'): break
            m = re.match(r'(default|\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(vmk\d+)', l)
            if m: o.append({'Network': m.group(1) + ' ' + m.group(2), 'Gateway': m.group(3), 'Interface': m.group(4)})
    elif k == 'dvs':
        sw = ''
        for l in L:
            if l and not l.startswith(' '): sw = l.strip(); continue
            m = re.match(r'\s{3}(MTU|Uplinks|CDP Status|Configured Ports):\s*(.*)', l)
            if m and sw: o.append({'Switch': sw, 'Setting': m.group(1), 'Value': m.group(2).strip()})
    elif k == 'filter':
        for l in L:
            m = re.search(r'name:\s*(nic-\S+)', l)
            if m: o.append({'Filter': m.group(1)})
    elif k == 'stor':
        p = ''
        for l in L:
            m = re.match(r'\s*Runtime Name:\s*(\S+)', l); q = re.match(r'\s+State:\s*(\S+)', l)
            if m: p = m.group(1)
            elif q and p: o.append({'Path': p, 'State': q.group(1)}); p = ''
    elif k == 'sys':
        for l in L[:1]: o.append({'Item': 'Version', 'Value': l.strip()})
    return o


def flag(v):
    """state save: the read mark of a table view (QA FO-13 · OPS10-N2) — kept with the saved rows so compare can count the view as not compared"""
    n = str((v or {}).get('note') or '')
    return {'unparsed': 1} if n.startswith('unparsed') else {'partial': 1} if n.startswith('partly unparsed') else {'norows': 1} if n.startswith('no rows read') else {}


def parse(data, bad=None, errs=None, part=None):
    """저장본을 {(장비, 대상, 종류, 보기): [행]} 으로. 이전 형식(줄 목록)도 읽는다.
    bad(집합)를 주면 출력은 있는데 비교할 값을 하나도 뽑지 못한 보기를 담는다(형식이 달라 읽지 못한 것을 '항목 없음'으로 치지 않게)"""
    out = {}
    for key, v in data.items():
        p = key.split(' › ')
        if len(p) < 2: continue
        dev, obj, t = p[0], p[1] if len(p) > 2 else '', p[-1]
        if isinstance(v, dict): kind, k, cols, rows, L = v['kind'], v['k'], v.get('cols'), v.get('rows'), v.get('raw')
        else:
            kind = k = None
            for (kd, tt), kk in TITLE.items():
                if tt == t and (kd in ('sr', 'lb')) == bool(obj): kind, k = kd, kk; break
            if not k: continue
            cols, rows, L = R[(kind, k)][5], None, v
            if cols: rows = [l.split(' | ') for l in v]
        if (kind, k) not in R: continue
        if isinstance(v, dict) and (v.get('unparsed') or v.get('partial') or v.get('norows')) and bad is not None:
            bad.add((dev, obj, kind, k))
            if (v.get('partial') or v.get('norows')) and part is not None: part[(dev, obj, kind, k)] = 'norows' if v.get('norows') else 'partial'      # QA OPS11-N3: 0행 표는 '전부 일부 읽음'처럼 — 읽은 행(없음)만 비교하고 사라진 행을 삭제로 세지 않는다      # QA OPS10-N2: 일부만 읽음 — 나머지를 '삭제됨'으로 세지 않는다      # QA FO-13: 출력은 있는데 표로 한 줄도 못 읽음 → 비교하지 못함(0행을 '삭제됨'으로 보지 않게)
        c = R[(kind, k)][5]
        if rows is not None:
            if cols and cols[0] == 'Error':
                out[(dev, obj, kind, k)] = None
                if errs is not None: errs[(dev, obj, kind, k)] = str((rows[0] if rows else [''])[0] or '')[:200]      # 읽지 못한 이유(비교 화면에 그대로)
                continue
            out[(dev, obj, kind, k)] = [dict(zip(c, map(S, r))) for r in rows]
        else:
            out[(dev, obj, kind, k)] = o = raw(k, L or [])
            if not o and bad is not None and k not in ('filter', 'route') and any(str(l).strip() and str(l).strip() != '(no output)' for l in L or []): bad.add((dev, obj, kind, k))
    return out


def sec(t):
    """05w5d09h, 1d10h32m, 01:02:03 → 초"""
    m = re.match(r'(\d+):(\d\d):(\d\d)$', t or '')
    if m: return int(m[1]) * 3600 + int(m[2]) * 60 + int(m[3])
    z = re.findall(r'(\d+)([ywdhms])', t or '')
    return sum(int(n) * {'y': 31536000, 'w': 604800, 'd': 86400, 'h': 3600, 'm': 60, 's': 1}[u] for n, u in z) if z else None


num = lambda v: int(v) if re.match(r'-?\d+$', v or '') else None
UPW = ('up', 'established', 'estab', 'connected', 'active', 'true', 'ready')
clean = lambda v: re.sub(r'\s*\((since|from)[^)]*\)', '', v).strip()
since = lambda v: re.sub(r'(\d\d:\d\d:\d\d)\.\d+', r'\1', (re.search(r'\((?:since|from)\s*([^)]*)\)', v or '') or [None, ''])[1]).strip()      # 시각만, 초 아래 자리는 버린다(저장 판에 따라 .9 가 붙거나 빠진다)


def diff(A, B, ta, tb, prog=None):
    """A 이전, B 이후. 변경 목록과 무엇을 몇 개 비교했는지. prog(장비, 이 장비에서 지금까지 찾은 변경 수): 장비 하나를 비교할 때마다(진행 표시)"""
    na, nb, ea, eb, pa, pb = set(), set(), {}, {}, {}, {}; a, b = parse(A, na, ea, pa), parse(B, nb, eb, pb); ch, cat, gap = [], {}, max(0, tb - ta); cur = [None, 0]      # QA OPS11-N7: 일부 읽음을 이전 · 이후로 나눠 센다
    db = {key[0] for key in b}; ur = []      # 뒤 상태에 있는 장비 · 읽지 못한 보기(QA SCN-07: 읽기 실패는 변화가 아니라 비교하지 못한 것)
    def unread(side, key, why):
        ur.append({'side': side, 'dev': key[0], 'obj': key[1], 'cat': R[key[2:]][0], 'why': why})
    for key in sorted(set(a) | set(b)):
        dev, obj, kind, k = key
        if prog and dev != cur[0]:
            cur[0] and prog(cur[0], len(ch) - cur[1]); cur[:] = [dev, len(ch)]
        name, ids, fields, gone, new, _ = R[(kind, k)]; c = cat.setdefault(name, {'n': 0, 'ch': 0, 'unk': 0, 'sev': 'ok', 'why': []})
        def add(sv, item, what, x, y, why=''):
            ch.append({'sev': sv, 'cat': name, 'dev': dev, 'obj': obj, 'item': item, 'what': what, 'a': x, 'b': y, 'why': why}); c['ch'] += 1; o = ('ok', 'info', 'warn', 'bad')
            if o.index(sv) > o.index(c['sev']): c['sev'] = sv
        x, y = a.get(key), b.get(key)
        if x is None or y is None:
            c['unk'] += 1; it = 'All items'
            if key not in a: w = 'Not in the earlier state (saved by an earlier version, or not present then)'
            elif x is None: w = 'Could not be read when the earlier state was saved'; unread('a', key, ea.get(key, ''))
            elif key not in b and dev in db and obj: w = 'Not in the later state'; add('warn', it, 'Not found now', 'Present', 'Missing', 'The object was not in the inventory when the later state was saved')      # 장비는 읽었는데 그 아래 개체(SR · LB)가 없다
            elif key not in b: w = 'Not in the later state (the device or view was not saved then)'
            else: w = 'Could not be read when the later state was saved'; unread('b', key, eb.get(key, ''))
            if w not in c['why']: c['why'].append(w)
            continue
        SIDE = (('Earlier state: ', key in na, key in pa), ('Later state: ', key in nb, key in pb))      # QA OPS11-N4: 어느 쪽 상태인지 이유에 붙인다
        if any(u and not p_ for _, u, p_ in SIDE):      # 출력은 있었지만 한 행도 읽지 못했다: 비교하지 않은 것으로 센다
            c['unk'] += 1
            for sd, u, p_ in SIDE:
                w = sd + ('the saved output could not be read (format not recognised)' if u and not p_ else 'part of the saved output could not be read (format not recognised)')
                if u and w not in c['why']: c['why'].append(w)
            continue
        part_a, part_b = key in pa, key in pb
        if (part_a or part_b) and (x or y):      # QA OPS11-N1: 일부만 읽은 표도 읽은 행끼리는 비교한다(읽은 행의 Down을 숨기지 않게). 읽지 못한 행 때문에 생기는 삭제 · 추가만 비교하지 못함으로 센다. 양쪽 모두 0행이면 비교할 것이 없다
            c['unk'] += 1
            for sd, P in (('Earlier state: ', pa), ('Later state: ', pb)):
                w = sd + ('no rows were read (empty output or header only), so rows missing there are not counted as removed or added' if P.get(key) == 'norows' else 'part of the saved output could not be read (format not recognised)')
                if key in P and w not in c['why']: c['why'].append(w)
        K = lambda r: tuple(r.get(i, '') for i in ids); X, Y = {}, {}
        for r in x: X[K(r)] = r
        for r in y: Y[K(r)] = r
        c['n'] += len(set(X) | set(Y))
        for i in sorted(set(X) | set(Y)):
            it = ' '.join(z for z in i if z); r, q = X.get(i), Y.get(i)
            if q is None:
                if part_b: continue      # 이후 상태에서 읽지 못한 행일 수 있다: 삭제로 세지 않는다
                if gone: add('bad' if k in ('rt', 'fwd') and i[0] in ('0.0.0.0/0', '::/0') or k == 'route' and i[0].startswith('default') else gone, it, 'Removed', 'Present', 'Absent', 'Present before, not found now')
                continue
            if r is None:
                if part_a: continue      # 이전 상태에서 읽지 못한 행일 수 있다: 추가로 세지 않는다
                if new: add(new, it, 'Added', 'Absent', 'Present')
                continue
            for f, sv in fields.items():
                u, v = clean(r.get(f, '')), clean(q.get(f, ''))
                if u == v and since(r.get(f)) != since(q.get(f)) and k == 'cl' and re.search(r'active|standby', u, re.I): add('warn', it, 'Changed and came back', r.get(f), q.get(f), 'The HA state changed between the two states and returned to the same state'); continue
                if u == v or not u and not v: continue
                if f == 'Link' and 'not in use' in (u.lower(), v.lower()) and {u.lower(), v.lower()} <= {'not in use', 'down'}: continue      # 쓰지 않는 포트: 예전 판은 down, 지금 판은 Not in use로 표시
                if k == 'ctl': sv = 'info' if any(clean(z.get('State', '')).lower() == 'connected' for z in Y.values()) else 'bad'      # 연결된 컨트롤러가 바뀌는 것은 평상시 재분배다. 하나도 연결되지 않았을 때만 장애
                if k == 'dvs' and f == 'Value' and sorted(u.replace(' ', '').split(',')) == sorted(v.replace(' ', '').split(',')): continue      # Uplinks 순서만 다른 것
                if v.lower() in UPW and u.lower() not in UPW: sv = 'info'      # 좋아진 변경
                if f == 'Up' and num(v) is not None and num(u) is not None and num(v) > num(u): sv = 'info'
                if f == 'Value' and k == 'cl' and not re.search(r'down|fail|unknown|error|disc', v, re.I): sv = 'warn' if re.search(r'active|standby', u + v, re.I) or 'last down' in it.lower() else 'info'
                add(sv, it, f, u or '(empty)', v or '(empty)', 'Failover occurred' if k == 'cl' and re.search(r'active|standby', u, re.I) and re.search(r'active|standby', v, re.I) else '')
            if k == 'bgp':
                u, v = sec(r.get('Uptime')), sec(q.get('Uptime'))
                ut = q.get('Uptime') or ''; tol = 5 if ':' in ut else 7200 if 'w' in ut else 120      # 표기의 해상도만큼 여유: hh:mm:ss 초, XdYhZm 분, XwYdZh 시간
                # 다시 맺어졌다면 지금 Uptime은 두 상태 사이 시간보다 짧다. 그보다 길면 앞 상태 이전부터 이어진 세션이다(값을 늦게 갱신하는 장비의 거짓 재시작 방지)
                if u is not None and v is not None and r.get('State') == q.get('State') and (v < u or v < u + gap - tol and v <= gap + tol): add('warn', it, 'Session restarted', r['Uptime'], q['Uptime'], 'The neighbor went down and came back between the two states')
                for f, big in (('Received prefixes', True), ('Advertised prefixes', False)):
                    m, n = num(r.get(f)), num(q.get(f))
                    if m is not None and n is not None and m != n: add('bad' if m and not n else 'warn' if n < m * .9 else 'info', it, f, str(m), str(n))
            if kind == 'edge' and k == 'bfd' and r.get('Last down (UTC)') != q.get('Last down (UTC)') and r.get('State') == q.get('State'): add('warn', it, 'Went down and recovered', r.get('Last down (UTC)'), q.get('Last down (UTC)'))
            if kind == 'host' and k == 'bfd' and (num(q.get('Flap')) or 0) > (num(r.get('Flap')) or 0): add('warn', it, 'Flap count', r.get('Flap'), q.get('Flap'), 'The tunnel went down and came back between the two states')
            # Standby Edge는 직접 점검하지 않고(성공 0회) 2분마다 받은 상태의 시각만 바꾼다. 직접 점검한 값으로만 판정한다
            if k == 'hc' and (num(r.get('Success count')) or 0) > 0 and (num(q.get('Success count')) or 0) > 0 and r.get('State change (UTC)') and q.get('State change (UTC)') and r['State change (UTC)'] != q['State change (UTC)'] and r.get('State') == q.get('State'): add('warn', it, 'Went down and recovered', r['State change (UTC)'], q['State change (UTC)'])
            for f in ('Rx errors', 'Rx missed', 'No buffer', 'Tx drops', 'Rx drops'):
                m, n = num(r.get(f)), num(q.get(f))
                if k in ('ports', 'tun') and m is not None and n is not None and n > m: add('warn' if n - m >= 100 else 'info', it, f + ' increased', str(m), str(n), '+%d' % (n - m))
    if prog and cur[0]: prog(cur[0], len(ch) - cur[1])
    o = {'bad': 0, 'warn': 1, 'info': 2}
    nc = [{'cat': k, 'n': v['unk'], 'why': v['why']} for k, v in cat.items() if v['unk']]
    return {'changes': sorted(ch, key=lambda z: (o[z['sev']], z['cat'], z['dev']))[:2000], 'total': len(ch), 'cats': [dict(v, name=k) for k, v in cat.items()],
            'unk': sum(v['unk'] for v in cat.values()), 'not_compared': nc,
            'unread': ur[:500], 'unread_n': len(ur), 'views': {'a': len(a), 'b': len(b), 'a_bad': sum(1 for v in a.values() if v is None), 'b_bad': sum(1 for v in b.values() if v is None)}}      # 비교하지 못한 묶음: 화면 · AI가 '변경 없음'으로 말하지 않게
