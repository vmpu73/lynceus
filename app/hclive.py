"""Health Check · 캡처의 판정 보조(QA 적용 범위 COV-01 · 02 · 04 · 05 · 07, M-01).

공통 규칙
  - 판정은 ok · warn · bad · unk 네 상태만 낸다. 값을 하나도 읽지 못했으면 unk.
  - 명령 실패 · 해석 실패는 Critical(bad)로 판정하지 않는다(unk).
  - 판정에 쓴 값의 읽은 시각을 함께 적는다.
diag.py · capture.py 는 여기 함수를 부르기만 한다(같은 파일을 고치는 다른 브랜치와 겹치는 자리를 줄인다).

장비 호출: 사용자가 Health Check · 캡처를 실행할 때만 읽는다. 백그라운드 스레드 · 주기 작업은 없다.
"""
import concurrent.futures as cf, re, threading, time

UNK_SEVS = ('bad', 'warn')


def hm(t):
    """읽은 시각 'HH:MM:SS UTC+09:00'(diag.tzs 와 같은 꼴)"""
    if not t: return '?'
    lt = time.localtime(t); z = time.strftime('%z', lt)
    return time.strftime('%H:%M:%S', lt) + ' UTC%s:%s' % (z[:3], z[3:])


def capped(add):
    """판정 근거(HA 위치 등)를 확인하지 못했을 때: 이 판정이 낸 bad · warn 을 unk 로 낮춘다(문제가 아니라 확인하지 못한 것)"""
    return lambda sev, *a, **k: add('unk' if sev in UNK_SEVS else sev, *a, **k)


# ── COV-02: Active 위치를 동기화 값이 아니라 지금 읽은 값으로
def ha_word(v):
    s = str(v or '').strip().capitalize()
    return s


# 'get logical-router <SR> high-availability status' · LR-HA-State 에 나오는 알려진 상태값(QA COV-R7). 이 밖의 값(Unknown 등)은 '읽음'으로 치지 않는다
HA_KNOWN = frozenset(('Active', 'Standby', 'Down', 'Init'))


def ha_known(v):
    return ha_word(v) in HA_KNOWN


PEERS = {}      # (Edge ip, SR) → [(상대 Edge 노드, HA 상태)]: sr_states 가 같은 출력의 'Peer Routers' 에서 남긴다(decide 가 쓴다)
MODES = {}      # (Edge ip, SR) → 같은 출력의 'mode'(A/S · A/A). pick_active 가 읽지 못한 Edge 를 참고로 둘지 정할 때 쓴다(QA COV-R8)
_PL = threading.Lock()


def sr_states(f, ip, srs):
    """SR uuid 목록 → {sr: (지금 HA 상태 또는 '', 오류, 읽은 시각)}.
    'get logical-router <SR> high-availability status'(hcobj.ha_text 와 같은 명령 · 해석)를 SR 마다 한 번. 상대 SR 의 상태는 PEERS 에"""
    import hcobj
    out = {}
    for s in srs:
        try:
            h = hcobj.ha_text(f.cli(ip, 'get logical-router %s high-availability status' % s)); out[s] = (ha_word(h['state']), '', time.time())
            with _PL: PEERS[(ip, s)] = [(z.get('node', ''), ha_word(z.get('state'))) for z in h.get('peers') or []]; MODES[(ip, s)] = str(h.get('mode') or '')
        except Exception as e:
            out[s] = ('', str(e)[:200] or type(e).__name__, time.time())
            with _PL: PEERS.pop((ip, s), None); MODES.pop((ip, s), None)
    return out


def peers_of(f, ip, sr):
    """[(상대 Edge 이름, 상태)] — 이름은 인벤토리(Edge 노드 id → 이름), 없으면 노드 id 앞 8자"""
    with _PL: L = list(PEERS.get((ip, sr)) or [])
    nm = {e.get('node'): e.get('name') for e in (getattr(f, 'tree_', None) or {}).get('edges', [])}
    return [(nm.get(n) or (n or '?')[:8], st) for n, st in L]


def lb_blocks(t):
    """'get load-balancer(s) status' 텍스트 → [{'Display-Name', 'LR-HA-State', 'LB-State', 'Enabled'}]. LB 마다 Display-Name 줄에서 나눈다
    (Health Check 의 lbmany 해석과 같은 기준). Display-Name 이 없는 단일 LB 출력은 전체를 한 블록으로"""
    segs = re.split(r'(?m)^(?=\s*Display-Name\s*:)', t or '')
    if len(segs) > 1 and not segs[0].strip(): segs = segs[1:]
    elif len(segs) > 1: segs = [segs[0] + segs[1]] + segs[2:] if not re.search(r'LR-HA-State|LB-State', segs[0]) else segs
    out = []
    for g in segs:
        b = {}
        for k in ('Display-Name', 'Enabled', 'LB-State', 'LR-HA-State'):
            m = re.search(r'(?m)^\s*%s\s*:\s*(.*\S)\s*$' % re.escape(k), g)
            if m: b[k] = m.group(1)
        if b: out.append(b)
    return out


def lb_states(f, ip, lbs, box=None, many=8):
    """Edge 의 LB 개체 목록 → {lb uuid: (지금 HA 상태 또는 '', 오류, 읽은 시각)}.
    LB 가 many 개 이하면 'get load-balancer <id> status' 를 LB 마다(hcobj.lb 와 같은 명령),
    더 많으면 'get load-balancers status' 한 번(원문은 box['lbtxt'] 에 두어 Health Check 가 다시 묻지 않게)"""
    out = {}
    if len(lbs) <= many:
        for r in lbs:
            try:
                t = f.cli(ip, 'get load-balancer %s status' % r['lb'])
                if t.lstrip().startswith('%'): raise RuntimeError(t.strip()[:200])
                d = (lb_blocks(t) or [{}])[0]; h = ha_word(d.get('LR-HA-State'))
                out[r['lb']] = (h, '' if h else 'The Edge did not return LR-HA-State for this load balancer', time.time())
            except Exception as e: out[r['lb']] = ('', str(e)[:200] or type(e).__name__, time.time())
        return out
    try:
        t = f.cli(ip, 'get load-balancers status', timeout=180)
        if t.lstrip().startswith('%'): raise RuntimeError(t.strip()[:200])
        if box is not None: box['lbtxt'] = t
        by = {b.get('Display-Name'): b for b in lb_blocks(t) if b.get('Display-Name')}; e_ = ''
    except Exception as e: by, e_ = {}, str(e)[:200] or type(e).__name__
    now = time.time()
    for r in lbs:
        b = by.get(r['name']) or {}; h = ha_word(b.get('LR-HA-State'))
        out[r['lb']] = (h, '' if h else e_ or ('The Edge did not return LR-HA-State for this load balancer' if b else 'This load balancer was not in the Edge output'), now)
    return out


M_CHG = 'HA state changed since the inventory sync: %s at the sync (%s), %s now (read at %s). Lynceus checks the Edge where it is Active now. Sync the inventory to update the other screens'
M_UNK = 'The HA state could not be read now (%s). %s as of the inventory sync (%s), so this result is not judged'
M_UNK_SKIP = 'The HA state could not be read now (%s). Standby as of the inventory sync (%s), so it was not checked here; it may be Active now'


M_NOACT = '%s: no SR is Active now (%s, read at %s). The gateway does not forward traffic. Check the Edge HA channels (BFD) and the Edges'
M_ELSE = 'HA state %s on this Edge now (read at %s), Active on %s. Lynceus checks the Edge where it is Active'
M_ELSE_UNK = 'HA state %s on this Edge now (read at %s), and the state of the other Edges is not known here, so this is not judged'


def decide(cached, live, err, t, synced, peers=None, gw='', me='this Edge'):
    """동기화 때 HA(cached) · 지금 읽은 HA(live) · 같은 출력의 상대 SR 상태(peers [(Edge, 상태)]) → (이 Edge 에서 판정할지, [(심각도, 문장)], 근거 확인 여부)
    - 지금 Active  → 판정. 동기화 값과 다르면 경고
    - 지금 Standby → 판정하지 않음. 상대가 모두 읽혔는데 Active 가 하나도 없으면 위험('Active SR 없음'), 동기화 때 Active 였으면 경고
    - 그 밖(Down · Init …) → 판정하지 않음. 상대 중 Active 가 있으면 경고, 상대가 모두 읽혔는데 Active 가 없으면 위험, 상대를 모르면 unk
    - 읽지 못함    → 동기화 값으로 판정하되 그 결과는 unk(동기화 시각 기준 Active 라고 밝힌다). 동기화 때 Standby 면 unk 한 줄"""
    cached = ha_word(cached); st = hm(synced) if synced else 'not synced'
    if live and not ha_known(live): err, live = 'unrecognised HA state %r' % live, ''      # QA COV-R7: 해석할 수 없는 값은 읽지 못한 것(위험 아님)
    if not live:
        if cached == 'Active': return True, [('unk', M_UNK % (err or 'no answer', 'Active', st))], False
        return False, [('unk', M_UNK_SKIP % (err or 'no answer', st))], False
    if live == 'Active':
        return True, ([('warn', M_CHG % (cached or '?', st, live, hm(t)))] if live != cached else []), True
    P = list(peers or []); known = bool(P) and all(ha_known(p[1]) for p in P); act = [e for e, s_ in P if s_ == 'Active']      # QA COV-R7: 알려진 상태값만 '읽음'(Unknown 등으로 'Active 없음' 위험을 내지 않는다)
    if known and not act: return False, [('bad', M_NOACT % (gw or 'Gateway', ', '.join('%s: %s' % p for p in sorted([(me, live)] + P)), hm(t)))], True
    if live == 'Standby':
        return False, ([('warn', M_CHG % (cached or '?', st, live, hm(t)))] if cached != 'Standby' else []), True
    if act: return False, [('warn', M_ELSE % (live, hm(t), ', '.join(act)))], True
    return False, [('unk', M_ELSE_UNK % (live, hm(t)))], False


M_PICK_UNK = '%s on %s: the HA state could not be read now (%s). Used as Active as of the inventory sync (%s), so the result is not judged'
M_PICK_UNREAD = '%s on %s: the HA state could not be read now (%s). %s as of the inventory sync (%s); it may be Active now'
M_PICK_INFO = '%s on %s: the HA state could not be read now (%s). %s as of the inventory sync (%s). Active was confirmed on %s, so the result is judged there'
M_PICK_AA = '%s on %s: the HA state could not be read now (%s). The gateway HA mode is %s, so this Edge may also carry traffic now even though Active was confirmed on %s. It was not checked'
M_PICK_NONE = '%s: no Edge was confirmed Active now because the HA state of %s could not be read (%s). The result is not judged. Check the SSH connection to the Edges and run it again'


def pick_active(f, objs, label='', out=None):
    """같은 게이트웨이 · LB 가 여러 Edge 에 있을 때(lif · lb 개체) 지금 Active 인 것만 고른다. 사용자가 진단 · 검색을 실행할 때 Edge 에 묻는다(같은 SR 은 한 번).
    반환 (고른 개체, [(심각도, 문장)], 근거 확인 여부).
    - 지금 Active 를 하나라도 확인함 → 그것만 쓴다(근거 확인). 읽지 못한 다른 Edge 는 info 메모만(A/S 라 판정을 낮추지 않는다, QA COV-R6)
    - Active 를 확인하지 못했고 읽지 못한 Edge 가 있음 → 읽지 못한 Edge 마다 unk 메모(동기화 때 상태와 관계없이). 동기화 때 Active 인 것은 동기화 값으로 쓰되 unk,
      쓸 것이 하나도 없으면 전체 unk 메모(이유와 할 일)
    - 모두 읽혔는데 Active 가 없음 → 위험. 알려지지 않은 상태값(Unknown 등)은 읽지 못한 것으로 친다(QA COV-R7)
    - QA COV-R8: 위 'info' 는 Active-Standby 일 때만. HA mode 가 Active-Active 거나 모르면 읽지 못한 Edge 도 트래픽을 나를 수 있으므로 unk.
      mode 는 같은 HA 명령 출력의 'mode' 줄(A/S · A/A)에서 읽는다(추가 명령 없음). LB 는 Active-Standby 게이트웨이에만 있으므로 A/S 로 본다
    out(dict)을 주면 out['skipped'] 에 보지 못한 Edge 이름을 넣는다(세션 검색의 빈 결과 문장)"""
    notes, G = [], {}
    EI = {e.get('ip'): e.get('inst') or '' for e in (getattr(f, 'tree_', None) or {}).get('edges', [])}
    GK = lambda x: (EI.get(x.get('edge'), ''), x.get('kind'), x.get('name') if x.get('kind') == 'lb' else x.get('router') or x.get('sr'))      # 같은 게이트웨이 · LB 묶음
    synced = (getattr(f, 'tree_', None) or {}).get('t'); st = hm(synced) if synced else 'not synced'
    K = lambda x: (x.get('edge') or '', x.get('lb') if x.get('kind') == 'lb' else x.get('sr'))
    one = {}
    for x in objs:
        if all(K(x)): one.setdefault(K(x), x)
    def rd(k):
        x = one[k]
        try: return k, (lb_states(f, k[0], [x]) if x.get('kind') == 'lb' else sr_states(f, k[0], [k[1]]))[k[1]]
        except Exception as e: return k, ('', str(e)[:200] or type(e).__name__, time.time())
    with cf.ThreadPoolExecutor(min(4, len(one) or 1)) as p: memo = dict(p.map(rd, one))     # 같은 SR · LB 는 한 번, 동시에 4개까지
    for x in objs:
        k = K(x)
        if not all(k): continue
        ip = k[0]; live, err, t = memo[k]; en = x.get('edge_name') or next((e.get('name') for e in (getattr(f, 'tree_', None) or {}).get('edges', []) if e.get('ip') == ip), ip)
        if live and not ha_known(live): err, live = 'unrecognised HA state %r' % live, ''
        G.setdefault(GK(x), []).append((x, en, live, err or 'no answer'))
    nm = lambda x: label or x.get('router') or x.get('name')
    def add(sv, m):
        if (sv, m) not in notes: notes.append((sv, m))
    act, sure, skipped = [], True, []
    for L in G.values():      # 게이트웨이 · LB 마다 따로(세션 검색은 여러 게이트웨이의 인터페이스를 한 번에 넘긴다)
        seen = [(en, live) for _, en, live, _ in L]; live_act = [x for x, _, live, _ in L if live == 'Active']; unread = [(x, en, err) for x, en, live, err in L if not live]
        if live_act:
            at = ', '.join(dict.fromkeys(en for _, en, live, _ in L if live == 'Active')); act += live_act
            with _PL: md = {MODES.get(K(x), '') for x, _, live, _ in L if live and x.get('kind') != 'lb'} - {''}
            mode = 'A/S' if L[0][0].get('kind') == 'lb' else 'A/A' if 'A/A' in md else 'A/S' if md == {'A/S'} else ''
            for x, en, err in unread:
                if mode == 'A/S': add('info', M_PICK_INFO % (nm(x), en, err, ha_word(x.get('sr_ha') or x.get('ha')) or '?', st, at))
                else: sure = False; skipped.append(en); add('unk', M_PICK_AA % (nm(x), en, err, 'Active-Active' if mode else 'not known', at))
            continue
        if not unread:
            add('bad', M_NOACT % (nm(L[0][0]) or 'Gateway', ', '.join('%s: %s' % z for z in dict.fromkeys(seen)), hm(time.time()))); continue
        sure = False; got = []
        for x, en, err in unread:
            c = ha_word(x.get('sr_ha') or x.get('ha'))
            if c == 'Active': got.append(x); add('unk', M_PICK_UNK % (nm(x), en, err, st))
            else: skipped.append(en); add('unk', M_PICK_UNREAD % (nm(x), en, err, c or '?', st))
        act += got
        if not got:
            U = list(dict.fromkeys(en for _, en, _ in unread)); E = list(dict.fromkeys(err for _, _, err in unread))
            add('unk', M_PICK_NONE % (nm(unread[0][0]) or 'Gateway', ', '.join(U), '; '.join(E[:3])))
    if out is not None: out['skipped'] = list(dict.fromkeys(skipped))
    return act, notes, sure


def cap_warn(f, x):
    """캡처 시작 때 게이트웨이 인터페이스(lif)의 Standby 경고. 지금 Edge 에 HA 상태를 묻는다(사용자가 캡처를 시작할 때 SR 하나에 명령 하나)"""
    if x.get('kind') != 'lif' or x.get('ha') == 'Distributed' or not x.get('sr') or not x.get('edge'): return ''
    live, err, t = sr_states(f, x['edge'], [x['sr']])[x['sr']]
    if live == 'Active': return ''
    if live: return '%s on this Edge is %s now (read at %s). There may be no traffic' % (x.get('router'), live, hm(t))
    synced = (getattr(f, 'tree_', None) or {}).get('t')
    return '%s: the HA state could not be read now (%s). %s as of the inventory sync (%s); there may be no traffic if it is Standby' % (x.get('router'), err or 'no answer', ha_word(x.get('ha')) or '?', hm(synced) if synced else 'not synced')


# ── COV-01: NSX 알람 서비스 과부하
OVL = ('alarm_service_overloaded', 'heavy_volume_of_alarms')
M_OVL = 'The NSX alarm service is overloaded (%s, read at %s). New alarms are not shown in the alarm list (only syslog and SNMP get them), so alarm-based results cannot be trusted. Check the NSX syslog'
M_OVL_UNK = 'Lynceus could not confirm that the NSX alarm service is not overloaded (%s), so 0 open alarms is not judged as normal'


def overload(f):
    """{'on': True | False | None(읽지 못함), 'rows', 'err', 't'}. 열린(확인만 한 것 포함) alarm_management 알람 중 과부하 두 종류. 15초 캐시"""
    import edgesr
    def go():
        try: L = [a for z in ('OPEN', 'ACKNOWLEDGED') for a in (f.nsx.all('/api/v1/alarms?status=%s&feature_name=alarm_management' % z) or [])]
        except Exception as e: return {'on': None, 'rows': [], 'err': str(e)[:200] or type(e).__name__, 't': time.time()}
        import envmap      # 과부하 판정은 Home 지도와 같은 함수(envmap.overloaded)
        R = [a for a in L if isinstance(a, dict) and envmap.overloaded([{'et': a.get('event_type') or '', 'ev': a.get('event_type_display_name') or ''}])]
        return {'on': bool(R), 'rows': R, 'err': '', 't': time.time()}
    return edgesr.cached(f, 'alarm-overload', 15, go)


def overload_msg(ov):
    """과부하면 (unk, 문장), 확인 못 했으면 (unk, 문장), 정상이면 None"""
    if ov.get('on'): return 'unk', M_OVL % (', '.join(sorted({str(a.get('event_type')) for a in ov['rows']})), hm(ov.get('t')))
    if ov.get('on') is None: return 'unk', M_OVL_UNK % (ov.get('err') or 'not read')
    return None


# ── COV-05: Edge 물리 포트 드롭 — 비율 · 지속
DROP_W, DROP_B, DROP_KEEP = 0.001, 0.01, 900      # 0.1 % 부터 경고, 1 % 이상이 앞 점검(15분 안)에서도 0.1 % 이상이면 위험
_DR, _DRL = {}, threading.Lock()                  # (NSX, Edge ip, 포트) → (시각, 비율): 앞 점검과 비교(장비를 다시 묻지 않는다)
HINT_DP = 'If DPDK cores are at 90% or more, the Edge is short of datapath CPU. Otherwise check the NIC, the uplink and the ESX host where the Edge runs'
M_D_INFO = '%s: %d of %d packets dropped in %.0f s (%.3f%%), a short burst below 0.1%%. Not judged'
M_D_WARN = '%s: %d of %d packets dropped in %.0f s (%.2f%%). Run the check again to see whether it continues'
M_D_BAD = '%s: %d of %d packets dropped in %.0f s (%.2f%%), and %.2f%% at the previous check (%s)'
M_D_UNK = '%s: +%d dropped in %.0f s, but the packet counters were not returned, so the drop rate could not be judged'


def port_drops(c0, c1):
    """devices.sample 누적 카운터 두 번(c0, c1) → {포트: (늘어난 드롭, 늘어난 Rx+Tx 패킷 또는 None)}. 카운터가 줄었으면(재시작) 넣지 않는다"""
    o = {}
    for k, v in (c1 or {}).items():
        m = re.match(r'^r:(.+) Drop pps$', k)
        if not m or k not in (c0 or {}): continue
        n = m.group(1); d = v - c0[k]
        if d < 0: continue
        pk = [c1['r:%s %s pps' % (n, z)] - c0['r:%s %s pps' % (n, z)] for z in ('Rx', 'Tx') if 'r:%s %s pps' % (n, z) in c1 and 'r:%s %s pps' % (n, z) in c0]
        o[n] = (d, sum(pk) if pk and all(p >= 0 for p in pk) else None)
    return o


def judge_drops(add, ports, key, secs=2.0, now=None):
    """add(심각도, 문장, 도움말). 반환: 항목 값. 포트가 하나도 없으면 RuntimeError(Health Check 가 unk 로 남긴다)"""
    if not ports: raise RuntimeError('No port drop counters were returned')
    now = now or time.time(); td = tp = 0
    for n, (d, pk) in sorted(ports.items()):
        td += d; tp += pk or 0; k = key + (n,)
        with _DRL: prev = _DR.get(k)
        if d <= 0:
            with _DRL: _DR[k] = (now, 0.0)
            continue
        if pk is None: add('unk', M_D_UNK % (n, d, secs), HINT_DP); continue
        r = d / max(pk + d, 1) if pk == 0 else d / pk      # 패킷이 0인데 드롭만 늘면 받은 것을 모두 버린 것
        r = min(r, 1.0)
        with _DRL: _DR[k] = (now, r)
        if r < DROP_W: add('info', M_D_INFO % (n, d, pk, secs, 100 * r)); continue
        if r >= DROP_B and prev and now - prev[0] <= DROP_KEEP and prev[1] >= DROP_W:
            add('bad', M_D_BAD % (n, d, pk, secs, 100 * r, 100 * prev[1], hm(prev[0])), HINT_DP)
        else: add('warn', M_D_WARN % (n, d, pk, secs, 100 * r), HINT_DP)
    return '+%d of %d packets in %.0f s (read at %s)' % (td, tp, secs, hm(now))


# ── COV-07: NSX 가 마지막으로 값을 갱신한 시각
STALE = 300
M_STALE = 'NSX last updated these values at %s (%d min ago). NSX statistics collection may have stopped (check the Monitoring Framework and the clock of the Edge), so the value is not judged'


def updated(j):
    """transport-nodes/<id>/status 응답 → 값이 만들어진 시각(epoch 초) 또는 None.
    NSX 4.2.3 실측: node_status.system_status.system_time(Edge 가 사용률을 보고한 시각, ms). 없으면 last_update_timestamp.
    node_status.last_heartbeat_timestamp 는 수십 일 전 값으로 남아 있어(실측) 쓰지 않는다"""
    if not isinstance(j, dict): return None
    ns = j.get('node_status') if isinstance(j.get('node_status'), dict) else {}
    ss = ns.get('system_status') if isinstance(ns.get('system_status'), dict) else {}
    for v in (ss.get('system_time'), ss.get('last_update_timestamp'), ns.get('last_update_timestamp'), j.get('last_update_timestamp')):
        try: v = float(v)
        except (TypeError, ValueError): continue
        if v > 0: return v / 1000 if v > 1e11 else v
    return None


def stale(j, now=None):
    """(갱신 시각 또는 None, 오래됨 여부, 문장)"""
    t = updated(j); now = now or time.time()
    if t is None: return None, False, ''
    old = now - t > STALE
    return t, old, (M_STALE % (hm(t), int((now - t) // 60)) if old else '')


# ── COV-04: 호스트 메모리 = ESXi 메모리 상태(mem.state)
MSTATE = ['high', 'clear', 'soft', 'hard', 'low']
M_MS = 'Host memory state is %s (%s, read at %s)'
M_MS_SW = 'Host swap-in %.0f KB/s (%s, read at %s)'
M_MS_UNK = 'The host memory state could not be read (%s). Free memory alone is not judged: ESX reclaims memory only from the soft state'


def mem_state(f, x, wait=20, now=None):
    """(상태 0~4 또는 None, swap-in KB/s 또는 None, 출처, 읽은 시각, 오류).
    1) 성능 탭이 이미 읽고 있는 esxtop 값(90초 안)  2) vCenter 성능 카운터 mem.state.latest · mem.swapinRate.average(점검을 실행할 때 한 번)"""
    now = now or time.time()
    try:
        import esxperf
        R = esxperf.ring(x.get('id'))
        if R and now - R[-1][0] <= 90 and R[-1][1].get('mstate') is not None:
            p = R[-1][1]; return int(p['mstate']), p.get('swin'), 'esxtop', R[-1][0], ''
    except Exception: pass
    vc = (getattr(f, 'vcs', None) or {}).get(x.get('vc'))
    if not vc or not x.get('mo'): return None, None, '', None, 'not in a connected vCenter, and esxtop is not running for this host'
    try:
        import esxperf
        p = cf.ThreadPoolExecutor(1); z = p.submit(esxperf.qperf, vc, [('HostSystem', x['mo'], ['mem.state.latest', 'mem.swapinRate.average'], [])], 3); p.shutdown(wait=False)
        d = (z.result(timeout=wait) or {}).get(x['mo']) or {}
    except cf.TimeoutError: return None, None, '', None, 'vCenter gave no answer in %d seconds' % wait
    except Exception as e: return None, None, '', None, str(e)[:200] or type(e).__name__
    st = [v for v in d.get(('mem.state.latest', '')) or [] if v is not None and v >= 0]
    sw = [v for v in d.get(('mem.swapinRate.average', '')) or [] if v is not None and v >= 0]
    ts = [t for t in d.get('t') or [] if t]
    if not st: return None, None, '', None, 'vCenter returned no mem.state value for this host'
    return int(st[-1]), (sw[-1] if sw else None), 'vCenter', (ts[-1] if ts else now), ''


def mem_verdict(state, swin):
    """메모리 상태 · swap-in → [(심각도, 원인)]. high · clear = 정상, soft = 경고(ballooning · 압축 시작), hard · low = 위험(swap · 할당 지연)"""
    if state is None: return [('unk', None)]
    o = []
    if state >= 3: o.append(('bad', 'state'))
    elif state == 2: o.append(('warn', 'state'))
    if swin and swin > 0: o.append(('warn', 'swin'))
    return o


def mem_judge(add, f, x, val, **kw):
    """add(심각도, 문장). val = 지금까지의 항목 값(여유 메모리 %). 반환: 상태를 붙인 항목 값"""
    s, sw, src, t, err = mem_state(f, x, **kw)
    for sev, why in mem_verdict(s, sw):
        if why is None: add('unk', M_MS_UNK % err)
        elif why == 'state': add(sev, M_MS % (MSTATE[min(4, s)], src, hm(t)))
        else: add(sev, M_MS_SW % (sw, src, hm(t)))
    return '%s, state %s (%s, read at %s)' % (val, MSTATE[min(4, s)], src, hm(t)) if s is not None else '%s, state not read' % val


# ── M-01: Manager 클러스터 쿼럼
QUORUM = 'Do not restart, power off or upgrade another NSX Manager node while this is not stable. A 3-node cluster keeps quorum only while 2 nodes are up; bring the failed node back first'


# ── M-06: NSX 백업 이력(GET /api/v1/cluster/backups/history, 읽기만 · 점검을 실행할 때 한 번)
# NSX 4.2.3 실측(2026-12-07, 백업 미설정): {'overall_backup_status': 'NOT_AVAILABLE', 'cluster_backup_statuses': [],
#   'node_backup_statuses': [], 'inventory_backup_statuses': []}. 목록 항목은 NSX API 문서의 BackupOperationStatus
#   (backup_id · start_time · end_time(ms) · success · error_code · error_message) — 백업 기록이 없는 환경이라 항목 형식은 실측하지 못했다
BK_OLD = 7 * 86400
M_BK_NONE = 'NSX has no backup record (overall status %s). Configure backups in System > Backup & Restore; without a backup a failed Manager cluster cannot be restored'
M_BK_FAIL = 'The last %s backup failed at %s (%s)'
M_BK_OLD = 'The last successful %s backup was at %s (%d days ago). Check the backup schedule in System > Backup & Restore'
M_BK_UNK = 'The NSX backup history was returned in a form Lynceus does not know, so it is not judged'


def backups(add, j, now=None):
    """add(심각도, 문장). 반환: 항목 값. 형식을 모르면 unk(Critical 로 판정하지 않는다)"""
    now = now or time.time()
    if not isinstance(j, dict) or not any(k in j for k in ('overall_backup_status', 'cluster_backup_statuses')): add('unk', M_BK_UNK); return 'Not judged'
    L = {k: [z for z in (j.get('%s_backup_statuses' % k) or []) if isinstance(z, dict)] for k in ('cluster', 'node', 'inventory')}
    if not any(L.values()): add('warn', M_BK_NONE % (j.get('overall_backup_status') or '?')); return 'No backup record'
    out = []
    for k in ('cluster', 'node', 'inventory'):
        if not L[k]: continue
        t = lambda z: float(z.get('end_time') or z.get('start_time') or 0) / 1000
        last = max(L[k], key=t); ok = [z for z in L[k] if z.get('success') is True]
        if last.get('success') is None or not t(last): add('unk', M_BK_UNK); out.append('%s ?' % k); continue
        if last.get('success') is False: add('warn', M_BK_FAIL % (k, time.strftime('%Y-%m-%d %H:%M', time.localtime(t(last))), last.get('error_message') or last.get('error_code') or 'no reason given'))
        if ok:
            tl = max(t(z) for z in ok)
            if now - tl > BK_OLD: add('warn', M_BK_OLD % (k, time.strftime('%Y-%m-%d %H:%M', time.localtime(tl)), int((now - tl) // 86400)))
            out.append('%s %s' % (k, time.strftime('%m-%d %H:%M', time.localtime(tl))))
        else: out.append('%s none succeeded' % k)
    return 'Last successful: ' + ', '.join(out)
