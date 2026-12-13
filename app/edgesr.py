"""Edge 개체 › Gateways · HA — 이 Edge에 올라온 SR(Tier-0 · Tier-1 · VRF · L2 bridge)과 각 SR의 HA 상태 · 상대 Edge · 전환 이력.

모두 읽기 전용이다. 장비에 쓰는 명령 · API는 없다.
  Edge CLI   get logical-routers | json                                   이 Edge의 SR과 Manager 라우터 ID(mp_router_id)  (명령 1개)
             get logical-router <SR> high-availability history state details   SR마다 상태 이력(이력 요청 때만)
             get edge-cluster history state                               Edge 노드 상태 이력(이력 요청 때만)
             get bridge summary                                           L2 bridge 상태
  NSX API    GET /api/v1/logical-routers, /api/v1/logical-routers/<id>/status (노드별 high_availability_status)
             GET /api/v1/edge-clusters, /policy/api/v1/search/query (Gateway · NAT · LB · VPN · DNS forwarder · bridge 프로필)
             GET /api/v1/alarms?feature_name=high_availability (tier0/tier1_gateway_failover 알람)
Lynceus가 HA 상태를 읽을 때마다 노드별 상태가 바뀌었으면 haobs 표에 남긴다(보관 기간 = 감사 로그 보관 기간, 관리자만 삭제, 감사 기록).
4.2.3 실측: 'get high-availability status' · 'get high-availability history' · 'get logical-router <id> ha-history' 는 없는 명령이다."""
import neterr      # 원문 예외 대신 고정 이유 · 같은 원인 묶기(QA VIS-03)
import concurrent.futures as cf
import contextlib
import copy
import datetime
import json
import re
import threading
import time

UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
UUIDS = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
_C, _CL = {}, threading.Lock()
TTL_CONF, TTL_STATE, TTL_HIST = 60, 8, 20
HIST_MAX = 40          # 이력은 SR마다 명령 하나(이 Edge + 상대 Edge). 많으면 Gateway를 골라 읽는다
STATE_MAX = 400


def _key(f): return (getattr(f, 'px', ''), getattr(getattr(f, 'nsx', None), 'b', ''))


_KL = {}      # QA COV-R5: 키마다 잠금 — 같은 값을 여러 스레드가 동시에 읽으러 가지 않게(먼저 간 쪽 결과를 같이 쓴다)


ERR_TTL = 15      # QA PERF4-N10: 읽기 실패도 이만큼(초, ttl보다 길지 않게) 보관한다 — 예전에는 실패를 보관하지 않아 기다리던 화면이 차례로 같은 장애에 다시 보냈다


def _again(e):
    """보관한 실패를 다시 알린다(같은 종류 · 같은 문장, 새 예외 — 스레드마다 traceback이 쌓이지 않게)"""
    try: x = copy.copy(e); x.__traceback__ = None; return x
    except Exception: return e


def cached(f, k, ttl, fn):
    kk = _key(f) + (k,); et = min(ttl, ERR_TTL)
    with _CL: v = _C.get(kk); lk = _KL.setdefault(kk, threading.Lock())
    if v and time.time() - v[0] < (et if len(v) > 2 else ttl):
        if len(v) > 2: raise _again(v[2])
        return v[1]
    with lk:
        with _CL: v = _C.get(kk)
        if v and time.time() - v[0] < (et if len(v) > 2 else ttl):
            if len(v) > 2: raise _again(v[2])
            return v[1]
        try: r = fn()
        except Exception as e:
            if not str(e).startswith(('Device busy', 'Checking whether ')):      # 이 어플라이언스의 호출 자리가 잠깐 찼을 뿐(장비 실패 아님): 보관하지 않는다
                with _CL: _C[kk] = (time.time(), None, _again(e))
            raise
        with _CL: _C[kk] = (time.time(), r)
        return r


def clear_cache():
    with _CL: _C.clear()


def read_t(f, lr):
    """QAFIX-N2 S9: Manager 상태를 실제로 읽은 시각(8초 캐시에 넣은 시각 — 캐시에서 준 값도 읽은 그때 시각). 캐시에 없으면 지금"""
    with _CL: v = _C.get(_key(f) + ('st:' + lr,))
    return v[0] if v else time.time()


def js(t):
    i = min([x for x in (t.find('['), t.find('{')) if x >= 0] or [-1])
    if i < 0: raise RuntimeError('Not JSON output: ' + t.strip()[:160])
    r = json.JSONDecoder().raw_decode(t[i:])[0]
    return r[k] if isinstance(r, dict) and len(r) == 1 and UUID.match(k := next(iter(r))) else r


def st_norm(s):
    """NSX 상태 값 → 화면 값: ACTIVE → Active, STANDBY → Standby, DOWN → Down, SYNC → Sync …"""
    s = str(s or '').strip()
    if not s: return 'Unknown'
    return {'A/S': 'Active-Standby', 'A/A': 'Active-Active'}.get(s, s.replace('_', ' ').capitalize())


def ha_mode(v): return {'ACTIVE_STANDBY': 'Active-Standby', 'ACTIVE_ACTIVE': 'Active-Active'}.get(str(v or ''), st_norm(v) if v else '')
def fo_mode(v): return {'PREEMPTIVE': 'Preemptive', 'NON_PREEMPTIVE': 'Non-preemptive'}.get(str(v or ''), st_norm(v) if v else '')


def short(e, n=160):
    """오류 문장을 n자 안에서 괄호 · 따옴표가 닫힌 자리(공백)에서 자른다(N6: 160자에서 잘려 괄호가 깨지지 않게)"""
    t = re.sub(r'\s+', ' ', str(e)).strip()
    if len(t) <= n: return t
    d, q, cut = 0, '', -1
    for i, ch in enumerate(t[:n]):
        if q:
            if ch == q: q = ''
            continue
        if ch in '\'"' and (i == 0 or not t[i - 1].isalnum()) and t.find(ch, i + 1) > 0: q = ch      # CD2-N9: 닫히지 않는 따옴표(짝 없음)는 따옴표로 보지 않는다
        elif ch in '([{': d += 1
        elif ch in ')]}': d = max(0, d - 1)
        elif ch == ' ' and d == 0: cut = i
    if cut < 20: cut = (t.find('(') if 0 < t.find('(') < n else n)
    return t[:cut].rstrip(' :,;') + ' …'


# ── 구성(60초 캐시)
# Gateways · HA 화면 한 번의 전체 기한(QA GW-01). NSX 가 패킷을 버리면 호출마다 로그인 25초가 쌓여 수 분 동안 Loading 이었다.
# 기한을 넘기거나 NSX 첫 호출이 로그인 · 연결 오류로 실패하면 남은 NSX 호출을 하지 않고, 읽은 것까지 + 읽지 못한 부분(unk · 이유 · 할 일)을 돌려준다.
# 화면(app.js VCAP)은 이보다 조금 긴 상한으로 안전망을 둔다. 새 호출 · 재시도는 더하지 않는다.
GW_DEADLINE = 45
NSX_ACT = 'Select Refresh, or check that NSX Manager is reachable from the appliance (Administration › Integrations)'
EDGE_ACT = 'Check the Edge login and SSH reachability (Administration › Integrations), then select Refresh'


def fatal(e):
    """이 NSX 오류 뒤에 같은 Manager 로 호출을 더 보내도 소용없는가: 연결 · 시간 초과 · 인증 · 요청 한도 · 바쁨. HTTP 응답(404 · 500 등)은 그 경로만의 문제"""
    s = str(e)
    return not re.match(r'NSX API (?!401 |403 )\d{3} ', s) or 'incorrect username or password' in s


class Ctl:
    """한 화면 읽기의 기한과 NSX 중단 이유. halted() 가 참이면 NSX 호출을 보내지 않는다"""
    def __init__(self, sec=GW_DEADLINE): self.end = time.time() + sec; self.sec = sec; self.nsx = ''; self.lk = threading.Lock()
    def left(self): return self.end - time.time()
    def late(self): return self.left() <= 0
    def stop_nsx(self, why):
        with self.lk: self.nsx = self.nsx or why
    def halted(self): return bool(self.nsx) or self.late()
    def why(self): return self.nsx or 'No answer within %d s' % self.sec

    @contextlib.contextmanager
    def bind(self):
        """이 스레드의 NSX 요청이 기한 뒤까지 요청 한도(429 · 503) 멈춤을 기다리지 않게(QA UX7-N7, devices.DEADLINE)"""
        import devices
        o = getattr(devices.DEADLINE, 't', 0), getattr(devices.DEADLINE, 'sec', 0); devices.DEADLINE.t, devices.DEADLINE.sec = self.end, self.sec
        try: yield
        finally: devices.DEADLINE.t, devices.DEADLINE.sec = o


def bounded(fn, sec, *a, **k):
    """fn(*a) 를 기한(sec 초) 안에(QA UX7-N3: Failover 분석 · Edge 클러스터 구성도 · 구조도 · HA 이력 · Active 안내가 NSX 무응답 때 275~300초 기다리던 것).
    그 스레드의 NSX 요청은 기한이 지나면 보내지 않고(devices.DEADLINE), 남은 시간보다 오래 기다리지 않는다. (결과, '') 또는 (None, 'No answer within N s')"""
    ctl = Ctl(sec)
    def run():
        with ctl.bind(): return fn(*a, **k)
    ex = cf.ThreadPoolExecutor(1); fu = ex.submit(run); ex.shutdown(wait=False)
    try: return fu.result(timeout=sec + 2), ''
    except cf.TimeoutError: return None, 'No answer within %d s' % sec


def _all(f, p, errs, ctl=None):
    if ctl and ctl.halted(): errs.append('%s: %s' % (p.split('?')[0], 'not read: ' + ctl.why())); return []
    try: return f.nsx.all(p)
    except Exception as e:
        errs.append('%s: %s' % (p.split('?')[0], neterr.short(e)))
        if ctl and fatal(e): ctl.stop_nsx(neterr.short(e))
        return []


def _search(f, rt, errs, ctl=None): return _all(f, '/policy/api/v1/search/query?query=resource_type:%s' % rt, errs, ctl)


def gwpath(p):
    m = re.match(r'^(.*?/tier-[01]s/[^/]+)', str(p or '')); return m.group(1) if m else ''


def config(f, ctl=None):
    """Gateway(Policy) · Manager 라우터 · Edge 클러스터 · 서비스. 한 번 읽어 60초 둔다.
    ctl(Ctl) 을 주면 NSX 첫 로그인 · 연결 오류나 기한에서 남은 호출을 하지 않고, 그렇게 끊긴 결과('cut')는 캐시하지 않는다(QA GW-01)"""
    kk = _key(f) + ('conf',)
    fresh = lambda v: v and time.time() - v[0] < (TTL_STATE if v[1].get('err') else TTL_CONF)      # QA UX7-N4: 오류가 섞인 구성은 8초만(60초 동안 같은 실패를 '정상 구성'으로 다시 쓰지 않게)
    with _CL: v = _C.get(kk); lk = _KL.setdefault(kk, threading.Lock())
    if fresh(v): return v[1]
    _a = (lambda p, e: _all(f, p, e, ctl)); _s = (lambda rt, e: _search(f, rt, e, ctl))
    def go():
        e = []; gws = {}
        lrs = {x['id']: x for x in _a('/api/v1/logical-routers', e) if x.get('id')}
        ecs = _a('/api/v1/edge-clusters', e)
        for rt in ('Tier0', 'Tier1'):
            for x in _s(rt, e):
                u = x.get('unique_id') or x.get('realization_id')
                if not u: continue
                if rt == 'Tier0': ty = 'VRF' if (x.get('vrf_config') or {}).get('tier0_path') else 'Tier-0'
                else: ty = 'Tier-1' if x.get('tier0_path') else 'Tier-1 standalone'
                gws[u] = {'name': x.get('display_name') or x.get('id'), 'path': x.get('path', ''), 'type': ty, 'ha_mode': x.get('ha_mode'), 'failover_mode': x.get('failover_mode'),
                          'svc': [], 'gfw': not x.get('disable_firewall'), 'dhcp': bool(x.get('dhcp_config_paths')), 'adv': x.get('route_advertisement_types') if 'route_advertisement_types' in x else None, 'parent': (x.get('vrf_config') or {}).get('tier0_path') or x.get('tier0_path') or ''}
        bypath = {g['path']: g for g in gws.values() if g['path']}
        nat, lbgw = {}, {}
        for x in _s('PolicyNatRule', e):
            if x.get('enabled') is False: continue
            k = gwpath(x.get('path')); a = str(x.get('action') or 'NAT'); nat.setdefault(k, {}); nat[k][a] = nat[k].get(a, 0) + 1
        for k, d in nat.items():
            if k in bypath: bypath[k]['svc'].append('NAT (%s)' % ', '.join('%s %d' % z for z in sorted(d.items())))
        uof = {id(v): u for u, v in gws.items()}      # 게이트웨이 → unique_id(LB 서비스마다 게이트웨이 전체를 훑지 않게)
        for x in _s('LBService', e):
            g = bypath.get(x.get('connectivity_path') or '')
            if g: g['svc'].append('Load balancer %s%s' % (x.get('display_name') or '', '' if x.get('enabled', True) else ' (disabled)')); g['lb'] = True; lbgw[x.get('unique_id') or x.get('realization_id') or ''] = uof.get(id(g), '')
        for rt, t in (('IPSecVpnService', 'IPsec VPN'), ('L2VPNService', 'L2 VPN'), ('PolicyDnsForwarder', 'DNS forwarder')):
            for x in _s(rt, e):
                g = bypath.get(gwpath(x.get('path')))
                if g and t not in g['svc']: g['svc'].append(t + ('' if x.get('enabled', True) else ' (disabled)'))
        for g in gws.values():
            if g['dhcp']: g['svc'].append('DHCP')
            if g['gfw']: g['svc'].insert(0, 'Gateway Firewall')
            if g['type'] == 'Tier-1 standalone' and g.get('lb'): g['type'] = 'Tier-1 standalone (one-arm LB)'
        br = _s('L2BridgeEndpointProfile', e)
        segs = {}
        for x in _a('/policy/api/v1/search/query?query=resource_type:Segment%20AND%20bridge_profiles:*', e):
            for b in x.get('bridge_profiles') or []: segs.setdefault(b.get('bridge_profile_path'), []).append('%s (VLAN %s)' % (x.get('display_name'), ','.join(map(str, b.get('vlan_ids') or []))))
        return {'cut': bool(e), 'halted': bool(ctl and ctl.halted()), 't': time.time(), 'gws': gws, 'lbgw': lbgw, 'lrs': lrs, 'ecs': ecs, 'bridges': br, 'bsegs': segs, 'err': e}
    if not lk.acquire(timeout=max(0.1, ctl.left()) if ctl else -1): return _noconf(ctl)      # COV-R5: 다른 읽기가 같은 구성을 읽는 중이면 그 결과를 기다리되 기한까지만
    try:
        with _CL: v = _C.get(kk)
        if fresh(v): return v[1]
        r = go()
        if not r['halted']:      # 기한 · NSX 중단으로 끊은 결과는 두지 않는다(다음 읽기가 다시 묻는다). 장비가 준 오류는 8초 둔다
            with _CL: _C[kk] = (time.time(), r)
        return r
    finally: lk.release()


_EBN = {}      # id(idx) → (판 표식, 결과): 인벤토리 판이 같으면 다시 훑지 않는다(구조도 · 배치도가 게이트웨이마다 부르던 것 — 개체 10만에서 한 번 수십 ms)


def edges_by_node(f):
    """노드 UUID → {'name', 'id', 'ip'} (인벤토리 트리). 새 사전을 돌려준다(부른 쪽이 고쳐도 보관본은 그대로)"""
    I = getattr(f, 'idx', None) or {}; T = getattr(f, 'tree_', None)
    k = (len(I), T.get('t') if isinstance(T, dict) else None, id(T)); h = _EBN.get(id(I))
    if h and h[0] == k: return {a: dict(b) for a, b in h[1].items()}
    o = {}
    for x in list(I.values()):
        if x.get('kind') == 'edge' and x.get('node'): o[x['node']] = {'name': x.get('name'), 'id': x.get('id'), 'ip': x.get('ip')}
    if len(_EBN) > 16: _EBN.clear()
    _EBN[id(I)] = (k, o)      # 인벤토리 자체는 붙잡지 않는다(옛 판이 메모리에 남지 않게). 판 표식에 트리 시각이 있어 id 가 다시 쓰여도 섞이지 않는다
    return {a: dict(b) for a, b in o.items()}


def cur_ctl():
    """이 스레드에 걸린 화면 기한(devices.DEADLINE, bounded 가 건다)과 같은 기한의 Ctl — 묶음 읽기(statuses)의 작업 스레드에도 기한을 걸 때. 기한이 없으면 None"""
    try: import devices
    except Exception: return None
    t = getattr(devices.DEADLINE, 't', 0)
    if not t: return None
    c = Ctl(getattr(devices.DEADLINE, 'sec', 0) or GW_DEADLINE); c.end = t; return c


def statuses_all(f, lrs, ctl=None):
    """statuses 를 STATE_MAX 씩 나눠 모두(구조도: Tier-0 아래 Tier-1 전부의 Active Edge). 기한이 지나면 남은 것은 {'unread': 이유}"""
    L = list(dict.fromkeys(lrs)); o = {}
    for i in range(0, len(L), STATE_MAX): o.update(statuses(f, L[i:i + STATE_MAX], ctl))
    return o


def membership(c, node):
    """이 Edge가 속한 Edge 클러스터 (클러스터, 멤버 번호, {노드: 표시 이름})"""
    for ec in c['ecs']:
        for m in ec.get('members') or []:
            if m.get('transport_node_id') == node: return ec, m.get('member_index'), {z.get('transport_node_id'): z.get('display_name') for z in ec.get('members') or []}
    return None, None, {}


def edge_srs(f, x, timeout=120):
    """이 Edge의 SR 목록(Edge CLI 명령 하나). [{'sr','name','lr','type','bits'}]. 못 읽으면 (None, 이유)"""
    try: L = js(f.cli(x['ip'], 'get logical-routers | json', timeout=timeout))
    except Exception as e: return None, neterr.short(e, 200)
    L = L if isinstance(L, list) else [L]; o = []
    if not any(isinstance(r, dict) and 'type' in r for r in L):      # 빈 출력 · 형식이 바뀐 출력: SR 0개가 아니라 읽지 못함(QA N-3)
        return None, 'get logical-routers could not be read (%s)' % ('empty output' if not L else 'no router type in the output')
    for r in L:
        if not isinstance(r, dict): continue
        t = str(r.get('type', ''))
        if not t.startswith('SERVICE_ROUTER'): continue
        o.append({'sr': r.get('uuid'), 'name': r.get('name') or '', 'lr': r.get('mp_router_id') if UUID.match(str(r.get('mp_router_id') or '')) and not str(r.get('mp_router_id')).startswith('00000000') else '',
                  'rtype': 'T0' if 'TIER0' in t else 'T1', 'edge_ha': 'Active' if str(r.get('ha_resource_bits', '0')).strip('0') else 'Standby'})
    return o, ''


def statuses(f, lrs, ctl=None):
    """Manager 라우터 상태(노드별 high_availability_status). 8개씩 동시에, 8초 캐시.
    ctl 이 멈췄으면(NSX 로그인 · 연결 실패, 기한) 보내지 않고 {'unread': 이유}(QA GW-01)"""
    def one(u):
        if ctl and ctl.halted(): return u, {'unread': ctl.why()}
        if ctl:
            with ctl.bind(): return one_(u)
        return one_(u)
    def one_(u):
        def go():
            try: return f.nsx.get('/api/v1/logical-routers/%s/status' % u)
            except Exception as e:
                if ctl and fatal(e): ctl.stop_nsx(neterr.short(e))
                return {'error': neterr.short(e, 200)}
        return u, cached(f, 'st:' + u, TTL_STATE, go)
    with cf.ThreadPoolExecutor(8) as p: return dict(p.map(one, list(lrs)[:STATE_MAX]))


# ── Lynceus 관측 기록(DB)
_DBL = threading.Lock()
_DBOK = set()


def db(store):
    if store is None: return None
    with _DBL:
        if id(store) not in _DBOK:
            store.q('create table if not exists haobs(id integer primary key autoincrement, t real, lr text, gw text, node text, edge text, prev text, state text, src text)')
            store.q('create table if not exists halast(lr text, node text, state text, t real, primary key(lr, node))')
            store.q('create index if not exists haobs_t on haobs(t)'); store.q('create index if not exists haobs_lr on haobs(lr, t)')
            _DBOK.add(id(store))
    return store


def observe(store, obs, now=None):
    """obs: [(lr, gw, node, edge, state)]. 앞에 본 상태와 다르면 haobs에 한 줄. 처음 본 것은 halast에만(전환이 아니다). 남긴 줄 수"""
    s = db(store)
    if not s or not obs: return 0
    now = now or time.time(); n = 0
    with _DBL:
        last = {(r['lr'], r['node']): r['state'] for r in s.q('select lr,node,state from halast where lr in (%s)' % ','.join('?' * len({o[0] for o in obs})), *sorted({o[0] for o in obs}))}
        for lr, gw, node, edge, st in obs:
            p = last.get((lr, node))
            if p == st: continue
            if p is not None: s.q('insert into haobs(t,lr,gw,node,edge,prev,state,src) values(?,?,?,?,?,?,?,?)', now, lr, gw, node, edge, p, st, 'Lynceus observed'); n += 1
            s.q('insert or replace into halast(lr,node,state,t) values(?,?,?,?)', lr, node, st, now); last[(lr, node)] = st
    return n


def observed(store, lrs=None, since=0):
    s = db(store)
    if not s: return []
    if lrs is not None:
        lrs = sorted(set(lrs))
        if not lrs: return []
        return s.q('select * from haobs where t>=? and lr in (%s) order by t desc limit 5000' % ','.join('?' * len(lrs)), since, *lrs)
    return s.q('select * from haobs where t>=? order by t desc limit 5000', since)


def delete_observed(store, ids=None, all_=False):
    s = db(store)
    if all_: n = (s.q('select count(*) n from haobs') or [{'n': 0}])[0]['n']; s.q('delete from haobs'); return n
    L = sorted({int(i) for i in ids or [] if str(i).lstrip('-').isdigit()})[:5000]; n = 0
    for k in range(0, len(L), 500):
        part = L[k:k + 500]; q = ','.join('?' * len(part))
        n += (s.q('select count(*) n from haobs where id in (%s)' % q, *part) or [{'n': 0}])[0]['n']; s.q('delete from haobs where id in (%s)' % q, *part)
    return n


def squash(errs):
    """같은 오류가 경로마다 한 줄씩 반복되지 않게: '경로: 오류' 줄을 오류 문장으로 묶어 한 줄로(SCN-05)"""
    by, order = {}, []
    for z in errs:
        pth, sep, msg = str(z).partition(': ')
        if not sep: pth, msg = '', str(z)
        if msg not in by: by[msg] = []; order.append(msg)
        if pth: by[msg].append(pth)
    out = []
    for msg in order:
        P = by[msg]; u = list(dict.fromkeys(P))
        if not P: out.append(msg); continue
        lab = ', '.join('%s ×%d' % (q, P.count(q)) if P.count(q) > 1 else q for q in u)
        out.append('%s: %s' % (lab, msg) if len(P) == 1 else 'Same error on these NSX Manager reads (%s): %s' % (lab, msg))      # CD2-N5: 새 문장(번역 틀은 경로 · 오류를 원문 그대로 둔다)
    return out


# ── 이 Edge의 Gateway · HA
def gateways(f, x, sec=None):
    """Edge 개체 탭 'Gateways · HA'. 행 = 이 Edge에 있는 SR 하나.
    전체 기한 GW_DEADLINE 초(QA GW-01): 기한 안에 끝나지 않으면 그때까지 읽은 것(구성 · Edge SR 목록)으로 답하고 나머지는 unk(이유 · 할 일).
    Edge CLI 는 NSX 구성과 같이 시작한다(QA UX7-N2): NSX 가 느려도 Edge 행은 나오고, 기한 이유는 실제로 늦은 쪽에만 붙는다.
    기한 뒤에도 돌던 읽기는 NSX 호출을 더 보내지 않고 끝난다(ctl.halted)."""
    ctl = Ctl(sec or GW_DEADLINE); part = {}
    ex = cf.ThreadPoolExecutor(1); fu = ex.submit(_gateways, f, x, ctl, part); ex.shutdown(wait=False)
    try: return fu.result(timeout=max(1, ctl.left() + 2))
    except cf.TimeoutError:
        late = 'No answer within %d s' % ctl.sec
        if 'c' not in part: ctl.stop_nsx(late)      # NSX 구성을 기한 안에 읽지 못함 → 남은 NSX 호출을 보내지 않는다
        srs, why = (part['srs'], part['why']) if 'srs' in part else (None, 'not read: ' + late)      # Edge 가 늦었으면 Edge 의 이유만(NSX 이유를 Edge 에 붙이지 않는다)
        c = part.get('c') or _noconf(ctl)
        cand = part.get('cand') or ([s['lr'] for s in srs if s['lr']] if srs is not None else [])
        return _build(f, x, ctl, c, srs, why, part.get('st') or {}, [], cand=cand, late=True)


def _noconf(ctl):
    return {'cut': True, 'halted': True, 't': time.time(), 'gws': {}, 'lbgw': {}, 'lrs': {}, 'ecs': [], 'bridges': [], 'bsegs': {}, 'err': ['NSX Manager: not read: ' + ctl.why()]}


def _edge_read(f, x, ctl, part):
    """이 Edge의 SR 목록(Edge CLI). NSX 구성 읽기와 따로 돈다. NSX Manager 경유 CLI 는 같은 Manager 로 가므로 NSX 가 이미 멈췄으면 보내지 않는다"""
    if ctl.nsx and (getattr(f, 'via', None) or {}).get(x['ip']): r = (None, 'not read: the Edge CLI goes through NSX Manager (%s)' % ctl.nsx)
    else: r = edge_srs(f, x, timeout=max(5, min(120, int(ctl.left()))))
    part['srs'], part['why'] = r
    return r


def _gateways(f, x, ctl, part):
    with ctl.bind(): return _gateways_(f, x, ctl, part)


def _gateways_(f, x, ctl, part):
    node = x['node']
    via = bool((getattr(f, 'via', None) or {}).get(x['ip']))      # NSX Manager 경유 CLI 는 같은 Manager 로 가므로 구성 뒤에, NSX 가 멈췄으면 보내지 않는다
    ef = None
    if not via: ex = cf.ThreadPoolExecutor(1); ef = ex.submit(_edge_read, f, x, ctl, part); ex.shutdown(wait=False)
    c = part['c'] = config(f, ctl)
    ec, midx, mnames = membership(c, node)
    if ef is None: srs, why = (None, 'not read: ' + ctl.why()) if ctl.late() else _edge_read(f, x, ctl, part)
    else:
        try: srs, why = ef.result(timeout=max(0.1, ctl.left()))
        except cf.TimeoutError: srs, why = None, 'not read: No answer within %d s' % ctl.sec
    cand = part['cand'] = [u for u, l in c['lrs'].items() if ec and l.get('edge_cluster_id') == ec.get('id')] if srs is None else [s['lr'] for s in srs if s['lr']]
    st = part['st'] = statuses(f, cand, ctl)
    en = edges_by_node(f); nm = lambda n: (en.get(n) or {}).get('name') or mnames.get(n) or n[:8]
    return _build(f, x, ctl, c, srs, why, st, bridges(f, x, c, ec, midx, nm) if not ctl.late() else [], cand=cand)


def st_unread(z, ctl=None, c=None):
    """라우터 상태 하나를 읽지 못한 이유(읽었으면 ''). 오류(HTTP 500 · 429 · 시간 초과), 기한 · NSX 중단으로 보내지 않음, 한도(STATE_MAX)를 넘어 묻지 않음(QA UX7-N1 · CD2-N1)"""
    if z.get('unread'): return z['unread']
    if z.get('error'): return z['error']
    if z: return ''
    if ctl and (ctl.halted() or (c or {}).get('halted')): return ctl.why()
    return 'More than %d routers in this Edge cluster' % STATE_MAX


def _build(f, x, ctl, c, srs, why, st, brs, cand=None, late=False):
    """읽은 것 → 화면 응답. 읽지 못한 부분은 unk: [{'part', 'why', 'act'}] 와 행의 'unk'(NSX Manager 상태를 읽지 못함)"""
    node = x['node']; en = edges_by_node(f); notes = squash(c['err']); stbad, stmore = [], 0; cand = cand or []
    ec, midx, mnames = membership(c, node)
    nm = lambda n: (en.get(n) or {}).get('name') or mnames.get(n) or n[:8]
    src = 'Edge CLI and NSX Manager'; unk = []; srs_read = srs is not None
    if c.get('cut') or ctl.nsx: unk.append({'part': 'NSX Manager', 'why': ctl.nsx or (ctl.why() if ctl.late() or c.get('halted') else (squash(c['err']) or ['no answer'])[0]), 'act': NSX_ACT})      # 이유는 실제로 실패한 것(UX7-N2 · N4)
    if srs is None:
        notes.append('The Edge could not be read (%s). Showing what NSX Manager reports.' % why); src = 'NSX Manager'
        if str(why).startswith('not read: '): unk.append({'part': 'Edge CLI', 'why': why[len('not read: '):], 'act': 'Select Refresh'})
        else: unk.append({'part': 'Edge CLI', 'why': why or 'no answer', 'act': EDGE_ACT})      # Edge 가 실제로 답하지 않음: 이유는 Edge 쪽 오류 그대로(UX7-N2)
        srs = []
        stbad = [u for u in cand[:STATE_MAX] if st_unread(st.get(u) or {}, ctl, c)]      # VIS-02(N1): 라우터별 상태를 못 읽으면 이 Edge의 SR 수를 모른다
        stmore = max(0, len(cand) - STATE_MAX)
        for u in cand:
            for p in (st.get(u) or {}).get('per_node_status') or []:
                if p.get('transport_node_id') == node: srs.append({'sr': p.get('service_router_id'), 'name': 'SR-' + (c['lrs'][u].get('display_name') or ''), 'lr': u, 'rtype': 'T0' if 'TIER0' in str(c['lrs'][u].get('router_type')) else 'T1', 'edge_ha': ''})
    kids = {y.get('sr'): y.get('id') for y in x.get('children') or [] if y.get('kind') == 'sr'}
    rows, obs = [], []
    for s in srs:
        lr = c['lrs'].get(s['lr']) or {}; g = c['gws'].get(s['lr']) or {}; z = st.get(s['lr']) or {}
        per = z.get('per_node_status') or []; me = next((p for p in per if p.get('transport_node_id') == node), None)
        state = st_norm(me.get('high_availability_status')) if me else (s['edge_ha'] or 'Unknown')
        peers = [{'edge': nm(p.get('transport_node_id')), 'node': p.get('transport_node_id'), 'id': (en.get(p.get('transport_node_id')) or {}).get('id'), 'state': st_norm(p.get('high_availability_status')), 'sr': p.get('service_router_id')} for p in per if p.get('transport_node_id') != node]
        act = sorted([nm(p.get('transport_node_id')) for p in per if str(p.get('high_availability_status')).upper() == 'ACTIVE'])
        hm = ha_mode(lr.get('high_availability_mode') or g.get('ha_mode')); fm = fo_mode(lr.get('failover_mode') or g.get('failover_mode')) if hm != 'Active-Active' else ''
        pref = lr.get('preferred_edge_cluster_member_index')
        prefn = next((n for n, i in ((m.get('transport_node_id'), m.get('member_index')) for m in (ec or {}).get('members') or []) if i == pref), None) if pref is not None else None
        ty = g.get('type') or ({'TIER0': 'Tier-0', 'TIER1': 'Tier-1', 'VRF': 'VRF'}.get(str(lr.get('router_type')), 'Tier-0' if s['rtype'] == 'T0' else 'Tier-1'))
        name = g.get('name') or lr.get('display_name') or re.sub(r'^SR-', '', s['name'])
        r = {'kind': 'sr', 'gw': name, 'type': ty, 'path': g.get('path', ''), 'lr': s['lr'], 'sr': s['sr'], 'obj': kids.get(s['sr']), 'svc': g.get('svc') or [], 'ha_mode': hm, 'failover': fm,
             'pref': nm(prefn) if prefn else '', 'state': state, 'edge_state': s['edge_ha'], 'peers': peers, 'active': act, 'updated': (z.get('last_update_timestamp') or 0) / 1000 or None,
             'err': z.get('error', ''), 'parent': (c['gws'].get(next((u for u, v in c['gws'].items() if v['path'] == g.get('parent')), '')) or {}).get('name', '') if g.get('parent') else ''}
        zu = st_unread(z, ctl, c) if not per else ''
        if zu: r['unk'] = 'NSX Manager state not read: ' + zu; r['err'] = ''      # 상대 · Active Edge 를 '없음' 이 아니라 알 수 없음으로(QA GW-01 · UX7-N1). 원문 오류는 unk 한 곳에만
        if me and s['edge_ha'] and state in ('Active', 'Standby') and s['edge_ha'] != state: r['mismatch'] = 'The Edge reports %s, NSX Manager reports %s (Manager updates about once a minute)' % (s['edge_ha'], state)
        rows.append(r)
        for p in per: obs.append((s['lr'], name, p.get('transport_node_id'), nm(p.get('transport_node_id')), st_norm(p.get('high_availability_status'))))
    rows += brs
    try: observe(getattr(f, 'store', None), obs)
    except Exception as e: notes.append('Observed state was not saved: %s' % neterr.short(e, 120))
    since = {}
    try:
        for o in observed(getattr(f, 'store', None), [r['lr'] for r in rows if r.get('lr')]):
            if o['node'] == node: since.setdefault(o['lr'], o['t'])
    except Exception: pass
    for r in rows:
        if r.get('lr') in since: r['since'] = since[r['lr']]; r['since_src'] = 'Lynceus observed'
    order = {'Tier-0': 0, 'VRF': 1}
    rows.sort(key=lambda r: (r['kind'] != 'sr', order.get(r['type'], 2), r['gw'].lower()))
    unread = uwhy = ''; nun = len(stbad) + stmore      # CD2-N1: 상태를 읽지 못한 라우터 = 오류(stbad) + 한도(STATE_MAX)를 넘어 읽지 않은 것(stmore)
    stu = [r for r in rows if r.get('unk')]      # UX7-N1: Edge 에서 읽은 게이트웨이 중 NSX Manager 상태(상대 · Active Edge)를 읽지 못한 것
    if src == 'NSX Manager' and stbad:      # CD-N1: 라우터 목록은 읽었는데 라우터별 상태를 못 읽음 → 이 Edge의 SR 수를 모른다(일부라도)
        why1 = st_unread(st.get(stbad[0]) or {}, ctl, c) or 'no answer'
        uwhy = 'Router states not read from NSX Manager: %d (of %d routers in this Edge cluster). Reason: %s.' % (nun, len(cand), why1)
        unread = uwhy[:-1] + '. The gateways on this Edge are unknown; the counts are not zero, they could not be read. Check the NSX Manager connection and the role of the NSX account, then refresh.'
        if stmore: notes.append('Router states were read for the first %d routers of this Edge cluster; %d were not read, so gateways on this Edge may be missing.' % (STATE_MAX, stmore))
    elif src == 'NSX Manager' and stmore:      # CD2-N1: 한도를 넘은 라우터에 이 Edge의 SR이 있을 수 있다 → 0/0/0 이 아니라 알 수 없음
        uwhy = 'Router states not read: %d (of %d routers in this Edge cluster). Lynceus reads up to %d router states per refresh and the Edge did not answer.' % (stmore, len(cand), STATE_MAX)
        unread = uwhy[:-1] + ', so the gateways on this Edge are unknown; the counts are not zero, they could not be read. Check the Edge connection (Edge CLI login), then refresh.'
    elif stu:      # UX7-N1: 상태 API 오류(500 · 429 · 시간 초과)를 '상대 없음 · Active 없음'으로 보이지 않는다. KPI 는 알 수 없음
        nun = len(stu); why1 = stu[0]['unk'][len('NSX Manager state not read: '):]
        uwhy = 'Router states not read from NSX Manager: %d (of %d gateways on this Edge). Reason: %s.' % (nun, sum(r['kind'] == 'sr' for r in rows), why1)
        unread = uwhy[:-1] + '. The peer Edge and the Active Edge of these gateways are unknown. Check the NSX Manager connection and the role of the NSX account, then refresh.'
        if not any(u['part'] == 'NSX Manager' for u in unk): unk.append({'part': 'NSX Manager', 'why': why1, 'act': NSX_ACT})
    else: unread = uwhy = unread_reason(srs_read, why, c, rows)      # QA VIS-02(int cov-fix): Edge도 NSX Manager도 게이트웨이를 주지 않음
    if unread and not unk: unk.append({'part': 'Gateways', 'why': uwhy or unread, 'act': NSX_ACT})
    return {'edgesr': 1, 'id': x.get('id'), 'edge': x.get('name'), 'node': node, 'cluster': (ec or {}).get('display_name') or x.get('cluster') or '', 'src': src if rows else '', 'rows': rows, 'notes': neterr.group(notes), 't': time.time(),
            'unread': unread, 'unread_why': uwhy, 'st_unread': nun if unread else 0, 'unk': unk, 'partial': bool(unk),
            'n_active': None if unread else sum(r['state'] == 'Active' for r in rows), 'n_standby': None if unread else sum(r['state'] == 'Standby' for r in rows)}


def unread_reason(srs_read, why, c, rows):
    """QA VIS-02 · SCN-05: 게이트웨이를 하나도 읽지 못했으면 0 이 아니라 '알 수 없음'과 이유. Edge 가 SR 0개라고 답한 것만 0 이다"""
    if any(r['kind'] == 'sr' for r in rows) or srs_read: return ''
    m = 'The Edge could not be read (%s)' % (why or 'no answer')
    m += ' and NSX Manager could not be read (%s)' % short('; '.join(c['err']), 240) if c['err'] else ' and NSX Manager reports no gateway on this Edge'      # QA UX10-N3: 단어 · 괄호 경계에서 자르고 ' …'
    return m + '. Check the Edge login and the connection to NSX Manager, then read again'


def bridges(f, x, c, ec, midx, nm):
    """이 Edge가 들어 있는 L2 bridge 프로필(Edge bridge). 상태는 'get bridge summary'(브리지가 실현된 Edge에만 줄이 있다)"""
    if not ec or midx is None: return []
    me = '/edge-clusters/%s/edge-nodes/%s' % (ec.get('id'), midx); out = []
    prof = [b for b in c['bridges'] if any(str(p).endswith(me) for p in b.get('edge_paths') or [])]
    if not prof: return []
    live = []
    try:
        t = f.cli(x['ip'], 'get bridge summary', timeout=60)
        if not re.search(r'^\s*UUID\s+State\s+VLAN', t, re.M):      # FO-09: 표 머리가 없으면 '실현 안 됨'이 아니라 읽지 못함
            raise RuntimeError('bridge summary not recognized: %s' % ((t.strip().splitlines() or ['empty output'])[0][:120]))
        for l in t.splitlines():
            m = re.match(r'\s*([0-9a-f-]{36})\s+(\S+)\s+(\S+)\s+(.*)$', l)
            if m: live.append({'uuid': m.group(1), 'state': st_norm(m.group(2)), 'vlan': m.group(3), 'sw': m.group(4).strip()})
        le = ''
    except Exception as e: le = str(e)[:160] or type(e).__name__      # 못 읽음 ≠ 실현 안 됨
    byidx = {i: n for n, i in ((m.get('transport_node_id'), m.get('member_index')) for m in ec.get('members') or [])}
    for b in prof:
        eps = [str(p) for p in b.get('edge_paths') or []]; idxs = [int(p.rsplit('/', 1)[1]) for p in eps if p.rsplit('/', 1)[1].isdigit()]
        role = 'Primary' if eps and eps[0].endswith(me) else 'Backup'
        peers = [{'edge': nm(byidx.get(i, '')), 'node': byidx.get(i), 'id': None, 'state': 'Primary' if k == 0 else 'Backup'} for k, i in enumerate(idxs) if i != midx]
        segs = c['bsegs'].get(b.get('path')) or []
        L = [z for z in live if any(z['sw'] in s for s in segs)] or (live if len(prof) == 1 else [])
        st = L[0]['state'] if L else 'Could not be read now' if le else 'Not realized'
        out.append({'kind': 'bridge', 'gw': b.get('display_name') or b.get('id'), 'type': 'L2 bridge', 'path': b.get('path', ''), 'lr': '', 'sr': '', 'obj': None, 'svc': ['Bridged segment ' + s for s in segs] or ['No segment uses this profile'],
                    'ha_mode': ha_mode(b.get('ha_mode')), 'failover': fo_mode(b.get('failover_mode')), 'pref': '', 'state': st, 'role': role, 'edge_state': '', 'peers': peers, 'active': [], 'updated': None,
                    'note': 'Configured %s Edge of this bridge profile. %s' % (role.lower(), 'State read from the bridge summary of this Edge.' if L else ('The bridge summary of this Edge could not be read now (%s), so its state is not known. Run again' % le) if le else 'No bridge port is realized on this Edge (its bridge summary is empty), so there is no Active or Standby state yet.')})
    return out


# ── 이력
def parse_hist(t):
    """'high-availability history state details' · 'edge-cluster history state' 텍스트 → [{'t','state','event','reason','res'}] (시각 = Edge 시각, UTC)"""
    o = []
    for b in re.split(r'\n\s*\n', t or ''):
        d = {}
        for l in b.splitlines():
            k, s, v = l.partition(':')
            if s and k.strip() in ('State', 'Event', 'Reason', 'Resources', 'Time'): d[k.strip()] = v.strip()
        if d.get('State') and d.get('Time'):
            ts = parse_t(d['Time'])
            if ts: o.append({'t': ts, 'state': d['State'], 'event': d.get('Event', ''), 'reason': d.get('Reason', ''), 'res': d.get('Resources', '')})
    return o


def strict_hist(t):
    """이력 명령 출력 → parse_hist. NSX CLI 오류('% …') · 빈 응답 · 알아볼 수 없는 출력은 예외(읽지 못함)로: 빈 이력으로 바꾸면 원인 판정이 거꾸로 된다(EFO-01)"""
    s = (t or '').strip()
    if not s: raise RuntimeError('Empty response to the HA history command')
    if s.startswith('%'): raise RuntimeError('Edge CLI error: ' + s.splitlines()[0][:160])
    o = parse_hist(t)
    if not o and not re.search(r'^\s*(State|Time)\s*:', t, re.M): raise RuntimeError('HA history output not recognized: ' + s.splitlines()[0][:120])
    return o


def parse_t(s):
    s = s.strip().rstrip('Z')
    for fmt in ('%Y-%m-%dT%H:%M:%S.%f', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S'):
        try: return datetime.datetime.strptime(s, fmt).replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError: pass
    return None


def derive(gw, lr, by_edge):
    """Edge마다의 이력을 시간순으로 합쳐 Active Edge가 바뀐 순간을 만든다. 모든 Edge의 이력이 있는 구간에서만(그 전은 다른 Edge의 상태를 모른다)"""
    if len(by_edge) < 2 or any(not v for v in by_edge.values()): return []
    start = max(min(e['t'] for e in v) for v in by_edge.values())
    ev = sorted((e['t'], k, e) for k, v in by_edge.items() for e in v)
    cur, prev, out = {}, None, []
    for t, k, e in ev:
        cur[k] = e['state']
        if t < start: continue
        act = sorted(n for n, s in cur.items() if s == 'Active')
        if prev is None: prev = act; continue
        if act != prev:
            out.append({'t': t, 'kind': 'failover', 'gw': gw, 'lr': lr, 'edge': k, 'from': ', '.join(prev) or 'None', 'to': ', '.join(act) or 'None',
                        'state': e['state'], 'event': e['event'], 'reason': e['reason'] or e['event'], 'src': 'Edge HA history (derived)', 'both': len(act) > 1})
            prev = act
    return out


HIST_T, HINT_T = 90, 20      # HA 이력 · Active 안내의 전체 기한(QA UX7-N3). 화면 상한은 이보다 조금 길게(edgesr.js)


def history_b(f, x, gw='', days=0):
    """history 를 기한 안에. 넘으면 빈 목록이 아니라 읽지 못함 · 이유 · 할 일"""
    d, why = bounded(history, HIST_T, f, x, gw, days)
    if not why: return d
    return {'edge': x.get('name'), 'unread': 'The HA history could not be read: %s. %s' % (why, NSX_ACT), 'rows': [], 'since': {}, 'read': [], 'notes': [], 'gws': [], 't': time.time()}


def history(f, x, gw='', days=0):
    """이 Edge와 상대 Edge의 SR 상태 이력, Edge 노드 상태 이력, NSX HA 알람, Lynceus 관측 기록 → 시간 역순"""
    g = gateways(f, x); node = x['node']; en = edges_by_node(f); notes = []
    rows = [r for r in g['rows'] if r['kind'] == 'sr' and (not gw or r['lr'] == gw)]
    if len(rows) > HIST_MAX: notes.append('Edge history was read for the first %d gateways. Choose a gateway to read another one.' % HIST_MAX); rows = rows[:HIST_MAX]
    jobs = {}      # edge node → [(lr, sr)]
    for r in rows:
        jobs.setdefault(node, []).append((r['lr'], r['sr']))
        for p in r['peers']:
            if p.get('sr') and p.get('node') in en: jobs.setdefault(p['node'], []).append((r['lr'], p['sr']))
    def run(nd):
        e = en.get(nd) or {}; ip = e.get('ip'); out, err = {}, ''
        if not ip: return nd, out, [], 'not in the inventory'
        for lr, sr in jobs[nd]:
            def go(sr=sr):
                return strict_hist(f.cli(ip, 'get logical-router %s high-availability history state details' % sr, timeout=60))
            try: out[lr] = cached(f, 'h:%s:%s' % (nd, sr), TTL_HIST, go)
            except Exception as ex: err = neterr.short(ex); break
        try: ndh = cached(f, 'nh:' + nd, TTL_HIST, lambda: strict_hist(f.cli(ip, 'get edge-cluster history state', timeout=60))) if not err else []
        except Exception as ex: ndh = []; err = err or neterr.short(ex)
        return nd, out, ndh, err
    with cf.ThreadPoolExecutor(4) as p: res = list(p.map(run, list(jobs)))
    ent, read = [], {}
    nm = lambda n: (en.get(n) or {}).get('name') or n[:8]
    for nd, out, ndh, err in res:
        read[nd] = {'edge': nm(nd), 'ok': not err, 'err': err, 'n': len(out)}
        if err: notes.append('History of %s could not be read: %s' % (nm(nd), err))
        for lr, L in out.items():
            gwn = next((r['gw'] for r in rows if r['lr'] == lr), lr[:8])
            for e in L: ent.append({'t': e['t'], 'kind': 'state', 'gw': gwn, 'lr': lr, 'edge': nm(nd), 'state': e['state'], 'event': e['event'], 'reason': e['reason'], 'src': 'Edge HA history'})
        for e in ndh: ent.append({'t': e['t'], 'kind': 'node', 'gw': '(Edge node)', 'lr': '', 'edge': nm(nd), 'state': e['state'], 'event': e['event'], 'reason': e['reason'], 'src': 'Edge cluster history'})
    since = {}
    for r in rows:
        by = {}
        for nd, out, _, _ in res:
            if r['lr'] in out: by[nm(nd)] = out[r['lr']]
        ent += derive(r['gw'], r['lr'], by)
        mine = by.get(nm(node)) or []
        for e in reversed(mine):      # 지금 상태가 된 시각: 이 Edge 이력에서 지금 상태로 마지막으로 바뀐 줄
            if e['state'] == r['state']: since[r['lr']] = e['t']
            else: break
    lrs = {r['lr'] for r in rows}
    try:
        for a in cached(f, 'alarms', TTL_HIST, lambda: f.nsx.all('/api/v1/alarms?feature_name=high_availability')):
            if a.get('entity_id') not in lrs: continue
            m = re.search(r'from (\w+) to (\w+)', a.get('description') or '')
            ent.append({'t': (a.get('_create_time') or a.get('last_reported_time') or 0) / 1000, 'kind': 'alarm', 'gw': next((r['gw'] for r in rows if r['lr'] == a['entity_id']), ''), 'lr': a['entity_id'],
                        'edge': a.get('node_display_name') or nm(a.get('node_id') or ''), 'from': m.group(1) if m else '', 'to': m.group(2) if m else '', 'state': m.group(2) if m else '',
                        'event': a.get('event_type_display_name') or a.get('event_type'), 'reason': re.sub(r'^Reason:\s*', '', a.get('runtime_data') or ''), 'src': 'NSX alarm',
                        'status': st_norm(a.get('status')), 'resolved': (a.get('resolved_time') or 0) / 1000 or None, 'sev': a.get('severity')})
    except Exception as ex: notes.append('NSX HA alarms could not be read: %s' % neterr.short(ex))
    for o in observed(getattr(f, 'store', None), lrs):
        ent.append({'id': o['id'], 't': o['t'], 'kind': 'observed', 'gw': o['gw'], 'lr': o['lr'], 'edge': o['edge'], 'from': o['prev'], 'to': o['state'], 'state': o['state'], 'event': '', 'reason': '', 'src': o['src']})
    for e in ent:      # 'Peer Node 63baa69f-… Unreachable' → 'Peer Node edge-b Unreachable'
        if e.get('reason') and UUIDS.search(e['reason']): e['reason'] = UUIDS.sub(lambda m: (en.get(m.group(0)) or {}).get('name') or m.group(0), e['reason'])
    if days: lim = time.time() - 86400 * float(days); ent = [e for e in ent if e['t'] >= lim]
    if gw: ent = [e for e in ent if e['lr'] == gw or e['kind'] == 'node']
    ent.sort(key=lambda e: -e['t'])
    # SCN-05(int cov-fix) 유지. CD2-N10: 게이트웨이를 모르면 이유만(카드용 '개수' 문장 없이)
    un = ('Failover history was not read because the gateways on this Edge are unknown: %s' % (g.get('unread_why') or g['unread'])) if g.get('unread') else ('' if not read or any(v['ok'] for v in read.values()) else 'The HA history could not be read from any Edge (%s)' % short('; '.join('%s: %s' % (v['edge'], v['err']) for v in read.values()), 300))
    return {'edge': x.get('name'), 'unread': un, 'rows': ent[:5000], 'since': since, 'read': list(read.values()), 'notes': list(dict.fromkeys(notes)), 'gws': [{'lr': r['lr'], 'gw': r['gw'], 'type': r['type']} for r in g['rows'] if r['kind'] == 'sr'], 't': time.time()}


# ── 캡처 · 수집 대상 고르기: 고른 인터페이스 · Gateway · LB가 이 Edge에서 Standby이면 Active Edge를 알려 준다
def active_hint(f, ids):
    out = {}; en = edges_by_node(f); byip = {v['ip']: k for k, v in en.items()}; idx = getattr(f, 'idx', {}) or {}
    c = None; srmap = {}
    for i in ids[:40]:
        b = str(i).split('#')[0]; y = idx.get(b)
        if not y or y.get('kind') not in ('lif', 'sr', 'lb'): continue
        nd = byip.get(y.get('edge'))
        if not nd: continue
        if nd not in srmap:
            ex = idx.get(en[nd]['id']) or {'ip': y.get('edge'), 'node': nd, 'children': []}
            s, _ = edge_srs(f, ex); srmap[nd] = {z['sr']: z for z in s or []}
        sr = y.get('sr')
        if y['kind'] == 'lb':
            c = c or config(f)
            lr = c['lbgw'].get(y.get('lb'), '')
            sr = next((k for k, v in srmap[nd].items() if v['lr'] == lr), '') if lr else ''
        z = srmap[nd].get(sr)
        if not z or not z['lr']: continue
        per = (statuses(f, [z['lr']]).get(z['lr']) or {}).get('per_node_status') or []
        me = next((p for p in per if p.get('transport_node_id') == nd), None)
        if not me: continue
        mst = st_norm(me.get('high_availability_status')); act = [p for p in per if str(p.get('high_availability_status')).upper() == 'ACTIVE']
        h = {'state': mst, 'edge': en[nd]['name'], 'active': [(en.get(p['transport_node_id']) or {}).get('name') or p['transport_node_id'][:8] for p in act], 'alt': None, 'alt_name': ''}
        if mst != 'Active' and act:
            an = act[0]['transport_node_id']; asr = act[0].get('service_router_id')
            for k, w in idx.items():      # 같은 대상을 Active Edge에서 찾는다: 같은 인터페이스 UUID → 같은 이름(T0 업링크는 Edge마다 다르다) → SR
                if byip.get(w.get('edge')) != an or w.get('kind') != y['kind']: continue
                if y['kind'] == 'lif' and (w.get('lif') == y.get('lif') or (w.get('sr') == asr and w.get('name') == y.get('name'))): h['alt'] = k; break
                if y['kind'] == 'sr' and w.get('sr') == asr: h['alt'] = k; break
                if y['kind'] == 'lb' and w.get('lb') == y.get('lb'): h['alt'] = k; break
            if h['alt']: h['alt_name'] = idx[h['alt']].get('name')
        out[i] = h
    return out


# ── 지금 HA(HA-STALE-N1): 트리의 HA 값은 인벤토리 동기화 때 값이다. 상세 화면 · LB 구조는 Manager 노드별 상태(statuses, 8초 캐시)를 먼저 쓰고,
#    Manager를 읽지 못할 때만 동기화 값을 '마지막 동기화 기준'으로 보인다. 장비 호출은 statuses 하나뿐(구성 · Edge CLI를 더 읽지 않는다)
HA_K = ('sr', 'lb', 'lif')


def synced_ha(x):
    """트리에 저장한 HA 값(Active · Standby만). 분산 라우터 인터페이스 등은 ''"""
    v = x.get('ha') or ''
    return v if v in ('Active', 'Standby') else ''


def lr_of(f, x, en=None, t=None):
    """트리 개체(sr · lb · lif) → Manager 라우터 ID. 동기화한 값만 쓴다(장비 호출 없음). 모르면 ''.
    en · t: 여러 줄을 한 번에 볼 때 미리 만든 edges_by_node · topo(같은 값을 줄마다 다시 만들지 않는다)"""
    v = str(x.get('lr') or '')
    if UUID.match(v): return v
    if t is None:
        try: t = f.topo()
        except Exception: return ''
    uid = lambda g: str((g or {}).get('unique_id') or (g or {}).get('realization_id') or '')
    if x.get('kind') == 'lb':
        L = getattr(t, 'lbs', None) or []
        s = next((l for l in L if uid(l) == x.get('lb')), None)
        if s is None:      # QAFIX-N2 M5: 이름 대응은 하나만 맞을 때만(같은 이름의 LB가 둘이면 다른 라우터 줄을 바꿀 수 있다) — 모르면 ''
            m = [l for l in L if l.get('display_name') == x.get('name')]
            s = m[0] if len(m) == 1 else None
        g = (getattr(t, 't1p', None) or {}).get((s or {}).get('connectivity_path') or '')
        v = uid(g); return v if UUID.match(v) else ''
    nm = x.get('name') if x.get('kind') == 'sr' else ''
    if x.get('kind') == 'lif':      # 인터페이스: 같은 Edge의 SR 이름
        en = {e['ip']: k for k, e in (en if en is not None else edges_by_node(f)).items()}
        nm = ((getattr(f, 'idx', {}) or {}).get('sr:%s:%s' % (en.get(x.get('edge'), ''), x.get('sr'))) or {}).get('name') or ''
    if not nm: return ''
    m = {uid(g) for g in (getattr(t, 't1', None) or []) + (getattr(t, 't0', None) or []) if 'SR-' + str(g.get('display_name') or '') == nm}
    if len(m) != 1: return ''      # QAFIX-N2 M5: 같은 이름의 게이트웨이가 둘 이상이면 어느 라우터인지 모른다('' = 동기화 값 그대로, 이유와 함께)
    v = m.pop(); return v if UUID.match(v) else ''


def ha_now(f, x):
    """이 Edge에서 이 개체의 HA 상태: Manager 값(src='manager') 또는 동기화 값(src='sync', why=읽지 못한 이유).
    {'id','synced','sync_t','now','src','why','changed','active'}"""
    syn = synced_ha(x)
    o = {'id': x.get('id'), 'synced': syn, 'sync_t': (getattr(f, 'tree_', None) or {}).get('t'), 'now': syn, 'src': 'sync', 'why': '', 'changed': False, 'active': []}
    if x.get('kind') not in HA_K or not syn: o['why'] = 'This object has no HA state'; return o
    en = edges_by_node(f); node = next((k for k, v in en.items() if v.get('ip') == x.get('edge')), '')
    lr = lr_of(f, x)
    if not node or not lr: o['why'] = 'The gateway of this object is not known from the last sync. Sync the inventory'; return o
    st = statuses(f, [lr]).get(lr) or {}
    if st.get('unread') or st.get('error'): o['why'] = 'NSX Manager could not be read (%s)' % short(st.get('unread') or st.get('error'), 160); return o
    per = [p for p in st.get('per_node_status') or [] if isinstance(p, dict)]
    me = node_st(per, node, x)
    if not me:      # QAFIX-N2 S9: Manager는 읽었다 — 같은 라우터에서 확인된 줄(rows)은 주고, 이 줄은 확인되지 않음(화면이 앞서 확인한 값을 동기화 값으로 되돌린다)
        o.update(why='NSX Manager did not list this Edge for the gateway', lr=lr, read_t=read_t(f, lr), rows=same_lr_rows(f, lr, per, en)); return o
    now = st_norm(me.get('high_availability_status'))
    o.update(now=now, src='manager', lr=lr, read_t=read_t(f, lr), changed=now != syn, active=[(en.get(p.get('transport_node_id')) or {}).get('name') or str(p.get('transport_node_id') or '')[:8] for p in per if str(p.get('high_availability_status')).upper() == 'ACTIVE'],
             nodes=[{'edge_id': (en.get(p.get('transport_node_id')) or {}).get('id') or '', 'name': (en.get(p.get('transport_node_id')) or {}).get('name') or str(p.get('transport_node_id') or '')[:8],
                     'state': st_norm(p.get('high_availability_status'))} for p in per],
             rows=same_lr_rows(f, lr, per, en))
    return o


def node_st(per, node, x):
    """Manager 노드별 상태 목록에서 이 Edge(노드) · 이 SR의 항목.
    QAFIX-N2 M5: 줄에 SR이 있는데 같은 노드 항목의 service_router_id가 다르면 다른 라우터의 항목이다 — 쓰지 않는다(None).
    SR이 없는 줄(LB 등)이나 service_router_id가 없는 항목만 노드로 대응한다"""
    sr = x.get('sr')
    same = [p for p in per if p.get('transport_node_id') == node]
    if sr:
        hit = next((p for p in same if p.get('service_router_id') == sr), None)
        if hit: return hit
        same = [p for p in same if not p.get('service_router_id')]
    return same[0] if same else None


def same_lr_rows(f, lr, per, en):
    """HA-STALE-N2: 같은 Manager 라우터에 속한 트리 줄(각 Edge의 SR · LB · SR 인터페이스)과 그 Edge의 지금 상태.
    이미 읽은 노드별 상태(per)만 쓴다(장비 호출 없음). 트리는 고치지 않는다 — 화면이 줄 값만 바꾼다. [{'id','synced','now'}]"""
    t = None
    out = []
    ip2n = {e.get('ip'): k for k, e in en.items()}
    for y in list((getattr(f, 'idx', None) or {}).values()):
        if y.get('kind') not in HA_K or not synced_ha(y): continue
        node = ip2n.get(y.get('edge'))
        if not node: continue
        v = str(y.get('lr') or '')
        if not UUID.match(v):      # 예전 동기화: lr_of와 같은 대응(동기화한 Policy 구성). 구성도 없으면 이 줄은 그대로 둔다
            if t is None:
                try: t = f.topo()
                except Exception: t = False
            v = lr_of(f, y, en, t) if t is not False else ''
        if v != lr: continue
        me = node_st(per, node, y)
        if not me: continue
        out.append({'id': y.get('id'), 'synced': synced_ha(y), 'now': st_norm(me.get('high_availability_status'))})
    return out


# ── 서버 경로
def routes(app, need, ctx):
    """server.py: edgesr.routes(a, need, ctx) — ctx: fab(), off(), store, J"""
    J, off, S = ctx['J'], ctx['off'], ctx['store']

    @need('viewer')
    async def hist(r):
        gw = r.query.get('gw', '')
        if gw and not UUID.match(gw): raise ValueError('Invalid gateway')
        f = ctx['fab'](); x = f.idx.get(r.match_info['id'])
        if not x or x.get('kind') != 'edge': raise ValueError('Object not found. Sync the inventory')
        return J(await off(history_b, f.of(x), x, gw, float(r.query.get('days') or 0)))

    @need('viewer')
    async def active(r):
        b = await r.json(); ids = [str(i) for i in (b.get('ids') or [])][:40]; f = ctx['fab']()
        o = {}
        for fb in {id(f.of(i)): f.of(i) for i in ids}.values(): o.update((await off(bounded, active_hint, HINT_T, fb, ids))[0] or {})      # QA UX7-N3: 안내는 기한 안에, 못 읽으면 안내 없음
        return J(o)

    @need('viewer')
    async def hdel(r):
        b = await r.json(); u = r['u']['name']
        if not r['adm']('inventory'): return J({'error': 'Only an administrator can delete observed HA history'}, 403)
        d = b.get('delete'); al = d == 'all'
        if not al and not (isinstance(d, list) and d): raise ValueError('Select the observed entries to delete')
        import world
        if world.W.get() is not None:      # 세계가 있으면 그 세계 Edge · Gateway 의 기록만 지운다(모두 지우기도 — edgefo 사건 삭제와 같은 기준, QA A-12)
            f = ctx['fab'](); vis = {z['id'] for z in await off(observed, S) if f.idx.get(z.get('edge') or '') or f.idx.get(z.get('lr') or '')}
            d = sorted(vis) if al else [z for z in d if isinstance(z, int) and z in vis or str(z).lstrip('-').isdigit() and int(z) in vis]; al = False
            if not d: return J({'ok': 1, 'n': 0})
        n = await off(delete_observed, S, None if al else d, al); S.audit(u, 'ha.history.delete', n=n, scope='all' if b.get('delete') == 'all' else 'selected'); return J({'ok': 1, 'n': n})

    @need('viewer')
    async def ha(r):
        f = ctx['fab'](); x = f.idx.get(r.match_info['id'])
        if not x or x.get('kind') not in HA_K: raise ValueError('Object not found. Sync the inventory')
        fb = f.of(x); o, why = await off(bounded, ha_now, HINT_T, fb, x)
        if o is None: o = {'id': x.get('id'), 'synced': synced_ha(x), 'sync_t': (getattr(fb, 'tree_', None) or {}).get('t'), 'now': synced_ha(x), 'src': 'sync', 'why': why, 'changed': False, 'active': []}
        return J(o)

    app.router.add_get('/api/edgesr/{id}/ha', ha); app.router.add_get('/api/edgesr/{id}/history', hist); app.router.add_post('/api/edgesr/active', active); app.router.add_post('/api/edgesr/history/delete', hdel)


def prune(store, days):
    """보관 기간이 지난 관측 기록을 지운다(server.prune_all)"""
    s = db(store)
    return s.purge('haobs', 't<?', time.time() - 86400 * days) if s and hasattr(s, 'purge') else 0


# ── Memory · Disk 탭
def size_b(s):
    m = re.match(r'^([0-9.]+)([KMGTPE]?)i?B?$', str(s).strip(), re.I)
    if not m: return 0
    return int(float(m.group(1)) * 1024 ** ' KMGTPE'.index((m.group(2) or ' ').upper()))


def memdisk(mem_txt, fs_txt, w=80, b=90):
    kv = {k: int(v) * 1024 for k, v in re.findall(r'^(\w+(?:\(\w+\))?):\s+(\d+)\s*kB', mem_txt, re.M)}
    tot, av = kv.get('MemTotal'), kv.get('MemAvailable')
    mem = {'total': tot, 'avail': av, 'free': kv.get('MemFree'), 'cached': kv.get('Cached'), 'buffers': kv.get('Buffers'), 'hugetlb': kv.get('Hugetlb'),
           'used_pct': round(100 * (1 - av / tot), 1) if tot and av is not None else None}
    fs = []
    for l in fs_txt.splitlines():
        p = l.split()
        if len(p) >= 6 and p[4].endswith('%') and p[4][:-1].isdigit():
            fs.append({'fs': p[0], 'size': p[1], 'used': p[2], 'avail': p[3], 'pct': int(p[4][:-1]), 'mount': ' '.join(p[5:]), 'bytes': size_b(p[1]),
                       'tmp': p[0] in ('tmpfs', 'devtmpfs', 'overlay', 'none', 'udev') or p[5].startswith('/run') or p[5].startswith('/sys') or p[5] == '/dev/shm'})
    return {'memdisk': 1, 'mem': mem, 'fs': fs, 'w': w, 'b': b, 'raw': (mem_txt.split('SwapCached')[0] + '\n' + fs_txt).strip()}
