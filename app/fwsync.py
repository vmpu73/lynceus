"""LB 탭 'FW connection sync' — Edge 교체 · 장애 조치 전에 LB Gateway의 방화벽 연결 동기화 상태를 확인한다(FWSYNC-N1).

읽기 전용이다. Edge admin CLI 명령만 실행한다(root 불필요).
  get firewall interfaces | json                 LB가 붙은 SR(parent-name)의 인터페이스
  get firewall <ifuuid> sync config | json       FW sync 역할(mode) · bulk sync 마지막 결과 · 대기 여부
  get firewall <ifuuid> connection | json        연결 목록(state · postfix · from · to · proto)
삭제 · 동기화 명령은 실행하지 않고 만들어서 보여 준다(Edge root에서 사람이 실행).

NSX 4.2.3 시험 Edge VM 실측(2026-12-07, Edge 2대 · LB 1개 · 장기 연결 2개):
  - FW sync mode = primary-active · primary-passive · secondary-active · secondary-passive. primary/secondary는 HA Active/Standby와 별개다.
  - fwsync/start 는 mode가 primary-* 인 Edge에서만 시작된다. secondary-* 에서는 'Failed to start bulk sync (rc=-3)'.
    (예: Standby Edge가 primary-passive → 그 Edge에서 성공, Active Edge는 secondary-active → rc=-3)
  - fw/del_conn 은 인터페이스 UUID를 주면 그 인터페이스 항목만 지운다. UUID 없이 주면 같은 5-tuple이 여러 SR(T0 · T1)에서 맞는다(fw/get_conn 실측).
  - Standby에서 지운 Tier-1 SR 항목은 primary Edge의 fwsync/start 뒤 다시 생겼다(own:0).
  - postfix(타이머 표시)가 빈 값인 ESTABLISHED 연결은 일반 T0 · T1 인터페이스에서 Active Edge에도 있다 → 빈 postfix 하나만으로 오래된 항목이라고 판정하지 않는다.
  - LB SVC_LINK 인터페이스의 연결은 Active Edge에만 있고(postfix 'expire N'), bulk sync가 ok로 끝난 뒤에도 Standby에는 생기지 않았다."""
import re

from devices import js

UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
CTL = 'edge-appctl -t /var/run/vmware/edge/dpd.ctl'
CMD_MAX = 300          # 화면에 만드는 삭제 명령 최대 수
EP = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$')


def peers(f, x):
    """같은 LB(같은 LB ID)를 가진 Edge 개체 전부(이 개체 포함), Edge 이름 순"""
    idx = getattr(f, 'idx', None) or {}
    L = [y for y in list(idx.values()) if y.get('kind') == 'lb' and y.get('lb') == x.get('lb')]
    if not any(y.get('id') == x.get('id') for y in L): L.append(x)
    return sorted(L, key=lambda y: edge_name(f, y))


def edge_name(f, y):
    e = next((z for z in list((getattr(f, 'idx', None) or {}).values()) if z.get('kind') == 'edge' and z.get('ip') == y.get('edge')), None)
    return (e or {}).get('name') or y.get('edge') or '?'


def sr_id(f, y):
    """LB가 붙은 SR의 UUID. 인벤토리 값(sr), 없으면 Edge 에서 get load-balancer <id> | json 의 applied_to.service_router_id
    (예전 버전이 동기화한 인벤토리의 LB 개체에는 sr 이 없다 — 2026-12-07 실측). 방화벽 인터페이스의 iface-of 와 같은 값이다(실측)"""
    if UUID.match(str(y.get('sr') or '')): return y['sr']
    d = js(f.cli(y['edge'], 'get load-balancer %s | json' % y['lb'], timeout=60)) or {}
    d = d[0] if isinstance(d, list) and d else d
    v = str(((d or {}).get('applied_to') or {}).get('service_router_id') or '')
    return v if UUID.match(v) else ''


def role(mode):
    m = str(mode or '')
    return ('Active' if m.endswith('-active') else 'Standby' if m.endswith('-passive') else 'Unknown'), m.startswith('primary-')


def ep(s):
    m = EP.match(str(s or '').strip())
    return m.groups() if m else None


def read_edge(f, y):
    """Edge 하나: LB SR 인터페이스마다 sync config 와 연결 집계. {'edge','sr','ifs':[...]} 또는 {'err'}.
    어떤 읽기가 실패해도 예외를 밖으로 내지 않는다 — 그 Edge 행만 오류로 남고 다른 Edge 는 계속 보인다(QA B-2: SSH 시간 초과 · Unknown command · [null])"""
    o = {'edge': edge_name(f, y), 'ip': y.get('edge'), 'sr': '', 'ifs': []}
    try: sid = sr_id(f, y)
    except Exception as e: o['err'] = 'The Service Router of this load balancer could not be read from the Edge: %s' % str(e)[:160]; return o
    if not sid: o['err'] = 'The Service Router of this load balancer could not be found on the Edge'; return o
    try:
        rows = js(f.cli(y['edge'], 'get firewall interfaces | json', timeout=180))
        rows = rows if isinstance(rows, list) else [rows]
        if not rows or not all(isinstance(r, dict) for r in rows): raise RuntimeError('The output is not a list of interfaces: %s' % str(rows)[:80])
    except Exception as e: o['sr'] = sid; o['err'] = 'The firewall interfaces could not be read from the Edge: %s' % str(e)[:160]; return o
    mine = [r for r in rows if r.get('iface-of') == sid and UUID.match(str(r.get('ifuuid', '')))]
    if not mine: o['sr'] = sid; o['err'] = 'No firewall interface of this Service Router on this Edge'; return o
    o['sr'] = mine[0].get('parent-name') or sid
    for r in mine:
        u = r['ifuuid']; i = {'if': u, 'name': r.get('name') or '', 'type': r.get('iftype') or ''}
        try:
            s = js(f.cli(y['edge'], 'get firewall %s sync config | json' % u, timeout=60))
            s = s[0] if isinstance(s, list) and s else s
            if not isinstance(s, dict) or not s.get('mode'): raise RuntimeError('No FW sync mode in the output')
            i.update(mode=s.get('mode') or '', bulk=s.get('bulk-sync-last-status') or '', bpend=s.get('bulk-sync-pending') or '', pend=s.get('sync-pending') or '', fo=s.get('failover-mode') or '')
        except Exception as e: i['serr'] = str(e)[:160]
        try:
            c = js(f.cli(y['edge'], 'get firewall %s connection | json' % u, timeout=180))
            c = c if isinstance(c, list) else [c]
            if not all(isinstance(z, dict) for z in c): raise RuntimeError('The output is not a list of connections')
            i['n'] = len(c); i['est'] = sum(1 for z in c if str(z.get('state', '')).startswith('ESTABLISHED'))
            i['nofix'] = [z for z in c if not str(z.get('postfix') or '').strip()]
            i['keys'] = {key(z) for z in c}
            i['timer'] = i['n'] - len(i['nofix'])
        except Exception as e: i['cerr'] = str(e)[:160]
        o['ifs'].append(i)
    return o


def key(z): return (str(z.get('from') or ''), str(z.get('to') or ''), str(z.get('proto') or '').lower())


def del_cmd(u, z):
    """연결 하나를 지우는 Edge root 명령(인터페이스 UUID 지정). tcp · udp 아니거나 주소를 못 읽으면 None"""
    a, b, p = ep(z.get('from')), ep(z.get('to')), str(z.get('proto') or '').lower()
    if not a or not b or p not in ('tcp', 'udp'): return None
    return '%s fw/del_conn %s %s %s %s %s %s' % (CTL, u, a[0], a[1], b[0], b[1], p)


def _active(L, failed):
    """인터페이스 하나의 Active Edge 연결 목록. Active 가 정확히 하나이고 그 목록을 읽었을 때만 집합, 아니면 (None, 이유).
    한 Edge 라도 읽지 못했으면(failed) 그 Edge 가 Active 일 수 있으므로 단정하지 않는다(QA B-1)"""
    act = [(e, i) for e, i in L if role(i.get('mode'))[0] == 'Active']
    if failed: return None, 'Edge %s could not be read, so the Active Edge is not known.' % ', '.join(failed)
    if any(i.get('serr') for e, i in L): return None, 'The FW sync mode of %s could not be read, so the Active Edge is not known.' % ', '.join(e['edge'] for e, i in L if i.get('serr'))
    if not act: return None, 'No Edge is Active (FW sync mode ending with -active).'
    if len(act) > 1: return None, 'More than one Edge is Active (%s).' % ', '.join(e['edge'] for e, i in act)
    if 'keys' not in act[0][1]: return None, 'The connections of the Active Edge %s could not be read.' % act[0][0]['edge']
    return act[0][1]['keys'], ''


def tab(f, x):
    if x.get('kind') != 'lb': raise ValueError('This view is for a load balancer')
    E = [read_edge(f, y) for y in peers(f, x)]
    st, find, cmds, n_cmd = [], [], [], 0
    n_only, n_both, n_unk, unk_f = 0, 0, 0, []
    for e in E:
        if e.get('err'): st.append([e['edge'], e['sr'] or '-', '-', {'!': 'unk', 'v': 'Not read'}, '-', '-', '-', '-', '-', '-', e['err']]); continue
        for i in e['ifs']:
            ha, prim = role(i.get('mode'))
            st.append([e['edge'], e['sr'], '%s (%s)' % (i['name'] or i['if'], i['type']) if i['type'] else (i['name'] or i['if']), ha if i.get('mode') else {'!': 'unk', 'v': 'Not read'},
                       i.get('mode') or i.get('serr') or '-', i.get('bulk') or '-', i.get('pend') or '-', i.get('n', '-'), i.get('est', '-'), i.get('timer', '-'),
                       len(i['nofix']) if 'nofix' in i else (i.get('cerr') or '-')])
    failed = [e['edge'] for e in E if e.get('err')]
    by_if = {}
    for e in E:
        for i in e.get('ifs', []): by_if.setdefault(i['if'], []).append((e, i))
    for u, L in by_if.items():
        sb = [(e, i) for e, i in L if role(i.get('mode'))[0] == 'Standby']
        pri = [(e, i) for e, i in L if role(i.get('mode'))[1]]
        nm = L[0][1]['name'] or u
        ak, why = _active(L, failed)      # Active Edge 에 있는 연결(단정할 수 없으면 None)
        if ak is None:
            k = sum(len(i.get('nofix', [])) for e, i in sb)
            if k: n_unk += k; unk_f.append(['unk', 'Interface %s: %d connections without a timer on the Standby Edge could not be compared with the Active Edge, so no delete command is generated for them. %s' % (nm, k, why)])
        for e, i in sb:
            if ak is None: continue
            for z in i.get('nofix', []):
                if key(z) in ak: n_both += 1; continue
                n_only += 1
                if n_cmd >= CMD_MAX: continue
                c = del_cmd(u, z)      # 삭제 명령은 Active 에 없다고 확인된(No) 연결에만 만든다(QA S-2)
                if c: cmds.append([e['edge'], 'Delete one connection on the Standby Edge', c, '%s -> %s %s %s' % (z.get('from'), z.get('to'), z.get('proto'), z.get('state')), 'No']); n_cmd += 1
        if pri:
            e, i = pri[0]
            cmds.append([e['edge'], 'Start firewall bulk sync (FW sync mode %s)' % i.get('mode'), '%s fwsync/start %s' % (CTL, u), nm, ''])
            cmds.append([e['edge'], 'Check bulk sync result (bulk-sync-last-status)', '%s fwsync/show %s' % (CTL, u), nm, ''])
        elif L and not failed and not any(i.get('serr') for e, i in L): find.append(['warn', 'No Edge is in a primary FW sync mode for interface %s, so no bulk sync command is generated. Bulk sync can only be started on the Edge whose FW sync mode begins with primary.' % nm])
        act = [(e, i) for e, i in L if role(i.get('mode'))[0] == 'Active']
        if ak is not None and sb and not any(i.get('nofix') for e, i in sb) and any(i.get('n') for e, i in act) and not any(i.get('n') for e, i in sb):
            find.append(['info', 'Interface %s has connections only on the Active Edge and none on the Standby Edge. In testing on NSX 4.2.3 the load balancer service link connections were not copied to the Standby Edge even after a successful bulk sync.' % nm])
    nsb = sum(len(i.get('nofix', [])) for e in E for i in e.get('ifs', []) if role(i.get('mode'))[0] == 'Standby')
    sb_read = [i for e in E for i in e.get('ifs', []) if role(i.get('mode'))[0] == 'Standby' and 'nofix' in i]
    bad = [e['edge'] for e in E if e.get('err') or any(i.get('serr') or i.get('cerr') for i in e.get('ifs', []))]
    head = []
    if bad: head.append(['unk', 'Some values could not be read (%s), so this check is incomplete. See the rows below.' % ', '.join(bad)])
    if nsb: head.append(['warn' if n_only else 'unk' if n_unk else 'info', 'The Standby Edge has %d connections without a timer (empty postfix) on this load balancer gateway. Review them before an Edge failover or replacement.' % nsb])
    elif not bad and sb_read: head.append(['ok', 'The Standby Edge has no connection without a timer (empty postfix) on this load balancer gateway.'])
    elif not bad: head.append(['unk', 'No Edge is Standby in FW sync mode (mode ending with -passive), so the Standby connections could not be checked.'])
    if n_only: head.append(['warn', '%d of them are not on the Active Edge (same source, destination and protocol). These are the candidates to review first.' % n_only])
    if n_both: head.append(['info', '%d of them also exist on the Active Edge (same source, destination and protocol), so no delete command is generated for them.' % n_both])
    head += unk_f
    find = head + find
    find.append(['info', 'An empty postfix also appears on established connections of ordinary Tier-0 and Tier-1 interfaces on the Active Edge, so it alone does not prove that an entry is stale. Compare with the Active Edge before deleting.'])
    if n_cmd >= CMD_MAX: find.append(['warn', 'Only the first %d delete commands are listed.' % CMD_MAX])
    return {'find': find, 'sections': [
        {'title': 'Firewall connection sync by Edge', 'cols': ['Edge', 'Service Router', 'Interface', 'HA (from FW sync)', 'FW sync mode', 'Last bulk sync', 'Sync pending', 'Connections', 'Established', 'With timer', 'Without timer (empty postfix)'],
         'rows': st, 'num': [7, 8, 9, 10],
         'note': 'Read with the Edge admin CLI: get firewall interfaces, get firewall <interface> sync config, get firewall <interface> connection. FW sync mode primary or secondary is a sync role and is separate from HA Active or Standby.'},
        {'title': 'Commands to run as Edge root (Lynceus does not run them)', 'cols': ['Edge', 'Purpose', 'Command', 'Connection or interface', 'Also on the Active Edge'], 'rows': cmds, 'num': [],
         'note': 'Delete commands are generated only for Standby connections confirmed absent from the single Active Edge. Every delete command names the interface UUID. Without it the same connection is matched on every Service Router of the Edge (Tier-0 and Tier-1). Bulk sync is generated only for the Edge whose FW sync mode begins with primary; on a secondary Edge it fails with rc=-3. After bulk sync, run fwsync/show and confirm bulk-sync-last-status is ok before the failover.'}]}
