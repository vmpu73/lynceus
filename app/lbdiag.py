"""LB 구조(개체 › Edge › LB 의 '구조' 탭): LB 서비스 → 가상 서버 → Pool → 멤버 → 상태 모니터, 그리고 가상 서버마다 연결 구조.

데이터 층만 둔다(화면은 static/lbdiag.js 가 뷰모델 → 그림으로 만든다).
- 구성: 탭을 열 때 NSX Policy API 에서 읽는다(lb-services · lb-virtual-servers · lb-pools · 참조한 프로필 · 인증서). 못 읽으면 동기화한 구성(Topo)으로.
- 상태: 기존 LB 탭 · 실시간 값과 같은 Edge CLI(virtual-servers status · pools status · health-check-table · session-tables · virtual-servers stats). 읽기 전용.
- 세션 표: 가상 서버마다 개수는 전체로 세고, 화면으로는 SES_VS 행까지만 보낸다(전체는 CSV 내려받기 /api/viewcsv).
- Lynceus 는 LB 설정을 바꾸지 않는다(Access log 켜기 등은 안내만).
"""
import neterr
import concurrent.futures as cf, re, time
import inspect_ as V
from diag import walk, lb_kind, LB_KIND, ename

P = '/policy/api/v1'
SNAT = {'LBSnatAutoMap': 'Automap', 'LBSnatDisabled': 'Disabled', 'LBSnatIpPool': 'IP pool'}
MON_T = {'LBHttpMonitorProfile': 'HTTP', 'LBHttpsMonitorProfile': 'HTTPS', 'LBTcpMonitorProfile': 'TCP', 'LBUdpMonitorProfile': 'UDP', 'LBIcmpMonitorProfile': 'ICMP', 'LBPassiveMonitorProfile': 'Passive'}
PER_T = {'LBCookiePersistenceProfile': 'Cookie', 'LBSourceIpPersistenceProfile': 'Source IP', 'LBGenericPersistenceProfile': 'Generic'}
SES_SAMPLE = 50      # 가상 서버 하나의 세션 표에 보내는 행 수(전체 개수는 따로 센다)


def _n(p): return str(p or '').rsplit('/', 1)[-1]


def cert_info(pem):
    """인증서 PEM → 첫 인증서의 CN · 만료(UTC, epoch 초)"""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        c = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
        cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        na = getattr(c, 'not_valid_after_utc', None) or c.not_valid_after
        return {'cn': cn[0].value if cn else '', 'exp': int(na.timestamp())}
    except Exception: return {}


class Reader:
    """한 번 여는 동안 같은 경로를 두 번 읽지 않는다"""
    def __init__(s, nsx): s.nsx, s.c, s.err = nsx, {}, []

    def get(s, path):
        if not path: return {}
        if path not in s.c:
            try: s.c[path] = s.nsx.get(P + path)
            except Exception as e: s.c[path] = {}; s.err.append('%s: %s' % (path, neterr.short(e, 120)))
        return s.c[path]


def config(f, x):
    """LB 서비스 하나의 구성(가상 서버 · Pool · 프로필). NSX에서 바로 읽고, 실패하면 동기화한 구성"""
    t = f.topo(); src, note = 'live', ''
    try:
        svcs = f.nsx.all(P + '/infra/lb-services'); vss = f.nsx.all(P + '/infra/lb-virtual-servers'); pools = f.nsx.all(P + '/infra/lb-pools'); R = Reader(f.nsx)
    except Exception as e:
        svcs, vss, pools, R = t.lbs, t.vs, t.pool, None; src = 'sync'; note = 'NSX could not be read now (%s). The synced configuration is shown' % (str(e)[:160] or type(e).__name__)
    svc = next((s for s in svcs if s.get('display_name') == x['name']), None) or next((s for s in svcs if s.get('id') == x['name']), None) or {}
    vs = [v for v in vss if svc and v.get('lb_service_path') == svc.get('path')]
    return t, svc, vs, {p['path']: p for p in pools}, R, src, note


def prof(t, R, path):
    if not path: return {}
    if R: return R.get(path)
    return (getattr(t, 'profp', {}) or {}).get(path) or {}


def mode(t, gw, pools):
    """inline · one-arm 과 근거. NSX 4.2 Load Balancer Topologies: one-arm = LB가 서비스 인터페이스로 붙고 SNAT 필요, inline = LB가 클라이언트와 서버 사이 경로에 있음"""
    sif = [{'ip': str(z.get('ip') or '').split('/')[0], 'name': z.get('name') or '', 'edge': z.get('edge_name') or '', 'ha': z.get('ha') or ''} for z in t.lifs(gw, ('service',))] if gw else []
    seen = {}
    for p in pools:
        for m in (p.get('members') or [])[:400]:
            ip = m.get('ip_address')
            if not ip or ip in seen: continue
            try: seen[ip] = t.locate(ip, nat=False).get('gw') or ''
            except ValueError: seen[ip] = ''
    behind = sorted(ip for ip, g in seen.items() if g == gw); other = sorted(ip for ip, g in seen.items() if g and g != gw)
    gn = t.names.get(gw, _n(gw)); seg_of = lambda ip: t.locate(ip, nat=False).get('seg') or '?'
    if sif and not behind:
        return 'one-arm', 'The load balancer gateway %s has a service interface (%s) and no pool member is on a segment of %s. Traffic enters and leaves through the service interface, so SNAT is required' % (gn, ', '.join('%s %s' % (z['name'], z['ip']) for z in sif[:2]), gn), sif
    if behind:
        return 'inline', 'Pool members (%s) are on segments of %s (%s), so %s is on the path between the clients and the servers' % (', '.join(behind[:3]) + (' …' if len(behind) > 3 else ''), gn, seg_of(behind[0]), gn), sif
    if not seen: return 'unknown', 'No pool member address to check', sif
    return 'unknown', 'The pool members (%s) are behind other gateways and %s has no service interface' % (', '.join(other[:3]), gn), sif


def runtime(f, x, puids=()):
    """Edge CLI 상태를 함께 읽는다(기존 LB 탭과 같은 명령). 실패한 것은 이유만 남긴다.
    snat: LB 전체 SNAT 풀 한 번, psnat: SNAT를 쓰는 Pool마다(unique_id, 차례로 — 어느 SNAT 풀이 어느 Pool 것인지는 Pool 명령만 알려 준다)"""
    fns = {'vs': V.lb_vs, 'pool': V.lb_pool, 'hc': V.lb_hc, 'ses': lambda f, x: V.lb_ses(f, x, cap=None), 'cur': V.lb_vscur, 'snat': V.lb_snat_all}; out, err = {}, {}      # ses: 가상 서버별 개수를 세려고 전체 행(화면으로는 SES_SAMPLE까지만)
    if puids: fns['psnat'] = lambda f, x: V.lb_snat_pools(f, x, puids)
    with cf.ThreadPoolExecutor(len(fns)) as ex:
        fu = {k: ex.submit(fn, f, x) for k, fn in fns.items()}
        for k, z in fu.items():
            try: out[k] = z.result()
            except Exception as e: err[k] = neterr.short(e, 200)      # 원문 예외 대신 고정 이유(QA VIS-03)
    return out, err


def rule_pools(v):
    """L7 규칙(LBSelectPoolAction)로 가는 Pool: 경로 · 단계 · 조건 요약"""
    out = []
    for r in v.get('rules') or []:
        for a in r.get('actions') or []:
            p = a.get('pool_id') or a.get('pool_path')
            if a.get('type') == 'LBSelectPoolAction' and p:
                c = ', '.join('%s %s' % (m.get('type', '').replace('LB', '').replace('Condition', ''), m.get('uri') or m.get('header_value') or m.get('header_name') or m.get('value') or m.get('source_address') or '') for m in r.get('match_conditions') or [])[:120]
                out.append({'path': p, 'phase': r.get('phase') or '', 'match': c or 'any', 'name': r.get('display_name') or ''})
    return out


def struct(f, x):
    t, svc, vss, poolp, R, src, note = config(f, x)
    gw = svc.get('connectivity_path') or ''
    used = {}
    for v in vss:
        for p in [v.get('pool_path'), v.get('sorry_pool_path')] + [z['path'] for z in rule_pools(v)]:
            if p: used.setdefault(p, []).append(v.get('id') or v.get('display_name'))
    puids = [str(poolp[p].get('unique_id')) for p in used if p in poolp and poolp[p].get('unique_id') and (poolp[p].get('snat_translation') or {}).get('type') != 'LBSnatDisabled']
    run, rerr = runtime(f, x, puids)
    snl = (run.get('snat') or {}).get('pools') if isinstance(run.get('snat'), dict) else None      # LB 전체 SNAT 풀(못 읽으면 None)
    psn = run.get('psnat') if isinstance(run.get('psnat'), dict) else {}
    vst = {r[0]: r[3] for r in (run.get('vs') or {}).get('rows', [])}
    pst = {r[0]: r for r in (run.get('pool') or {}).get('rows', [])}
    hc = {}
    for r in (run.get('hc') or {}).get('rows', []): hc.setdefault(r[0], []).append(r)
    ses = (run.get('ses') or {}).get('rows', []) if isinstance(run.get('ses'), dict) else []
    sbv = {}
    for r in ses: sbv.setdefault(str(r[3]).rsplit(':', 1)[0], []).append(r)      # VIP 주소별로 한 번만 나눈다(세션 수십만 · 가상 서버 수백에서 가상 서버마다 전체를 훑지 않게)
    cur = run.get('cur') if isinstance(run.get('cur'), dict) else {}
    vmid = {}
    for y in walk(f.tree_):
        if y.get('kind') == 'vm': vmid.setdefault(y.get('name'), y['id'])      # 멤버 카드 → VM 개체(두 번 클릭)
    pools = {}
    for p, vids in used.items():
        po = poolp.get(p) or {'path': p, 'display_name': _n(p), 'missing': True}
        sn = po.get('snat_translation') or {}; st = sn.get('type') or ''
        snat = SNAT.get(st, st.replace('LBSnat', '') if st else 'Automap')
        ips = [str(z.get('ip_address') or '') for z in sn.get('ip_addresses') or []]
        if snat == 'Automap':
            L = t.lifs(gw, ('service',)) or t.lifs(gw, ('uplink',)); ips = [str(L[0].get('ip') or '').split('/')[0]] if L and L[0].get('ip') else []
        mons = []
        for mp in po.get('active_monitor_paths') or []:
            m = prof(t, R, mp); ty = m.get('resource_type', '')
            mons.append({'name': m.get('display_name') or _n(mp), 'type': MON_T.get(ty, ty.replace('LB', '').replace('MonitorProfile', '') or '?'), 'port': m.get('monitor_port') or '', 'method': m.get('request_method') or '',
                         'url': m.get('request_url') or '', 'codes': m.get('response_status_codes') or [], 'body': m.get('response_body') or '', 'send': m.get('send') or '', 'receive': m.get('receive') or '',
                         'interval': m.get('interval'), 'fall': m.get('fall_count'), 'rise': m.get('rise_count'), 'timeout': m.get('timeout'), 'path': mp})
        pm = prof(t, R, po.get('passive_monitor_path')) if po.get('passive_monitor_path') else {}
        mem = []
        for m in (po.get('members') or [])[:400]:
            ip = m.get('ip_address') or ''; port = str(m.get('port') or '')
            rows = hc.get('%s:%s' % (ip, port)) or hc.get('%s:0' % ip) or []      # ICMP 모니터는 포트 없이 ip:0
            if not rows and not port: rows = [r for k, L in hc.items() if k.split(':')[0] == ip for r in L][:1]
            r = rows[0] if rows else None; s = r[2]['v'] if r else ''
            try: X = t.locate(ip, nat=False)
            except ValueError: X = {}
            mem.append({'ip': ip, 'port': port, 'name': m.get('display_name') or '', 'weight': m.get('weight', 1), 'admin': m.get('admin_state') or 'ENABLED', 'backup': bool(m.get('backup_member')),
                        'state': s, 'check': r[1] if r else '', 'changed': r[6] if r else '', 'why': r[7] if r and s != 'up' else '', 'fails': r[4] if r else '', 'vm': X.get('vm') or '', 'oid': X.get('vnic') or '', 'vmid': vmid.get(X.get('vm')) or '', 'seg': X.get('seg') or ''})
        su = snat_of(po, snat, ips, snl, psn)
        if su and su['src'] == 'pool' and su['ips']: ips = [z['ip'] for z in su['ips']]      # Automap: Edge가 실제로 쓰는 주소(서비스 인터페이스 추론 대신)
        ps = pst.get(po.get('display_name'))
        pools[p] = {'path': p, 'name': po.get('display_name') or _n(p), 'algo': po.get('algorithm') or 'ROUND_ROBIN', 'snat': snat, 'snat_ips': [i for i in ips if i][:4], 'missing': bool(po.get('missing')),
                    'min_active': po.get('min_active_members'), 'mux': bool(po.get('tcp_multiplexing_enabled')), 'members': mem, 'total': len(po.get('members') or []),
                    'up': sum(1 for z in mem if z['state'] == 'up') if any(z['state'] for z in mem) else None, 'state': ps[1] if ps else None, 'mon': mons,
                    'pmon': {'name': pm.get('display_name') or _n(po.get('passive_monitor_path')), 'max_fails': pm.get('max_fails'), 'timeout': pm.get('timeout')} if po.get('passive_monitor_path') else None, 'used': vids, 'snat_use': su}
    VS = []
    for v in vss:
        k, rt, a, pr = lb_kind(t, v) if R is None else _kind(t, R, v)
        cs, ss = v.get('client_ssl_profile_binding') or {}, v.get('server_ssl_profile_binding') or {}
        def ssl(b, ck):
            if not b: return None
            cp = b.get(ck); c = prof(t, R, cp) if cp else {}; ci = cert_info(c.get('pem_encoded') or '') if c else {}
            sp = prof(t, R, b.get('ssl_profile_path')) if b.get('ssl_profile_path') else {}
            return {'profile': sp.get('display_name') or _n(b.get('ssl_profile_path')), 'cert': c.get('display_name') or _n(cp), 'cn': ci.get('cn', ''), 'exp': ci.get('exp'),
                    'auth': b.get('client_auth') or b.get('server_auth') or '', 'protocols': sp.get('protocols') or []}
        pp = v.get('lb_persistence_profile_path') or ''; pe = prof(t, R, pp) if pp else {}
        acl = v.get('access_list_control') or {}
        ip, ports = v.get('ip_address') or '', [str(z) for z in v.get('ports') or []]
        mine = V.ses_match(sbv.get(ip, []), ip, ports)
        l7r = [r for r in mine if str(r[0]).startswith('l7')]; l4r = [r for r in mine if not str(r[0]).startswith('l7')]
        VS.append({'id': v.get('id') or v.get('display_name'), 'path': v.get('path') or '', 'name': v.get('display_name') or v.get('id'), 'vip': ip, 'ports': ports, 'enabled': v.get('enabled', True),
                   'state': vst.get(v.get('display_name')), 'kind': k, 'kind_name': LB_KIND[k], 'l7': k in ('l7http', 'ssl_off', 'ssl_e2e'), 'tls_client': k in ('ssl_off', 'ssl_e2e', 'ssl_pass'),
                   'tls_server': k in ('ssl_e2e', 'ssl_pass'), 'tls_end': k in ('ssl_off', 'ssl_e2e'), 'pass_rule': pr,
                   'app': {'name': a.get('display_name') or (_n(v.get('application_profile_path')) if v.get('application_profile_path') else 'default-tcp-lb-app-profile'), 'type': rt.replace('LB', '').replace('Profile', ''),
                           'xff': a.get('x_forwarded_for') or '', 'idle': a.get('idle_timeout'), 'close': a.get('close_timeout'), 'read': bool(a)},
                   'cssl': ssl(cs, 'default_certificate_path'), 'sssl': ssl(ss, 'client_certificate_path'),
                   'persist': {'name': pe.get('display_name') or _n(pp), 'type': PER_T.get(pe.get('resource_type'), '?'), 'cookie': pe.get('cookie_name') or '', 'mode': pe.get('cookie_mode') or '', 'timeout': pe.get('timeout')} if pp else None,
                   'pool': v.get('pool_path') or '', 'sorry': v.get('sorry_pool_path') or '', 'rules': rule_pools(v), 'maxconn': v.get('max_concurrent_connections'), 'maxrate': v.get('max_new_connection_rate'),
                   'alog': {'on': bool(v.get('access_log_enabled')), 'sig': bool(v.get('log_significant_event_only')), 'acl': {'on': bool(acl.get('enabled')), 'action': acl.get('action') or '', 'group': _n(acl.get('group_path'))} if acl else None},
                   'ses': {'read': 'ses' not in rerr, 'l4': len(l4r), 'l7': len(l7r), 'rows': (l7r or l4r)[:SES_SAMPLE]},
                   'cur': cur.get(v.get('display_name')) if 'cur' not in rerr else None})      # 현재 세션 수(virtual-servers stats Cur). 못 읽으면 None
    VS.sort(key=lambda z: (z['pool'] or '~', z['name']))
    md, why, sif = mode(t, gw, [poolp[p] for p in used if p in poolp])
    eo = {y.get('ip'): y['id'] for y in walk(f.tree_) if y.get('kind') == 'edge'}
    gname = t.names.get(gw, _n(gw)) if gw else ''
    srs = [y for y in walk(f.tree_) if y.get('kind') == 'sr' and gname and re.sub(r'^SR-', '', y.get('name') or '') == gname]
    sr = sorted(srs, key=lambda y: (y.get('edge') != x.get('edge'), y.get('ha') != 'Active'))[:1]      # LB 카드 → 게이트웨이(이 LB가 있는 Edge의 SR 먼저)
    edges = sorted((ha_edge(f, y, ename(f, y['edge']), eo.get(y['edge'], '')) for y in walk(f.tree_) if y.get('kind') == 'lb' and y.get('name') == x['name']), key=lambda z: z['ha'] != 'Active')
    # 이 Edge가 LB 상태를 하나도 돌려주지 않으면(오류 없음 · 빈 표) 지금은 이 Edge가 Standby일 수 있다. HA 역할은 마지막 동기화 값이므로 다른 Edge의 같은 LB를 안내한다
    empty = None
    if VS and any(v.get('enabled', True) for v in vss) and 'vs' not in rerr and not (run.get('vs') or {}).get('rows'):
        peer = next((e for e in edges if e['id'] != x['id']), None)
        empty = {'peer': peer['id'] if peer else '', 'peer_name': peer['name'] if peer else ''}
    return {'lbs': {'svc': {'name': svc.get('display_name') or x['name'], 'path': svc.get('path') or '', 'size': svc.get('size') or x.get('size') or '', 'enabled': svc.get('enabled', True), 'gw': gw, 'gw_name': t.names.get(gw, _n(gw)),
                            't0': (t.t1p.get(gw) or {}).get('tier0_path', ''), 'mode': md, 'why': why, 'sif': sif, 'edges': edges, 'id': x['id'], 'edge_id': eo.get(x.get('edge'), ''), 'sr_id': sr[0]['id'] if sr else '',
                            'err_level': svc.get('error_log_level') or '', 'snat': snat_lb(snl, pools)},
                    'vs': VS, 'pools': pools, 'src': src, 'note': note, 'rerr': rerr, 'cfgerr': (R.err if R else [])[:6], 'empty': empty, 'at': int(time.time())}}


def _ipset(L):
    """'192.0.2.3-192.0.2.6' · '10.0.0.1' · CIDR → 주소 집합(범위는 최대 1024개)"""
    import ipaddress as ia
    out = set()
    for z in L or []:
        z = str(z or '').strip()
        try:
            if '-' in z:
                a, b = (ia.ip_address(q.strip()) for q in z.split('-', 1)); n = int(b) - int(a)
                if 0 <= n < 1024: out |= {str(ia.ip_address(int(a) + i)) for i in range(n + 1)}
            elif '/' in z:
                N = ia.ip_network(z, strict=False)
                if N.num_addresses <= 1024: out |= {str(h) for h in N}
            elif z: out.add(str(ia.ip_address(z)))
        except ValueError: pass
    return out


def snat_of(po, snat, ips, snl, psn):
    """Pool 하나의 SNAT 사용량. 1) Pool 명령(get load-balancer <lb> pool <uuid> snat-pools) 결과 2) 그 명령을 못 읽었으면 LB 전체 목록에서 주소가 같은 SNAT 풀(추론, src 'address').
    SNAT를 쓰지 않으면 None. {src, pools, ips:[{ip, alloc, pct, pool}], alloc, range, pct, factor, shared, err}"""
    if snat == 'Disabled': return None
    u = str(po.get('unique_id') or ''); r = psn.get(u) if u else None; src, err = '', ''
    if r and 'pools' in r: L = r['pools']; src = 'pool'
    else:
        err = (r or {}).get('err', '') if r else ''
        want = _ipset([z.get('ip_address') for z in (po.get('snat_translation') or {}).get('ip_addresses') or []]) if snat == 'IP pool' else set(i for i in ips if i)
        L = [p for p in snl or [] if want and {z['ip'] for z in p['ips']} == want][:1]; src = 'address' if L else ''
    if not L: return {'src': '', 'pools': [], 'ips': [], 'alloc': None, 'range': None, 'pct': None, 'factor': None, 'err': err or ('SNAT pools not read' if snl is None else 'No matching SNAT pool on the Edge')}
    s = V.snat_sum(L)
    return {'src': src, 'pools': [p['name'] for p in s['pools']], 'ips': [dict(z, pool=p['name']) for p in s['pools'] for z in p['ips']], 'alloc': s['alloc'],
            'range': next((p['range'] for p in s['pools'] if p['range']), None), 'pct': s['pct'], 'factor': s['factor'], 'err': err}


def snat_lb(snl, pools):
    """LB 카드 · 상세의 SNAT 요약: SNAT 풀(같은 이름은 한 번) · SNAT IP · 할당 포트 · 가장 높은 사용률, SNAT 풀을 함께 쓰는 Pool"""
    if snl is None: return {'read': False}
    s = V.snat_sum(snl); by = {}
    for p in pools.values():
        for n in ((p.get('snat_use') or {}).get('pools') or []): by.setdefault(n, []).append(p['name'])
    return {'read': True, 'pools': [{'name': p['name'], 'ips': p['ips'], 'alloc': p['alloc'], 'range': p['range'], 'pct': p['pct'], 'factor': p['factor'], 'random': p['random'], 'used': by.get(p['name'], [])} for p in s['pools']],
            'ips': s['ips'], 'alloc': s['alloc'], 'pct': s['pct'], 'factor': s['factor']}


def ha_edge(f, y, name, eid):
    """LB 카드의 Edge 한 줄: 지금 Manager HA(edgesr.ha_now, 8초 캐시). 못 읽으면 동기화 값과 그 시각(HA-STALE-N1)"""
    import edgesr
    try: h = edgesr.ha_now(f, y)
    except Exception as e: h = {'now': y.get('ha') or '', 'synced': y.get('ha') or '', 'src': 'sync', 'why': neterr.short(e, 160), 'changed': False, 'sync_t': (getattr(f, 'tree_', None) or {}).get('t')}
    return {'name': name, 'ha': h.get('now') or y.get('ha') or '?', 'ha_sync': h.get('synced') or y.get('ha') or '', 'ha_src': h.get('src') or 'sync', 'ha_t': h.get('sync_t'), 'ha_why': h.get('why') or '',
            'ha_changed': bool(h.get('changed')), 'id': y['id'], 'eid': eid}


def _kind(t, R, v):
    """동기화 프로필 대신 방금 읽은 애플리케이션 프로필로 종류를 정한다(lb_kind 와 같은 규칙)"""
    class _T: pass
    z = _T(); ap = v.get('application_profile_path') or ''; z.profp = {ap: R.get(ap)} if ap else {}
    return lb_kind(z, v)
