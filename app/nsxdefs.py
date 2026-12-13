"""NSX 알람 정의(GET /api/v1/events)를 판정 기준으로 쓴다.

점검(Health Check) · 기간 수집(Timed Collection) · 알림 규칙 편집기가 같은 기준을 본다. 고객이 NSX에서 기준값을 바꿨으면
그 값을 따르고, 정의를 읽지 못했으면 문서상 기본값으로 판정하면서 그렇다고 밝힌다.
읽기만 한다(GET). 인벤토리 동기화 때 새로 읽고, 결과는 저장해 재시작 뒤에도 쓴다.
"""
import re, threading, time

# 문서상 기본값(NSX 4.2 알람 카탈로그). 2026-12-05 NSX 4.2.3 GET /api/v1/events 324개 정의에서 같은 값임을 확인했다
DOC = {
    'edge_health.edge_cpu_usage_high': ('MEDIUM', 80), 'edge_health.edge_cpu_usage_very_high': ('CRITICAL', 90),            # 서비스(비 Datapath) 코어, KB 368272
    'edge_health.edge_datapath_cpu_high': ('MEDIUM', 80), 'edge_health.edge_datapath_cpu_very_high': ('CRITICAL', 95),      # DPDK 코어
    'edge_health.edge_memory_usage_high': ('MEDIUM', 80), 'edge_health.edge_memory_usage_very_high': ('CRITICAL', 90),
    'edge_health.edge_disk_usage_high': ('MEDIUM', 80), 'edge_health.edge_disk_usage_very_high': ('CRITICAL', 90),
    'edge_health.edge_datapath_mempool_high': ('MEDIUM', 85),
    'manager_health.manager_cpu_usage_high': ('MEDIUM', 90), 'manager_health.manager_cpu_usage_very_high': ('CRITICAL', 95),
    'manager_health.manager_memory_usage_high': ('MEDIUM', 90), 'manager_health.manager_memory_usage_very_high': ('CRITICAL', 95),
    'manager_health.manager_disk_usage_high': ('MEDIUM', 80), 'manager_health.manager_disk_usage_very_high': ('CRITICAL', 90),
    'distributed_firewall.dfw_cpu_usage_very_high': ('CRITICAL', 75), 'load_balancer.lb_cpu_very_high': ('MEDIUM', 95),
    # Gateway firewall 흐름 표 사용률(Health Check 게이트웨이 세션 표). 2026-12-06 NSX 4.2.3 GET /api/v1/events 실측: high MEDIUM 80, exceeded CRITICAL 98
    'gateway_firewall.tcp_half_open_flow_count_high': ('MEDIUM', 80), 'gateway_firewall.tcp_half_open_flow_count_exceeded': ('CRITICAL', 98),
    'gateway_firewall.udp_flow_count_high': ('MEDIUM', 80), 'gateway_firewall.udp_flow_count_exceeded': ('CRITICAL', 98),
    'gateway_firewall.icmp_flow_count_high': ('MEDIUM', 80), 'gateway_firewall.icmp_flow_count_exceeded': ('CRITICAL', 98),
    'gateway_firewall.ip_flow_count_high': ('MEDIUM', 80), 'gateway_firewall.ip_flow_count_exceeded': ('CRITICAL', 98),
}
# 판정 묶음 → (높음 정의, 매우 높음 정의). 정의가 하나뿐인 묶음은 두 번째가 None
KEYS = {
    'edge.service': ('edge_health.edge_cpu_usage_high', 'edge_health.edge_cpu_usage_very_high'),
    'edge.dpdk': ('edge_health.edge_datapath_cpu_high', 'edge_health.edge_datapath_cpu_very_high'),
    'edge.mem': ('edge_health.edge_memory_usage_high', 'edge_health.edge_memory_usage_very_high'),
    'edge.disk': ('edge_health.edge_disk_usage_high', 'edge_health.edge_disk_usage_very_high'),
    'edge.mempool': ('edge_health.edge_datapath_mempool_high', None),
    'mgr.cpu': ('manager_health.manager_cpu_usage_high', 'manager_health.manager_cpu_usage_very_high'),
    'mgr.mem': ('manager_health.manager_memory_usage_high', 'manager_health.manager_memory_usage_very_high'),
    'mgr.disk': ('manager_health.manager_disk_usage_high', 'manager_health.manager_disk_usage_very_high'),
    'gfw.half': ('gateway_firewall.tcp_half_open_flow_count_high', 'gateway_firewall.tcp_half_open_flow_count_exceeded'),
    'gfw.udp': ('gateway_firewall.udp_flow_count_high', 'gateway_firewall.udp_flow_count_exceeded'),
    'gfw.icmp': ('gateway_firewall.icmp_flow_count_high', 'gateway_firewall.icmp_flow_count_exceeded'),
    'gfw.ip': ('gateway_firewall.ip_flow_count_high', 'gateway_firewall.ip_flow_count_exceeded'),
}
SEV = {'LOW': 'info', 'MEDIUM': 'warning', 'HIGH': 'critical', 'CRITICAL': 'critical'}      # NSX 심각도 → Lynceus(Info · Warning · Critical)
DIAG = {'info': 'info', 'warning': 'warn', 'critical': 'bad'}                                 # Health Check 심각도
SEVTXT = {'info': 'Info', 'warning': 'Warning', 'critical': 'Critical'}


def px_of(i):
    """개체 ID의 NSX 인스턴스 표시(n2~ 등). 첫 NSX는 ''"""
    m = re.match(r'^(n[^~]{1,8}~)', str(i or ''))
    return m.group(1) if m else ''


class Defs:
    def __init__(self, store=None):
        self.s, self.lk = store, threading.Lock()
        self.c = {}      # px → {'t', 'defs': {id: {...}}, 'err', 'name'}
        try: self.c = (store.get('nsxdefs') or {}) if store else {}
        except Exception: self.c = {}

    # ── 읽기
    @staticmethod
    def parse(L):
        out = {}
        for x in L or []:
            i = x.get('id') or '%s.%s' % (x.get('feature_name', ''), x.get('event_type', ''))
            if i in DOC or i.startswith(('edge_health.', 'manager_health.', 'gateway_firewall.')):
                try: th = float(x['threshold']) if x.get('threshold') is not None else None
                except (TypeError, ValueError): th = None
                out[i] = {'severity': str(x.get('severity') or '').upper(), 'threshold': th, 'sensitivity': x.get('sensitivity'), 'disabled': bool(x.get('is_disabled'))}
        return out

    def read(self, f, name=''):
        """Fabric 하나(NSX 한 대)의 알람 정의를 읽어 저장한다. 실패하면 이전 값을 지우지 않고 오류만 남긴다"""
        px = getattr(f, 'px', '') or ''
        try:
            j = f.nsx.get('/api/v1/events')      # 페이지 나눔 인자(page_size)를 주면 400: 한 번에 전부 온다
            L = j.get('results') or []
            if not L: raise RuntimeError('NSX returned no alarm definitions')
            d = {'t': time.time(), 'defs': self.parse(L), 'err': '', 'name': name, 'n': len(L)}
        except Exception as e:
            old = self.c.get(px) or {}
            d = dict(old, err=str(e)[:200] or type(e).__name__, terr=time.time(), name=name or old.get('name', ''))
        with self.lk: self.c[px] = d
        self._save(); return d

    def refresh(self, hub):
        """인벤토리 동기화 뒤: 등록한 NSX마다 읽는다"""
        fabs = getattr(hub, 'fabs', None) or [hub]
        for f in fabs:
            nm = hub.name(f) if hasattr(hub, 'name') and hasattr(hub, 'fabs') else ''
            self.read(f, nm)
        return self.summary()

    def ensure(self, f, age=86400):
        """점검처럼 NSX에 이미 묻는 곳에서: 읽은 적이 없거나 오래됐으면 한 번 읽는다"""
        px = getattr(f, 'px', '') or ''; d = self.c.get(px) or {}
        if (not d.get('t') or time.time() - d['t'] > age) and time.time() - (d.get('terr') or 0) > 300: self.read(f)

    def _save(self):
        if self.s:
            try: self.s.put('nsxdefs', self.c)
            except Exception: pass

    # ── 판정 기준
    def one(self, i, px=''):
        """정의 하나: {'id','threshold','sev','disabled','src'} — src 'nsx'(읽은 값) · 'default'(읽지 못해 문서 기본값)"""
        d = self.c.get(px) or {}
        z = (d.get('defs') or {}).get(i)
        if z and z.get('threshold') is not None:
            return {'id': i, 'threshold': z['threshold'], 'sev': SEV.get(z['severity'], 'warning'), 'nsxsev': z['severity'], 'disabled': z['disabled'], 'src': 'nsx', 't': d.get('t')}
        s, th = DOC.get(i, ('MEDIUM', None))
        return {'id': i, 'threshold': th, 'sev': SEV[s], 'nsxsev': s, 'disabled': False, 'src': 'default', 'err': d.get('err') or ('Not read yet' if not d.get('t') else 'Not defined in this NSX')}

    def lim(self, key, px=''):
        """판정 묶음의 기준: {'w': 경고 시작값, 'b': 위험 시작값, 'levels': [(값, 심각도, 정의)], 'src', 'text'}.
        NSX에서 끈 정의는 levels에서 빠진다(끔 표시는 text에 남긴다). w · b 는 심각도 순서대로 정리한 값(없으면 None)"""
        a, b = KEYS[key]; D = [self.one(i, px) for i in (a, b) if i]
        lv = sorted([(z['threshold'], z['sev'], z) for z in D if not z['disabled'] and z['threshold'] is not None], key=lambda t: t[0])
        w = next((v for v, s, _ in lv if s in ('warning', 'info')), None); c = next((v for v, s, _ in lv if s == 'critical'), None)
        src = 'nsx' if all(z['src'] == 'nsx' for z in D) else 'default'
        return {'key': key, 'w': w, 'b': c, 'levels': [(v, s, z['id']) for v, s, z in lv], 'defs': D, 'src': src, 'text': self.text(D)}

    @staticmethod
    def text(D):
        """화면에 보일 근거: 'NSX alarm definition edge_cpu_usage_very_high: 90% (Critical)'"""
        out = []      # (형식 종류, 값): 화면 번역(ko.js)은 문장 틀 전체로 맞추므로 정의 1~2개의 조합마다 틀을 따로 둔다
        for z in D:
            n = z['id'].split('.', 1)[-1]
            if z['disabled']: out.append(('d', (n,)))
            elif z['threshold'] is not None: out.append(('t', (n, '%g' % z['threshold'], SEVTXT[z['sev']])))
        F = {'t': 'NSX alarm definition %s: %s%% (%s)', 'd': 'NSX alarm definition %s: disabled in NSX',
             'tt': 'NSX alarm definition %s: %s%% (%s); NSX alarm definition %s: %s%% (%s)', 'td': 'NSX alarm definition %s: %s%% (%s); NSX alarm definition %s: disabled in NSX',
             'dt': 'NSX alarm definition %s: disabled in NSX; NSX alarm definition %s: %s%% (%s)', 'dd': 'NSX alarm definition %s: disabled in NSX; NSX alarm definition %s: disabled in NSX'}
        k = ''.join(a for a, _ in out[:2]); t = F[k] % sum((v for _, v in out[:2]), ()) if k else ''
        if any(z['src'] == 'default' for z in D):
            e = next((z.get('err') for z in D if z.get('err')), '') or 'Not read yet'
            t = ('%s. NSX alarm definitions have not been read yet (they are read at the next inventory sync), so the documented NSX defaults are used' % t if e == 'Not read yet'
                 else '%s. Not defined in this NSX, so the documented NSX default is used' % t if e == 'Not defined in this NSX'
                 else '%s. NSX alarm definitions could not be read (%s), so the documented NSX defaults are used' % (t, e))
        return t

    def judge(self, key, v, px=''):
        """값 하나 판정 → (심각도 'warning'·'critical'·None, 걸린 정의 id)"""
        L = self.lim(key, px); hit = None
        for th, s, i in L['levels']:
            if v >= th: hit = (s, i)
        return hit or (None, None)

    def summary(self):
        """알림 편집기 · 화면용: 판정 묶음별 기준과 읽은 상태"""
        out = {'inst': {px: {'t': d.get('t'), 'err': d.get('err', ''), 'name': d.get('name', ''), 'n': d.get('n')} for px, d in self.c.items()}, 'keys': {}}
        def one(px):
            o = {}
            for k in KEYS:
                L = self.lim(k, px); o[k] = {'w': L['w'], 'b': L['b'], 'src': L['src'], 'text': L['text'], 'levels': L['levels']}
            return o
        out['keys'] = one('')
        out['by'] = {px: one(px) for px in self.c if px}      # 두 번째 NSX부터(n2~ …): 개체 ID 앞 표시로 고른다
        return out


def key_of(metric, kind=''):
    """메트릭 이름(또는 '@묶음') · 개체 종류 → 판정 묶음. NSX 알람 정의가 없는 메트릭은 None"""
    m = str(metric or '')
    if m.startswith('@'): m = m[1:] + ' 0 %' if m[1:] in ('DPDK core', 'Service core') else m[1:]
    if re.match(r'^DPDK core \d+ %$', m) or m == 'DPDK max %': return 'edge.dpdk'
    if re.match(r'^Service core \d+ %$', m) or m == 'Service max %': return 'edge.service'
    if kind == 'edge':
        if m in ('Memory used %', 'Memory %'): return 'edge.mem'
        if re.match(r'^Disk .*%$', m): return 'edge.disk'
    if kind == 'mgr':
        if m in ('Memory used %', 'Memory %'): return 'mgr.mem'
        if re.match(r'^Disk .*%$', m): return 'mgr.disk'
    return None


DEFS = Defs()      # 서버가 저장소를 붙인 것으로 바꾼다(server.py). 테스트 · 단독 실행은 문서 기본값


# Edge 사용률 판정 기준의 단일 원천(QA ACC-09). Edge 배지(ectopo) · Home 환경 지도(envmap) · 개체 진단(objparse) · Health Check(diag.njudge)가
# 모두 같은 NSX 알람 정의(고객이 NSX 에서 바꾼 값 포함)를 쓴다. 화면마다 숫자를 따로 두지 않는다.
EDGE_KEYS = {'dp': 'edge.dpdk', 'sv': 'edge.service', 'mem': 'edge.mem', 'pool': 'edge.mempool'}


def edge_th(px=''):
    """{'dp' | 'sv' | 'mem' | 'pool': (경고 시작값, 위험 시작값 또는 None, 근거 문장)} — DEFS.lim 그대로"""
    out = {}
    for k, key in EDGE_KEYS.items():
        L = DEFS.lim(key, px); out[k] = (L['w'], L['b'], L['text'])
    return out


def sev_of(v, w, b):
    """값 · 경고 시작값 · 위험 시작값 → 'bad' | 'warn' | None. 경고 · 위험을 따로 본다:
    NSX 에서 경고(high) 정의를 끄고 위험(very_high)만 켠 경우(w None)에도 위험은 판정한다(QA RCK-02)"""
    if v is None: return None
    if b is not None and v >= b: return 'bad'
    if w is not None and v >= w: return 'warn'
    return None


def edge_sev(k, v, px=''):
    """값 하나 → ('bad' | 'warn' | None, 경고 시작값, 위험 시작값). 꺼진 정의(None)는 그 단계만 판정하지 않는다"""
    w, b, _ = edge_th(px)[k]
    return sev_of(v, w, b), w, b
