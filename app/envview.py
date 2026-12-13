"""홈 › 환경 지도 — 큰 환경 · 여러 인스턴스(NSX Manager · vCenter)용 보기. 재료는 envmap.build() 결과 하나(장비 호출 없음).

첫 화면은 '그림 전체'가 아니라 '어디가 문제인가':
  sum    인스턴스 카드(NSX · vCenter: 이름 · 버전 · 연결 · 개체 수 · 상태별 개수) + 지금 봐야 할 개체(모든 인스턴스, 심각부터) + Home 개수
  map    한 인스턴스의 지도. 작은 인스턴스(FULL 이하)는 지금처럼 다 펼치고, 큰 인스턴스는 단계적 확대:
           NSX     Manager · vCenter → Tier-0 → (Tier-1 · 세그먼트 · LB 는 Tier-0 마다 개수 타일) · Edge 클러스터 · 호스트 클러스터 타일
           vCenter 데이터센터(DC_MAX 개, 나머지 타일) → 클러스터(노드 예산 안) → (호스트 · VM 개수 타일)
         문제 개체(심각 · 경고 · 유지 보수 · 근거 있는 알 수 없음)와 그 위 경로만 하나씩 그린다(PIN_MAX). focus(검색 · 목록에서 고른 개체)도 경로와 함께.
         open = 지도에서 펼친 타일(OPEN_MAX 까지, 나머지는 '+N' 타일), root = 범위(Tier-0 하나 · 데이터센터 · 클러스터)
  kids   타일 하나의 구성원 목록(문제 먼저 · 이름 검색 · 상태 필터 · 페이지)
  find   이름 · IP · 서브넷 검색(모든 인스턴스, VM 포함) → 그 개체가 있는 지도 범위와 경로
  verdict 개체 머리 한 줄 판정(LVerdict)에 필요한 근거만(개체 id · SR · LB 이름으로)
서버는 수천 개를 한 번에 내려보내지 않는다: map 응답의 노드 수는 NODE_MAX 이하로 묶인다(타일 · '+N'). vCenter 지도는 데이터센터도
DC_MAX 개만 그리고 나머지는 타일, 데이터센터마다 그리는 클러스터 수는 NODE_BASE 예산 안에서 줄인다.
"""
import re
import threading
import time

FULL = 90        # 한 인스턴스의 지도 개체(노드가 될 것) 수가 이 이하이면 다 펼친다(예: NSX 1 · Tier-1 3인 작은 환경)
PIN_MAX = 30     # 요약 보기에서 하나씩 그리는 문제 개체 수(위 경로 제외). 넘으면 '그리지 않은 문제 N' + 목록
OPEN_MAX = 40    # 타일 하나를 지도에서 펼칠 때 그리는 최대 수(문제 먼저). 나머지는 '+N' 타일
T0_MAX = 6       # 요약 보기에서 하나씩 그리는 Tier-0 수(문제 · 경로가 있는 것 먼저). 나머지는 'Tier-0 +N' 타일
CL_MAX = 12      # Edge 클러스터 · 호스트 클러스터 수 한도(같은 방식)
SMALL_GRP = 8    # 요약 보기에서도 구성원이 이 이하인 묶음(Edge 클러스터 등)은 펼친다
DC_MAX = 8       # vCenter 지도에서 하나씩 그리는 데이터센터 수(문제가 있는 것 먼저). 나머지는 '데이터센터 +N' 타일
OPEN_TILES = 6   # 한 번에 펼쳐 둘 수 있는 타일 수(마지막에 펼친 것부터). 화면(envmap.js)도 같은 수로 묶는다
NODE_BASE = 160  # 펼친 타일 없이 그리는 지도의 노드 예산: 데이터센터가 많으면 데이터센터마다 그리는 클러스터 수를 줄인다(나머지는 타일)
NODE_MAX = NODE_BASE + OPEN_TILES * (OPEN_MAX + 1)      # map 응답 노드 수의 상한(펼친 타일 OPEN_TILES 개가 OPEN_MAX 씩 + '+N')
ATT_MAX = 60     # 지금 봐야 할 개체 목록(첫 화면) 최대 행
PAGE = 50
RANK = {'bad': 0, 'warn': 1, 'maint': 2, 'unk': 3, 'nc': 4, 'ok': 5}
PROB = ('bad', 'warn', 'maint', 'unk')
ST = ('bad', 'warn', 'unk', 'maint', 'nc', 'ok')


def sv(d, i):
    """개체 상태: 근거가 있으면 그 최악, 확인 기록만 있으면 ok, 둘 다 없으면 nc(아직 점검하지 않음 — 회색 알 수 없음)"""
    s = (d.get('st') or {}).get(i)
    if s: return s
    return 'ok' if i in (d.get('seen') or {}) else 'nc'


class Ix:
    """build() 결과 하나를 인스턴스 · 부모 단위로 묶은 색인(한 번 만들고 요청마다 다시 쓴다)"""
    def __init__(self, d, tr=None):
        t0_ = time.time()
        self.d, tr = d, tr or {}
        self.o = {}          # id → 레코드 {id, kind, name, sub, inst|vc, up, ip, st, ...}
        self.kids = {}       # 묶음 key → [id] (타일 구성원)
        self.insts = {}      # px → 카드 레코드
        self.vcs = {}        # vid → 카드 레코드
        I = d.get('insts') or [{'px': '', 'name': d.get('manager') or 'NSX', 'manager': d.get('manager'), 'version': d.get('version')}]
        for i in I:
            px = i.get('px') or ''
            self.insts[px] = {'px': px, 'name': i.get('name') or i.get('manager') or 'NSX', 'manager': i.get('manager') or '', 'version': i.get('version') or '', 't': i.get('t'), 'err': i.get('err') or '',
                              'synced': i.get('synced', True), 'vcs': [], 't0': [], 'ecl': [], 'mgr': []}
        def ins(px): return self.insts.get(px) or self.insts.setdefault(px, {'px': px, 'name': px.strip('~') or 'NSX', 'manager': '', 'version': '', 't': None, 'err': '', 'synced': True, 'vcs': [], 't0': [], 'ecl': [], 'mgr': []})
        def add(r): self.o[r['id']] = r; r['st'] = sv(d, r['id']); return r
        def kid(k, i): self.kids.setdefault(k, []).append(i)
        for px, z in self.insts.items(): add({'id': px + 'mgrc', 'kind': 'mgrc', 'name': 'NSX Manager cluster', 'inst': px, 'up': ''})
        for m in d.get('mgr') or []:
            px = m.get('inst') or ''; ins(px)['mgr'].append(m['id']); add({'id': m['id'], 'kind': 'mgr', 'name': m['name'], 'ip': m.get('ip', ''), 'inst': px, 'up': px + 'mgrc', 'go': m['id']})
        for v in d.get('vcs') or []:
            px = v.get('inst') or ''; ins(px)['vcs'].append(v['vc'])
            add({'id': v['id'], 'kind': 'vc', 'name': v['name'], 'inst': px, 'vc': v['vc'], 'up': '', 'ver': v.get('ver') or '', 'err': v.get('err') or ''})
            self.vcs[v['vc']] = {'vid': v['vc'], 'id': v['id'], 'name': v['name'], 'ver': v.get('ver') or '', 'inst': px, 'err': v.get('err') or '', 'dcs': {}, 'hosts': 0, 'vms': 0, 'on': 0, 'cl': 0}
        G = {g['id']: g for g in d.get('gw') or []}
        self.t0of = {}
        for g in d.get('gw') or []:
            px = g.get('inst') or ''
            t0 = ('gw:' + px + g['t0']) if g['kind'] == 't1' and g.get('t0') and ('gw:' + px + g['t0']) in G else ''
            self.t0of[g['id']] = g['id'] if g['kind'] == 't0' else t0
            act = [e for e in g.get('edges') or [] if re.search('active', e.get('ha') or '', re.I)]
            add({'id': g['id'], 'kind': g['kind'], 'name': g['name'], 'inst': px, 'up': t0 if g['kind'] == 't1' else '', 'ha': g.get('ha') or '', 'edges': g.get('edges') or [], 'lbs': g.get('lbs') or [], 'act': [e['edge'] for e in act], 'nseg': 0, 'lr': g.get('lr') or ''})
            if g['kind'] == 't0': ins(px)['t0'].append(g['id'])
            else: kid(('t1', t0 or 'none:' + px), g['id'])
        for s in d.get('seg') or []:
            px = s.get('inst') or ''; top = self.t0of.get(s.get('gw') or '', '') or 'none:' + px
            add({'id': s['id'], 'kind': 'seg', 'name': s['name'], 'inst': px, 'up': s.get('gw') or '', 'vlan': s.get('vlan') or '', 'subnet': s.get('subnet') or '', 'ports': s.get('ports') or 0, 'nvm': len(s.get('vms') or [])})
            kid(('seg', top), s['id'])
            if s.get('gw') in self.o: kid(('segg', s['gw']), s['id']); self.o[s['gw']]['nseg'] += 1
        for l in d.get('lbs') or []:
            px = l.get('inst') or ''; top = self.t0of.get(l.get('gw') or '', '') or 'none:' + px
            add({'id': l['id'], 'kind': 'lb', 'name': l['name'], 'inst': px, 'up': l.get('gw') or '', 'vs': l.get('vs') or 0, 'vs_on': l.get('vs_on') or 0, 'size': l.get('size') or ''})
            kid(('lb', top), l['id'])
            if l.get('gw') in self.o: kid(('lbg', l['gw']), l['id'])
        for c in d.get('ecl') or []:
            E = c.get('edges') or []
            px = (E[0].get('inst') if E else '') or ''
            cid = 'ecl:' + px + (c.get('name') or '')
            add({'id': cid, 'kind': 'ecl', 'name': c.get('name') or '(no cluster)', 'inst': px, 'up': '', 'n': len(E)})
            ins(px)['ecl'].append(cid)
            for e in E:
                a = sum(1 for z in e.get('srs') or [] if re.search('active', z.get('ha') or '', re.I))
                add({'id': e['id'], 'kind': 'edge', 'name': e['name'], 'ip': e.get('ip', ''), 'inst': px, 'up': cid, 'go': e['id'], 'size': e.get('size') or '', 'etype': e.get('etype') or '', 'core': e.get('core'), 'mem': e.get('mem'), 'tun': e.get('tun'),
                     'sra': a, 'srs': len(e.get('srs') or []), 'srl': ['%s %s' % (z.get('name'), z.get('ha')) for z in e.get('srs') or []]})
                kid(('edge', cid), e['id'])
        self.hostof = d.get('hostof') or {}
        vm = {}      # (vid, cluster) → [VM 개체]
        for h in tr.get('hosts') or []:
            for c in h.get('children') or []:
                if c.get('kind') == 'vm': vm.setdefault((h.get('vc') or '', h.get('cluster') or '?'), []).append((c, h))
        self.vm = {}
        for c in d.get('hc') or []:
            vid = c.get('vc') or ''; H = c.get('hosts') or []
            dc = next((h.get('dc') for h in H if h.get('dc')), '') or ''
            V = self.vcs.get(vid)
            px = V['inst'] if V else ((H[0].get('inst') if H else '') or '')
            dcid = 'dc:%s:%s' % (vid, dc)
            cid = 'hcl:%s:%s:%s' % (vid, dc, c.get('name') or '?')
            L = vm.get((vid, c.get('name') or '?'), [])
            on = sum(1 for z, _ in L if z.get('on'))
            if V is not None:
                if dcid not in self.o: add({'id': dcid, 'kind': 'dc', 'name': dc, 'vc': vid, 'up': V['id'], 'inst': px}); V['dcs'][dcid] = []
                V['dcs'][dcid].append(cid); V['hosts'] += len(H); V['vms'] += len(L); V['on'] += on; V['cl'] += 1
            add({'id': cid, 'kind': 'hcl', 'name': c.get('name') or '?', 'vc': vid, 'dc': dc, 'up': dcid if V is not None else '', 'inst': px, 'n': len(H), 'tn': sum(1 for h in H if h.get('nsx')), 'vms': len(L), 'on': on})
            self.vm[cid] = L
            for h in H:
                add({'id': h['id'], 'kind': 'host', 'name': h['name'], 'ip': h.get('ip', ''), 'inst': px, 'vc': vid, 'up': cid, 'go': h['id'], 'mm': bool(h.get('mm')), 'nsx': bool(h.get('nsx')), 'state': h.get('state') or '',
                     'cpu': h.get('cpu'), 'mem': h.get('mem'), 'vms': h.get('vms') or 0})
                if h.get('mm') and self.o[h['id']]['st'] in ('ok', 'nc', 'unk'): self.o[h['id']]['st'] = 'maint'
                kid(('host', cid), h['id'])
        # 묶음 레코드(클러스터 · 데이터센터)의 상태 = 구성원 최악(자기 근거가 있으면 그것과 함께)
        for k, L in self.kids.items():
            if k[0] in ('edge', 'host') and k[1] in self.o:
                r = self.o[k[1]]; r['st'] = worst([r['st']] + [self.o[i]['st'] for i in L]) if r['st'] != 'nc' else worst([self.o[i]['st'] for i in L])
        for V in self.vcs.values():
            for dcid, C in V['dcs'].items(): self.o[dcid]['st'] = worst([self.o[c]['st'] for c in C])
        self.ms = round((time.time() - t0_) * 1000, 1)

    # ── 공통
    def by(self, ids):
        b = {}
        for i in ids:
            s = self.o[i]['st'] if i in self.o else 'nc'; b[s] = b.get(s, 0) + 1
        return b

    def path(self, i):
        """위 경로(자기 포함, 위에서 아래로)"""
        P, n = [], 0
        while i and i in self.o and n < 8: P.append(i); i = self.o[i].get('up'); n += 1
        return P[::-1]

    def scope(self, i):
        """개체가 놓이는 지도: ('nsx', px) 또는 ('vc', vid)"""
        r = self.o.get(i) or {}
        if r.get('kind') in ('vc', 'dc', 'hcl', 'host', 'vm'): return ('vc', r.get('vc') or '')
        return ('nsx', r.get('inst') or '')

    def why(self, i, n=3):
        W = sorted([z for z in (self.d.get('why') or {}).get(i) or [] if z.get('sev') != 'ack'], key=lambda z: RANK.get(z.get('sev'), 9))
        return W[:n]

    def row(self, i):
        """목록 · 지도 노드의 공통 행"""
        r = self.o[i]; k = r['kind']
        sub = {'t0': lambda: haname(r['ha']), 't1': lambda: haname(r['ha']), 'seg': lambda: ('VLAN ' + r['vlan']) if r['vlan'] else r['subnet'],
               'lb': lambda: 'VS %d/%d' % (r['vs_on'], r['vs']), 'edge': lambda: ' · '.join(x for x in (r.get('ip'), ' '.join(y for y in (r.get('size'), r.get('etype')) if y)) if x),
               'host': lambda: r.get('ip') or '', 'mgr': lambda: r.get('ip') or '', 'vc': lambda: r.get('ver') or '', 'hcl': lambda: '', 'dc': lambda: '', 'ecl': lambda: ''}.get(k, lambda: '')()
        o = {'id': i, 'kind': k, 'name': r['name'], 'sub': sub, 'st': r['st'], 'inst': r.get('inst', ''), 'vc': r.get('vc', '')}
        if r.get('go'): o['go'] = r['go']
        return o


def worst(L):
    return min(L or ['nc'], key=lambda s: RANK.get(s, 9))


def haname(h): return {'ACTIVE_STANDBY': 'Active-Standby', 'ACTIVE_ACTIVE': 'Active-Active', 'PREEMPTIVE': 'Preemptive', 'NON_PREEMPTIVE': 'Non-preemptive'}.get(h, h or '')


def order(ix, ids):
    """문제 먼저(심각 → 경고 → 유지 보수 → 알 수 없음 → 미점검 → 정상), 같으면 이름"""
    return sorted(ids, key=lambda i: (RANK.get(ix.o[i]['st'], 9), str(ix.o[i]['name']).lower()))


# ── 첫 화면: 인스턴스 카드 + 지금 봐야 할 개체 + Home 개수
def summary(ix):
    d = ix.d; cards = []
    nsxk = ('mgrc', 'mgr', 't0', 't1', 'seg', 'lb', 'ecl', 'edge')
    per = {}
    for i, r in ix.o.items():
        k = r['kind']
        if k in nsxk: per.setdefault(('nsx', r.get('inst') or ''), []).append(i)
        elif k in ('vc', 'host'): per.setdefault(('vc', r.get('vc') or ''), []).append(i)
    cnt = lambda px, k: sum(1 for i in per.get(('nsx', px), ()) if ix.o[i]['kind'] == k)
    for px, z in ix.insts.items():
        ids = [i for i in per.get(('nsx', px), ()) if ix.o[i]['kind'] not in ('ecl',)]
        tn = sum(r['tn'] for r in ix.o.values() if r['kind'] == 'hcl' and r.get('inst') == px)
        nh = sum(r['n'] for r in ix.o.values() if r['kind'] == 'hcl' and r.get('inst') == px)
        cards.append({'type': 'nsx', 'px': px, 'name': z['name'], 'manager': z['manager'], 'version': z['version'], 't': z['t'], 'err': z['err'], 'synced': z['synced'],
                      'vcs': [{'vid': v, 'name': ix.vcs[v]['name']} for v in z['vcs'] if v in ix.vcs],
                      'cnt': {'t0': cnt(px, 't0'), 't1': cnt(px, 't1'), 'seg': cnt(px, 'seg'), 'lb': cnt(px, 'lb'), 'edge': cnt(px, 'edge'), 'host': nh, 'tn': tn, 'mgr': cnt(px, 'mgr'),
                              'vs': sum(ix.o[i].get('vs') or 0 for i in ids if ix.o[i]['kind'] == 'lb'), 'vs_on': sum(ix.o[i].get('vs_on') or 0 for i in ids if ix.o[i]['kind'] == 'lb')},
                      'kby': {k: ix.by([i for i in ids if ix.o[i]['kind'] == k]) for k in ('t0', 't1', 'seg', 'lb', 'edge', 'mgr')}, 'by': ix.by(ids)})      # 종류별 상태(Home 개체 현황 줄)
    for vid, V in ix.vcs.items():
        ids = per.get(('vc', vid), [])
        cards.append({'type': 'vc', 'vid': vid, 'id': V['id'], 'name': V['name'], 'version': V['ver'], 'err': V['err'], 'inst': V['inst'], 'nsx': ix.insts[V['inst']]['name'] if V['inst'] in ix.insts else '',
                      'cnt': {'dc': len([k for k in V['dcs'] if not k.endswith(':')]) or (1 if V['dcs'] else 0), 'dcread': any(not k.endswith(':') for k in V['dcs']), 'cluster': V['cl'], 'host': V['hosts'], 'vm': V['vms'], 'vm_on': V['on']},
                      'kby': {'host': ix.by([i for i in ids if ix.o[i]['kind'] == 'host'])}, 'by': ix.by(ids)})
    cards.sort(key=lambda c: (-(c['by'].get('bad', 0) > 0), -(c['by'].get('warn', 0) > 0), -c['by'].get('bad', 0), -c['by'].get('warn', 0), -c['by'].get('unk', 0), c['type'] != 'nsx', str(c['name']).lower()))
    # 지금 봐야 할 개체: 모든 인스턴스, 심각부터(묶음 레코드 — 클러스터 · 데이터센터 · Manager 클러스터 묶음 — 은 구성원이 대신 나온다. Manager 클러스터 자체 근거는 남긴다)
    P = [i for i, r in ix.o.items() if r['st'] in PROB and r['kind'] not in ('ecl', 'hcl', 'dc') and not (r['st'] == 'unk' and i not in (d.get('st') or {}))]
    P = order(ix, P)
    att = []
    for i in P[:ATT_MAX]:
        r = ix.o[i]; sc = ix.scope(i); w = ix.why(i, 1)
        att.append(dict(ix.row(i), where=sc[0], key=sc[1], src=(ix.insts.get(sc[1], {}).get('name') if sc[0] == 'nsx' else (ix.vcs.get(sc[1]) or {}).get('name')) or '',
                        why=w[0]['text'] if w else '', wsrc=w[0]['src'] if w else '', wt=w[0].get('t') if w else None, path=[ix.o[p]['name'] for p in ix.path(i)[:-1] if ix.o[p].get('name') and ix.o[p]['kind'] not in ('mgrc', 'vc')], root=root_of(ix, i)))
    tot = {}
    for i in P: s = ix.o[i]['st']; tot[s] = tot.get(s, 0) + 1
    nc = [i for i, r in ix.o.items() if r['st'] == 'nc' and r['kind'] in ('mgr', 'vc', 't0', 't1', 'seg', 'lb', 'edge', 'host')]
    unk = sum(1 for i, r in ix.o.items() if r['st'] == 'unk' and i in (d.get('st') or {}) and r['kind'] not in ('ecl', 'hcl', 'dc'))
    return {'cards': cards, 'att': att, 'att_n': len(P), 'att_by': tot, 'nc': len(nc), 'unk': unk, 'ncdev': [i for i in nc if ix.o[i]['kind'] in ('mgr', 'edge', 'host')][:300], 'ixms': ix.ms}


# ── 지도: 한 인스턴스(NSX px 또는 vCenter vid) · 범위(root) · 펼친 타일(open) · 고른 개체(focus)
VM_PER_SEG = 40   # 검색 필터: 세그먼트 하나에 하나씩 그리는 VM 수
VM_MAX = 300      # 검색 필터: 지도에 그리는 VM 수 상한
ONLY_MAX = 300      # 검색 필터로 그리는 맞은 개체 상한(관련 개체는 따로)


def tile_id(kind, parent): return 'tile|%s|%s' % (kind, parent)


def members(ix, tid):
    """타일 id → 구성원 id 목록(문제 먼저 정렬)"""
    try: _, k, p = tid.split('|', 2)
    except ValueError: return []
    if k in ('seg', 'lb') and p.startswith('under:'):      # 토폴로지: 묶인 Tier-1 들 아래 세그먼트 · LB 전부
        L = [i for t in ix.kids.get(('t1', p[6:]), []) for i in ix.kids.get(('segg' if k == 'seg' else 'lbg', t), [])]
    elif k in ('t1', 'seg', 'lb') and p.startswith('more:'):      # 지도에서 접은 Tier-0(+N) 아래 전부 — p = 'more:<인스턴스>|<그린 Tier-0 id,…>'
        px, sh = p[5:].rsplit('|', 1); sh = set(sh.split(',')) if sh else set()
        L = [i for t in ix.insts.get(px, {}).get('t0', []) if t not in sh for i in ix.kids.get((k, t), [])]
    elif k in ('t1', 'seg', 'segg', 'lb', 'lbg', 'edge', 'host'): L = ix.kids.get((k, p), [])
    elif k == 't0': L = ix.insts.get(p[5:], {}).get('t0', []) if p.startswith('inst:') else []
    elif k == 'ecl': L = ix.insts.get(p[5:], {}).get('ecl', []) if p.startswith('inst:') else []
    elif k == 'hcl':
        if p.startswith('dc:'): L = next((V['dcs'].get(p, []) for V in ix.vcs.values() if p in V['dcs']), [])
        elif p.startswith('inst:'): L = [i for i, r in ix.o.items() if r['kind'] == 'hcl' and r.get('inst') == p[5:]]
        else: L = []
    elif k == 'dc': L = list((ix.vcs.get(p[3:]) or {}).get('dcs', {}))
    elif k == 'vm': return ['vmrow:%d' % n for n in range(len(ix.vm.get(p, [])))]
    else: L = []
    return order(ix, [i for i in L if i in ix.o])


def vm_list(ix, k, p):
    """VM 칸 구성원: 'vm' = 클러스터의 VM, 'vmseg' = 세그먼트에 붙은 VM(NSX 포트 → VIF → VM 이름)"""
    if k == 'vm': return ix.vm.get(p, [])
    names = set((next((y for y in ix.d.get('seg') or [] if y['id'] == p), {}) or {}).get('vms') or [])
    return [(z, h) for V in ix.vm.values() for z, h in V if z.get('name') in names]


def tile_of(ix, tid):
    _, k, p = tid.split('|', 2)
    if k in ('vm', 'vmseg'):
        L = vm_list(ix, k, p); on = sum(1 for z, _ in L if z.get('on'))
        return {'kind': 'vm', 'parent': p, 'n': len(L), 'on': on, 'by': {}}
    M = members(ix, tid)
    o = {'kind': k, 'parent': p, 'n': len(M), 'by': ix.by(M)}
    if p.startswith('none:'): o['note'] = 'Not attached to a Tier-0'
    elif p.startswith('more:'): o['note'] = 'Under the Tier-0 gateways not drawn'
    if k == 'host' and p in ix.o: o['tn'] = ix.o[p].get('tn', 0)
    return o


class View:
    def __init__(self, ix, open_=(), focus=()):
        self.ix, self.N, self.L, self.G, self.ids = ix, [], [], [], set()
        self.open = set(list(dict.fromkeys(open_))[-OPEN_TILES:]); self.focus = [f for f in focus if f in ix.o][:OPEN_MAX]      # 펼친 타일은 마지막 OPEN_TILES 개만
        self.over = 0

    def node(self, i, layer, group=None, pin=False):
        if i in self.ids or i not in self.ix.o: return
        r = self.ix.o[i]; o = self.ix.row(i)
        o.update(layer=layer, x=r)
        if group: o['group'] = group
        if pin: o['pin'] = True
        self.N.append(o); self.ids.add(i)

    def tile(self, kind, parent, layer, group=None, link=None, rest=None, label=None):
        t = tile_of(self.ix, tile_id(kind, parent))
        if rest is not None: t['rest'] = rest
        if not t['n'] or (rest is not None and rest <= 0): return None
        tid = tile_id(kind, parent)
        o = {'id': tid, 'kind': 'tile', 'tile': t, 'layer': layer, 'name': label or '', 'st': worst([s for s in t['by'] if s in RANK]) if t['by'] else 'ok'}
        if group: o['group'] = group
        self.N.append(o); self.ids.add(tid)
        if link: self.link(tid, link, 'seg' if kind in ('seg', 'segg') else 'up')
        return tid

    def link(self, a, b, kind='up', **k):
        if a and b: self.L.append(dict({'a': a, 'b': b, 'kind': kind}, **k))

    def show(self, kind, parent, ids, layer, uplink, group=None, pins=(), full=False, notile=False):
        """구성원 ids 중: 펼친 타일(또는 full)이면 OPEN_MAX 까지 하나씩 + 나머지 '+N', 아니면 pins 만 하나씩 + 전체 타일"""
        tid = tile_id(kind, parent)
        if full or tid in self.open:
            cap = len(ids) if full else OPEN_MAX
            S = ids[:cap]
            for i in S: self.node(i, layer, group); self.link(i, uplink(i), 'seg' if kind in ('seg', 'segg') else 'up')
            if len(ids) > cap: self.tile(kind, parent, layer, group, link=uplink(None), rest=len(ids) - cap)
            return S
        P = [i for i in ids if i in pins]
        for i in P: self.node(i, layer, group, pin=True); self.link(i, uplink(i), 'seg' if kind in ('seg', 'segg') else 'up')
        if not notile: self.tile(kind, parent, layer, group, link=uplink(None))
        return P


def pins_for(ix, ids, focus):
    """문제 개체(근거 있는 것) PIN_MAX 개 + 위 경로, focus 개체 + 위 경로"""
    d = ix.d
    P = order(ix, [i for i in ids if ix.o[i]['st'] in PROB and ix.o[i]['kind'] not in ('ecl', 'hcl', 'dc', 'mgrc') and not (ix.o[i]['st'] == 'unk' and i not in (d.get('st') or {}))])
    keep, over = set(), max(0, len(P) - PIN_MAX)
    for i in P[:PIN_MAX] + list(focus): keep.update(ix.path(i))
    return keep, over, len(P)


def related(ix, px, q, cap=ONLY_MAX):
    """검색어 q 에 맞는 이 인스턴스 개체 + 위 경로 + 바로 아래(게이트웨이의 Tier-1 · 세그먼트 · LB) + 서비스 라우터 Edge · 그 호스트. (keep, 맞은 수)"""
    q = (q or '').strip().lower(); hit = []
    for i, r in ix.o.items():
        if r.get('inst') != px or r['kind'] not in ('t0', 't1', 'seg', 'lb', 'edge', 'host', 'mgr'): continue
        if q in str(r['name']).lower() or q in str(r.get('ip') or '') or q in str(r.get('subnet') or ''): hit.append(i)
    hit = order(ix, hit)[:cap]; H = set(hit); keep = set()
    for i in hit: keep.update(ix.path(i))
    for i, r in ix.o.items():
        if r.get('up') in H and r['kind'] in ('t1', 'seg', 'lb'): keep.add(i)
    for i in list(keep):
        for e in (ix.o.get(i) or {}).get('edges') or []:
            if e.get('edge') in ix.o: keep.update(ix.path(e['edge']))
    for e, h in ix.hostof.items():
        if e in keep and h in ix.o: keep.update(ix.path(h))
    # VM: 이름 · IP 로 맞은 VM 은 그 세그먼트 경로와 함께, 그린 세그먼트에 붙은 VM 은 하나씩(세그먼트당 VM_PER_SEG) + 그 VM 이 올라간 ESXi
    segvm = {z['id']: z.get('vms') or [] for z in ix.d.get('seg') or [] if z.get('inst') == px}
    byname = {}
    for L in ix.vm.values():
        for z, h in L: byname.setdefault(str(z.get('name') or ''), []).append((z, h))
    vmh = {}
    for sid, names in segvm.items():
        for nm in names:
            if q in nm.lower() or any(q == str(y) for z, _ in byname.get(nm, []) for y in [z.get('ip')] + list(z.get('ips') or [])):
                vmh.setdefault(nm, set()).add(sid); keep.update(ix.path(sid)); hit.append('vm:' + nm)
    for sid, names in segvm.items():
        if sid not in keep: continue
        for nm in names[:VM_PER_SEG]: vmh.setdefault(nm, set()).add(sid)
    vms = []
    for nm, S in sorted(vmh.items())[:VM_MAX]:
        for z, h in byname.get(nm, [])[:1] or [({'name': nm, 'id': 'vmn:' + nm}, None)]:
            if h and h.get('id') in ix.o: keep.update(ix.path(h['id']))
            vms.append({'z': z, 'h': h['id'] if h else '', 'segs': sorted(S)})
    return keep, len(hit), set(i for i in hit if not i.startswith('vm:')), vms


def nsx_map(ix, px, root='', open_=(), focus=(), q=''):
    I = ix.insts.get(px)
    if I is None: raise KeyError('instance')
    v = View(ix, open_, focus)
    keep, nhit, H, VMS = related(ix, px, q) if q and len(q.strip()) >= 2 else (None, 0, set(), [])
    KF = (lambda L: [i for i in L if i in keep]) if keep is not None else (lambda L: L)      # 검색 필터: 맞은 개체와 관련 개체만
    mine = KF([i for i, r in ix.o.items() if r.get('inst') == px and r['kind'] in ('mgr', 'vc', 't0', 't1', 'seg', 'lb', 'edge', 'host')])
    full = (len(mine) <= FULL or keep is not None) and not root
    pins, over, nprob = pins_for(ix, mine, v.focus)
    v.over = over
    # 0 관리: Manager 노드(묶음 상자) · Compute Manager 로 등록된 vCenter
    v.G.append({'id': 'g:' + px + 'mgrc', 'label': 'NSX Manager cluster', 'sub': I['name'], 'icon': 'mgr', 'st_id': px + 'mgrc'})
    for i in I['mgr']: v.node(i, 0, 'g:' + px + 'mgrc')
    for vid in I['vcs']:
        if vid in ix.vcs: v.node(ix.vcs[vid]['id'], 0)
    # 1 Tier-0 (범위가 Tier-0 하나면 그것만)
    T0 = order(ix, KF(I['t0']))
    if root:
        if root not in ix.o or ix.o[root]['kind'] != 't0' or ix.o[root].get('inst') != px: raise KeyError('root')
        T0s = [root]; v.open.add(tile_id('t1', root))
    elif full or len(T0) <= T0_MAX or tile_id('t0', 'inst:' + px) in v.open: T0s = T0 if full or len(T0) <= T0_MAX else T0[:OPEN_MAX]
    else:
        T0s = [i for i in T0 if i in pins][:T0_MAX]
        T0s += [i for i in T0 if i not in T0s][:max(0, T0_MAX - len(T0s))]
    for i in T0s: v.node(i, 1, pin=i in pins)
    if len(T0s) < len(T0) and not root: v.tile('t0', 'inst:' + px, 1, rest=len(T0) - len(T0s))
    def upl(t, via_t1):
        """세그먼트 · LB · Tier-1 의 위 연결: 개체면 그린 게이트웨이, 아니면(또는 타일이면) 같은 Tier-0 의 Tier-1 타일(via_t1) · 그 Tier-0"""
        def f(i):
            g = ix.o[i]['up'] if i else ''
            if g and g in v.ids: return g
            if via_t1 and tile_id('t1', t) in v.ids: return tile_id('t1', t)
            return t if t in v.ids else None
        return f
    # 2 Tier-1 · 3 세그먼트 · LB: Tier-0 마다. 범위(root)면 그 Tier-0 의 Tier-1 을 펼친다(OPEN_MAX 까지)
    tops = T0s + ([] if root else ['none:' + px])
    for t in tops:
        T1 = order(ix, KF(ix.kids.get(('t1', t), [])))
        if T1: v.show('t1', t, T1, 2, upl(t, False), pins=pins, full=full)
        SG = order(ix, KF(ix.kids.get(('seg', t), [])))
        if SG: v.show('seg', t, SG, 3, upl(t, True), pins=pins, full=full)
        LB = order(ix, KF(ix.kids.get(('lb', t), [])))
        if LB: v.show('lb', t, LB, 3, upl(t, True), pins=pins, full=full)
    # 접은 Tier-0(+N) 아래의 Tier-1 · 세그먼트 · LB 도 빠짐없이 개수 타일로(예전에는 그리지 않아 수백 개가 지도에서 사라졌다)
    if len(T0s) < len(T0) and not root and keep is None:
        mp = 'more:%s|%s' % (px, ','.join(T0s)); up0 = tile_id('t0', 'inst:' + px)
        a1 = v.tile('t1', mp, 2, link=up0)
        for k_ in ('seg', 'lb'): v.tile(k_, mp, 3, link=a1 or up0)
    # 4 Edge 클러스터
    if not root:
        E = order(ix, [c for c in I['ecl'] if keep is None or KF(ix.kids.get(('edge', c), []))])
        Es = E if full or len(E) <= CL_MAX or tile_id('ecl', 'inst:' + px) in v.open else ([i for i in E if i in pins] + [i for i in E if i not in pins])[:CL_MAX]
        for c in Es:
            M = order(ix, KF(ix.kids.get(('edge', c), [])))
            gid = 'g:' + c
            v.G.append({'id': gid, 'label': 'Edge cluster', 'name': ix.o[c]['name'], 'n': len(M), 'icon': 'edge', 'st_id': c})
            v.show('edge', c, M, 4, lambda i: None, group=gid, pins=pins, full=full or len(M) <= SMALL_GRP)
        if len(Es) < len(E): v.tile('ecl', 'inst:' + px, 4, rest=len(E) - len(Es))
    # 5 호스트 클러스터(이 NSX 의 vCenter): 타일에 Transport Node 준비 수
    if not root:
        C = order(ix, [i for i, r in ix.o.items() if r['kind'] == 'hcl' and r.get('inst') == px and (keep is None or KF(ix.kids.get(('host', i), [])))])
        Cs = C if full or len(C) <= CL_MAX or tile_id('hcl', 'inst:' + px) in v.open else ([i for i in C if i in pins] + [i for i in C if i not in pins])[:CL_MAX]
        for c in Cs:
            M = order(ix, KF(ix.kids.get(('host', c), [])))
            gid = 'g:' + c
            r = ix.o[c]
            v.G.append({'id': gid, 'label': 'Cluster', 'name': r['name'], 'n': len(M), 'icon': 'cluster', 'st_id': c, 'collapsed': full and len(M) > 12 and not any(ix.o[h]['st'] in ('bad', 'warn') for h in M), 'tn': [r['tn'], r['n']]})
            v.show('host', c, M, 5, lambda i: None, group=gid, pins=pins, full=full)
        if len(Cs) < len(C): v.tile('hcl', 'inst:' + px, 5, rest=len(C) - len(Cs))
    # Service router 배치(게이트웨이 → Edge) · Edge VM 이 올라간 호스트: 둘 다 그렸을 때만. Edge 를 타일로 접었으면 Tier-0 → 그 Edge 클러스터 타일
    for i in list(v.ids):
        r = ix.o.get(i)
        if not r or r['kind'] not in ('t0', 't1'): continue
        for e in r['edges']:
            if e['edge'] in v.ids: v.link(i, e['edge'], 'place', faint=True, style='solid' if re.search('active', e.get('ha') or '', re.I) else 'dash', label='Service router ' + (e.get('ha') or ''))
            elif r['kind'] == 't0' and e['edge'] in ix.o:
                tt = tile_id('edge', ix.o[e['edge']]['up'])
                if tt in v.ids: v.link(i, tt, 'place', faint=True, style='dash', label='Service router on this Edge cluster')
    for e, h in ix.hostof.items():
        if e in v.ids and h in v.ids: v.link(e, h, 'run', faint=True, style='dot', label='Edge VM runs on this host')
    if keep is not None:      # 검색 필터: 세그먼트 아래에 VM 층(4), Edge · 호스트는 한 층씩 아래로
        for n in v.N:
            if n.get('layer', 0) >= 4: n['layer'] += 1
        nseg = {}
        for z in VMS:
            vid = 'vmf:' + str(z['z'].get('id') or z['z'].get('name'))
            if vid in v.ids: continue
            on = z['z'].get('on')
            v.N.append({'id': vid, 'kind': 'vm', 'name': z['z'].get('name') or '', 'sub': ' · '.join(x for x in (z['z'].get('ip') or '', ix.o[z['h']]['name'] if z['h'] in ix.o else '') if x),
                        'st': 'ok' if on else 'off', 'layer': 4, 'go': z['z'].get('id') or '', 'inst': px}); v.ids.add(vid)
            for sid in z['segs']:
                if sid in v.ids: v.link(vid, sid, 'seg')
            if z['h'] in v.ids: v.link(vid, z['h'], 'run', faint=True, style='dot', label='VM runs on this host')
        for sid in set(x for z in VMS for x in z['segs']): nseg[sid] = len((next((y for y in ix.d.get('seg') or [] if y['id'] == sid), {}) or {}).get('vms') or [])
        for sid, n in nseg.items():
            shown = sum(1 for z in VMS if sid in z['segs'])
            if n > shown and sid in v.ids:
                tid = tile_id('vmseg', sid); v.N.append({'id': tid, 'kind': 'tile', 'tile': {'kind': 'vm', 'parent': sid, 'seg': 1, 'n': n, 'on': 0, 'by': {}, 'rest': n - shown}, 'layer': 4, 'name': '', 'st': 'ok'}); v.ids.add(tid); v.link(tid, sid, 'seg')
    crumbs = [{'t': 'all'}, {'t': 'nsx', 'px': px, 'name': I['name']}] + ([{'t': 't0', 'id': root, 'name': ix.o[root]['name']}] if root else [])
    o = out(v, 'nsx', crumbs, full, nprob, I, mine)
    if keep is not None: o['filter'] = {'q': q, 'hit': nhit, 'hits': sorted(H), 'shown': len(mine) + len(VMS), 'vms': len(VMS), 'cap': ONLY_MAX}
    return o


STACK = 5         # NSX 토폴로지: 한 단계의 개체가 이 수 이하면 하나씩, 넘으면 'N Tier-1 Gateways' 처럼 전체 수를 담은 묶음 하나(누르면 펼침 · 목록)


def vm_segs(ix, px, name):
    """VM 이름 → 붙은 세그먼트 id(NSX 포트 → VIF → VM)"""
    return [z['id'] for z in ix.d.get('seg') or [] if z.get('inst') == px and name in (z.get('vms') or [])]


def topo(ix, px, root='', open_=(), links=None, north=None):
    """NSX Topology 처럼 고른 개체 하나를 중심으로 위아래 구조를 그린다. 처음(root 없음)은 아무것도 그리지 않는다 — 검색해서 고른다.
    root = Tier-0 · Tier-1 · 세그먼트 · LB · 'vmn:<VM 이름>'. 위로: 세그먼트 → Tier-1 → Tier-0 → 업링크 · BGP 이웃(물리 라우터).
    아래로: 게이트웨이 → Tier-1 · 세그먼트 · LB(STACK 이하면 하나씩, 넘으면 전체 수 묶음, 펼치면 OPEN_MAX + 나머지) → VM → ESXi.
    links: T1 라우터 id → Tier-0 · Tier-1 연결 IP. north: Tier-0 id → {'ifs': [업링크], 'nbr': [BGP 이웃]}"""
    I = ix.insts.get(px)
    if I is None: raise KeyError('instance')
    v = View(ix, open_, ()); links = links or {}; north = north or {}
    crumbs = [{'t': 'all'}, {'t': 'nsx', 'px': px, 'name': I['name']}]
    if not root:
        o = out(v, 'nsx', crumbs, False, 0, I, []); o['topo'] = True; o['empty'] = True; return o
    vmroot = root[4:] if root.startswith('vmn:') else ''
    if vmroot:
        S0 = vm_segs(ix, px, vmroot)
        if not S0: raise KeyError('root')
    elif root not in ix.o or ix.o[root].get('inst') != px or ix.o[root]['kind'] not in ('t0', 't1', 'seg', 'lb'): raise KeyError('root')
    LAY = {'t0': 1, 't1': 2, 'seg': 3, 'lb': 3}
    def many(kind, parent, ids, layer, uplink, expand):
        """하나씩(STACK 이하 · 펼침) 또는 전체 수 묶음. 펼치면 OPEN_MAX 까지 하나씩 + 나머지 '+N'(그 묶음 목록에 전부)"""
        if not ids: return []
        tid = tile_id(kind, parent)
        if len(ids) <= STACK or expand or tid in v.open:
            cap = len(ids) if len(ids) <= OPEN_MAX else OPEN_MAX
            S = order(ix, ids)[:cap]
            for i in S: v.node(i, layer); v.link(i, uplink, 'seg' if layer >= 3 else 'up')
            if len(ids) > cap: v.tile(kind, parent, layer, link=uplink, rest=len(ids) - cap)
            return S
        v.tile(kind, parent, layer, link=uplink); return []
    def below(g, expand):
        r = ix.o[g]; out_ = []
        if r['kind'] == 't0':
            T1 = ix.kids.get(('t1', g), []); S1 = many('t1', g, T1, 2, g, expand)
            for t in S1: out_ += below(t, False)
            if T1 and not S1:      # Tier-1 이 묶음이면 그 아래 세그먼트 · LB 도 전체 수 묶음 하나(NSX 의 '89 Segments')
                sg = [i for t in T1 for i in ix.kids.get(('segg', t), [])]; lb = [i for t in T1 for i in ix.kids.get(('lbg', t), [])]
                if sg: v.tile('seg', 'under:' + g, 3, link=tile_id('t1', g))
                if lb: v.tile('lb', 'under:' + g, 3, link=tile_id('t1', g))
        out_ += many('segg', g, ix.kids.get(('segg', g), []), 3, g, expand or r['kind'] == 't1' and g == root)
        many('lbg', g, ix.kids.get(('lbg', g), []), 3, g, expand or r['kind'] == 't1' and g == root)
        return out_
    def path_up(i):
        for x in ix.path(i):
            if x in ix.o and ix.o[x]['kind'] in LAY:
                v.node(x, LAY[ix.o[x]['kind']]); u = ix.o[x].get('up')
                if u and u in v.ids: v.link(x, u, 'seg' if ix.o[x]['kind'] in ('seg', 'lb') else 'up')
    segs = []
    if vmroot:
        for sid in S0: path_up(sid)
        segs = S0
    else:
        path_up(root); r = ix.o[root]
        if r['kind'] in ('t0', 't1'): segs = below(root, r['kind'] == 't0' and False)
        elif r['kind'] == 'seg': segs = [root]
    # 세그먼트 → VM: VM 으로 찾았으면 그 VM 만, 세그먼트로 찾았으면 VM 을 펼친다, 그 밖에는 STACK 넘으면 'N VMs' 묶음
    segvm = {z['id']: z.get('vms') or [] for z in ix.d.get('seg') or [] if z.get('inst') == px}
    byname = {}
    for L in ix.vm.values():
        for z, h in L: byname.setdefault(str(z.get('name') or ''), (z, h))
    hosts, hv = set(), []
    def vmnode(nm, sid):
        z, h = byname.get(nm, ({'name': nm}, None))
        vid = 'vmf:' + str(z.get('id') or nm)
        if vid not in v.ids:
            v.N.append({'id': vid, 'kind': 'vm', 'name': nm, 'sub': ' · '.join(x for x in (z.get('ip') or '', (h or {}).get('name') or '') if x), 'st': 'ok' if z.get('on') else 'off', 'layer': 4, 'go': z.get('id') or '', 'inst': px, 'pin': nm == vmroot}); v.ids.add(vid)
            if h and h.get('id') in ix.o: hosts.add(h['id']); hv.append((vid, h['id']))
        v.link(vid, sid, 'seg')
    for sid in [i for i in v.ids if ix.o.get(i, {}).get('kind') == 'seg']:
        names = sorted(segvm.get(sid) or [])
        if not names: continue
        tid = tile_id('vmseg', sid)
        if vmroot:
            vmnode(vmroot, sid)
            if len(names) > 1: v.N.append({'id': tid, 'kind': 'tile', 'tile': {'kind': 'vm', 'parent': sid, 'n': len(names), 'on': 0, 'by': {}, 'rest': len(names) - 1}, 'layer': 4, 'name': '', 'st': 'ok'}); v.ids.add(tid); v.link(tid, sid, 'seg')
        elif len(names) <= STACK or sid == root or tid in v.open:
            cap = min(len(names), OPEN_MAX)
            for nm in names[:cap]: vmnode(nm, sid)
            if len(names) > cap: v.N.append({'id': tid, 'kind': 'tile', 'tile': {'kind': 'vm', 'parent': sid, 'n': len(names), 'on': 0, 'by': {}, 'rest': len(names) - cap}, 'layer': 4, 'name': '', 'st': 'ok'}); v.ids.add(tid); v.link(tid, sid, 'seg')
        else:
            v.N.append({'id': tid, 'kind': 'tile', 'tile': {'kind': 'vm', 'parent': sid, 'n': len(names), 'on': sum(1 for nm in names if (byname.get(nm) or ({}, 0))[0].get('on')), 'by': {}}, 'layer': 4, 'name': '', 'st': 'ok'}); v.ids.add(tid); v.link(tid, sid, 'seg')
    # Tier-0 위: 업링크(외부 인터페이스) · BGP 이웃 = 물리 라우터 · 스위치(층 0)
    for t in [i for i in v.ids if ix.o.get(i, {}).get('kind') == 't0']:
        nz = north.get(t) or {}
        for nb in nz.get('nbr') or []:
            pid = 'phy:' + px + nb['ip']
            if pid not in v.ids:
                v.N.append({'id': pid, 'kind': 'phy', 'name': nb['ip'], 'sub': ' · '.join(x for x in ('AS ' + str(nb['as']) if nb.get('as') else '', nb.get('state') or '') if x), 'st': nb.get('st') or 'nc', 'layer': 0, 'nbr': nb, 'inst': px}); v.ids.add(pid)
            v.link(t, pid, 'up')
    # 서비스 라우터 Edge(그린 게이트웨이) · VM 이 올라간 ESXi
    E = set()
    for i in list(v.ids):
        if (ix.o.get(i) or {}).get('kind') in ('t0', 't1'):
            for e in ix.o[i].get('edges') or []:
                if e.get('edge') in ix.o: E.add(e['edge'])
    for e in order(ix, list(E)):
        c = ix.o[e].get('up'); gid = 'g:' + c if c else None
        if gid and not any(g['id'] == gid for g in v.G): v.G.append({'id': gid, 'label': 'Edge cluster', 'name': ix.o[c]['name'], 'n': len(ix.kids.get(('edge', c), [])), 'icon': 'edge', 'st_id': c})
        v.node(e, 5, gid)
    for h in order(ix, list(hosts)):
        c = ix.o[h].get('up'); gid = 'g:' + c if c else None
        if gid and not any(g['id'] == gid for g in v.G): r = ix.o[c]; v.G.append({'id': gid, 'label': 'Cluster', 'name': r['name'], 'n': len(ix.kids.get(('host', c), [])), 'icon': 'cluster', 'st_id': c, 'tn': [r.get('tn', 0), r.get('n', 0)]})
        v.node(h, 6, gid)
    for a, b in hv: v.link(a, b, 'run', faint=True, style='dot', label='VM runs on this host')
    for i in list(v.ids):
        r = ix.o.get(i)
        if not r or r['kind'] not in ('t0', 't1'): continue
        for e in r['edges']:
            if e['edge'] in v.ids: v.link(i, e['edge'], 'place', faint=True, style='solid' if re.search('active', e.get('ha') or '', re.I) else 'dash', label='Service router ' + (e.get('ha') or ''))
    for e, h in ix.hostof.items():
        if e in v.ids and h in v.ids: v.link(e, h, 'run', faint=True, style='dot', label='Edge VM runs on this host')
    crumbs += [{'t': ix.o[i]['kind'], 'id': i, 'name': ix.o[i]['name']} for i in (ix.path(S0[0]) if vmroot else ix.path(root)) if ix.o[i]['kind'] in LAY] + ([{'t': 'vm', 'id': root, 'name': vmroot}] if vmroot else [])
    o = out(v, 'nsx', crumbs, False, 0, I, [])
    o['topo'] = True; o['root'] = root
    for n in o['nodes']:
        r = ix.o.get(n['id']) or {}
        if n.get('kind') == 't1':      # Tier-0 ↔ Tier-1 연결 IP(NSX 의 100.64.x/31)
            k = links.get(r.get('lr') or '')
            if k and (k.get('t1') or k.get('t0')): n['rl'] = [k.get('t0') or '', k.get('t1') or '']
        elif n.get('kind') == 't0' and north.get(n['id']): n['ifs'] = north[n['id']].get('ifs') or []
        elif n.get('kind') == 'seg': n['nvm'] = r.get('nvm', 0)
    return o


def vc_map(ix, vid, root='', open_=(), focus=()):
    V = ix.vcs.get(vid)
    if V is None: raise KeyError('vcenter')
    v = View(ix, open_, focus)
    mine = [V['id']] + [h for c in (c for L in V['dcs'].values() for c in L) for h in ix.kids.get(('host', c), [])]
    full = len(mine) <= FULL - 20 and not root
    pins, over, nprob = pins_for(ix, mine, v.focus)
    v.over = over
    v.node(V['id'], 0)
    DC = order(ix, list(V['dcs']))
    if root and root.startswith('dc:'):
        if root not in V['dcs']: raise KeyError('root')
        DC = [root]
    rc = root if root.startswith('hcl:') else ''
    if rc:
        if rc not in ix.o or ix.o[rc].get('vc') != vid: raise KeyError('root')
        DC = [ix.o[rc]['up']]
    DC0 = DC
    if not root and not full and len(DC) > DC_MAX:      # 데이터센터가 많으면 요약 → 단계적 펼침: 문제(pins) 먼저 DC_MAX 개, 나머지는 타일. 타일을 펼치면 OPEN_MAX 까지
        DC = DC[:OPEN_MAX] if tile_id('dc', 'vc:' + vid) in v.open else ([i for i in DC if i in pins] + [i for i in DC if i not in pins])[:DC_MAX]
    ncl = sum(len(V['dcs'][x]) for x in DC)
    few = full or bool(rc) or ncl <= 4      # 클러스터가 많으면 호스트 · VM 타일을 그리지 않는다(클러스터 노드가 호스트 수 · 상태 · VM 수를 말한다)
    per = CL_MAX if full or root else max(1, min(CL_MAX, (NODE_BASE - 2) // max(1, len(DC)) - 2))      # 데이터센터 하나에 그릴 클러스터 수(노드 예산 안)
    for dc in DC:
        v.node(dc, 1, pin=dc in pins); v.link(dc, V['id'])
        C = order(ix, V['dcs'][dc])
        if rc: C = [rc]
        Cs = C if full or rc or len(C) <= per or tile_id('hcl', dc) in v.open else ([i for i in C if i in pins] + [i for i in C if i not in pins])[:per]
        if tile_id('hcl', dc) in v.open: Cs = C[:OPEN_MAX]
        for c in Cs:
            v.node(c, 2, pin=c in pins); v.link(c, dc)
            M = order(ix, ix.kids.get(('host', c), []))
            v.show('host', c, M, 3, lambda i, c=c: c, pins=pins, full=full or bool(rc) and len(M) <= OPEN_MAX, notile=not few and tile_id('host', c) not in v.open)
            if ix.vm.get(c) and few: v.tile('vm', c, 4, link=c)
        if len(Cs) < len(C): v.tile('hcl', dc, 2, link=dc, rest=len(C) - len(Cs))
    if len(DC) < len(DC0): v.tile('dc', 'vc:' + vid, 1, link=V['id'], rest=len(DC0) - len(DC))
    crumbs = [{'t': 'all'}, {'t': 'vc', 'vid': vid, 'name': V['name']}]
    if root:
        dc = rc and ix.o[rc]['up'] or root
        crumbs.append({'t': 'dc', 'id': dc, 'name': ix.o[dc]['name']})
        if rc: crumbs.append({'t': 'cl', 'id': rc, 'name': ix.o[rc]['name']})
    return out(v, 'vc', crumbs, full, nprob, None, mine)


def out(v, kind, crumbs, full, nprob, I, mine):
    ix, d = v.ix, v.ix.d
    nodes = []
    for n in v.N:
        r = n.pop('x', None)
        if r is not None:
            for k in ('ha', 'act', 'edges', 'lbs', 'nseg', 'vlan', 'subnet', 'ports', 'vs', 'vs_on', 'size', 'etype', 'core', 'mem', 'tun', 'sra', 'srs', 'srl', 'mm', 'nsx', 'state', 'cpu', 'vms', 'n', 'tn', 'on', 'dc', 'ver', 'err'):
                if k in r and r[k] not in (None, '', [], 0) or k in ('nseg', 'n') and k in r: n[k] = r[k]
            if r['kind'] in ('hcl', 'dc', 'ecl'): n['sth'] = r['st']
            if r['kind'] == 'hcl': n['hby'] = ix.by(ix.kids.get(('host', r['id']), []))
        nodes.append(n)
    for g in v.G:
        if g.get('st_id') in ix.o: g['st'] = ix.o[g['st_id']]['st']
    ids = [n['id'] for n in nodes if not n['id'].startswith('tile|')]
    return {'map': kind, 'crumbs': crumbs, 'full': full, 'nodes': nodes, 'links': v.L, 'groups': v.G, 'over': v.over, 'prob': nprob, 'total': len(mine),
            'why': {i: (d.get('why') or {})[i] for i in ids if i in (d.get('why') or {})}, 'seen': {i: (d.get('seen') or {})[i] for i in ids if i in (d.get('seen') or {})},
            'ename': {e: ix.o[e]['name'] for n in nodes for e in [z['edge'] for z in n.get('edges') or []] if e in ix.o}}


def kids(ix, tid, q='', st='', page=0, n=PAGE):
    """타일 구성원 목록: 검색(q: 이름 · IP · 서브넷) · 상태(st: prob | bad | warn | unk | nc | ok | maint) · 페이지"""
    _, k, p = tid.split('|', 2)
    q = (q or '').strip().lower(); n = max(1, min(int(n or PAGE), 200)); page = max(0, int(page or 0))
    if k in ('vm', 'vmseg'):
        L = vm_list(ix, k, p)
        R = [(z, h) for z, h in L if not q or q in str(z.get('name', '')).lower() or q in str(z.get('ip') or '') or any(q in str(x) for x in z.get('ips') or [])]
        if st == 'off': R = [x for x in R if not x[0].get('on')]
        elif st == 'on': R = [x for x in R if x[0].get('on')]
        R.sort(key=lambda x: (bool(x[0].get('on')), str(x[0].get('name', '')).lower()))
        rows = [{'id': z.get('id', ''), 'go': z.get('id', ''), 'kind': 'vm', 'name': z.get('name', ''), 'sub': ' · '.join(y for y in (z.get('ip') or '', h.get('name', '')) if y), 'st': 'ok' if z.get('on') else 'off', 'host': h['id']} for z, h in R[page * n:(page + 1) * n]]
        on = sum(1 for z, _ in L if z.get('on'))
        return {'tile': tile_of(ix, tid), 'total': len(R), 'page': page, 'n': n, 'rows': rows, 'by': {'ok': on, 'off': len(L) - on}}
    M = members(ix, tid)
    if q:
        def hit(i):
            r = ix.o[i]
            return q in str(r['name']).lower() or q in str(r.get('ip') or '') or q in str(r.get('subnet') or '') or q in str(r.get('vlan') or '')
        M = [i for i in M if hit(i)]
    if st == 'prob': M = [i for i in M if ix.o[i]['st'] in PROB]
    elif st: M = [i for i in M if ix.o[i]['st'] == st]
    rows = []
    for i in M[page * n:(page + 1) * n]:
        o = ix.row(i); w = ix.why(i, 1)
        if w: o['why'] = w[0]['text']
        for k in ('n', 'tn', 'vms', 'nseg'):      # 화면이 언어에 맞게 붙인다(호스트 · Transport Node · VM · 세그먼트 수)
            if k in ix.o[i]: o[k] = ix.o[i][k]
        rows.append(o)
    return {'tile': tile_of(ix, tid), 'total': len(M), 'page': page, 'n': n, 'rows': rows, 'by': ix.by(members(ix, tid))}


def find(ix, q, tr=None, n=30):
    """이름 · IP · 서브넷 검색(모든 인스턴스). VM 은 이름 · IP 로 찾아 그 호스트 경로로"""
    q = (q or '').strip().lower()
    if len(q) < 2: return {'rows': [], 'total': 0}
    R = []
    for i, r in ix.o.items():
        if r['kind'] in ('mgrc',): continue
        if q in str(r['name']).lower() or q in str(r.get('ip') or '') or q in str(r.get('subnet') or ''):
            R.append(i)
    R = sorted(R, key=lambda i: (not str(ix.o[i]['name']).lower().startswith(q), RANK.get(ix.o[i]['st'], 9), str(ix.o[i]['name']).lower()))
    tot = len(R)
    rows = []
    for i in R[:n]:
        sc = ix.scope(i)
        rows.append(dict(ix.row(i), where=sc[0], key=sc[1], src=(ix.insts.get(sc[1], {}).get('name') if sc[0] == 'nsx' else (ix.vcs.get(sc[1]) or {}).get('name')) or '', path=[ix.o[p]['name'] for p in ix.path(i)[:-1] if ix.o[p].get('name') and ix.o[p]['kind'] not in ('mgrc', 'vc')], root=root_of(ix, i)))
    if len(rows) < n:
        for cid, L in ix.vm.items():
            for z, h in L:
                if q in str(z.get('name', '')).lower() or q == str(z.get('ip') or '').lower():
                    tot += 1
                    if len(rows) < n: rows.append({'id': h['id'], 'go': z.get('id', ''), 'kind': 'vm', 'name': z.get('name', ''), 'sub': '%s · %s' % (z.get('ip') or '', h.get('name', '')), 'st': 'ok' if z.get('on') else 'off', 'where': 'vc', 'key': ix.o[cid]['vc'], 'src': (ix.vcs.get(ix.o[cid]['vc']) or {}).get('name', ''), 'path': [ix.o[p]['name'] for p in ix.path(h['id']) if ix.o[p]['kind'] != 'vc'], 'root': cid, 'vm': 1})
    return {'rows': rows, 'total': tot}


def root_of(ix, i):
    """검색 결과를 지도에 놓을 범위: 큰 인스턴스에서 Tier-1 · 세그먼트 · LB 는 그 Tier-0, 호스트는 그 클러스터"""
    r = ix.o.get(i) or {}
    if r.get('kind') in ('t1', 'seg', 'lb'):
        P = ix.path(i); return next((p for p in P if ix.o[p]['kind'] == 't0'), '')
    if r.get('kind') == 'host': return r.get('up') or ''
    return ''


def verdict(d, ids, sr='', lb=''):
    """개체 머리 판정(LVerdict.of)에 필요한 근거만: ids(개체 · 위 개체) + SR 이름 → 게이트웨이, LB 이름 → LB"""
    W, S = d.get('why') or {}, d.get('seen') or {}
    px = next((i.split('~', 1)[0] + '~' for i in ids if '~' in i[:6]), '')
    gw = [g for g in d.get('gw') or [] if sr and 'SR-' + g['name'] == sr and (g.get('inst') or '') == px][:1]
    lbs = [l for l in d.get('lbs') or [] if lb and l['name'] == lb and (l.get('inst') or '') == px][:1]
    K = list(ids) + [g['id'] for g in gw] + [l['id'] for l in lbs]
    return {'st': {i: d['st'][i] for i in K if i in (d.get('st') or {})}, 'why': {i: W[i] for i in K if i in W}, 'seen': {i: S[i] for i in K if i in S},
            'gw': [{'id': g['id'], 'name': g['name']} for g in gw], 'lbs': [{'id': l['id'], 'name': l['name']} for l in lbs],
            'alarms': {k: v for k, v in (d.get('alarms') or {}).items() if k != 'snap'}, 'events': {k: v for k, v in (d.get('events') or {}).items() if k != 'rows'} if d.get('events') else None, 'health_t': d.get('health_t')}


# ── 서버 캐시: sum(또는 전체 지도 · 알람 읽기)이 새로 만들고, 같은 세대(gen)의 map · kids · find 는 그것을 다시 쓴다
TTL = 300
_C, _L = {'gen': 0}, threading.Lock()


def keep(d, tr):
    ix = Ix(d, tr)
    with _L:
        _C.update(gen=_C['gen'] + 1, t=time.time(), d=d, ix=ix)
        return _C['gen'], ix


def get(gen):
    with _L:
        if _C.get('ix') and str(gen) == str(_C['gen']) and time.time() - _C['t'] < TTL: return _C['gen'], _C['ix']
        if _C.get('ix') and not gen and time.time() - _C['t'] < 30: return _C['gen'], _C['ix']
    return None
