"""여러 NSX 인스턴스를 하나로 묶는다.

NSX마다 Fabric 하나(내부는 NSX 한 대 기준 그대로). 첫 NSX의 개체 ID는 예전 그대로이고, 두 번째부터는
ID 앞에 인스턴스 표시(n2~ 같은)가 붙어 겹치지 않는다. 허브는 ID를 보고 그 개체의 Fabric으로 보낸다.
vCenter는 각 NSX의 compute manager 목록(/api/v1/fabric/compute-managers)과 주소 또는 인증서 지문을 맞춰 배정한다.
"""
import concurrent.futures as cf, os, socket, threading, time
from devices import Fabric


SYNC_PAR = max(1, int(os.environ.get('NT_SYNC_INST_PAR') or 4))      # MSYNC-N1: 동시에 동기화하는 NSX 인스턴스 수 상한(최대 8개 인스턴스 · 장비 연결 자리 GATE 를 함께 쓴다)


def pxof(i): return 'n%s~' % i if str(i) not in ('', '1') else ''


def owner(fabs, k):
    """ID(또는 개체)의 Fabric. 표시가 없으면 첫 NSX."""
    i = k.get('id', '') if isinstance(k, dict) else str(k or '')
    for f in fabs[1:]:
        if i.startswith(f.px): return f
    return fabs[0]


class MView:
    """Fabric마다 있는 사전(idx, vcs, tops, vc)을 하나처럼 읽는다."""
    def __init__(s, h, a): s.h, s.a = h, a
    def _all(s): return [getattr(f, s.a) for f in s.h.fabs]
    def _one(s, k):
        f = owner(s.h.fabs, k) if s.a in ('idx', 'tops') else None
        if f is not None and k in getattr(f, s.a): return getattr(f, s.a)
        return next((d for d in s._all() if k in d), None)
    def get(s, k, d=None): m = s._one(k); return m[k] if m is not None else d
    def __getitem__(s, k):
        m = s._one(k)
        if m is None: raise KeyError(k)
        return m[k]
    def __contains__(s, k): return s._one(k) is not None
    def pop(s, k, *d): m = s._one(k); return m.pop(k) if m is not None else (d[0] if d else (_ for _ in ()).throw(KeyError(k)))
    def keys(s): return [k for d in s._all() for k in list(d)]
    def values(s): return [v for d in s._all() for v in list(d.values())]
    def items(s): return [kv for d in s._all() for kv in list(d.items())]
    def __iter__(s): return iter(s.keys())
    def __len__(s): return sum(len(d) for d in s._all())
    def __bool__(s): return len(s) > 0


class Stop:
    def __init__(s, h): s.h = h
    def set(s): [f.sstop.set() for f in s.h.fabs]
    def clear(s): [f.sstop.clear() for f in s.h.fabs]
    def is_set(s): return any(f.sstop.is_set() for f in s.h.fabs)


class Hub:
    def __init__(self, store, c):
        self.store, self.c = store, c; vm = store.get('vcmap') or {}; on = [n for n in c.get('nsxs') or [] if not n.get('off')]
        self.insts = [{'px': '', 'id': '1', 'name': c.get('name') or c.get('manager'), 'manager': c.get('manager')}] + [{'px': pxof(n['id']), 'id': n['id'], 'name': n.get('name') or n['manager'], 'manager': n['manager']} for n in on]
        pin, multi = store.get('vcpin') or {}, store.get('vcmulti') or {}; vm = dict(vm, **pin)      # vcpin: 관리자가 통합 화면에서 정한 소속(대조보다 먼저). vcmulti: 여러 NSX 에 등록된 vCenter(그 NSX 들의 Fabric 이 각자 읽는다)
        own = lambda px: [v for v in c.get('vcenters') or [] if vm.get(v['id'], '') == px or (v['id'] not in pin and px in (multi.get(v['id']) or ())) or (px == '' and vm.get(v['id'], '') not in [i['px'] for i in self.insts])]
        self.fabs = [Fabric(store, dict(c, vcenters=own('')), '')]
        for n in on: self.fabs.append(Fabric(store, dict(c, manager=n['manager'], nsx_user=n['nsx_user'], nsx_pw=n['nsx_pw'], verify=n.get('verify'), fp=n.get('fp', ''), name=n.get('name', ''), vcenters=own(pxof(n['id']))), pxof(n['id'])))
        self.idx, self.vcs, self.tops = MView(self, 'idx'), MView(self, 'vcs'), MView(self, 'tops'); self.sstop = Stop(self); self._t = (None, None)
        self.lk = threading.Lock(); self._hf = None; self._ipk = (None, {}); self.mv = 0      # mv: vCenter 대조 판(map_vcs 가 올린다 — world.unassigned 캐시 키)
        for f in self.fabs: f.peers = lambda: self.fabs
        for f in self.fabs[1:]: f.mem = self.fabs[0].mem      # 화면에서 로그인한 장비 암호는 모든 인스턴스가 같이 쓴다

    # 첫 NSX와 같은 이름의 속성은 첫 NSX의 것. 함수는 첫 인자가 개체(또는 ID)면 그 개체의 Fabric이 실행한다.
    def __getattr__(self, n):
        if n.startswith('__'): raise AttributeError(n)
        v = getattr(self.fabs[0], n)
        if not callable(v): return v
        def run(*a, **k): return getattr(self.pick(*a), n)(*a, **k)
        return run

    def ipown(self, ip):
        """장비 IP(Edge · 호스트 · Manager)가 속한 Fabric. 색인은 인벤토리 판이 바뀔 때만 다시 만든다(모르는 IP마다 전체를 다시 훑지 않는다)"""
        key = tuple((id(f.idx), len(f.idx), (f.tree_ or {}).get('t') if isinstance(getattr(f, 'tree_', None), dict) else None) for f in self.fabs)
        if self._ipk[0] != key:
            m = {}
            nx = {}
            for f in self.fabs:
                for x in list(f.idx.values()):
                    if x.get('kind') in ('edge', 'host', 'mgr') and x.get('ip'):
                        if x.get('nonsx'): nx.setdefault(x['ip'], f); continue      # Multi NSX vCenter 의 미준비 호스트: 준비한 NSX 가 없을 때만
                        if m.get(x['ip'], f) is not f: m[x['ip']] = False      # 둘 이상의 NSX 가 준비한 같은 장비 IP: 첫 NSX 로 짐작하지 않는다(QA A-16)
                        else: m[x['ip']] = f
            for a_, f in nx.items(): m.setdefault(a_, f)
            self._ipk = (key, m)
        z = self._ipk[1].get(ip)
        if z is False: raise ValueError('%s is in more than one NSX instance. Pick the NSX instance in the instance switcher first' % ip)
        return z

    def pick(self, *a):
        """인자로 실행할 Fabric을 고른다: 개체 · 표시가 붙은 ID · 장비 IP 순서. 못 고르면 첫 NSX."""
        if len(self.fabs) == 1: return self.fabs[0]
        for x in a[:3]:
            if isinstance(x, dict) and 'id' in x: return owner(self.fabs, x)
            if isinstance(x, str) and '~' in x[:6]: return owner(self.fabs, x)
            if isinstance(x, str) and x[:1].isdigit():
                f = self.ipown(x)
                if f: return f
        return self.fabs[0]

    def split_ids(self, ids):
        g = {}
        for i in ids: g.setdefault(owner(self.fabs, str(i).split('#')[0]), []).append(i)
        return g

    def need(self, ids): return [z for f, L in self.split_ids(ids).items() for z in f.need(L)]

    def edgeload(self, ids):
        R = [f.edgeload(L) for f, L in self.split_ids(ids).items()]
        return {'t': time.time(), 'rows': [z for r in R for z in r['rows']]}

    @property
    def hprog(self): return getattr(self._hf or self.fabs[0], 'hprog', None)

    @property
    def hstop(self):
        h = self
        class _S:
            def set(s):
                h._hcancel = True
                for f in h.fabs:
                    e = getattr(f, 'hstop', None)
                    if e: e.set()
            def is_set(s): return getattr(h, '_hcancel', False)
        return _S()

    def health(self, diag, ids, c):
        """인스턴스마다 그 인스턴스의 장비와 NSX 단위 검사를 돌려 합친다."""
        if len(self.fabs) == 1: self._hf = self.fabs[0]; return diag.health(self.fabs[0], ids, c)
        g = self.split_ids(ids); inst = bool(set(c) & {'n.mgr', 'n.alarm', 'n.vc'}); D = []; self._hcancel = False
        for f in self.fabs:
            if self._hcancel: break
            L = set(g.get(f, []))
            if not L and not inst or not f.tree_: continue
            self._hf = f; d = diag.health(f, L, c); nm = self.name(f)
            for z in d['find'] + d['objs']:
                if not z.get('id') and z.get('own') != 'vc': z['name'] = '%s · %s' % (nm, z['name'])      # vCenter · 데이터스토어는 vCenter 이름으로(MSYNC-N1)
            D.append(d)
        if not D: raise ValueError('Read the inventory first')
        o = dict(D[0]); sev = {'bad': 0, 'warn': 1, 'unk': 2, 'ok': 3}
        o['find'] = sorted([z for d in D for z in d['find']], key=lambda z: (sev.get(z['sev'], 9), z['cat'])); o['objs'] = [z for d in D for z in d['objs']]; o['edge_alarms'] = [z for d in D for z in d.get('edge_alarms') or []]      # Edge 머리(인스턴스마다 Edge가 다르다)
        for k in ('ok', 'edges', 'hosts', 'parts', 'ne', 'nh', 'mgr'):
            if isinstance(o.get(k), (int, float)): o[k] = sum(d.get(k) or 0 for d in D)
        o['ids'] = [i for d in D for i in d['ids']]; o['cancelled'] = any(d.get('cancelled') for d in D); return o

    def logical(self, watch):
        o = []
        for f in self.fabs:
            if not f.tree_: continue
            L = watch.logical(f)
            for x in L: x['inst'] = f.px
            o += L
        return o

    def watch_read(self, watch, ids):
        if len(self.fabs) == 1: return watch.read(self.fabs[0], ids)
        g = {}
        for i in ids:
            f = owner(self.fabs, i)
            if i.startswith('ds:'): f = self.vc_owner(i.split(':')[1])
            g.setdefault(f, []).append(i)
        R = [watch.read(f, L) for f, L in g.items() if f.tree_]
        if not R: return watch.read(self.fabs[0], [])
        return merge_read(R)

    def of(self, k): return owner(self.fabs, k)
    def by_px(self, px): return next((f for f in self.fabs if f.px == px), None)

    def vc_owner(self, vid): return next((f for f in self.fabs if vid in f.vcs), self.fabs[0])

    @property
    def nsx(self): return self.fabs[0].nsx

    @property
    def jobs(self): return self.fabs[0].jobs

    @jobs.setter
    def jobs(self, j):
        for f in self.fabs: f.jobs = j

    @property
    def vc(self): return {k: v for f in self.fabs for k, v in (f.vc or {}).items()}

    @property
    def tree_(self):
        """인스턴스마다 읽은 트리를 하나로 합친다. 맨 위 개체에 inst(인스턴스 표시)를 단다."""
        T = [f.tree_ for f in self.fabs]
        if not any(T): return None
        key = tuple((id(t), t and t.get('t'), t and len(t.get('hosts', ())), t and len(t.get('edges', ())), getattr(f, 'err', '')) for f, t in zip(self.fabs, T))      # SCN-03: 동기화 실패(err)가 바뀌면 다시 만든다 — 트리가 그대로여도 'Connected'로 남지 않게
        if self._t[0] == key: return self._t[1]
        base = next(t for t in T if t); o = dict(base, mgr=[], edges=[], hosts=[], vc={}, insts=[])
        cnt = {}
        for f, t, i in zip(self.fabs, T, self.insts):
            o['insts'].append(dict(i, version=(t or {}).get('version', ''), t=(t or {}).get('t'), synced=bool(t), vcs=sorted(f.vcs), err=getattr(f, 'err', ''), cnt=dict((t or {}).get('cnt') or {})))      # MSYNC-N1: 버전 · 개수는 그 인스턴스의 마지막 성공 동기화 값(다른 인스턴스가 동기화 중이거나 실패해도 비우지 않는다)
            if not t: continue
            for k in ('mgr', 'edges'):
                for x in t.get(k, []): x['inst'] = f.px
                o[k] += t.get(k, [])
            o['hosts'] += t.get('hosts', []); o['vc'].update(t.get('vc') or {})
            for k, v in (t.get('cnt') or {}).items(): cnt[k] = cnt.get(k, 0) + v
        if 'vcs' in cnt: cnt['vcs'] = len(o['vc'])      # Multi NSX vCenter 는 한 번만(QA A-4)
        o['cnt'] = cnt; o['over'] = self.over_say(); o['t'] = max(t['t'] for t in T if t)
        o['version'], o['manager'] = (T[0] or {}).get('version', ''), self.c.get('manager')
        self._t = (key, o); return o

    @tree_.setter
    def tree_(self, v): self.fabs[0].tree_ = v

    @property
    def raw(self): return self.fabs[0].raw

    def topos(self):
        """인스턴스마다 (Fabric, Topo). 동기화하지 않은 인스턴스는 뺀다. 하나도 없으면 오류"""
        o = []
        for f in self.fabs:
            try: o.append((f, f.topo()))
            except RuntimeError: continue
        if not o: raise RuntimeError('Sync the inventory first (Sync Inventory)')
        return o

    def topo(self):
        """여러 NSX: 인스턴스별 Topo 를 묶은 것(MultiTopo). 목록(seg · t1 …)은 이어 붙여 읽을 수 있지만, 경로 · 이름으로 찾는 일은 인스턴스마다(parts) 한다.
        예전에는 모든 NSX 의 구성을 한 Topo 로 합쳐 같은 Policy 경로(/infra/tier-1s/T1-01 …)의 이름 · Tier-0 연결이 섞이고 locate 는 첫 NSX 만 보았다"""
        if len(self.fabs) == 1: return self.fabs[0].topo()
        import diag
        key = tuple((f.topo_[0], id(f.topo_[1])) for f in self.fabs)
        if getattr(self, '_tp', (None,))[0] != key: self._tp = (key, diag.MultiTopo([(f, self.name(f)) for f, _ in self.topos()]))
        return self._tp[1]

    def for_ip(self, *ips):
        """IP가 VM 또는 세그먼트 · VIP 로 잡히는 NSX. 못 찾으면 첫 NSX. 색인(Topo.has)만 본다 — 인스턴스마다 locate(트리 훑기 · NAT 연쇄)를 돌리지 않는다"""
        if len(self.fabs) == 1: return self.fabs[0]
        for ip in ips:
            for f in self.fabs:
                try:
                    if f.topo().has(ip): return f
                except Exception: continue
        return self.fabs[0]

    # 인스턴스 전체에 하는 일
    def each(self, fn):
        out = []
        for f in self.fabs:
            try: out.append((f, fn(f), None))
            except Exception as e: out.append((f, None, e))
        return out

    def reap(self, *a, **k):
        for f in self.fabs: f.reap(*a, **k)

    def opened(self): return sum(f.opened() for f in self.fabs)
    def close(self):
        for f in self.fabs: f.close()

    def restore(self):
        for f in self.fabs: f.restore()

    def save(self):
        for f in self.fabs:
            if f.tree_: f.save()

    def name(self, f): return next((i['name'] for i in self.insts if i['px'] == f.px), f.c.get('manager'))

    def map_vcs(self, only=None):
        """NSX마다 compute manager 목록을 읽어 등록한 vCenter와 맞춘다. 배정이 바뀌면 vCenter를 그 Fabric으로 옮긴다.
        only: 이 Fabric 들의 NSX 만 읽는다(세계 하나 동기화 — 다른 세계 NSX 를 부르지 않는다, QA A-5). 읽지 않았거나 읽기에
        실패한 NSX 는 마지막으로 읽은 목록(cms)을 그대로 써서 vcmap · vcmulti · Fabric 의 vCenter 를 지킨다(실패로 비우지 않는다)"""
        R_ = {}
        for f in self.fabs:
            for v in list(f.vcs.values()): R_.setdefault(v.c['id'], v)
        regs = list(R_.values())
        def ips(a):
            try: return {x[4][0] for x in socket.getaddrinfo(a, 443)}
            except OSError: return set()
        rip = {v.c['id']: ips(v.c['addr']) | {v.c['addr'].lower()} for v in regs}; old = self.store.get('cms') or {}; cms, vm, got = {}, dict(self.store.get('vcmap') or {}), {}
        def rd(f):
            try: return f.nsx.all('/api/v1/fabric/compute-managers'), None
            except Exception as e: return None, e
        fs = [f for f in self.fabs if only is None or f in only]
        with cf.ThreadPoolExecutor(max(1, min(SYNC_PAR, len(fs) or 1))) as p: RD = dict(zip([f.px for f in fs], p.map(rd, fs)))      # MSYNC-N1: 닿지 않는 NSX 하나가 다른 NSX의 읽기를 기다리게 하지 않는다
        for f in self.fabs:
            L, e = RD.get(f.px, (None, None))
            if L is None:
                o = old.get(f.px)
                if o and isinstance(o.get('list'), list) and (o['list'] or not o.get('err')):      # 지난 목록 그대로(읽지 않은 세계 · 이번에 닿지 않은 NSX)
                    o = dict(o)
                    if e is not None: o.update(err=str(e), err_t=time.time())
                    cms[f.px] = o
                    for m in o['list']:
                        if m.get('vc') and m['vc'] in rip: got.setdefault(m['vc'], []).append(f.px)
                elif e is not None: cms[f.px] = {'err': str(e), 'list': []}
                elif o: cms[f.px] = o
                continue
            out = []
            for m in L:
                srv = str(m.get('server', '')); fp = ((m.get('credential') or {}).get('thumbprint') or '').upper(); a = ips(srv) | {srv.lower()}
                hit = next((v.c['id'] for v in regs if (fp and fp == (v.c.get('fp') or '').upper()) or (a & rip[v.c['id']])), '')
                if hit: got.setdefault(hit, []).append(f.px)
                st = (m.get('origin_properties') or [])
                out.append({'server': srv, 'name': m.get('display_name', srv), 'type': m.get('origin_type', ''), 'vc': hit, 'ver': next((p.get('value') for p in st if p.get('key') == 'version'), '')})
            cms[f.px] = {'list': out, 't': time.time()}
        for vid, L in got.items(): vm[vid] = L[0]      # 여러 NSX가 같은 vCenter를 등록했으면 먼저 등록한 인스턴스(첫 NSX 우선 — self.fabs 순서)
        pin = self.store.get('vcpin') or {}; multi = {vid: L for vid, L in got.items() if len(L) > 1 and vid not in pin}      # Multi NSX(compute manager 'Multi NSX', NSX 3.2.2+): 그 NSX 들의 세계마다 나온다
        for vid in list(vm):
            if vid not in rip: vm.pop(vid)
        for k in cms:
            for m in cms[k]['list']: m['also'] = [p for p in got.get(m['vc'], []) if p != k] if m['vc'] else []
        self.store.put('vcmap', vm); self.store.put('cms', cms); self.store.put('vcmulti', multi); self.mv += 1
        for v in regs:      # 배정이 바뀐 vCenter를 옮긴다(관리자 지정 vcpin 이 먼저). Multi NSX vCenter 는 그 NSX 들의 Fabric 마다 따로 둔다
            vid = v.c['id']; want = self.by_px(pin.get(vid, vm.get(vid, ''))) or self.fabs[0]; also = {f for f in (self.by_px(p) for p in multi.get(vid, ())) if f} | {want}
            for f in self.fabs:
                if f in also and vid not in f.vcs: f.vcs[vid] = v if f is want else type(v)(v.c)
                elif f not in also and vid in f.vcs: f.vcs.pop(vid, None); f.vcinv.pop(vid, None)
        return vm, cms

    def sync(self, scope='all', step=lambda *a: None):
        """scope: all · nsx(모든 NSX) · nsx:<표시>(그 NSX만) · vCenter id."""
        if scope.startswith('nsx:'):
            f = self.by_px(scope[4:])
            if not f: raise RuntimeError('NSX instance not found')
            try: self.map_vcs(only=[f])      # 그 NSX 의 compute manager 만(QA A-5)
            except Exception: pass
            try: r = f.sync('nsx', step); f.err = ''; return r      # OPS-R1: NSX 하나만 동기화해도 전체 동기화와 같이 그 NSX의 오류 상태를 갱신한다(성공하면 지우고 실패하면 남긴다)
            except Exception as e: f.err = str(e) or type(e).__name__; raise
        if scope not in ('all', 'nsx'): return self.vc_owner(scope).sync(scope, step)
        try: step('Matching vCenters to NSX instances'); self.map_vcs()
        except Exception: pass
        return self.sync_all(scope, step)

    def sync_all(self, scope, step):
        """MSYNC-N1: 인스턴스를 동시에(최대 SYNC_PAR개) 동기화한다. 인스턴스마다 진행(self.sprog)을 따로 두고, 한 인스턴스의 실패는
        다른 인스턴스를 막거나 비우지 않는다(실패한 인스턴스는 마지막으로 성공한 트리 · 버전 · 개수를 그대로 둔다).
        모든 인스턴스가 실패했을 때만(또는 NSX 하나뿐일 때) 오류를 올린다"""
        import devices
        t0, c0, n = time.time(), dict(devices.STAT), len(self.fabs)
        if n == 1:
            f = self.fabs[0]; self.sprog = {f.px: {'px': f.px, 'name': self.name(f), 'state': 'run', 'step': '', 't0': t0}}
            def w1(s): self.sprog[f.px]['step'] = s; step(s)
            try: r = f.sync(scope, w1); f.err = ''; self.sprog[f.px].update(state='ok', sec=round(time.time() - t0, 1)); return self._merge([r], [], t0, c0)
            except Exception as e: f.err = str(e) or type(e).__name__; self.sprog[f.px].update(state='fail', err=f.err[:300]); raise
        P = {f.px: {'px': f.px, 'name': self.name(f), 'state': 'wait', 'step': 'Waiting', 't0': 0, 'sec': None} for f in self.fabs}; self.sprog = P
        lk = threading.Lock()
        def say():
            with lk: step(' · '.join('%s: %s' % (z['name'], z['step']) for z in P.values()))
        def one(f):
            z = P[f.px]
            if self.sstop.is_set(): z.update(state='cancel', step='Cancelled'); say(); return None, None
            z.update(state='run', step='Starting', t0=time.time()); say()
            def w(s): z['step'] = s; say()
            try:
                r = f.sync(scope, w); f.err = ''; z.update(state='ok', step='Done', sec=round(time.time() - z['t0'], 1)); say(); return r, None
            except Exception as e:
                f.err = str(e) or type(e).__name__; z.update(state='fail', step='Failed', err=f.err[:300], sec=round(time.time() - z['t0'], 1)); say(); return None, '%s: %s' % (z['name'], f.err)
        with cf.ThreadPoolExecutor(max(1, min(SYNC_PAR, n))) as p: out = list(p.map(one, self.fabs))
        R = [r for r, _ in out if r]; errs = [e for _, e in out if e]
        if not R: raise RuntimeError('; '.join(errs) or 'Cancelled')
        return self._merge(R, errs, t0, c0)

    def _merge(self, R, errs, t0, c0):
        import devices
        d = dict(R[0]); d['cnt'] = {}
        for r in R:
            for k, v in (r.get('cnt') or {}).items(): d['cnt'][k] = d['cnt'].get(k, 0) + v
        if 'vcs' in d['cnt']: d['cnt']['vcs'] = len({i for f in self.fabs for i in list(f.vcs)})      # Multi NSX vCenter 는 한 번만(QA A-4). 사본으로 돈다(VC-RACE)
        for k in ('add', 'del'): d[k] = [x for r in R for x in r.get(k) or []][:200]
        for k in ('nadd', 'ndel'):
            if k in d: d[k] = sum(r.get(k) or 0 for r in R)
        d['sec'] = round(time.time() - t0, 1)      # 동시에 돌므로 인스턴스 시간의 합이 아니라 전체 경과 시간
        for k in ('api', 'ssh', 'vc'): d[k] = devices.STAT[k] - c0[k]      # 인스턴스 결과의 호출 수는 같은 시간에 돈 다른 인스턴스 것도 세므로 더하지 않는다
        d['over'] = self.over_say()
        d['err'] = errs + [x for r in R for x in (r.get('err') or [])]
        d['notes'] = [x for r in R for x in (r.get('notes') or [])]      # 알림(오류 아님: 기본 인증 사용 등 — QA OPS18-c)
        d['insts'] = [dict(z) for z in (getattr(self, 'sprog', None) or {}).values()] if len(self.fabs) > 1 else []
        return d

    def over_say(self):
        """MSYNC-N1 · FF-N1: Form factor 초과를 한 번만. 한도는 월드(NSX 인스턴스와 그 vCenter) 하나당이므로 월드마다 판정하고(Fabric.total),
        넘은 월드만 이름과 함께 적는다(NSX 가 하나면 예전과 같은 문구). 마지막으로 성공한 동기화 수를 쓴다"""
        import ff
        fs = [f for f in self.fabs if (getattr(f, 'tree_', None) or {}).get('cnt') and hasattr(f, 'total')]
        if not fs: return ''
        out = []
        for f in fs:
            over = [x for x in ff.check(f.total(f.tree_['cnt']))[0] if x[0] != 'nsx']
            if over: out.append(ff.say_w(over, self.name(f), len(self.fabs) > 1))      # C-VCWORLD: vCenter 수 초과는 NSX 인스턴스 이름 · 수 · 한도 · 조치를 한 문장으로
        nx = ff.check({'nsx': len(self.fabs)})[0]
        if nx: out.insert(0, ff.say(nx))
        return '; '.join(out)


def merge_read(R):
    """watch.read 결과 여러 개를 하나로. 사전은 합치고 숫자는 더한다."""
    o = {}
    for r in R:
        if not isinstance(r, dict): continue
        for k, v in r.items():
            if k not in o: o[k] = v
            elif isinstance(v, dict) and isinstance(o[k], dict): o[k] = dict(o[k], **v)
            elif isinstance(v, (int, float)) and isinstance(o[k], (int, float)) and not isinstance(v, bool): o[k] = o[k] + v
            elif isinstance(v, list) and isinstance(o[k], list): o[k] = o[k] + v
    return o
