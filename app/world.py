"""NSX 인스턴스 전환(세계). NSX 인스턴스마다 서로 관계없는 세계 하나: 한 화면(요청)은 한 세계만 본다.

- 세계 = NSX Manager 클러스터 하나 + 그 NSX 의 compute manager 로 연결된 vCenter + Edge · 호스트 · VM · 논리 개체.
- 세계 키: 첫 NSX '1', 두 번째부터 인스턴스 id('2', '3' …), NSX 어디에도 연결되지 않은 vCenter 는 'u'(소속 없음).
- 요청마다 세계를 W(contextvar)에 둔다(server.need 가 정한다). server.fab() 는 W 가 있으면 그 세계의 World 를 돌려준다.
  World 는 Hub 와 같은 모양이지만 Fabric 이 하나뿐이라(len(fabs) == 1) Hub 의 '인스턴스 하나' 경로를 그대로 탄다:
  다른 세계의 ID 는 찾지 못하고(pick 이 이 세계 Fabric 만 고른다) 목록 · 트리 · 지도에는 이 세계 개체만 나온다.
- vCenter 소속은 vcmap(compute manager 대조) · vcpin(관리자가 통합 화면에서 지정)으로 정한다. 여러 NSX 에 등록된 vCenter
  (compute manager 'Multi NSX')는 vcmulti 에 따라 그 NSX 들의 Fabric 마다 따로 읽힌다 — 각 세계에서는 그 NSX 가 준비한
  호스트만 transport node 로 붙고 나머지는 'NSX 미준비'(nonsx) 호스트다.
"""
import contextvars, time
from hub import Hub, MView, Stop

W = contextvars.ContextVar('lyn_world', default=None)
UN = 'u'
HUB = lambda: None      # 지금 허브(server 가 정한다) — of_ids 가 소속 없음 세계를 알아보는 데 쓴다
NONSX = 'This world has no NSX Manager. Assign the vCenter to an NSX instance in Administration › Integrations'
ENVS = ('prod', 'dev', 'stage', 'dr', 'test')      # 환경 표식(그 밖은 직접 입력)


def px_of(k):
    """세계 키 → Fabric 표시(px). 모르는 모양이면 None"""
    k = str(k if k is not None else '').strip()
    if k in ('', '1', 'n1~'): return ''
    if k == UN: return UN
    if k.isdigit(): return 'n%s~' % k
    if k.startswith('n') and k.endswith('~') and k[1:-1].isdigit(): return k
    return None


def key_of(px): return UN if px == UN else (px[1:-1] if px else '1')


def active(hub):
    """세계 전환을 쓰는가: NSX 가 둘 이상일 때(하나면 지금처럼 그 NSX 하나가 전부다)"""
    return bool(hub) and len(getattr(hub, 'fabs', ())) > 1


def unassigned(hub):
    """어느 NSX 에도 연결되지 않은 vCenter id. compute manager 대조(cms)를 한 번도 못 했으면 판단하지 않는다(빈 집합).
    허브마다 대조 판(hub.mv — map_vcs 가 올린다)이 같으면 다시 읽지 않는다: 저장소(복호화)를 요청 · 개체마다 부르지 않는다(QA A-1)"""
    if not active(hub): return frozenset()
    key = getattr(hub, 'mv', 0); z = hub.__dict__.get('_unc')
    if z is not None and z[0] == key: return z[1]
    st = hub.store; cms = st.get('cms') or {}
    if not cms or all((v or {}).get('err') and not (v or {}).get('list') for v in cms.values()): o = frozenset()
    else:
        vm, pin = st.get('vcmap') or {}, st.get('vcpin') or {}
        o = frozenset(v['id'] for v in hub.c.get('vcenters') or [] if not v.get('off') and v['id'] not in vm and v['id'] not in pin)
    hub.__dict__['_unc'] = (key, o); return o


def keys(hub):
    if not hub: return []
    o = [key_of(f.px) for f in hub.fabs]
    if active(hub) and unassigned(hub): o.append(UN)
    return o


def get(hub, k):
    """세계 k 의 World(허브마다 한 번 만들어 둔다). 없는 세계면 ValueError"""
    if px_of(k) is None or str(k) not in keys(hub) and key_of(px_of(k)) not in keys(hub): raise ValueError('NSX instance not found. Pick another one in the instance switcher')
    k = key_of(px_of(k)); c = hub.__dict__.setdefault('_worlds', {})
    if k not in c: c[k] = World(hub, k)
    return c[k]


class FView:
    """Fabric 사전(idx · vcs)을 이 세계에 보이는 것만 읽는다. 숨길 것이 없으면 원본을 그대로 쓴다(빠른 길).
    숨기거나(세계 1) 보일(소속 없음) ID 집합은 인벤토리 판마다 한 번만 만든다(QA A-1: 개체마다 판정 · 저장소 읽기 없음)"""
    def __init__(s, w, a, ok): s.w, s.a, s.ok = w, a, ok; s._c = (None, None)
    def _d(s): return getattr(s.w.fabs[0], s.a)
    def _on(s): return s.w.filtering()
    def _set(s):
        """(보일 집합인가, ID 집합) — 판(사전 · 크기 · 트리 시각 · 소속 없는 vCenter)이 같으면 그대로"""
        d = s._d(); t = s.w.fabs[0].tree_ or {}; key = (id(d), len(d), t.get('t') if isinstance(t, dict) else None, s.w.hidden(), s.w.only())
        if s._c[0] == key: return s._c[1]
        U = s.w.wpx == UN; z = (U, frozenset(k for k, v in list(d.items()) if s.ok(k, v) == U))
        s._c = (key, z); return z
    def _vis(s, k):
        U, Z = s._set(); return (k in Z) == U
    def get(s, k, d=None):
        v = s._d().get(k, d)
        return v if v is d or not s._on() or s._vis(k) else d
    def __getitem__(s, k):
        v = s._d()[k]
        if s._on() and not s._vis(k): raise KeyError(k)
        return v
    def __contains__(s, k): return s.get(k, None) is not None
    def pop(s, k, *d): return s._d().pop(k, *d)
    def __setitem__(s, k, v): s._d()[k] = v
    def items(s):
        if not s._on(): return list(s._d().items())
        U, Z = s._set(); return [(k, v) for k, v in list(s._d().items()) if (k in Z) == U]
    def keys(s): return [k for k, _ in s.items()]
    def values(s): return [v for _, v in s.items()]
    def __iter__(s): return iter(s.keys())
    def __len__(s):
        if not s._on(): return len(s._d())
        U, Z = s._set(); d = s._d(); n = sum(1 for k in Z if k in d)
        return n if U else len(d) - n
    def __bool__(s): return len(s) > 0


class World(Hub):
    """한 세계만 보이는 Hub. Fabric 은 허브의 것을 같이 쓴다(읽기 · 장비 연결 · 캐시가 하나)"""
    def __init__(self, hub, k):
        self.hub, self.key = hub, k; px = px_of(k); self.wpx = px
        f = hub.fabs[0] if px == UN else hub.by_px(px)
        if f is None: raise ValueError('NSX instance not found')
        self.store, self.c = hub.store, dict(f.c)
        self.fabs = [f]
        i = next((dict(z) for z in hub.insts if z['px'] == f.px), {'px': f.px, 'id': k, 'name': f.c.get('manager'), 'manager': f.c.get('manager')})
        self.insts = [i] if px != UN else [{'px': '', 'id': UN, 'name': 'Unassigned vCenter', 'manager': ''}]
        if px == UN: self.c['manager'] = ''
        self.idx = FView(self, 'idx', lambda k_, x: self.see(x, k_))
        self.vcs = FView(self, 'vcs', lambda k_, v: self.vsee(k_))
        self.tops = MView(self, 'tops'); self.sstop = Stop(self); self._t = (None, None)
        import threading
        self.lk = threading.Lock(); self._hf = None; self._ipk = (None, {})

    # 보이는 것
    def hidden(self): return unassigned(self.hub) if self.wpx == '' else frozenset()
    def only(self): return unassigned(self.hub) if self.wpx == UN else None
    def filtering(self): return self.wpx == UN or bool(self.hidden())
    def vsee(self, vid):
        U = self.only()
        return vid in U if U is not None else vid not in self.hidden()

    def see(self, x, k=None):
        """개체 x 가 이 세계에 보이는가: 소속 없는 vCenter 의 'NSX 미준비' 호스트와 그 VM 은 소속 없음 세계에만"""
        k = k or (x or {}).get('id', ''); v = (x or {}).get('vc') or ''
        if not v and k.startswith('vm:'): v = k.split(':')[1]
        un = v and v in (self.only() if self.only() is not None else self.hidden()) and (x.get('nonsx') or x.get('kind') != 'host') and not (x.get('kind') == 'vm' and k.split(':')[1] not in self._unids())
        return bool(un) if self.wpx == UN else not un

    def _unids(self):
        """소속 없는 vCenter 의 미준비 호스트 표식(VM ID 둘째 칸) — VM 이 어느 호스트 밑인지. 트리 판마다 한 번"""
        U = self.only() if self.only() is not None else self.hidden(); t = self.fabs[0].tree_ or {}
        key = (id(t), t.get('t'), len(t.get('hosts', ())), U); z = self.__dict__.get('_uc')
        if z is not None and z[0] == key: return z[1]
        o = frozenset({h['id'].split(':', 1)[1] for h in t.get('hosts', ()) if h.get('nonsx') and h.get('vc') in U} | set(U))
        self.__dict__['_uc'] = (key, o); return o

    @property
    def vc(self): return {k: v for k, v in (self.fabs[0].vc or {}).items() if self.vsee(k)}

    @property
    def nsx(self):
        """소속 없음 세계에는 NSX 가 없다: 첫 NSX 를 부르지 않는다(QA A-6)"""
        if self.wpx == UN: raise RuntimeError(NONSX)
        return self.fabs[0].nsx

    @property
    def raw(self):
        if self.wpx == UN: return None
        return self.fabs[0].raw

    @property
    def tree_(self):
        f = self.fabs[0]; t = f.tree_
        if not t: return None
        H, U = self.hidden(), self.only()
        key = (id(t), t.get('t'), len(t.get('hosts', ())), len(t.get('edges', ())), getattr(f, 'err', ''), H, U)
        if self._t[0] == key: return self._t[1]
        o = dict(t)
        for k in ('mgr', 'edges'):
            for x in o.get(k) or []: x['inst'] = f.px
        if U is not None:
            o.update(mgr=[], edges=[], hosts=[h for h in t.get('hosts', ()) if h.get('nonsx') and h.get('vc') in U], vc={k: v for k, v in (t.get('vc') or {}).items() if k in U}, version='', manager='')
        elif H:
            o.update(hosts=[h for h in t.get('hosts', ()) if not (h.get('nonsx') and h.get('vc') in H)], vc={k: v for k, v in (t.get('vc') or {}).items() if k not in H})
        if U is not None or H:
            c = dict(t.get('cnt') or {}); c.update(hosts=len(o['hosts']), vms=sum(y.get('kind') == 'vm' for x in o['hosts'] for y in x.get('children') or ()), vcs=len(o['vc']))
            if U is not None: c.update(edges=0, t1=0, segs=0, vs=0)
            o['cnt'] = c
        i = self.insts[0]
        o['insts'] = [dict(i, version=o.get('version') or '', t=t.get('t'), synced=True, vcs=sorted(o.get('vc') or {}), err=getattr(f, 'err', '') if U is None else '')]
        o['world'] = self.key; o['manager'] = o.get('manager') if U is None else ''
        self._t = (key, o); return o

    @tree_.setter
    def tree_(self, v): self.fabs[0].tree_ = v

    def topo(self):
        if self.wpx == UN: raise RuntimeError(NONSX)
        return self.fabs[0].topo()

    def topos(self): return [(self.fabs[0], self.topo())]

    def vc_owner(self, vid): return self.fabs[0]
    def map_vcs(self): return self.hub.map_vcs(only=[] if self.wpx == UN else self.fabs)      # 이 세계 NSX 만 읽는다(QA A-5)
    def name(self, f): return self.insts[0]['name']
    def close(self): pass      # Fabric 은 허브가 닫는다
    def restore(self): pass

    def sync(self, scope='all', step=lambda *a: None):
        """이 세계만 동기화한다. all · nsx: 이 NSX(와 그 vCenter), vCenter id: 그 vCenter. 소속 없음 세계: 그 vCenter 들"""
        f = self.fabs[0]
        if self.wpx == UN:
            R = []
            for vid in sorted(self.only()) if scope in ('all', 'nsx') else [scope]:
                if not self.vsee(vid): raise ValueError('Object not found')
                R.append(f.sync(vid, step))
            if not R: raise RuntimeError('No vCenter in this world')
            return R[-1]
        if scope.startswith('nsx:'): scope = 'nsx'
        if scope not in ('all', 'nsx') and not self.vsee(scope): raise ValueError('Object not found')
        try: step('Matching vCenters to NSX instances'); self.hub.map_vcs(only=[f])      # 이 세계 NSX 의 compute manager 만(QA A-5). 다른 NSX 는 지난 대조 그대로
        except Exception: pass
        try: r = f.sync(scope, step); f.err = ''; return r
        except Exception as e: f.err = str(e) or type(e).__name__; raise


def info(hub, k, meta=None, last=None):
    """전환 메뉴 한 줄: 이름 · 환경 · 사이트 · 색 · Manager · 버전 · 동기화 상태 · 마지막 동기화 · vCenter"""
    w = get(hub, k); f = w.fabs[0]; t = f.tree_ or {}; m = dict((meta or {}).get(k) or {})
    cfg = {v['id']: v for v in hub.c.get('vcenters') or []}
    vids = sorted(set(w.vcs.keys()) | ({v for v in w.only()} if w.only() is not None else set()))
    if w.wpx != UN: vids = [v for v in vids if w.vsee(v)]
    vcs = [dict({'id': v, 'name': (cfg.get(v) or {}).get('name') or (cfg.get(v) or {}).get('addr') or v, 'addr': (cfg.get(v) or {}).get('addr', '')}, **vcsum1((f.vc or {}).get(v))) for v in vids]
    if w.wpx == UN:
        return dict(id=k, key=k, px=UN, name='Unassigned vCenter', nsx_host='', nsx_version='', vcenters=vcs, state='unassigned', err='', t=None, env=m.get('env', ''), site=m.get('site', ''), color=m.get('color', ''), un=1)
    off = any(n.get('off') for n in hub.c.get('nsxs') or [] if 'n%s~' % n['id'] == f.px)
    st = 'off' if off else 'failed' if getattr(f, 'err', '') else 'synced' if t else 'unsynced'
    return dict(id=k, key=k, px=f.px, name=w.insts[0]['name'] or f.c.get('manager'), nsx_host=f.c.get('manager') or '', nsx_version=t.get('version') or '', vcenters=vcs, state=st, err=str(getattr(f, 'err', '') or '')[:300], t=t.get('t'), env=m.get('env', ''), site=m.get('site', ''), color=m.get('color', ''),
                cnt={a: (t.get('cnt') or {}).get(a) for a in ('edges', 'hosts', 'vms', 't1', 'segs')} if t else {})


def vcsum1(z):
    """vCenter 하나의 수집 요약(통합 화면 '수집한 대상' · '버전' 칸): 호스트 · VM · 데이터스토어 수, 버전, 오류. 읽은 적 없으면 빈 사전"""
    if not isinstance(z, dict): return {}
    if z.get('error'): return {'error': str(z['error'])[:300], 'ver': z.get('ver') or ''}
    return {'hosts': len(z.get('hosts') or []), 'nvm': len(z.get('vms') or []) if 'vms' in z else z.get('nvm', 0), 'nds': len(z.get('ds') or []), 'ver': z.get('ver') or '', 'build': z.get('build') or ''}


def vcsum(hub):
    """모든 세계의 vCenter 요약, vCenter 마다 한 번(Multi NSX vCenter 를 세계마다 따로 세지 않는다 — 오류 없는 읽기를 먼저)"""
    o = {}
    for f in getattr(hub, 'fabs', ()) or ():
        for vid, z in (f.vc or {}).items():
            s = vcsum1(z)
            if s and (vid not in o or o[vid].get('error') and not s.get('error')): o[vid] = dict(s, id=vid)
    return [o[k] for k in sorted(o)]


def of_ids(ids, hub=None):
    """개체 ID 들의 세계 키(첫 ID 기준). 없으면 None. 표시 없는 ID 는 소속 없는 vCenter 의 것(그 세계 색인에 있거나 ID 둘째 칸이
    소속 없는 vCenter id)이면 'u', 아니면 첫 NSX '1'(QA A-8: 소속 없음 개체를 세계 1 것으로 보지 않는다)"""
    hub = hub if hub is not None else HUB()
    for i in ids or ():
        i = str(i or '').split('#')[0]
        if i.startswith('top:'): i = i[4:]
        if not i: continue
        if '~' in i[:6] and i[:1] == 'n': return i[1:i.index('~')]
        if hub is not None and active(hub):
            U = unassigned(hub)
            if U:
                p = i.split(':')
                if len(p) > 1 and p[1] in U: return UN
                try:
                    if i in get(hub, UN).idx: return UN
                except ValueError: pass
        return '1'
    return None
