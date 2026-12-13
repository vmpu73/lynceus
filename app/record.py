"""기록 보관함 — 화면에 보여 주려고 읽은 값을 저장한다. 지우기 전에는 남고, 용량이 차면 새 기록만 멈춘다."""
import bisect, collections, gzip, json, os, re, secrets, threading, time
import ff


def flat(kind, d):
    """저장한 표본을 이름과 숫자로 편다."""
    if kind == 'live': return {k: v for k, v in d.items() if isinstance(v, (int, float))}
    if kind == 'top':
        w = max((v for v in d['vm'] if v['rdymax'] is not None), key=lambda v: v['rdymax'], default=None); o = {'CPU average %': d['cpu']['avg'], 'CPU busiest core %': d['cpu']['max'], 'Memory used %': d['mem']['used'], 'Balloon MB': d['mem']['balloon'], 'Swap MB': d['mem']['swap'], 'VM max Ready %': w['rdymax'] if w else 0, 'Drop max %': max([max(n['rxd'], n['txd']) for n in d['net']] or [0]), 'Disk latency max ms': max([x['gavg'] for x in d['device']] or [0])}
        for v in sorted(d['vm'], key=lambda v: -v['used'])[:30]: o['VM %s CPU used %%' % v['name']] = v['used']; o['VM %s Ready %%' % v['name']] = v['rdymax']
        return {k: v for k, v in o.items() if v is not None}      # QA OPS9-N2: 읽지 못한 값(None)은 0으로 기록하지 않는다
    if kind == 'core': return {**{'DPDK core %s %%' % z['core']: z['usage'] for z in d['dp']}, **{'Service core %s %%' % z['core']: z['usage'] for z in d['svc']}, **{'DPDK core %s slowpath pps' % z['core']: z['slowpath'] for z in d['dp']}, **{'Service %s %%' % k: v for k, v in (d.get('group') or [])}, **({'Memory used %': d['mem']} if d.get('mem') is not None else {})}
    return {}


class Records:
    def __init__(self, store):
        self.s, self.dir, self.lock, self.open, self.full = store, os.path.join(store.root, 'records'), threading.RLock(), {}, False; self.tomb = {}
        os.makedirs(self.dir, exist_ok=True)
        store.q('create table if not exists rec(id text primary key, kind text, obj text, name text, t0 real, t1 real, n integer, bytes integer, who text, note text)')
        if 'exp' not in {x['name'] for x in store.q('pragma table_info(rec)')}: store.q('alter table rec add column exp real default 0')
        self._used, self._dec = None, collections.OrderedDict()      # _used: 기록 전체 크기(메모리 합계, sweep · prune이 DB로 맞춘다). _dec: 풀어 둔 기록(시각 클릭용, 최근 2개)
        self.on = {}      # 사용자가 Record를 누른 대상만 저장한다
        try:      # 재시작 전에 녹화 중이던 대상: 화면이 다시 연결되면(90초 안) 이어 쓴다
            for k, v in json.load(open(os.path.join(self.dir, 'on.json'))):
                if v.get('until', 0) > time.time(): v['seen'] = time.time(); self.on[tuple(k)] = v
        except (OSError, ValueError): pass
        for r in store.q('select * from rec'):      # 비정상 종료 때 덜 적힌 크기를 맞춘다
            p = self.path(r['id'])
            if not os.path.exists(p): store.q('delete from rec where id=?', r['id'])
            elif os.path.getsize(p) != r['bytes']: store.q('update rec set bytes=? where id=?', os.path.getsize(p), r['id'])

    def path(self, i):
        if not re.match(r'^[0-9a-f]{12}$', str(i)): raise ValueError('Recording not found')
        return os.path.join(self.dir, i + '.gz')

    def used(self, fresh=False):
        """기록 전체 크기. 예전에는 표본마다 DB 전체를 더했다(QA L8): 메모리 합계를 쓰고 flush · 삭제 때 고치며, sweep마다 DB 합으로 다시 맞춘다"""
        if fresh or self._used is None: self._used = self.s.q('select coalesce(sum(bytes),0) b from rec')[0]['b']
        return self._used

    def _grow(self, d):
        if self._used is not None: self._used = max(0, self._used + d)

    MINFREE = 256 << 20      # 디스크 여유가 이보다 적으면 새 표본을 쓰지 않는다(로그인 · 화면이 쓸 공간을 남긴다)

    def at(self, i, t):
        """기록 i에서 시각 t에 가장 가까운 표본. 풀어 둔 기록을 파일 크기 · 수정 시각이 같으면 다시 쓴다(클릭마다 수십 MB를 다시 풀지 않는다)"""
        p = self.path(i); self.sweep()
        try: st = os.stat(p)
        except OSError: return None
        k = (st.st_size, st.st_mtime)
        with self.lock:
            c = self._dec.get(i)
            if not c or c[0] != k:
                L = sorted(self.rows(i), key=lambda z: z[0]); c = (k, [z[0] for z in L], L); self._dec[i] = c
                while len(self._dec) > 2: self._dec.popitem(last=False)
            self._dec.move_to_end(i); ts, L = c[1], c[2]
        if not L: return None
        j = bisect.bisect_left(ts, t); best = min((q for q in (j - 1, j) if 0 <= q < len(L)), key=lambda q: abs(ts[q] - t)); return L[best]

    budget = None      # server.py가 storage_budget.Budget을 넣는다. 없으면(시험 · 단독 사용) 예전처럼 form factor 기록 GB

    def quota(self):
        """기록이 지금 쓸 수 있는 한도(바이트): 저장 공간 예산의 limit(한도 비율과 디스크 여유 중 작은 값)"""
        if self.budget:
            try: return int(self.budget.limit('rec'))
            except Exception: pass
        return int(ff.L['recgb'] * (1 << 30))

    def over(self):
        """새로 쓰지 않을 때: 한도를 넘었거나 한도가 0(설정에서 0 = 새로 기록하지 않음, 지우지는 않는다)"""
        q = self.quota(); return q <= 0 or self.used() > q

    def keep(self):
        """자동 삭제가 지킬 크기: 예산의 keep(저장한 한도 또는 고정 기준 — 여유가 줄어도 줄지 않는다, 0으로 저장했으면 None)"""
        if self.budget:
            try: return self.budget.keep('rec')
            except Exception: pass
        return self.quota()

    def put(self, kind, obj, name, who, data, t=None, gap=120, since=None, force=None):
        """같은 대상의 값이 이어지면 한 기록에 붙인다."""
        t = t or time.time(); k = (kind, obj); o = force or self.on.get(k)
        if not o: return None
        if not force and time.time() - o.get('seen', time.time()) > 90: self.on.pop(k, None); return None   # 화면을 떠난 지 90초가 지난 녹화는 끝난 것
        o['seen'] = time.time()
        if time.time() > o.get('until', 9e12): self.on.pop(k, None); return None
        if self.tomb.get(k, 0) >= (since or t): return None      # 삭제하기 전에 읽기 시작한 값은 다시 적지 않는다
        with self.lock:
            if self.over(): self.full = True; return None
            try: low = self.s.free() < self.MINFREE
            except (OSError, AttributeError): low = False
            if low: self.full = True; return None      # 디스크가 거의 가득 참: 기록만 멈추고 화면의 실시간 값은 계속 보인다
            self.full = False; r = self.open.get(k)
            if not r or t - r['t1'] > gap or t - r['t0'] > 6 * 3600 or not os.path.exists(self.path(r['id'])):
                if r: self.flush(r)
                r = self.open[k] = {'id': secrets.token_hex(6), 't0': t, 't1': t, 'n': 0, 'buf': [], 'fl': time.time()}; open(self.path(r['id']), 'wb').close()
                self.s.q('insert into rec(id,kind,obj,name,t0,t1,n,bytes,who,note,exp) values(?,?,?,?,?,?,?,?,?,?,?)', r['id'], kind, obj, name, t, t, 0, 0, o.get('who') or who, o.get('note', ''), time.time() + o['keep'])
            r['buf'].append(json.dumps([round(t, 2), data], ensure_ascii=False)); r['n'] += 1; r['t1'] = t
            if time.time() - r['fl'] > 10 or len(r['buf']) >= 30: self.flush(r)
            return r['id']

    def keep_on(self):
        try:
            with open(os.path.join(self.dir, 'on.json.tmp'), 'w') as h: json.dump([[list(k), v] for k, v in self.on.items()], h)
            os.replace(os.path.join(self.dir, 'on.json.tmp'), os.path.join(self.dir, 'on.json'))
        except OSError: pass

    def start(self, L, who, keep, note):
        for kind, obj in L: self.on[(kind, obj)] = {'who': who, 'keep': keep, 'note': note, 'until': time.time() + 24 * 3600, 'seen': time.time(), 't0': self.on.get((kind, obj), {}).get('t0') or time.time()}; self.open.pop((kind, obj), None)
        self.keep_on()

    def stop(self, L):
        with self.lock:
            for k in L:
                self.on.pop(k, None); r = self.open.pop(k, None)
                if r: self.flush(r)
            self.keep_on()

    def one(self, kind, obj, name, who, data, keep, note):
        with self.lock:
            i = self.put(kind, obj, name, who, data, gap=-1, force={'keep': keep, 'note': note, 'who': who}); r = self.open.pop((kind, obj), None)
            if r: self.flush(r)
            return i

    def flush(self, r):
        if not r['buf']: return
        b0 = os.path.getsize(self.path(r['id'])) if os.path.exists(self.path(r['id'])) else 0
        try:
            with gzip.open(self.path(r['id']), 'ab', 6) as h: h.write(('\n'.join(r['buf']) + '\n').encode())
        except OSError as e:      # 디스크가 가득 참: 이 표본 묶음은 버리고 기록을 멈춘다(앱은 계속)
            r['buf'] = []; r['fl'] = time.time(); self.full = True
            try: self.s.disk_error(e)
            except AttributeError: pass
            return
        b1 = os.path.getsize(self.path(r['id'])); self._grow(b1 - b0)
        r['buf'] = []; r['fl'] = time.time(); self.s.q('update rec set t1=?, n=?, bytes=? where id=?', r['t1'], r['n'], b1, r['id'])

    def sweep(self, all_=False, now=False):
        with self.lock:
            if all_ or time.time() - getattr(self, '_ut', 0) > 60: self._ut = time.time(); self.used(True)      # 메모리 합계를 DB 합으로 맞춘다(1분마다)
            for k, o in list(self.on.items()):      # 화면을 떠나 값이 끊긴 기록은 끝낸다
                if time.time() - o['seen'] > 90: self.on.pop(k, None)
            for k, r in list(self.open.items()):
                if r['buf'] and (all_ or now or time.time() - r['fl'] > 10): self.flush(r)
                if all_ or time.time() - r['t1'] > 180: self.open.pop(k, None)

    def list(self):
        self.sweep(now=True); return self.s.q('select * from rec order by t0 desc limit 2000')

    def rows(self, i):
        self.sweep(); p = self.path(i)
        if not os.path.exists(p): raise ValueError('Recording not found')
        with self.lock, gzip.open(p, 'rt') as h: L = h.read().splitlines()
        for l in L:
            try: yield json.loads(l)
            except ValueError: pass

    def series(self, obj, kind, a, b, mx=1500):
        """기간 안에 있는 여러 기록을 이어 하나의 시계열로 만든다. 줄일 때는 구간마다 최솟값이 아니라 최댓값을 남긴다."""
        self.sweep(now=True); o = []
        for r in self.s.q('select * from rec where obj=? and kind=? and t1>=? and t0<=? order by t0', obj, kind, a, b):
            for t, d in self.rows(r['id']):
                if a <= t <= b: o.append((t, flat(kind, d)))
        o.sort(key=lambda z: z[0]); n, k = len(o), max(1, -(-len(o) // mx))
        if k > 1:
            q = []
            for i in range(0, n, k):
                g = o[i:i + k]; v = {}
                for _, d in g:
                    for x, y in d.items(): v[x] = max(v.get(x, y), y)
                q.append((g[len(g) // 2][0], v))
            o = q
        return {'rows': o, 'n': n, 'step': k}

    def wipe(self, a, b, obj=None, kind=None):
        """기간 안의 기록을 지운다. 걸쳐 있는 기록은 그 기간의 표본만 빼고 남긴다."""
        self.sweep(True); cut = gone = 0
        with self.lock:
            for r in self.s.q('select * from rec where t1>=? and t0<=?', a, b):
                if obj and r['obj'] != obj or kind and r['kind'] != kind: continue
                L = list(self.rows(r['id'])); keep = [x for x in L if not a <= x[0] <= b]
                if not keep: self.delete([r['id']]); gone += 1
                elif len(keep) < len(L):
                    p = self.path(r['id'])
                    with gzip.open(p + '.tmp', 'wb', 6) as h: h.write(('\n'.join(json.dumps(x, ensure_ascii=False) for x in keep) + '\n').encode())
                    os.replace(p + '.tmp', p); self.s.q('update rec set t0=?, t1=?, n=?, bytes=? where id=?', keep[0][0], keep[-1][0], len(keep), os.path.getsize(p), r['id']); cut += 1; self._used = None
            if obj and kind: self.tomb[(kind, obj)] = time.time()
            self.full = self.over()
        return gone, cut

    def prune(self, days):
        """보관 기간이 지난 기록을 지우고, 한도의 90%를 넘으면 오래된 것부터 80%까지 줄인다."""
        old = [r['id'] for r in self.s.q('select id from rec where (exp>0 and exp<?) or (exp=0 and t1<?)', time.time(), time.time() - 86400 * days)]
        if old: self.delete(old)
        n = len(old)
        k = self.keep()
        if k is not None and self.used() > .9 * k:
            for r in self.s.q('select id,bytes from rec order by t1'):
                if self.used() <= .8 * k: break
                if not any(o['id'] == r['id'] for o in self.open.values()): self.delete([r['id']]); n += 1
        self.full = self.over(); return n

    def delete(self, ids):
        with self.lock:
            self._used = None
            for i in ids:
                p = self.path(i); self.s.q('delete from rec where id=?', i); self._dec.pop(i, None)
                for k, r in list(self.open.items()):
                    if r['id'] == i: self.open.pop(k)
                if os.path.exists(p): os.unlink(p)
            self.full = self.over()
