"""파일 보관함(Files) — 사용자가 올린 파일을 어플라이언스에 두고 목록 · 내려받기 · 삭제, Export Requests로 Broadcom에 보낸다.

원칙
- 올린 내용은 실행하거나 해석하지 않는다. 디스크에 그대로 쓰고, 내려받을 때는 application/octet-stream + attachment로만 준다.
- 메모리에 통째로 올리지 않고 조각마다 디스크에 쓰면서 SHA-256을 계산한다.
- 파일 하나 상한 · 전체 용량 상한 · 어플라이언스 남은 공간 하한(2 GB)을 넘으면 거부한다.
- 저장 위치: <data>/files/<id>/<정리한 원래 이름>, 정보는 DB 표 file."""
import hashlib, os, re, secrets, shutil, threading, time, unicodedata

class Denied(Exception): pass


MINFREE = 2 << 30          # 어플라이언스 남은 공간이 이 아래로 내려가는 업로드는 거부
IDRE = re.compile(r'[0-9a-f]{32}')


def clean(n):
    """원래 파일 이름에서 경로 · 제어 문자를 떼고 글자 · 숫자 · . _ - 공백만 남긴다(최대 120자, 확장자 유지)"""
    n = unicodedata.normalize('NFC', str(n or '')).replace('\\', '/').split('/')[-1]
    n = ''.join(c for c in n if unicodedata.category(c)[0] != 'C' and (c.isalnum() or c in '._- '))
    n = re.sub(r'\s+', ' ', n).strip(' .')                 # 앞의 점을 떼므로 '..' · 숨김 파일이 될 수 없다
    if len(n) > 120:
        b, e = os.path.splitext(n); e = e if 0 < len(e) <= 16 else ''
        n = (b[:120 - len(e)].rstrip(' .') + e).strip(' .')
    return n or 'file'


class Files:
    def __init__(self, store, sett):
        self.s, self.sett = store, sett; self.dir = os.path.join(store.root, 'files'); os.makedirs(self.dir, mode=0o700, exist_ok=True)
        store.q('create table if not exists file(id text primary key, t real, who text, name text, size integer, sha256 text, note text)')
        try: store.q('alter table file add column w text')      # 올린 세계(NSX 인스턴스). 세계 전환 전에 올린 파일은 비어 있다(첫 세계)
        except Exception: pass
        self.lock = threading.Lock(); self.inflight = {}      # 올리는 중인 파일: id → 지금까지 받은 바이트(용량 상한 계산에 포함)
        for x in os.listdir(self.dir):                         # 재시작 전에 올리다 끊긴 조각을 치운다
            if IDRE.fullmatch(x) and not store.q('select 1 from file where id=?', x): shutil.rmtree(os.path.join(self.dir, x), ignore_errors=True)

    def limits(self):
        c = self.sett(); q = int(c.get('files_quota_gb', 20)) << 30
        if self.budget:
            try: q = self.budget.limit('files')      # 저장 공간 예산: 한도 비율과 디스크 여유 중 작은 값
            except Exception: pass
        return {'max': int(c.get('files_max_mb', 10240)) << 20, 'quota': q, 'minfree': MINFREE}

    budget = None      # server.py가 storage_budget.Budget을 넣는다

    def used(self): return self.s.q('select coalesce(sum(size),0) b from file')[0]['b']

    def list(self):
        L = self.limits(); u = shutil.disk_usage(self.s.root)
        return {'rows': self.s.q('select id,t,who,name,size,sha256,note,w from file order by t desc'), 'used': self.used(), 'quota': L['quota'], 'max': L['max'], 'free': u.free, 'minfree': MINFREE}

    def get(self, i, ok=None):
        """ok(기록) 가 거짓이면 없는 파일과 같게 — 디스크 확인보다 먼저(다른 세계 파일 이름이 오류 문구로 새지 않게)"""
        i = str(i or '')
        if not IDRE.fullmatch(i): raise ValueError('Invalid file ID')
        r = self.s.q('select * from file where id=?', i)
        if not r or (ok is not None and not ok(r[0])): raise ValueError('File not found')
        p = os.path.join(self.dir, i, r[0]['name'])
        if not os.path.isfile(p): raise ValueError('The file %s is missing on disk' % r[0]['name'])
        return r[0], p

    def precheck(self, n):
        """요청 크기(Content-Length)로 미리 거부: 끝까지 받은 뒤 거부하지 않도록"""
        L = self.limits(); room = L['quota'] - self.used() - sum(self.inflight.values())
        if n and n > room + (1 << 20): raise ValueError('Not enough space in Files: %.1f GB left of the %s quota. Delete files you no longer need' % (max(0, room) / 2**30, self.hsize(L['quota'])))
        if n and shutil.disk_usage(self.s.root).free - n < MINFREE: raise ValueError('The appliance disk would have less than 2 GB free. Delete files or other stored data first')

    # ── 올리기: begin → write(조각마다) → finish / abort ──
    def begin(self, name):
        i = secrets.token_hex(16); d = os.path.join(self.dir, i); os.makedirs(d, mode=0o700)
        f = open(os.path.join(d, '.part'), 'wb'); os.chmod(f.name, 0o600)
        with self.lock: self.inflight[i] = 0
        return {'id': i, 'name': clean(name), 'f': f, 'h': hashlib.sha256(), 'n': 0}

    def write(self, u, b):
        L = self.limits(); n = u['n'] + len(b)
        if n > L['max']: raise ValueError('%s is larger than the %s limit per file' % (u['name'], self.hsize(L['max'])))
        with self.lock:
            others = sum(v for k, v in self.inflight.items() if k != u['id'])
            if self.used() + others + n > L['quota']: raise ValueError('Not enough space in Files for %s: the quota is %s. Delete files you no longer need' % (u['name'], self.hsize(L['quota'])))
            self.inflight[u['id']] = n
        if shutil.disk_usage(self.s.root).free - len(b) < MINFREE: raise ValueError('The appliance disk would have less than 2 GB free. %s was not saved' % u['name'])
        u['f'].write(b); u['h'].update(b); u['n'] = n

    def finish(self, u, who, note, w=None):
        u['f'].close(); d = os.path.join(self.dir, u['id'])
        if not u['n']: self.abort(u); raise ValueError('%s is empty' % u['name'])
        os.replace(os.path.join(d, '.part'), os.path.join(d, u['name'])); sha = u['h'].hexdigest()
        self.s.q('insert into file(id,t,who,name,size,sha256,note,w) values(?,?,?,?,?,?,?,?)', u['id'], time.time(), who, u['name'], u['n'], sha, note, w)
        with self.lock: self.inflight.pop(u['id'], None)
        self.s.audit(who, 'file.upload', name=u['name'], size=u['n'], sha=sha[:16], id=u['id'])
        return {'id': u['id'], 'name': u['name'], 'size': u['n'], 'sha256': sha}

    def abort(self, u):
        try: u['f'].close()
        except Exception: pass
        shutil.rmtree(os.path.join(self.dir, u['id']), ignore_errors=True)
        with self.lock: self.inflight.pop(u['id'], None)

    def delete(self, i, who, admin):
        r, _ = self.get(i)
        if not admin and r['who'] != who: raise Denied('Only the user who uploaded this file or an administrator can delete it')
        self.s.q('delete from file where id=?', r['id']); shutil.rmtree(os.path.join(self.dir, r['id']), ignore_errors=True)
        self.s.audit(who, 'file.delete', name=r['name'], size=r['size'], sha=r['sha256'][:16], id=r['id']); return r

    @staticmethod
    def hsize(n): return '%d GB' % (n >> 30) if n >= 1 << 30 and not n % (1 << 30) else '%d MB' % (n >> 20)
