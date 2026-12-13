"""설정 · 사용자 · 이력 저장소. 장비 암호는 Fernet으로 암호화해 저장한다."""
import base64, collections, errno, hashlib, hmac, json, struct, os, re, secrets, shutil, sqlite3, sys, threading, time
from cryptography.fernet import Fernet, MultiFernet, InvalidToken


def dnorm_(s): return re.sub(r'\s*,\s*', ',', str(s).strip()).lower()      # extauth.dnorm과 같은 규칙(디렉터리 그룹 DN 비교)

ROLES = {'viewer': 1, 'operator': 2, 'admin': 3}   # 조회 / 캡처 / 설정
# 사용자 · 로그인 보안 정책 기본값(Settings와 Administration › Users › Security policy가 함께 쓴다). server.SDEF · SLIM에 들어간다
#  pw_days 90: 로컬 암호 만료(0 = 만료 없음). 만료되면 잠그지 않고 다음 로그인에서 새 암호를 정하게 한다. 기존 계정은 이 정책이 들어간 판으로 올린 시각부터 센다(migrations 002)
#  idle_min 30: 사용자 입력이 없으면 로그인 세션 종료(0 = 끔) · sess_max 3: 한 사용자의 동시 로그인 세션 수(넘으면 오래된 세션부터 로그아웃, 0 = 제한 없음)
#  위 세 값(PCOMPAT)은 새로 설치한(빈) 데이터베이스에만 적용한다. 1.0.0.1 이하에서 올린 데이터베이스는 0(꺼짐)으로 저장해 예전 동작을 유지하고
#  보안 정책 카드가 '업그레이드로 꺼진 상태'를 안내한다(Store.compat_off, conf pol_compat)
PDEF = {'pw_min': 10, 'pw_days': 90, 'lock_n': 5, 'lock_min': 5, 'session_h': 8, 'idle_min': 10, 'sess_max': 3, 'mfa_admin': 0, 'dev_keep_h': 24}      # mfa_admin: 관리자 2단계 인증(TOTP) 필수(1). 새로 설치한 어플라이언스(NT_APPLIANCE=1)는 첫 데이터베이스에 1을 저장해 켜진 상태로 시작한다(_mfa_on_fresh). 개발 실행 기본은 0
PCOMPAT = ('pw_days', 'idle_min', 'sess_max')
# dev_keep_h: 화면에서 입력한 ESX · Edge root(그리고 Edge admin) 로그인을 보관하는 시간. 1.0.0.0 보안 강화로 30일 → 24시간(1~720)
PLIM = {'pw_min': (10, 64), 'pw_days': (1, 365), 'lock_n': (3, 10), 'lock_min': (1, 60), 'session_h': (1, 24), 'idle_min': (1, 60), 'sess_max': (1, 20), 'mfa_admin': (0, 1), 'dev_keep_h': (1, 720)}
# 보안 강화(1.0.0.1): 암호 만료 · 유휴 종료 · 동시 로그인 제한은 끌 수 없다(0 금지, 국정원 보안기능확인서 TOE 접근 · 식별 인증). 예전 DB 의 0 · 범위 밖 값은 policy() 가 범위로 맞춘다
PW_HIST = 3      # 최근 암호 재사용 금지 개수(지금 암호 포함)


def pw_rule(name, pw, n):
    """암호 조합 규칙(KISA 암호 정책 · 국정원 보안기능확인서 식별 인증): n자 이상, 영문 대문자 · 소문자 · 숫자 · 특수문자 중 3종 이상,
    같은 문자 3번 이상 연속 금지, 연속된 문자 · 숫자 4자(abcd · 1234 · 4321) 금지, 사용자 이름 포함 금지. 어기면 ValueError(화면에 그대로 보인다)"""
    if len(pw) < n: raise ValueError('The password must be at least %d characters' % n)
    if len(pw) > 128: raise ValueError('The password can be up to 128 characters')
    k = sum([any(c.isupper() for c in pw), any(c.islower() for c in pw), any(c.isdigit() for c in pw), any(not c.isalnum() for c in pw)])
    if k < 3: raise ValueError('Use at least three of these: uppercase letters, lowercase letters, numbers, special characters')
    for i in range(len(pw) - 2):
        if pw[i] == pw[i + 1] == pw[i + 2]: raise ValueError('Do not repeat the same character three times in a row')
    lo = pw.lower()
    for i in range(len(lo) - 3):
        d = [ord(lo[i + j + 1]) - ord(lo[i + j]) for j in range(3)]
        if lo[i:i + 4].isalnum() and (d == [1, 1, 1] or d == [-1, -1, -1]): raise ValueError('Do not use four sequential letters or numbers (for example abcd or 1234)')
    if name and len(name) >= 3 and name.lower() in lo: raise ValueError('The password must not contain the username')


class Sessions(dict):
    """로그인 세션. 서비스가 재시작해도 로그인이 유지되도록 DB에도 둔다. 토큰은 저장하지 않고 SHA-256만 저장한다.
    값: name · role · must · exp(최대 수명) · ip · t(로그인 시각) · act(마지막 사용자 활동, 유휴 만료 기준) · ext(디렉터리 계정)"""
    ACT_W = 60      # 활동 시각은 메모리에서 바로 바꾸고 DB에는 세션마다 60초에 한 번만 쓴다

    def __init__(self, store):
        super().__init__(); self.st = store; now = time.time()
        store.db.execute('delete from session where exp<?', (now,)); store.db.commit()
        for r in store.db.execute('select * from session').fetchall():
            k = r.keys(); g = lambda c, d: r[c] if c in k and r[c] is not None else d
            dict.__setitem__(self, r['h'], {'name': r['name'], 'role': r['role'], 'must': r['must'], 'exp': r['exp'], 'ip': g('ip', ''), 't': g('t', 0) or now, 'act': g('act', 0) or now, '_w': now})      # 1.0.0.1 세션(활동 기록 없음)은 지금을 마지막 활동으로 본다: 업그레이드 직후 유휴 만료로 끊기지 않게

    @staticmethod
    def _k(tok): return hashlib.sha256(str(tok).encode()).hexdigest()

    def __setitem__(self, tok, v):
        k = self._k(tok); now = time.time(); v.setdefault('t', now); v.setdefault('act', now); v.setdefault('ip', ''); v['_w'] = now; dict.__setitem__(self, k, v)
        try: self.st.q('insert or replace into session(h,name,role,must,exp,ip,t,act) values(?,?,?,?,?,?,?,?)', k, v['name'], v['role'], int(bool(v.get('must'))), v['exp'], str(v.get('ip') or '')[:64], v['t'], v['act'])
        except (sqlite3.Error, OSError) as e: self.st.disk_error(e)      # 디스크가 가득 차도 로그인은 된다(이 세션은 재시작하면 사라진다)

    def purge(self, now=None):
        """만료된 세션을 메모리와 DB에서 지운다. 예전에는 재시작할 때까지 남아 login()이 매번 모두 훑었다"""
        now = now or time.time(); ks = [k for k, v in list(self.items()) if v['exp'] <= now]
        for k in ks: dict.pop(self, k, None)
        try: self.st.q('delete from session where exp<=?', now)
        except (sqlite3.Error, OSError) as e: self.st.disk_error(e)
        return len(ks)

    def get(self, tok, default=None): return dict.get(self, self._k(tok), default)

    def pop(self, tok, default=None):
        k = self._k(tok); v = dict.pop(self, k, default)      # 디스크가 가득 차도 로그아웃은 된다
        try: self.st.q('delete from session where h=?', k)
        except Exception: pass
        return v

    def drop(self, name):
        for k in [k for k, v in self.items() if v['name'] == name]: dict.pop(self, k, None)
        self.st.q('delete from session where name=?', name)

    @staticmethod
    def sid(k): return k[:16]      # 화면에 보이는 세션 ID: 토큰 해시의 앞 16자(토큰은 알 수 없다)

    def of(self, name=None):
        """세션 목록(화면용): 만료되지 않은 것만. 토큰 · 해시 전체는 내보내지 않는다"""
        now = time.time()
        return [{'id': self.sid(k), 'name': v['name'], 'role': v['role'], 'ip': v.get('ip', ''), 't': v.get('t', 0), 'act': v.get('act', 0), 'exp': v['exp'], 'ext': bool(v.get('ext'))}
                for k, v in list(self.items()) if v['exp'] > now and (name is None or v['name'] == name)]

    def drop_id(self, sid, name=None):
        """세션 ID(앞 16자)로 강제 로그아웃. name을 주면 그 사용자의 세션만"""
        ks = [k for k, v in list(self.items()) if self.sid(k) == sid and (name is None or v['name'] == name)]
        for k in ks:
            dict.pop(self, k, None)
            try: self.st.q('delete from session where h=?', k)
            except Exception: pass
        return len(ks)

    def touch(self, tok, idle=None):
        """사용자 활동 기록. idle: 브라우저가 알려 준 '마지막 입력 뒤 지난 초'(화면의 주기 확인). 없으면 지금이 활동"""
        k = self._k(tok); v = dict.get(self, k)
        if not v: return
        now = time.time(); a = now if idle is None else now - max(0, min(float(idle), 86400))
        if a <= v.get('act', 0): return
        v['act'] = a
        if now - v.get('_w', 0) >= self.ACT_W:
            v['_w'] = now
            try: self.st.q('update session set act=? where h=?', a, k)
            except Exception: pass


class MFANeed(PermissionError):
    """암호는 맞고 2단계 인증 코드가 필요하다(로그인 화면이 코드 칸을 연다). 실패로 세지 않는다"""


class Store:
    def __init__(self, root):
        os.makedirs(root, mode=0o700, exist_ok=True)
        os.chmod(root, 0o700)
        self.root, self.lock = root, threading.RLock(); self.mfa_used = {}
        k = os.path.join(root, 'secret.key')
        kf = os.environ.get('NT_KEYFILE')      # 키 분리(B-03): 어플라이언스는 데이터 폴더 밖(/etc/nsx-troubleshooter/secret.key)에 둔다. 데이터 폴더 백업 · 스냅샷만으로는 장비 암호를 풀 수 없게
        if kf:
            if not os.path.exists(kf) and os.path.exists(k):      # 예전 위치에서 옮긴다(같은 파일 시스템이 아니면 복사 뒤 원래 것을 지운다)
                os.makedirs(os.path.dirname(kf), exist_ok=True); fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, open(k, 'rb').read()); os.fsync(fd); os.close(fd); os.remove(k)
            elif os.path.exists(kf) and os.path.exists(k) and open(kf, 'rb').read() == open(k, 'rb').read(): os.remove(k)      # 되돌렸다가 다시 올린 경우 데이터 폴더에 남은 같은 키 사본을 지운다
            k = kf
        if not os.path.exists(k):
            fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, Fernet.generate_key()); os.close(fd)
        self.keyfile = k; kn = k + '.new'
        self.f = MultiFernet([Fernet(open(kn, 'rb').read()), Fernet(open(k, 'rb').read())]) if os.path.exists(kn) else Fernet(open(k, 'rb').read())      # 키 교체(rotate_key)가 중간에 끊겨도 새 키 · 이전 키 모두로 읽는다
        self.db = sqlite3.connect(os.path.join(root, 'app.db'), check_same_thread=False)
        try: self.db.execute('pragma journal_mode=WAL'); self.db.execute('pragma synchronous=NORMAL')      # 감사 기록마다 전체 동기화하지 않는다
        except sqlite3.Error: pass
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
          create table if not exists user(name text primary key, hash text, role text);
          create table if not exists conf(k text primary key, v blob);
          create table if not exists audit(t real, who text, what text, detail text);
          create table if not exists cap(id text primary key, t real, who text, state text, doc text);
          create table if not exists span(edge text, sid integer, lif text, primary key(edge, sid));
          create table if not exists hostkey(host text primary key, fp text);''')
        have = {x[1] for x in self.db.execute('pragma table_info(user)')}
        for c, d in (('totp', "text default ''"), ('off', 'integer default 0'), ('must', 'integer default 0'), ('last', 'real default 0'), ('approver', 'integer default 0'), ('email', "text default ''"), ('dgroups', "text default '[]'")):
            if c not in have: self.db.execute('alter table user add column %s %s' % (c, d))
        self.db.commit()
        self.db.execute('create table if not exists session(h text primary key, name text, role text, must integer, exp real)'); self.db.commit()
        # RBAC 1차: 사용자 그룹. 구성원 = 직접 넣은 로컬 사용자 + 연결한 디렉터리 그룹(dn)에 속한 디렉터리 사용자(로그인 때 user.dgroups에 기록)
        self.db.execute("create table if not exists grp(name text primary key, descr text default '', dn text default '', t real default 0)")
        self.db.execute('create table if not exists grp_member(grp text, name text, primary key(grp, name))'); self.db.commit()
        fresh = not self.db.execute('select 1 from user limit 1').fetchone() and not self.db.execute('select 1 from conf limit 1').fetchone()      # 빈 데이터베이스 = 새로 설치
        import migrations; self.migrated = migrations.startup(self.db, os.path.join(root, 'app.db'), root, log=lambda m: print('Lynceus:', m, flush=True))      # 스키마 버전(app/migrations): 남은 단계가 있으면 백업 뒤 적용
        self.path = os.path.join(root, 'app.db'); self.rl = threading.local()
        try: self.wal = self.db.execute('pragma journal_mode').fetchone()[0].lower() == 'wal'
        except sqlite3.Error: self.wal = False
        self._free, self.full, self.unsaved = (0, 0), None, collections.deque(maxlen=20000)      # full: 마지막 쓰기 실패(디스크 가득 참). unsaved: 아직 쓰지 않은 감사 기록(전용 스레드가 묶어 쓴다. 디스크가 가득 차면 공간이 돌아올 때까지 둔다)
        # 감사 기록 위변조 탐지(D-01, 국정원 보안기능확인서 감사기록 보호): 줄마다 HMAC-SHA256(앞 줄 mac | 시각 | 누가 | 무엇 | 내용) 체인
        try: self.db.execute('alter table audit add column mac text'); self.db.commit()
        except sqlite3.Error: pass
        ak = os.path.join(os.path.dirname(k), 'audit.key')      # 키 교체 뒤에도 감사 체인을 이어 검증하도록 감사 키는 따로 둔다(처음 교체할 때 이전 키에서 만든 값을 그대로 옮긴다)
        self._akey = open(ak, 'rb').read() if os.path.exists(ak) else hashlib.sha256(b'lynceus-audit-chain\0' + open(k, 'rb').read()).digest()
        try: self._amac = (self.db.execute('select mac from audit where mac is not null order by rowid desc limit 1').fetchone() or [''])[0] or ''
        except sqlite3.Error: self._amac = ''
        self.audit_fwd = None      # 감사 기록 외부 전송(server 가 설정: syslog), 쓴 줄을 받는다
        self._aev = threading.Event(); threading.Thread(target=self._audit_loop, daemon=True, name='audit').start(); __import__('atexit').register(self.flush_audit)
        self.indexes()
        self.sessions, self.fails, self.ufails, self.lockalias = Sessions(self), {}, {}, {}
        try:      # 로그인 실패 · 잠금 상태는 재시작해도 유지한다(A-06: 서비스를 다시 띄워 잠금을 푸는 일을 막는다)
            z = self.get('lockstate') or {}; now = time.time()
            self.fails = {(a_[0], a_[1]): tuple(v) for a_, v in z.get('f', []) if v[2] > now - 86400}
            self.ufails = {a_: tuple(v) for a_, v in z.get('u', []) if v[2] > now - 86400}
        except Exception: pass
        if not fresh and '002_users_v2' in (self.migrated or []): self._compat()
        if fresh and os.environ.get('NT_APPLIANCE') == '1': self._mfa_on_fresh()      # 새로 설치한 어플라이언스: 관리자 2단계 인증 필수로 시작(개발 실행 · 업그레이드는 그대로)

    def _compat(self):
        """업그레이드(스키마 1 → 2): 새 정책 PCOMPAT(암호 만료 · 유휴 만료 · 동시 로그인)를 0(꺼짐)으로 저장해 1.0.0.1과 같이 동작하게 한다.
        관리자가 이미 값을 정해 둔 항목은 그대로 둔다. 켜는 곳은 Administration › Users › Security policy"""
        st = dict(self.get('settings') or {}); off = [k for k in PCOMPAT if k not in st]
        if not off: return
        for k in off: st[k] = 0
        self.put('settings', st); self.put('pol_compat', {'t': time.time(), 'off': off})
        self.audit('system', 'user.policy_compat', off=','.join(off))

    def _mfa_on_fresh(self):
        """새 어플라이언스의 첫 데이터베이스에 관리자 2단계 인증 필수(mfa_admin 1)를 설정 값으로 저장한다. 관리자는 Security policy에서 끌 수 있다"""
        st = dict(self.get('settings') or {})
        if 'mfa_admin' in st: return
        st['mfa_admin'] = 1; self.put('settings', st); self._pol = None
        self.audit('system', 'user.policy_mfa_default', mfa_admin=1)

    def _lsave(self):
        try: self.put('lockstate', {'f': [[list(k), list(v)] for k, v in list(self.fails.items())], 'u': [[k, list(v)] for k, v in list(self.ufails.items())]})
        except Exception: pass

    def compat_off(self):
        """업그레이드로 꺼 둔 뒤 아직 0인 정책 항목(보안 정책 카드 안내)"""
        try: c = self.get('pol_compat') or {}
        except Exception: c = {}
        p = self.policy(); return [k for k in c.get('off', []) if not p.get(k)]

    # DB: 쓰기는 연결 하나 + 잠금 하나(SQLite는 쓰는 쪽이 하나다). 읽기는 스레드마다 읽기 전용 연결을 따로 써서
    # 쓰기 · 다른 읽기를 기다리지 않는다(WAL에서는 읽기가 쓰기를 막지 않고, 커밋된 내용만 본다). WAL이 아니면 예전처럼 쓰기 연결로 읽는다.
    # 읽기 뒤에는 커밋하지 않는다(예전에는 SELECT마다 commit을 불러 잠금을 더 오래 잡았다)
    def _rdb(self):
        c = getattr(self.rl, 'c', None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=10); c.row_factory = sqlite3.Row
            try: c.execute('pragma query_only=1'); c.execute('pragma cache_size=-256')      # 스레드마다 연결이 남으므로 캐시를 연결당 256 KB로(기본 약 2 MB × 스레드 수)
            except sqlite3.Error: pass
            self.rl.c = c
        return c

    @staticmethod
    def _read(sql): return sql.lstrip()[:6].lower() == 'select'

    def q(self, sql, *a):
        if self.unsaved and 'audit' in sql: self.flush_audit()      # 감사 로그를 읽기 전에 쌓인 기록을 먼저 쓴다(방금 한 일이 바로 보이게)
        if self._read(sql):
            if self.wal: return [dict(x) for x in self._rdb().execute(sql, a).fetchall()]
            with self.lock: return [dict(x) for x in self.db.execute(sql, a).fetchall()]
        with self.lock:
            try: r = self.db.execute(sql, a).fetchall(); self.db.commit()
            except BaseException:
                try: self.db.rollback()
                except sqlite3.Error: pass
                raise
            return [dict(x) for x in r]

    def x(self, sql, *a):
        """쓰기 한 번, 새 행의 rowid를 돌려준다(넣은 뒤 다시 찾는 SELECT가 필요 없다)"""
        with self.lock:
            try: c = self.db.execute(sql, a); self.db.commit(); return c.lastrowid
            except BaseException:
                try: self.db.rollback()
                except sqlite3.Error: pass
                raise

    def purge(self, table, where, *a, chunk=1000):
        """보관 기간이 지난 행을 chunk개씩 나눠 지운다. 한 번에 지우면 쓰기 잠금을 1초 가까이 잡아 그동안 다른 쓰기(이벤트 루프 포함)가 멈춘다. 지운 수를 돌려준다"""
        if table == 'audit' and self.unsaved: self.flush_audit()
        n = 0      # 덩어리 크기는 걸린 시간으로 조절한다(목표 15 ms): 정리 중 다른 스레드의 쓰기가 덩어리 하나 이상 기다리지 않게
        while True:
            t0 = time.monotonic()
            with self.lock:
                try: c = self.db.execute('delete from %s where rowid in (select rowid from %s where %s limit %d)' % (table, table, where, chunk), a); self.db.commit(); k = c.rowcount
                except BaseException:
                    try: self.db.rollback()
                    except sqlite3.Error: pass
                    raise
            n += max(0, k)
            if k < chunk: return n
            dt = time.monotonic() - t0
            chunk = max(100, min(5000, int(chunk * (0.015 / dt)) if dt > 0 else chunk * 2))
            time.sleep(0.02)      # 잠금을 놓아 다른 쓰기가 끼어들게 한다

    # 시간 · 사용자로 찾는 표의 색인. 표는 여러 모듈이 만들므로 서버가 모두 만든 뒤 다시 부른다(없는 표는 건너뛴다)
    INDEXES = (('audit_t', 'audit(t)'), ('audit_who', 'audit(who, t)'), ('aevent_t', 'aevent(t)'), ('aevent_rule', 'aevent(rule, t)'), ('rec_obj', 'rec(obj, kind, t0)'), ('rec_t1', 'rec(t1)'), ('rec_t0', 'rec(t0)'),
               ('cap_t', 'cap(t)'), ('cap_who', 'cap(who)'), ('coll_t', 'coll(t)'), ('export_t', 'export(t)'), ('export_state', 'export(state)'), ('bundle_t', 'bundle(t)'), ('file_t', 'file(t)'),
               ('ai_qa_t', 'ai_qa(t)'), ('session_exp', 'session(exp)'), ('session_name', 'session(name)'), ('job_t', 'job(t)'))

    def indexes(self):
        have = {r[0] for r in self.db.execute("select name from sqlite_master where type='table'")}; n = 0
        for nm, on in self.INDEXES:
            if on.split('(')[0] not in have: continue
            try:
                with self.lock: self.db.execute('create index if not exists %s on %s' % (nm, on)); self.db.commit(); n += 1
            except sqlite3.Error: pass
        return n

    # 여유 공간. 디스크가 가득 차면 로그인 · 읽기 화면은 계속 되어야 한다: 쓰기 전에 확인하고, 쓰기가 실패해도 앱은 멈추지 않는다
    MINFREE = 1 << 30

    def free(self, fresh=False):
        """여유 바이트(2초 동안 같은 값을 쓴다)"""
        t, v = self._free
        if fresh or time.time() - t > 2: v = shutil.disk_usage(self.root).free; self._free = (time.time(), v)
        return v

    def room(self, need=None):
        need = self.MINFREE if need is None else need
        if self.free(True) < need: raise ValueError('The appliance has less than %s free. Delete old captures, collections or recordings in Administration › Storage & Retention, then try again' % ('%d GB' % (need >> 30) if need >= 1 << 30 else '%d MB' % (need >> 20)))

    def disk_error(self, e):
        """쓰기 실패 기록. 디스크가 가득 차서 실패했으면 화면 머리에 알림을 띄운다(disk_state)"""
        m = str(e); full = isinstance(e, OSError) and e.errno == errno.ENOSPC or 'full' in m.lower() or 'disk i/o' in m.lower()
        if full: self.full = {'t': time.time(), 'why': m[:200]}
        try: sys.stderr.write('Lynceus: write failed: %s\n' % m[:200])
        except Exception: pass

    def disk_state(self):
        """화면 머리 알림용: full(쓰기가 실패하고 있다) · low(1 GB 미만) · 여유 바이트 · 쓰지 못한 감사 기록 수"""
        try: fr = self.free()
        except OSError: fr = 0
        if self.full and not self.unsaved and fr >= self.MINFREE and time.time() - self.full['t'] > 60: self.full = None      # 공간이 돌아오면 끈다(다음 쓰기가 다시 실패하면 또 켠다)
        return {'full': bool(self.full), 'low': fr < self.MINFREE, 'free': fr, 'why': (self.full or {}).get('why', ''), 'unsaved': len(self.unsaved)}

    # 사용자
    @staticmethod
    def _h(pw, salt):
        return hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 600000).hex()

    def policy(self):
        """사용자 · 로그인 보안 정책(설정에 저장한 값 + 기본값 PDEF). 요청마다 부르므로 2초 동안 기억한다"""
        now = time.time(); c = getattr(self, '_pol', None)
        if c and now - c[0] < 2: return c[1]
        try: st = self.get('settings') or {}
        except Exception: st = {}
        p = {}
        for k, d in PDEF.items():
            try: v = int(st.get(k, d))
            except (TypeError, ValueError): v = d
            if v == 0 and k in PCOMPAT: v = d      # 예전 판에서 꺼 둔(0) 정책은 기본값으로 켠다
            lo, hi = PLIM[k]; p[k] = min(max(v, lo), hi)
        self._pol = (now, p); return p

    def set_user(self, name, pw, role, must=0):
        n = self.policy()['pw_min']
        if not name: raise ValueError('Enter a username')
        if role not in ROLES: raise ValueError('Select a role')
        pw_rule(name, pw, n)
        hist = [x for x in (self.get('pwhist:' + name) or []) if isinstance(x, str) and '$' in x]
        try: cur = (self.q('select hash from user where name=? and ext=0', name) or [{}])[0].get('hash')
        except Exception: cur = None
        for x in ([cur] if cur else []) + hist[:PW_HIST - 1]:
            a, b_ = x.split('$', 1)
            if hmac.compare_digest(self._h(pw, a), b_): raise ValueError('Do not reuse one of your last %d passwords' % PW_HIST)
        if cur: self.put('pwhist:' + name, ([cur] + hist)[:PW_HIST - 1])
        s = secrets.token_hex(16)
        self.q("insert into user(name,hash,role,must,pwt,ext,dn) values(?,?,?,?,?,0,'') on conflict(name) do update set hash=excluded.hash, role=excluded.role, must=excluded.must, pwt=excluded.pwt, ext=0, dn=''", name, s + '$' + self._h(pw, s), role, must, time.time())
        self.kick(name)

    def kick(self, name): self.sessions.drop(name)

    def users(self): return self.q("select name,role,off,must,last,approver,email,pwt,ext,dn,(totp<>'') as mfa from user order by name")

    # ── 그룹(RBAC 1차) ──
    GNAME = re.compile(r'[A-Za-z0-9가-힣][A-Za-z0-9가-힣 ._-]{0,63}')

    def groups(self):
        m = {}
        for r in self.q('select grp, name from grp_member order by name'): m.setdefault(r['grp'], []).append(r['name'])
        return [dict(g, members=m.get(g['name'], [])) for g in self.q('select name, descr, dn, t from grp order by name')]

    def save_group(self, name, descr='', dn='', members=(), old=None):
        name = str(name or '').strip()
        if not self.GNAME.fullmatch(name): raise ValueError('Group name: 1 to 64 letters, digits, spaces, dot, dash or underscore')
        names = {u['name'] for u in self.users()}; mem = sorted({str(x) for x in members or []})
        bad = [x for x in mem if x not in names]
        if bad: raise ValueError('Unknown user: %s' % ', '.join(bad[:5]))
        dn = str(dn or '').strip()[:512]
        with self.lock:
            if old and old != name:
                if self.q('select 1 from grp where name=?', name): raise ValueError('A group with this name already exists')
                self.q('update grp set name=? where name=?', name, old); self.q('update grp_member set grp=? where grp=?', name, old)
            elif not old and self.q('select 1 from grp where name=?', name): raise ValueError('A group with this name already exists')
            self.q('insert into grp(name, descr, dn, t) values(?,?,?,?) on conflict(name) do update set descr=excluded.descr, dn=excluded.dn', name, str(descr or '')[:200], dn, time.time())
            self.q('delete from grp_member where grp=?', name)
            for x in mem: self.q('insert into grp_member(grp, name) values(?,?)', name, x)
        return name

    def del_group(self, name):
        with self.lock: self.q('delete from grp_member where grp=?', name); self.q('delete from grp where name=?', name)

    def set_dgroups(self, name, dns):
        self.q('update user set dgroups=? where name=?', json.dumps(sorted({dnorm_(d) for d in dns or []})), name)

    def user_groups(self, name):
        """사용자가 속한 그룹 이름: 직접 구성원 + 연결한 디렉터리 그룹에 속한 디렉터리 사용자(마지막 로그인 기준)"""
        u = (self.q('select dgroups, ext from user where name=?', name) or [{}])[0]
        try: dg = set(json.loads(u.get('dgroups') or '[]')) if u.get('ext') else set()
        except ValueError: dg = set()
        out = {r['grp'] for r in self.q('select grp from grp_member where name=?', name)}
        out |= {g['name'] for g in self.q("select name, dn from grp where dn!=''") if dnorm_(g['dn']) in dg}
        return sorted(out)

    def group_users(self, groups):
        """그룹들의 구성원 이름(사용 중지 계정 제외)"""
        gs = set(groups or [])
        return sorted(u['name'] for u in self.users() if not u['off'] and gs & set(self.user_groups(u['name'])))

    def edit_user(self, name, **k):
        """권한, 사용 중지, 삭제. 사용할 수 있는 로컬 관리자가 한 명도 남지 않는 변경은 막는다(디렉터리 관리자는 LDAP 장애 때 로그인하지 못하므로 세지 않는다)"""
        with self.lock:
            u = next((x for x in self.users() if x['name'] == name), None)
            if not u: raise ValueError('Account not found')
            if 'role' in k and k['role'] not in ROLES: raise ValueError('Invalid role')
            if 'role' in k and u.get('ext') and k['role'] != u['role']: raise ValueError('The role of a directory account comes from its groups. Change the group mapping in External authentication')
            n = dict(u, **k)
            local_admin = lambda x: x['role'] == 'admin' and not x['off'] and not x.get('ext')
            if local_admin(u) and (k.get('delete') or n['off'] or n['role'] != 'admin') and not any(local_admin(x) for x in self.users() if x['name'] != name): raise ValueError('The last administrator cannot be changed or deleted')
            if k.get('delete'):      # 이름을 키로 남는 기록도 지운다(QA r2 결함 3: 같은 이름으로 새로 만든 계정이 그룹 · 결재 권한 · 개인 설정을 물려받았다)
                self.q('delete from user where name=?', name); self.q('delete from grp_member where name=?', name)
                for x in self.q('select k from conf'):
                    if any(x['k'] == p + name or x['k'].startswith(p + name + '@w') for p in ('search:', 'focus:', 'livecust:', 'pins:')): self.q('delete from conf where k=?', x['k'])      # 세계별 사본은 '<키>@w<세계>'
                wl = self.get('wlast') or {}
                if name in wl: wl.pop(name); self.put('wlast', wl)
            else: self.q('update user set role=?, off=?, approver=?, email=? where name=?', n['role'], int(bool(n['off'])), int(bool(n.get('approver'))), str(n.get('email') or '')[:200], name)
            if k.get('delete') or n['role'] != u['role'] or bool(n['off']) != bool(u['off']): self.kick(name)      # 권한 · 사용 중지 · 삭제일 때만 로그아웃시킨다(승인자 표시 · 메일 변경은 아님)

    # 로그인 실패 제한(누구도 관리자 계정을 영구히 잠글 수 없게):
    #  1) (계정, 주소)마다 지수 백오프: lock_n번 실패하면 lock_min분, 그 뒤 실패할 때마다 두 배(최대 BACKOFF_MAX초).
    #  2) 계정 단위 잠금은 그 계정으로 로그인에 성공한 적이 없는 주소에만 적용한다(4 × lock_n번 실패, UWIN초 안).
    #     관리자가 평소 쓰는 PC는 다른 곳에서 오는 추측 공격으로 잠기지 않는다.
    #  3) 표가 커지면 잠금이 끝난 오래된 항목부터 지운다(전체 초기화 없음). 서비스를 다시 시작하면 모든 카운터가 비워진다.
    #  디렉터리(LDAP) 계정도 같은 표 · 같은 규칙을 쓴다(check_lock · fail).
    BACKOFF_MAX, UWIN, FAILS_MAX = 3600, 900, 5000

    def _evict(self, d, now):
        """잠금이 끝난 항목 중 마지막 실패가 오래된 것부터 지워 FAILS_MAX의 80%로 줄인다. 잠금 중인 항목은 두되, 그것만으로 4배를 넘으면 가장 오래된 것부터"""
        if len(d) <= self.FAILS_MAX: return
        done = sorted((v[2], k) for k, v in d.items() if v[1] <= now)
        for _, k in done[:len(d) - int(self.FAILS_MAX * .8)]: d.pop(k, None)
        if len(d) > 4 * self.FAILS_MAX:
            for _, k in sorted((v[2], k) for k, v in d.items())[:len(d) - 4 * self.FAILS_MAX]: d.pop(k, None)

    def known_ip(self, name, ip):
        """이 계정으로 이 주소에서 로그인에 성공한 적이 있는가. 디렉터리 잠금 이름('ldap:'+소문자, extauth.lockname)은 대소문자를
        무시하고 디렉터리 계정의 기록에서 찾는다(QA 재검 N-2b: 잠금 키와 같은 정규화로 조회)"""
        m = self.get('loginips') or {}; n = str(name)
        if n.startswith('ldap:'):
            n = n[5:]; ks = [k for k, v in m.items() if k.lower() == n and ip in (v or {})]
            return any(self.q('select 1 from user where name=? and ext=1', k) for k in ks)
        return ip in (m.get(n) or {})

    def _remember_ip(self, name, ip):
        k = self.get('loginips') or {}; m = dict(k.get(name) or {}); m[ip] = time.time()
        k[name] = dict(sorted(m.items(), key=lambda z: -z[1])[:20]); self.put('loginips', k)      # 계정마다 최근 20개 주소

    def last_ip(self, name):
        m = (self.get('loginips') or {}).get(name) or {}
        return max(m.items(), key=lambda z: z[1])[0] if m else ''

    def lock_key(self, key):
        """디렉터리 로그인의 잠금 키: 입력한 표기(UPN · DOMAIN\\user · sAMAccountName)를 디렉터리가 알려 준 계정의 키로(SEC2-N2).
        아직 모르는 표기는 그대로"""
        return self.lockalias.get(key, key)

    def lock_alias(self, key, canon):
        """입력 표기 key가 디렉터리 계정 canon(lockname)임을 기억한다. 서비스 재시작 때 비워진다(실패 카운터와 같음)"""
        if key == canon: return
        self.lockalias[key] = canon
        if len(self.lockalias) > 10000:
            for k in list(self.lockalias)[:2000]: self.lockalias.pop(k, None)

    def check_lock(self, name, ip):
        """잠겨 있으면 PermissionError"""
        now = time.time(); n, until, last = self.fails.get((name, ip), (0, 0, 0)); an, au, al = self.ufails.get(name, (0, 0, 0))
        if until > now: raise PermissionError('Locked after repeated failed logins. Try again in %d min' % max(1, round((until - now) / 60)))
        if au > now and not self.known_ip(name, ip): raise PermissionError('Locked after repeated failed logins. Try again later')

    def fail(self, name, ip):
        """로그인 실패 한 번을 센다(잠금 정책 lock_n · lock_min)"""
        key = (name, ip); n, until, last = self.fails.get(key, (0, 0, 0)); an, au, al = self.ufails.get(name, (0, 0, 0))
        c = self.policy(); m = c['lock_n']; base = 60 * c['lock_min']; now = time.time()
        if until and until <= now and now - last > self.BACKOFF_MAX: n = 0      # 오래전 잠금은 백오프를 처음부터
        n += 1; self.fails[key] = (n, now + min(base * 2 ** (n - m), self.BACKOFF_MAX) if n >= m else 0, now)
        if now - al > self.UWIN: an = 0      # 계정 단위 카운터는 UWIN초 동안 실패가 없으면 처음부터
        an += 1; self.ufails[name] = (an, now + base if an >= 4 * m else au, now)
        self._evict(self.fails, now); self._evict(self.ufails, now); self._lsave()

    def lock_state(self, name):
        """화면용 잠금 상태: 잠긴 주소 · 끝나는 시각, 최근 실패 수"""
        ns = self._locknames(name); now = time.time(); ips = [{'ip': ip, 'until': v[1], 'n': v[0]} for (nm, ip), v in list(self.fails.items()) if nm in ns and v[1] > now]
        au = max(self.ufails.get(n, (0, 0, 0))[1] for n in ns); fails = sum(v[0] for (nm, _), v in list(self.fails.items()) if nm in ns)
        return {'locked': bool(ips) or au > now, 'until': max([x['until'] for x in ips] + [au if au > now else 0]), 'ips': ips, 'account': au > now, 'fails': fails}

    def unlock_user(self, name):
        """관리자의 잠금 해제: 이 계정의 실패 기록을 모두 지운다"""
        ns = self._locknames(name); ks = [k for k in list(self.fails) if k[0] in ns]
        for k in ks: self.fails.pop(k, None)
        r_ = len(ks) + sum(1 for n in ns if self.ufails.pop(n, None)); self._lsave(); return r_

    @staticmethod
    def _locknames(name):
        """화면 · 잠금 해제에서 한 계정으로 보는 실패 카운터 키: 로컬 이름과 디렉터리 잠금 이름(extauth.lockname, 소문자)"""
        return {name, 'ldap:' + str(name).strip().lower()}

    # 2단계 인증(TOTP, RFC 6238: HMAC-SHA1 · 30초 · 6자리). 비밀 값은 장비 암호와 같은 키(Fernet)로 암호화해 user.totp 에 둔다
    @staticmethod
    def totp(secret, step):
        k = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8)); h = hmac.new(k, struct.pack('>Q', step), hashlib.sha1).digest(); o = h[-1] & 15
        return '%06d' % ((struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000)

    def mfa_secret(self, name):
        r = self.q('select totp from user where name=?', name)
        if not r or not r[0]['totp']: return ''
        try: return self.f.decrypt(r[0]['totp'].encode()).decode()
        except Exception: return ''

    def mfa_set(self, name, secret):
        self.q('update user set totp=? where name=?', self.f.encrypt(secret.encode()).decode() if secret else '', name)
        for s in list(self.sessions.values()):
            if s.get('name') == name: s.pop('mfa_need', None)      # 다음 요청에서 다시 판정(등록하면 풀리고, 관리자가 초기화하면 다시 등록 화면)

    def mfa_required(self, role): return role == 'admin' and bool(self.policy().get('mfa_admin'))

    def mfa_verify(self, name, code, secret=None):
        """앞뒤 30초까지 허용(시계 차이), 한 번 쓴 코드(시간 칸)는 다시 받지 않는다(재전송 공격)"""
        secret = secret or self.mfa_secret(name); code = re.sub(r'\s', '', str(code or ''))
        if not secret or not re.fullmatch(r'\d{6}', code): return False
        now = int(time.time() // 30); used = self.mfa_used.get(name, 0)
        for st in (now - 1, now, now + 1):
            if st > used and hmac.compare_digest(self.totp(secret, st), code): self.mfa_used[name] = st; return True
        return False

    def mfa_gate(self, name, otp, ip):
        """로그인 때: 2단계 인증을 등록한 계정은 코드가 맞아야 세션을 만든다. 코드가 틀리면 실패 횟수에 센다(잠금 정책 그대로)"""
        sec = self.mfa_secret(name)
        if not sec: return
        if not otp: raise MFANeed('Enter the 6-digit code from your authenticator app')
        if not self.mfa_verify(name, otp, sec): self.fail(name, ip); raise PermissionError('Incorrect verification code')

    def _session(self, name, role, must, ip, ext=False):
        """세션을 만든다. 동시 로그인 정책(sess_max): 넘으면 가장 오래된 세션부터 로그아웃(감사 로그 session.evict)"""
        c = self.policy(); now = time.time(); t = secrets.token_urlsafe(32)
        self.sessions[t] = {'name': name, 'role': role, 'must': must, 'exp': now + 3600 * c['session_h'], 'ip': str(ip or ''), 't': now, 'act': now, 'ext': bool(ext),
                            'mfa_need': bool(self.mfa_required(role) and not self.mfa_secret(name))}      # 관리자인데 2단계 인증을 아직 등록하지 않았다: 등록 화면만 쓸 수 있다
        m = int(c.get('sess_max') or 0)
        if m > 0:
            mine = sorted(((v['t'], k) for k, v in list(self.sessions.items()) if v['name'] == name and v['exp'] > now), reverse=True)
            for _, k in mine[m:]:
                v = dict.pop(self.sessions, k, None)
                try: self.q('delete from session where h=?', k)
                except Exception: pass
                if v: self.audit(name, 'session.evict', ip=v.get('ip', ''), max=m)
        return t

    def login(self, name, pw, ip, otp=None, mfa=True):
        self.check_lock(name, ip)
        r = self.q('select * from user where name=?', name)
        if r and r[0]['ext']: r = []      # 디렉터리 계정에는 로컬 암호가 없다(LDAP을 끈 뒤에도 로컬로 로그인되지 않는다)
        salt, h = r[0]['hash'].split('$') if r else ('00' * 16, '')
        if not hmac.compare_digest(self._h(pw, salt), h):
            self.fail(name, ip); raise PermissionError('Incorrect username or password')
        if r[0]['off']: raise PermissionError('This account is disabled')
        if mfa: self.mfa_gate(name, otp, ip)
        self.fails.pop((name, ip), None); self.ufails.pop(name, None); self._lsave()
        must = r[0]['must']; c = self.policy(); pwt = r[0]['pwt'] or 0
        if not must and c['pw_days'] and pwt and time.time() - pwt > c['pw_days'] * 86400:      # 암호 만료: 잠그지 않고 로그인 직후 새 암호를 정하게 한다
            must = 1
            try: self.q('update user set must=1 where name=?', name)
            except (sqlite3.Error, OSError) as e: self.disk_error(e)
            self.audit(name, 'user.pw_expired', days=c['pw_days'])
        try: self._remember_ip(name, ip); self.q('update user set last=? where name=?', time.time(), name)
        except (sqlite3.Error, OSError) as e: self.disk_error(e)      # 디스크가 가득 차도 로그인은 된다(마지막 로그인 시각 · 주소만 못 남긴다)
        return self._session(name, r[0]['role'], must, ip)

    def login_ext(self, name, role, dn, ip, otp=None):
        """디렉터리(LDAP · AD)에서 확인된 계정의 로그인. 처음이면 사용자 목록에 '외부' 계정으로 만들고, 역할은 매번 그룹으로 다시 정한 값으로 바꾼다.
        같은 이름의 로컬 계정이 있으면 거부한다(로컬 계정을 디렉터리로 가로채지 못하게)"""
        if role not in ROLES: raise PermissionError('Incorrect username or password')
        with self.lock:
            r = self.q('select * from user where name=?', name)
            if r and not r[0]['ext']: raise PermissionError('A local account with this name exists. Log in with the local password')
            if r and r[0]['off']: raise PermissionError('This account is disabled')
            if r: self.mfa_gate(name, otp, ip)
            now = time.time()
            if r: self.q('update user set role=?, dn=?, last=? where name=?', role, str(dn)[:500], now, name)
            else: self.q("insert into user(name,hash,role,must,last,pwt,ext,dn) values(?,'',?,0,?,0,1,?)", name, role, now, str(dn)[:500]); self.audit(name, 'user.ext_add', role=role, ip=ip)
            if r and r[0]['role'] != role: self.audit(name, 'user.ext_role', old=r[0]['role'], role=role)
        for n in self._locknames(name): self.fails.pop((n, ip), None); self.ufails.pop(n, None)
        self._lsave()
        try: self._remember_ip(name, ip)
        except (sqlite3.Error, OSError) as e: self.disk_error(e)
        return self._session(name, role, 0, ip, ext=True)

    def who(self, tok):
        s = self.sessions.get(tok)
        if not s: return None
        now = time.time()
        if s['exp'] <= now: self.sessions.pop(tok); return None      # 만료된 세션은 그 자리에서 지운다
        idle = self.policy().get('idle_min') or 0
        if idle and now - s.get('act', now) > idle * 60: self.sessions.pop(tok); self.audit(s['name'], 'session.idle', ip=s.get('ip', ''), min=idle); return None      # 유휴 만료
        if 'mfa_need' not in s: s['mfa_need'] = bool(self.mfa_required(s.get('role')) and not self.mfa_secret(s['name']))      # 재시작 뒤 되살린 세션 · 정책을 바꾼 뒤: 다시 판정
        return s

    # 설정
    wkey = staticmethod(lambda k: k)      # 세계마다 따로 두는 설정 키(server.wkey 가 바꾼다: 'syncs' → 'syncs@w2')

    def rotate_key(self):
        """장비 암호 키 교체: 새 키를 만들고 저장된 모든 비밀(설정 · 설정 안의 암호 필드 · 2단계 인증 비밀)을 새 키로 다시 암호화한다.
        웹 서비스를 멈춘 상태에서 lynceus-recover rotate-key 로 부른다. 돌려주는 값: (설정 행 수, 안쪽 비밀 수, 2단계 인증 수)"""
        k = self.keyfile; kn, kp, ak = k + '.new', k + '.prev', os.path.join(os.path.dirname(k), 'audit.key')
        if not os.path.exists(ak):
            fd = os.open(ak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, self._akey); os.fsync(fd); os.close(fd)
        old = self.f
        if not os.path.exists(kn):
            fd = os.open(kn, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, Fernet.generate_key()); os.fsync(fd); os.close(fd)
        new = Fernet(open(kn, 'rb').read()); inner = [0]
        def walk(v):
            if isinstance(v, dict): return {a: walk(b) for a, b in v.items()}
            if isinstance(v, list): return [walk(b) for b in v]
            if isinstance(v, str) and v.startswith('gAAAAA'):
                try: t = old.decrypt(v.encode()); inner[0] += 1; return new.encrypt(t).decode()
                except InvalidToken: return v
            return v
        with self.lock:
            rows = self.db.execute('select k, v from conf').fetchall(); n = 0
            out = [(new.encrypt(json.dumps(walk(json.loads(old.decrypt(v)))).encode()), kk) for kk, v in rows]
            us = [(new.encrypt(old.decrypt(t.encode())).decode(), nm) for nm, t in self.db.execute("select name, totp from user where totp is not null and totp != ''").fetchall()]
            self.db.executemany('update conf set v=? where k=?', out); self.db.executemany('update user set totp=? where name=?', us); self.db.commit(); n = len(out)
            if os.path.exists(kp): os.remove(kp)
            os.replace(k, kp); os.replace(kn, k); self.f = Fernet(open(k, 'rb').read())
            for p in (k, os.path.dirname(k)):
                try: fd = os.open(p, os.O_RDONLY); os.fsync(fd); os.close(fd)
                except OSError: pass
            os.remove(kp)
        return n, inner[0], len(us)

    def key_info(self):
        """보안 상태 카드: 장비 암호 키 파일의 생성(교체) 시각과 감사 키 분리 여부"""
        try: t = os.stat(self.keyfile).st_mtime
        except OSError: t = None
        return {'t': t, 'audit_sep': os.path.exists(os.path.join(os.path.dirname(self.keyfile), 'audit.key')), 'pending': os.path.exists(self.keyfile + '.new')}

    def get(self, k, default=None):
        k = self.wkey(k); r = self.q('select v from conf where k=?', k)
        return json.loads(self.f.decrypt(r[0]['v'])) if r else default

    def put(self, k, v):
        k = self.wkey(k); self.q('insert or replace into conf values(?,?)', k, self.f.encrypt(json.dumps(v).encode()))
        if k == 'settings': self._pol = None      # 보안 정책 캐시(policy) 비우기

    def audit(self, who, what, **kw):
        """감사 기록. 쓰지 못해도(디스크 가득 참) 요청은 실패시키지 않는다: 이미 한 작업이 502로 보이면 안 된다.
        못 쓴 기록은 메모리에 두었다가(최대 20,000건) 다음에 쓸 수 있을 때 쓰고, 그동안 화면 머리에 알림이 뜬다.
        이벤트 루프에서 불려도 DB를 기다리지 않는다: 대기열에 넣고 전용 스레드가 묶어 쓴다(QA M1)"""
        self.unsaved.append((time.time(), str(who), str(what), json.dumps(kw, ensure_ascii=False, default=str))); self._aev.set()

    def flush_audit(self):
        """쌓인 감사 기록을 한 번에 쓴다. 실패하면(디스크 가득 참) 그대로 두고 다음에 다시"""
        with self.lock:
            if not self.unsaved: return 0
            rows = list(self.unsaved); rr = []
            try: m = (self.db.execute('select mac from audit where mac is not null order by rowid desc limit 1').fetchone() or [''])[0] or self._amac      # 다른 프로세스(콘솔 복구 명령 lynceus-recover)가 그사이 쓴 줄 뒤로 잇는다: 체인이 갈라지지 않게
            except sqlite3.Error: m = self._amac
            for x in rows: m = self._chain(m, x); rr.append(x + (m,))
            try:
                cu = self.db.executemany('insert into audit(t,who,what,detail,mac) values(?,?,?,?,?)', rr)
                last = self.db.execute('select max(rowid) from audit').fetchone()[0]
                # 끝 기준점(결함 6): 마지막 줄 번호 · 체인 값 · 시각을 같은 트랜잭션에서 암호화해 둔다. 끝부분을 잘라 내면 이 줄이 사라져 탐지된다
                self.db.execute('insert or replace into conf values(?,?)', ('audit_tail', self.f.encrypt(json.dumps({'id': last, 'mac': m, 't': rr[-1][0]}).encode())))
                self.db.commit(); self._amac = m
            except (sqlite3.Error, OSError) as e:
                try: self.db.rollback()
                except sqlite3.Error: pass
                self.disk_error(e); return 0
            for _ in rows: self.unsaved.popleft()
        if self.audit_fwd:
            try: self.audit_fwd(rows)
            except Exception: pass
        return len(rows)

    def _chain(self, prev, x):
        t, who, what, det = x[:4]
        return hmac.new(self._akey, ('%s|%r|%s|%s|%s' % (prev, float(t), who, what, det)).encode(), hashlib.sha256).hexdigest()

    def verify_audit(self, all_bad=False):
        """감사 기록 체인 검사: 보관 기간 안의 모든 줄을 순서대로 다시 계산한다. 첫 줄(보관 기간으로 앞이 지워진 자리)은 기준으로 삼는다.
        관리자가 확인 처리(audit_ack)한 불일치 줄은 실패로 세지 않고 acked 로 센다(그 줄은 지우지 않고 기록에 남는다). 그 밖의 줄이 새로 맞지 않으면 실패.
        결과 {'rows', 'checked', 'legacy'(체인 도입 전 줄), 'bad'(확인 처리되지 않은 첫 불일치 줄의 rowid · 시각 · 내용), 'acked'(확인 처리된 불일치 수), 'ok'}
        all_bad=True 이면 확인 처리되지 않은 불일치 rowid 전체를 'bad_ids' 로 준다(확인 처리할 때 쓴다)"""
        self.flush_audit(); n = c = lg = ak = 0; prev = None; bad = None; ids = []; chained = False
        acked = {}
        for a in (self.get('audit_acks') or []):
            for x in a.get('rows') or []:
                if isinstance(x, list) and len(x) == 2: acked[x[0]] = x[1]      # [rowid, 확인 시점 행 내용 HMAC]. 번호만 있는 옛 형식은 인정하지 않는다
        with self.lock: cur = self.db.execute('select rowid,t,who,what,detail,mac from audit order by rowid').fetchall()
        for row in cur:
            n += 1
            if not row[5]:
                if not chained: lg += 1; continue      # 체인 도입 전(1.0.0.0 이하) 줄은 체인이 처음 시작되기 전에만 있을 수 있다
                if row[0] in acked and hmac.compare_digest(acked[row[0]], self._rowmac(row)): ak += 1; continue
                ids.append(row[0])
                if bad is None: bad = {'id': row[0], 't': row[1], 'who': row[2], 'what': row[3], 'why': 'no chain value'}
                continue
            if prev is not None and self._chain(prev, tuple(row[1:5])) != row[5]:
                if row[0] in acked and hmac.compare_digest(acked[row[0]], self._rowmac(row)): ak += 1      # 확인한 뒤 같은 행을 다시 고치면 다시 실패
                else:
                    ids.append(row[0])
                    if bad is None: bad = {'id': row[0], 't': row[1], 'who': row[2], 'what': row[3]}
            c += 1; prev = row[5]; chained = True
        tail = self._tail()
        if chained and bad is None:      # 끝 기준점: 마지막으로 쓴 줄이 그대로 있어야 한다(끝부분 잘라 내기 · 기준점 삭제 탐지)
            if not tail: bad = {'id': None, 't': 0, 'who': '', 'what': '', 'why': 'end-of-log marker missing'}
            else:
                hit = [r for r in cur if r[0] == tail.get('id')]
                cut = time.time() - 86400 * int(((self.get('settings') or {}).get('audit_days')) or 365)
                if hit and not hmac.compare_digest(str(hit[0][5] or ''), str(tail.get('mac') or '')): bad = {'id': tail.get('id'), 't': tail.get('t', 0), 'who': '', 'what': '', 'why': 'last record changed'}
                elif not hit and float(tail.get('t') or 0) >= cut:
                    bad = {'id': tail.get('id'), 't': tail.get('t', 0), 'who': '', 'what': '', 'why': 'records removed from the end'}
        out = {'rows': n, 'checked': c, 'legacy': lg, 'bad': bad, 'acked': ak, 'ok': bad is None, 't': time.time()}
        if all_bad: out['bad_ids'] = ids
        return out

    def _tail(self):
        try:
            r = self.db.execute("select v from conf where k='audit_tail'").fetchone()
            return json.loads(self.f.decrypt(r[0])) if r else None
        except Exception: return None

    def _rowmac(self, row):
        """감사 행 하나(rowid, t, who, what, detail, mac)의 내용 HMAC(감사 키). 확인 처리 시점의 내용과 지금 내용이 같은지 본다"""
        return hmac.new(self._akey, ('ack|%d|%r|%s|%s|%s|%s' % (row[0], float(row[1]), row[2], row[3], row[4], row[5])).encode(), hashlib.sha256).hexdigest()

    def audit_ack(self, who, reason):
        """감사 기록 위변조 확인 처리: 지금 맞지 않는 줄 전체(rowid)를 사유와 함께 기록해, 이후 검사에서 그 줄은 실패로 세지 않는다.
        줄 자체는 지우거나 고치지 않는다. 확인 처리도 감사에 남는다(audit.tamper.ack). 그 뒤 다른 줄이 바뀌면 다시 실패. 확인할 줄이 없으면 ValueError"""
        reason = str(reason or '').strip()[:500]
        if len(reason) < 10: raise ValueError('Write the reason (at least 10 characters): what was checked and how the copy was kept')
        v = self.verify_audit(all_bad=True); ids = v.get('bad_ids') or []
        tailbad = bool(v['bad'] and v['bad'].get('why') in ('end-of-log marker missing', 'last record changed', 'records removed from the end'))
        if not ids and not tailbad: raise ValueError('No changed audit records to acknowledge')
        if tailbad:      # 끝 기준점 문제를 확인했다: 지금 마지막 줄로 기준점을 다시 정한다(확인 처리 기록이 그 뒤에 이어진다)
            with self.lock:
                r = self.db.execute('select rowid, t, mac from audit where mac is not null order by rowid desc limit 1').fetchone()
                if r: self.db.execute('insert or replace into conf values(?,?)', ('audit_tail', self.f.encrypt(json.dumps({'id': r[0], 'mac': r[2], 't': r[1]}).encode()))); self.db.commit()
        with self.lock: R = {r[0]: r for r in self.db.execute('select rowid,t,who,what,detail,mac from audit where rowid in (%s)' % ','.join('?' * len(ids)), ids).fetchall()}
        lo = (self.q('select min(rowid) as m from audit') or [{}])[0].get('m') or 0
        # 개수로 자르지 않는다(잘라 낸 옛 확인의 행은 다시 실패로 보인다). 보관 기간이 지나 행이 지워진 확인만 정리한다
        L = [a for a in (self.get('audit_acks') or []) if any(isinstance(x, list) and x[0] >= lo for x in a.get('rows') or [])]
        L.append({'t': time.time(), 'by': str(who), 'reason': reason, 'rows': [[i, self._rowmac(R[i])] for i in ids if i in R]})
        self.put('audit_acks', L)
        self.audit(who, 'audit.tamper.ack', rows=','.join(map(str, ids[:50])), first=(v['bad'] or {}).get('what', ''), why=(v['bad'] or {}).get('why', ''), reason=reason)
        self.flush_audit()
        return {'rows': ids, 'n': len(ids) + (1 if tailbad else 0), 'tail': tailbad}

    def _audit_loop(self):
        while True:
            self._aev.wait(5); self._aev.clear()
            try:
                if self.unsaved and not self.flush_audit(): time.sleep(5)      # 쓰지 못했으면(디스크) 5초 뒤 다시
            except Exception: time.sleep(5)

    # SSH 호스트 키: 처음 본 키를 기억하고(감사 기록 hostkey.first), 바뀌면 거부한다.
    # hk_strict()가 참(Settings › Integrations › SSH host keys "Confirm new keys")이면 처음 본 키로는 암호를 보내지 않고 멈춘다:
    # 관리자가 지문을 확인해 수락(hk_pending → hostkey)한 뒤에만 접속한다(관리망 중간자에게 root 암호를 주지 않게)
    hk_strict = staticmethod(lambda: False)
    hk_pending = {}
    hk_warned = set()

    def check_hostkey(self, host, fp):
        r = self.q('select fp from hostkey where host=?', host)
        if not r:
            if self.hk_strict():
                new = self.hk_pending.get(host) != fp; self.hk_pending[host] = fp
                if len(self.hk_pending) > 2000: self.hk_pending.pop(next(iter(self.hk_pending)))
                if new: self.audit('system', 'hostkey.pending', host=host, fp=fp)
                raise RuntimeError('The SSH host key of %s (%s) is not confirmed yet, so no password was sent. An administrator confirms it in Integrations › SSH host keys' % (host, fp))
            self.q('insert into hostkey values(?,?)', host, fp); self.hk_pending.pop(host, None)
            self.audit('system', 'hostkey.first', host=host, fp=fp)
        elif r[0]['fp'] != fp:
            k = (host, fp)
            if k not in self.hk_warned:      # 바뀐 키: 접속은 거부하고 감사에 한 번(같은 호스트 · 같은 새 지문) 경고를 남긴다(SEC-07)
                self.hk_warned.add(k); self.audit('system', 'hostkey.changed', host=host, saved=r[0]['fp'], seen=fp)
                if len(self.hk_warned) > 2000: self.hk_warned.clear()
            raise RuntimeError('The SSH host key of %s has changed (saved %s, now %s), so no password was sent. Verify it with the device owner and reset the key in Integrations › SSH host keys' % (host, r[0]['fp'], fp))
