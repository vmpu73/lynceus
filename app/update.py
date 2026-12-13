"""Administration › Software Update: upload a signed update package (.lup), verify, pre-check, apply, follow progress, roll back.

Like the NSX upgrade coordinator: everything from the web UI, no SSH. Admin only, every step audited.
Privilege split: this module runs as user nts and never gets root. It
  1. streams the upload into <data>/update/incoming, verifies signature and checksums (app/updpkg.py) and pre-checks it,
  2. keeps it as <data>/update/staged.lup + staged.json,
  3. on Apply writes <data>/update/request.json and starts lynceus-update.service (polkit allows nts to start that unit only),
  4. reads the progress the root applier writes to /var/lib/lynceus-update/status.json (survives the restart of Lynceus).
The applier (deploy/lynceus-updater, root) copies the package into its own root-only spool and verifies it again there;
it does not trust anything this module wrote. When the run is over, this module records the result in update_history and
the steps in the audit log (once per run)."""
import asyncio, hashlib, json, os, re, secrets, shutil, sqlite3, subprocess, sys, time
from aiohttp import web
import updpkg, migrations

OPT = os.environ.get('NT_OPT', '/opt/nsx-troubleshooter')
ROOTD = os.environ.get('NT_UPD_ROOT', '/var/lib/lynceus-update')
UNIT = 'lynceus-update.service'
MAX_UPLOAD = 4 << 30
APP = os.path.dirname(os.path.abspath(__file__))


class Updates:
    def __init__(self, S, version, build, tasks=None, audit_name='update'):
        self.s, self.ver, self.build, self.tasks = S, version, build, tasks
        self.dir = os.path.join(S.root, 'update'); os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.inc = os.path.join(self.dir, 'incoming'); os.makedirs(self.inc, mode=0o700, exist_ok=True)
        for f in os.listdir(self.inc):      # 끊긴 업로드 조각
            try: os.unlink(os.path.join(self.inc, f))
            except OSError: pass
        S.q('create table if not exists update_history(id text primary key, t0 real, t1 real, who text, action text, from_v text, to_v text, kind text, result text, detail text)')
        self.busy = False

    # ---- paths / state ----
    @property
    def staged(self): return os.path.join(self.dir, 'staged.lup')
    @property
    def staged_meta(self): return os.path.join(self.dir, 'staged.json')

    def status(self):
        try:
            with open(os.path.join(ROOTD, 'status.json')) as f: return json.load(f)
        except (OSError, ValueError): return None

    def updater(self):
        """Is the privileged applier installed? (unit file + polkit rule + applier script)"""
        unit = any(os.path.exists(os.path.join(d, UNIT)) for d in ('/etc/systemd/system', '/lib/systemd/system'))
        rule = os.path.exists('/usr/local/lib/lynceus-update/polkit-ok') or os.path.exists('/etc/polkit-1/rules.d/52-lynceus-update.rules')      # rules.d is 0750 root:polkitd, so nts usually cannot see the rule itself
        app_ = os.path.exists('/usr/local/lib/lynceus-update/lynceus-updater')
        if unit and rule and app_: return {'installed': True}
        return {'installed': False, 'why': 'The update service is not installed on this appliance (%s). Use the SSH procedure in the installation guide' % ', '.join(x for x, y in (('unit', unit), ('polkit rule', rule), ('applier', app_)) if not y)}

    def previous(self):
        b = os.path.join(OPT, 'previous')
        try: v = open(os.path.join(b, 'VERSION')).read().strip()
        except OSError: return None
        ok = os.path.exists(os.path.join(b, 'complete'))
        try: t = os.path.getmtime(os.path.join(b, 'complete')) if ok else os.path.getmtime(os.path.join(b, 'VERSION'))
        except OSError: t = 0
        return {'version': v, 't': t, 'can_rollback': ok, 'why': '' if ok else 'The previous update did not finish, so there is nothing complete to go back to'}

    def schema(self):
        try: return migrations.current(self.s.db)
        except sqlite3.Error: return 0

    def requirements(self):
        for p in (os.path.join(OPT, 'requirements.txt'), os.path.join(APP, '..', 'requirements.txt')):
            try: return open(p).read()
            except OSError: pass
        return ''

    def runtimes(self):
        out = {}
        for k, p in (('llm', '/opt/lynceus-llm/VERSION'), ('llm-gpu', '/opt/lynceus-llm-gpu/VERSION'), ('voice', '/opt/lynceus-voice/VERSION'), ('libgomp', os.path.join(OPT, 'static/vendor/libgomp/VERSION'))):
            try: out[k] = open(p).read().strip()
            except OSError: pass
        return out

    @staticmethod
    def dsize(p):
        n = 0
        for a, _, fs in os.walk(p):
            for f in fs:
                try: n += os.lstat(os.path.join(a, f)).st_size
                except OSError: pass
        return n

    def ctx(self, pkg_size):
        try: tasks = self.tasks() if self.tasks else []
        except Exception: tasks = None
        dbp = os.path.join(self.s.root, 'app.db')
        return {'version': self.ver, 'schema': self.schema(), 'requirements': self.requirements(), 'python': 'cp%d%d' % sys.version_info[:2] if os.path.exists(os.path.join(OPT, 'venv')) else 'cp312',
                'free': shutil.disk_usage(self.s.root).free, 'pkg_size': pkg_size, 'db_size': os.path.getsize(dbp) if os.path.exists(dbp) else 0,
                'app_size': self.dsize(os.path.join(OPT, 'app')) + self.dsize(os.path.join(OPT, 'static')) if os.path.isdir(OPT) else 0,
                'venv_size': self.dsize(os.path.join(OPT, 'venv')) if os.path.isdir(os.path.join(OPT, 'venv')) else 200 << 20,
                'tasks': tasks, 'runtimes': self.runtimes(), 'has_previous': bool((self.previous() or {}).get('can_rollback'))}      # verscheme: mention Roll back only when possible

    # ---- upload / verify ----
    def precheck_upload(self, n):
        if n and n > MAX_UPLOAD: raise updpkg.Refused('too_large', 'The package is larger than the %d GB limit' % (MAX_UPLOAD >> 30))
        free = shutil.disk_usage(self.s.root).free
        if n and free - 2 * n < updpkg.MINFREE: raise updpkg.Refused('disk', 'Not enough disk space to receive and check this package: %s needed, %s free' % (updpkg.fbytes(2 * n + updpkg.MINFREE), updpkg.fbytes(free)))
        if self.busy_now(): raise updpkg.Refused('busy', 'An update is running. Wait until it finishes')

    def busy_now(self):
        st = self.status()
        return bool(st and st.get('state') in ('queued', 'running') and time.time() - (st.get('t_upd') or st.get('t0') or 0) < 3600)

    def begin(self):
        p = os.path.join(self.inc, secrets.token_hex(8) + '.part')
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600); return {'p': p, 'f': os.fdopen(fd, 'wb'), 'n': 0, 'h': hashlib.sha256()}

    def write(self, u, b):
        u['n'] += len(b)
        if u['n'] > MAX_UPLOAD: raise updpkg.Refused('too_large', 'The package is larger than the %d GB limit' % (MAX_UPLOAD >> 30))
        if shutil.disk_usage(self.s.root).free < updpkg.MINFREE: raise updpkg.Refused('disk', 'The disk would have less than 1 GB free. The upload was stopped')
        u['f'].write(b); u['h'].update(b)

    def abort(self, u):
        try: u['f'].close()
        except Exception: pass
        try: os.unlink(u['p'])
        except OSError: pass

    def finish(self, u, name, who):
        """Verify the uploaded file. On success it becomes the staged package (replaces an earlier one)."""
        u['f'].close(); t0 = time.time()
        try:
            man = updpkg.verify_file(u['p'])
        except updpkg.Refused as e:
            self.abort(u); self.s.audit(who, 'update.verify', file=name[:120], size=u['n'], ok=False, code=e.code, error=str(e)[:300]); e.audited = True; raise
        if man.get('kind') == 'driver':      # GPU driver pack: installed from Settings › AI Assistant (app/gpu.py), not staged here
            self.abort(u); e = updpkg.Refused('wrong_kind', updpkg.precheck(man, {})['checks'][0]['detail'])
            self.s.audit(who, 'update.verify', file=name[:120], size=u['n'], ok=False, code=e.code, error=str(e)[:300]); e.audited = True; raise e
        sha = u['h'].hexdigest()
        pc = updpkg.precheck(man, self.ctx(u['n']))
        meta = {'name': name[:200], 'size': u['n'], 'sha256': sha, 't': time.time(), 'who': who, 'verify_s': round(time.time() - t0, 1),
                'manifest': updpkg.summary(man), 'precheck': pc, 'signed': {'key_id': man.get('key_id'), 'by': 'Lynceus release key', 'files': len(man['files'])}}
        os.replace(u['p'], self.staged)
        with open(self.staged_meta + '.tmp', 'w') as f: json.dump(meta, f)
        os.replace(self.staged_meta + '.tmp', self.staged_meta)
        self.s.audit(who, 'update.upload', file=name[:120], size=u['n'], sha256=sha, version=man['version'], kind=man['kind'])
        self.s.audit(who, 'update.verify', file=name[:120], ok=True, version=man['version'], key_id=man.get('key_id'), files=len(man['files']))
        self.s.audit(who, 'update.precheck', version=man['version'], ok=pc['ok'], fail=[c['id'] for c in pc['checks'] if c['state'] == 'fail'], warn=pc['warn'])
        return meta

    def staged_info(self):
        try: m = json.load(open(self.staged_meta))
        except (OSError, ValueError): return None
        if not os.path.exists(self.staged): return None
        return m

    def recheck(self, who):
        m = self.staged_info()
        if not m: raise updpkg.Refused('none', 'No package is uploaded')
        man = updpkg.verify_file(self.staged, deep=False)      # signature + payload size; full checksums were verified at upload and are verified again by the applier
        m['precheck'] = updpkg.precheck(man, self.ctx(m['size']))
        with open(self.staged_meta + '.tmp', 'w') as f: json.dump(m, f)
        os.replace(self.staged_meta + '.tmp', self.staged_meta)
        self.s.audit(who, 'update.precheck', version=man['version'], ok=m['precheck']['ok'], fail=[c['id'] for c in m['precheck']['checks'] if c['state'] == 'fail'], warn=m['precheck']['warn'])
        return m

    def discard(self, who):
        m = self.staged_info()
        for p in (self.staged, self.staged_meta):
            try: os.unlink(p)
            except OSError: pass
        self.s.audit(who, 'update.discard', version=(m or {}).get('manifest', {}).get('version'))

    # ---- apply / rollback ----
    def _start(self, req):
        if self.busy_now(): raise updpkg.Refused('busy', 'An update is already running')
        u = self.updater()
        if not u['installed']: raise updpkg.Refused('no_updater', u['why'])
        p = os.path.join(self.dir, 'request.json')
        with open(p + '.tmp', 'w') as f: json.dump(req, f)
        os.chmod(p + '.tmp', 0o600); os.replace(p + '.tmp', p)
        r = subprocess.run(['systemctl', '--no-ask-password', 'start', '--no-block', UNIT], capture_output=True, text=True, timeout=30)
        if r.returncode: raise updpkg.Refused('no_updater', 'Could not start the update service: %s' % ((r.stderr or r.stdout).strip()[:300] or 'systemctl exit %d' % r.returncode))

    def apply(self, who, ack):
        m = self.recheck(who); pc = m['precheck']
        if not pc['ok']: raise updpkg.Refused('precheck', 'The pre-check failed: %s' % '; '.join(c['detail'] for c in pc['checks'] if c['state'] == 'fail'))
        miss = [w for w in pc['warn'] if w not in (ack or [])]
        if miss: raise updpkg.Refused('ack', 'Acknowledge the warnings first: %s' % ', '.join(miss))
        rid = time.strftime('%Y%m%d%H%M%S') + secrets.token_hex(3)
        mf = m['manifest']
        self.s.q('insert into update_history values(?,?,?,?,?,?,?,?,?,?)', rid, time.time(), None, who, 'apply', self.ver, mf['version'], mf['kind'], 'running', m['name'])
        self.s.audit(who, 'update.apply.request', id=rid, from_v=self.ver, to_v=mf['version'], kind=mf['kind'], sha256=m['sha256'], ack=ack or [])
        try: self._start({'id': rid, 'action': 'apply', 'who': who, 'sha256': m['sha256'], 't': time.time()})
        except Exception as e:
            self.s.q('update update_history set t1=?, result=?, detail=? where id=?', time.time(), 'failed', str(e)[:300], rid); raise
        return rid

    def rollback(self, who):
        pv = self.previous()
        if not pv or not pv['can_rollback']: raise updpkg.Refused('no_previous', (pv or {}).get('why') or 'No previous version is kept on this appliance')
        rid = time.strftime('%Y%m%d%H%M%S') + secrets.token_hex(3)
        self.s.q('insert into update_history values(?,?,?,?,?,?,?,?,?,?)', rid, time.time(), None, who, 'rollback', self.ver, pv['version'], 'rollback', 'running', '')
        self.s.audit(who, 'update.rollback.request', id=rid, from_v=self.ver, to_v=pv['version'])
        try: self._start({'id': rid, 'action': 'rollback', 'who': who, 't': time.time()})
        except Exception as e:
            self.s.q('update update_history set t1=?, result=?, detail=? where id=?', time.time(), 'failed', str(e)[:300], rid); raise
        return rid

    def sync(self):
        """Record a finished run (status written by the applier) in update_history and the audit log, once"""
        st = self.status()
        if not st or st.get('state') not in ('done', 'failed', 'rolled_back') or not re.fullmatch(r'[0-9a-f]{14,24}', str(st.get('id', ''))): return st
        rid = st['id']
        if self.s.get('update_synced') == rid: return st      # recorded already (also when the history entry was deleted later)
        row = self.s.q('select * from update_history where id=?', rid)
        if row and row[0].get('t1') and row[0].get('result') != 'running': self.s.put('update_synced', rid); return st
        who = str(st.get('who') or 'system')[:64]
        if not row: self.s.q('insert into update_history values(?,?,?,?,?,?,?,?,?,?)', rid, st.get('t0'), None, who, st.get('action'), st.get('from'), st.get('to'), st.get('kind'), 'running', '')
        for s_ in st.get('steps') or []:
            self.s.audit(who, 'update.step', id=rid, step=s_.get('id'), state=s_.get('state'), detail=str(s_.get('detail') or '')[:200])
        self.s.q('update update_history set t1=?, result=?, detail=? where id=?', st.get('t1') or time.time(), st['state'], str(st.get('message') or '')[:500], rid)
        self.s.put('update_synced', rid)
        self.s.audit(who, 'update.result', id=rid, action=st.get('action'), from_v=st.get('from'), to_v=st.get('to'), result=st['state'], message=str(st.get('message') or '')[:300])
        if st.get('action') == 'apply' and st['state'] == 'done':
            m = self.staged_info()
            if m and m.get('sha256') == st.get('sha256'):
                for p in (self.staged, self.staged_meta):
                    try: os.unlink(p)
                    except OSError: pass
        return st

    def history(self): return self.s.q('select * from update_history order by t0 desc limit 500')

    def ack(self, rid, who):
        """The result of a finished run was read (Finish on the Post-check step): the wizard goes back to step 1 for every admin"""
        self.s.put('update_seen', str(rid)[:40]); self.s.audit(who, 'update.result.seen', id=str(rid)[:40])

    def delete_history(self, rid, who):
        row = self.s.q('select * from update_history where id=?', rid)
        if not row: raise updpkg.Refused('none', 'No such history entry')
        if row[0]['result'] == 'running' and self.busy_now(): raise updpkg.Refused('busy', 'This update is still running')
        self.s.q('delete from update_history where id=?', rid)
        self.s.audit(who, 'update.history.delete', id=rid, from_v=row[0]['from_v'], to_v=row[0]['to_v'], result=row[0]['result'])      # the audit log keeps the record

    def overview(self):
        st = self.sync()
        return {'version': self.ver, 'build': self.build, 'schema': self.schema(), 'schema_code': migrations.target(), 'updater': self.updater(), 'previous': self.previous(),
                'staged': self.staged_info(), 'status': st, 'seen': self.s.get('update_seen') or '', 'history': self.history(), 'max_upload': MAX_UPLOAD, 'free': shutil.disk_usage(self.s.root).free,
                'runtimes': self.runtimes()}


def routes(app, need, U, off, J):
    """server.py: update.routes(a, need, UPD, off, J)"""
    def bad(e, code=400): return J({'error': str(e), 'code': getattr(e, 'code', '')}, code)

    @need('admin')
    async def get(r): return J(await off(U.overview))

    @need('admin')
    async def status(r):
        st = await off(U.sync)
        return J({'status': st, 'version': U.ver, 'schema': await off(U.schema)})

    @need('admin')
    async def upload(r):
        try: await off(U.precheck_upload, r.content_length or 0)
        except updpkg.Refused as e: U.s.audit(r['u']['name'], 'update.upload', ok=False, code=e.code, error=str(e)[:300]); return bad(e)
        rd = await r.multipart(); u = None; meta = None
        try:
            while True:
                try: part = await rd.next()
                except Exception as e: raise updpkg.Refused('upload', 'The upload could not be read (%s)' % (str(e)[:200] or type(e).__name__))
                if part is None: break
                if part.name != 'file' or part.filename is None: await part.release(); continue
                if meta is not None: await part.release(); continue
                if not part.filename.lower().endswith('.lup'): raise updpkg.Refused('not_package', 'Select a Lynceus update package (.lup file)')
                u = await off(U.begin)
                while (b := await part.read_chunk(1 << 20)): await off(U.write, u, b)
                uu, u = u, None
                meta = await off(U.finish, uu, part.filename, r['u']['name'])
        except updpkg.Refused as e:
            if u: U.abort(u)
            if not getattr(e, 'audited', False): U.s.audit(r['u']['name'], 'update.upload', ok=False, code=e.code, error=str(e)[:300])
            return bad(e)
        except BaseException:
            if u: U.abort(u)
            raise
        if meta is None: return bad(ValueError('Select a Lynceus update package (.lup file)'))
        return J(meta)

    @need('admin')
    async def precheck(r):
        try: return J(await off(U.recheck, r['u']['name']))
        except updpkg.Refused as e: return bad(e)

    @need('admin')
    async def discard(r): await off(U.discard, r['u']['name']); return J({'ok': True})

    @need('admin')
    async def apply(r):
        b = await r.json()
        if not b.get('confirm'): return bad(ValueError('Confirm the update first'))
        try: return J({'id': await off(U.apply, r['u']['name'], [str(x) for x in (b.get('ack') or [])])})
        except updpkg.Refused as e: return bad(e)

    @need('admin')
    async def rollback(r):
        b = await r.json()
        if not b.get('confirm'): return bad(ValueError('Confirm the rollback first'))
        try: return J({'id': await off(U.rollback, r['u']['name'])})
        except updpkg.Refused as e: return bad(e)

    @need('admin')
    async def hdel(r):
        b = await r.json()
        ids = b.get('ids') if isinstance(b.get('ids'), list) else [b.get('id', '')]      # 한 줄(id) 또는 여러 줄(ids, 최대 500)
        ids = [str(x)[:40] for x in ids[:500] if x]
        if not ids: return bad(ValueError('Select history entries first'))
        n = 0
        try:
            for i in ids: await off(U.delete_history, i, r['u']['name']); n += 1
            return J({'ok': True, 'n': n})
        except updpkg.Refused as e: return bad(e)

    @need('admin')
    async def ack(r):
        b = await r.json(); await off(U.ack, str(b.get('id', '')), r['u']['name']); return J({'ok': True})

    async def boot_sync(app_):
        try: await off(U.sync)
        except Exception as e: print('Lynceus: update status sync failed:', e, flush=True)

    app.on_startup.append(boot_sync)
    g, p = app.router.add_get, app.router.add_post
    g('/api/update', get); g('/api/update/status', status); p('/api/update/upload', upload); p('/api/update/precheck', precheck)
    p('/api/update/discard', discard); p('/api/update/apply', apply); p('/api/update/rollback', rollback); p('/api/update/history/delete', hdel); p('/api/update/ack', ack)
