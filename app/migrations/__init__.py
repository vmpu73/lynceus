"""Database schema versions. Each step is app/migrations/NNN_name.py with up(db) and, when it can be undone, down(db).

- Steps run in number order, each in its own transaction, and must be idempotent (check before you add: a step that is
  interrupted or re-run must not fail). The applied number is kept in the table schema_version.
- 001_baseline is the Lynceus 1.0.0.0 schema that store.py and the modules create themselves (create table if not exists); it changes nothing.
- When steps are pending, the database is backed up first (backup()): at startup to <data>/backups/, by the updater to
  /opt/nsx-troubleshooter/previous/app.db. Rolling back uses down() of the newer code; without down() the backup is restored.
- Never edit a released step. Add a new number."""
import importlib.util, os, re, sqlite3, time

HERE = os.path.dirname(os.path.abspath(__file__))
PAT = re.compile(r'^(\d{3})_([a-z0-9_]+)\.py$')


class NoDown(Exception): pass


def steps(d=HERE):
    out = []
    for f in sorted(os.listdir(d)):
        m = PAT.match(f)
        if m: out.append((int(m.group(1)), m.group(2), os.path.join(d, f)))
    return out


def target(d=HERE): return max([n for n, _, _ in steps(d)] or [0])


def _table(db): db.execute('create table if not exists schema_version(version integer primary key, name text, t real)')


def current(db):
    _table(db); r = db.execute('select max(version) from schema_version').fetchone()
    return int(r[0] or 0)


def _load(path):
    sp = importlib.util.spec_from_file_location('lynceus_migration_' + os.path.basename(path)[:-3], path)
    m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m


def applied(db):
    _table(db); return {int(r[0]) for r in db.execute('select version from schema_version')}


def pending(db, d=HERE):
    """Steps not recorded as applied (a gap left by an interrupted run is applied again: steps are idempotent)"""
    a = applied(db); return [s for s in steps(d) if s[0] not in a]


def _tx(db, fn):
    db.commit(); iso = db.isolation_level; db.isolation_level = None
    try:
        db.execute('begin immediate')
        try: fn(); db.execute('commit')
        except BaseException:
            db.execute('rollback'); raise
    finally: db.isolation_level = iso


def up(db, d=HERE, log=print):
    done = []
    for n, name, p in pending(db, d):
        m = _load(p)
        def run():
            m.up(db); db.execute('insert or replace into schema_version values(?,?,?)', (n, name, time.time()))
        _tx(db, run); done.append('%03d_%s' % (n, name)); log('migration %03d_%s applied' % (n, name))
    return done


def down(db, to, d=HERE, log=print):
    """Undo the applied steps above `to`, newest first. NoDown when a step has no down(): the caller restores the backup"""
    have = {n: (name, p) for n, name, p in steps(d)}; todo = []
    for n in sorted((x for x in applied(db) if x > to), reverse=True):
        if n not in have: raise NoDown('step %03d is not known to this version' % n)
        m = _load(have[n][1])
        if not hasattr(m, 'down'): raise NoDown('step %03d_%s cannot be undone' % (n, have[n][0]))
        todo.append((n, m))
    for n, m in todo:
        def run(): m.down(db); db.execute('delete from schema_version where version=?', (n,))
        _tx(db, run); log('migration %03d undone' % n)
    return [n for n, _ in todo]


def backup(src_path, dest):
    """Consistent copy with the SQLite backup API (works while the app writes, WAL included). 0600"""
    os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
    tmp = dest + '.part'
    if os.path.exists(tmp): os.unlink(tmp)
    s = sqlite3.connect('file:%s?mode=ro' % src_path, uri=True); fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.close(fd)
    o = sqlite3.connect(tmp)
    try: s.backup(o)
    finally: o.close(); s.close()
    os.replace(tmp, dest); return dest


def startup(db, path, root, log=print, keep=3):
    """Called by store.Store at start. Backs up and applies pending steps. A database newer than this code is left as it is
    (all released steps are additive, so an older version still reads it)"""
    p = pending(db)
    cur = current(db)
    if cur > target(): log('database schema %d is newer than this version (%d); continuing' % (cur, target())); return []
    if not p: db.commit(); return []
    if cur > 0 and os.path.exists(path) and os.path.getsize(path) > 0:
        import shutil
        need = os.path.getsize(path) * 2 + (1 << 30)
        if shutil.disk_usage(root).free < need: raise RuntimeError('Not enough disk space to back up the database before the schema update (%d MB needed). Free space and restart' % (need >> 20))
        bd = os.path.join(root, 'backups')
        backup(path, os.path.join(bd, 'app-schema%03d-%s.db' % (cur, time.strftime('%Y%m%d-%H%M%S'))))
        old = sorted(f for f in os.listdir(bd) if f.startswith('app-schema') and f.endswith('.db'))
        for f in old[:-keep]:
            try: os.unlink(os.path.join(bd, f))
            except OSError: pass
    return up(db, log=log)
