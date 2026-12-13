"""Schema 2 = Lynceus Administration › Users: password age, external (LDAP / AD) users, session details.

user.pwt  time the password was last set. Existing accounts get the time of this step, so a password expiry policy counts
          from the upgrade and does not force everyone to change the password at once.
user.ext  1 = account from the directory (LDAP / Active Directory); no local password, role recalculated at each login.
user.dn   distinguished name of a directory account (shown in the user details).
session.ip · session.t · session.act  address, login time and last user activity of a login session (idle timeout, session list).

Existing installation (rows in user or conf): the new security policy items password expiry (pw_days), idle logout (idle_min)
and concurrent sessions (sess_max) are saved as 0 (off), so the appliance behaves as 1.0.0.1 did until an administrator turns
them on in Administration › Users › Security policy. Items the administrator already set are kept. Marker conf 'pol_compat'
and audit 'user.policy_compat' are written once. Done here (not only in store.Store._compat) because the updater applies
this step with app/migrate.py before the server starts; store._compat then finds the items set and does nothing."""
import json, os, time

PCOMPAT = ('pw_days', 'idle_min', 'sess_max')      # same as store.PCOMPAT


def _cols(db, t): return {r[1] for r in db.execute('pragma table_info(%s)' % t)}


def up(db):
    db.execute('create table if not exists session(h text primary key, name text, role text, must integer, exp real)')
    u = _cols(db, 'user')
    for c, d in (('pwt', 'real default 0'), ('ext', 'integer default 0'), ('dn', "text default ''")):
        if c not in u: db.execute('alter table user add column %s %s' % (c, d))
    db.execute('update user set pwt=? where coalesce(pwt,0)=0 and coalesce(ext,0)=0', (time.time(),))
    s = _cols(db, 'session')
    for c, d in (('ip', "text default ''"), ('t', 'real default 0'), ('act', 'real default 0')):
        if c not in s: db.execute('alter table session add column %s %s' % (c, d))
    _compat(db)


def _has_rows(db, t):
    try: return bool(db.execute('select 1 from %s limit 1' % t).fetchone())
    except Exception: return False


def _compat(db):
    """Policy items added with schema 2 off on an existing installation (idempotent: items already in settings are kept)"""
    if not (_has_rows(db, 'user') or _has_rows(db, 'conf')): return      # new installation: the new defaults apply
    path = next((r[2] for r in db.execute('pragma database_list') if r[1] == 'main'), '')
    kp = os.path.join(os.path.dirname(path), 'secret.key') if path else ''
    kf = os.environ.get('NT_KEYFILE')      # key separation: the appliance keeps the key outside the data folder
    if kf and os.path.exists(kf): kp = kf
    if not kp or not os.path.exists(kp): return      # conf values cannot be read without the key; store._compat runs at start
    from cryptography.fernet import Fernet
    f = Fernet(open(kp, 'rb').read())
    def get(k):
        r = db.execute('select v from conf where k=?', (k,)).fetchone()
        return json.loads(f.decrypt(r[0])) if r else None
    def put(k, v): db.execute('insert or replace into conf values(?,?)', (k, f.encrypt(json.dumps(v).encode())))
    st = dict(get('settings') or {}); off = [k for k in PCOMPAT if k not in st]
    if not off: return
    for k in off: st[k] = 0
    now = time.time()
    put('settings', st); put('pol_compat', {'t': now, 'off': off})
    db.execute('create table if not exists audit(t real, who text, what text, detail text)')
    db.execute('insert into audit(t,who,what,detail) values(?,?,?,?)', (now, 'system', 'user.policy_compat', json.dumps({'off': ','.join(off)}, ensure_ascii=False)))


def down(db):
    """Back to schema 1 (SQLite 3.35+ drops columns). Directory accounts are removed: version 1.0.0.1 cannot log them in"""
    if 'ext' in _cols(db, 'user'): db.execute('delete from user where ext=1')
    for t, cs in (('user', ('pwt', 'ext', 'dn')), ('session', ('ip', 't', 'act'))):
        have = _cols(db, t)
        for c in cs:
            if c in have: db.execute('alter table %s drop column %s' % (t, c))
