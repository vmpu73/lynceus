"""Lynceus: set the appliance OS root password (Administration › Users › Appliance root account).

Runs as root inside the update applier (deploy/lynceus-updater, lynceus-update.service, action 'rootpw'), which the web
service (user nts) may only START through polkit (deploy/52-lynceus-update.rules). The web service never runs as root and
never gets a root shell: it writes two files in its own data folder and starts the unit.

  <data>/update/request.json   {"id", "action": "rootpw", "who"}            (read and deleted by the applier)
  <data>/update/rootpw.req     {"id", "pw"}  mode 0600, same id             (read and deleted here, at once)

Everything in those files is untrusted input: the password is checked against the same policy as the web form (10 to 128
characters, no colon, no control characters), the file must be a regular, single-link file readable by its owner only,
and its id must match the request. The password is passed to chpasswd on standard input (not in the command line, not in
the environment) and is never logged or written to the status file. The root account is unlocked (appliances sealed by
1.0.0.0 have root locked with passwd -l). SSH root login is not changed: it stays off (PermitRootLogin no, deploy/seal.sh),
so root logs in on the VM console only. The result records what sshd reports for PermitRootLogin.

Two runs (SEC-05): the first start only keeps the password root-only and shows a confirmation code on the VM console; the
second start sets it when the code typed in the web UI matches (stage and take, below). The request alone never sets it.

Why this does not give the web service a way to root: the service runs with NoNewPrivileges=yes, so su / sudo cannot raise
privileges from it, and SSH refuses root. A root password is only usable at the VM console.

Installed to /usr/local/lib/lynceus-update/lynceus_rootpw.py (root, 0644) by deploy/runtime-setup.sh (new OVA and every
upgrade). Unit tests: tests/qa/test_p1001_rootpw.py."""
import json, os, re, stat, subprocess

MIN_LEN, MAX_LEN, NAME = 10, 128, 'rootpw.req'
CHPASSWD, USERMOD, SSHD = '/usr/sbin/chpasswd', '/usr/sbin/usermod', '/usr/sbin/sshd'


class Refused(Exception):
    pass


def policy_error(pw):
    """'' when the password meets the appliance policy, otherwise the reason (same rules as app/rootpw.py)"""
    if not isinstance(pw, str) or not pw: return 'Enter the new root password'
    if len(pw) < MIN_LEN: return 'The root password must be at least %d characters' % MIN_LEN
    if len(pw) > MAX_LEN: return 'The root password can be at most %d characters' % MAX_LEN
    if ':' in pw: return 'The root password cannot contain a colon'
    if any(ord(c) < 32 or ord(c) == 127 for c in pw): return 'The root password cannot contain line breaks, tabs or other control characters'
    return ''


def read_secret(upd_dir, rid, name=NAME, max_bytes=4096):
    """Read and delete <upd_dir>/<name> without following links. Returns the password. Raises Refused"""
    fd = os.open(upd_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try: sfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError: raise Refused('The request has no password file')
        except OSError as e: raise Refused('The password file could not be opened (%s)' % e.strerror)
        try:
            st = os.fstat(sfd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1: raise Refused('The password file is not a regular file')
            if stat.S_IMODE(st.st_mode) & 0o077: raise Refused('The password file must be readable by its owner only')
            data = os.read(sfd, max_bytes + 1)
        finally:
            os.close(sfd)
            try: os.unlink(name, dir_fd=fd)
            except OSError: pass
    finally: os.close(fd)
    if len(data) > max_bytes: raise Refused('The password file is too large')
    try: j = json.loads(data.decode('utf-8'))
    except (ValueError, UnicodeDecodeError): raise Refused('The password file is not valid')
    if not isinstance(j, dict) or str(j.get('id', '')) != rid: raise Refused('The password file belongs to another request')
    return j.get('pw')


def _scrub(txt, pw):
    txt = str(txt or '')
    return (txt.replace(pw, '***') if pw else txt).strip()[:300]


def ssh_root_state(run=subprocess.run):
    """PermitRootLogin as sshd sees it (no, prohibit-password, yes ...), or 'unknown'"""
    try:
        r = run([SSHD, '-T'], capture_output=True, text=True, timeout=20)
        m = re.search(r'(?m)^permitrootlogin\s+(\S+)', r.stdout or '')
        return m.group(1) if m else 'unknown'
    except Exception: return 'unknown'


def apply(pw, run=subprocess.run, user='root'):
    """Set the password of user (root) and unlock the account. Returns {'unlocked', 'ssh_root'}. Raises Refused"""
    e = policy_error(pw)
    if e: raise Refused(e)
    r = run([CHPASSWD], input='%s:%s\n' % (user, pw), capture_output=True, text=True, timeout=60)
    if r.returncode: raise Refused('chpasswd failed (exit %d): %s' % (r.returncode, _scrub(r.stderr or r.stdout, pw) or 'no message'))
    u = run([USERMOD, '-U', user], capture_output=True, text=True, timeout=30)      # sealed 1.0.0.0 appliances: root locked by passwd -l
    return {'unlocked': u.returncode == 0, 'ssh_root': ssh_root_state(run)}


# ── Console confirmation (security pass 1, SEC-05) ──
# The request and the password come from the web service (user nts) and are not signed. A request alone must not be able to
# set the OS root password: if the web service were taken over, that would turn it into root on the console. So the change
# takes two runs of the applier:
#   1. start   : the password is checked against the policy and kept in a root-only file (PENDING, 0600, in the root-owned
#                /var/lib/lynceus-update), a random confirmation code is shown on the VM console only (/dev/tty1, /dev/console),
#                and nothing is changed. Only a hash of the code is kept. The code never goes to the status file, the log,
#                the journal or the web service.
#   2. confirm : the code typed in the web UI must match (5 tries, 10 minutes, one use). The password set is the one kept in
#                step 1: the web service cannot swap it after the code was shown.
# Whoever confirms must see the VM console (vSphere access to the VM), which the web service cannot.
import hashlib, hmac, secrets, time

PENDING = 'rootpw-pending.json'
CODE_ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
CODE_LEN, CODE_TTL, CODE_TRIES = 8, 600, 5
CONSOLES = ('/dev/tty1', '/dev/console')


def _code_hash(code, salt): return hashlib.sha256((salt + ':' + code).encode()).hexdigest()


def norm_code(c): return re.sub(r'[\s-]', '', str(c or '')).upper()


def console_show(text, consoles=CONSOLES):
    """Write text to the VM console. Returns the consoles written to"""
    done = []
    for p in consoles:
        try:
            fd = os.open(p, os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
            try: os.write(fd, text.encode())
            finally: os.close(fd)
            done.append(p)
        except OSError: pass
    return done


def stage(root_dir, rid, who, pw, show=console_show, now=time.time):
    """Step 1: keep the password root-only and show a confirmation code on the console. Returns {'exp', 'consoles'}"""
    e = policy_error(pw)
    if e: raise Refused(e)
    code = ''.join(secrets.choice(CODE_ALPHA) for _ in range(CODE_LEN)); salt = secrets.token_hex(16); exp = now() + CODE_TTL
    p = os.path.join(root_dir, PENDING)
    try: os.unlink(p)
    except OSError: pass
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump({'id': rid, 'who': who, 'pw': pw, 'salt': salt, 'h': _code_hash(code, salt), 'exp': exp, 'tries': 0}, f)
    shown = '%s-%s' % (code[:4], code[4:])
    c = show('\r\n\r\n*** Lynceus: a change of the appliance root password was requested in the web UI by %s.\r\n'
             '*** Confirmation code: %s  (valid for %d minutes)\r\n'
             '*** Enter it in Administration > Users > Appliance root account to apply the change.\r\n'
             '*** If you did not request this, do nothing: the request expires and nothing is changed.\r\n\r\n' % (who, shown, CODE_TTL // 60))
    code = shown = None
    if not c:
        os.unlink(p); raise Refused('The confirmation code could not be shown on the VM console, so the root password cannot be set from the web UI')
    return {'exp': exp, 'consoles': c}


def take(root_dir, rid, code, now=time.time):
    """Step 2: check the code for request rid. Returns the kept password (the pending file is removed). Raises Refused"""
    p = os.path.join(root_dir, PENDING)
    try:
        fd = os.open(p, os.O_RDWR | os.O_NOFOLLOW)
    except OSError: raise Refused('There is no root password change waiting for confirmation. Start again')
    with os.fdopen(fd, 'r+') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077: raise Refused('The waiting request is not valid. Start again')
        try: j = json.load(f)
        except ValueError: j = {}
        def drop():
            try: os.unlink(p)
            except OSError: pass
        if j.get('id') != rid: raise Refused('The confirmation code belongs to another request. Start again')
        if now() > float(j.get('exp') or 0): drop(); raise Refused('The confirmation code has expired. Start again')
        c = norm_code(code)
        if not (len(c) == CODE_LEN and hmac.compare_digest(_code_hash(c, j.get('salt', '')), j.get('h', ''))):
            j['tries'] = int(j.get('tries') or 0) + 1
            if j['tries'] >= CODE_TRIES: drop(); raise Refused('The confirmation code was wrong %d times. Start again' % CODE_TRIES)
            f.seek(0); f.truncate(); json.dump(j, f)
            raise Refused('The confirmation code is wrong (%d of %d tries left)' % (CODE_TRIES - j['tries'], CODE_TRIES))
    drop()
    return j.get('pw')
