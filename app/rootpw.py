"""Administration › Users › Appliance root account: set the root password of the appliance OS from the web UI.

New 1.0.0.1 appliances get a root password at deployment (OVF property root_password, deploy/nts-firstboot). Appliances
upgraded from 1.0.0.0 have root locked. This lets an administrator set it, for console login only (SSH root stays off).

Privilege split (the same path as Software Update and the GPU driver pack): this module runs as user nts and never gets
root. It
  1. checks the administrator's current Lynceus password again (server.py, before calling set()) and the password policy,
  2. writes <data>/update/rootpw.req (0600, O_EXCL, no links) with a fresh id and the password, and request.json
     {"id", "action": "rootpw", "who", "phase": "start"}; the root helper keeps the password root-only and shows a
     confirmation code on the VM console, nothing is changed (SEC-05: the unsigned request alone never sets it),
  2b. after the administrator types the code read on the console: request.json {"id", "action": "rootpw", "phase":
     "confirm", "code"} (no password); the helper sets the password kept in step 2,
  3. starts lynceus-update.service (polkit allows nts to start that one unit) and waits for it,
  4. reads the result from /var/lib/lynceus-update/rootpw-status.json (written by root, never contains the password),
  5. deletes rootpw.req if it is still there (the applier deletes it as soon as it reads it).
The root side is deploy/lynceus-updater (action rootpw) + deploy/lynceus_rootpw.py. The audit log records who, when, from
where and the result, never the password."""
import json, os, re, secrets, subprocess, time

ROOTD = os.environ.get('NT_UPD_ROOT', '/var/lib/lynceus-update')
LIB = os.environ.get('NT_UPD_LIB', '/usr/local/lib/lynceus-update')
UNIT = 'lynceus-update.service'
MIN_LEN, MAX_LEN = 10, 128


class Refused(Exception):
    def __init__(self, code, msg): super().__init__(msg); self.code = code


def policy_error(pw):
    """'' when the password meets the policy (same rules as deploy/lynceus_rootpw.py), otherwise the reason"""
    if not isinstance(pw, str) or not pw: return 'Enter the new root password'
    if len(pw) < MIN_LEN: return 'The root password must be at least %d characters' % MIN_LEN
    if len(pw) > MAX_LEN: return 'The root password can be at most %d characters' % MAX_LEN
    if ':' in pw: return 'The root password cannot contain a colon'
    if any(ord(c) < 32 or ord(c) == 127 for c in pw): return 'The root password cannot contain line breaks, tabs or other control characters'
    return ''


class RootPw:
    def __init__(self, S, busy=lambda: False, run=subprocess.run, wait_s=60):
        self.s, self.busy, self.run, self.wait_s = S, busy, run, wait_s
        self.dir = os.path.join(S.root, 'update'); os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.running = False
        self.drop()      # a password file left by an interrupted run never stays on disk

    def drop(self):
        try: os.unlink(os.path.join(self.dir, 'rootpw.req'))
        except OSError: pass

    def available(self):
        """Is the root helper installed? (unit, polkit rule marker, applier and lynceus_rootpw.py)"""
        unit = any(os.path.exists(os.path.join(d, UNIT)) for d in ('/etc/systemd/system', '/lib/systemd/system'))
        rule = os.path.exists(os.path.join(LIB, 'polkit-ok')) or os.path.exists('/etc/polkit-1/rules.d/52-lynceus-update.rules')
        helper = os.path.exists(os.path.join(LIB, 'lynceus_rootpw.py')) and os.path.exists(os.path.join(LIB, 'lynceus-updater'))
        if unit and rule and helper and not self.two_step():      # QA 재검 N-9: 새 앱 + 옛 적용기(콘솔 확인 단계 없음)는 쓰지 않는다
            return {'available': False, 'why': 'The root password helper on this appliance is from an older version without the VM console confirmation step. Apply the latest Lynceus update again'}
        if unit and rule and helper: return {'available': True}
        miss = ', '.join(x for x, y in (('lynceus-update.service', unit), ('52-lynceus-update.rules', rule), ('lynceus_rootpw.py', helper)) if not y)
        if not (unit or rule or helper):      # 어플라이언스 VM이 아님(시험 · 개발 서버): 파일 이름 대신 뜻을
            return {'available': False, 'why': 'Setting the root password is not available on this server because it is not a Lynceus appliance deployed from the OVA (for example a test server). If you see this on an appliance, apply the latest Lynceus update', 'missing': miss}
        return {'available': False, 'why': 'Part of the root password feature is missing on this appliance. Apply the latest Lynceus update in Administration › Software Update, then try again', 'missing': miss}

    @staticmethod
    def two_step():
        """Do the installed applier and lynceus_rootpw.py have the console confirmation step (SEC-05)?"""
        try:
            with open(os.path.join(LIB, 'lynceus_rootpw.py')) as f: a = f.read()
            with open(os.path.join(LIB, 'lynceus-updater')) as f: b = f.read()
        except OSError: return False
        return 'def stage(' in a and 'def take(' in a and "'confirm'" in b

    def last(self):
        try:
            with open(os.path.join(ROOTD, 'rootpw-status.json')) as f: st = json.load(f)
        except (OSError, ValueError): return None
        return {k: st.get(k) for k in ('id', 'who', 'state', 'message', 't0', 't1', 'ssh_root', 'exp')}

    def info(self):
        return dict(self.available(), last=self.last(), min_len=MIN_LEN, max_len=MAX_LEN)

    def start(self, who, pw):
        """Step 1 (SEC-05). who = the administrator (already re-authenticated). The root helper keeps the password root-only and
        shows a confirmation code on the VM console; nothing is changed yet. Returns {'id', 'state': 'confirm', 'exp'}"""
        e = policy_error(pw)
        if e: raise Refused('policy', e)
        rid = time.strftime('%Y%m%d%H%M%S') + secrets.token_hex(3)
        st = self._run(rid, who, {'phase': 'start'}, pw)
        if st.get('state') == 'done': return {'id': rid, 'ok': True, 'state': 'done', 'message': st.get('message') or '', 'ssh_root': st.get('ssh_root') or ''}      # 옛 적용기: 확인 단계 없이 설정됨(사실대로 알린다)
        if st.get('state') != 'confirm': return {'id': rid, 'ok': False, 'message': st.get('message') or ''}
        return {'id': rid, 'ok': True, 'state': 'confirm', 'exp': st.get('exp'), 'message': st.get('message') or ''}

    def confirm(self, who, rid, code):
        """Step 2: the code read on the VM console. The password set is the one kept in step 1. Returns the result dict"""
        if not re.fullmatch(r'[0-9]{14}[0-9a-f]{6}', str(rid or '')): raise Refused('confirm', 'Start the root password change again')
        c = re.sub(r'[\s-]', '', str(code or '')).upper()
        if not re.fullmatch(r'[A-Z0-9]{8}', c): raise Refused('code', 'Enter the 8-character confirmation code shown on the VM console')
        st = self._run(rid, who, {'phase': 'confirm', 'code': c})
        return {'id': rid, 'ok': st.get('state') == 'done', 'message': st.get('message') or '', 'ssh_root': st.get('ssh_root') or ''}

    def _run(self, rid, who, extra, pw=None):
        a = self.available()
        if not a['available']: raise Refused('unavailable', a['why'])
        if self.running or self.busy(): raise Refused('busy', 'A software update or another root password change is running. Try again when it has finished')
        self.running = True
        try:
            self.drop()
            if pw is not None:
                sp = os.path.join(self.dir, 'rootpw.req')
                fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'w') as f: json.dump({'id': rid, 'pw': pw}, f)
            rq = os.path.join(self.dir, 'request.json')
            with open(rq + '.tmp', 'w') as f: json.dump(dict({'id': rid, 'action': 'rootpw', 'who': who, 't': time.time()}, **extra), f)
            os.chmod(rq + '.tmp', 0o600); os.replace(rq + '.tmp', rq)
            try: r = self.run(['systemctl', '--no-ask-password', 'start', UNIT], capture_output=True, text=True, timeout=self.wait_s)
            except subprocess.TimeoutExpired: r = None
            if r is not None and r.returncode:
                try: os.unlink(rq)
                except OSError: pass
                raise Refused('start', 'Could not start the update service: %s' % ((r.stderr or r.stdout or '').strip()[:300] or 'systemctl exit %d' % r.returncode))
            st = None; want = ('confirm', 'done', 'failed') if extra.get('phase') == 'start' else ('done', 'failed')
            for _ in range(20):      # oneshot: start returns when the run is over; a short wait covers a status written late
                st = self.last()
                if st and st.get('id') == rid and st.get('state') in want: break      # confirm: the start run left state 'confirm' with the same id
                time.sleep(0.25)
            if not st or st.get('id') != rid or st.get('state') not in want: raise Refused('no_result', 'The root password helper did not report a result. Check /var/log/lynceus-update.log on the appliance console')
            return st
        finally:
            self.drop(); self.running = False
