"""External authentication: LDAP and Active Directory (Administration › Users › External authentication).

- Login order: a local account is checked first. Only a name that is not a local account goes to the directory, so the local
  administrator keeps working when the directory is down (emergency account). A directory account appears in the user list
  as External on its first login; its role is recalculated from its groups at every login. No matching group: refused.
- Transport: LDAPS (636) or StartTLS (389) with certificate verification on by default. CA certificates come from
  Administration › Certificates › Trusted CA Bundles (certs.req_verify bundle). Plain LDAP only after an explicit
  acknowledgement (ack_plain), and the screen keeps a warning.
- Several servers: tried in order (fail-over). Connect timeout 5 s, every LDAP operation 10 s.
- Bind account: the service account password is kept in the encrypted settings store (Store.put, Fernet) and never returned.
- Filters: the typed username is escaped (RFC 4515, ldap3.utils.conv.escape_filter_chars) before it goes into the user
  filter; group DNs are escaped the same way in group filters. An empty password is refused before any bind
  (an LDAP simple bind with an empty password is an anonymous bind and would succeed).
- Nested groups: Active Directory LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941). When the server does not support
  it (OpenLDAP), groups are expanded on the client (up to 8 levels, 500 groups).
- Passwords are never logged, returned or written to the audit log.

Requires the ldap3 package (pure Python, LGPL-3.0, shipped as an offline wheel). Without it the feature reports "not installed".

Test only: NT_LDAP_MOCK=<json file> makes the server address "mock" an in-memory directory (ldap3 MOCK_SYNC) with the
entries of the file. The variable is read from the service environment only."""
import json, os, re, socket, ssl, threading, time

try:
    import ldap3
    from ldap3.utils.conv import escape_filter_chars
    from ldap3.core import exceptions as LX
    HAVE = True
except Exception:      # 휠이 없는 개발 환경 · 옛 venv
    ldap3 = None; HAVE = False
    def escape_filter_chars(s, encoding=None):
        out = []
        for ch in str(s):
            out.append('\\%02x' % ord(ch) if ch in '*()\\\x00' else ch)
        return ''.join(out)

ROLES = ('viewer', 'operator', 'admin')
RANK = {'viewer': 1, 'operator': 2, 'admin': 3}
CONNECT_S, OP_S = 5, 10
IN_CHAIN = '1.2.840.113556.1.4.1941'
KINDS = {
    'ad': {'filter': '(&(objectClass=user)(|(sAMAccountName={u})(userPrincipalName={u})))', 'name': 'sAMAccountName'},
    'openldap': {'filter': '(&(objectClass=inetOrgPerson)(uid={u}))', 'name': 'uid'},
}
DEF = {'enabled': 0, 'kind': 'ad', 'servers': [], 'mode': 'ldaps', 'verify': 1, 'ack_plain': 0, 'base': '', 'bind_dn': '', 'bind_pw': '',
       'filter': '', 'nested': 1, 'groups': [], 'group_base': ''}
MODES = {'ldaps': 636, 'starttls': 389, 'plain': 389}


class Step(Exception):
    """A step failed: connect · tls · bind · search · groups. code: Active Directory bind sub-code (data 533 …) when known"""
    def __init__(self, step, msg, code=''): super().__init__(msg); self.step = step; self.code = code


class Deny(Exception):
    """The directory answered and the login is refused: password · disabled · locked · expired · restricted · unknown · group · ambiguous · local.
    The message shown on the login page stays generic for the account states (no hint whether a name exists); detail is for the
    administrator (audit log, Test user login)"""
    def __init__(self, why, msg='Incorrect username or password', detail='', account=''):
        super().__init__(msg); self.why = why; self.detail = detail; self.account = account      # account: 디렉터리에서 찾은 계정 이름(잠금 카운터를 한 계정으로 모은다, SEC2-N2)


# Active Directory invalidCredentials (49) carries the reason in the diagnostic message: "... AcceptSecurityContext error, data 775, ..."
# (Microsoft: LDAP bind error sub-codes). Anything else stays "password".
AD_DATA = {'52e': ('password', 'wrong password'), '525': ('password', 'account not found'), '530': ('restricted', 'logon not permitted at this time'),
           '531': ('restricted', 'logon not permitted from this workstation'), '532': ('expired', 'password expired'),
           '533': ('disabled', 'account disabled in the directory'), '701': ('expired', 'account expired in the directory'),
           '773': ('expired', 'password must be changed in the directory before the next logon'), '775': ('locked', 'account locked out in the directory')}


def ad_code(msg):
    m = re.search(r'\bdata ([0-9a-f]{3,4})\b', str(msg or ''), re.I); return m.group(1).lower() if m else ''


class Unavailable(Exception):
    """No directory server could be used (all servers failed before the password was checked)"""


def esc(v): return escape_filter_chars(str(v))


def parse_servers(L):
    """'host', 'host:port', '[v6]:port' → [(host, port or None)]. Up to 6"""
    out = []
    for s in (L or []):
        s = str(s).strip()
        if not s: continue
        if re.search(r'[\s/\\@]', s) or s.lower().startswith(('ldap://', 'ldaps://')): raise ValueError('Enter a server as host or host:port, without ldap:// (%s)' % s[:60])
        m = re.match(r'^\[([0-9A-Fa-f:.]+)\](?::(\d+))?$', s) or re.match(r'^([^:]+)(?::(\d+))?$', s)
        if not m: raise ValueError('Check the server address %s' % s[:60])
        p = int(m.group(2)) if m.group(2) else None
        if p is not None and not 1 <= p <= 65535: raise ValueError('Check the port of %s' % s[:60])
        out.append((m.group(1), p))
    if len(out) > 6: raise ValueError('Enter up to 6 servers')
    return out


def dn_ok(s): return bool(re.match(r'^[^=,]+=[^,]+(,\s*[^=,]+=[^,]+)*$', str(s).strip()))


def lockname(s):
    """로그인 실패 잠금에 쓰는 디렉터리 계정 이름: 앞뒤 공백을 떼고 소문자로(AD · OpenLDAP 계정 이름 비교는 대소문자를 가리지 않는다)"""
    return 'ldap:' + str(s).strip().lower()


def dnorm(s): return re.sub(r'\s*,\s*', ',', str(s).strip()).lower()


REENTER = ('Enter the bind account password again. The directory servers, the connection security, the certificate check or the bind '
           'account changed, and the saved password is sent only to the servers it was saved for')


def same_dest(c, old):
    """May the saved bind password be used with settings c? Only servers it was saved for (host and port; removing one is
    fine, adding or changing one is not), same connection mode, same bind account, and the certificate check not turned off"""
    sv = lambda L: {str(s).strip().lower() for s in (L or [])}
    return (sv(c.get('servers')) <= sv(old.get('servers')) and c.get('mode') == (old.get('mode') or 'ldaps')
            and dnorm(c.get('bind_dn') or '') == dnorm(old.get('bind_dn') or '')
            and not (old.get('verify', 1) and not c.get('verify', 1)))


class Directory:
    def __init__(self, store, ca_file=lambda: True):
        self.s = store; self.ca_file = ca_file; self._mock = None; self.lock = threading.Lock()

    # ── settings ──
    def conf(self):
        c = dict(DEF); c.update(self.s.get('ldap') or {}); return c

    def public(self, c=None):
        c = dict(c or self.conf()); c['has_pw'] = bool(c.pop('bind_pw', '')); c['installed'] = HAVE or bool(os.environ.get('NT_LDAP_MOCK'))
        k = KINDS.get(c['kind'], KINDS['ad']); c['default_filter'] = k['filter']; c['name_attr'] = k['name']; c['kinds'] = list(KINDS)
        return c

    def check(self, b, old=None):
        """Validate a settings body (from the screen) and return the full settings to save. Blank bind_pw keeps the saved one
        only for the servers, mode and account it was saved for (same_dest); otherwise ValueError asks for it again"""
        old = old or self.conf(); c = dict(DEF)
        c['enabled'] = 1 if b.get('enabled') else 0
        c['kind'] = b.get('kind') if b.get('kind') in KINDS else 'ad'
        c['mode'] = b.get('mode') if b.get('mode') in MODES else 'ldaps'
        c['verify'] = 0 if b.get('verify') in (0, False, '0') else 1
        c['ack_plain'] = 1 if b.get('ack_plain') else 0
        c['servers'] = ['%s%s' % (('[%s]' % h) if ':' in h else h, (':%d' % p) if p else '') for h, p in parse_servers(b.get('servers'))]
        c['base'] = str(b.get('base') or '').strip()[:500]; c['group_base'] = str(b.get('group_base') or '').strip()[:500]
        c['bind_dn'] = str(b.get('bind_dn') or '').strip()[:500]
        pw = b.get('bind_pw')
        if isinstance(pw, str) and pw: c['bind_pw'] = str(pw)[:256]
        elif c['bind_dn'] and not b.get('clear_pw') and old.get('bind_pw'):
            # 저장한 서비스 계정 암호는 저장할 때의 서버 · 연결 방식 · 계정으로만 보낸다(NSX · vCenter · SFTP · AI 키와 같은 규칙).
            # 서버(주소 · 포트) · 연결 보안 · 계정이 바뀌었거나 인증서 검사를 껐으면 다시 입력해야 한다. 저장하지 않는 시험(test · trylogin)도 같다
            if not same_dest(c, old): raise ValueError(REENTER)
            c['bind_pw'] = old['bind_pw']
        else: c['bind_pw'] = ''
        f = str(b.get('filter') or '').strip()[:500]
        if f and ('{u}' not in f or not (f.startswith('(') and f.endswith(')')) or f.count('(') != f.count(')')): raise ValueError('The user filter must be in parentheses and contain {u} where the username goes')
        c['filter'] = f
        c['nested'] = 0 if b.get('nested') in (0, False, '0') else 1
        G = []
        for g in (b.get('groups') or [])[:50]:
            dn, r = str((g or {}).get('dn') or '').strip()[:500], (g or {}).get('role')
            if not dn: continue
            if not dn_ok(dn): raise ValueError('Enter a group as a distinguished name, for example CN=Lynceus-Admins,OU=Groups,DC=example,DC=com (%s)' % dn[:80])
            if r not in ROLES: raise ValueError('Select a role for %s' % dn[:80])
            G.append({'dn': dn, 'role': r})
        c['groups'] = G
        for k in ('base', 'group_base', 'bind_dn'):
            if c[k] and not dn_ok(c[k]): raise ValueError('Check the distinguished name in %s' % {'base': 'Base DN', 'group_base': 'Group search base', 'bind_dn': 'Bind account'}[k])
        if c['enabled']:
            if not c['servers']: raise ValueError('Enter at least one directory server')
            if not c['base']: raise ValueError('Enter the Base DN')
            if not G: raise ValueError('Map at least one group to a role. A directory account without a mapped group cannot log in')
            if c['mode'] == 'plain' and not c['ack_plain']: raise ValueError('Plain LDAP sends the passwords unencrypted. Use LDAPS or StartTLS, or confirm the plain LDAP warning')
        return c

    def save(self, b):
        c = self.check(b); self.s.put('ldap', c); return c

    def enabled(self): c = self.conf(); return bool(c['enabled'] and c['servers'] and (HAVE or os.environ.get('NT_LDAP_MOCK')))

    # ── connections ──
    def _mock_server(self):
        p = os.environ.get('NT_LDAP_MOCK')
        if not p or not HAVE: return None
        with self.lock:
            if self._mock is None:
                d = json.load(open(p)); srv = ldap3.Server('mock', get_info=ldap3.OFFLINE_AD_2012_R2)
                c = ldap3.Connection(srv, user=d.get('admin_dn', 'cn=mockadmin'), password=d.get('admin_pw', 'mock'), client_strategy=ldap3.MOCK_SYNC)
                for e in d.get('entries', []): c.strategy.add_entry(e['dn'], e['attrs'])
                self._mock = srv
            return self._mock

    def _open(self, c, host, port, user=None, pw=None, steps=None):
        """Connection to one server, bound as user (or anonymous when user is empty). Each step goes to steps[] with ms"""
        st = steps if steps is not None else []
        def rec(step, ok, msg='', t0=None): st.append({'step': step, 'ok': ok, 'msg': msg, 'ms': int((time.time() - t0) * 1000) if t0 else 0})
        if host == 'mock' and os.environ.get('NT_LDAP_MOCK'):
            srv = self._mock_server(); t0 = time.time(); rec('connect', True, 'in-memory test directory', t0); rec('tls', True, 'not used (test directory)', t0)
            x = ldap3.Connection(srv, user=user or None, password=pw or None, client_strategy=ldap3.MOCK_SYNC, raise_exceptions=False, auto_escape=False)
            if user:
                if not x.bind(): rec('bind', False, 'invalid credentials', t0); raise Step('bind', 'The directory refused the account or password (invalid credentials)')
                rec('bind', True, user, t0)
            return x
        if not HAVE: raise Step('connect', 'The LDAP library (ldap3) is not installed on this appliance')
        port = port or MODES[c['mode']]; t0 = time.time()
        try: socket.create_connection((host, port), CONNECT_S).close()
        except OSError as e: rec('connect', False, '%s:%d %s' % (host, port, e.strerror or e), t0); raise Step('connect', 'Cannot connect to %s:%d (%s)' % (host, port, e.strerror or e))
        rec('connect', True, '%s:%d' % (host, port), t0)
        tls = None
        if c['mode'] in ('ldaps', 'starttls'):
            ca = self.ca_file(); kw = {'validate': ssl.CERT_REQUIRED if c['verify'] else ssl.CERT_NONE}
            if c['verify']:
                if isinstance(ca, str): kw['ca_certs_file'] = ca
                kw['valid_names'] = [host]
            tls = ldap3.Tls(**kw)
        srv = ldap3.Server(host, port=port, use_ssl=c['mode'] == 'ldaps', tls=tls, get_info=ldap3.NONE, connect_timeout=CONNECT_S)
        x = ldap3.Connection(srv, user=user or None, password=pw or None, auto_bind=ldap3.AUTO_BIND_NONE, receive_timeout=OP_S, read_only=True,
                             raise_exceptions=False, auto_referrals=False, auto_escape=False, check_names=False)
        t1 = time.time()
        try:
            x.open()
            if c['mode'] == 'starttls' and not x.start_tls(): raise LX.LDAPStartTLSError(x.result.get('description') or 'StartTLS refused')
        except Exception as e:
            m = str(e) or type(e).__name__
            if c['mode'] in ('ldaps', 'starttls'):
                why = 'certificate verify failed' if 'CERTIFICATE_VERIFY_FAILED' in m or 'certificate verify failed' in m else 'hostname mismatch' if 'hostname' in m.lower() or 'match' in m.lower() and 'name' in m.lower() else m[:160]
                rec('tls', False, why, t1); raise Step('tls', 'TLS failed with %s:%d (%s). Add the issuing CA in Administration › Certificates › Trusted CA Bundles, or check the server name' % (host, port, why))
            rec('connect', False, m[:160], t1); raise Step('connect', 'Cannot open LDAP to %s:%d (%s)' % (host, port, m[:160]))
        rec('tls', True, {'ldaps': 'LDAPS', 'starttls': 'StartTLS', 'plain': 'not used (plain LDAP)'}[c['mode']] + ('' if c['verify'] or c['mode'] == 'plain' else ', certificate not verified'), t1)
        if user:
            t2 = time.time()
            try: ok = x.bind()
            except Exception as e: rec('bind', False, str(e)[:160], t2); raise Step('bind', 'Bind failed: %s' % (str(e)[:160]))
            if not ok:
                d = x.result.get('description') or 'refused'; code = ad_code(x.result.get('message'))
                if code in AD_DATA: d = '%s (data %s)' % (AD_DATA[code][1], code)
                rec('bind', False, d, t2)
                try: x.unbind()
                except Exception: pass
                raise Step('bind', 'The directory refused the account or password (%s)' % d, code)
            rec('bind', True, user, t2)
        return x

    def service(self, c, steps=None):
        """Bound service connection: the first server that works (fail-over in the listed order). Unavailable when none works"""
        errs = []
        for h, p in parse_servers(c['servers']):
            s_ = []
            try:
                x = self._open(c, h, p, c['bind_dn'], c['bind_pw'], s_)
                if steps is not None: steps.append({'server': h + (':%d' % p if p else ''), 'steps': s_})
                return x, (h, p)
            except Step as e:
                errs.append('%s: %s' % (h, e)); steps is not None and steps.append({'server': h + (':%d' % p if p else ''), 'steps': s_})
        raise Unavailable('No directory server could be used. ' + ' · '.join(errs)[:600] if errs else 'No directory server is set')

    @staticmethod
    def _search(x, base, flt, scope='SUBTREE', attrs=None, limit=0):
        try: ok = x.search(base, flt, search_scope=getattr(ldap3, scope), attributes=attrs or [], size_limit=limit, time_limit=OP_S)
        except LX.LDAPException as e: raise Step('search', str(e)[:200])
        if not ok and (x.result or {}).get('result') not in (0, 4, 32): raise Step('search', (x.result or {}).get('description') or 'search failed')
        return list(x.response or []) if hasattr(x, 'response') else []

    def find_user(self, x, c, name):
        k = KINDS.get(c['kind'], KINDS['ad']); flt = (c['filter'] or k['filter']).replace('{u}', esc(name))
        R = [e for e in self._search(x, c['base'], flt, attrs=[k['name'], 'memberOf'], limit=2) if e.get('type', 'searchResEntry') == 'searchResEntry' and e.get('dn')]
        if not R: raise Deny('unknown')
        if len(R) > 1: raise Deny('ambiguous', 'More than one directory account matches this name. Ask an administrator to narrow the user filter')
        a = R[0].get('attributes') or {}; nm = a.get(k['name']); nm = (nm[0] if isinstance(nm, list) and nm else nm) or name
        mo = a.get('memberOf') or []; mo = [mo] if isinstance(mo, str) else list(mo)
        return R[0]['dn'], str(nm), [str(z) for z in mo]

    def _groups(self, x, c, dn, memberof, name):
        """Mapped group DNs this account belongs to"""
        want = {dnorm(g['dn']): g for g in c['groups']}; mine = {dnorm(z) for z in memberof}; hit = {k for k in want if k in mine}
        if not c['nested'] or len(hit) == len(want): return [want[k] for k in hit], 'direct'
        how = 'in-chain'
        try:
            if c['kind'] != 'ad': raise Step('groups', 'in-chain is Active Directory only')      # OpenLDAP은 모르는 규칙을 오류 없이 '해당 없음'으로 처리하므로 쓰지 않는다
            for k, g in want.items():
                if k in hit: continue
                if self._search(x, dn, '(memberOf:%s:=%s)' % (IN_CHAIN, esc(g['dn'])), 'BASE', limit=1): hit.add(k)
        except (Step, Exception):
            how = 'expanded'      # 서버가 in-chain 규칙을 모른다(OpenLDAP 등): 클라이언트에서 부모 그룹을 따라간다
            base = c['group_base'] or c['base']; seen = set(mine); todo = list(mine)
            for e in self._search(x, base, '(|(member=%s)(uniqueMember=%s)(memberUid=%s))' % (esc(dn), esc(dn), esc(name))):
                if e.get('dn') and dnorm(e['dn']) not in seen: seen.add(dnorm(e['dn'])); todo.append(dnorm(e['dn']))
            depth = 0
            while todo and depth < 8 and len(seen) < 500:
                nxt = []
                for gd in todo:
                    for e in self._search(x, base, '(|(member=%s)(uniqueMember=%s))' % (esc(gd), esc(gd))):
                        z = dnorm(e.get('dn') or '')
                        if z and z not in seen: seen.add(z); nxt.append(z)
                todo = nxt; depth += 1
            hit |= {k for k in want if k in seen}
        return [want[k] for k in hit], how

    @staticmethod
    def best(groups):
        return max((g['role'] for g in groups), key=lambda r: RANK[r]) if groups else None

    def auth(self, name, pw, c=None, steps=None):
        """Check a directory login. Returns {'name', 'dn', 'role', 'groups'}; Deny when refused; Unavailable when no server works"""
        c = c or self.conf()
        if not isinstance(pw, str) or not pw: raise Deny('password')      # 빈 암호 = 익명 바인드: 항상 거부
        if not name or len(name) > 256 or re.search(r'[\x00-\x1f\x7f]', name): raise Deny('unknown')
        x, (h, p) = self.service(c, steps)
        try:
            t0 = time.time()
            try: dn, nm, mo = self.find_user(x, c, name)
            except Step as e: raise Unavailable(str(e))
            except Deny as e:
                steps is not None and steps.append({'step': 'search', 'ok': False, 'msg': 'no unique account for this name', 'ms': int((time.time() - t0) * 1000)}); raise
            steps is not None and steps.append({'step': 'search', 'ok': True, 'msg': dn, 'ms': int((time.time() - t0) * 1000)})
            s_ = []
            try: u = self._open(c, h, p, dn, pw, s_)
            except Step as e:
                if e.step == 'bind':
                    why, det = AD_DATA.get(e.code, ('password', 'invalid credentials'))
                    steps is not None and steps.append({'step': 'user bind', 'ok': False, 'msg': det + (' (data %s)' % e.code if e.code else ''), 'ms': 0})
                    raise Deny(why, detail=det, account=nm[:64])
                raise Unavailable(str(e))
            try: u.unbind()
            except Exception: pass
            steps is not None and steps.append({'step': 'user bind', 'ok': True, 'msg': dn, 'ms': sum(z['ms'] for z in s_)})
            t1 = time.time()
            try: G, how = self._groups(x, c, dn, mo, nm)
            except Step as e: raise Unavailable(str(e))
            role = self.best(G)
            steps is not None and steps.append({'step': 'groups', 'ok': bool(role), 'msg': ('%s → %s (%s)' % (', '.join(g['dn'] for g in G), role, how)) if role else 'not in a mapped group', 'ms': int((time.time() - t1) * 1000)})
            if not role: raise Deny('group', 'Your directory account is not in a group that has a Lynceus role. Ask an administrator', account=nm[:64])
            return {'name': nm[:64], 'dn': dn, 'role': role, 'groups': [g['dn'] for g in G], 'server': h}
        finally:
            try: x.unbind()
            except Exception: pass

    def recheck(self, name, c=None):
        """Re-check a signed-in directory account with the service account (no user password). Returns the role it maps to now.
        Deny('unknown') when the account is gone, Deny('disabled') when Active Directory marks it disabled, Deny('group') when no mapped group is left; Unavailable when no server works"""
        c = c or self.conf()
        x, _ = self.service(c)
        try:
            try: dn, nm, mo = self.find_user(x, c, name)
            except Step as e: raise Unavailable(str(e))
            if c['kind'] == 'ad':
                try: R = self._search(x, dn, '(objectClass=*)', 'BASE', attrs=['userAccountControl'], limit=1)
                except Step as e: raise Unavailable(str(e))
                uac = ((R[0].get('attributes') or {}).get('userAccountControl') if R else None)
                uac = uac[0] if isinstance(uac, list) and uac else uac
                try: uac = int(uac or 0)
                except (TypeError, ValueError): uac = 0
                if uac & 2: raise Deny('disabled', account=nm[:64])      # ACCOUNTDISABLE
            try: G, _how = self._groups(x, c, dn, mo, nm)
            except Step as e: raise Unavailable(str(e))
            role = self.best(G)
            if not role: raise Deny('group', account=nm[:64])
            return role
        finally:
            try: x.unbind()
            except Exception: pass

    def test(self, c):
        """Connection test from the screen: every server in turn (connect · TLS · service bind · Base DN search · mapped groups)"""
        out = []
        for h, p in parse_servers(c['servers']):
            st = []; row = {'server': h + (':%d' % p if p else ''), 'steps': st, 'ok': False}
            try:
                x = self._open(c, h, p, c['bind_dn'], c['bind_pw'], st)
                try:
                    t0 = time.time()
                    try:
                        n = len(self._search(x, c['base'], '(objectClass=*)', 'BASE', limit=1))
                        st.append({'step': 'search', 'ok': bool(n), 'msg': c['base'] + ('' if n else ': not found'), 'ms': int((time.time() - t0) * 1000)})
                    except Step as e: st.append({'step': 'search', 'ok': False, 'msg': str(e), 'ms': int((time.time() - t0) * 1000)})
                    t1 = time.time(); miss = []
                    for g in c['groups']:
                        try:
                            if not self._search(x, g['dn'], '(objectClass=*)', 'BASE', limit=1): miss.append(g['dn'])
                        except Step: miss.append(g['dn'])
                    st.append({'step': 'groups', 'ok': not miss and bool(c['groups']), 'msg': ('not found: ' + '; '.join(miss)) if miss else ('%d mapped groups found' % len(c['groups'])) if c['groups'] else 'no group mapped', 'ms': int((time.time() - t1) * 1000)})
                finally:
                    try: x.unbind()
                    except Exception: pass
                row['ok'] = all(z['ok'] for z in st)
            except Step: pass
            out.append(row)
        return out
