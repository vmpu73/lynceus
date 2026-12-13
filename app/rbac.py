"""RBAC phase 2: roles made of features x levels, and permissions (who + role + where).

Every API handler that goes through need(role) belongs to one feature here. The level a route needs comes from the
role it already asked for: viewer -> read, operator -> execute, admin -> full. The built-in roles give one level on
every feature (Read-only = read, Operator = execute, Administrator = full), so a user with only a built-in role is
allowed exactly what the earlier viewer / operator / admin check allowed. check() lists handlers with no feature; the
server refuses to start while that list is not empty (a new API must be placed here first).

Effective level of a user for a feature in the selected world (NSX instance):
  1. permissions given to the user for this world, if any (highest of them)
  2. otherwise permissions given to the user's groups for this world, if any (highest of them)
  3. otherwise (and always for users, settings, system and AI, which are not per NSX instance) the user's own role (Users table) together with permissions on all worlds for the user and the groups
     (highest of them)
So a world permission can narrow access (No Access on one NSX instance) and a group permission on all worlds can widen it."""
import json, threading, time

LEVELS = ('none', 'read', 'execute', 'full')
RANK = {x: i for i, x in enumerate(LEVELS)}
OF_ROLE = {'viewer': 'read', 'operator': 'execute', 'admin': 'full'}
NEEDLV = {k: RANK[v] for k, v in OF_ROLE.items()}
ROLE_OF = {0: 'viewer', 1: 'viewer', 2: 'operator', 3: 'admin'}      # level index -> the earlier role name handlers compare with      # need(role) -> level index
FEATURES = [
    ('inventory', 'Inventory, topology, search, alerts and saved views'),
    ('health', 'Health Check and Diagnose'),
    ('trace', 'Path tracing, TEP test, Keepalive and analysis tools'),
    ('live', 'Live values, collections, sessions and logs'),
    ('capture', 'Packet capture and analysis'),
    ('devcmd', 'Device commands chosen by the user: Device Commands, Device API, Edge CLI and device logins'),
    ('terminal', 'Terminal'),
    ('results', 'Recorded results'),
    ('files', 'Files'),
    ('bundle', 'Support bundles'),
    ('export', 'Export requests'),
    ('integration', 'NSX and vCenter registration, accounts, host keys and certificates'),
    ('users', 'Users, groups, roles and permissions'),
    ('settings', 'Settings, notifications and webhooks'),
    ('system', 'Audit log, software update, appliance root password, data and feedback'),
    ('ai', 'AI Assistant and voice input'),
]
FKEYS = [k for k, _ in FEATURES]
BUILTIN = {
    'noaccess': ('No Access', 'No feature (use on one NSX instance to keep a user or group out of it)', 'none'),
    'readonly': ('Read-only', 'Read on every feature (same level as the Viewer user role)', 'read'),
    'operator': ('Operator', 'Execute on every feature (same level as the Operator user role)', 'execute'),
    'admin': ('Administrator', 'Full on every feature (same level as the Administrator user role)', 'full'),
}
USER_ROLE = {'viewer': 'readonly', 'operator': 'operator', 'admin': 'admin'}

# Handler module -> feature, then server handler name -> feature
MOD = {'voice': 'ai', 'ai': 'ai', 'gpu': 'ai', 'devapi': 'devcmd', 'query': 'inventory', 'envmap': 'inventory', 'update': 'system',
       'edgesr': 'inventory', 'ectopo': 'inventory', 'lstruct': 'inventory', 'tools2': 'trace', 'cover': 'inventory', 'esxperf': 'inventory', 'edgefo': 'trace'}
FN = {
    'about': 'system',
    'act_get': 'inventory',
    'act_post': 'inventory',
    'ai_hist_del': 'ai',
    'alerts_get': 'inventory',
    'alerts_post': 'inventory',
    'audit': 'system',
    'bun_del': 'bundle',
    'bun_get': 'bundle',
    'bun_list': 'bundle',
    'bun_post': 'bundle',
    'bundle': 'bundle',
    'calls': 'inventory',
    'cap_compare': 'capture',
    'cap_delete': 'capture',
    'cap_file': 'capture',
    'cap_get': 'capture',
    'cap_ka': 'capture',
    'cap_list': 'capture',
    'cap_packets': 'capture',
    'cap_start': 'capture',
    'cap_stop': 'capture',
    'cap_tcp': 'capture',
    'cap_zip': 'capture',
    'capneed': 'capture',
    'caps_get': 'inventory',
    'cert_devices': 'integration',
    'cert_get': 'integration',
    'cert_pem': 'integration',
    'cert_post': 'integration',
    'cert_state': 'integration',
    'cert_trust': 'integration',
    'changes': 'inventory',
    'changes_prog': 'inventory',
    'changes_stop': 'inventory',
    'clock_h': 'trace',
    'col_get': 'live',
    'col_list': 'live',
    'col_post': 'live',
    'conf_get': 'integration',
    'conf_put': 'integration',
    'conn': 'inventory',
    'data_get': 'system',
    'data_post': 'system',
    'dcmd': 'devcmd',
    'dcmd_args': 'devcmd',
    'dcmd_cat': 'devcmd',
    'devcred': 'devcmd',
    'devlogin': 'devcmd',
    'diagnose': 'health',
    'drops_h': 'trace',
    'edgecli': 'devcmd',
    'edgecores': 'inventory',
    'edgeload': 'inventory',
    'examples': 'inventory',
    'exp_conf': 'export',
    'exp_get': 'export',
    'exp_live': 'export',
    'exp_man': 'export',
    'exp_post': 'export',
    'fb_conf': 'settings',
    'fb_pkg': 'system',
    'fb_post': 'system',
    'fb_where': 'system',
    'files_del': 'files',
    'files_get': 'files',
    'files_list': 'files',
    'files_up': 'files',
    'find': 'inventory',
    'focus_get': 'inventory',
    'focus_put': 'inventory',
    'fsguard_get': 'inventory',
    'groups_api': 'users',
    'health': 'health',
    'health_cancel': 'health',
    'health_prog': 'health',
    'hooks_post': 'settings',
    'hostkeys': 'integration',
    'iplist': 'inventory',
    'ka_points': 'trace',
    'last': 'inventory',
    'ldap_api': 'users',
    'live': 'live',
    'livecust': 'live',
    'loadhost': 'inventory',
    'logical': 'inventory',
    'logs': 'live',
    'logs_catalog': 'live',
    'logs_load': 'live',
    'met_export': 'inventory',
    'met_get': 'inventory',
    'met_objs': 'inventory',
    'notify_get': 'settings',
    'notify_post': 'settings',
    'nsx_put': 'integration',
    'numarate': 'inventory',
    'pins': 'integration',
    'pk': 'capture',
    'pk_up': 'capture',
    'policy': 'inventory',
    'policy_post': 'users',
    'probe': 'system',
    'rbac_api': 'users',
    'rec_at': 'results',
    'rec_csv': 'results',
    'rec_get': 'results',
    'rec_list': 'results',
    'rec_on': 'results',
    'rec_post': 'results',
    'rec_space': 'results',
    'rec_zip': 'results',
    'related_h': 'trace',
    'roles_get': 'users',
    'rootpw_get': 'system',
    'rootpw_post': 'system',
    'sessions': 'live',
    'set_get': 'settings',
    'sec_get': 'settings',
    'sec_check': 'settings',
    'sec_audit_ack': 'settings',
    'sec_integ_ack': 'settings',
    'set_put': 'settings',
    'st_diff': 'inventory',
    'st_get': 'inventory',
    'st_list': 'inventory',
    'st_new': 'inventory',
    'st_prog': 'inventory',
    'sync_get': 'inventory',
    'sync_post': 'integration',
    'tail': 'live',
    'tep': 'trace',
    'term': 'terminal',
    'term_log': 'terminal',
    'term_log_del': 'terminal',
    'term_logs': 'terminal',
    'timeline_h': 'trace',
    'tls': 'integration',
    'trace': 'trace',
    'tree': 'inventory',
    'state_read': 'inventory',
    'unlock': 'devcmd',
    'user_detail': 'users',
    'users': 'users',
    'validate': 'integration',
    'vc_put': 'integration',
    'vcworld_post': 'integration',
    'view': 'inventory',
    'view_csv': 'inventory',
    'views': 'inventory',
    'watch_post': 'inventory',
    'world_of': 'inventory',
    'world_post': 'inventory',
    'worldmeta_post': 'integration',
    'worlds_get': 'inventory',
    'xlsx_post': 'inventory',
}
GLOBAL = {'users', 'settings', 'system', 'ai'}      # appliance-wide features: a world permission does not change them (no lock-out by one NSX instance)
OPEN = {'me', 'ping', 'mfa'}      # any logged-in user, whatever the permissions (who am I · session check)


def feature(f):
    """Feature of a handler function, None when not placed"""
    m, n = getattr(f, '__module__', ''), getattr(f, '__name__', '')
    if m in ('server', '__main__'): return FN.get(n)
    return MOD.get(m)


def check(handlers):
    """Handlers (functions) that have no feature: the server does not start while this is not empty"""
    return sorted('%s.%s' % (f.__module__, f.__name__) for f in handlers if f.__name__ not in OPEN and not feature(f))


class Rbac:
    def __init__(self, store):
        self.s = store; self._lk = threading.Lock(); self._c = None
        store.q('create table if not exists rrole(id text primary key, name text unique, descr text, privs text, t real)')
        store.q('create table if not exists rperm(id integer primary key autoincrement, kind text, who text, role text, world text, t real, by text)')

    # ── cache (permissions are read on every API call)
    def _load(self):
        c = self._c
        if c is None:
            with self._lk:
                roles = {r['id']: dict(r, privs=json.loads(r['privs'] or '{}')) for r in self.s.q('select * from rrole')}
                perms = list(self.s.q('select * from rperm order by id'))
                self._c = c = (roles, perms)
        return c

    def _drop(self): self._c = None

    def roles(self):
        roles, perms = self._load(); used = {}
        for p in perms: used[p['role']] = used.get(p['role'], 0) + 1
        out = [{'id': k, 'name': n, 'descr': d, 'builtin': True, 'privs': {f: lv for f in FKEYS}, 'used': used.get(k, 0)} for k, (n, d, lv) in BUILTIN.items()]
        return out + [{'id': r['id'], 'name': r['name'], 'descr': r['descr'] or '', 'builtin': False, 'privs': {f: r['privs'].get(f, 'none') for f in FKEYS}, 'used': used.get(r['id'], 0)} for r in sorted(roles.values(), key=lambda x: x['name'].lower())]

    def privs(self, rid):
        if rid in BUILTIN: return {f: BUILTIN[rid][2] for f in FKEYS}
        r = self._load()[0].get(rid); return {f: (r['privs'].get(f, 'none') if r else 'none') for f in FKEYS}

    def save_role(self, rid, name, descr, privs):
        name = str(name or '').strip()[:60]; descr = str(descr or '').strip()[:200]
        if not name: raise ValueError('Enter a role name')
        if rid in BUILTIN: raise ValueError('Built-in roles cannot be changed. Create a new role instead')
        if any(name.lower() == b[0].lower() for b in BUILTIN.values()): raise ValueError('This name is used by a built-in role')
        pv = {}
        for f in FKEYS:
            v = str((privs or {}).get(f) or 'none')
            if v not in RANK: raise ValueError('Level must be None, Read, Execute or Full')
            pv[f] = v
        roles = self._load()[0]
        if any(r['name'].lower() == name.lower() and r['id'] != rid for r in roles.values()): raise ValueError('A role with this name already exists')
        if rid and rid in roles: self.s.q('update rrole set name=?, descr=?, privs=? where id=?', name, descr, json.dumps(pv), rid)
        else:
            import secrets; rid = 'r' + secrets.token_hex(4)
            self.s.q('insert into rrole(id, name, descr, privs, t) values(?,?,?,?,?)', rid, name, descr, json.dumps(pv), time.time())
        self._drop(); return rid

    def del_role(self, rid):
        if rid in BUILTIN: raise ValueError('Built-in roles cannot be deleted')
        if any(p['role'] == rid for p in self._load()[1]): raise ValueError('This role is used by a permission. Remove the permission first')
        self.s.q('delete from rrole where id=?', rid); self._drop()

    def perms(self): return [dict(p) for p in self._load()[1]]

    def add_perm(self, kind, who, rid, wld, by, users, groups, worlds, groups_of=None):
        """users: 이름 집합 또는 {이름: 사용자}(사용자를 주면 관리자 조합을 확인한다)"""
        if kind not in ('user', 'group'): raise ValueError('Choose a user or a group')
        if kind == 'user' and who not in users: raise ValueError('User not found')
        if kind == 'group' and who not in groups: raise ValueError('Group not found')
        if rid not in BUILTIN and rid not in self._load()[0]: raise ValueError('Role not found')
        wld = str(wld or '*')
        if wld != '*' and wld not in worlds: raise ValueError('NSX instance not found')
        if wld != '*' and kind == 'user' and (users.get(who) if isinstance(users, dict) else None) and self.manager(users[who], groups_of(who) if groups_of else ()):
            raise ValueError('This user can manage permissions (Administrator, or Full on Users), so a permission on one NSX instance would not restrict them. Give a role without Full on Users first')
        if any(p['kind'] == kind and p['who'] == who and p['world'] == wld for p in self._load()[1]): raise ValueError('This user or group already has a permission there. Remove it first')
        self.s.q('insert into rperm(kind, who, role, world, t, by) values(?,?,?,?,?,?)', kind, who, rid, wld, time.time(), by); self._drop()

    def del_perm(self, pid): self.s.q('delete from rperm where id=?', int(pid)); self._drop()

    def rename(self, kind, old, new):
        self.s.q('update rperm set who=? where kind=? and who=?', new, kind, old); self._drop()

    def forget(self, kind, who):
        self.s.q('delete from rperm where kind=? and who=?', kind, who); self._drop()

    # ── decision
    def level(self, u, feat, wld, groups):
        """Effective level (index in LEVELS) of user u for feature feat in world wld"""
        roles, perms = self._load()
        base = RANK[OF_ROLE.get(u.get('role'), 'read')]
        if not perms: return base      # no permission at all: the earlier role check, unchanged
        name = u.get('name'); gs = set((groups() if callable(groups) else groups) or ())
        mine = [p for p in perms if p['kind'] == 'user' and p['who'] == name]
        grp = [p for p in perms if p['kind'] == 'group' and p['who'] in gs]
        lv = lambda L: max(RANK[self.privs(p['role']).get(feat, 'none')] for p in L)
        if wld and feat not in GLOBAL and not self.manager(u, gs):      # 권한을 바꿀 수 있는 사람(Users Full)은 NSX 인스턴스별 제한을 받지 않는다(vCenter 상위 Administrator와 같은 방식)
            x = [p for p in mine if p['world'] == wld]
            if x: return lv(x)
            x = [p for p in grp if p['world'] == wld]
            if x: return lv(x)
        x = [p for p in mine if p['world'] == '*'] or [p for p in grp if p['world'] == '*']   # 같은 범위에서는 사용자 권한이 그룹 권한보다 우선(vSphere Multiple Permission Settings)
        return max(base, lv(x)) if x else base

    def manager(self, u, gs=None):
        """권한을 관리할 수 있는 사용자인가: Users 기능 Full(기본 역할 Administrator 또는 모든 인스턴스 권한)"""
        if u.get('role') == 'admin': return True
        roles, perms = self._load(); name = u.get('name'); gs = set(gs or ())
        return any(p['world'] == '*' and (p['kind'] == 'user' and p['who'] == name or p['kind'] == 'group' and p['who'] in gs) and self.privs(p['role']).get('users') == 'full' for p in perms)

    def levels(self, u, wld, groups):
        return {f: LEVELS[self.level(u, f, wld, groups)] for f in FKEYS}
