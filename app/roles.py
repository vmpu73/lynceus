"""Roles and what each role can do (Administration › Users › Roles, the permission table).

One place for the screen and the server: CAPS names each feature and the API routes that carry it. The role shown in the
table is not typed here: matrix() reads it from the routes themselves (the need(role) check of each handler), so the table
always says what the server enforces. A feature whose routes ask for different roles takes the highest one; a route that
does not exist is reported (tests/qa/test_users_v2.py fails on it).

Some checks live inside a handler rather than in need(): those are listed in EXTRA with the role the code compares with."""

ROLES = ('viewer', 'operator', 'admin')
RANK = {'viewer': 1, 'operator': 2, 'admin': 3}

# (key, feature, routes "METHOD /path")
CAPS = [
    ('view', 'See the inventory, Health Check results, live values, alerts and saved results', ['GET /api/tree', 'GET /api/health', 'GET /api/live/{id}', 'GET /api/rec', 'GET /api/alerts', 'GET /api/cap']),
    ('ai', 'Ask the AI Assistant', ['POST /api/ai/ask']),
    ('capture', 'Start and stop packet captures, download packets', ['POST /api/cap', 'POST /api/cap/{cid}/stop', 'GET /api/cap/{cid}/{n}.pcap']),
    ('collect', 'Run timed collections, recordings and saved states', ['POST /api/collect', 'POST /api/rec', 'POST /api/state']),
    ('tests', 'Run the TEP MTU test and Traceflow', ['POST /api/tep', 'POST /api/trace']),
    ('devlogin', 'Log in to devices (Edge admin, Edge and ESX root) from the screen', ['POST /api/unlock']),
    ('dcmd', 'Run device commands, Edge CLI and live logs', ['POST /api/dcmd', 'POST /api/edgecli', 'GET /api/tail/{id}']),
    ('sync', 'Sync the inventory and stop running tasks', ['POST /api/sync', 'POST /api/activity']),
    ('alerts', 'Add and change alert rules', ['POST /api/alerts']),
    ('export', 'Request exports and collect support bundles', ['POST /api/export', 'POST /api/bundles']),
    ('src', 'Register NSX Manager and vCenter', ['POST /api/conf', 'POST /api/vcenter']),
    ('users', 'Manage users, roles, sessions, the security policy and external authentication', ['GET /api/users', 'POST /api/users', 'POST /api/users/policy', 'GET /api/ldap', 'POST /api/ldap']),
    ('audit', 'Read the audit log', ['GET /api/audit']),
    ('settings', 'Change settings, storage and retention', ['POST /api/settings', 'POST /api/data']),
    ('cert', 'Replace the web certificate and trusted CA certificates', ['POST /api/certs/{a}']),
    ('devall', 'Use one device password for all devices, forget device logins', ['GET /api/devlogin', 'POST /api/devlogin']),
    ('term', 'Open the web SSH terminal', ['GET /api/term/{id}']),
    ('update', 'Apply software updates and set the appliance root password', ['POST /api/update/apply', 'POST /api/rootpw']),
]
# 핸들러 안에서 역할을 비교하는 곳(need() 밖): 기능 키 → 코드가 요구하는 역할
EXTRA = {'devall': ('admin', "app/server.py unlock: 'all' needs admin")}


def route_roles(app):
    """'METHOD /path' → role, read from the need(role) wrapper of each handler. Routes without need() → 'public'"""
    out = {}
    for rt in app.router.routes():
        res = rt.resource
        if res is None: continue
        h = getattr(rt.handler, 'handler', rt.handler); cl = getattr(h, '__closure__', None) or ()
        r = next((c.cell_contents for c in cl if isinstance(getattr(c, 'cell_contents', None), str) and c.cell_contents in RANK), 'public')
        out['%s %s' % (rt.method, res.canonical)] = r
    return out


def matrix(app, counts=None):
    """[{key, feature, role, routes, missing}] plus per role the number of users (counts)"""
    R = route_roles(app); rows = []
    for k, f, routes in CAPS:
        got = [R.get(p) for p in routes]; miss = [p for p, g in zip(routes, got) if g is None]
        rs = [g for g in got if g in RANK]
        if k in EXTRA: rs.append(EXTRA[k][0])
        role = max(rs, key=RANK.get) if rs else 'admin'
        rows.append({'key': k, 'feature': f, 'role': role, 'routes': routes, 'missing': miss, 'allow': {x: RANK[x] >= RANK[role] for x in ROLES}})
    return {'roles': list(ROLES), 'caps': rows, 'counts': counts or {}}
