"""등록 계정 권한 검사(장비 암호 보관 위험 줄이기). NSX · vCenter 계정이 장비를 바꿀 수 있는 권한이면 등록을 막고,
관리자가 화면에서 명시적으로 허용할 때만 감사 기록과 함께 등록한다. 확인하지 못하면(오래된 장비 · 권한 조회 거부) 막지 않고 '확인 못 함'으로 남긴다.
- NSX: GET /api/v1/aaa/user-info 의 roles_for_paths. 읽기 전용 역할(auditor, *_auditor, *_op)만 있으면 통과.
- vCenter: AuthorizationManager.RetrieveAllPermissions 로 권한이 걸린 모든 개체(Datacenter · Cluster · 폴더 등)를 모아 rootFolder 와 함께
  HasUserPrivilegeOnEntities(개체들, 로그인한 사용자, 변경 권한 목록)로 묻는다. 그룹으로 받은 권한도 vCenter 가 계산한다. 어느 개체에서든 하나라도 허용되면 변경 가능 계정(QA 결함 27: 루트 비전파 하위 개체 Admin)."""
import time
from xml.sax.saxutils import escape

RO_NSX = {'auditor', 'lb_auditor', 'network_op', 'security_op'}      # NSX 기본 제공 읽기 전용 역할 이름과 정확히 같을 때만(사용자 정의 역할은 이름이 비슷해도 변경 권한으로 본다, QA 결함 27 참고)
ENT_CHUNK = 500      # 한 번에 묻는 개체 수(나눠서 여러 번 묻는다, QA 결함 28)
ENT_MAX = 20000      # 전체 개체 상한: 넘으면 판정하지 않고 '확인 못 함'(None)
VC_WRITE = ('VirtualMachine.Inventory.Delete', 'VirtualMachine.Interact.PowerOff', 'Host.Config.Settings', 'Datastore.Delete', 'Network.Delete', 'Authorization.ModifyPermissions')
MSG = 'This account can change the device. Register a read-only account (NSX Auditor or vCenter Read-only), or allow this privileged account.'


def nsx_ro(role): return role in RO_NSX


def nsx_check(get):
    """{'priv': True|False|None, 'roles': [...]} — get(path) 는 NSX GET(JSON)"""
    try: j = get('/api/v1/aaa/user-info') or {}
    except Exception: return {'priv': None, 'roles': []}
    roles = sorted({str(x.get('role')) for p in j.get('roles_for_paths') or [] for x in p.get('roles') or [] if x.get('role')})
    if not roles: return {'priv': None, 'roles': []}
    return {'priv': any(not nsx_ro(r) for r in roles), 'roles': roles}


def vc_check(vc):
    """{'priv': True|False|None, 'roles': [허용된 변경 권한]} — vc 는 로그인한 vsphere.VC"""
    try:
        am, rf, u = (vc.sc or {}).get('authorizationManager'), (vc.sc or {}).get('rootFolder'), getattr(vc, 'uname', '')
        if not (am and rf and u): return {'priv': None, 'roles': []}
        ents = [rf]; perm_ok = False
        try:
            px = vc._post('<RetrieveAllPermissions xmlns="urn:vim25"><_this type="%s">%s</_this></RetrieveAllPermissions>' % (am[0], escape(am[1])))
            for e in px.iter('entity'):
                t = (e.get('type') or e.get('{http://www.w3.org/2001/XMLSchema-instance}type') or '', e.text or '')
                if t[0] and t[1] and t not in ents: ents.append(t)
            perm_ok = True
        except Exception: pass      # 권한 목록을 못 읽으면 루트만 묻고, 루트에서 허용이 없으면 '확인 못 함'(하위 개체 권한을 모르므로 읽기 전용이라 하지 않는다)
        if len(ents) > ENT_MAX: return {'priv': None, 'roles': [], 'why': 'too many objects with permissions (%d)' % len(ents)}
        tail = '<userName>%s</userName>%s' % (escape(u), ''.join('<privId>%s</privId>' % p for p in VC_WRITE)); seen = 0
        for o in range(0, len(ents), ENT_CHUNK):
            inner = ''.join('<entities type="%s">%s</entities>' % (t, escape(i)) for t, i in ents[o:o + ENT_CHUNK]) + tail
            x = vc._post('<HasUserPrivilegeOnEntities xmlns="urn:vim25"><_this type="%s">%s</_this>%s</HasUserPrivilegeOnEntities>' % (am[0], escape(am[1]), inner))
            got = sorted({p.findtext('privId') for p in x.iter('privAvailability') if (p.findtext('isGranted') or '').lower() == 'true'})
            seen += len(list(x.iter('privAvailability')))
            if got: return {'priv': True, 'roles': got}      # 하나라도 허용되면 바로 멈춘다
        if not seen or not perm_ok: return {'priv': None, 'roles': []}
        return {'priv': False, 'roles': []}
    except Exception: return {'priv': None, 'roles': []}


def decide(res, allow, who):
    """막아야 하면 ValueError(MSG). 저장할 기록을 돌려준다"""
    if res.get('priv') and not allow: raise ValueError(MSG)
    return {'priv': res.get('priv'), 'roles': res.get('roles') or [], 'allowed_by': who if res.get('priv') else '', 't': time.time()}
