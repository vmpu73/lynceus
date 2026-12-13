"""프로그램 파일 무결성 검사(국정원 보안기능확인서 자체보호 · 무결성 검사, OWASP ASVS V10).
설치 · 업그레이드 때 root 가 기준 목록(INTEGRITY.json: 파일마다 SHA-256)을 만들고, 서비스는 시작할 때 · 하루 한 번 · 관리자 요청 때 다시 계산해 대조한다.
프로그램 폴더와 기준 목록은 root 소유 · 서비스 계정 쓰기 불가라 서비스 권한을 얻은 공격자는 둘 다 바꿀 수 없다.
사용: python3 integrity.py build <설치 폴더>   ·   python3 integrity.py check <설치 폴더>"""
import hashlib, json, os, sys, time

PARTS = ('app', 'static', 'VERSION', 'requirements.txt')
SKIP_DIRS = {'__pycache__'}
NAME = 'INTEGRITY.json'


def files(base):
    for p in PARTS:
        q = os.path.join(base, p)
        if os.path.isfile(q): yield p
        elif os.path.isdir(q):
            for d, ds, fs in os.walk(q):
                ds[:] = sorted(x for x in ds if x not in SKIP_DIRS)
                for f in sorted(fs):
                    if f.endswith('.pyc'): continue
                    yield os.path.relpath(os.path.join(d, f), base)


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def build(base):
    m = {r: sha(os.path.join(base, r)) for r in files(base)}
    doc = {'t': time.time(), 'files': m}
    with open(os.path.join(base, NAME), 'w') as f: json.dump(doc, f, indent=0, sort_keys=True)
    return len(m)


LAST = {'t': 0, 'ok': None, 'checked': 0, 'changed': [], 'missing': [], 'added': [], 'note': '', 'appliance': False}


def appliance():
    """어플라이언스로 설치된 서비스인지(서비스 파일이 NT_APPLIANCE=1 을 준다). 개발 실행에서는 기준 목록이 없어도 실패로 세지 않는다"""
    return os.environ.get('NT_APPLIANCE') == '1'


def digest(base):
    """기준 목록 파일 자체의 SHA-256(없으면 None): 서비스가 마지막으로 본 값과 비교해 기준 목록이 다시 만들어진 것을 알린다"""
    p = os.path.join(base, NAME)
    return sha(p) if os.path.exists(p) else None


def check(base, appl=None, owner=0):
    """결과 dict. 기준 목록이 없으면 개발 실행은 ok=None, 어플라이언스는 ok=False.
    어플라이언스에서는 기준 목록이 owner(root) 소유이고 다른 계정이 쓸 수 없어야 한다(서비스 계정이 기준 목록을 바꿔 변경을 감추지 못하게)"""
    appl = appliance() if appl is None else appl
    p = os.path.join(base, NAME)
    if not os.path.exists(p):
        if appl: LAST.update(t=time.time(), ok=False, checked=0, changed=[], missing=[NAME], added=[], note='Integrity baseline missing', appliance=True)
        else: LAST.update(t=time.time(), ok=None, checked=0, changed=[], missing=[], added=[], note='No integrity baseline (development run)', appliance=False)
        return dict(LAST)
    if appl:
        st = os.stat(p)
        if st.st_uid != owner or st.st_mode & 0o022:
            LAST.update(t=time.time(), ok=False, checked=0, changed=[NAME], missing=[], added=[], note='Integrity baseline is not protected (owner or write permission)', appliance=True)
            return dict(LAST)
    try: ref = (json.load(open(p)) or {}).get('files') or {}
    except ValueError: ref = None
    if not ref:
        LAST.update(t=time.time(), ok=False, checked=0, changed=[NAME], missing=[], added=[], note='Integrity baseline unreadable or empty', appliance=appl)
        return dict(LAST)
    now = set(files(base)); ch, mi = [], []
    for r, h in ref.items():
        if r not in now: mi.append(r); continue
        try:
            if sha(os.path.join(base, r)) != h: ch.append(r)
        except OSError: mi.append(r)
    ad = sorted(now - set(ref))
    LAST.update(t=time.time(), ok=not (ch or mi or ad), checked=len(ref), changed=ch[:50], missing=mi[:50], added=ad[:50], note='', appliance=appl)
    return dict(LAST)


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] not in ('build', 'check'): print(__doc__); raise SystemExit(2)
    if sys.argv[1] == 'build': print('baseline: %d files' % build(sys.argv[2]))
    else:
        r = check(sys.argv[2]); print(json.dumps(r, indent=1)); raise SystemExit(0 if r['ok'] is True or (r['ok'] is None and not appliance()) else 1)
