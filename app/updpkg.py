"""Lynceus signed update package (.lup): read, verify, pre-check and extract.

Used by the web app (app/update.py, as user nts) and by the privileged applier (deploy/lynceus-updater, as root), which
verifies its own root-owned copy again and never trusts the result the web app computed.

Format (an uncompressed tar with exactly three members, in this order):
  manifest.json   JSON, UTF-8. product, version, kind (patch|upgrade), min_from, max_from, requires_reboot, schema_from/to,
                  python, requirements, wheels, runtimes, payload {name, size, sha256}, notes {en, ko}, key_id and
                  files {path: {sha256, size, mode} | {link: target}} for every file of the payload
  manifest.sig    base64 Ed25519 signature over the exact bytes of manifest.json
  payload.tgz     gzip tar of the release tree <top>/ (app, static, deploy, VERSION, requirements.txt, deploy/wheels/*.whl ...)
Verification: signature with a key from app/update_pubkey.py -> product/format -> payload size and SHA-256 -> every member of
the payload: allowed type (file, folder, relative symlink inside the tree), listed in the manifest, SHA-256 equal; no file missing."""
import base64, gzip, hashlib, json, os, re, stat, tarfile, zlib      # gzip/zlib imported now: the root applier must not import lazily after the venv is swapped
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import verscheme      # version numbers and upgrade-path rules (Major.Minor.Maintenance.Patch)

FORMAT = 1
PRODUCT = 'lynceus'
MAX_MANIFEST = 16 << 20
MAX_PACKAGE = 4 << 30
MINFREE = 1 << 30      # the app refuses new work below 1 GB free; an update must leave at least that


class Refused(Exception):
    """A package or a pre-check was refused. code is stable (tests, audit), str() is the message for the operator"""
    def __init__(self, code, msg):
        super().__init__(msg); self.code = code


def vtuple(v):
    """Four-part version tuple (app/verscheme.py: three-part numbers are padded with zeros)"""
    try: return verscheme.parse(v)
    except ValueError as e: raise Refused('bad_version', str(e))


def pubkeys():
    import update_pubkey
    return dict(update_pubkey.PUBKEYS)


def read_outer(f):
    """f: open binary file. Returns (manifest bytes, signature bytes, TarInfo of payload, TarFile). Only the three members are accepted"""
    try: t = tarfile.open(fileobj=f, mode='r:')
    except (tarfile.TarError, OSError, EOFError) as e: raise Refused('not_package', 'This is not a Lynceus update package (.lup): %s' % e)
    try: mem = t.getmembers()
    except (tarfile.TarError, OSError, EOFError) as e: raise Refused('not_package', 'The package is damaged or incomplete: %s' % e)
    names = [m.name for m in mem]
    if names != ['manifest.json', 'manifest.sig', 'payload.tgz'] or not all(m.isfile() for m in mem):
        raise Refused('not_package', 'This is not a Lynceus update package (.lup): expected manifest.json, manifest.sig and payload.tgz, found %s' % ', '.join(names[:6]))
    if mem[0].size > MAX_MANIFEST or mem[1].size > 4096: raise Refused('not_package', 'The package manifest is too large')
    return t.extractfile(mem[0]).read(), t.extractfile(mem[1]).read(), mem[2], t


def check_signature(mb, sig, keys=None):
    keys = pubkeys() if keys is None else keys
    try: man = json.loads(mb.decode('utf-8'))
    except (UnicodeDecodeError, ValueError): raise Refused('bad_manifest', 'The package manifest is not valid JSON')
    if not isinstance(man, dict): raise Refused('bad_manifest', 'The package manifest is not valid')
    kid = man.get('key_id')
    try: raw = base64.b64decode(sig.strip(), validate=True)
    except (ValueError, TypeError): raw = b''
    cand = [keys[kid]] if kid in keys else list(keys.values())
    ok = False
    for k in cand:
        try: Ed25519PublicKey.from_public_bytes(base64.b64decode(k)).verify(raw, mb); ok = True; break
        except (InvalidSignature, ValueError): pass
    if not ok: raise Refused('bad_signature', 'The package signature is not valid: it was not signed by the Lynceus release key, or the package was changed after signing. Use only packages from Broadcom')
    if man.get('product') != PRODUCT: raise Refused('wrong_product', 'This package is for "%s", not for Lynceus' % str(man.get('product'))[:60])
    if man.get('format') != FORMAT: raise Refused('bad_format', 'This package uses format %s; this version of Lynceus reads format %d. Apply an intermediate version first' % (man.get('format'), FORMAT))
    vtuple(man.get('version')); vtuple(man.get('min_from') or '0.0')
    if man.get('max_from'): vtuple(man['max_from'])
    if man.get('kind') not in ('patch', 'upgrade', 'driver'): raise Refused('bad_manifest', 'Unknown package type %r' % man.get('kind'))
    if man.get('kind') == 'driver':      # GPU driver pack (app/gpu.py): NVIDIA .deb files for one kernel, installed by deploy/nvidia-driver-install.sh
        d = man.get('driver')
        if not isinstance(d, dict) or not re.fullmatch(r'[0-9][0-9A-Za-z.+~_-]{2,80}', str(d.get('kernel', ''))) or not re.fullmatch(r'[0-9][0-9A-Za-z.+~_-]{0,80}', str(d.get('version', ''))):
            raise Refused('bad_manifest', 'The GPU driver pack manifest has no valid kernel or driver version')
    if not isinstance(man.get('files'), dict) or not isinstance(man.get('payload'), dict): raise Refused('bad_manifest', 'The package manifest has no file list')
    return man


def _safe_rel(name, top):
    if not name.startswith(top + '/') and name != top: return None
    r = name[len(top) + 1:] if name != top else ''
    if r.startswith('/') or '\\' in r or any(p in ('..',) for p in r.split('/')): return None
    return r


def walk_payload(fobj, man, sink=None):
    """Read the payload stream, check each member against the manifest. sink(rel, member, data_iter or None) can write it out.
    Returns the number of files checked"""
    top = man.get('top') or ''
    files = man['files']; seen = set()
    try: t = tarfile.open(fileobj=fobj, mode='r|gz')
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e: raise Refused('bad_payload', 'The package payload is damaged: %s' % e)
    try:
        for m in t:
            r = _safe_rel(m.name, top)
            if r is None: raise Refused('bad_payload', 'The package contains a path outside its folder: %s' % m.name[:200])
            if r == '' or m.isdir():
                if sink: sink(r, m, None)
                continue
            e = files.get(r)
            if e is None: raise Refused('extra_file', 'The package contains a file that is not in the signed manifest: %s' % r[:200])
            if m.issym():
                if e.get('link') != m.linkname or os.path.isabs(m.linkname) or os.path.normpath(os.path.join(os.path.dirname(r), m.linkname)).startswith('..'):
                    raise Refused('bad_checksum', 'Link %s does not match the signed manifest' % r[:200])
                if sink: sink(r, m, None)
            elif m.isfile():
                if 'sha256' not in e: raise Refused('bad_checksum', 'File %s does not match the signed manifest' % r[:200])
                h = hashlib.sha256(); src = t.extractfile(m); n = 0
                def it():
                    nonlocal n
                    for b in iter(lambda: src.read(1 << 20), b''): h.update(b); n += len(b); yield b
                if sink: sink(r, m, it())
                else:
                    for _ in it(): pass
                if h.hexdigest() != e['sha256'] or n != e.get('size', n):
                    raise Refused('bad_checksum', 'File %s does not match its checksum in the signed manifest: the package was changed after signing' % r[:200])
            else: raise Refused('bad_payload', 'The package contains a special file (device, FIFO or hard link): %s' % r[:200])
            seen.add(r)
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e: raise Refused('bad_payload', 'The package payload is damaged: %s' % e)
    miss = sorted(set(files) - seen)
    if miss: raise Refused('missing_file', 'The package is incomplete: %d file(s) of the signed manifest are missing, for example %s' % (len(miss), miss[0][:200]))
    return len(seen)


class _Hash:
    """Wraps the payload member: hashes and counts what tarfile reads"""
    def __init__(self, f): self.f, self.h, self.n = f, hashlib.sha256(), 0
    def read(self, k=-1):
        b = self.f.read(k); self.h.update(b); self.n += len(b); return b


def verify_file(path, keys=None, deep=True, extract_to=None):
    """Full verification of a .lup on disk. Returns the manifest. With extract_to, writes the verified tree there
    (files are written while hashed; a mismatch raises and the caller deletes the folder)"""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode): raise Refused('not_package', 'The package is not a regular file')
    if st.st_size > MAX_PACKAGE: raise Refused('too_large', 'The package is larger than %d GB' % (MAX_PACKAGE >> 30))
    with open(path, 'rb') as f:
        mb, sig, pm, t = read_outer(f)
        man = check_signature(mb, sig, keys)
        if pm.size != man['payload'].get('size'): raise Refused('bad_checksum', 'The package payload size does not match the signed manifest: the package was changed after signing')
        if deep or extract_to:
            hw = _Hash(t.extractfile(pm))
            walk_payload(hw, man, _writer(os.path.join(extract_to, man.get('top') or '')) if extract_to else None)
            while hw.read(1 << 20): pass      # rest of the gzip stream (tar padding) must be hashed too
            if hw.h.hexdigest() != man['payload'].get('sha256'): raise Refused('bad_checksum', 'The package payload does not match its checksum in the signed manifest: the package was changed after signing')
    return man


def _writer(dest):
    dest = os.path.abspath(dest); os.makedirs(dest, mode=0o755, exist_ok=True); rd = os.path.realpath(dest)
    def inside(x): x = os.path.realpath(x); return x == rd or x.startswith(rd + os.sep)
    def sink(r, m, data):
        if not r: return
        p = os.path.join(dest, r)
        if m.isdir():
            os.makedirs(p, mode=0o755, exist_ok=True)
            if not inside(p): raise Refused('bad_payload', 'Path leaves the extraction folder: %s' % r[:200])
            return
        os.makedirs(os.path.dirname(p), mode=0o755, exist_ok=True)
        if not inside(os.path.dirname(p)): raise Refused('bad_payload', 'Path leaves the extraction folder: %s' % r[:200])
        if m.issym(): os.symlink(m.linkname, p); return
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as o:
            for b in data: o.write(b)
        os.chmod(p, (m.mode & 0o755) | 0o644)
    return sink


# ---- pre-checks -------------------------------------------------------------------------------------------------
def req_map(text):
    out = {}
    for l in (text or '').splitlines():
        l = l.split('#')[0].strip()
        m = re.match(r'^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.+\-]+)$', l)
        if m: out[re.sub(r'[-_.]+', '-', m.group(1)).lower()] = m.group(2)
    return out


def wheel_info(fn):
    """name-version-(build-)?python-abi-platform.whl -> (name, version, python, abi, platform)"""
    p = fn[:-4].split('-')
    if len(p) not in (5, 6): return None
    return re.sub(r'[-_.]+', '-', p[0]).lower(), p[1], p[-3], p[-2], p[-1]


def wheel_ok(fn, pytag='cp312'):
    w = wheel_info(fn)
    if not w: return False
    py, abi, plat = w[2].split('.'), w[3].split('.'), w[4].split('.')
    pyok = any(x in (pytag, 'py3', 'py%s' % pytag[2:], 'py2.py3') or x == 'cp3' for x in py) or ('abi3' in abi and any(x.startswith('cp3') and int(x[3:] or 0) <= int(pytag[3:]) for x in py))
    platok = any(x == 'any' or (x.endswith('x86_64') and (x.startswith('manylinux') or x.startswith('linux'))) for x in plat)
    abiok = any(x in ('none', 'abi3', pytag) for x in abi)
    return pyok and platok and abiok


def fbytes(n):
    return '%.1f GB' % (n / 2 ** 30) if n >= 2 ** 30 else '%.0f MB' % (n / 2 ** 20)


def py_check(man, installed_req, python='cp312'):
    """Python package check shared by precheck(), tools/sign_update.py build and tools/devtest/lup_accept.py (offline).
    installed_req: requirements.txt text of the installed (or base) release. Returns (state, detail, changed names)"""
    old, newr = req_map(installed_req or ''), req_map(man.get('requirements', ''))
    chg = sorted(k for k in set(old) | set(newr) if old.get(k) != newr.get(k))
    wheels = man.get('wheels') or []
    if not chg: return 'pass', 'No change', chg
    bad = [w for w in wheels if not wheel_ok(w, python)]
    have = {(wheel_info(w) or ('', ''))[0]: (wheel_info(w) or ('', ''))[1] for w in wheels}
    miss = [k for k in chg if k in newr and have.get(k) != newr[k]]
    desc = ', '.join('%s %s → %s' % (k, old.get(k, '-'), newr.get(k, '-')) for k in chg)   # 'name old → new', '-' = none: no English words, so the Korean screen keeps the translated sentence around it
    # 휠이 하나도 없으면 먼저 '팩이 잘못 만들어졌을 수 있음'을 알린다(내부 시험 팩에서 wheels가 비어 적용이 거부된 일). 새 OVA 안내는 그다음
    if not wheels: return 'fail', 'This update package does not contain the Python package files it needs (%s). Check that it is the correct package. If it is, deploy the new OVA instead' % desc, chg
    if bad: return 'fail', 'Wheels that do not fit this appliance (%s, Linux x86_64): %s' % (python, ', '.join(bad[:4])), chg
    if miss: return 'fail', 'This update package does not contain the Python package files it needs: %s. Check that it is the correct package' % ', '.join('%s %s' % (k, newr[k]) for k in miss), chg
    return 'pass', 'Replaced offline from %d wheel(s) in a copy of the environment, switched after it is ready: %s' % (len(wheels), desc), chg


def precheck(man, ctx):
    """ctx: version, schema, requirements (installed text), python ('cp312'), free (bytes), pkg_size, db_size, app_size, venv_size,
    tasks (list of strings), runtimes {llm: ver}. Returns {'checks': [...], 'plan': {...}}. state: pass | warn | fail"""
    C = []
    def add(i, title, state, detail): C.append({'id': i, 'title': title, 'state': state, 'detail': detail})
    if man.get('kind') == 'driver':      # a GPU driver pack is not a Lynceus version: it is installed from Settings › AI Assistant
        add('version', 'Package type', 'fail', 'This is a GPU driver pack (NVIDIA %s for kernel %s), not a Lynceus update. Upload it in Settings › AI Assistant › GPU driver pack' % ((man.get('driver') or {}).get('version', '?'), (man.get('driver') or {}).get('kernel', '?')))
        return {'checks': C, 'plan': {}, 'ok': False, 'warn': []}
    cur, new = ctx['version'], man['version']
    try:
        vtuple(cur); vtuple(new)
        ok, msg = verscheme.check(cur, new, man['kind'], man.get('min_from') or '', man.get('max_from') or '', has_previous=ctx.get('has_previous'))      # never allow_same: a package of the installed version is refused here (web pre-check and root applier)
        add('version', 'Version path', 'pass' if ok else 'fail', msg)
    except Refused as e: add('version', 'Version path', 'fail', str(e))
    # DB schema
    s0, s1, sf = int(ctx.get('schema') or 0), int(man.get('schema_to') or 0), int(man.get('schema_from') or 0)
    migs = sorted(x for x in man['files'] if re.match(r'^app/migrations/\d{3}_[a-z0-9_]+\.py$', x) and int(x.split('/')[-1][:3]) > s0)
    if s0 < sf: add('schema', 'Database schema', 'fail', 'The database is at schema %d; this package needs schema %d or later. Apply an intermediate version first' % (s0, sf))
    elif s0 > s1: add('schema', 'Database schema', 'fail', 'The database is at schema %d, newer than this package (%d). Downgrading the database is not supported' % (s0, s1))
    elif migs: add('schema', 'Database schema', 'pass', 'Schema %d → %d: %s. The database is backed up first and restored if the update fails' % (s0, s1, ', '.join(os.path.basename(m)[:-3] for m in migs)))
    else: add('schema', 'Database schema', 'pass', 'Schema %d, no change' % s0)
    # Python packages
    st, det, chg = py_check(man, ctx.get('requirements', ''), ctx.get('python', 'cp312'))
    venv_new = bool(chg)
    add('python', 'Python packages', st, det)
    # runtimes
    rt = []; NM = {'llm': 'AI runtime (llama.cpp)', 'llm-gpu': 'AI runtime, GPU (llama.cpp Vulkan)', 'voice': 'Voice runtime (whisper.cpp)', 'libgomp': 'libgomp'}
    for k, v in sorted((man.get('runtimes') or {}).items()):
        i = (ctx.get('runtimes') or {}).get(k) or ''
        if k == 'libgomp' and 'installed on this appliance' in i: continue      # the system libgomp is used; the copy in the package is not installed
        if v and v != i: rt.append('%s changed from %s to %s' % (NM.get(k, k), i or '(not installed)', v))
    add('runtimes', 'Runtime components', 'pass', ('Updated: %s' % '; '.join(rt)) if rt else 'No change')
    # disk
    files_sz = sum(e.get('size', 0) for e in man['files'].values())
    need = ctx.get('pkg_size', 0) + files_sz + ctx.get('app_size', 0) + ctx.get('db_size', 0) + (ctx.get('venv_size', 0) if venv_new else 0) + MINFREE
    free = ctx.get('free', 0)
    if free < need: add('disk', 'Disk space', 'fail', 'Not enough disk space: the update needs %s (package copy, unpacked files, backup of the installed version and the database, and 1 GB that must stay free); %s is free. Delete old captures, collections or files, or enlarge the disk' % (fbytes(need), fbytes(free)))
    else: add('disk', 'Disk space', 'pass', '%s needed, %s free' % (fbytes(need), fbytes(free)))
    # running work
    tasks = ctx.get('tasks')
    if tasks is None: add('tasks', 'Running tasks', 'warn', 'Running tasks could not be read. Lynceus restarts during the update: live reading, captures and terminals stop, and a running Timed Collection continues after the restart')
    elif tasks: add('tasks', 'Running tasks', 'warn', '%d running: %s. Lynceus restarts during the update: live reading, captures and terminals stop, and a running Timed Collection continues after the restart' % (len(tasks), '; '.join(tasks[:5]) + (' …' if len(tasks) > 5 else '')))
    else: add('tasks', 'Running tasks', 'pass', 'Nothing is running')
    if man.get('requires_reboot'): add('reboot', 'Restart of the appliance', 'warn', 'This package needs a restart of the appliance after it is applied')
    down = 20 + (20 if venv_new else 0) + (20 if rt else 0) + 5 * len(migs) + int(ctx.get('db_size', 0) / (200 << 20)) * 5
    add('downtime', 'Estimated downtime', 'pass', 'About %d seconds while Lynceus restarts. Sessions stay signed in' % down)
    return {'checks': C, 'plan': {'migrations': [os.path.basename(m)[:-3] for m in migs], 'schema_from': s0, 'schema_to': max(s0, s1), 'python': chg, 'venv': venv_new,
                                   'runtimes': rt, 'need': need, 'free': free, 'downtime_s': down},
            'ok': not any(c['state'] == 'fail' for c in C), 'warn': [c['id'] for c in C if c['state'] == 'warn']}


def summary(man):
    """What the screen shows about a package (no file list)"""
    return {k: man.get(k) for k in ('product', 'version', 'kind', 'min_from', 'max_from', 'requires_reboot', 'schema_from', 'schema_to', 'created', 'key_id', 'notes', 'wheels', 'runtimes')} | {'files': len(man.get('files') or {})}
