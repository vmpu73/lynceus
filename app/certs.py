"""웹 인증서와 신뢰할 CA 인증서(NSX Manager의 인증서 관리와 같은 흐름).

- 웹 인증서: S.root/tls.crt(리프 + 중간 CA [+ 루트]) · tls.key(0600)
- CSR: 개인 키는 어플라이언스 밖으로 나가지 않는다. 대기 키 tls.pending.key(0600), 요청서 tls.pending.csr
- 적용: 재시작 없이. 서버 SSLContext 하나를 유지하며 load_cert_chain()을 다시 부르고,
  키 종류(RSA ↔ ECDSA)가 바뀌어도 옛 인증서가 남지 않도록 핸드셰이크마다 최신 컨텍스트로 바꾼다(sni_callback)
- 백업: tls.crt.bak-<ts> · tls.key.bak-<ts>, 최근 3벌
- 신뢰할 CA: S.root/trust/*.pem. 나가는 TLS(vCenter · NSX 검증 켬, SMTP, 웹훅)가 시스템 기본 저장소에 더해 사용한다
- 키 · 암호는 감사 로그와 로그에 남기지 않는다
"""
import datetime, glob, hashlib, ipaddress, json, os, re, socket, ssl, subprocess, tempfile, threading, time
from cryptography import x509
import neterr      # 연결 · TLS 실패 이유를 고정 문구로(화면 번역)
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization as se
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from cryptography.hazmat.primitives.serialization import pkcs12

ROOT = None
LOCK = threading.RLock()
KEEP = 3
KT = {'rsa2048': 'RSA 2048', 'rsa3072': 'RSA 3072', 'rsa4096': 'RSA 4096', 'ec256': 'ECDSA P-256'}
_srv = {'ctx': None, 'cur': None}
_bundle = {'m': None, 'p': None}


def init(root):
    global ROOT
    ROOT = root; os.makedirs(tdir(), mode=0o700, exist_ok=True)


def P(n): return os.path.join(ROOT, n)
def tdir(): return os.path.join(ROOT, 'trust')
CRT, KEY, PKEY, PCSR, PMETA = 'tls.crt', 'tls.key', 'tls.pending.key', 'tls.pending.csr', 'tls.pending.json'


def wsecret(path, data):
    """키 파일: 같은 폴더의 임시 파일(0600)에 쓰고 바꿔 끼운다"""
    d = os.path.dirname(path); fd, t = tempfile.mkstemp(dir=d, prefix='.tmp-')
    try:
        os.fchmod(fd, 0o600); os.write(fd, data if isinstance(data, bytes) else data.encode()); os.fsync(fd)
    finally: os.close(fd)
    os.replace(t, path); os.chmod(path, 0o600)


def wpublic(path, data):
    d = os.path.dirname(path); fd, t = tempfile.mkstemp(dir=d, prefix='.tmp-')
    try:
        os.fchmod(fd, 0o644); os.write(fd, data if isinstance(data, bytes) else data.encode())
    finally: os.close(fd)
    os.replace(t, path)


# ── 어플라이언스 이름 · 주소(CSR · 자체 서명 기본값, SAN 확인)
def my_ips():
    out = []
    try:
        for l in subprocess.run(['ip', '-o', 'addr', 'show', 'scope', 'global'], capture_output=True, text=True, timeout=3).stdout.splitlines():
            m = re.search(r'\sinet6?\s([0-9a-fA-F:.]+)/', l)
            if m and m.group(1) not in out: out.append(m.group(1))
    except (OSError, subprocess.SubprocessError): pass
    if not out:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s: s.connect(('192.0.2.1', 9)); a = s.getsockname()[0]      # 경로만 조회(패킷은 보내지 않는다)
            if not a.startswith('127.'): out.append(a)
        except OSError: pass
        try:
            for a in socket.gethostbyname_ex(socket.gethostname())[2]:
                if not a.startswith('127.') and a not in out: out.append(a)
        except OSError: pass
    return [a for a in out if not a.startswith('fe80')][:8]


def defaults():
    h = socket.gethostname(); f = socket.getfqdn()
    if f in ('localhost', 'localhost.localdomain') or f.startswith('localhost'): f = h
    dns = []
    for n in (f, h.split('.')[0], h):
        if n and n not in dns: dns.append(n)
    return {'cn': f.lower(), 'dns': list(dict.fromkeys(n.lower() for n in dns)), 'ips': my_ips(), 'kt': 'rsa3072'}


# ── 읽기
def pem_certs(text):
    if isinstance(text, str): text = text.encode()
    if b'-----BEGIN' not in text:
        try: return [x509.load_der_x509_certificate(text)]
        except ValueError: raise ValueError('No certificate found. Paste PEM text that starts with -----BEGIN CERTIFICATE-----')
    bl = re.findall(rb'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', text, re.S)
    if not bl: raise ValueError('No certificate found. Paste PEM text that starts with -----BEGIN CERTIFICATE-----')
    out = []
    for b in bl:
        try: out.append(x509.load_pem_x509_certificate(b))
        except ValueError: raise ValueError('A certificate block could not be read. Check that the PEM text was copied completely')
    return out


def load_key(text, pw=None):
    if isinstance(text, str): text = text.encode()
    try: return se.load_pem_private_key(text, password=pw.encode() if pw else None)
    except TypeError: raise ValueError('The private key is encrypted. Remove the passphrase first, or use a PKCS#12 file with its password')
    except ValueError: raise ValueError('The private key could not be read. Paste an unencrypted PEM private key')


def kdesc(k):
    if isinstance(k, rsa.RSAPublicKey): return 'RSA %d' % k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey): return 'ECDSA %s' % {'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}.get(k.curve.name, k.curve.name)
    if isinstance(k, ed25519.Ed25519PublicKey): return 'Ed25519'
    return type(k).__name__


def pub(k): return k.public_key().public_bytes(se.Encoding.DER, se.PublicFormat.SubjectPublicKeyInfo)
def cpub(c): return c.public_key().public_bytes(se.Encoding.DER, se.PublicFormat.SubjectPublicKeyInfo)


def fp(c):
    h = c.fingerprint(hashes.SHA256()).hex().upper(); return ':'.join(h[i:i + 2] for i in range(0, 64, 2))


def sans(c):
    try: e = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound: return [], []
    return e.get_values_for_type(x509.DNSName), [str(a) for a in e.get_values_for_type(x509.IPAddress)]


def issued_by(c, ca):
    if c.issuer != ca.subject: return False
    try: c.verify_directly_issued_by(ca); return True
    except Exception: return False


def selfsigned(c): return issued_by(c, c)


def is_ca(c):
    try: return c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound: return selfsigned(c)      # 옛 v1 루트


def cn(name):
    v = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return v[0].value if v else name.rfc4514_string()


def brief(c, now=None):
    now = now or time.time(); a, b = c.not_valid_before_utc.timestamp(), c.not_valid_after_utc.timestamp()
    return {'subject': c.subject.rfc4514_string(), 'cn': cn(c.subject), 'issuer': c.issuer.rfc4514_string(), 'serial': format(c.serial_number, 'X'), 'from': a, 'until': b,
            'days': int((b - now) // 86400), 'key': kdesc(c.public_key()), 'fp': fp(c), 'self': selfsigned(c), 'ca': is_ca(c), 'sig': getattr(c.signature_hash_algorithm, 'name', '').upper()}


def state(b):
    if b['until'] < time.time(): return 'expired'
    if b['from'] > time.time(): return 'notyet'
    if b['days'] < 30: return 'expiring'
    return 'valid'


def order(certs, leaf):
    """리프부터 발급자를 따라 이어 붙인다. 이어지지 않는 인증서는 남긴다"""
    rest = [c for c in certs if c is not leaf and c.fingerprint(hashes.SHA256()) != leaf.fingerprint(hashes.SHA256())]; ch = [leaf]
    while not selfsigned(ch[-1]):
        n = next((c for c in rest if issued_by(ch[-1], c)), None)
        if not n: break
        ch.append(n); rest.remove(n)
    seen = set(); extra = []
    for c in rest:
        f = c.fingerprint(hashes.SHA256())
        if f not in seen and all(f != z.fingerprint(hashes.SHA256()) for z in ch): seen.add(f); extra.append(c)
    return ch, extra


def trusted():
    out = []
    for f in sorted(glob.glob(os.path.join(tdir(), '*.pem'))):
        try: c = x509.load_pem_x509_certificate(open(f, 'rb').read()); out.append((os.path.basename(f)[:-4], c))
        except (OSError, ValueError): pass
    return out


def find_issuer(c):
    """체인에 없는 발급자를 신뢰할 CA 목록 · 시스템 저장소에서 찾는다"""
    for i, t in trusted():
        if issued_by(c, t): return t, 'Trusted CA certificates'
    try:
        import certifi
        for t in pem_certs(open(certifi.where(), 'rb').read()):
            if issued_by(c, t): return t, 'System CA store'
    except Exception: pass
    return None, ''


def chain_view(ch):
    """리프 → 중간 → 루트 목록. 파일에 없는 상위 CA는 present=False로 표시"""
    out = [dict(brief(c), role='Leaf' if i == 0 else ('Root' if selfsigned(c) else 'Intermediate'), present=True) for i, c in enumerate(ch)]
    top = ch[-1]
    while not selfsigned(top) and len(out) < 8:
        t, where = find_issuer(top)
        if not t:
            out.append({'cn': cn(top.issuer), 'subject': top.issuer.rfc4514_string(), 'role': 'Issuer', 'present': False, 'where': ''}); break
        out.append(dict(brief(t), role='Root' if selfsigned(t) else 'Intermediate', present=False, where=where)); top = t
    return out


def current():
    with LOCK:
        try: certs = pem_certs(open(P(CRT), 'rb').read())
        except OSError: return {'none': 1}
        try: k = load_key(open(P(KEY), 'rb').read())
        except (OSError, ValueError): k = None
        leaf = next((c for c in certs if k and cpub(c) == pub(k)), certs[0]); ch, _ = order(certs, leaf)
        b = brief(leaf); d, i = sans(leaf)
        return dict(b, state=state(b), dns=d, ips=i, chain=chain_view(ch), pending=pending(), backups=backups(), defaults=defaults())


def summary():
    """만료 경고용(보기 권한)"""
    try:
        c = pem_certs(open(P(CRT), 'rb').read())[0]; b = brief(c)
        return {'state': state(b), 'days': b['days'], 'until': b['until'], 'self': b['self']}
    except Exception: return {'state': 'unknown'}


def chain_pem():
    return open(P(CRT), 'rb').read()


# ── 서버 컨텍스트(재시작 없이 교체)
TLS_CIPHERS = 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256'


def _harden(x):
    """웹 서버 TLS(ASVS V9 · 국정원 안전한 경로): TLS 1.2 이상, TLS 1.2 는 ECDHE + AES-GCM 만(전방 비밀성 · 인증 암호), 압축 · 재협상 끔"""
    x.minimum_version = ssl.TLSVersion.TLSv1_2; x.set_ciphers(TLS_CIPHERS)
    x.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE | getattr(ssl, 'OP_NO_RENEGOTIATION', 0)
    return x


def _fresh():
    x = _harden(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)); x.load_cert_chain(P(CRT), P(KEY)); return x


def server_ctx():
    """웹 서버가 쓰는 단 하나의 SSLContext"""
    x = _harden(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)); x.load_cert_chain(P(CRT), P(KEY)); _srv['ctx'], _srv['cur'] = x, _fresh()
    def pick(so, name, ctx):
        c = _srv['cur']
        if c is not None and c is not ctx: so.context = c
    x.sni_callback = pick
    return x


def reload():
    """새 핸드셰이크부터 새 인증서. 기존 연결은 그대로"""
    with LOCK:
        cur = _fresh()      # 먼저 읽어 보고 실패하면 아무것도 바꾸지 않는다
        if _srv['ctx'] is not None: _srv['ctx'].load_cert_chain(P(CRT), P(KEY))
        _srv['cur'] = cur


# ── 백업 · 복원
def backups():
    out = []
    def k_(f): t = f.rsplit('.bak-', 1)[1].split('-'); return (t[0], t[1] if len(t) > 1 else '', int(t[2]) if len(t) > 2 and t[2].isdigit() else 0)
    for f in sorted(glob.glob(P(CRT) + '.bak-*'), key=k_, reverse=True):
        ts = f.rsplit('.bak-', 1)[1]
        if not os.path.exists(P(KEY) + '.bak-' + ts): continue
        try:
            cs = pem_certs(open(f, 'rb').read()); c = cs[0]; b = brief(c); d, i = sans(c)
            out.append({'ts': ts, 'cn': cn(c.subject), 'issuer': cn(c.issuer), 'until': c.not_valid_after_utc.timestamp(), 'self': selfsigned(c), 'fp': fp(c),
                        'subject': b['subject'], 'issuer_dn': b['issuer'], 'serial': b['serial'], 'from': b['from'], 'days': b['days'], 'key': b['key'], 'sig': b['sig'], 'state': state(b), 'dns': d, 'ips': i, 'n': len(cs)})
        except (OSError, ValueError): pass
    return out


BAK_RE = re.compile(r'^\d{8}-\d{6}(-\d{1,3})?$')


def backup_get(ts):
    """백업 인증서(공개 부분만). 키는 돌려주지 않는다"""
    if not BAK_RE.match(str(ts or '')): raise ValueError('Invalid backup id')
    b = next((x for x in backups() if x['ts'] == ts), None)
    if not b: raise ValueError('That backup was not found')
    return dict(b, pem=open(P(CRT) + '.bak-' + ts).read())


def backup_remove(ts):
    """백업 한 벌(인증서 + 키)을 지운다. 지금 쓰는 인증서는 백업이 아니므로 지울 수 없다"""
    with LOCK:
        b = backup_get(ts); b.pop('pem', None)
        for z in (P(CRT) + '.bak-' + ts, P(KEY) + '.bak-' + ts):
            try: os.remove(z)
            except FileNotFoundError: pass
        return b


def probe(addr, timeout=8):
    """장비(NSX Manager · vCenter)가 지금 내보이는 인증서(공개 정보만, 검증 없이 읽기만). addr 는 host 또는 host:port"""
    a = str(addr or '').strip(); host, port = a, 443
    m = re.match(r'^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$', a) or (re.match(r'^([^:\s]+):(\d{1,5})$', a) if a.count(':') == 1 else None)
    if m: host, port = m.group(1), int(m.group(2))
    host = host.strip('[]')
    if not host or not re.match(r'^[A-Za-z0-9._:-]+$', host) or not 0 < port < 65536: raise ValueError('Invalid address')
    cx = ssl.create_default_context(); cx.check_hostname = False; cx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout) as so, cx.wrap_socket(so, server_hostname=host if not re.match(r'^[0-9.:]+$', host) else None) as t: d = t.getpeercert(True)
    except OSError as e: raise ValueError('Could not connect to %s:%d (%s)' % (host, port, neterr.why(e)))
    c = x509.load_der_x509_certificate(d); b = brief(c); dn, ip = sans(c)
    return dict(b, state=state(b), dns=dn, ips=ip, pem=c.public_bytes(se.Encoding.PEM).decode())


def _backup():
    ts = time.strftime('%Y%m%d-%H%M%S'); n = 1; t = ts
    while os.path.exists(P(CRT) + '.bak-' + t): n += 1; t = '%s-%d' % (ts, n)
    if os.path.exists(P(CRT)) and os.path.exists(P(KEY)):
        wpublic(P(CRT) + '.bak-' + t, open(P(CRT), 'rb').read()); wsecret(P(KEY) + '.bak-' + t, open(P(KEY), 'rb').read())
    for b in backups()[KEEP:]:
        for z in (P(CRT) + '.bak-' + b['ts'], P(KEY) + '.bak-' + b['ts']):
            try: os.remove(z)
            except OSError: pass
    return t


def _install(chain_bytes, key_bytes):
    """백업 → 쓰기 → 적용. 적용에 실패하면 되돌린다"""
    old_c, old_k = open(P(CRT), 'rb').read(), open(P(KEY), 'rb').read()
    t = _backup(); wpublic(P(CRT), chain_bytes); wsecret(P(KEY), key_bytes)
    try: reload()
    except Exception:
        wpublic(P(CRT), old_c); wsecret(P(KEY), old_k); reload(); raise
    return t


def restore(ts=None):
    with LOCK:
        B = backups()
        if not B: raise ValueError('There is no previous certificate to restore')
        b = next((x for x in B if x['ts'] == ts), None) if ts else B[0]
        if not b: raise ValueError('That backup was not found')
        c, k = open(P(CRT) + '.bak-' + b['ts'], 'rb').read(), open(P(KEY) + '.bak-' + b['ts'], 'rb').read()
        _check_pair(c, k)
        for z in (P(CRT) + '.bak-' + b['ts'], P(KEY) + '.bak-' + b['ts']): os.remove(z)      # 되돌린 백업 자리에 지금 인증서가 새 백업으로 들어간다
        _install(c, k); return b


def _check_pair(c, k):
    with tempfile.TemporaryDirectory(dir=ROOT) as d:
        a, b = os.path.join(d, 'c'), os.path.join(d, 'k'); open(a, 'wb').write(c); wsecret(b, k)
        try: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(a, b)
        except ssl.SSLError as e: raise ValueError('The certificate and key do not match: %s' % (e.reason or e))


# ── CSR
def _names(b, need_cn=True):
    d = defaults(); c = str(b.get('cn') or '').strip() or d['cn']
    if need_cn and (not c or len(c) > 64): raise ValueError('Enter a Common Name of 1 to 64 characters')
    dns = [x.strip().lower().rstrip('.') for x in re.split(r'[\s,;]+', str(b.get('dns') if b.get('dns') is not None else ','.join(d['dns']))) if x.strip()]
    ips = [x.strip() for x in re.split(r'[\s,;]+', str(b.get('ips') if b.get('ips') is not None else ','.join(d['ips']))) if x.strip()]
    for n in dns:
        if not re.match(r'^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$', n): raise ValueError('Not a valid DNS name: %s' % n[:80])
    for i in ips:
        try: ipaddress.ip_address(i)
        except ValueError: raise ValueError('Not a valid IP address: %s' % i[:80])
    if c and '.' in c and c.lower() not in dns and not any(c == i for i in ips): dns.insert(0, c.lower())     # 브라우저는 CN을 보지 않고 SAN만 본다
    if not dns and not ips: raise ValueError('Enter at least one SAN DNS name or IP address')
    return c, list(dict.fromkeys(dns)), list(dict.fromkeys(ips))


def _subject(b, c):
    A = [(NameOID.COUNTRY_NAME, 'c'), (NameOID.STATE_OR_PROVINCE_NAME, 'st'), (NameOID.LOCALITY_NAME, 'l'), (NameOID.ORGANIZATION_NAME, 'o'), (NameOID.ORGANIZATIONAL_UNIT_NAME, 'ou')]
    out = []
    for oid, k in A:
        v = str(b.get(k) or '').strip()
        if not v: continue
        if k == 'c' and not re.match(r'^[A-Za-z]{2}$', v): raise ValueError('Country must be a 2-letter code, for example KR')
        if len(v) > 64: raise ValueError('Each name field can have up to 64 characters')
        out.append(x509.NameAttribute(oid, v.upper() if k == 'c' else v))
    return x509.Name(out + [x509.NameAttribute(NameOID.COMMON_NAME, c)])


def _newkey(kt):
    if kt not in KT: raise ValueError('Choose a key type: RSA 2048, RSA 3072, RSA 4096 or ECDSA P-256')
    return ec.generate_private_key(ec.SECP256R1()) if kt == 'ec256' else rsa.generate_private_key(65537, int(kt[3:]))


def _san(dns, ips): return x509.SubjectAlternativeName([x509.DNSName(n) for n in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips])


def _ku(k): return x509.KeyUsage(digital_signature=True, key_encipherment=isinstance(k, rsa.RSAPrivateKey), content_commitment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)


def make_csr(b):
    with LOCK:
        c, dns, ips = _names(b); kt = b.get('kt') or 'rsa3072'; k = _newkey(kt); subj = _subject(b, c)
        r = (x509.CertificateSigningRequestBuilder().subject_name(subj).add_extension(_san(dns, ips), False).add_extension(_ku(k), True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False).sign(k, hashes.SHA256()))
        pem = r.public_bytes(se.Encoding.PEM)
        wsecret(P(PKEY), k.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption())); wpublic(P(PCSR), pem)
        wpublic(P(PMETA), json.dumps({'t': time.time(), 'subject': subj.rfc4514_string(), 'dns': dns, 'ips': ips, 'kt': KT[kt]}))
        return {'csr': pem.decode(), 'pending': pending(), 'kt': KT[kt], 'dns': dns, 'ips': ips}


def pending():
    if not (os.path.exists(P(PKEY)) and os.path.exists(P(PCSR))): return None
    try: m = json.load(open(P(PMETA)))
    except (OSError, ValueError): m = {}
    return dict(m, csr=open(P(PCSR)).read())


def discard():
    with LOCK:
        had = os.path.exists(P(PKEY))
        for z in (P(PKEY), P(PCSR), P(PMETA)):
            try: os.remove(z)
            except OSError: pass
        return had


# ── 가져오기(서명된 인증서 · PKCS#12)
def check(b):
    """가져올 내용을 검사한다. 반환: (chain, key, 출처, 오류 목록, 경고 목록, 요약)"""
    err, warn, note = [], [], []
    if b.get('p12'):
        import base64
        try: raw = base64.b64decode(b['p12'], validate=False)
        except Exception: raise ValueError('The PKCS#12 file could not be read')
        pw = b.get('pw') or ''
        try: k, leaf0, extra = pkcs12.load_key_and_certificates(raw, pw.encode() if pw else None)
        except ValueError: raise ValueError('The PKCS#12 file could not be opened. Check the password and that the file is .p12 or .pfx')
        if not k or not leaf0: raise ValueError('The PKCS#12 file must contain the certificate and its private key')
        certs, src = [leaf0] + list(extra or []), 'pkcs12'
    else:
        txt = str(b.get('crt') or '')
        if not txt.strip(): raise ValueError('Paste or upload the signed certificate (PEM)')
        certs = pem_certs(txt); kp = str(b.get('key') or '').strip(); k = None; src = ''
        if not kp and 'PRIVATE KEY-----' in txt: kp = re.search(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----', txt, re.S).group(0)      # 인증서와 키를 한 파일로 붙여 넣은 경우
        cand = []
        if kp: cand.append(('pasted', load_key(kp)))
        if not kp and os.path.exists(P(PKEY)): cand.append(('pending', load_key(open(P(PKEY), 'rb').read())))
        if not kp and os.path.exists(P(KEY)):      # 같은 키로 다시 발급받은 인증서(체인만 바꾸는 경우)
            try: cand.append(('current', load_key(open(P(KEY), 'rb').read())))
            except ValueError: pass
        for s, kk in cand:
            if any(cpub(c) == pub(kk) for c in certs): k, src = kk, s; break
        if not k:
            if kp: raise ValueError('The certificate does not match the pasted private key')
            raise ValueError('The certificate does not match the pending CSR key. Use the certificate issued for the CSR generated here, or paste the private key that belongs to it' if os.path.exists(P(PKEY)) else 'No private key matches this certificate. Generate a CSR first, or paste the private key')
    if isinstance(k, rsa.RSAPrivateKey) and k.key_size < 2048: raise ValueError('RSA keys shorter than 2048 bits are not accepted')
    if not isinstance(k, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)): raise ValueError('Only RSA and ECDSA keys are supported')
    leaf = next(c for c in certs if cpub(c) == pub(k))
    ch, extra = order(certs, leaf); now = datetime.datetime.now(datetime.timezone.utc)
    if is_ca(leaf) and not selfsigned(leaf): warn.append('The server certificate is marked as a CA certificate')
    for c in ch:
        who = 'The certificate' if c is leaf else 'The CA certificate "%s"' % cn(c.subject)
        if c.not_valid_after_utc < now: err.append('%s expired on %s' % (who, c.not_valid_after_utc.strftime('%Y-%m-%d')))
        if c.not_valid_before_utc > now: err.append('%s is not valid until %s' % (who, c.not_valid_before_utc.strftime('%Y-%m-%d %H:%M UTC')))
    for c in ch[1:]:
        if not is_ca(c): err.append('"%s" in the chain is not a CA certificate' % cn(c.subject))
    if extra: warn.append('%d certificate(s) are not part of the chain and are left out: %s' % (len(extra), ', '.join(cn(c.subject) for c in extra)[:200]))
    if not selfsigned(ch[-1]):
        t, where = find_issuer(ch[-1])
        if t: note.append('The root CA "%s" is not in the file. It was found in %s. Browsers use their own copy of the root' % (cn(t.subject), where))
        elif len(ch) == 1: warn.append('The issuer "%s" is not in the file. Include the intermediate CA certificates so that browsers can build the chain' % cn(ch[-1].issuer))
        else: note.append('The root CA "%s" is not in the file. This is normal: browsers use their own copy of the root. Add it in Administration › Certificates › Trusted CA Bundles if Lynceus should trust it too' % cn(ch[-1].issuer))
    d, i = sans(leaf); df = defaults(); me_ = set(n.lower() for n in df['dns']) | set(df['ips'])
    def hit(n): return n.lower() in me_ or (n.startswith('*.') and any(z.lower().endswith(n[1:].lower()) and z.count('.') == n.count('.') for z in df['dns']))
    if not d and not i: warn.append('The certificate has no Subject Alternative Name (SAN). Browsers reject certificates without a SAN')
    elif not any(hit(n) for n in d + i): warn.append('No SAN matches this appliance (%s). Browsers show a name mismatch unless users connect with a name in the SAN: %s' % (', '.join(df['dns'] + df['ips'])[:160], ', '.join(d + i)[:160]))
    try:
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.digital_signature and not (isinstance(k, rsa.RSAPrivateKey) and ku.key_encipherment): warn.append('Key Usage does not allow Digital Signature, so TLS clients may reject the certificate')
    except x509.ExtensionNotFound: pass
    try:
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in eku and ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE not in eku: warn.append('Extended Key Usage does not include TLS Web Server Authentication (serverAuth)')
    except x509.ExtensionNotFound: pass
    for c in ch[:-1] if len(ch) > 1 else ch:
        if c.signature_hash_algorithm is not None and c.signature_hash_algorithm.name in ('sha1', 'md5'): warn.append('"%s" is signed with %s, which browsers reject' % (cn(c.subject), c.signature_hash_algorithm.name.upper()))
    if not err:
        _check_pair(b''.join(c.public_bytes(se.Encoding.PEM) for c in ch), k.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()))
    b_ = brief(leaf)
    return ch, k, src, err, warn, dict(b_, dns=d, ips=i, chain=chain_view(ch), notes=note)


def install(b):
    with LOCK:
        ch, k, src, err, warn, s = check(b)
        if err: raise ValueError('; '.join(err))
        if warn and not b.get('confirm'): return {'confirm': warn, 'notes': s['notes'], 'cert': s}
        t = _install(b''.join(c.public_bytes(se.Encoding.PEM) for c in ch), k.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()))
        if src == 'pending': discard()
        return {'ok': 1, 'warn': warn, 'notes': s['notes'], 'src': src, 'backup': t, 'cert': s}


def self_signed(b):
    with LOCK:
        c, dns, ips = _names(b); kt = b.get('kt') or 'rsa3072'; k = _newkey(kt); n = _subject(b, c); now = datetime.datetime.now(datetime.timezone.utc)
        crt = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=825))
               .add_extension(_san(dns, ips), False).add_extension(x509.BasicConstraints(ca=False, path_length=None), True).add_extension(_ku(k), True)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False).sign(k, hashes.SHA256()))
        t = _install(crt.public_bytes(se.Encoding.PEM), k.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()))
        return {'ok': 1, 'backup': t, 'cn': c, 'dns': dns, 'ips': ips, 'kt': KT[kt]}


# ── 신뢰할 CA 인증서
def trust_list():
    out = []
    for i, c in trusted():
        b = brief(c); out.append(dict(b, id=i, state=state(b)))
    return out


def trust_add(text):
    with LOCK:
        cs = pem_certs(text); added, skip = [], []
        for c in cs:
            if not is_ca(c): raise ValueError('"%s" is not a CA certificate. Add only root or intermediate CA certificates' % cn(c.subject))
            i = c.fingerprint(hashes.SHA256()).hex()[:16]; f = os.path.join(tdir(), i + '.pem')
            if os.path.exists(f): skip.append(cn(c.subject)); continue
            wpublic(f, c.public_bytes(se.Encoding.PEM)); added.append({'id': i, 'cn': cn(c.subject), 'fp': fp(c)})
        _bundle['m'] = None
        return {'added': added, 'skipped': skip}


def trust_get(i):
    if not re.match(r'^[0-9a-f]{16}$', str(i)): raise ValueError('Invalid id')
    f = os.path.join(tdir(), i + '.pem')
    if not os.path.exists(f): raise ValueError('That CA certificate was not found')
    c = x509.load_pem_x509_certificate(open(f, 'rb').read()); b = brief(c); d, ip = sans(c)
    return dict(b, id=i, state=state(b), pem=open(f).read(), dns=d, ips=ip)


def trust_remove(i):
    with LOCK:
        b = trust_get(i); os.remove(os.path.join(tdir(), i + '.pem')); _bundle['m'] = None; return b


def _trust_pem():
    return b''.join(c.public_bytes(se.Encoding.PEM) for _, c in trusted())


def client_ctx():
    """나가는 TLS 검증: 시스템 기본 저장소 + 신뢰할 CA 인증서"""
    x = ssl.create_default_context()
    if ROOT:
        p = _trust_pem()
        if p: x.load_verify_locations(cadata=p.decode())
    return x


def req_verify():
    """requests의 verify 값. 신뢰할 CA가 없으면 지금과 같이 True(기본 저장소), 있으면 기본 저장소 + 신뢰할 CA를 합친 파일"""
    if not ROOT: return True
    p = _trust_pem()
    if not p: return True
    m = hashlib.sha256(p).hexdigest()
    with LOCK:
        if _bundle['m'] == m and _bundle['p'] and os.path.exists(_bundle['p']): return _bundle['p']
        base = b''
        try:
            import certifi; base += open(certifi.where(), 'rb').read() + b'\n'
        except Exception: pass
        cf = ssl.get_default_verify_paths().cafile
        if cf and os.path.exists(cf):
            try: base += open(cf, 'rb').read() + b'\n'
            except OSError: pass
        f = os.path.join(tdir(), '.bundle.crt'); wpublic(f, base + p); _bundle['m'], _bundle['p'] = m, f; return f
