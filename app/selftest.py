"""암호 모듈 자가시험(국정원 보안기능확인서 암호지원 · 자체보호): 서비스가 시작할 때 쓰는 알고리즘마다 공개 시험 벡터(KAT)로 결과를 확인한다.
하나라도 틀리면 서비스를 시작하지 않는다(server.py). 벡터 출처: SHA-256 FIPS 180-4 'abc', HMAC-SHA256 RFC 4231 시험 1,
PBKDF2-HMAC-SHA256 RFC 7914 11절, AES-128-CBC NIST SP 800-38A F.2.1, Ed25519 RFC 8032 7.1 시험 1, TOTP RFC 6238 부록 B(SHA1, T=59)."""
import hashlib, hmac, os, time

VECTORS = ('SHA-256', 'HMAC-SHA256', 'PBKDF2-HMAC-SHA256', 'AES-128-CBC', 'Ed25519 verify', 'Fernet round trip', 'TOTP (RFC 6238)', 'Random source')


def run():
    """[(이름, 통과 여부, 오류)] 와 전체 통과 여부"""
    out = []
    def t(name, f):
        try: ok = bool(f()); out.append((name, ok, '' if ok else 'wrong result'))
        except Exception as e: out.append((name, False, str(e)[:160] or type(e).__name__))
    t('SHA-256', lambda: hashlib.sha256(b'abc').hexdigest() == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    t('HMAC-SHA256', lambda: hmac.new(b'\x0b' * 20, b'Hi There', hashlib.sha256).hexdigest() == 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7')
    t('PBKDF2-HMAC-SHA256', lambda: hashlib.pbkdf2_hmac('sha256', b'passwd', b'salt', 1, 64).hex() == '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783')
    def aes():
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        e = Cipher(algorithms.AES(bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')), modes.CBC(bytes.fromhex('000102030405060708090a0b0c0d0e0f'))).encryptor()
        return (e.update(bytes.fromhex('6bc1bee22e409f96e93d7e117393172a')) + e.finalize()).hex() == '7649abac8119b246cee98e9b12e9197d'
    t('AES-128-CBC', aes)
    def ed():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')).verify(bytes.fromhex(
            'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'), b'')
        return True
    t('Ed25519 verify', ed)
    def fer():
        from cryptography.fernet import Fernet, InvalidToken
        f = Fernet(Fernet.generate_key()); tok = f.encrypt(b'lynceus-selftest')
        if f.decrypt(tok) != b'lynceus-selftest': return False
        import base64
        raw = bytearray(base64.urlsafe_b64decode(tok)); raw[-1] ^= 0x01      # 디코딩한 바이트(HMAC 끝)를 바꾼다. base64 글자를 바꾸면 쓰이지 않는 하위 비트만 바뀌어 같은 토큰이 되는 경우가 약 6% 있었다
        bad = base64.urlsafe_b64encode(bytes(raw))
        try: f.decrypt(bad); return False      # 변조한 암호문은 거부해야 한다
        except InvalidToken: return True
    t('Fernet round trip', fer)
    def totp():
        import struct
        h = hmac.new(b'12345678901234567890', struct.pack('>Q', 1), hashlib.sha1).digest(); o = h[-1] & 15
        return (struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10 ** 8 == 94287082      # 2단계 인증 코드 계산(store.Store.totp 와 같은 식)
    t('TOTP (RFC 6238)', totp)
    def rnd():
        a, b = os.urandom(32), os.urandom(32)
        return a != b and len(set(a)) > 8      # 연속 출력이 같거나 한 값만 반복하면 실패(난수 발생기 연속성 시험)
    t('Random source', rnd)
    return out, all(x[1] for x in out)


LAST = {'t': 0, 'rows': [], 'ok': None}


def check():
    rows, ok = run(); LAST.update(t=time.time(), rows=[{'name': n, 'ok': o, 'err': e} for n, o, e in rows], ok=ok); return ok


if __name__ == '__main__':
    r, ok = run()
    for n, o, e in r: print('PASS' if o else 'FAIL', n, e)
    raise SystemExit(0 if ok else 1)
