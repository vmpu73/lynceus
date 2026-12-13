"""연결 · TLS · 인증 실패의 이유를 짧고 고정된 영어 문구로 바꾼다.

장비 쪽 예외 문자열(requests · urllib3 · ssl · socket · paramiko)은 주소 · 줄 번호(_ssl.c:1006) · 객체 주소가 섞여 매번 달라서
화면 번역이 맞지 않는다. why(e)는 흔한 원인을 아래 REASONS의 문구 하나로 돌려주고(ko_ov.json의 [runtime] 키로 번역),
모르는 원인은 원문을 짧게 돌려준다. 호출한 쪽 문장('Could not connect to %s (%s)' 등)은 그대로 두고 괄호 안 이유만 바꾼다."""

import re

# (찾을 글자들, 돌려줄 이유). 위에서부터 처음 맞는 것. 인증서 세부 원인이 일반 TLS 실패보다 먼저다
REASONS = (
    (('Hostname mismatch', "doesn't match", 'IP address mismatch'), 'certificate verify failed: hostname mismatch'),
    (('self-signed certificate', 'self signed certificate'), 'certificate verify failed: self-signed certificate'),
    (('certificate has expired',), 'certificate verify failed: certificate has expired'),
    (('unable to get local issuer certificate', 'unable to get issuer certificate'), 'certificate verify failed: unable to get local issuer certificate'),
    (('CERTIFICATE_VERIFY_FAILED', 'certificate verify failed'), 'certificate verify failed'),
    (('WRONG_VERSION_NUMBER', 'UNSUPPORTED_PROTOCOL', 'TLSV1_ALERT', 'SSLV3_ALERT', 'HANDSHAKE_FAILURE', 'EOF occurred in violation of protocol', 'UNEXPECTED_EOF'), 'TLS handshake failed'),
    (('Tunnel connection failed', 'ProxyError', 'Unable to connect to proxy'), 'proxy error'),
    (('Connection refused', 'ConnectionRefusedError', 'Errno 111', 'Errno 61'), 'Connection refused'),
    (('No route to host', 'Errno 113', 'Errno 65'), 'No route to host'),
    (('Network is unreachable', 'Errno 101', 'Errno 51'), 'Network is unreachable'),
    (('Name or service not known', 'nodename nor servname', 'Temporary failure in name resolution', 'NameResolutionError', 'getaddrinfo failed', 'Failed to resolve', 'Errno -2]', 'Errno -3]', 'Errno -5]', 'Errno 8]', 'gaierror'), 'name resolution failed'),
    (('Connection reset', 'Errno 104', 'Errno 54'), 'Connection reset by peer'),
    (('ReadTimeout', 'Read timed out'), 'read timed out'),
    (('ConnectTimeout', 'timed out', 'TimeoutError', 'Connection timed out'), 'timed out'),
    (('RemoteDisconnected', 'Connection aborted', 'BadStatusLine', 'IncompleteRead'), 'connection closed by the device'),
    (('Error reading SSH protocol banner',), 'Error reading SSH protocol banner'),
    (('Authentication failed',), 'Authentication failed.'),
    (('CertChanged', 'Fingerprints did not match'), 'certificate changed: no password was sent, an administrator verifies and accepts it in Administration › Certificates'),
    (('SSLError', 'SSLEOFError', 'SSL:'), 'TLS handshake failed'),
)


def _text(e):
    """예외와 그 원인 사슬(__cause__ · __context__ · args · urllib3 reason)의 글자를 모은다"""
    out, seen, st = [], set(), [e]
    while st and len(out) < 12:
        x = st.pop()
        if x is None or id(x) in seen: continue
        seen.add(id(x)); out.append('%s %s' % (type(x).__name__, x))
        st += [getattr(x, '__cause__', None), getattr(x, '__context__', None), getattr(x, 'reason', None)]
        st += [a for a in getattr(x, 'args', ()) if isinstance(a, BaseException)]
    return ' | '.join(out)


def why(e):
    """예외 하나 → 화면에 보일 짧은 이유. HTTP 응답 오류는 'HTTP 401' 꼴"""
    r = getattr(e, 'response', None)
    if r is not None and getattr(r, 'status_code', None) in (401, 403, 407): return 'HTTP %d' % r.status_code
    t = _text(e)
    for keys, reason in REASONS:
        if any(k in t for k in keys): return reason
    s = str(e) or type(e).__name__
    return 'connection failed' if any(k in s for k in RAW) else s[:120]      # 모르는 원인이라도 파이썬 · urllib3 원문은 화면에 내지 않는다(QA VIS-03)


# 화면에 내면 안 되는 원문 예외의 표식(파이썬 · urllib3 · errno · 객체 주소)
RAW = ('HTTPSConnectionPool', 'HTTPConnectionPool', 'Max retries exceeded', 'Caused by', 'object at 0x', 'Traceback', '[Errno', 'NewConnectionError', 'NameResolutionError', 'urllib3.')


def short(e, n=160):
    """예외 하나 → 화면 문장. Lynceus 가 만든 문장(Could not connect to … (이유) 등)은 그대로, 원문 예외(표식 RAW)는 why() 의 고정 이유로"""
    s = str(e) or type(e).__name__
    if not any(k in s for k in RAW): return s[:n]
    h = re.search(r"host='([^']+)'", s)
    return 'Could not connect to %s (%s)' % (h.group(1), why(e)) if h else 'Could not connect (%s)' % why(e)


def group(lines):
    """같은 원인으로 생긴 여러 줄을 한 줄로 묶는다: 'A could not be read: X' + 'B could not be read: X' → 'A, B could not be read: X'.
    원인(첫 ': ' 뒤)이 같고 앞 문장 꼴이 같은 줄만 묶는다. 순서는 처음 나온 자리(QA VIS-03)"""
    out, at = [], {}
    for l in lines or []:
        m = re.match(r'(.+?) (could not be read|was not saved|failed): (.+)$', str(l))
        if not m: out.append(l); continue
        k = (m.group(2), m.group(3))
        if k in at:
            i = at[k]; out[i][0].append(m.group(1))
        else: at[k] = len(out); out.append([[m.group(1)], m.group(2), m.group(3)])
    return [x if isinstance(x, str) else '%s %s: %s' % (', '.join(dict.fromkeys(x[0][:1] + [w[:1].lower() + w[1:] if w[1:2].islower() else w for w in x[0][1:]])), x[1], x[2]) for x in out]


def again(e, msg):
    """같은 종류의 예외를 msg로 다시 만든다(호출한 쪽의 except requests.ConnectionError · OSError가 그대로 동작하게)"""
    try: n = type(e)(msg)
    except Exception: n = ConnectionError(msg)
    for k in ('request', 'response'):
        if hasattr(e, k):
            try: setattr(n, k, getattr(e, k))
            except Exception: pass
    return n
