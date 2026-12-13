"""반출(Export Requests) — 수집 자료를 묶어 요청 → 승인(요청자와 다른 승인자) → 고객 Proxy 경유 SFTP로 Broadcom SR 폴더에 업로드.

원칙
- 기본 꺼짐. 관리자가 Export Requests › Settings에서 켜고 받는 곳(대상)과 Proxy를 등록한다. 대상은 등록한 것만 고른다.
- 묶음(zip)은 요청할 때 만들고 SHA-256을 기록한다. 승인자는 그 묶음을 보고 승인하며, 보내기 직전에 해시를 다시 확인한다.
- 장비 계정 · 암호 · 세션은 묶음에 넣지 않는다(설정 · DB 파일은 반출 대상이 아니다).
- 요청마다 입력한 SFTP 암호는 저장하지 않는다. 대상에 저장한 암호는 장비 암호와 같은 방식(Fernet)으로 암호화된 설정에 둔다.
- 첫 접속에서 받은 서버 호스트 키를 대상에 기록하고, 다음부터 다르면 보내지 않는다.

근거(공식): KB 385549 · 202298 · 140731(supportftp.broadcom.com, SFTP 22, 고객 Support Portal 계정, /<SiteID>/<케이스>/Files_From_Customer),
KB 313605(vcf-upload.broadcom.com, 사용자 inbound, 암호는 SR을 연 뒤 지원 엔지니어가 알려 줌, 폴더 = 8자리 SR, 업로드 뒤 목록 조회 불가)."""
import base64, hashlib, json, os, re, smtplib, socket, ssl, threading, time, uuid, zipfile
from email.message import EmailMessage
import paramiko
import neterr      # 연결 · TLS 실패 이유를 고정 문구로(화면 번역)

KINDS = {'bc': ('Broadcom Support (supportftp.broadcom.com)', 'supportftp.broadcom.com'),
         'fed': ('Broadcom Federal / VCF (vcf-upload.broadcom.com)', 'vcf-upload.broadcom.com'),
         'sftp': ('Other Broadcom SFTP server (enter host)', '')}
STATES = ('Requested', 'Approved', 'Rejected', 'Sending', 'Sent', 'Failed', 'Cancelled', 'Expired')


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()


def okhost(h, what='address'):
    """호스트 칸 검사(C-06): 글자 · 숫자 · . - : [ ] 만(이름 · IPv4 · IPv6). 줄바꿈 · 공백이 들어가면 원시 CONNECT 요청에 머리글이 끼어든다"""
    h = str(h or '').strip()
    if not h or len(h) > 253 or not all(ch.isalnum() or ch in '.-:[]' for ch in h): raise ValueError('Enter a valid %s (letters, numbers, dots and hyphens only)' % what)
    return h


def okport(p):
    p = int(p)
    if not 1 <= p <= 65535: raise ValueError('The port must be 1 to 65535')
    return p


def proxy_sock(host, port, px, timeout=20):
    """Proxy를 거쳐 host:port로 가는 TCP 연결. px: {'type': 'none'|'http'|'socks5', 'host', 'port', 'user', 'pw'}"""
    t = (px or {}).get('type') or 'none'
    if t == 'none': return socket.create_connection((host, port), timeout)
    s = socket.create_connection((px['host'], int(px['port'])), timeout)
    try:
        if t == 'http':
            h = 'CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n' % (host, port, host, port)
            if px.get('user'): h += 'Proxy-Authorization: Basic %s\r\n' % base64.b64encode(('%s:%s' % (px['user'], px.get('pw', ''))).encode()).decode()
            s.sendall((h + '\r\n').encode()); r = b''
            while b'\r\n\r\n' not in r:
                c = s.recv(4096)
                if not c: break
                r += c
                if len(r) > 65536: break
            line = r.split(b'\r\n', 1)[0].decode(errors='replace')
            if ' 407' in line[:13]: raise ConnectionError('The proxy asked for a login or rejected the proxy username or password (%s). Check them in Export Requests › Settings' % line)
            if not re.match(r'HTTP/1\.[01] 200', line): raise ConnectionError('The proxy refused the connection to %s:%d (%s). Ask the proxy administrator to allow it' % (host, port, line or 'no answer'))
            return s
        if t == 'socks5':
            au = bool(px.get('user')); s.sendall(b'\x05\x02\x00\x02' if au else b'\x05\x01\x00'); m = s.recv(2)
            if len(m) < 2 or m[0] != 5 or m[1] == 0xff: raise ConnectionError('The SOCKS proxy did not accept any login method')
            if m[1] == 2:
                u, p = px['user'].encode(), (px.get('pw') or '').encode(); s.sendall(b'\x01' + bytes([len(u)]) + u + bytes([len(p)]) + p)
                if s.recv(2)[1:2] != b'\x00': raise ConnectionError('The SOCKS proxy rejected the username or password')
            hb = host.encode(); s.sendall(b'\x05\x01\x00\x03' + bytes([len(hb)]) + hb + port.to_bytes(2, 'big')); r = s.recv(10)
            if len(r) < 2 or r[1] != 0: raise ConnectionError('The SOCKS proxy refused the connection to %s:%d (code %s)' % (host, port, r[1] if len(r) > 1 else '?'))
            if r[3:4] == b'\x03' and r[4] > 3: s.recv(r[4] - 3)      # 응답 주소가 도메인이면 남은 바이트(4+1+길이+2 중 10바이트를 읽음)를 비운다
            elif r[3:4] == b'\x04': s.recv(12)
            return s
        raise ValueError('Unknown proxy type')
    except Exception:
        s.close(); raise


def http_post(url, body, headers, ctx=None, px=None, timeout=20):
    """url(http · https)로 POST 한 번. px가 있으면 proxy_sock으로 Proxy를 거친다(HTTP CONNECT 또는 SOCKS5, 그 위에 TLS).
    ctx: TLS 검증 문맥(시스템 저장소 + 신뢰할 CA). 돌려주는 값 (status, reason, body 앞부분). 연결 실패는 예외"""
    import http.client, urllib.parse
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ('http', 'https') or not u.hostname: raise ValueError('The address must start with http:// or https://')
    host, port = u.hostname, u.port or (443 if u.scheme == 'https' else 80)
    path = (u.path or '/') + ('?' + u.query if u.query else '')
    raw = proxy_sock(host, port, px or {'type': 'none'}, timeout)
    try:
        raw.settimeout(timeout)
        s = (ctx or ssl.create_default_context()).wrap_socket(raw, server_hostname=host) if u.scheme == 'https' else raw
        c = http.client.HTTPConnection(host, port, timeout=timeout); c.sock = s      # 이미 연결된 소켓을 쓴다
        h = dict(headers); h.setdefault('Host', host if port in (80, 443) else '%s:%d' % (host, port)); h['Content-Length'] = str(len(body))
        c.request('POST', path, body, h); r = c.getresponse(); return r.status, r.reason, r.read(2000)
    finally:
        try: raw.close()
        except Exception: pass


def dest(t, sr):
    """대상과 SR 번호로 올릴 폴더. 받는 서버가 정한 경로 규칙(공식 KB)을 따른다."""
    if t['kind'] == 'bc': return '/%s/%s/Files_From_Customer' % (str(t.get('site', '')).zfill(7), sr)
    if t['kind'] == 'fed': return '/' + sr
    return (t.get('path') or '/').rstrip('/') + '/' + sr


class HostKeyUnconfirmed(ValueError):
    """처음 접속하는 SFTP 서버의 호스트 키를 관리자가 아직 확인하지 않았다"""
    def __init__(self, fp, host):
        self.fp = fp; super().__init__('The SFTP host key of %s is not confirmed yet (%s). An administrator checks it against the fingerprint from the server owner and confirms it with Test in Export Requests › Settings. Nothing was sent' % (host, fp))


class Exports:
    def __init__(self, store, mailconf=lambda: {}):
        self.s, self.mailconf, self.hook = store, mailconf, None; self.dir = os.path.join(store.root, 'exports'); os.makedirs(self.dir, mode=0o700, exist_ok=True); self.lock = threading.Lock(); self.prog = {}; self.live = {}      # live: 전송 중 진행(단계 · 바이트 · 속도) — 화면 그림의 실시간 표시
        store.q('create table if not exists export(id text primary key, t real, who text, sr text, reason text, target text, items text, name text, size integer, sha text, state text, approver text, at real, note text, sent real, result text)')
        have = {x['name'] for x in store.q('pragma table_info(export)')}
        if 'upd' not in have: store.q('alter table export add column upd real default 0')
        if 'sends' not in have: store.q('alter table export add column sends integer default 0')
        if 'fail_at' not in have: store.q("alter table export add column fail_at text default ''")
        if 'route' not in have: store.q("alter table export add column route text default ''")      # RBAC 1차: 요청 때 정한 결재 경로 {"groups": 요청자 그룹, "rule": 맞은 규칙의 요청자 그룹, "appr": 승인자 그룹}. 비면 승인자 표시가 있는 사용자
        if 'w' not in have: store.q("alter table export add column w text default ''")      # 요청을 만든 세계(NSX 인스턴스) 키: 관리자가 아니면 자기 세계 요청만 본다. 예전 행('')은 첫 세계로 본다      # 실패한 단계(app · proxy · sftp · sr): 화면이 문구로 짐작하지 않게 서버가 남긴다
        # 상태가 바뀐 시각: 화면 알림(내가 마지막으로 본 뒤 바뀐 요청)에 쓴다
        store.q("create trigger if not exists export_upd after update of state on export begin update export set upd=(julianday('now')-2440587.5)*86400.0 where id=new.id; end")

    # ── 설정(관리자) ──
    def conf(self):
        c = self.s.get('export') or {}
        c.setdefault('on', 0); c.setdefault('targets', []); c.setdefault('proxy', {'type': 'none'}); c.setdefault('keep_days', 7); c.setdefault('max_mb', 10240); c.setdefault('send_hours', 24)
        return c

    def conf_public(self):
        """화면용: 암호는 빼고 저장 여부만"""
        c = json.loads(json.dumps(self.conf()))
        for t in c['targets']: t['has_pw'] = bool(t.pop('pw', '')); t['label'] = KINDS.get(t['kind'], ('',))[0]
        c['proxy']['has_pw'] = bool(c['proxy'].pop('pw', '')); return c

    def put_conf(self, b):
        old = self.conf(); n = {'on': 1 if b.get('on') else 0, 'keep_days': max(1, min(90, int(b.get('keep_days') or 7))), 'max_mb': max(10, min(20480, int(b.get('max_mb') or 10240))), 'send_hours': max(1, min(72, int(b.get('send_hours') or 24)))}
        p = b.get('proxy') or {}; t = p.get('type') or 'none'
        if t not in ('none', 'http', 'socks5'): raise ValueError('Proxy type must be None, HTTP CONNECT or SOCKS5')
        n['proxy'] = {'type': t}
        if t != 'none':
            if not p.get('host') or not str(p.get('port') or '').isdigit(): raise ValueError('Enter the proxy address and port')
            n['proxy'].update(host=okhost(p['host'], 'proxy address'), port=okport(p['port']), user=str(p.get('user') or '').strip(), pw=p.get('pw') if p.get('pw') else old['proxy'].get('pw', '') if p.get('keep_pw') and old['proxy'].get('host') == str(p['host']).strip() and str(old['proxy'].get('port')) == str(p['port']) and old['proxy'].get('user', '') == str(p.get('user') or '').strip() else '')      # 주소 · 계정이 바뀌면 저장한 암호를 새 주소로 보내지 않는다
        T = []; ob = {x['id']: x for x in old['targets']}
        for x in b.get('targets') or []:
            k = x.get('kind')
            if k not in KINDS: raise ValueError('Unknown destination type')
            i = x.get('id') or uuid.uuid4().hex[:8]; o = ob.get(i, {})
            host = KINDS[k][1] or str(x.get('host') or '').strip()
            if not host: raise ValueError('Enter the SFTP server address')
            host = okhost(host, 'SFTP server address')
            y = {'id': i, 'name': str(x.get('name') or KINDS[k][0])[:80], 'kind': k, 'host': host, 'port': okport(x.get('port') or 22), 'auth': 'ask' if k == 'fed' or x.get('auth') == 'ask' else 'saved',
                 'user': 'inbound' if k == 'fed' else str(x.get('user') or '').strip(), 'site': re.sub(r'\D', '', str(x.get('site') or '')), 'path': str(x.get('path') or '/'), 'fp': o.get('fp', '') if o.get('host') == host and int(o.get('port') or 22) == int(x.get('port') or 22) and not x.get('forget_fp') else ''}
            if x.get('fp') and not x.get('forget_fp') and str(x['fp']).strip() != o.get('fp'):      # 서버 관리자가 알려 준 지문을 관리자가 직접 넣는다
                f_ = str(x['fp']).strip()
                if not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', f_): raise ValueError('The host key fingerprint looks like SHA256: followed by 43 characters')
                y['fp'] = f_
            if k == 'bc' and not y['site']: raise ValueError('Enter the Broadcom Site ID (7 digits, add a leading 0 to a 6-digit ID)')
            if y['auth'] == 'saved':
                if not y['user']: raise ValueError('Enter the SFTP username or choose Ask at each upload')
                y['pw'] = x.get('pw') or (o.get('pw', '') if x.get('keep_pw') and o.get('host') == host and int(o.get('port') or 22) == y['port'] and o.get('user') == y['user'] else '')      # 주소 · 계정이 바뀌면 저장한 암호를 유지하지 않는다
            T.append(y)
        n['targets'] = T; self.s.put('export', n); return self.conf_public()

    # ── 연결 ──
    def _connect(self, t, pw=None, user=None, at=None, accept_fp=None):
        """at: [단계] 를 주면 실패한 곳을 적는다. Proxy를 거치면 Proxy 연결 · SSH 인사까지는 proxy, 그 뒤는 sftp"""
        at = at if at is not None else [None]
        c = self.conf(); at[0] = 'proxy' if (c['proxy'].get('type') or 'none') != 'none' else 'sftp'
        s = proxy_sock(t['host'], int(t.get('port') or 22), c['proxy'])
        tr = paramiko.Transport(s); tr.banner_timeout = 30
        try: tr.start_client(timeout=30)
        except (paramiko.SSHException, EOFError, OSError) as e:
            tr.close()
            if (c['proxy'].get('type') or 'none') != 'none':      # 실측: TLS 검사(SSL bump) Proxy는 CONNECT 200 뒤 SSH 데이터를 보면 끊는다
                raise ConnectionError('The proxy accepted the connection but closed it before the SFTP server answered (%s). A proxy that inspects TLS (SSL inspection, SSL bump) cuts SFTP. Ask the proxy administrator to exclude %s:%d from inspection (splice or tunnel)' % (neterr.why(e), t['host'], int(t.get('port') or 22)))
            raise ConnectionError('The SFTP server did not answer (%s). Check that the appliance can reach %s:%d' % (neterr.why(e), t['host'], int(t.get('port') or 22)))
        at[0] = 'sftp'
        k = tr.get_remote_server_key(); fp = 'SHA256:' + base64.b64encode(hashlib.sha256(k.asbytes()).digest()).decode().rstrip('=')
        if t.get('fp') and t['fp'] != fp: tr.close(); raise ConnectionError('The server host key changed (expected %s, got %s). Nothing was sent. Check the server or the proxy, then clear the saved key in Export Requests › Settings' % (t['fp'], fp))
        if not t.get('fp'):      # 처음 보는 서버: 관리자가 지문을 확인하기 전에는 암호를 보내지 않는다(중간자가 암호를 받고 자기 키를 고정하는 것을 막는다)
            if not accept_fp or accept_fp != fp: tr.close(); raise HostKeyUnconfirmed(fp, t['host'])
            self._pin(t['id'], fp); t = dict(t, fp=fp); self.s.audit(at[1] if len(at) > 1 else 'system', 'export.hostkey', target=t.get('name'), fp=fp)
        p = pw if pw is not None else t.get('pw', '')
        if not p: tr.close(); raise ValueError('Enter the SFTP password')
        u = user or t.get('user') or ''
        if not u: tr.close(); raise ValueError('Enter the SFTP username')
        try: tr.auth_password(u, p)
        except paramiko.AuthenticationException: tr.close(); raise PermissionError('The SFTP server rejected the username or password')
        except paramiko.BadAuthenticationType as e:
            if 'keyboard-interactive' not in (e.allowed_types or []): tr.close(); raise
            tr.auth_interactive(u, lambda title, ins, fields: [p for _ in fields])
        tr.set_keepalive(15); sf = paramiko.SFTPClient.from_transport(tr); sf.get_channel().settimeout(120)      # Proxy가 말없이 끊어도 전송이 영원히 멈추지 않게
        return tr, sf, fp

    def _pin(self, tid, fp):
        c = self.s.get('export') or {}
        for t in c.get('targets', []):
            if t['id'] == tid and not t.get('fp'): t['fp'] = fp
        self.s.put('export', c)

    def test(self, tid, pw=None, user=None, accept_fp=None, who='system'):
        """로그인까지만 확인한다. 파일은 올리지 않는다. 호스트 키를 아직 확인하지 않았으면 지문만 돌려준다(암호를 보내지 않는다)"""
        t = self.target(tid)
        try: tr, sf, fp = self._connect(t, pw, user, [None, who], accept_fp)
        except HostKeyUnconfirmed as e: return {'ok': 0, 'need_fp': e.fp, 'host': '%s:%d' % (t['host'], int(t.get('port') or 22))}
        try:
            try: sf.listdir('.'); ls = 'Directory listing allowed'
            except Exception: ls = 'Directory listing not allowed (normal for Broadcom Federal / VCF)'
        finally: tr.close()
        return {'ok': 1, 'fp': fp, 'note': ls}

    def _bc_dir(self, sf, t, sr):
        """Broadcom Support SFTP의 SR 첨부 폴더. 실측(2026-12-04, SR 37186859):
        - SFTP로 로그인하면 이미 사이트(Site ID) 폴더 안이라 최상위에 SR 번호 폴더가 바로 있다
        - 포털이 첨부로 보여 주는 곳은 <Site ID>/<SR>/files_from_customer(소문자). 서버는 대소문자를 구분한다
        SR 폴더 안의 files_from_customer를 대소문자 구분 없이 찾고, 없으면 소문자로 만든다."""
        site = str(t.get('site', '')).zfill(7)
        for c in ('/%s' % sr, '/%s/%s' % (site, sr)):
            try: names = sf.listdir(c)
            except IOError: continue
            f = next((x for x in names if x.lower() == 'files_from_customer'), None)
            if not f: sf.mkdir(c + '/files_from_customer'); f = 'files_from_customer'
            return c + '/' + f
        try: top = sorted(sf.listdir('/'))
        except Exception: top = []
        near = [x for x in top if x[:4] == sr[:4]][-10:]
        raise FileNotFoundError('The folder for SR %s was not found on the Broadcom server for this account. Check that the SR number is right and that the SR belongs to a site this account can access (newly opened SRs can take a while to appear). SR folders this account sees%s: %s' % (sr, ' (similar numbers)' if near else '', ', '.join(near or top[:15]) or 'none'))

    @staticmethod
    def _seen(sf, d):
        """폴더를 못 찾았을 때 이 계정으로 실제 보이는 폴더 이름(경로 규칙이 다를 때 원인을 가리기 위해). 각 단계 최대 15개"""
        out, parts, cur = [], [x for x in d.split('/') if x], '/'
        for k in range(len(parts) + 1):
            try: names = sorted(sf.listdir(cur))
            except Exception as e: out.append('%s: cannot list (%s)' % (cur, str(e)[:60] or type(e).__name__)); break
            out.append('%s: %s' % (cur, (', '.join(names[:15]) + (' ...' if len(names) > 15 else '')) or '(empty)'))
            if k == len(parts): break
            if parts[k] not in names: out.append('%s is not in %s' % (parts[k], cur)); break
            cur = cur.rstrip('/') + '/' + parts[k]
        try: out.append('home: %s' % sf.normalize('.'))
        except Exception: pass
        return 'Folders this account sees: ' + ' | '.join(out)

    def target(self, tid):
        t = next((x for x in self.conf()['targets'] if x['id'] == tid), None)
        if not t: raise ValueError('The destination is not registered. Ask an administrator to add it in Export Requests › Settings')
        return t

    # ── 요청 ──
    def rows(self):
        return self.s.q('select * from export order by t desc limit 500')

    def get(self, i):
        r = self.s.q('select * from export where id=?', i)
        if not r: raise ValueError('Request not found')
        return r[0]

    def new(self, who, items, sr, reason, tid, collect, w=''):
        """collect(item) → [(zip 안 이름, 디스크 경로)] 서버가 자료 종류별로 넘겨 준다."""
        c = self.conf()
        if not c['on']: raise ValueError('Export is turned off. An administrator turns it on in Export Requests › Settings')
        t = self.target(tid); sr = re.sub(r'\s', '', str(sr or ''))
        if not re.fullmatch(r'\d{8}', sr): raise ValueError('Enter the 8-digit Broadcom SR (case) number')
        if not (reason or '').strip(): raise ValueError('Enter the reason for the export')
        if not items: raise ValueError('Select the data to export')
        ro = self.route_for(who)
        if len(ro['rule']) > 1: raise ValueError('Your account is in more than one requester group (%s), so the approver cannot be decided. Ask an administrator to keep each user in one requester group (Administration › Users › Groups)' % ', '.join(ro['rule']))
        if ro['appr'] and self.stuck(ro['appr'], who): raise ValueError('No one can approve this request: the approver group (%s) has no active member with the Operator or Administrator role other than you. Ask an administrator to fix the group (Administration › Users › Groups)' % ', '.join(ro['appr']))
        # 결재 규칙이 없는 사용자(1.0.0.0 이전 흐름)는 예전처럼 요청을 만들고 승인 대기: 승인자 표시 사용자를 나중에 지정해도 된다
        i = time.strftime('%Y%m%d%H%M%S') + uuid.uuid4().hex[:4]; name = 'Lynceus-%s-%s.zip' % (sr, i)
        files = []; path = os.path.join(self.dir, i + '.zip')
        try:
            for it in items[:100]: files += [(it, a, p) for a, p in collect(it)]
            if not files: raise ValueError('The selected data has no files')
            tot = sum(os.path.getsize(p) for _, _, p in files)
            if os.path.exists(self.dir) and __import__('shutil').disk_usage(self.dir).free < tot + (1 << 30): raise ValueError('The appliance does not have enough free space to build this bundle. Delete old data in Administration › Storage & Retention')
            if tot > c['max_mb'] << 20: raise ValueError('The selected data is %d MB. The limit is %d MB per request (Export Requests › Settings)' % (tot >> 20, c['max_mb']))
            man = {'request': i, 'sr': sr, 'requested_by': who, 'reason': reason.strip()[:500], 'created': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'files': []}
            with zipfile.ZipFile(path + '.tmp', 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as z:
                seen = set()
                for it, a, p in files:
                    a = a.replace('\\', '/').lstrip('/')
                    while a in seen: a = '_' + a
                    seen.add(a); z.write(p, a, zipfile.ZIP_STORED if re.search(r'\.(tgz|gz|tar|zip|xz|bz2|zst|7z)$', a, re.I) else None); man['files'].append({'name': a, 'bytes': os.path.getsize(p), 'sha256': sha256(p), 'kind': it.get('k'), 'item': it.get('name') or it.get('id')})
                z.writestr('manifest.json', json.dumps(man, ensure_ascii=False, indent=1))
            os.replace(path + '.tmp', path); os.chmod(path, 0o600)
        finally:      # 성공 · 실패 모두: 요청을 위해 만든 임시 파일(Collections Excel 등)과 만들다 만 zip을 지운다(보존 기간 밖에 사본을 남기지 않는다)
            self._tmpclean(files)
            try: os.unlink(path + '.tmp')
            except OSError: pass
        h = sha256(path); sz = os.path.getsize(path)
        self.s.q('insert into export(id,t,who,sr,reason,target,items,name,size,sha,state,approver,at,note,sent,result,upd,w) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', i, time.time(), who, sr, reason.strip()[:500], tid, json.dumps([{'k': it.get('k'), 'id': it.get('id'), 'name': it.get('name')} for it in items]), name, sz, h, 'Requested', '', 0, '', 0, '', time.time(), w or '')
        self.s.q('update export set route=? where id=?', json.dumps(ro), i)
        self.s.audit(who, 'export.request', id=i, sr=sr, size=sz, sha=h[:16], target=t['name'], rule=','.join(ro['rule']), approver_groups=','.join(ro['appr']) or '(export approvers)')
        self.notify(self.deciders(self.get(i)), 'Export request %s (SR %s) waits for your approval' % (i, sr), 'Requested by %s\nSR %s\nReason: %s\nDestination: %s\nSize: %.1f MB\nSHA-256: %s\nFiles:\n%s\n\nApprove or reject it in Lynceus: Collected Data › Export Requests.' % (who, sr, reason.strip(), t['name'], sz / 1048576, h, '\n'.join('  %s (%d bytes)' % (f['name'], f['bytes']) for f in man['files'][:50])), 'requested', i)
        return self.get(i)

    def _tmpclean(self, files):
        tmp = os.path.join(os.path.abspath(self.dir), 'tmp')
        for _, _, p_ in files:
            if os.path.dirname(os.path.abspath(p_)) == tmp:
                try: os.unlink(p_)
                except OSError: pass

    def manifest(self, i):
        r = self.get(i); p = os.path.join(self.dir, i + '.zip')
        if not os.path.exists(p): return {'files': [], 'note': 'The bundle was deleted (%s)' % r['state']}
        with zipfile.ZipFile(p) as z: return json.loads(z.read('manifest.json'))

    def decide(self, i, who, ok, note, approver):
        """승인 · 반려. 승인자 표시가 있는 사용자만, 요청자 본인은 안 된다."""
        with self.lock:
            r = self.get(i)
            if r['state'] != 'Requested': raise ValueError('Only a request in the Requested state can be approved or rejected')
            ok_ = who != r['who'] and who in self.deciders(r); grp = self.route_of(r).get('appr')
            if not ok_:      # 2인 승인 · 결재 규칙을 우회하려는 시도도 감사 로그에 남긴다
                why = 'own request' if who == r['who'] else ('not in approver group' if grp else 'not an approver')
                self.s.audit(who, 'export.denied', id=i, sr=r['sr'], why=why, groups=grp or '')
                raise PermissionError('You cannot approve or reject your own request. Another approver must decide' if who == r['who'] else ('Only members of the approver group (%s) can approve or reject this request' % ', '.join(grp) if grp else 'Only users marked as export approvers can approve or reject (Administration › Users)'))
            p = os.path.join(self.dir, i + '.zip')
            if ok and not os.path.exists(p): raise ValueError(self.gone())
            if ok and sha256(p) != r['sha']: raise ValueError('The bundle changed after the request (SHA-256 does not match). It cannot be approved')
            self.s.q('update export set state=?, approver=?, at=?, note=? where id=?', 'Approved' if ok else 'Rejected', who, time.time(), (note or '')[:500], i)
        self.s.audit(who, 'export.approve' if ok else 'export.reject', id=i, sr=r['sr'], sha=r['sha'][:16], note=(note or '')[:200])
        self.notify([r['who']], 'Your export request %s (SR %s) was %s' % (i, r['sr'], 'approved' if ok else 'rejected'), '%s by %s.%s\n\n%s' % ('Approved' if ok else 'Rejected', who, (' Note: ' + note) if note else '', 'It can now be sent from Collected Data › Export Requests.' if ok else ''), 'approved' if ok else 'rejected', i)
        if ok and self.target(r['target'])['auth'] == 'saved': self.start(i, who)
        return self.get(i)

    def cancel(self, i, who, admin):
        r = self.get(i)
        if r['state'] not in ('Requested', 'Approved', 'Failed'): raise ValueError('This request can no longer be cancelled')
        if who != r['who'] and not admin:
            self.s.audit(who, 'export.denied', id=i, sr=r['sr'], why='cancel: not the requester'); raise PermissionError('Only the requester or an administrator can cancel')
        self.s.q('update export set state=? where id=?', 'Cancelled', i); self._drop(i); self.s.audit(who, 'export.cancel', id=i, sr=r['sr'])
        if r['state'] == 'Requested': self.notify(self.deciders(r), 'Export request %s (SR %s) was cancelled' % (i, r['sr']), 'Cancelled by %s. Nothing to approve.' % who, 'cancelled', i)
        return self.get(i)

    DONE = ('Sent', 'Rejected', 'Cancelled', 'Expired', 'Failed')

    def delete(self, ids, who):
        """끝난 요청의 기록과 남은 묶음을 지운다(관리자). 진행 중인 요청은 건너뛴다. 지운 수"""
        n = 0; done = []
        with self.lock:
            for i in ids:
                if not re.fullmatch(r'\d{14}[0-9a-f]{4}', i): continue
                r = self.s.q('select state,sr from export where id=?', i)
                if not r or r[0]['state'] not in self.DONE: continue
                self._drop(i); self.s.q('delete from export where id=?', i); n += 1; done.append(i)
        if n: self.s.audit(who, 'export.delete', n=n, ids=' '.join(done[:20]))
        return n

    def gone(self, send=False):
        if send: return 'The bundle file is no longer on the appliance: bundles are deleted %d days after the request (Export settings). Nothing was sent. Make a new export request' % self.conf()['keep_days']
        return 'The bundle file is no longer on the appliance: bundles are deleted %d days after the request (Export settings). Make a new export request' % self.conf()['keep_days']

    def _drop(self, i):
        try: os.unlink(os.path.join(self.dir, i + '.zip'))
        except FileNotFoundError: pass

    # ── 전송 ──
    def start(self, i, who, pw=None, user=None):
        r = self.get(i)
        if r['state'] not in ('Approved', 'Failed', 'Sent'):
            if r['state'] == 'Requested': self.s.audit(who, 'export.denied', id=i, sr=r['sr'], why='send before approval')
            raise ValueError('Only an approved request can be sent')
        h = self.conf()['send_hours']
        if r['at'] and time.time() > r['at'] + h * 3600: raise PermissionError('The approval is valid for %d hours after it was given (%s). It has expired, so make a new export request and have it approved again' % (h, time.strftime('%Y-%m-%d %H:%M', time.localtime(r['at']))))      # Sent도 같은 묶음(승인 때 해시 그대로)을 다시 보낼 수 있다(다른 폴더로 갔을 때 등)
        if r['approver'] and who not in (r['who'], r['approver']) and not self._is_admin(who):
            self.s.audit(who, 'export.denied', id=i, sr=r['sr'], why='send: not the requester or approver'); raise PermissionError('Only the requester, the approver or an administrator can send')
        if not os.path.exists(os.path.join(self.dir, i + '.zip')): raise ValueError(self.gone())
        t = self.target(r['target'])
        if t['auth'] == 'ask' and not pw: raise ValueError('Enter the SFTP password for this SR')
        with self.lock:
            if self.get(i)['state'] == 'Sending': raise ValueError('This request is already being sent')      # 두 번 눌러도 한 번만 보낸다
            self.s.q('update export set state=?, result=? where id=?', 'Sending', '', i); self.prog[i] = (0, r['size']); self.live[i] = {'phase': 'queued', 't0': time.time(), 'tu': 0, 'n': 0, 'm': r['size'], 'rate': 0.0, 'try': 1, 'ts': 0, 'ns': 0}
        threading.Thread(target=self._send, args=(i, who, pw, user), daemon=True).start(); return self.get(i)

    def _phase(self, i, ph, **k):
        x = self.live.get(i)
        if x is not None: x.update(k, phase=ph)

    def _tick(self, i, n, m, now=None):
        """paramiko put 콜백(조각마다). 바이트 · 전체 · 속도(0.5초 이상 간격의 지수 이동 평균)를 기록한다"""
        self.prog[i] = (n, m); x = self.live.get(i)
        if x is None: return
        now = now or time.time()
        if not x['tu'] or n < x['n']: x.update(tu=now, ts=now, ns=n, rate=0.0)      # 첫 조각 또는 다시 시도(처음부터 다시 올림)
        dt = now - x['ts']
        if dt >= 0.5:
            r_ = (n - x['ns']) / dt; x['rate'] = r_ if not x['rate'] else 0.6 * r_ + 0.4 * x['rate']; x['ts'], x['ns'] = now, n
        x['n'], x['m'] = n, m

    def live_view(self, now=None):
        """전송 중인 요청의 진행: {id: {phase, n, m, pct, rate(바이트/초), eta(초), t0, try}}. 화면이 1초마다 읽는다"""
        now = now or time.time(); out = {}
        for i, x in list(self.live.items()):
            n, m = x['n'], x['m'] or 0; up = now - x['tu'] if x['tu'] else 0
            rate = x['rate'] or (n / up if up > 0.2 else 0.0)
            out[i] = {'phase': x['phase'], 'n': n, 'm': m, 'pct': round(100.0 * n / m, 1) if m else 0.0, 'rate': round(rate), 'eta': round((m - n) / rate) if rate > 0 and m > n else None, 't0': x['t0'], 'try': x['try'], 'dest': x.get('dest', '')}
        return {'t': now, 'proxy': (self.conf()['proxy'].get('type') or 'none'), 'rows': out}

    def _is_admin(self, who):
        u = self.s.q('select role from user where name=?', who); return bool(u) and u[0]['role'] == 'admin'

    def _send(self, i, who, pw, user=None):
        r = self.get(i); t = self.target(r['target']); p = os.path.join(self.dir, i + '.zip'); res, st = '', 'Failed'; at = ['app']
        try:
            if not os.path.exists(p): raise ValueError(self.gone(True))
            self._phase(i, 'check')
            if sha256(p) != r['sha']: raise ValueError('The bundle changed after approval (SHA-256 does not match). Nothing was sent')
            self._phase(i, 'connect'); tr, sf, fp = self._connect(t, pw, user, at)
            try:
                self._phase(i, 'folder'); at[0] = 'sr'; d = self._bc_dir(sf, t, r['sr']) if t['kind'] == 'bc' else dest(t, r['sr'])
                try: sf.chdir(d)
                except IOError:
                    cur = ''
                    for part in [x for x in d.split('/') if x]:      # 받는 서버에 없는 상위 폴더도 차례로 만든다(직접 지정한 Broadcom SFTP · Federal)
                        cur += '/' + part
                        try: sf.stat(cur)
                        except IOError: sf.mkdir(cur)
                    sf.chdir(d)
                for a in range(3):
                    try: at[0] = 'sftp'; self._phase(i, 'upload', dest=d, **{'try': a + 1}); sf.put(p, r['name'], callback=lambda n, m: self._tick(i, n, m), confirm=False); break
                    except (EOFError, OSError, paramiko.SSHException):
                        if a == 2: raise
                        self._phase(i, 'retry'); time.sleep(5); tr.close(); self._phase(i, 'connect'); tr, sf, fp = self._connect(t, pw, user, at); sf.chdir(d)
                self._phase(i, 'verify')
                try: sz = sf.stat(r['name']).st_size; chk = 'size on the server %d bytes (%s)' % (sz, 'matches' if sz == r['size'] else 'DIFFERENT')
                except Exception: sz, chk = None, 'the server does not allow checking the uploaded file'
                if sz is not None and sz != r['size']: raise IOError('Upload incomplete: %s' % chk)
                st, res = 'Sent', 'Uploaded %s to %s:%s, %s. Host key %s' % (r['name'], t['host'], d, chk, fp)
            finally: tr.close()
        except Exception as e: res = str(e) or type(e).__name__
        self.s.q('update export set state=?, sent=?, result=?, sends=coalesce(sends,0)+?, fail_at=? where id=?', st, time.time() if st == 'Sent' else 0, res[:1000], 1 if st == 'Sent' else 0, '' if st == 'Sent' else at[0], i); self.prog.pop(i, None); self.live.pop(i, None)
        self.s.audit(who, 'export.send' if st == 'Sent' else 'export.fail', id=i, sr=r['sr'], sha=r['sha'][:16], n=(r.get('sends') or 0) + (1 if st == 'Sent' else 0), result=res[:200])
        self.notify([r['who'], r['approver']], 'Export %s (SR %s) %s' % (i, r['sr'], 'was uploaded to Broadcom' if st == 'Sent' else 'failed'), res + ('\n\nAdd a note to the SR that the file %s was uploaded.' % r['name'] if st == 'Sent' else ''), 'sent' if st == 'Sent' else 'failed', i)

    def sweep(self):
        """보관 기간이 지난 묶음은 지우고 기록은 남긴다."""
        lim = time.time() - 86400 * self.conf()['keep_days']
        for r in self.s.q("select id,state from export where t<? and state not in ('Expired','Cancelled','Sending')", lim):
            self._drop(r['id']); self.s.q('update export set state=? where id=?', 'Expired' if r['state'] != 'Sent' else 'Sent', r['id'])
        old = time.time() - 3600      # 재시작 · 강제 종료로 남은 임시 파일(exports/tmp, 만들다 만 *.zip.tmp)은 1시간 뒤 지운다
        for d, pat in ((os.path.join(self.dir, 'tmp'), None), (self.dir, '.zip.tmp')):
            try: L = os.listdir(d)
            except OSError: continue
            for n in L:
                f = os.path.join(d, n)
                if (pat is None or n.endswith(pat)) and os.path.isfile(f) and not os.path.islink(f):
                    try:
                        if os.path.getmtime(f) < old: os.unlink(f)
                    except OSError: pass

    # ── 알림 ──
    # ── 결재 규칙(RBAC 1차): 요청자 그룹 → 승인자 그룹 ──
    def rules(self):
        return [r for r in (self.s.get('export_rules') or []) if isinstance(r, dict) and r.get('req') and r.get('appr')]

    def put_rules(self, rules):
        have = {g['name'] for g in self.s.groups()}; R = []; seen = set()
        hooks = {h.get('id') for h in (self.s.get('notify') or {}).get('webhooks') or []}
        for x in (rules or [])[:100]:
            q = str((x or {}).get('req') or '').strip(); a = sorted({str(y).strip() for y in (x or {}).get('appr') or [] if str(y).strip()})
            if not q and not a: continue
            if not q or not a: raise ValueError('Each rule needs a requester group and at least one approver group')
            bad = [g for g in [q] + a if g not in have]
            if bad: raise ValueError('Unknown group: %s' % ', '.join(bad))
            if q in seen: raise ValueError('The requester group %s appears in more than one rule' % q)
            hk = str((x or {}).get('hook') or '')
            if hk and hk not in hooks: raise ValueError('Webhook destination not found')
            seen.add(q); R.append({'req': q, 'appr': a, 'hook': hk})
        both = sorted(u for u in {m for g in self.s.groups() if g['name'] in seen for m in g.get('members') or []} if len([g for g in self.s.groups() if g['name'] in seen and u in (g.get('members') or [])]) > 1)
        if both: raise ValueError('These users are in more than one requester group: %s. Each user must be in one requester group so that one group lead approves the request' % ', '.join(both[:10]))
        self.s.put('export_rules', R); return R

    def rule_warnings(self):
        return ['Approver group %s has no active member with the Operator or Administrator role' % a for a in sorted({a for x in self.rules() for a in x['appr']}) if self.stuck([a])]

    def route_for(self, who):
        gs = self.s.user_groups(who); hit = [r for r in self.rules() if r['req'] in gs]
        hk = sorted({r.get('hook') or '' for r in hit})      # 웹훅 목적지: 맞은 규칙이 고른 곳(여러 규칙이 다른 곳을 고르면 기본 목적지)
        return {'groups': gs, 'rule': sorted(r['req'] for r in hit), 'appr': sorted({a for r in hit for a in r['appr']}), 'hook': hk[0] if len(hk) == 1 else ''}

    def route_of(self, r):
        try: return json.loads(r.get('route') or '') or {}
        except ValueError: return {}

    def deciders(self, r):
        """이 요청을 승인 · 반려할 수 있는 사용자(요청자 제외). 결재 규칙이 맞은 요청은 승인자 그룹의 지금 구성원, 아니면 승인자 표시가 있는 사용자"""
        ap = self.route_of(r).get('appr')
        return self.eligible([u for u in self.s.group_users(ap) if u != r['who']] if ap else self.approvers(r['who']))

    def eligible(self, names):
        """승인 · 반려 API(Operator 이상)를 쓸 수 있는 사용 중인 계정만: 그룹에 Viewer · 사용 중지 계정이 있어도 결재자가 아니다"""
        ok = {u['name'] for u in self.s.users() if not u['off'] and u['role'] in ('operator', 'admin')}
        return [n for n in names if n in ok]

    def approver_groups_of(self, name):
        """이 사용자가 결재하는 승인자 그룹(규칙에 쓰인 그룹 중 결재 자격이 있는 구성원인 곳): 화면 안내용"""
        return sorted({a for x in self.rules() for a in x['appr'] if name in self.eligible(self.s.group_users([a]))})

    def stuck(self, appr, who=''):
        """승인자 그룹에 결재할 수 있는 사람이 없으면 True(요청이 멈춘다)"""
        return not self.eligible([u for u in self.s.group_users(appr) if u != who])

    def rename_group(self, old, new):
        """그룹 이름 변경을 결재 규칙과 진행 중인 요청의 경로에 반영(경로는 이름으로 저장하므로)"""
        R = [dict(x, req=new if x['req'] == old else x['req'], appr=sorted({new if a == old else a for a in x['appr']})) for x in self.rules()]      # 다른 키(hook 등)는 그대로(QA: 이름 변경이 웹훅 목적지를 지웠다)
        self.s.put('export_rules', R)
        for x in self.s.q("select id, route from export where state='Requested'"):
            ro = self.route_of(x)
            if old in (ro.get('appr') or []) + (ro.get('rule') or []) + (ro.get('groups') or []):
                for k in ('appr', 'rule', 'groups'): ro[k] = sorted({new if a == old else a for a in ro.get(k) or []})
                self.s.q('update export set route=? where id=?', json.dumps(ro), x['id'])

    def group_in_use(self, name):
        if any(name == x['req'] or name in x['appr'] for x in self.rules()): return 'an export approval rule'
        if any(name in (self.route_of(x).get('appr') or []) for x in self.s.q("select route from export where state='Requested'")): return 'a pending export request'
        return ''

    def can(self, r, who):
        return r.get('state') == 'Requested' and who != r['who'] and who in self.deciders(r)

    def approvers(self, but=''):
        return [u['name'] for u in self.s.q('select name from user where approver=1 and coalesce(off,0)=0 and name!=?', but)]

    def todo(self, me_, seen):
        """화면 알림: [내가 승인할 요청 수, 내가 마지막으로 본 뒤 결과가 바뀐 내 요청 수]"""
        a = sum(1 for r in self.s.q("select * from export where state='Requested' and who!=?", me_) if me_ in self.deciders(r))
        b = self.s.q("select count(*) n from export where upd>? and ((who=? and state in ('Approved','Rejected','Sent','Failed')) or (approver=? and state in ('Sent','Failed')))", seen or 0, me_, me_)[0]['n']
        return [a, b]

    def notify(self, users, subj, body, kind='', r=None):
        """정한 사용자(Users에 넣은 메일 주소)에게 보낸다. 그 사용자들에게 메일 주소가 없으면 Alert delivery의 받는 사람에게 보낸다."""
        if kind and self.hook:      # Settings › Alert delivery의 Webhook으로도 보낸다(고객사 메신저 · 알림 시스템)
            try:
                x = self.get(r) if isinstance(r, str) else (r or {})
                res = self.hook('export.' + kind, subj, {'id': 'export-%s-%s' % (x.get('id', ''), kind), 't': time.time(), 'export': dict({k: x.get(k) for k in ('id', 'sr', 'who', 'approver', 'state', 'name', 'size', 'sha', 'reason', 'note', 'result')}, groups=self.route_of(x).get('groups') or [], approver_groups=self.route_of(x).get('appr') or [])}, self.route_of(x).get('hook') or None)
                if res and 'not found' in str(res): self.s.audit('system', 'export.webhook.fallback', id=x.get('id', ''), result=str(res)[:300])
            except Exception: pass
        try:
            m = (self.mailconf() or {}).get('smtp') or {}      # Settings › Alert delivery의 메일 서버를 같이 쓴다
            us = [u for u in users if u]
            to = [u['email'] for u in self.s.q('select name,email from user') if u['name'] in us and (u.get('email') or '').strip()] or [x.strip() for x in str(m.get('to') or '').replace(';', ',').split(',') if x.strip()]
            if not (m.get('host') or m.get('security') == 'direct') or not to: return
            e = EmailMessage(); e['Subject'] = 'Lynceus: ' + subj[:150]; e['From'] = m.get('from') or 'lynceus@' + socket.getfqdn(); e['To'] = ', '.join(sorted(set(to))); e.set_content(body + '\n\nSent by Lynceus (Export Requests).')
            from alerts import smtp_send
            smtp_send(m, e)
        except Exception: pass
