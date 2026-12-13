"""알림: 개체 · 메트릭 조건을 서버가 판정하고 메일 · syslog · 웹훅으로 보낸다.
조건은 그 개체를 읽고 있는 동안(실시간 화면 · 보드 · 기간 수집) 판정한다. 아무도 보지 않을 때 감시하려면 기간 수집을 켠다."""
import urllib.parse, hashlib, hmac, json, os, re, secrets, smtplib, socket, ssl, threading, time, urllib.error, urllib.request
from email.message import EmailMessage

OPS = {'>': lambda v, x: v > x, '<': lambda v, x: v < x, '>=': lambda v, x: v >= x, '<=': lambda v, x: v <= x}
SEVS = ('info', 'warning', 'critical')      # 규칙 심각도. 예전 규칙(심각도 없음)은 warning
# 화면 · 메일 · syslog · 웹훅에 보이는 이름. 저장하는 상태 키(fired · cleared · unread)와 웹훅 JSON state 값은 그대로 둔다(호환)
STATE_TXT = {'fired': 'Triggered', 'cleared': 'Cleared', 'unread': 'Not monitored'}
OPTXT = {'>': 'is above', '<': 'is below', '>=': 'is at least', '<=': 'is at most'}



def wlink(obj):
    """알림 링크의 세계 표시(!w=키): NSX 가 여럿이면 그 개체의 세계로 열리게(D-1). 하나면 빈 글"""
    try:
        import world
        h = world.HUB()
        return '!w=' + (world.of_ids([obj], h) or '1') if h is not None and world.active(h) else ''
    except Exception: return ''


LOCAL_OK = False      # 시험 전용(시험 코드가 프로세스 안에서 True 로 바꾼다): 루프백 수신기로 웹훅 동작을 시험할 때. 설정 · 환경 변수로는 바꿀 수 없다


def public_host(h):
    """웹훅 · 반출 대상이 이 어플라이언스 자신(루프백 · 링크 로컬 · 0.0.0.0)이 아닌지. 이름은 풀어서 모든 주소를 본다(E4-10)"""
    import ipaddress
    if not h: return False
    if LOCAL_OK: return True
    try: ips = {a[4][0] for a in socket.getaddrinfo(h, None)}
    except OSError: return True      # 풀리지 않는 이름은 보내기 단계에서 실패한다
    for a in ips:
        x = ipaddress.ip_address(a.split('%')[0])
        if x.is_loopback or x.is_link_local or x.is_unspecified or (x.version == 6 and x.ipv4_mapped and (x.ipv4_mapped.is_loopback or x.ipv4_mapped.is_link_local)): return False
    return True

class NeedConfirm(ValueError):
    """뜻 없는 조건(늘 참 · 늘 거짓): 사용자가 확인해야 저장한다"""
    def __init__(self, warn, suggest=None):
        super().__init__('; '.join(warn)); self.warn, self.suggest = warn, suggest


OLDLOAD = 'CPU load (1 min)/core %'      # collect.OLDLOAD 와 같은 이름(Lynceus 1.0.0.0 전 NSX Manager 지표)


def is_pct(metric):
    m = str(metric or '')
    if m.startswith('@'): return m[1:] in ('DPDK core', 'Service core', 'Disk', 'CPU · Memory', 'Utilization', 'SNAT usage')
    return m.endswith('%') and m != OLDLOAD      # 예전 load 지표는 100을 넘을 수 있다


def check(metric, op, val, kind=''):
    """조건 검사 → {'warn': [이유], 'suggest': NSX 기준(Edge 서비스 · DPDK 코어 등) 또는 None}.
    모든 메트릭은 0 이상이다(사용률 · 개수 · 초당 값 · 지연). 사용률(%)은 100 이하"""
    W, v = [], float(val)
    if op == '>=' and v <= 0: W.append('Always true: every value is 0 or more, so this rule is triggered as soon as the object is read')
    elif op == '>' and v < 0: W.append('Always true: every value is above a negative number')
    elif op == '<' and v <= 0: W.append('Never true: no value is below 0')
    elif op == '<=' and v < 0: W.append('Never true: no value is at most a negative number')
    if is_pct(metric):
        if (op == '>' and v >= 100) or (op == '>=' and v > 100): W.append('Never true: a percentage cannot go above 100%')
        elif (op == '<' and v > 100) or (op == '<=' and v >= 100): W.append('Always true: a percentage is never above 100%')
    sg = None
    try:
        import nsxdefs
        k = nsxdefs.key_of(metric, kind)
        if k: L = nsxdefs.DEFS.lim(k); sg = {'key': k, 'w': L['w'], 'b': L['b'], 'src': L['src'], 'text': L['text'], 'levels': L['levels']}
    except Exception: sg = None
    return {'warn': W, 'suggest': sg}



def _mx(domain, timeout=5):
    """도메인의 메일 서버(MX) 목록, 우선순위 순. 외부 모듈 없이 /etc/resolv.conf의 DNS 서버에 직접 묻는다. MX가 없으면 도메인 자신(A 레코드)"""
    import random, struct
    ns = []
    try: ns = [l.split()[1] for l in open('/etc/resolv.conf') if l.startswith('nameserver')]
    except OSError: pass
    q = struct.pack('>HHHHHH', random.randint(0, 65535), 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(p)]) + p.encode() for p in domain.split('.')) + b'\x00' + struct.pack('>HH', 15, 1)
    def name(b, o):
        out, j = [], None
        while True:
            l = b[o]
            if l == 0: o += 1; break
            if l & 0xc0 == 0xc0:
                if j is None: j = o + 2
                o = ((l & 0x3f) << 8) | b[o + 1]; continue
            out.append(b[o + 1:o + 1 + l].decode(errors='replace')); o += 1 + l
        return '.'.join(out), (j if j is not None else o)
    for n in ns[:3]:
        try:
            with socket.socket(socket.AF_INET6 if ':' in n else socket.AF_INET, socket.SOCK_DGRAM) as k:
                k.settimeout(timeout); k.sendto(q, (n, 53)); b = k.recv(4096)
            an = struct.unpack('>H', b[6:8])[0]; o = 12; _, o = name(b, o); o += 4; R = []
            for _ in range(an):
                _, o = name(b, o); t, _, _, ln = struct.unpack('>HHIH', b[o:o + 10]); o += 10
                if t == 15: pr = struct.unpack('>H', b[o:o + 2])[0]; h, _ = name(b, o + 2); R.append((pr, h))
                o += ln
            return [h for _, h in sorted(R)] or [domain]
        except Exception: continue
    return [domain]


def _vctx():
    """검증하는 TLS: 시스템 기본 저장소 + 관리 › 인증서의 신뢰할 CA 인증서"""
    try:
        import certs; return certs.client_ctx()
    except ImportError: return ssl.create_default_context()


def smtp_send(m, e):
    """메일 한 통. m['security'] == 'direct'이면 메일 서버 없이 받는 사람 도메인의 MX로 25번 포트에 직접 전달한다(상대가 지원하면 STARTTLS)"""
    if m.get('security') != 'direct':
        sec, port = m.get('security', 'starttls'), int(m.get('port') or (465 if m.get('security') == 'ssl' else 25))
        S = smtplib.SMTP_SSL(m['host'], port, timeout=15, context=_vctx()) if sec == 'ssl' else smtplib.SMTP(m['host'], port, timeout=15)
        with S:
            if sec == 'starttls': S.starttls(context=_vctx())
            if m.get('user'): S.login(m['user'], m.get('password', ''))
            S.send_message(e)
        return
    to = [x.strip() for x in str(e['To']).split(',') if x.strip()]; bad = []
    for dom in sorted({x.rsplit('@', 1)[-1].lower() for x in to}):
        rc = [x for x in to if x.lower().endswith('@' + dom)]; err = ''
        for h in _mx(dom)[:3]:
            try:
                with smtplib.SMTP(h, 25, timeout=20, local_hostname=socket.getfqdn()) as S:
                    S.ehlo()
                    if S.has_extn('starttls'):
                        c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE      # 기회적 암호화: 인증서 이름이 달라도 평문보다 낫다
                        S.starttls(context=c); S.ehlo()
                    S.send_message(e, to_addrs=rc)
                err = ''; break
            except Exception as x: err = '%s: %s' % (h, str(x)[:100] or type(x).__name__)
        if err: bad.append('%s (%s)' % (dom, err))
    if bad: raise ConnectionError('Direct delivery failed for ' + '; '.join(bad) + '. Outbound TCP 25 may be blocked, or the mail server may not accept mail from this appliance. Use the company mail relay instead')

class Alerts:
    def __init__(self, store, conf):
        """conf(): 발송 설정 {'smtp': {...}, 'syslog': {...}, 'webhook': {...}}"""
        self.s, self.conf, self.lock, self.st, self._r = store, conf, threading.Lock(), {}, None
        self.proxy = lambda: None; self.post = None; self.pxd = None      # 서버가 채운다: Proxy 설정(반출과 같은 것), Proxy를 거치는 POST(export.http_post), 비밀이 거쳐 갈 Proxy(server.hook_pxd)
        self._last, self._sem = {}, threading.BoundedSemaphore(4)      # 규칙 · 상태별 마지막 발송 시각, 동시에 보내는 수
        store.q('create table if not exists arule(id text primary key, obj text, name text, metric text, op text, val real, hold integer, who text, t real, enabled integer)')
        store.q('create table if not exists aevent(id integer primary key autoincrement, t real, rule text, obj text, name text, metric text, op text, val real, value real, state text, sent text)')
        # Lynceus 1.0.0.0: 규칙 심각도(Info · Warning · Critical). 예전 규칙과 기록은 Warning(그전에는 모두 Critical로 보였다)
        for tb in ('arule', 'aevent'):
            if 'sev' not in {c['name'] for c in store.q('pragma table_info(%s)' % tb)}: store.q("alter table %s add column sev text default 'warning'" % tb)
            store.q("update %s set sev='warning' where sev is null or sev not in ('info','warning','critical')" % tb)
        # 1.0.0.0 RBAC: 규칙마다 웹훅 목적지(추가 목적지 id, 비우면 기본 웹훅)
        if 'hook' not in {c['name'] for c in store.q('pragma table_info(arule)')}: store.q("alter table arule add column hook text default ''")
        # 1.4.1: Edge 코어 지표 이름 변경(Core N % → DPDK core N %) — 저장된 조건을 새 이름으로
        for x in store.q("select id, metric from arule where metric like 'Core %' or metric like 'slowpath Core %' or metric='@Datapath core'"):
            m = x['metric']; m = '@DPDK core' if m == '@Datapath core' else re.sub(r'^Core (\d+) %$', r'DPDK core \1 %', re.sub(r'^slowpath Core (\d+) pps$', r'DPDK core \1 slowpath pps', m))
            store.q('update arule set metric=? where id=?', m, x['id'])

    # ── 조건
    def rules(self):
        if self._r is None: self._r = self.s.q('select * from arule order by t')
        return self._r

    def add(self, who, obj, name, metric, op, val, hold, sev='warning', confirm=False, kind=''):
        """규칙 하나. 늘 참 · 늘 거짓인 조건은 confirm 없이 저장하지 않는다(NeedConfirm)"""
        if op not in OPS: raise ValueError('Condition must be one of > < >= <=')
        try: val = float(val)
        except (TypeError, ValueError): raise ValueError('Enter a number for the value')
        if val != val or val in (float('inf'), float('-inf')): raise ValueError('Enter a number for the value')
        sev = str(sev or 'warning').lower()
        if sev not in SEVS: raise ValueError('Severity must be Info, Warning or Critical')
        c = check(metric, op, val, kind)
        if c['warn'] and not confirm: raise NeedConfirm(c['warn'], c['suggest'])
        i = secrets.token_hex(5); self.s.q('insert into arule(id, obj, name, metric, op, val, hold, who, t, enabled, sev) values(?,?,?,?,?,?,?,?,?,?,?)', i, str(obj), str(name)[:200], str(metric)[:200], op, val, max(0, min(3600, int(hold or 0))), who, time.time(), 1, sev); self._r = None; return i

    def delete(self, i): self.s.q('delete from arule where id=?', i); self.st.pop(i, None); self._r = None

    def set_hook(self, i, hook): self.s.q('update arule set hook=? where id=?', str(hook or ''), i); self._r = None

    def enable(self, i, on): self.s.q('update arule set enabled=? where id=?', 1 if on else 0, i); self.st.pop(i, None); self._r = None

    def active(self, stale=120):
        self.sweep(stale); return {i: z for i, z in self.st.items() if z.get('on')}

    def sweep(self, stale=120):
        """켜진 알림의 개체를 더 읽지 않으면(실시간 화면 · 보드 · 수집이 끝남) 한 번 기록하고 끈다"""
        now = time.time(); R = {r['id']: r for r in self.rules()}
        for i, z in list(self.st.items()):
            if z.get('on') and now - z.get('t', 0) >= stale:
                z['on'], z['since'] = False, None
                r = R.get(i)
                if r: self._event(r, now, z.get('v') if isinstance(z.get('v'), (int, float)) else 0, 'unread')

    def now(self, i, stale=120):
        z = self.st.get(i) or {}
        return z.get('v') if time.time() - z.get('t', 0) < stale else None

    def events(self, n=500): return self.s.q('select * from aevent order by t desc limit ?', n)

    def delete_events(self, ids=None, all_=False):
        """알림 기록 지우기(관리자 · 감사 기록은 서버가 남긴다). 지운 건수를 돌려준다"""
        if all_:
            n = (self.s.q('select count(*) n from aevent') or [{'n': 0}])[0]['n']; self.s.q('delete from aevent'); return n
        L = sorted({int(i) for i in ids or [] if str(i).lstrip('-').isdigit()})[:5000]; n = 0
        for k in range(0, len(L), 500):
            part = L[k:k + 500]; q = ','.join('?' * len(part))
            n += (self.s.q('select count(*) n from aevent where id in (%s)' % q, *part) or [{'n': 0}])[0]['n']
            self.s.q('delete from aevent where id in (%s)' % q, *part)
        return n

    # ── 판정: 값이 들어올 때마다(그 개체를 읽는 곳에서 부른다)
    def feed(self, obj, t, values):
        """실시간 표본마다 불린다(서버는 이벤트 루프 밖 DB 풀에서 기록 저장과 함께 부른다). 조건은 메모리에 두고 개체별로 찾는다"""
        R = self.rules()
        if getattr(self, '_bmr', None) is not R:
            m = {}
            for r in R: m.setdefault(r['obj'], []).append(r)
            self._bm, self._bmr = m, R
        for r in [r for r in self._bm.get(obj, ()) if r['enabled']]:
            if r['metric'].startswith('@'):
                from collect import mgroup
                g = [z for k, z in values.items() if isinstance(z, (int, float)) and mgroup(k) == r['metric'][1:] and k != 'vCPUs']      # vCPU 수는 System load 묶음의 기준선이지 값이 아니다
                v = (max(g) if r['op'] in ('>', '>=') else min(g)) if g else None
            else:
                v = values.get(r['metric'])
                if v is None and r['metric'] == OLDLOAD:      # Lynceus 1.0.0.0 전 Manager load 지표로 만든 규칙: 새 값에서 같은 식으로 계산
                    from collect import oldload
                    v = oldload(values)
            if not isinstance(v, (int, float)): continue
            z = self.st.setdefault(r['id'], {'since': None, 'on': False, 'v': None}); z['v'] = v; z['t'] = time.time(); hit = OPS[r['op']](v, r['val'])
            if hit:
                z['since'] = z['since'] or t
                if not z['on'] and t - z['since'] >= r['hold']: z['on'] = True; self._event(r, t, v, 'fired')
            else:
                if z['on']: self._event(r, t, v, 'cleared')
                z['since'], z['on'] = None, False

    def _event(self, r, t, v, state):
        try: eid = self.s.x('insert into aevent(t,rule,obj,name,metric,op,val,value,state,sent,sev) values(?,?,?,?,?,?,?,?,?,?,?)', t, r['id'], r['obj'], r['name'], r['metric'], r['op'], r['val'], v, state, 'Sending', r.get('sev') or 'warning')      # 새 행 번호를 바로 받는다(다시 찾는 SELECT 없음)
        except Exception as e:      # 디스크가 가득 차 기록을 못 남겨도 알림은 보낸다
            eid = None; getattr(self.s, 'disk_error', lambda e: None)(e)
        k_ = (r['id'], state); last = self._last.get(k_, 0); self._last[k_] = time.time()
        if time.time() - last < 60:
            if eid: self.s.q('update aevent set sent=? where id=?', 'Not sent: the same rule sent a notification less than 60 s ago', eid)
            return      # 값이 기준 근처를 오가도 알림이 쏟아지지 않게
        def run():
            with self._sem: self._send_bg(eid, dict(r), t, v, state)
        threading.Thread(target=run, daemon=True).start()

    def _send_bg(self, eid, r, t, v, state):
        res = self.send(self.text(r, t, v, state), r, state, {'id': eid, 't': t, 'value': v})
        if eid:
            try: self.s.q('update aevent set sent=? where id=?', res or 'No delivery is set up (Administration › Settings › Alert delivery)', eid)
            except Exception: pass

    @staticmethod
    def text(r, t, v, state):
        when = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)); z = time.strftime('%z'); sv = str(r.get('sev') or 'warning').upper()
        head = {'fired': '%s TRIGGERED' % sv, 'cleared': 'CLEARED', 'unread': 'NOT MONITORED'}.get(state, state.upper())
        if state == 'unread': return '%s %s · %s %s %s (last value %s). Nobody is reading this object any more, so the condition is no longer checked. %s UTC%s:%s' % (head, r['name'], r['metric'], r['op'], r['val'], round(v, 3), when, z[:3], z[3:])
        return '%s %s · %s %s %s (now %s) at %s UTC%s:%s%s' % (head, r['name'], r['metric'], r['op'], r['val'], round(v, 3), when, z[:3], z[3:], (', held for %d s' % r['hold']) if state == 'fired' and r['hold'] else '')

    # ── 발송
    def send(self, text, r=None, state='test', ev=None, only=None, dest=None):
        c = self.conf() or {}; out = []
        m = c.get('smtp') or {}
        if (m.get('host') or m.get('security') == 'direct') and m.get('to') and only in (None, 'smtp'):
            try:
                e = EmailMessage(); e['Subject'] = 'Lynceus: ' + text[:150]; e['From'] = m.get('from') or 'lynceus@localhost'; e['To'] = ', '.join(x.strip() for x in str(m['to']).replace(';', ',').split(',') if x.strip()); e.set_content(text + '\n\nSent by Lynceus. The rule is checked while the object is being read (live view, board or collection).')
                smtp_send(m, e)
                out.append('Email sent')
            except Exception as x: out.append('Email failed: %s' % (str(x)[:120] or type(x).__name__))
        y = c.get('syslog') or {}
        if y.get('host') and only in (None, 'syslog'):
            try:
                rs = str((r or {}).get('sev') or 'warning')      # syslog 심각도: Critical 2(crit) · Warning 4(warning) · Info 6, 해소 · 감시 중단 5(notice)
                pri = '<%d>' % (8 * 16 + ({'critical': 2, 'warning': 4, 'info': 6}.get(rs, 4) if state == 'fired' else 5 if state in ('cleared', 'unread') else 6))
                msg = '%s1 %s %s Lynceus - alert - %s' % (pri, time.strftime('%Y-%m-%dT%H:%M:%S%z'), socket.gethostname(), re.sub(r'[\r\n\x00]+', ' ', str(text)))      # 장비 글에 든 줄바꿈으로 다른 syslog 줄을 꾸며 넣지 못하게(E4-08)
                port = int(y.get('port') or 514)
                if y.get('proto') == 'tcp':
                    with socket.create_connection((y['host'], port), timeout=10) as k: k.sendall((msg + '\n').encode())
                else:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as k: k.sendto(msg.encode(), (y['host'], port))
                out.append('Syslog sent')
            except Exception as x: out.append('Syslog failed: %s' % (str(x)[:120] or type(x).__name__))
        if only in (None, 'webhook'):      # dest: 추가 목적지 id(알림 규칙 · 반출 결재 규칙이 고른 곳). 비우면 기본 목적지
            d = dest or (r or {}).get('hook') or ''
            w = next((x for x in c.get('webhooks') or [] if x.get('id') == d), None) if d else None
            fb = bool(d) and w is None      # 고른 목적지가 지워졌으면 기본 목적지로 대신 보내고 결과 · 감사에 남긴다
            if w is None: w = c.get('webhook') or {}
            if w.get('url'): out.append(('Destination %s not found, sent to the default webhook instead: ' % d if fb else '') + self.hook(w, text, r, state, ev))
            elif fb: out.append('Destination %s not found and no default webhook is set: not sent' % d)
        return ' · '.join(out)

    # ── 웹훅: 형식(JSON · Slack · Teams), 인증 헤더, HMAC 서명, 재시도
    @staticmethod
    def payload(w, text, r, state, ev):
        r, ev = r or {}, ev or {}; t = ev.get('t') or time.time(); host = socket.gethostname()
        base = (w.get('link') or '').rstrip('/') or 'https://%s' % host
        link = '%s/#obj/%s/live%s' % (base, r['obj'], wlink(r['obj'])) if r.get('obj') else base + ('/#exp' if str(state).startswith('export.') else '/#cert' if str(state).startswith('cert.') else '/#alerts')
        rs = str(r.get('sev') or 'warning') if r else 'warning'
        sev = {'fired': rs, 'cleared': 'ok', 'unread': 'warning', 'test': 'info', 'export.failed': 'warning', 'export.rejected': 'warning', 'export.sent': 'ok', 'cert.expiring': 'warning', 'cert.expired': 'critical'}.get(state, 'info')
        old = {'fired': ('critical', 'Alert fired'), 'unread': ('warning', 'Alert no longer read')}.get(state)      # 1.x 수신 측 호환: 예전 severity · title
        title = {'fired': 'Alert triggered (%s)' % rs.capitalize(), 'cleared': 'Alert cleared', 'unread': 'Alert not monitored', 'test': 'Test message', 'export.requested': 'Export waits for approval', 'export.approved': 'Export approved', 'export.rejected': 'Export rejected', 'export.sent': 'Export uploaded to Broadcom', 'export.failed': 'Export upload failed', 'export.cancelled': 'Export cancelled', 'cert.expiring': 'Web certificate expires soon', 'cert.expired': 'Web certificate expired'}.get(state, state)
        fmt = w.get('format') or 'json'
        if fmt == 'slack': return {'text': '%s: %s <%s|Open in Lynceus>' % (title, text, link)}
        if fmt == 'teams':
            return {'@type': 'MessageCard', '@context': 'https://schema.org/extensions', 'summary': 'Lynceus ' + title, 'themeColor': {'critical': 'C0392B', 'ok': '2F8F5B', 'warning': 'D68910', 'info': '2E6DA4'}.get(sev, '1B3A5C'),
                    'title': 'Lynceus · ' + title, 'text': text, 'potentialAction': [{'@type': 'OpenUri', 'name': 'Open in Lynceus', 'targets': [{'os': 'default', 'uri': link}]}]}
        return {'source': 'Lynceus', 'appliance': host, 'event_id': ev.get('id') or 'test-%d' % int(t), 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t)),
                'state': state, 'severity': sev, 'title': title, 'text': text, 'url': link,
                'rule': {'id': r.get('id'), 'metric': r.get('metric'), 'condition': r.get('op'), 'threshold': r.get('val'), 'hold_s': r.get('hold'), 'severity': rs} if r else None,
                'object': {'id': r.get('obj'), 'name': r.get('name')} if r else None, 'value': ev.get('value'), 'export': ev.get('export'),
                **({'compat': {'severity': old[0], 'title': old[1]}} if old else {})}

    def hook(self, w, text, r, state, ev):
        # 저장한 인증 값 · 서명 비밀은 저장할 때의 Proxy로만(QA 재검 N-3): Settings › Proxy를 나중에 바꾸면 http:// 웹훅은 보내지 않는다
        # 1.0.0.1에서 저장한 웹훅(pxd 없음)은 저장할 때의 Proxy를 모른다: Proxy를 거치는 http라면 보내지 않는다(SEC2-N5)
        if (w.get('token') or w.get('secret')) and self.pxd and self.pxd(w, self.proxy() if self.proxy else None) != w.get('pxd', ''):
            return 'Webhook not sent: the proxy changed after the authentication values were saved. Enter them again in the webhook settings'
        body = json.dumps(self.payload(w, text, r, state, ev), ensure_ascii=False).encode()
        h = {'Content-Type': 'application/json; charset=utf-8', 'User-Agent': 'Lynceus-Webhook/1.0', 'X-Lynceus-Event': state}
        if w.get('header') and w.get('token'): h[w['header']] = w['token']
        if w.get('secret'): h['X-Lynceus-Signature'] = 'sha256=' + hmac.new(w['secret'].encode(), body, hashlib.sha256).hexdigest()
        ctx = _vctx()      # 시스템 저장소 + 신뢰할 CA 인증서(관리 › 인증서)
        if w.get('insecure'): ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        last = ''
        for n, wait in enumerate((0, 2, 5)):          # 네트워크 오류 · 5xx 는 두 번 더 보낸다
            time.sleep(wait)
            try:
                px = self.proxy() if w.get('proxy') else None
                if not public_host(urllib.parse.urlsplit(w['url']).hostname): return 'Webhook not sent: the address points to this appliance (loopback, link-local or unspecified)'      # E4-10: 장비 안 서비스(내장 AI 127.0.0.1:8081 · Lynceus 자신)로 요청을 보내지 못하게
                if px and px.get('type', 'none') != 'none' and self.post:      # 웹훅도 반출과 같은 Proxy를 거친다(설정에서 켠 경우)
                    st, why, _ = self.post(w['url'], body, h, ctx, px, 15)
                    if st >= 400: raise urllib.error.HTTPError(w['url'], st, why, None, None)
                    return 'Webhook sent through the proxy (HTTP %d%s)' % (st, ', try %d' % (n + 1) if n else '')
                if urllib.parse.urlsplit(w['url']).scheme.lower() not in ('http', 'https'): return 'Webhook not sent: only http and https addresses are allowed'      # C-05
                class _NoRedir(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, *a, **k): return None
                with urllib.request.build_opener(_NoRedir, urllib.request.HTTPSHandler(context=ctx)).open(urllib.request.Request(w['url'], body, h), timeout=15) as x: return 'Webhook sent (HTTP %d%s)' % (x.status, ', try %d' % (n + 1) if n else '')
            except urllib.error.HTTPError as x:
                last = 'HTTP %d %s' % (x.code, x.reason)
                if x.code < 500: break
            except Exception as x: last = str(getattr(x, 'reason', '') or x)[:120] or type(x).__name__
        return 'Webhook failed: %s' % last

