"""의견 보내기(Send Feedback): 사용자가 쓴 의견과 화면 그림 한 장을 설정한 곳으로 보낸다.

보내는 순서(설정한 것만)
1. 의견 받는 주소(HTTPS POST, JSON + base64 그림). 반출 설정의 Proxy를 쓰도록 켜 두면 Proxy를 거친다.
   TLS는 시스템 저장소 + 관리 › 인증서의 신뢰할 CA로 검증한다.
2. 메일: 알림 발송의 SMTP 설정으로 의견 받는 메일 주소에 보낸다(그림 첨부).
3. 둘 다 없거나 둘 다 실패하면 묶음(zip: feedback.json + 그림)을 내려받아 직접 보내도록 안내한다.

보내는 것: 의견 종류 · 내용 · (적었으면) 메일 주소 · 그림, 그리고 제품 버전 · 빌드 · 크기(Form factor) · 지금 화면 이름 · 브라우저.
장비 이름 · IP · 수집한 자료는 보내지 않는다. 감사 로그에는 보낸 결과만 남기고 내용은 남기지 않는다."""
import base64, io, json, re, threading, time, uuid, zipfile
from email.message import EmailMessage
try: _VER = open(__import__('os').path.join(__import__('os').path.dirname(__import__('os').path.abspath(__file__)), '..', 'VERSION')).read().strip() or '1'
except OSError: _VER = '1'

TYPES = ('Problem', 'Compliment', 'Idea')
IMG = {'image/png': 'png', 'image/jpeg': 'jpg', 'image/bmp': 'bmp'}
MAXB = 5 << 20          # 그림 하나 5 MB
RATE = (10, 3600)       # 사용자마다 한 시간에 10건


class Feedback:
    def __init__(self, store, notify_conf, smtp_send, proxy, post, ctx):
        """notify_conf(): 알림 발송 설정(smtp), smtp_send(m, e): 메일 한 통, proxy(): 반출 Proxy 설정, post: export.http_post, ctx(): TLS 검증 문맥"""
        self.s, self.nc, self.smtp, self.proxy, self.post, self.ctx = store, notify_conf, smtp_send, proxy, post, ctx
        self.hist, self.pkg, self.lock = {}, {}, threading.Lock()

    # ── 설정(관리자): 받는 주소 · 메일 · Proxy 사용. 공개 코드이므로 기본값은 비어 있다
    def conf(self):
        c = self.s.get('feedback') or {}
        px = (self.proxy() or {}).get('type', 'none') != 'none'
        return {'url': c.get('url', ''), 'email': c.get('email', ''), 'use_proxy': c.get('use_proxy', 1 if px else 0), 'proxy': px}

    def put_conf(self, b):
        url, mail = str(b.get('url') or '').strip()[:500], str(b.get('email') or '').strip()[:200]
        if url and not re.match(r'^https?://[^\s/]+', url): raise ValueError('The feedback address must start with https:// (or http:// for a receiver inside the network)')
        if mail and not re.match(r'^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$', mail): raise ValueError('Enter one email address')
        self.s.put('feedback', {'url': url, 'email': mail, 'use_proxy': 1 if b.get('use_proxy') else 0}); return self.conf()

    def where(self):
        """화면용: 어디로 가는지(주소 자체는 보여 주지 않는다)"""
        c = self.conf(); m = (self.nc() or {}).get('smtp') or {}
        return {'url': bool(c['url']), 'email': bool(c['email'] and (m.get('host') or m.get('security') == 'direct'))}

    # ── 보내기
    def check(self, who):
        """기록하지 않고 남은 횟수만 확인한다(본문을 읽기 전에)"""
        now = time.time()
        with self.lock:
            if len([t for t in self.hist.get(who, []) if now - t < RATE[1]]) >= RATE[0]: raise ValueError('You can send up to %d feedback messages an hour. Try again later' % RATE[0])

    def limit(self, who):
        now = time.time()
        with self.lock:
            h = [t for t in self.hist.get(who, []) if now - t < RATE[1]]
            if len(h) >= RATE[0]: raise ValueError('You can send up to %d feedback messages an hour. Try again later' % RATE[0])
            h.append(now); self.hist[who] = h

    @staticmethod
    def clean(b, who):
        t = b.get('type')
        if t not in TYPES: raise ValueError('Choose a feedback type: Problem, Compliment or Idea')
        d = str(b.get('desc') or '').strip()
        if not d: raise ValueError('Enter a description')
        mail = str(b.get('email') or '').strip()[:200]
        if mail and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', mail): raise ValueError('The email address is not valid')
        shot = None; s = b.get('shot')
        if s:
            ct = str(s.get('type') or '')
            if ct not in IMG: raise ValueError('Only one PNG, JPEG or BMP file can be attached')
            raw = base64.b64decode(str(s.get('b64') or ''), validate=True)
            if len(raw) > MAXB: raise ValueError('The screenshot must be smaller than 5 MB')
            sig = {'png': raw[:8] == b'\x89PNG\r\n\x1a\n', 'jpg': raw[:3] == b'\xff\xd8\xff', 'bmp': raw[:2] == b'BM'}[IMG[ct]]
            if not sig: raise ValueError('The attached file is not a %s image' % IMG[ct].upper())
            shot = {'name': 'screenshot.' + IMG[ct], 'type': ct, 'data': raw}
        ctx = {k: str(b.get(k) or '')[:300] for k in ('page', 'browser')}
        return {'id': uuid.uuid4().hex[:12], 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), 'type': t, 'description': d[:20000], 'email': mail, 'user': who, **ctx}, shot

    def send(self, f, shot, product):
        """설정한 순서대로 보낸다. 돌려주는 값 {'sent': 'url'|'email'|'', 'errors': [...], 'pkg': id|None}"""
        c = self.conf(); errs = []; doc = dict(f, product=product)
        if c['url']:
            try:
                body = json.dumps(dict(doc, screenshot={'name': shot['name'], 'type': shot['type'], 'base64': base64.b64encode(shot['data']).decode()} if shot else None), ensure_ascii=False).encode()
                px = self.proxy() if c['use_proxy'] else None
                st, why, _ = self.post(c['url'], body, {'Content-Type': 'application/json; charset=utf-8', 'User-Agent': 'Lynceus-Feedback/' + _VER}, self.ctx(), px, 20)
                if st < 300: return {'sent': 'url', 'errors': errs, 'pkg': None, 'proxy': bool(px and px.get('type', 'none') != 'none')}
                errs.append('Feedback address answered HTTP %d %s' % (st, why))
            except Exception as x: errs.append('Feedback address: %s' % (str(x)[:160] or type(x).__name__))
        m = (self.nc() or {}).get('smtp') or {}
        if c['email'] and (m.get('host') or m.get('security') == 'direct'):
            try:
                e = EmailMessage(); e['Subject'] = 'Lynceus feedback: %s · %s' % (f['type'], f['description'].splitlines()[0][:80]); e['From'] = m.get('from') or 'lynceus@localhost'; e['To'] = c['email']
                if f['email']: e['Reply-To'] = f['email']
                e.set_content('%s\n\n%s\n' % (f['description'], '\n'.join('%s: %s' % (k, v) for k, v in [('Type', f['type']), ('From', f['email'] or '(not given)'), ('Version', product.get('version')), ('Build', product.get('build')), ('Form factor', product.get('ff')), ('Page', f['page']), ('Browser', f['browser']), ('Time (UTC)', f['time'])])))
                e.add_attachment(json.dumps(doc, ensure_ascii=False, indent=1).encode(), maintype='application', subtype='json', filename='feedback.json')
                if shot: mt, st_ = shot['type'].split('/'); e.add_attachment(shot['data'], maintype=mt, subtype=st_, filename=shot['name'])
                self.smtp(m, e); return {'sent': 'email', 'errors': errs, 'pkg': None}
            except Exception as x: errs.append('Email: %s' % (str(x)[:160] or type(x).__name__))
        return {'sent': '', 'errors': errs, 'pkg': self.package(doc, shot)}

    def package(self, doc, shot):
        """보내지 못했을 때 내려받을 묶음. 메모리에 30분만 두고, 만든 사용자만 받는다"""
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('feedback.json', json.dumps(doc, ensure_ascii=False, indent=1))
            if shot: z.writestr(shot['name'], shot['data'])
            z.writestr('README.txt', 'Lynceus feedback package\n\nThis appliance could not send the feedback by itself. Attach this zip file to an email or to your support request and send it to the person who asked for feedback.\nIt holds feedback.json (type, description, optional email, product version, build, form factor, page name and browser) and the screenshot, if one was attached. It holds no device names, IP addresses or collected data.\n')
        i = uuid.uuid4().hex
        with self.lock:
            now = time.time(); self.pkg = {k: v for k, v in self.pkg.items() if now - v[0] < 1800}; self.pkg[i] = (now, doc['user'], b.getvalue())
        return i

    def take(self, i, who):
        with self.lock: x = self.pkg.get(i)
        if not x or x[1] != who or time.time() - x[0] > 1800: raise KeyError('The feedback package has expired. Send the feedback again')
        return x[2]
