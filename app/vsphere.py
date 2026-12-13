"""vCenter 조회 전용 클라이언트(vSphere Web Services). 추가 패키지 없이 목록과 20초 실시간 성능만 읽는다."""
import re, threading, time, requests, xml.etree.ElementTree as ET
import neterr      # 연결 · TLS 실패 이유를 고정 문구로(화면 번역)
from xml.sax.saxutils import escape


TLS_CHANGED = []      # (host, 저장된 지문, 지금 본 지문) — server.tls_changed: 수락 대기 · 감사 tls.changed


class CertChanged(requests.exceptions.SSLError):
    """고정한 지문과 다른 인증서: TLS 핸드셰이크에서 끊었으므로 암호는 보내지 않았다"""


class CertChangedConn(ConnectionError):
    """같은 거부를 requests 밖(bundles.Conn 의 http.client)에서 낼 때. 이름에 CertChanged 가 들어 있어 neterr 가 같은 이유로 바꾼다"""


def hostkey(a):
    """연결 비교용 주소: 소문자, 기본 포트 :443 은 뗀다('vc.example:443' == 'vc.example')"""
    a = str(a or '').strip().lower()
    return a[:-4] if a.endswith(':443') else a


def fphex(h): h = re.sub(r'[^0-9A-Fa-f]', '', h or '').upper(); return ':'.join(h[i:i + 2] for i in range(0, len(h), 2))


def cert_changed(host, saved, seen):
    """고정한 지문(saved)과 다른 인증서(seen)를 본 순간: 수락 대기 · 감사(server.tls_changed)를 부르고 화면 문구를 돌려준다"""
    seen = fphex(seen)
    for cb in TLS_CHANGED:
        try: cb(hostkey(host), saved, seen)
        except Exception: pass
    return 'The certificate of %s has changed (saved %s, now %s), so no password was sent. An administrator verifies it and accepts it in Administration › Certificates' % (host, fphex(saved), seen)


class Pin(requests.adapters.HTTPAdapter):
    """저장할 때 사람이 확인한 인증서 지문과 다르면 접속을 거부한다(요청 · 암호를 보내기 전, TLS 단계)."""
    def __init__(self, fp): self.fp = fp; super().__init__()
    def init_poolmanager(self, *a, **k): k['assert_fingerprint'] = self.fp; super().init_poolmanager(*a, **k)
    def send(self, request, **kw):
        try: return super().send(request, **kw)
        except requests.exceptions.SSLError as e:
            m = re.search(r'Fingerprints did not match\. Expected "([0-9A-Fa-f:]+)", got "([0-9a-f]+)"', neterr._text(e))
            if not m: raise
            from urllib.parse import urlsplit
            u = urlsplit(request.url); host = (u.hostname or '') + ('' if u.port in (None, 443) else ':%s' % u.port)
            raise CertChanged(cert_changed(host, self.fp, m.group(2)), request=request) from None


def _verify():
    try:
        import certs; return certs.req_verify()
    except ImportError: return True


def peer(host):
    import socket, ssl, hashlib
    from cryptography import x509
    c = ssl._create_unverified_context()
    try:
        with socket.create_connection((host, 443), 8) as s, c.wrap_socket(s, server_hostname=host) as t: d = t.getpeercert(True)
    except OSError as e: raise ValueError('Could not connect to %s:443 (%s)' % (host, neterr.why(e)))
    x = x509.load_der_x509_certificate(d); h = hashlib.sha256(d).hexdigest().upper()
    return {'fp': ':'.join(h[i:i + 2] for i in range(0, 64, 2)), 'subject': x.subject.rfc4514_string(), 'issuer': x.issuer.rfc4514_string(), 'until': x.not_valid_after_utc.timestamp()}


def strip(e):
    for x in e.iter(): x.tag = x.tag.split('}')[-1]
    return e


SOAP_SAFE = re.compile(r'^\s*<(Retrieve\w*|Query\w*|RewindCollector)[\s>]')      # 다시 보내도 vCenter에 아무것도 더 생기거나 바뀌지 않는 읽기 호출(503 뒤 다시 보낸다)


def soap_safe(body): return bool(SOAP_SAFE.match(body))


class VC:
    def __init__(self, c):
        self.c, self.s, self.lock, self.bad, self.ctr, self.sc = c, None, threading.RLock(), 0, None, None; self.last, self.busy = 0, 0

    def _post(self, body):
        import devices; devices.hit('vc')
        c = self.s
        if c is None: raise RuntimeError('The vCenter connection was closed')
        for k in range(devices.LIMIT_TRIES + 1):      # 요청 한도(429 · 503): Retry-After(없으면 지수 + 지터)만큼 이 vCenter로 가는 요청을 모두 멈추고 다시 보낸다(QA C05)
            try:
                with devices.VC_RATE(self.c['addr']): r = c.post('https://%s/sdk' % self.c['addr'], data=('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>' % body).encode(),
                            headers={'Content-Type': 'text/xml; charset=utf-8', 'SOAPAction': 'urn:vim25/7.0'}, timeout=40)
            except requests.RequestException as e: raise neterr.again(e, 'Could not connect to %s (%s)' % (self.c['addr'], neterr.why(e))) from e
            if r.status_code not in devices.LIMIT_CODES: break
            devices.VC_RATE.limit(self.c['addr'], r.status_code, r.headers.get('Retry-After'), k)
            if r.status_code == 503 and not soap_safe(body): raise devices.VC_RATE.limited(self.c['addr'])      # QA OPS-N3: 503은 vCenter가 이미 처리했을 수 있다 — 만드는 · 바꾸는 호출(Login · CreateContainerView · CreateCollectorForEvents · DestroyView · ReadNextEvents 등)은 다시 보내지 않는다. 429는 처리하지 않았다는 뜻이라 다시 보낸다
        else: raise devices.VC_RATE.limited(self.c['addr'])
        r.close()      # QA OPS-N5: 본문은 이미 읽었다 — 오류(Fault)로 끝나도 응답이 연결을 쥐고 있지 않게(예외가 살아 있는 동안 CLOSE_WAIT로 남았다)
        if len(r.content) > 64 << 20: raise RuntimeError('The vCenter response is too large to read (over 64 MB)')      # XML 해석기 메모리 상한(libexpat CVE-2025-66382 대비)
        try: x = strip(ET.fromstring(r.content))
        except ET.ParseError: raise RuntimeError('Could not read the vCenter response (HTTP %s)' % r.status_code)
        f = x.find('.//Fault')
        if f is not None:
            d = f.find('detail'); k = d[0].tag if d is not None and len(d) else ''
            raise RuntimeError('Incorrect username or password' if 'InvalidLogin' in k else 'NotAuthenticated' if 'NotAuthenticated' in k else f.findtext('faultstring') or k)
        return x.find('Body')[0]

    def call(self, m, this, inner=''):
        from devices import call
        self.busy += 1
        try:
            with call(self.c['addr'], 'vCenter API', m): return self._call(m, this, inner)
        finally: self.busy -= 1; self.last = time.time()

    def _call(self, m, this, inner):
        typ, i = this
        with self.lock:
            for n in (0, 1):
                if not self.s: self.login()
                try: return self._post('<%s xmlns="urn:vim25"><_this type="%s">%s</_this>%s</%s>' % (m, typ, escape(i), inner, m))
                except RuntimeError as e:
                    if str(e) != 'NotAuthenticated' or n: raise
                    self.s = None

    def login(self):
        with self.lock:
            self.busy += 1; self.last = time.time()      # 로그인하는 동안 유휴 연결로 보고 끊지 않게
            try: self._login()
            finally: self.busy -= 1; self.last = time.time()

    def _login(self):
        if time.time() < self.bad: raise RuntimeError('Waiting to retry after vCenter authentication failure')
        self.s = requests.Session(); self.s.verify = _verify() if self.c.get('verify') else False      # 검증 켬: 시스템 저장소 + 신뢰할 CA 인증서
        if self.c.get('fp'): self.s.mount('https://', Pin(self.c['fp']))
        try:
            x = self._post('<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>')[0]
            self.sc = {k: (x.find(k).get('type'), x.findtext(k)) for k in ('rootFolder', 'propertyCollector', 'viewManager', 'sessionManager', 'perfManager', 'authorizationManager') if x.find(k) is not None}; self.ver = x.findtext('about/version'); self.build = x.findtext('about/build'); self.name = x.findtext('about/fullName')
            t, i = self.sc['sessionManager']; lr = self._post('<Login xmlns="urn:vim25"><_this type="%s">%s</_this><userName>%s</userName><password>%s</password></Login>' % (t, i, escape(self.c['user']), escape(self.c['pw'])))
            try: self.uname = lr.findtext('.//userName') or ''      # 'VSPHERE.LOCAL\\Administrator' 형식: 권한 검사(acctpriv.vc_check)에 쓴다
            except Exception: self.uname = ''
        except requests.RequestException as e: self._drop(); raise RuntimeError('Could not connect to %s (%s)' % (self.c['addr'], neterr.why(e)))
        except RuntimeError as e:
            self._drop()
            if 'password' in str(e): self.bad = time.time() + 120      # 반복 실패로 계정이 잠기지 않게
            raise

    def _drop(self):
        """로그인 실패: 만든 HTTP 묶음을 닫고 버린다(QA OPS-N5 — 예전에는 버리기만 해 연결이 CLOSE_WAIT로 남았다)"""
        s, self.s = self.s, None
        if s:
            import devices; devices.close_pools(s); s.close()

    def close(self, wait=3):
        """호출 중이면 잠깐 기다렸다가 끊는다. 다른 스레드가 쓰는 세션을 빼앗지 않는다.
        QA OPS-20: wait초 안에 잠금을 못 잡으면(긴 조회 중) 세션을 버리기만 하지 않고, 그 호출이 끝난 뒤 Logout 하도록 예약한다(최대 5분)"""
        got = self.lock.acquire(timeout=wait)
        if not got:
            s, sc = self.s, self.sc
            if s: threading.Thread(target=self._close_later, args=(s, sc), daemon=True, name='vc-close').start()
            return
        s, self.s = self.s, None
        self._logout(s, self.sc, got)

    def _close_later(self, s, sc):
        if not self.lock.acquire(timeout=300): return      # 5분이 지나도 호출이 안 끝났다: 그 호출이 쓰는 세션을 건드리지 않는다(vCenter 유휴 만료로 끝난다)
        if self.s is s: self.s = None; self._logout(s, sc, True); return
        self.lock.release(); self._logout(s, sc, True, own=False)      # 그 사이 다시 로그인했다: 옛 세션만 끝낸다

    def _logout(self, s, sc, got, own=True):
        try:
            if s and got and sc:
                t, i = sc['sessionManager']
                try: s.post('https://%s/sdk' % self.c['addr'], data=('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><Logout xmlns="urn:vim25"><_this type="%s">%s</_this></Logout></soapenv:Body></soapenv:Envelope>' % (t, i)).encode(), headers={'Content-Type': 'text/xml; charset=utf-8', 'SOAPAction': 'urn:vim25/7.0'}, timeout=8)
                except requests.RequestException: pass
            if s: import devices; devices.close_pools(s); s.close()      # QA OPS-N5: Session.close()만으로는 연결이 닫히지 않는다(urllib3 2.x)
        finally:
            if got and own: self.lock.release()

    def props(self, types):
        """{형식: [속성]} → {moid: {'_t': 형식, 속성: 요소}}"""
        with self.lock:
            if not self.s: self.login()
            v = self.call('CreateContainerView', self.sc['viewManager'], '<container type="%s">%s</container>%s<recursive>true</recursive>' % (*self.sc['rootFolder'], ''.join('<type>%s</type>' % t for t in types)))[0]
            try:
                ps = ''.join('<propSet><type>%s</type>%s</propSet>' % (t, ''.join('<pathSet>%s</pathSet>' % p for p in a)) for t, a in types.items())
                q = '<specSet>%s<objectSet><obj type="ContainerView">%s</obj><skip>true</skip><selectSet xsi:type="TraversalSpec"><name>v</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet></specSet><options/>' % (ps, v.text)
                r, out = self.call('RetrievePropertiesEx', self.sc['propertyCollector'], q), {}
                while len(r):
                    for o in r[0].findall('objects'): out[o.findtext('obj')] = dict({p.findtext('name'): p.find('val') for p in o.findall('propSet')}, _t=o.find('obj').get('type'))
                    k = r[0].findtext('token')
                    if not k: break
                    r = self.call('ContinueRetrievePropertiesEx', self.sc['propertyCollector'], '<token>%s</token>' % escape(k))
                return out
            finally: self.call('DestroyView', ('ContainerView', v.text))

    def objprops(self, typ, mos, paths, raw=False):
        """지정한 객체의 속성만 읽는다. 사라진 객체가 있으면 하나씩 다시 읽는다. raw: 값 대신 XML 요소(배열 · 구조 속성용)"""
        with self.lock:
            if not self.s: self.login()
            def q(L):
                o = {}
                x = '<specSet><propSet><type>%s</type>%s</propSet>%s</specSet><options/>' % (typ, ''.join('<pathSet>%s</pathSet>' % p for p in paths), ''.join('<objectSet><obj type="%s">%s</obj></objectSet>' % (typ, escape(m)) for m in L))
                r = self.call('RetrievePropertiesEx', self.sc['propertyCollector'], x)
                while len(r):      # vCenter가 나눠 보내면(token) 끝까지 읽는다. 읽지 않은 결과는 vCenter에 남는다
                    for z in r[0].findall('objects'): o[z.findtext('obj')] = {p.findtext('name'): p.find('val') if raw else p.findtext('val') for p in z.findall('propSet')}
                    k = r[0].findtext('token')
                    if not k: break
                    r = self.call('ContinueRetrievePropertiesEx', self.sc['propertyCollector'], '<token>%s</token>' % escape(k))
                return o
            try: return q(mos)
            except RuntimeError as e:
                if 'ManagedObjectNotFound' not in str(e) and 'already been deleted' not in str(e) and 'not found' not in str(e).lower(): raise
                o = {}
                for m in mos:
                    try: o.update(q([m]))
                    except RuntimeError: pass
                return o

    def inventory(self):
        o = self.props({'HostSystem': ['name', 'parent', 'summary.runtime.connectionState', 'summary.runtime.powerState', 'summary.runtime.inMaintenanceMode', 'summary.hardware.numCpuCores', 'summary.hardware.cpuMhz', 'summary.hardware.memorySize', 'summary.quickStats.overallCpuUsage', 'summary.quickStats.overallMemoryUsage', 'summary.config.product.version', 'summary.config.product.build', 'config.network.vnic'],
                        'VirtualMachine': ['name', 'runtime.host', 'runtime.powerState', 'config.template', 'guest.ipAddress', 'guest.hostName', 'guest.net', 'summary.config.numCpu', 'summary.config.memorySizeMB', 'summary.quickStats.overallCpuUsage', 'summary.quickStats.guestMemoryUsage'],
                        'ClusterComputeResource': ['name', 'parent'], 'Datastore': ['name', 'summary.capacity', 'summary.freeSpace', 'summary.type', 'summary.accessible'], 'Datacenter': ['name'], 'Folder': ['parent']})      # Datacenter · Folder: 클러스터가 속한 데이터센터(환경 지도 vCenter › 데이터센터 › 클러스터)
        tx = lambda d, k: (d[k].text or '') if d.get(k) is not None else ''
        n = lambda d, k: float(tx(d, k) or 0)
        r = {'hosts': [], 'vms': [], 'clusters': [], 'ds': []}
        def dc(m):      # 부모(클러스터 · 폴더)를 따라 올라가 데이터센터 이름. 못 찾으면 빈 값(독립 호스트의 ComputeResource 는 읽지 않는다)
            for _ in range(32):
                d = o.get(m)
                if not d: return ''
                if d['_t'] == 'Datacenter': return tx(d, 'name')
                m = tx(d, 'parent')
            return ''
        for i, d in o.items():
            if d['_t'] == 'HostSystem':
                ips = [x.text for x in d['config.network.vnic'].iter('ipAddress')] if d.get('config.network.vnic') is not None else []
                cap = n(d, 'summary.hardware.numCpuCores') * n(d, 'summary.hardware.cpuMhz'); mem = n(d, 'summary.hardware.memorySize') / 1048576
                r['hosts'].append({'mo': i, 'name': tx(d, 'name'), 'cluster': tx(o.get(tx(d, 'parent'), {}), 'name'), 'dc': dc(tx(d, 'parent')), 'ips': ips, 'state': tx(d, 'summary.runtime.connectionState'), 'mm': tx(d, 'summary.runtime.inMaintenanceMode') == 'true', 'cpu': round(100 * n(d, 'summary.quickStats.overallCpuUsage') / cap, 1) if cap else 0, 'mem': round(100 * n(d, 'summary.quickStats.overallMemoryUsage') / mem, 1) if mem else 0, 'cores': int(n(d, 'summary.hardware.numCpuCores')), 'ram': round(mem / 1024), 'ver': tx(d, 'summary.config.product.version'), 'build': tx(d, 'summary.config.product.build')})
            elif d['_t'] == 'VirtualMachine' and tx(d, 'config.template') != 'true':
                r['vms'].append({'mo': i, 'name': tx(d, 'name'), 'host': tx(d, 'runtime.host'), 'on': tx(d, 'runtime.powerState') == 'poweredOn', 'ip': tx(d, 'guest.ipAddress'), 'gh': tx(d, 'guest.hostName'), 'ips': sorted({x.text for x in d['guest.net'].iter() if x.tag.endswith('ipAddress') and x.text and ':' not in x.text})[:16] if d.get('guest.net') is not None else [], 'vcpu': int(n(d, 'summary.config.numCpu')), 'ram': int(n(d, 'summary.config.memorySizeMB')), 'mhz': int(n(d, 'summary.quickStats.overallCpuUsage')), 'mused': int(n(d, 'summary.quickStats.guestMemoryUsage'))})
            elif d['_t'] == 'ClusterComputeResource': r['clusters'].append({'mo': i, 'name': tx(d, 'name'), 'dc': dc(tx(d, 'parent'))})
            elif d['_t'] == 'Datastore': r['ds'].append({'mo': i, 'name': tx(d, 'name'), 'cap': n(d, 'summary.capacity'), 'free': n(d, 'summary.freeSpace'), 'type': tx(d, 'summary.type'), 'ok': tx(d, 'summary.accessible') == 'true'})
        return r

    HLIVE = ['summary.runtime.connectionState', 'summary.runtime.inMaintenanceMode', 'summary.quickStats.overallMemoryUsage', 'summary.hardware.memorySize', 'config.network.pnic', 'config.network.vswitch', 'config.network.proxySwitch', 'config.network.vnic', 'config.network.portgroup', 'triggeredAlarmState']      # 판정에 필요한 것만: 연결 · 메모리 · 물리 NIC 링크(스위치 업링크 구분)

    def hostlive(self, mos):
        """Health Check용: 고른 호스트의 연결 상태 · 메모리 · 물리 NIC 링크를 지금 읽는다(조회 한 번, 읽기 전용).
        {moid: {'state', 'mm', 'mem' %, 'pnic': [{'name', 'key', 'up', 'mb'}] 또는 None, 'used': 스위치 업링크 NIC 키}}"""
        o = self.objprops('HostSystem', list(mos), self.HLIVE, raw=True); r = {}
        tx = lambda d, k: (d[k].text or '') if d.get(k) is not None else ''
        n = lambda d, k: float(tx(d, k) or 0)
        for i, d in o.items():
            mem = n(d, 'summary.hardware.memorySize') / 1048576; pn, used = None, set()
            if d.get('config.network.pnic') is not None:
                pn = []
                for p in d['config.network.pnic']:
                    sp = p.find('linkSpeed'); pn.append({'name': p.findtext('device') or '', 'key': p.findtext('key') or '', 'up': sp is not None, 'mb': int(float(sp.findtext('speedMb') or 0)) if sp is not None else 0})
            for k in ('config.network.vswitch', 'config.network.proxySwitch'):
                if d.get(k) is not None: used |= {q.text for sw in d[k] for q in sw.findall('pnic') if q.text}
            sw, pgs = {}, {}      # vmk → 그 스위치의 업링크 NIC 키(표준 스위치는 포트 그룹 → vSwitch, 분산 스위치는 switchUuid)
            for sx in d.get('config.network.vswitch') or []: sw['vs:' + (sx.findtext('key') or '')] = [q.text for q in sx.findall('pnic') if q.text]
            for sx in d.get('config.network.proxySwitch') or []: sw['dv:' + (sx.findtext('dvsUuid') or '')] = [q.text for q in sx.findall('pnic') if q.text]
            kd = {p['name']: p['key'] for p in pn or []}; team = {}
            for pg in d.get('config.network.portgroup') or []:
                nm_ = pg.findtext('spec/name') or ''; pgs[nm_] = 'vs:' + (pg.findtext('vswitch') or '')
                no = pg.find('computedPolicy/nicTeaming/nicOrder')      # 표준 스위치: 실제 적용 팀 구성(active · standby). 나머지(unused)는 이 포트 그룹이 쓰지 않는다
                if no is not None: team[nm_] = [kd[x.text] for t_ in ('activeNic', 'standbyNic') for x in no.findall(t_) if x.text in kd]
            vk = {}
            for vn in d.get('config.network.vnic') or []:
                dv = vn.findtext('spec/distributedVirtualPort/switchUuid'); pgn = vn.findtext('portgroup') or ''; k = ('dv:' + dv) if dv else pgs.get(pgn)
                if k in sw: vk[vn.findtext('device') or ''] = {'up': team[pgn], 'team': 1} if not dv and team.get(pgn) is not None else {'up': sw[k], 'team': 0}      # 분산 스위치는 팀 구성을 읽지 않는다(스위치 업링크 전체)
            al = []      # vCenter 가 지금 이 호스트에 띄운 알람(빨강 · 노랑). 이름은 아래에서 한 번에 읽는다
            for a in d.get('triggeredAlarmState') or []:
                st_ = a.findtext('overallStatus') or ''
                if st_ in ('red', 'yellow'): al.append({'alarm': a.findtext('alarm') or '', 'st': st_, 't': a.findtext('time') or '', 'ack': (a.findtext('acknowledged') or '') == 'true', 'key': a.findtext('key') or ''})
            r[i] = {'valarm': al, 'vmk': vk, 'state': tx(d, 'summary.runtime.connectionState'), 'mm': tx(d, 'summary.runtime.inMaintenanceMode') == 'true', 'mem': round(100 * n(d, 'summary.quickStats.overallMemoryUsage') / mem, 1) if mem else None, 'pnic': pn, 'used': sorted(used)}
        am = sorted({a['alarm'] for z in r.values() for a in z['valarm'] if a['alarm']})
        if am:
            try: nm = self.objprops('Alarm', am, ['info.name'])
            except Exception: nm = {}
            for z in r.values():
                for a in z['valarm']: a['name'] = (nm.get(a['alarm']) or {}).get('info.name') or a['alarm']
        return r

    def open_alarms(self):
        """vCenter 가 지금 띄운 알람 전부(빨강 · 노랑): 최상위 폴더의 triggeredAlarmState 는 그 아래 모든 개체의 알람을 담는다. 알람 · 개체 이름은 한 번에 읽는다(읽기 전용)"""
        if not self.s: self.login()
        rf = self.sc['rootFolder'][1]
        o = self.objprops('Folder', [rf], ['triggeredAlarmState'], raw=True)
        val = (o.get(rf) or {}).get('triggeredAlarmState')
        L = []
        for a in (list(val) if val is not None else []):
            st_ = a.findtext('overallStatus') or ''
            if st_ not in ('red', 'yellow'): continue
            e = a.find('entity')
            L.append({'alarm': a.findtext('alarm') or '', 'st': st_, 't': a.findtext('time') or '', 'ack': (a.findtext('acknowledged') or '') == 'true',
                      'etype': e.get('type') if e is not None else '', 'mo': e.text if e is not None else ''})
        try: an = self.objprops('Alarm', sorted({x['alarm'] for x in L if x['alarm']}), ['info.name', 'info.description']) if L else {}
        except Exception: an = {}
        en = {}
        for t in sorted({x['etype'] for x in L if x['etype']}):
            try: en.update(self.objprops(t, sorted({x['mo'] for x in L if x['etype'] == t}), ['name']))
            except Exception: pass
        for x in L:
            x['name'] = (an.get(x['alarm']) or {}).get('info.name') or x['alarm']; x['desc'] = (an.get(x['alarm']) or {}).get('info.description') or ''
            x['ename'] = (en.get(x['mo']) or {}).get('name') or x['mo']
        return sorted(L, key=lambda x: (x['st'] != 'red', x['t']), reverse=False)

    def dslive(self):
        """Health Check용: 데이터스토어 접근 · 여유 공간을 지금 읽는다(vCenter 연결 확인을 겸한다)"""
        o = self.props({'Datastore': ['name', 'summary.capacity', 'summary.freeSpace', 'summary.accessible']})
        tx = lambda d, k: (d[k].text or '') if d.get(k) is not None else ''
        return [{'name': tx(d, 'name'), 'cap': float(tx(d, 'summary.capacity') or 0), 'free': float(tx(d, 'summary.freeSpace') or 0), 'ok': tx(d, 'summary.accessible') == 'true'} for d in o.values() if d['_t'] == 'Datastore']

    def nicerr(self, mo, n=3):
        """Health Check용: 호스트 물리 NIC별 drop · error 수(20초 실시간 값 n개, 기본 최근 1분). {vmnic: 합계}"""
        k = self.counters(); want = [a for a in ('net.droppedRx.summation', 'net.droppedTx.summation', 'net.errorsRx.summation', 'net.errorsTx.summation') if a in k]
        if not want: raise RuntimeError('vCenter has no NIC drop or error counters')
        q = '<querySpec><entity type="HostSystem">%s</entity><maxSample>%d</maxSample>%s<intervalId>20</intervalId><format>csv</format></querySpec>' % (escape(mo), n, ''.join('<metricId><counterId>%s</counterId><instance>*</instance></metricId>' % k[a] for a in want))
        out = {}
        for r in self.call('QueryPerf', self.sc['perfManager'], q):
            for v in r.findall('value'):
                i = v.findtext('id/instance') or ''
                if i.startswith('vmnic'): out[i] = out.get(i, 0) + sum(int(float(z)) for z in (v.findtext('value') or '').split(',') if z and float(z) > 0)
        return out

    def counters(self):
        if not self.ctr:
            t, i = self.sc['perfManager'] if self.sc else (self.login(), self.sc['perfManager'])[1]
            x = self.call('RetrievePropertiesEx', self.sc['propertyCollector'], '<specSet><propSet><type>%s</type><pathSet>perfCounter</pathSet></propSet><objectSet><obj type="%s">%s</obj></objectSet></specSet><options/>' % (t, t, i))
            self.ctr = {'%s.%s.%s' % (c.findtext('groupInfo/key'), c.findtext('nameInfo/key'), c.findtext('rollupType')): c.findtext('key') for c in x.iter('PerfCounterInfo')}
        return self.ctr

    def perf(self, typ, mos, names, n=1):
        """{moid: {이름: [값…]}} — 20초 간격 실시간 값의 합계 인스턴스"""
        k = self.counters(); ids = {k[a]: a for a in names if a in k}
        if len(mos) * len(ids) > 240:      # vCenter는 한 번에 조회할 수 있는 항목 수를 제한한다
            w, out = max(1, 240 // max(1, len(ids))), {}
            for z in range(0, len(mos), w): out.update(self.perf(typ, mos[z:z + w], names, n))
            return out
        q = ''.join('<querySpec><entity type="%s">%s</entity><maxSample>%d</maxSample>%s<intervalId>20</intervalId><format>csv</format></querySpec>' % (typ, m, n, ''.join('<metricId><counterId>%s</counterId><instance></instance></metricId>' % i for i in ids)) for m in mos)
        out = {}
        for r in self.call('QueryPerf', self.sc['perfManager'], q) if mos else []:
            d = out[r.findtext('entity')] = {'_t': (r.findtext('sampleInfoCSV') or '').split(',')[1::2]}
            for v in r.findall('value'): d[ids.get(v.findtext('id/counterId'), '?')] = [float(z) for z in (v.findtext('value') or '').split(',') if z]
        return out


    def ecats(self):
        """{이벤트 종류: category(info · warning · error · user)} — EventManager.description.eventInfo. 읽는 데 성공하면 이 vCenter 연결에서 다시 묻지 않는다(QA UX4-05).
        severity 가 없는 기본 Event 클래스의 심각도로 쓴다. 읽지 못하면 실패를 저장하지 않고(QA UX5-03) 이번 읽기는 빈 표(명시 표 chgsev.CLASS_SEV 와 낱말 규칙)로 판정하며,
        ecat_err 에 이유를 남겨 호출한 쪽이 '확인하지 못함' 으로 알린다. 다음 이벤트 읽기에서 다시 묻는다(한 번의 읽기 안에서는 한 번만)."""
        if getattr(self, 'ecat', None) is None:
            try:
                if not self.sc: self.login()
                x = self.call('RetrievePropertiesEx', self.sc['propertyCollector'], '<specSet><propSet><type>EventManager</type><pathSet>description</pathSet></propSet><objectSet><obj type="EventManager">EventManager</obj></objectSet></specSet><options/>')
                self.ecat = {d.findtext('key'): (d.findtext('category') or '').lower() for d in x.iter('eventInfo') if d.findtext('key')}; self.ecat_err = ''
            except Exception as e:
                self.ecat_err = neterr.short(e) or type(e).__name__; return {}
        return self.ecat

    def _collect(self, a, b, stop=None, prog=None, cap=100000, ent=None):
        """이벤트 수집기 하나로 시각 a~b 를 오래된 것부터 1,000건씩 읽는다(QueryEvents는 1,000건에서 잘린다). ent = (형식, moref) 이면 그 개체(recursion self)만.
        반환 (원본 이벤트 목록, 잘림 여부). 호출: CreateCollectorForEvents 1 · RewindCollector 1 · ReadNextEvents ceil(cap/1000) 이하 · DestroyCollector 1"""
        z = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
        en = '<entity><entity type="%s">%s</entity><recursion>self</recursion></entity>' % (escape(ent[0]), escape(ent[1])) if ent else ''
        flt = '<filter>%s<time><beginTime>%s</beginTime><endTime>%s</endTime></time></filter>' % (en, z(a), z(b)); r = []; cut = False
        col = self.call('CreateCollectorForEvents', ('EventManager', 'EventManager'), flt).findtext('returnval')
        try:
            self.call('RewindCollector', ('EventHistoryCollector', col))
            while True:
                pg = list(self.call('ReadNextEvents', ('EventHistoryCollector', col), '<maxCount>1000</maxCount>')); r += pg; prog and prog(len(pg))
                if len(pg) < 1000: break
                if stop and stop(): cut = cut or stop() == 'cut'; break
                if len(r) >= cap: cut = True; break     # 비정상적으로 많으면 멈춘다(화면에 표시)
        finally:
            try: self.call('DestroyCollector', ('EventHistoryCollector', col))
            except Exception: pass
        return r, cut

    def _conv(self, r, cat):
        o, X = [], '{http://www.w3.org/2001/XMLSchema-instance}type'
        for e in r:
            k = e.get(X) or ''; m = e.findtext('fullFormattedMessage') or ''
            if k in ('UserLoginSessionEvent', 'UserLogoutSessionEvent', 'SessionTerminatedEvent', 'AlarmActionTriggeredEvent', 'AlarmSnmpCompletedEvent') or not m: continue
            o.append({'t': (e.findtext('createdTime') or '')[:19], 'k': e.findtext('eventTypeId') or k, 'u': e.findtext('userName') or '', 'm': m, 'o': e.findtext('vm/name') or e.findtext('host/name') or e.findtext('computeResource/name') or '', 's': e.findtext('severity') or {'error': 'error', 'warning': 'warning'}.get(cat.get(e.findtext('eventTypeId') or k) or cat.get(k) or '', '')})      # severity 가 없으면 vCenter 가 정한 category
        return o

    def events(self, a, b, depth=0, stop=None, prog=None):
        """시각 a~b의 이벤트(화면 기간). 로그인 기록은 뺀다. 10만 건에서 멈추면 self.cut 을 올린다(화면에 표시)."""
        r, cut = self._collect(a, b, stop, prog)
        if cut and len(r) >= 100000: self.cut = getattr(self, 'cut', 0) + 1
        return self._conv(r, self.ecats() if r else {})

    def events_of(self, ent, a, b, cap, end):
        """한 개체(ent = (형식, moref))의 시각 a~b 이벤트 — Home 이 이어 둔 문제의 복구를 화면 기간 앞(틈)에서 찾을 때만(QA UX6-1).
        화면 읽기와 다른 수집기 · 상한: 최대 cap 건, end(시각)까지. 이벤트 분류표는 이미 읽은 것만 쓰고 새로 묻지 않는다.
        반환 (행 목록, 끝까지 읽었는가). 호출은 _collect 와 같다(개체 하나에 최대 3 + ceil(cap/1000))."""
        r, cut = self._collect(a, b, stop=lambda: time.time() > end and 'cut', cap=cap, ent=ent)
        return self._conv(r, getattr(self, 'ecat', None) or {}), not cut


VMC = ('cpu.usage.average', 'cpu.ready.summation', 'mem.usage.average', 'net.received.average', 'net.transmitted.average', 'net.droppedRx.summation', 'net.droppedTx.summation', 'disk.maxTotalLatency.latest')
