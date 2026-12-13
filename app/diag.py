"""현황 점검, 통신 진단, 세션 검색, TEP MTU 시험, Traceflow, TCP 분석."""
import concurrent.futures as cf, ipaddress as ipa, re, secrets, threading, time, urllib.parse
import analyzer, bridgediag, hclive, inspect_ as V
from devices import js, num, retry_left



TEP_PART = 'Some TEP tunnel lines could not be read, so those tunnels are not judged: %s'      # QA OPS12-N5 (diag · objparse 공용 문장)


def ipq(v, what):
    """입력한 IP를 확인한다. 비었거나 틀리면 무엇을 고치면 되는지 알려 준다."""
    v = (v or '').strip()
    if not v: raise ValueError('Enter the %s' % what)
    try: return str(ipa.ip_address(v))
    except ValueError: raise ValueError('%s is not a valid IP address: %s' % (what, v))

def tzs(t, fmt):
    """어플라이언스 시각에 시간대를 붙인다(화면은 브라우저 시간대라서, 붙이지 않으면 두 시각이 다른 시간대로 섞여 보인다)"""
    lt = time.localtime(t); z = time.strftime('%z', lt)
    return time.strftime(fmt, lt) + ' UTC%s:%s' % (z[:3], z[3:])


def walk(t):
    for k in ('mgr', 'edges', 'hosts'):
        s = list(t[k])
        while s: x = s.pop(); yield x; s += x.get('children', [])


LBC_MAX, LBC_ROWS = 200, 500      # lbcache: Edge 하나에서 상태를 읽는 LB 수, 보여 주는 문제 행 수


def lbcache(f, names):
    """NSX가 모아 둔 LB 상태에서 Up이 아닌 가상 서버와 Pool 멤버만. 점검하는 Edge의 LB만 읽는다."""
    with f.hlocks['lbc']:
        t, o = f.topo(), []; nv = {x['path']: x.get('display_name', '') for x in t.vs + t.pool}
        def one(l):
            try: j = f.nsx.get('/policy/api/v1%s/detailed-status?source=cached' % l['path'])
            except Exception as e: return [(None, 'error', (l['display_name'], str(e)[:160] or type(e).__name__))]      # 읽지 못한 LB는 문제 없음으로 치지 않는다
            q = []
            for r in j.get('results', []):
                q += [(v['status'], 'Virtual server', (l['display_name'], nv.get(v.get('virtual_server_path'), ''))) for v in r.get('virtual_servers', []) if v.get('status') not in ('UP', 'DISABLED')]
                q += [(m.get('status'), 'Pool member', (l['display_name'], '%s %s:%s' % (nv.get(p.get('pool_path'), ''), m.get('ip_address'), m.get('port')))) for p in r.get('pools', []) for m in p.get('members', []) if m.get('status') not in ('UP', 'UNUSED', 'DISABLED')]
            return q
        L = [l for l in t.lbs if l.get('display_name') in names]; cap = []
        with CtxPool(4) as p:
            for q in p.map(one, L[:LBC_MAX]): o += q
        # 상한을 넘으면 조용히 자르지 않고 몇 개 중 몇 개인지 알린다(what='cap', 호출한 쪽이 Info 항목으로 보여 준다)
        if len(L) > LBC_MAX: cap.append((None, 'cap', ('', 'Virtual server and pool member status was read for %d of %d load balancers on this Edge (limit %d)' % (LBC_MAX, len(L), LBC_MAX))))
        if len(o) > LBC_ROWS: cap.append((None, 'cap', ('', 'Showing %d of %d virtual servers and pool members that are not Up (limit %d)' % (LBC_ROWS, len(o), LBC_ROWS))))
        return o[:LBC_ROWS] + cap


INST, TF_LIVE = '', set()      # server.py가 INST = JOBS.inst 로 정한다. TF_LIVE: 지금 도는 Traceflow(정리 때 지우지 않는다)
TF_REC = lambda tid, f, on: None      # SCN-T1: server.py가 만든 Traceflow를 대장(tfleft)에 적고 지우면 뺀다 — 재시작 뒤 남은 것만 지우게
TF_LEFT = {}      # 지우지 못한 Traceflow 객체 ID → Fabric. server.auto_clean이 1분마다 다시 지운다
EVGET = lambda: None      # server.py: 변경 및 알람에서 마지막으로 읽은 vCenter 이벤트(LAST['events']) — 지도와 같은 근거
class CtxPool(cf.ThreadPoolExecutor):
    """요청의 contextvars(세계 world.W 등)를 일꾼 스레드에 넘기는 풀. 제출할 때(부르는 스레드에서) 복사한다 — 세계 키(WKEYS: 확인 처리 envack 등)를 일꾼이 옛 전역 키로 읽지 않게(QA 6f3a8ab). map 도 submit 을 거치므로 같이 적용"""
    def submit(self, fn, *a, **k):
        import contextvars
        return super().submit(contextvars.copy_context().run, fn, *a, **k)


HPAR = 4      # Health Check가 동시에 접속하는 장비 수


def health(f, ids, only=None):
    """대상마다 검사 항목, 현재 값, 기준, 판정을 남긴다. 검사 하나가 실패해도 나머지는 계속하고, 확인 못 한 것은 정상으로 치지 않는다."""
    if ids is None: raise ValueError('Select the devices to check')
    W = lambda k: only is None or k in only
    out, objs, tl, L = [], [], threading.local(), threading.Lock(); prog = f.hprog = {'n': 0, 'total': 0, 'now': []}
    NOACT = (threading.Lock(), set())      # QA COV-R1: 'Active SR 없음'을 이미 남긴 게이트웨이
    def add(sev, cat, name, msg, tid='', view='', hint='', raw=False, tech='', once=False, own=''):
        z = {'sev': sev, 'cat': cat, 'name': name, 'msg': msg, 'id': tid, 'view': view, 'hint': hint}
        if own: z['own'] = own      # MSYNC-N1: 'vc' = 이름이 이미 vCenter 기준(여러 NSX 를 합칠 때 NSX 이름을 앞에 붙이지 않는다)
        if raw: z['raw'] = 1      # 장비가 쓴 원문: 화면 번역기가 건드리지 않게 표시
        if tech: z['tech'] = tech      # 요약 문장의 장비 · NSX 원문: 화면에서 기술 정보 표시 스위치를 켰을 때만 보인다
        with L:      # once: 같은 심각도 · 문장이 결과 목록에 이미 있으면 목록에는 다시 넣지 않는다(항목 판정에는 남긴다, QA COV-R3)
            if not (once and any(y['sev'] == sev and y['msg'] == msg for y in out)): out.append(z)
        if getattr(tl, 'cur', None) is not None: tl.cur.append(z)
    def obj(kind, name, tid=''):
        o = {'kind': kind, 'name': name, 'id': tid, 'items': []}
        with L: objs.append(o)
        return o
    def item(o, name, crit, fn, view=''):
        """fn은 현재 값을 돌려주고 문제는 add로 남긴다."""
        tl.cur = []
        for n in (0, 1):
            try: val = fn(); break
            except Exception as e:
                # 장비가 다른 세션으로 바빠 한 번 늦게 답한 경우가 있다(Edge perfstats, 평소 2~11초). 조회 전용이라 5초 뒤 한 번만 다시 묻는다
                if not n and 'Response timed out' in str(e): tl.cur = []; time.sleep(5); continue
                val = ''; add('unk', o['kind'], o['name'], '%s: %s' % (name, str(e) or type(e).__name__), o['id'], view); break      # 시간 초과가 아닌 오류는 다시 묻지 않는다(break가 없어 같은 항목을 두 번 실행하고 미점검을 두 번 남겼다)
        rank = ['bad', 'warn', 'unk', 'info']; sv = min((z['sev'] for z in tl.cur), key=rank.index, default='ok')
        o['items'].append({'check': name, 'crit': crit, 'val': '' if val is None else str(val), 'sev': sv, 'msgs': [{'raw': z['msg'], 'pre': z['name'] if z['name'] != o['name'] else ''} if z.get('raw') else ({'pre': z['name'], 'm': z['msg']} if z['name'] and z['name'] != o['name'] else {'pre': '', 'm': z['msg'], 'tech': z['tech']} if z.get('tech') else z['msg']) for z in tl.cur][:20], 'n': len(tl.cur), 'view': view}); tl.cur = None
    def syn():
        """vCenter 값은 인벤토리 동기화 때 읽은 것이다. 시각을 붙이고, 30분이 넘었으면 지금 상태로 보지 않는다"""
        t = (f.tree_ or {}).get('t') or 0
        if not t: return ''
        if time.time() - t > 1800 and getattr(tl, 'cur', None) is not None and not any(z['cat'] == 'vCenter' for z in tl.cur): add('unk', 'vCenter', '', 'Read at the inventory sync %s, not now. Select Sync on the top bar, then run the check again' % tzs(t, '%m-%d %H:%M'))
        return tzs(t, '%H:%M')      # 값 뒤에 붙이는 동기화 시각: 화면 번역이 문장 전체로 맞게 부르는 쪽이 한 틀('… (synced %s)')로 만든다
    def skip(o, name, why): o['items'].append({'check': name, 'crit': '', 'val': '', 'sev': 'skip', 'msgs': [why], 'n': 0, 'view': ''})
    nd_ = {}
    def nlim(k):
        """판정 기준 = NSX 알람 정의(GET /api/v1/events, nsxdefs). 처음 쓸 때 한 번 읽고(읽기만), 못 읽으면 문서 기본값으로 판정하고 그렇다고 밝힌다"""
        import nsxdefs
        if not nd_:
            nd_[1] = 1
            try: nsxdefs.DEFS.ensure(f)
            except Exception: pass
        return nsxdefs.DEFS.lim(k, getattr(f, 'px', '') or '')
    def ncrit(k):
        L = nlim(k); lo = min([v for v, _, _ in L['levels']] or [0])
        return ('Below %s%%. %s' % (('%g' % lo), L['text'])) if L['levels'] else 'Not judged. %s' % L['text']      # 한 틀로 만들어 화면 번역(ko.js 패턴)이 문장 전체에 맞게
    def njudge(k, v):
        """값 → Health Check 심각도('warn' · 'bad') 또는 None. NSX 심각도 MEDIUM → Warning, HIGH · CRITICAL → Critical"""
        import nsxdefs
        s = None
        for th, sv, _ in nlim(k)['levels']:
            if v >= th: s = sv
        return nsxdefs.DIAG.get(s) if s and s != 'info' else ('info' if s else None)
    def nm(k, x):
        import numa
        v = getattr(numa, k)(f, x)
        for sv, m in v['find']: add(sv, 'NUMA', x['name'], m, x['id'], 'numa')
        n = str(v['sections'][0]['rows'][0][0 if k == 'host' else 1])
        if not n.isdigit(): add('unk', 'NUMA', x['name'], n, x['id'], 'numa')
        elif n == '0': add('unk', 'NUMA', x['name'], 'No NUMA node was returned, so placement could not be checked', x['id'], 'numa')
        return '%s NUMA node%s' % (n, '' if n == '1' else 's') if n.isdigit() else n
    mc_ = {'lk': threading.Lock()}
    def mcpu():
        """열린(확인만 한 것 포함) NSX Manager CPU 사용률 알람. Manager 노드마다 다시 읽지 않게 한 번만"""
        with mc_['lk']:
            if 'r' not in mc_: mc_['r'] = [a for z in ('OPEN', 'ACKNOWLEDGED') for a in f.nsx.all('/api/v1/alarms?status=%s&feature_name=manager_health' % z) if str(a.get('event_type', '')).startswith('manager_cpu_usage')]
        return mc_['r']
    def mgr():
        o = obj('NSX Manager', 'NSX Manager cluster'); box = {}
        def cl():
            j = box['j'] = f.nsx.get('/api/v1/cluster/status'); r = []
            for k, t in (('mgmt_cluster_status', 'Management'), ('control_cluster_status', 'Control')):
                st = j.get(k, {}).get('status', '?'); r.append('%s %s' % (t, st))
                if st != 'STABLE': add('bad', 'Manager', t + ' cluster', st, '', '', hclive.QUORUM)
            return ', '.join(r)
        def gr():
            g = (box['j'].get('detailed_cluster_status') or {}).get('groups', [])
            if not g: raise RuntimeError('NSX did not return the service groups of the cluster')
            for x in g:
                if x.get('group_status') != 'STABLE': add('bad', 'Manager', x.get('group_type'), x.get('group_status'), '', '', hclive.QUORUM)
            return '%d of %d stable' % (sum(x.get('group_status') == 'STABLE' for x in g), len(g))
        item(o, 'Cluster status', 'STABLE', cl); item(o, 'Service groups', 'All STABLE', gr)
        item(o, 'Backups', 'A successful backup in the last 7 days', lambda: hclive.backups(lambda sv, m: add(sv, 'Manager', 'NSX backup', m), f.nsx.get('/api/v1/cluster/backups/history')))      # QA M-06
        pm = [x for x in f.tree_['mgr'] if x['id'] in ids] or f.tree_['mgr']      # 고른 Manager 노드만. 고르지 않았으면 전부
        for x in pm:
            m = obj('NSX Manager', x['name'], x['id']); b = {}
            if W('n.mgr'): nsxal(m, x, 'NSX Manager')
            def res(key, nk, x=x, b=b):
                if 'g' not in b: b['g'] = f.sample(x)[0]
                v = {k: v for k, v in b['g'].items() if key in k}
                if not v: raise RuntimeError({'Memory': 'No memory value was returned by the Manager node', 'Disk': 'No disk value was returned by the Manager node'}.get(key, 'No value was returned by the Manager node'))
                for k, n in v.items():
                    sv = njudge(nk, n)
                    if sv: add(sv, 'Manager', x['name'], '%s: %.1f%%' % (k.replace(' %', ''), n), x['id'])
                return ', '.join('%s %.0f%%' % (k.replace(' %', ''), n) for k, n in sorted(v.items(), key=lambda z: -z[1])[:3])
            def la(x=x, b=b):
                # NSX 화면(System › Appliances › VIEW DETAILS)의 System Load 와 같은 load average 원래 숫자. CPU 사용률이 아니다
                # (디스크 · 메모리를 기다리는 프로세스도 센다). 그래서 CPU가 높다고 판정하지 않고, 15분 값이 vCPU의 2배 이상일 때만 참고로 알린다
                st = b['st'] = f.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
                c, l = st.get('cpu_cores') or 0, list(st.get('load_average') or [])
                if not c or len(l) < 3: raise RuntimeError('The Manager node did not report its vCPU count and load average')
                if l[2] >= 2 * c: add('info', 'Manager', x['name'], 'System load (15 min) %.2f is at least twice the %d vCPUs: processes have waited for CPU or disk for 15 minutes. System load is not CPU usage; NSX raises manager_cpu_usage alarms from CPU usage' % (l[2], c), x['id'])
                return '%.2f / %.2f / %.2f (1 / 5 / 15 min) on %d vCPUs' % (l[0], l[1], l[2], c)
            item(m, 'System load', 'For reference, not judged: load average is not CPU usage', la, 'live')
            def cpu(x=x):
                # CPU 사용률: NSX API(4.2.3)는 Manager 노드의 CPU 사용률을 돌려주지 않는다. NSX가 직접 재서 내는 알람
                # manager_cpu_usage_high · very_high(정의 기준 90 · 95%)가 열려 있는지로 판정한다
                A = [a for a in mcpu() if x['node'] in (a.get('node_id'), a.get('entity_id'))]
                for a in A: add('bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', 'Manager', x['name'], V._un(f, a.get('description') or a.get('event_type', '')), x['id'], '', '', True)
                p = [int(z) for a in A for z in re.findall(r'reached (\d+)%', a.get('description') or '')]
                if not A:      # QA COV-01: 알람이 없다는 것은 알람 서비스가 정상일 때만 정상이다
                    ov = hclive.overload_msg(hclive.overload(f))
                    if ov: add(ov[0], 'Manager', x['name'], ov[1], x['id'], once=True)
                return ('NSX alarm open: CPU usage %d%%' % max(p) if p else 'NSX alarm open') if A else 'No open NSX CPU usage alarm'
            item(m, 'CPU usage', ncrit('mgr.cpu'), cpu)
            # 기준 = NSX 알람 정의(GET /api/v1/events, nsxdefs): manager_memory_usage_high · very_high, manager_disk_usage_high · very_high. 고객이 NSX에서 바꾼 값을 따른다
            for k, t, nk in (('Memory', 'Memory', 'mgr.mem'), ('Disk', 'Disk', 'mgr.disk')): item(m, t, ncrit(nk), lambda k=k, nk=nk: res(k, nk), 'live')
        if len(f.tree_['mgr']) > 1:
            def size():
                z = {}
                for x in f.tree_['mgr']:
                    st = f.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
                    z[x['name']] = (st.get('cpu_cores') or 0, -(-(st.get('mem_total') or 0) // 1048576))      # 커널이 보고하는 값은 설정값보다 조금 작다(24 GB → 23.4): 올림
                txt = ', '.join('%s %d vCPU %d GB' % (n, c, g) for n, (c, g) in sorted(z.items()))
                if len(set(z.values())) > 1: add('warn', 'Manager', 'NSX Manager cluster', 'Manager nodes have different sizes: %s. The smallest node runs out of CPU and memory first.' % txt)
                return txt
            item(o, 'Node sizes', 'All the same', size)
    def alarms():
        o = obj('NSX alarms', 'Open alarms')
        def a():
            # NSX 알람은 NSX 전체 것이다. 점검 대상으로 고른 장비의 알람만 판정에 넣고, 나머지는 건수만 알린다
            #  - 고른 Edge · 호스트 이름과 같은 개체의 알람
            #  - NSX Manager 를 골랐으면 Edge · 호스트가 아닌 개체(Manager 노드 · 클러스터 · 서비스)의 알람
            r = V.alarms(f)['rows']; sel = {(f.idx.get(i) or {}).get('name') for i in (ids or ())} - {None}
            ov = hclive.overload_msg(hclive.overload(f))      # QA COV-01: 과부하 중에는 알람 목록에 새 알람이 나오지 않는다 — 0건을 정상으로 보지 않는다
            if ov: add(ov[0], 'NSX alarms', 'NSX alarm service', ov[1], once=True)
            mgr = any((f.idx.get(i) or {}).get('kind') == 'mgr' for i in (ids or ()))
            dev = {v.get('name') for v in f.idx.values() if v.get('kind') in ('edge', 'host')}
            Wk = lambda k: only is None or k in only; I_ = [f.idx.get(i) or {} for i in (ids or ())]      # 개체 점검(Edge · Manager 노드 · 호스트)의 'NSX alarms' 항목이 판정할 개체의 알람은 두 번 넣지 않는다(병렬로 돌아 실행 순서가 정해지지 않으므로 고른 대상으로 정한다)
            eck = {z.get('name') for z in I_ if (z.get('kind') == 'edge' and Wk('e.node')) or (z.get('kind') == 'host' and not z.get('nonsx') and Wk('h.con'))}
            if Wk('n.mgr'): eck |= {z['name'] for z in ([z for z in I_ if z.get('kind') == 'mgr'] or f.tree_.get('mgr') or [])}
            mine = [x for x in r if (str(x[3]) in sel or (mgr and str(x[3]) not in dev)) and str(x[3]) not in eck]; other = len(r) - len(mine) - sum(str(x[3]) in eck for x in r)
            if only and 'n.mgr' in only:      # Manager CPU 사용률 알람은 Manager 노드의 'CPU usage' 항목이 이미 알린다(두 번 세지 않는다)
                pmn = {x['name'] for x in ([x for x in f.tree_['mgr'] if x['id'] in ids] or f.tree_['mgr'])}
                mine = [x for x in mine if not (str(x[2]).startswith('Manager CPU Usage') and str(x[3]) in pmn)]
            for a in mine: add('bad' if a[0]['!'] == 'bad' else 'warn', 'NSX alarms', '%s %s / %s · %s' % (a[0]['v'], a[1], a[2], a[3]), a[4]['raw'], '', '', a[5]['raw'], True)
            if other: add('info', 'NSX alarms', 'Alarms on devices not selected', '%d more open NSX alarms are on devices you did not select (for example %s). Add those devices to check them, or see all alarms in Changes & Alarms' % (other, ', '.join(sorted({str(x[3]) for x in r if x not in mine})[:3])))
            return '%d open on the selected devices' % len(mine) + (' (%d on other devices)' % other if other else '')
        item(o, 'Open alarms', '0 open on the selected devices', a)
    def vcs():
        for i, v in (f.tree_.get('vc') or {}).items():
            o = obj('vCenter', v['name']); o['own'] = 'vc'; box = {}
            def con(v=v, i=i, box=box):
                c = getattr(f, 'vcs', {}).get(i)
                if not c:
                    if v.get('error'): raise RuntimeError(v['error'])
                    t = syn(); return 'Connected (synced %s)' % t if t else 'Connected'
                p_ = CtxPool(1); z_ = p_.submit(c.dslive); p_.shutdown(wait=False)
                try: box['ds'] = z_.result(timeout=25)      # 지금 읽는다: 연결 확인과 데이터스토어를 함께
                except Exception as e:
                    add('bad', 'vCenter', v['name'], 'Lynceus could not read vCenter now: %s' % ('no answer in 25 seconds' if isinstance(e, cf.TimeoutError) else str(e) or type(e).__name__), own='vc')
                    return 'Not connected'
                return 'Connected'
            def ds(v=v, box=box):
                L = box.get('ds')
                for d in (v['ds'] if L is None else L):
                    dn = '%s · %s' % (v['name'], d['name'])      # MSYNC-N1: 데이터스토어는 vCenter 소속(NSX 이름이 아니라 vCenter 이름을 앞에)
                    if not d['ok']: add('bad', 'Datastore', dn, 'Not accessible', own='vc')
                    elif d['cap'] and d['free'] / d['cap'] < .1: add('warn', 'Datastore', dn, 'Free space %.0f%%' % (100 * d['free'] / d['cap']), own='vc')
                n, t = len(v['ds'] if L is None else L), syn() if L is None else ''
                return '%d datastores (synced %s)' % (n, t) if t else '%d datastores' % n
            item(o, 'Connection', 'Connected', con)
            if box.get('ds') is not None or (not v.get('error') and not getattr(f, 'vcs', {}).get(i)): item(o, 'Datastores', 'Accessible, 10% or more free', ds)
    def nsxal(o, x, cat):
        """NSX 가 이 개체(Edge · Manager 노드 · 호스트 전송 노드)에 띄운 열린 알람 — 환경 지도와 같은 근거(같은 읽기 · 같은 확인 처리 목록).
        측정값이 정상이어도 NSX 가 문제라고 하면 같은 판정. OPEN · NSX 에서 ACKNOWLEDGED 만(RESOLVED 는 읽지 않는다)"""
        def fn():
            import envmap
            A, err, _t = envmap._alarms(f)
            if A is None: raise RuntimeError('NSX alarms could not be read: %s' % err)
            u = str(x.get('node') or str(x['id']).split(':', 1)[-1]).lower(); AK = envmap.acks(); n = k_ = 0
            for a in A:
                c = envmap.compact(a)
                if u not in (c['ent'].lower(), c['node'].lower()): continue
                txt = '%s%s' % (c['ev'], ' — ' + c['sum'] if c['sum'] else '')
                if envmap.akey(x['id'], 'alarm', txt) in AK: k_ += 1; continue
                n += 1; add(c['sev'], cat, x['name'], txt, x['id'], '', 'Open Changes & Alarms to see when it started. Resolve the cause in NSX, or acknowledge it on the object page if it is known', raw=True)
            return '%d open%s' % (n, ', %d acknowledged in Lynceus' % k_ if k_ else '')
        item(o, 'NSX alarms', 'No open alarm', fn)
    def vcev(o, x):
        """풀리지 않은 vCenter 문제 이벤트(변경 및 알람에서 마지막으로 읽은 것) — 환경 지도와 같은 근거 · 같은 규칙(한 번 일어난 사건 1시간 · 확인 처리)"""
        def fn():
            import envmap
            E = EVGET(); now = time.time()
            if not isinstance(E, dict): return 'Not read yet (open Changes & Alarms once)'
            ev = envmap.evread(E, now) or {}; AK = envmap.acks(now); n = k_ = 0
            for z in ev.get('rows') or []:
                if z.get('obj') != x.get('name') or z.get('sev') not in ('bad', 'warn'): continue
                if envmap.ONEOFF.search(str(z.get('msg') or '')) and now - (z.get('t') or 0) > envmap.ONEOFF_KEEP: continue
                txt = (z.get('msg') or '') + (' · ' + z['why'] if z.get('why') else '')
                if envmap.akey(x['id'], 'event', txt) in AK: k_ += 1; continue
                n += 1; add(z['sev'], 'Hosts', x['name'], txt, x['id'], '', 'No recovery event has been seen yet. Open Changes & Alarms to see when it happened', raw=True)
            return '%d unresolved%s (read %s)' % (n, ', %d acknowledged in Lynceus' % k_ if k_ else '', tzs(ev.get('t') or E.get('t') or now, '%H:%M'))
        item(o, 'vCenter problem events', 'None unresolved', fn)
    def edge(x):
        o = obj('Edge', x['name'], x['id']); ip = x['ip']; b = {}
        if x.get('error'):
            def er(): raise RuntimeError(x['error'])
            return item(o, 'Connection', 'Reachable', er)
        t0 = any(r['kind'] == 'sr' and r.get('rtype') == 'T0' for r in x['children'])      # T0 없는 Edge(T1 · LB 전용)는 Routing Down이 평소 상태
        def st():
            j = b['j'] = js(f.cli(ip, 'get edge-cluster status | json')); n = str(j.get('node_status')); b['no'] = no = not t0 and n == 'Up (Routing Down)'
            if no: add('info', 'Edge', x['name'], 'Routing Down: this Edge has no T0', x['id'], 'cl', 'Normal if this Edge is not meant to host a T0. Otherwise check the placement')
            elif n != 'Up': add('bad', 'Edge', x['name'], 'Edge node status %s' % n, x['id'], 'cl')
            for k, v in (j.get('service_status') or {}).items():
                if v != 'Up' and not (no and k == 'routing_status'): add('bad', 'Edge', x['name'], '%s %s' % (k, v), x['id'], 'cl')
            return n
        def peers():
            j, no, ps, n, up = b['j'], b['no'], set(), 0, 0
            for p in j.get('peers', []):
                for s in p.get('sessions', []):
                    n += 1; up += s.get('state') == 'Up'
                    if s.get('state') == 'Concat Path Down' and no: ps.add(str(s.get('remote_ip')))
                    elif s.get('state') != 'Up': add('bad', 'Edge', x['name'], 'Peer Edge %s channel %s' % (s.get('remote_ip'), s.get('state')), x['id'], 'cl')
            if ps: add('warn', 'Edge', x['name'], 'Peer Edge %s channel Concat Path Down' % ', '.join(sorted(ps)), x['id'], 'cl', 'Appears together with Routing Down on an Edge without a T0. Confirm that BFD sessions and T1 Active/Standby are normal')
            return '%d of %d up' % (up, n) if n else 'No peer Edge channels (single Edge in the cluster)'
        def bfd():
            l = js(f.cli(ip, 'get bfd-sessions | json'))
            for z in l:
                if z.get('state') != 'up': add('bad', 'BFD', x['name'], '%s → %s %s (%s)' % (z.get('local_address'), z.get('remote_address'), z.get('state'), z.get('diag')), x['id'], 'bfd')
            return '%d of %d up' % (sum(z.get('state') == 'up' for z in l), len(l)) if l else 'No BFD sessions configured'
        def core():
            g, c0 = f.sample(x); t0_ = time.time(); time.sleep(2); _, c1 = f.sample(x); b['g'] = g; b['dc'] = (c0, c1, max(1.0, time.time() - t0_)); b['d'] = {k[2:]: c1[k] - v for k, v in c0.items() if k.endswith('Drop pps') and k in c1}
            dc, at = f.dpcores(ip); c = {'DPDK core %s' % k: v for k, v in dc.items()}
            if not c: raise RuntimeError('No core values were returned')
            for k, v in c.items():
                sv = njudge('edge.dpdk', v)
                if sv: add(sv, 'Edge', x['name'], '%s: %.0f%%' % (k, v), x['id'], 'perf', 'One high core means a single large flow')
            return 'Highest %.0f%% of %d DPDK cores' % (max(c.values()), len(c))
        def tns():
            if 'tn' not in b: b['tnj'] = j_ = f.nsx.get('/api/v1/transport-nodes/%s/status' % x['node']) or {}; b['tn'] = (j_.get('node_status') or {}).get('system_status') or {}
            return b['tn']
        def fresh():
            """QA COV-07: NSX 가 값을 마지막으로 갱신한 시각. 5분이 넘었으면 unk 를 남기고 False(값은 보이되 판정하지 않는다)"""
            t_, old, m_ = hclive.stale(b.get('tnj'))
            if old: add('unk', 'Edge', x['name'], m_, x['id'])
            return not old
        def svc():
            # 서비스(비 DPDK) 코어: Edge root 로그인으로 읽은 코어별 값이 있으면 그것을, 없으면 NSX API의 가장 바쁜 서비스 코어 값(약 1분 늦음)
            v = {k[:-2]: n for k, n in (b.get('g') or {}).items() if re.match(r'^Service core \d+ %$', k)}; src = 'Edge'
            if not v:
                cu = tns().get('cpu_usage') or {}; src = 'NSX API'
                if cu.get('highest_cpu_core_usage_non_dpdk') is not None: v = {'Busiest service core': float(cu['highest_cpu_core_usage_non_dpdk'])}
            if not v: raise RuntimeError('No service core values were returned (NSX transport node status has no CPU usage)')
            ok_ = src == 'Edge' or fresh()
            for k, n in v.items():
                sv = njudge('edge.service', n) if ok_ else None
                if sv: add(sv, 'Edge', x['name'], '%s: %.0f%%' % (k, n), x['id'], 'perf', 'Service cores run routing, management and non-datapath services. Run "get processes monitor" on the Edge to see which process uses them')
            return 'Highest %.0f%% of %d service core%s (%s)' % (max(v.values()), len(v), '' if len(v) == 1 else 's', src) if src == 'Edge' else 'Busiest service core %.0f%% (NSX API)' % max(v.values())
        def emem():
            s_ = tns()
            if not s_.get('mem_total') or s_.get('mem_used') is None: raise RuntimeError('NSX did not return the memory usage of this Edge')      # QA OPS9-N2: 사용량이 없으면 0%(정상)가 아니라 확인하지 못함
            v = 100 * s_['mem_used'] / s_['mem_total']; sv = njudge('edge.mem', v) if fresh() else None
            if sv: add(sv, 'Edge', x['name'], 'Memory used %.0f%%' % v, x['id'])
            return '%.0f%% used' % v
        def drop():
            # QA COV-05: 몇 초 동안 1건이 늘었다고 위험으로 보지 않는다. 받은 · 보낸 패킷 대비 비율과 앞 점검(15분 안)의 비율로 판정(hclive.judge_drops)
            c0, c1, dt = b['dc']
            return hclive.judge_drops(lambda sv, m, h='': add(sv, 'Edge', x['name'], m, x['id'], 'ports', h), hclive.port_drops(c0, c1), (getattr(f, 'px', '') or '', ip), dt)
        def half():
            h = {k: v for k, v in b['g'].items() if k.startswith('GFW half-open')}
            if not h and any(y.get('gfw') and y.get('ha') == 'Active' for y in walk({'mgr': [], 'edges': [x], 'hosts': []}) if y['kind'] == 'lif'): raise RuntimeError('This Edge has active gateway firewall interfaces, but no half-open connection counts were returned')
            for k, v in h.items():
                if v >= 1000: add('warn', 'GFW', x['name'], '%s: %d' % (k, v), x['id'], '', 'Many connections without a SYN response. Check the source IP in Session Search')
            return 'Highest %d' % max(h.values()) if h else 'No gateway firewall interfaces'
        def pool():
            r = V.mempool(f, x)['rows']
            if not r: raise RuntimeError('No memory pool values were returned')
            for m in r:
                sv = njudge('edge.mempool', m[3])
                if sv: add(sv, 'Edge', x['name'], 'Memory pool %s %.0f%%' % (m[0], m[3]), x['id'], 'pool')
            return 'Highest %.0f%% of %d pools' % (max(m[3] for m in r), len(r)) if r else ''
        def disk():
            mx = []
            for l in f.cli(ip, 'get filesystem-stats').splitlines():
                m = re.search(r'(\d+)%\s+(\S+)$', l)
                if m:
                    mx.append((int(m.group(1)), m.group(2)))
                    sv = njudge('edge.disk', int(m.group(1)))
                    if sv: add(sv, 'Edge', x['name'], 'Disk %s %s%%' % (m.group(2), m.group(1)), x['id'], 'fs')
            if not mx: raise RuntimeError('No file system usage was returned (get filesystem-stats)')
            return 'Highest %d%% (%s)' % max(mx)
        def plink():
            # 전송 노드 스위치에 연결된 포트만 판정한다. 쓰지 않는 vNIC는 평소에도 Down이다
            tn = f.nsx.get('/api/v1/transport-nodes/%s' % x['node'])
            used = {q.get('device_name') for h in (tn.get('host_switch_spec') or {}).get('host_switches', []) for q in h.get('pnics', [])}
            rows = V.eports(f, x)['rows']; lk = lambda r: str(r[1].get('v') if isinstance(r[1], dict) else r[1]).lower(); u = [r for r in rows if r[0] in used]
            if not used: raise RuntimeError('NSX did not return the ports connected to the switches of this Edge (transport node host switches)')
            if not u: raise RuntimeError('None of the switch ports (%s) were found among the Edge ports' % ', '.join(sorted(z for z in used if z)))
            for r in u:
                if lk(r) != 'up': add('bad', 'Edge', x['name'], '%s link %s (connected to the NSX switch)' % (r[0], lk(r)), x['id'], 'ports')
            up_ = sum(lk(r) == 'up' for r in u)
            return '%d of %d ports in use up, %d not used' % (up_, len(u), len(rows) - len(u)) if len(rows) > len(u) else '%d of %d ports in use up' % (up_, len(u))
        if W('e.node'): item(o, 'Node and services', 'Up', st, 'cl')
        if W('e.node'): item(o, 'Physical port links', 'Ports in use up', plink, 'ports')
        if 'j' in b: item(o, 'Peer Edge channels', 'All up', peers, 'cl')
        if W('e.bfd'): item(o, 'BFD sessions', 'All up', bfd, 'bfd')
        if W('e.node'): nsxal(o, x, 'Edge')
        if W('e.core'): item(o, 'DPDK cores', ncrit('edge.dpdk'), core, 'perf'); item(o, 'Service cores', ncrit('edge.service'), svc, 'perf')
        if 'd' in b: item(o, 'Physical port drops', 'No increase', drop, 'ports'); item(o, 'Half-open connections', 'Below 1,000 per gateway', half)
        if W('e.mem'): item(o, 'Memory', ncrit('edge.mem'), emem); item(o, 'Memory pools', ncrit('edge.mempool'), pool, 'pool')
        if W('e.numa'): item(o, 'NUMA placement', 'Ports and cores on one node', lambda: nm('edge', x), 'numa')
        if W('e.disk'): item(o, 'Disk', ncrit('edge.disk'), disk, 'fs')
        # QA COV-02: 어느 LB · Tier-0 를 이 Edge 에서 판정할지는 동기화 때 값이 아니라 지금 Edge 에 물은 HA 상태로 정한다(hclive.decide)
        syt = (f.tree_ or {}).get('t'); lbn = {}; nlb = []
        if W('e.lb'):
            lbs = [r for r in x['children'] if r['kind'] == 'lb']; hl = hclive.lb_states(f, ip, lbs, b) if lbs else {}
            for r in lbs:
                use, notes, sure = hclive.decide(r['ha'], *hl[r['lb']], syt); lbn[r['name']] = (notes, sure)
                if use: nlb.append(r)
        def lbadd(n):
            """LB 이름 → 그 LB 의 HA 근거 문장을 남기고, 근거를 확인하지 못했으면 bad · warn 을 unk 로 낮춘 add"""
            notes, sure = lbn.get(n, ((), True)); r_ = next((r for r in nlb if r['name'] == n), {})
            for sv, m in notes: add(sv, 'LB', n, m, r_.get('id', x['id']))
            lbn[n] = ((), sure)
            return add if sure else hclive.capped(add)
        def lbmany():      # LB가 많으면 명령 하나로 전체 상태를 본다
            seen = set()
            names = {r['name'] for r in nlb}
            for m in re.finditer(r'Display-Name\s*:\s*(.*\S)\s*\n\s*Enabled\s*:\s*(\S+)\s*\n\s*LB-State\s*:\s*(\S+)', V.cli_ok(b.get('lbtxt') or f.cli(ip, 'get load-balancers status', timeout=180), 'the load balancer status')):
                seen.add(m.group(1))
                if m.group(1) not in names: continue      # 지금 이 Edge 에서 Active 가 아닌 LB(Standby)의 LB-State 는 판정하지 않는다
                if m.group(2) == 'True' and m.group(3) != 'ready': lbadd(m.group(1))('bad', 'LB', m.group(1), 'LB status %s' % m.group(3), x['id'])
            if not seen: add('unk', 'LB', x['name'], 'The Edge did not return the load balancer status (get load-balancers status)', x['id'])
            for s_, what, n in lbcache(f, names):
                if what == 'cap': add('info', 'LB', x['name'], n[1], x['id'])
                elif what == 'error': add('unk', 'LB', n[0], 'Virtual server and pool member status could not be read from NSX: %s' % n[1], next((r['id'] for r in nlb if r['name'] == n[0]), ''))
                elif n[0] in names: lbadd(n[0])('bad', 'LB', n[0], '%s %s %s' % (what, n[1], s_), next((r['id'] for r in nlb if r['name'] == n[0]), ''), 'vs' if what == 'Virtual server' else 'hc')
            for n in names: lbadd(n)
            return '%d active load balancers' % len(nlb)
        def lbone(r):
            add = lbadd(r['name'])
            ps, vs = V.lb_pool(f, r)['rows'], V.lb_vs(f, r)['rows']
            if not vs: V.lb_none(f, dict(r, edge=ip), 'virtual servers')      # 0개 읽음: 구성에도 없을 때만 정상(lbmany와 같이 확인하지 못함으로)
            if not ps: V.lb_none(f, dict(r, edge=ip), 'pools')
            I = lambda v: int(v) if str(v).isdigit() else None
            for p in ps:
                d = str(p[1]['v']).lower() not in ('up', 'disabled')
                if d or I(p[2]) is not None and I(p[3]) is not None and I(p[3]) < I(p[2]): add('bad' if d else 'warn', 'LB', r['name'], 'Pool %s %s: of %s members, %s are Up' % (p[0], p[1]['v'], p[2], p[3]), r['id'], 'hc')
            for v in vs:
                if str(v[3]['v']).lower() not in ('up', 'disabled'): add('bad', 'LB', r['name'], 'Virtual server %s %s' % (v[0], v[3]['v']), r['id'], 'vs')      # 관리자가 끈 것(DISABLED)은 장애가 아니다
            return 'Virtual servers %d of %d up, pools %d of %d up' % (sum(str(v[3]['v']).lower() == 'up' for v in vs), len(vs), sum(str(p[1]['v']).lower() == 'up' for p in ps), len(ps))
        def bgp(r, notes=(), sure=True, t=0):
            for sv, m in notes: add(sv, 'BGP', x['name'], m, r['id'], 'bgp')
            A = add if sure else hclive.capped(add)      # HA 위치를 확인하지 못했으면 BGP 결과는 판정하지 않는다(unk)
            l = V.bgp_rows(f, ip, r['sr'])
            if not l: A('info', 'BGP', x['name'], 'No BGP neighbor was returned for %s. Normal if this Tier-0 uses only static routes' % r['name'], r['id'], 'bgp')
            for z in l:
                if z[3] not in ('Established', 'Estab'): A('bad', 'BGP', x['name'], '%s → %s %s' % (r['name'], z[1], z[3]), r['id'], 'bgp')
            v = '%d of %d established' % (sum(z[3] in ('Established', 'Estab') for z in l), len(l))
            return '%s (Active, read at %s)' % (v, hclive.hm(t)) if sure else '%s (Active as of the inventory sync)' % v
        if W('e.bgp'):
            t0s = [r for r in x['children'] if r['kind'] == 'sr' and 'T0' in r.get('rtype', '')]; hs = hclive.sr_states(f, ip, [r['sr'] for r in t0s]); nb = 0
            for r in t0s:
                use, notes, sure = hclive.decide(r['ha'], *hs[r['sr']], syt, hclive.peers_of(f, ip, r['sr']), r['name'], x['name'])
                if any(z[0] == 'bad' for z in notes):       # 'Active SR 없음'은 쌍의 Edge 마다 나오므로 한 번만
                    with NOACT[0]: first = r['name'] not in NOACT[1]; NOACT[1].add(r['name'])
                    if not first: notes = [z for z in notes if z[0] != 'bad']
                if use: nb += 1; item(o, 'BGP ' + r['name'], 'All established', lambda r=r, n_=notes, s_=sure: bgp(r, n_, s_, hs[r['sr']][2]))
                elif notes: item(o, 'BGP ' + r['name'], 'All established', lambda r=r, n_=notes: [add(sv, 'BGP', x['name'], m, r['id'], 'bgp') for sv, m in n_] and 'Not checked on this Edge')
            if not nb and not any(hclive.decide(r['ha'], *hs[r['sr']], syt)[1] for r in t0s): skip(o, 'BGP', 'No active Tier-0 on this Edge. BGP is checked on the Edge where the Tier-0 is active')
        for n, (notes, sure) in list(lbn.items()):
            if notes and n not in {r['name'] for r in nlb}: item(o, 'Load balancer ' + n, 'All up', lambda n=n, n_=notes: [add(sv, 'LB', n, m, x['id']) for sv, m in n_] and 'Not checked on this Edge')
        if W('e.lb') and not nlb and not any(v[0] for v in lbn.values()): skip(o, 'Load balancers', 'No active load balancer on this Edge')
        if not W('e.lb'): pass
        elif len(nlb) > 8: item(o, 'Load balancers', 'Ready, all members up', lbmany)
        else:
            for r in nlb: item(o, 'Load balancer ' + r['name'], 'All up', lambda r=r: lbone(r))
    def host(x):
        o = obj('Host', x['name'], x['id']); lv = HL[0].get(x['id']); nsx = not x.get('nonsx')
        def vcold():
            """지금 읽지 못한 vCenter 값: 이유와 동기화 시각을 한 문장으로. 30분이 넘은 값이면 판정하지 않는다(미점검)"""
            t = (f.tree_ or {}).get('t') or 0; why = HL[1].get('host:' + x['id']) or HL[1].get(x.get('vc')) or 'not read'
            old = not t or time.time() - t > 1800
            if getattr(tl, 'cur', None) is not None and not any(z['cat'] == 'vCenter' for z in tl.cur): add('unk' if old else 'info', 'vCenter', '', 'vCenter could not be read now (%s), so this is the value from the inventory sync at %s' % (why, tzs(t, '%m-%d %H:%M') if t else '?'))
            return tzs(t, '%H:%M') if t else ''
        def con():
            if x.get('error'): raise RuntimeError(x['error'])
            if not x.get('mo'): return 'Managed through NSX only'
            st = lv['state'] if lv else (x.get('down') or 'connected')
            if st != 'connected': add('bad', 'Hosts', x['name'], 'vCenter connection state %s' % st, x['id'])
            if lv and lv.get('mm'): add('info', 'Hosts', x['name'], 'The host is in maintenance mode', x['id'])
            v_ = 'Connected' if st == 'connected' else st; t_ = '' if lv else vcold()
            return ('Connected (synced %s)' % t_ if st == 'connected' else '%s (synced %s)' % (st, t_)) if t_ else v_
        if W('h.con') or x.get('error'): item(o, 'Connection', 'Connected', con)
        if x.get('error'): return
        def valm():
            """vCenter 가 지금 이 호스트에 띄운 알람(빨강 = Critical, 노랑 = Warning). 지도 · Home 과 같은 값 · 같은 확인 처리"""
            import envmap
            if not lv: raise RuntimeError('vCenter could not be read now')
            AK = envmap.acks(); n = k_ = 0
            for a in lv.get('valarm') or []:
                nm_ = a.get('name') or a.get('alarm') or 'vCenter alarm'
                if envmap.akey(x['id'], 'valarm', nm_) in AK: k_ += 1; continue
                n += 1; add('bad' if a['st'] == 'red' else 'warn', 'Hosts', x['name'], 'vCenter alarm: %s' % nm_, x['id'], '', 'Open the host in vCenter (Monitor > Issues and Alarms > Triggered Alarms) to see the cause', raw=True)
            return '%d triggered%s' % (n, ', %d acknowledged in Lynceus' % k_ if k_ else '')
        if W('h.con'):
            if nsx: nsxal(o, x, 'Hosts')
            if x.get('mo'): item(o, 'vCenter alarms', 'No triggered alarm', valm)
            if x.get('mo'): vcev(o, x)
        vmem = lv['mem'] if lv and lv.get('mem') is not None else None if lv else x.get('mem')
        def memvc():
            # QA COV-04: 사용률은 참고 값. 메모리 압박은 'Free memory' 항목이 ESXi 메모리 상태로 판정한다
            t_ = '' if lv else vcold()
            return 'Used %.0f%% (synced %s)' % (vmem, t_) if t_ else 'Used %.0f%%' % vmem
        if vmem is not None and W('h.con') and (lv or x.get('mo')): item(o, 'Memory (vCenter)', 'For reference. Memory pressure is judged by the memory state', memvc)
        if not any(map(W, ('h.tep', 'h.nic', 'h.drop', 'h.mem', 'h.dfw', 'h.numa'))): return
        if x.get('lazy'):
            try: f.load_host(x)      # 고른 호스트만 접속한다(NSX 준비 여부와 관계없이)
            except Exception as e: x['nossh'] = str(e)
        # SSH: NSX 준비 여부와 관계없이 등록된 ESX root 암호(화면 로그인 · 장비별 목록 · 공통)로, 고른 호스트만. 거부된 암호는 다시 보내지 않는다
        ssh = not x.get('nossh') and bool(x.get('ip'))
        why = x.get('nossh') or 'Read over SSH. No ESX root login is saved for this host'
        pn = lv.get('pnic') if lv else None; sk = {}
        def later(name, r): skip(o, name, r)      # 항목마다 한 줄: 이름이 화면에서 번역되고, 이유가 항목마다 맞게
        run = lambda c, ok=(0,): f.ssh('host', x['ip']).run(c, ok=ok); b = {}
        def tep():
            v_ = V.hbfd(f, x); r = v_['rows']; nt = str(v_.get('note') or '')
            if not r: raise RuntimeError('No TEP tunnel was returned. The host may have no peer TEPs yet, or the output could not be read')
            for z in r:
                if z[2]['v'] != 'up': add('bad', 'TEP', x['name'], '%s → %s %s' % (z[0], z[1], z[2]['v']), x['id'], 'bfd')
            if nt.startswith(('partly unparsed', 'unparsed', 'no rows read')):      # QA OPS12-N5: 일부만 읽었으면 읽은 터널만 판정하고, 나머지는 확인하지 못함
                add('unk', 'TEP', x['name'], TEP_PART % nt, x['id'], 'bfd')
                return '%d of %d tunnels read are up; some lines could not be read' % (sum(z[2]['v'] == 'up' for z in r), len(r))
            return '%d of %d tunnels up' % (sum(z[2]['v'] == 'up' for z in r), len(r))
        def nic():
            c = [l.split() for l in run('localcli network nic list').splitlines()[2:]]; c = [z for z in c if len(z) > 4]
            if not c: raise RuntimeError('No NIC was returned')
            used = {n['name'] for n in x['children'] if n['kind'] == 'vmnic'}      # 스위치(vSwitch · VDS)에 업링크로 연결된 NIC. 쓰지 않는 NIC는 평소에도 Down이다
            u = [z for z in c if z[0] in used] if used else c
            if not u: raise RuntimeError('None of the switch uplinks (%s) were found in the NIC list' % ', '.join(sorted(used)))
            for z in u:
                if z[4] != 'Up': add('bad', 'Hosts', x['name'], '%s link %s (uplink of a switch)' % (z[0], z[4]), x['id'], 'nic')
            return '%d of %d uplinks up' % (sum(z[4] == 'Up' for z in u), len(u)) + (', %d not used as uplinks' % (len(c) - len(u)) if len(c) > len(u) else '')
        cmd = ';'.join('echo @%s; vsish -e cat /net/pNics/%s/stats | grep -E "^ *(Rx|Tx) (Dropped|Errors|Missed Errors):"' % (n['name'], n['name']) for n in x['children'] if n['kind'] == 'vmnic')
        cmd += ';echo @@;' + ';'.join('echo "@%s"; vsish -e cat /net/portsets/%s/ports/%s/vmxnet3/rxSummary 2>/dev/null | grep -E "running out of buffers|1st ring is full"' % (n['id'], n['portset'], n['port']) for v in x['children'] if v['kind'] == 'vm' for n in v['children'])
        def snap():
            d, cur = {}, ''
            for l in run(cmd.strip(';'), None).splitlines():      # grep 이 고른 줄만: 없는 경로(rxSummary)는 정상
                if l.startswith('@'): cur = l[1:]
                elif ':' in l:
                    k, _, v = l.strip().rpartition(':')
                    if v.strip().isdigit(): d[(cur, k)] = int(v)      # 숫자가 아닌 값은 0 으로 바꾸지 않고 버린다(읽지 못한 카운터는 '읽지 못함', QA FO-06)
            return d
        def drops(vn):
            if 'a' not in b: b['a'] = snap(); time.sleep(3); b['b'] = snap()
            t = 0
            want = sum(n['kind'] == 'vmnic' for n in x['children']) if not vn else sum(len(v['children']) for v in x['children'] if v['kind'] == 'vm')
            got = sum(1 for k in b['b'] if bool(f.idx.get(k[0])) == vn)
            if want and not got: raise RuntimeError('No vNIC receive buffer counters were returned (only vmxnet3 vNICs report them)' if vn else 'No physical NIC drop or error counters were returned')
            if not vn:      # 일부 NIC 만 읽힌 경우: 읽지 못한 NIC 은 '+0'(정상)에 섞지 않고 따로 알린다
                miss = sorted(n['name'] for n in x['children'] if n['kind'] == 'vmnic' and not any(k[0] == n['name'] for k in b['b']))
                if miss: add('unk', 'Hosts', x['name'], 'Drop and error counters of %s were not read' % ', '.join(miss), x['id'], 'nic')
            for k, v in b['b'].items():
                n = f.idx.get(k[0]); isv = bool(n)
                if isv != vn: continue
                d = v - b['a'].get(k, v); t += max(0, d)
                if d > 0: add('warn', 'Hosts', x['name'], '%s: in 3 seconds %s +%d' % (('%s.%s' % (n['vm'], n['name'])) if n else k[0], k[1], d), n['id'] if n else x['id'])
            return '+%d in 3 s' % t
        def mem():
            s = run('vsish -e cat /memory/comprehensive'); m, t = re.search(r'Free:(\d+)', s), re.search(r'Physical memory estimate:(\d+)', s)
            if not (m and t): raise RuntimeError('No memory values were returned')
            p = 100 * int(m.group(1)) / int(t.group(1))
            return hclive.mem_judge(lambda sv, m_: add(sv, 'Hosts', x['name'], m_, x['id']), f, x, 'Free %.1f%%' % p)
        def dfw():
            z = re.search(r'pfstatepl\s.*?maxObj =\s*(-?\d+).*?inUse =\s*(\d+)', run('vsipioctl getmeminfo'))
            if not z: raise RuntimeError('No DFW session values were returned')
            if int(z.group(1)) > 0 and int(z.group(2)) / int(z.group(1)) >= .8: add('bad', 'DFW', x['name'], 'DFW sessions %s / %s' % (z.group(2), z.group(1)), x['id'], 'vsip')
            return '%s of %s' % (z.group(2), z.group(1) if int(z.group(1)) > 0 else 'no limit')
        def vnic():
            used = set(lv.get('used') or []); u = [p for p in pn if p['key'] in used] if used else pn
            if not pn: raise RuntimeError('vCenter returned no physical NIC for this host')
            if not u: raise RuntimeError('None of the switch uplinks were found in the NIC list')
            for p in u:
                if not p['up']: add('bad', 'Hosts', x['name'], '%s link %s (uplink of a switch)' % (p['name'], 'Down'), x['id'], 'nic')
            k = sum(p['up'] for p in u)
            return '%d of %d uplinks up, %d not used as uplinks (vCenter)' % (k, len(u), len(pn) - len(u)) if len(pn) > len(u) else '%d of %d uplinks up (vCenter)' % (k, len(u))
        def vdrop():
            d = f.vcs[x['vc']].nicerr(x['mo'])
            if not d: raise RuntimeError('vCenter has no real-time NIC values for this host')
            for k, v in sorted(d.items()):
                if v > 0: add('warn', 'Hosts', x['name'], '%s: %d dropped or error packets in the last minute' % (k, v), x['id'])
            return '+%d in 1 min (vCenter)' % sum(d.values())
        def vmem_():
            return hclive.mem_judge(lambda sv, m_: add(sv, 'Hosts', x['name'], m_, x['id']), f, x, 'Free %.1f%% (vCenter)' % (100 - vmem))
        sshx = ssh and nsx      # SSH 인벤토리(vNIC 포트 · uplink)가 있는 호스트
        if nsx and W('h.tep'): item(o, 'TEP tunnels', 'All up', tep, 'bfd') if sshx else later('TEP tunnels', why)
        if W('h.nic'):
            if sshx: item(o, 'Physical NIC links', 'Uplink NICs up', nic, 'nic')
            elif pn is not None: item(o, 'Physical NIC links', 'Uplink NICs up', vnic, 'nic')
            else: later('Physical NIC links', why if not x.get('mo') else 'vCenter returned no physical NIC list for this host (connection state %s)' % lv.get('state') if lv else 'vCenter could not be read now (%s)' % (HL[1].get('host:' + x['id']) or HL[1].get(x.get('vc')) or 'not read'))
        if W('h.drop'):
            if sshx: item(o, 'Physical NIC drops and errors', 'No increase', lambda: drops(False), 'nic'); item(o, 'VM vNIC receive buffers', 'No increase', lambda: drops(True))
            else:
                if x.get('mo') and x.get('vc') in getattr(f, 'vcs', {}): item(o, 'Physical NIC drops and errors', 'No increase', vdrop, 'nic')
                else: later('Physical NIC drops and errors', why)
                later('VM vNIC receive buffers', why if nsx else 'Read over SSH from the vNIC ports that NSX reports, so it is checked only on NSX-prepared hosts. Physical NIC drops on this host are checked from vCenter')
        if W('h.numa'): item(o, 'NUMA placement', 'VM memory 80% or more local', lambda: nm('host', x), 'numa') if ssh else later('NUMA placement', why)
        if W('h.mem'):
            if sshx: item(o, 'Free memory', 'Memory state high or clear, no swap-in', mem)
            elif vmem is not None and (lv or x.get('mo')): item(o, 'Free memory', 'Memory state high or clear, no swap-in', vmem_)
            else: later('Free memory', why)
        if nsx and W('h.dfw'): item(o, 'DFW sessions', 'Below 80% of the limit', dfw, 'vsip') if sshx else later('DFW sessions', why)
    sel = lambda k: [x for x in f.tree_[k] if x['id'] in ids]
    E, Hs = sel('edges'), sel('hosts')
    # 장비 안의 개체(SR · 게이트웨이 인터페이스 · Edge 포트 · LB · vmnic · vNIC · VMkernel · VM): 그 개체만 점검한다(app/hcobj.py)
    import hcobj, types
    PO = [x for x in walk(f.tree_) if x['id'] in ids and x.get('kind') in hcobj.KINDS and not hcobj.why(f, x)][:hcobj.MAXOBJ]
    EA = {}      # Edge 이름 → 그 Edge의 열린 알람 요약(게이트웨이 SR 카드마다 되풀이하지 않고 결과 위 Edge 머리에 한 번만 표시)
    def ealarm(en, eid, rows):
        with L:
            if en in EA: return
            EA[en] = {'edge': en, 'id': eid, 'rows': [{'sev': 'info', 'm': m, 'tech': raw} for m, raw in rows]}
            out.extend({'sev': 'info', 'cat': 'Edge', 'name': en, 'msg': m, 'id': eid, 'view': '', 'hint': '', 'tech': raw} for m, raw in rows)
    hc = types.SimpleNamespace(f=f, add=add, obj=obj, item=item, skip=skip, W=W, nlim=lambda k: nlim(k), ncrit=ncrit, njudge=njudge, syn=syn, ealarm=ealarm)
    HL = [{}, {}]
    if Hs and (only is None or any(k in only for k in ('h.con', 'h.nic', 'h.drop', 'h.mem'))) and hasattr(f, 'vclive'):
        try: HL[:] = f.vclive(Hs)
        except Exception as e: HL[1].update({x.get('vc'): str(e) or type(e).__name__ for x in Hs})
    if PO:      # 개체 점검(hcobj)도 열린 알람을 판정에 쓴다(서비스 · HA · LB). 알람 서비스가 과부하면 결과 위에 한 번 알린다(QA COV-01)
        ov = hclive.overload_msg(hclive.overload(f))
        if ov: add(ov[0], 'NSX alarms', 'NSX alarm service', ov[1], once=True)
    stop = getattr(f, 'hstop', None) or threading.Event(); f.hstop = stop; stop.clear()
    jobs = [z for k, z in (('n.mgr', ('NSX Manager', mgr, ())), ('n.alarm', ('NSX alarms', alarms, ())), ('n.vc', ('vCenter', vcs, ()))) if only and k in only] + [(e['name'], edge, (e,)) for e in E] + [(h['name'], host, (h,)) for h in Hs] + [(x['name'], lambda x: hcobj.run(hc, x), (x,)) for x in PO]
    prog['total'] = len(jobs)
    def go(n, fn, a):
        if a and stop.is_set(): skip(obj({'edge': 'Edge', 'host': 'Host'}.get(a[0]['kind']) or hcobj.kind_name(a[0]), n, a[0]['id']), 'All checks', 'Cancelled before this device was checked')
        else:
            with L: prog['now'].append(n)
            try: fn(*a)
            except Exception as e: add('unk', 'Check', n, str(e) or type(e).__name__, a[0]['id'] if a else '')
            with L: prog['now'].remove(n)
        with L: prog['n'] += 1
    with CtxPool(3) as pa, CtxPool(HPAR) as pd:      # 장비는 한 번에 HPAR대만 접속한다
        for z in [(pd if a else pa).submit(go, n, fn, a) for n, fn, a in jobs]: z.result()
    o = {'bad': 0, 'warn': 1, 'unk': 2, 'info': 3}; done = lambda k: sum(x['kind'] == k and any(i['sev'] != 'skip' or len(x['items']) > 1 for i in x['items']) for x in objs)
    ok = sorted('%s: %s %s' % (x['name'], i['check'], i['val']) for x in objs for i in x['items'] if i['sev'] == 'ok')
    return {'t': time.time(), 'find': sorted(out, key=lambda z: (o[z['sev']], z['cat'])), 'objs': objs, 'edge_alarms': [v for k, v in sorted(EA.items()) if v['rows']], 'ok': ok, 'edges': done('Edge'), 'hosts': done('Host'), 'parts': sum(x['id'] in {y['id'] for y in PO} for x in objs), 'ne': len(f.tree_['edges']), 'nh': len(f.tree_['hosts']), 'ids': list(ids), 'checks': sorted(only or []), 'par': HPAR, 'cancelled': stop.is_set(), 'mgr': len(f.tree_['mgr'])}


_RN = {}
def rule_name(f, i):
    """방화벽 룰 번호 → NSX 의 룰 이름(10분 보관, 못 찾으면 빈 문자열)"""
    i = str(i or '').strip()
    if not i.isdigit() or i == '0': return ''
    k = (getattr(f, 'px', '') or str(getattr(f.nsx, 'host', '')), i)      # 룰 번호는 NSX Manager마다 따로다
    c = _RN.get(k)
    if c and c[1] > time.time(): return c[0]
    try: n = ((f.nsx.get('/policy/api/v1/search/query', params={'query': 'resource_type:Rule AND rule_id:%s' % i}).get('results') or [{}])[0]).get('display_name') or ''
    except Exception: return ''      # 못 읽은 이름은 10분 동안 '이름 없음'으로 남기지 않는다
    _RN[k] = (n, time.time() + 600); return n

def name_rules(f, rows):
    ids = list(dict.fromkeys(str(s.get('rule') or '') for s in rows if s.get('rule')))[:40]
    with CtxPool(4) as p: nm = dict(zip(ids, p.map(lambda i: rule_name(f, i), ids)))
    for s in rows: s['rule_name'] = nm.get(str(s.get('rule') or ''), '')
    return rows


SES_SHOW = 2000      # 연결 찾기가 화면에 보내는 행 수(넘으면 total · limit · cap 문구로 알린다)


def find_sessions(f, q):
    """모든 Active 게이트웨이 인터페이스와 모든 vNIC에서 한 번에 찾는다."""
    ip = ipq(q.get('ip'), 'IP address'); port = str(int(q['port'])) if q.get('port') else ''; seen, jobs = set(), []
    side = q.get('side') if q.get('side') in ('src', 'dst') else ''; peer = ipq(q['peer'], 'Peer IP') if q.get('peer') else ''      # side: ip가 연결의 출발지(src)인지 목적지(dst)인지. peer: 반대쪽 주소. 포트는 목적지(서버) 쪽 포트로 맞춘다
    dev = set(q['ids'].split(',')) if q.get('ids') else None; scope = []; login = None
    if dev is None:      # 장비를 고르지 않으면 이 IP가 지나는 곳을 스스로 찾는다: VM이면 그 vNIC의 호스트, 그리고 Edge의 게이트웨이 방화벽
        t = f.topo(); z = t.locate(ip); dev = {e['id'] for e in f.tree_['edges'] if not e.get('error')}
        if z.get('hid'): dev.add(z['hid']); scope.append('VM %s (%s) on host %s: DFW of its vNIC' % (z.get('vm'), ip, z.get('host') or '?'))
        elif z.get('vm'):
            h = next((x for x in f.tree_['hosts'] if x['name'] == z.get('host') or x['id'] == getattr(f, 'px', '') + 'host:' + str(z.get('hostid') or '')), None)
            if h and (h.get('nossh') or h.get('error')): scope.append('VM %s runs on host %s. Its distributed firewall can be read after an ESX root login to that host' % (z.get('vm'), h['name'])); login = h['id']
            else: scope.append('VM %s uses this IP but its vNIC was not found on host %s' % (z.get('vm'), z.get('host') or '?'))
        else: scope.append('No VM in the inventory uses this IP, so DFW was not searched')
        if z.get('seg'): scope.append('Segment %s, gateway %s' % (z['seg'], z.get('gw_name') or '?'))
        scope.append('Gateway firewall (GFW) on the active interfaces of %d Edge(s)' % len([e for e in f.tree_['edges'] if not e.get('error')]))
    note = ''; own = {}
    if not q.get('ids') and q.get('go') != '1':      # 장비를 고르지 않은 검색: 접속할 Edge · 호스트를 먼저 모두 보이고 확인을 받는다(QA PERF-03 · OPS-R3 — 호스트가 이미 읽혔거나 Edge뿐이어도)
        ne, nh = ([{'id': d['id'], 'name': d['name']} for d in f.tree_[k] if d['id'] in dev] for k in ('edges', 'hosts'))
        if ne or nh: return {'confirm': {'edges': ne, 'hosts': nh}, 'scope': scope}
    for k in ('edges', 'hosts'):
        for d in f.tree_[k]:
            if d['id'] in dev:
                if d.get('lazy'):
                    try: f.load_host(d)
                    except Exception as e: note = '%s: %s' % (d['name'], e)
                for x in walk({'mgr': [], 'edges': [d], 'hosts': []}): own[x['id']] = 1
    gl = [x for x in walk(f.tree_) if x['id'] in own and x['kind'] == 'lif' and x.get('gfw') and x['ha'] != 'Distributed']; big = len(gl) > 80; gset = None
    if big:      # 게이트웨이가 많으면 이 IP가 지나는 게이트웨이만 확인한다
        t = f.topo(); z = t.locate(ip); gws = {g for g in [z.get('gw')] + (z.get('nat_gws') or []) + [(t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path') for v in z.get('vs', [])] + [p for p in [(t.t0[0]['path'] if len(t.t0) == 1 else '')]] if g}
        for m in t.pool:
            if any(q.get('ip_address') == ip for q in m.get('members', [])): gws |= {(t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path') for v in t.vs if v.get('pool_path') == m['path']}
        gws |= {t.t0of(g) for g in gws if g}; nm = {t.names.get(g, '') for g in gws if g}; gset = {x['id'] for x in gl if x['ptype'] in ('uplink', 'service') and (x['router'].split('-', 1)[-1] in nm or not nm and x['router'].startswith('SR-') and any(x['router'] == 'SR-' + q.get('display_name', '') for q in t.t0))}; gset = set(sorted(gset)[:80])
        note = 'Many gateways exist, so only those this IP passes (%s) were checked, %d interfaces' % (', '.join(sorted(n for n in nm if n)) or 'Tier-0', len(gset))
    if f.lazy:      # 호스트가 많으면 이 IP를 쓰는 VM의 호스트만 읽는다
        t = f.topo(); r = t.locate(ip); note = (note + '. ' if note else '') + ('DFW was searched only on the vNICs of %s' % r['vm'] if r.get('vm') else 'No VM uses this IP, so only the gateway firewall was searched')
    gj = []
    for x in walk(f.tree_):
        if x['id'] not in own: continue
        if f.lazy and x['kind'] == 'vnic' and x['id'] != r.get('vnic'): continue
        if big and x['kind'] == 'lif' and x['id'] not in gset: continue
        if x['kind'] == 'lif' and x.get('gfw') and x['ha'] != 'Distributed': gj.append(x)
        if x['kind'] == 'vnic' and x.get('filter'): jobs.append((x, 'DFW', '%s / %s.%s' % (x['host_name'], x['vm'], x['name'])))
    # QA COV-R1: 게이트웨이 방화벽은 지금 Edge 에 물어 Active 인 SR 의 인터페이스에서만 찾는다(동기화 때 값 아님). 읽지 못한 SR 은 동기화 때 Active 면 찾고 그렇다고 밝힌다
    po_ = {}; ga, gn, _ = hclive.pick_active(f, gj, out=po_) if gj else ([], [], True)
    jobs[:0] = [(x, 'GFW', '%s / %s / %s' % (x['edge_name'], x['router'], x['name'])) for x in ga]
    hanote = [m for sv, m in gn if sv == 'unk']; scope += [m for sv, m in gn if sv == 'info']      # QA COV-R6: 읽지 못한 Edge 는 이유를 남긴다(Active 를 확인했으면 참고만)
    rows, errs = [], []
    with CtxPool(4) as p:
        for (x, t, n), r in [(j, p.submit(f.sessions, j[0])) for j in jobs]:
            try:
                for s in r.result():
                    sa, sp_ = s['src'].rsplit(':', 1)[0], s['dst'].rsplit(':', 1)[0]
                    if ip not in (sa, sp_): continue
                    if side and ip != (sa if side == 'src' else sp_): continue
                    if peer and peer != (sp_ if ip == sa else sa): continue
                    if port and port != s['dst'].rsplit(':', 1)[-1] if side or peer else port and port not in (s['src'].rsplit(':', 1)[-1], s['dst'].rsplit(':', 1)[-1]): continue
                    k = (t, n if t == 'DFW' else x['edge'] + x['lif'], s['proto'], s['src'], s['dst'], s['dir'])
                    if k not in seen: seen.add(k); s.pop('raw', None); rows.append(dict(s, where=t, at=n, id=x['id']))
            except Exception as e: errs.append('%s: %s' % (n, e))
    name_rules(f, rows)
    why = ''
    if not rows:
        why = ('No point to search: this IP is not a VM on an NSX segment and no Edge has a gateway firewall interface for it.' if not jobs else
               'No connection with this address exists right now at the %d points searched. Firewall tables hold only current connections: start the traffic and search again, or turn on repeated search.' % len(jobs))
        miss = [m for m in scope if 'can be read after an ESX root login' in m] + (['Points that could not be read: %d (%s)' % (len(errs), '; '.join(errs[:3]))] if errs else []) + hanote
        if hanote and not jobs: why = 'The gateway firewall was not searched: %s' % '; '.join(hanote[:3])
        elif miss and jobs: why = 'Not every point was searched (%s). %s' % ('; '.join(miss), why)
        if jobs and po_.get('skipped'): why = 'Edges not searched: %d (%s). %s' % (len(po_['skipped']), ', '.join(po_['skipped']), why)      # QA COV-R8: 보지 못한 Edge 가 있으면 빈 결과가 '연결 없음'이 아니다
    return {'rows': rows[:SES_SHOW], 'total': len(rows), 'limit': SES_SHOW, 'cap': 'Showing the first %d of %d connections. Add a port or select fewer points to see the others' % (SES_SHOW, len(rows)) if len(rows) > SES_SHOW else '', 'points': len(jobs), 'errors': errs + ([note] if note else []) + hanote, 'scope': scope, 'why': why, 'login': login, 'where': sorted({n for _, _, n in jobs})[:50]}


# LB 프로필 종류(Policy 검색 resource_type)와 흐름도 세부 정보에 남길 칸
LB_PROF = ('LBHttpProfile', 'LBFastTcpProfile', 'LBFastUdpProfile', 'LBCookiePersistenceProfile', 'LBSourceIpPersistenceProfile', 'LBGenericPersistenceProfile', 'LBHttpMonitorProfile', 'LBHttpsMonitorProfile',
           'LBTcpMonitorProfile', 'LBUdpMonitorProfile', 'LBIcmpMonitorProfile', 'LBPassiveMonitorProfile', 'LBClientSslProfile', 'LBServerSslProfile')
LB_PROF = tuple('resource_type:' + x for x in LB_PROF)
PROF_KEYS = ('path', 'id', 'display_name', 'resource_type', 'x_forwarded_for', 'idle_timeout', 'close_timeout', 'request_url', 'request_method', 'monitor_port', 'interval', 'fall_count', 'rise_count', 'timeout',
             'cookie_mode', 'cookie_name', 'persistence_shared', 'protocols', 'max_fails', 'ha_flow_mirroring_enabled', 'unique_id')      # unique_id: Edge 지속성 표의 KEY 앞부분(LB 지속성 탭)


def tep_map(g):
    """전송 노드 이름(Edge · ESX 호스트) → TEP 주소 목록. MP API transport-nodes/state 의 host_switch_states.endpoints"""
    nm = {x.get('node_id') or x.get('id'): x.get('display_name') for x in g.all('/api/v1/transport-nodes')}
    out = {}
    st, cur = [], ''
    for _ in range(50):      # 이 API는 page_size를 받지 않는다(NSX 4.2.3 실측 400): cursor만 따라간다
        j = g.get('/api/v1/transport-nodes/state' + ('?cursor=' + urllib.parse.quote(cur, safe='') if cur else '')); st += j.get('results') or []; cur = j.get('cursor') or ''
        if not cur: break
    for x in st:
        ips = [e['ip'] for hs in x.get('host_switch_states') or [] for e in hs.get('endpoints') or [] if e.get('ip')]
        n = nm.get(x.get('transport_node_id'))
        if n and ips: out[n] = ips
    return out


class Topo:
    """NSX 구성에서 IP의 위치를 찾는다."""
    LISTS = ('vif', 'vms', 'seg', 'nat', 'vs', 'pool', 'lbs', 't1', 't0', 'ports')

    @staticmethod
    def read(f):
        """NSX 구성 전체. 동기화할 때만 읽어 저장해 두고, 진단은 저장한 것을 쓴다."""
        g = f.nsx; S = lambda t: g.all('/policy/api/v1/search/query?query=resource_type:' + t)
        with CtxPool(6) as p: r = [[r.result() for r in [p.submit(g.all, '/api/v1/fabric/vifs'), p.submit(g.all, '/api/v1/fabric/virtual-machines')] + [p.submit(S, t) for t in ('Segment', 'PolicyNatRule', 'LBVirtualServer', 'LBPool', 'LBService', 'Tier1', 'Tier0', 'SegmentPort')]]][0]
        cut = lambda L, k: [{q: x[q] for q in k if q in x} for x in L]
        d = dict(zip(Topo.LISTS, r)); d['vif'] = cut(d['vif'], ('owner_vm_id', 'lport_attachment_id', 'mac_address', 'ip_address_info')); d['vms'] = cut(d['vms'], ('external_id', 'display_name', 'power_state', 'host_id', 'source')); d['ports'] = cut(d['ports'], ('path', 'parent_path', 'attachment', 'display_name'))
        # 흐름도 세부 정보용: LB 프로필(애플리케이션 · 지속성 · 상태 확인 · SSL)과 전송 노드별 TEP 주소. 못 읽어도 동기화는 계속한다
        try: d['prof'] = cut(S(urllib.parse.quote('(%s)' % ' OR '.join(LB_PROF))), PROF_KEYS)
        except Exception: d['prof'] = []
        try: d['tep'] = tep_map(g)
        except Exception: d['tep'] = {}
        return d

    def __init__(self, f, raw):
        self.f = f; self.svc_ = {}      # NAT 규칙의 서비스 경로 → 서비스 항목(동기화마다 새 Topo라 그때까지만 기억)
        for k in Topo.LISTS: setattr(self, k, raw[k])
        self.profp = {x['path']: x for x in raw.get('prof') or [] if x.get('path')}; self.tep = raw.get('tep') or {}      # 1.0.0.1 이전 동기화 결과에는 없다(다음 동기화부터)
        self.vsip, self.poolp, self.lbp, self.t1p = {}, {x['path']: x for x in self.pool}, {x['path']: x for x in self.lbs}, {x['path']: x for x in self.t1}
        for v in self.vs: self.vsip.setdefault(v.get('ip_address'), []).append(v)
        self.vifip = {}
        for v in self.vif:
            for y in v.get('ip_address_info', []):
                for i in y.get('ip_addresses', []): self.vifip.setdefault(i, v)
        self.nets = []
        for s in self.seg:
            for u in s.get('subnets') or []:
                try: self.nets.append((ipa.ip_network(u.get('network') or u['gateway_address'], False), s))
                except (KeyError, ValueError): pass
        self.names = {x['path']: x.get('display_name', x['path']) for x in self.t1 + self.t0 + self.seg}; self.byport = {(x.get('attachment') or {}).get('id'): x for x in self.ports}; self.vm = {x['external_id']: x for x in self.vms}
        # 색인(대규모: 세그먼트 1만 · VM 3만에서 locate 한 번이 140 ms 이던 것) — 서브넷은 접두사 길이별 사전, 이름 'SR-<게이트웨이>' → 경로
        self.netix = {}
        for n, s in self.nets: self.netix.setdefault((n.version, n.prefixlen), {}).setdefault(int(n.network_address), s)
        self.netlens = {4: sorted((p for v, p in self.netix if v == 4), reverse=True), 6: sorted((p for v, p in self.netix if v == 6), reverse=True)}
        self.srgw = {}
        for p_, n_ in self.names.items():
            if '/tier-0s/' in p_ or '/tier-1s/' in p_: self.srgw.setdefault('SR-' + str(n_), p_)
        self._tix = (None, None, None)

    def seg_of(self, a):
        """주소 a(ip_address)를 담는 가장 긴 서브넷의 세그먼트(같은 길이가 여럿이면 목록에서 먼저 나온 것) — 예전 self.nets 전체 훑기와 같은 결과"""
        mb = 32 if a.version == 4 else 128; ai = int(a)
        for pl in self.netlens.get(a.version, ()):
            s = self.netix[(a.version, pl)].get(ai & (((1 << pl) - 1) << (mb - pl)) if pl else 0)
            if s is not None: return pl, s
        return None

    def has(self, ip):
        """이 NSX 가 이 IP 를 VM · VIP · 세그먼트로 아는가(locate 의 vm · vs · seg 와 같은 판정, 트리 · NAT 는 보지 않는다). 틀린 주소는 ValueError"""
        a = ipa.ip_address(ip)
        if ip in self.vsip: return True
        v = self.vifip.get(ip)
        if v and (self.vm.get(v.get('owner_vm_id')) or {}).get('display_name'): return True
        return self.seg_of(a) is not None

    def tix(self):
        """트리 색인(인벤토리 판마다 한 번): vNIC (VM 이름, MAC 소문자) → 개체, Edge 인터페이스 IP → [개체](트리 순서). walk() 순서의 첫 개체를 지킨다"""
        f = self.f; T = getattr(f, 'tree_', None) or {}; I = getattr(f, 'idx', None)
        key = (id(T), T.get('t'), id(I), len(I) if I is not None else 0)
        if self._tix[0] == key: return self._tix[1], self._tix[2]
        vn, lf = {}, {}
        if T:
            for x in walk(T):
                k = x.get('kind')
                if k == 'vnic': vn.setdefault((x.get('vm'), (x.get('mac') or '').lower()), x)
                elif k == 'lif' and x.get('ptype') in ('uplink', 'service'): lf.setdefault(str(x.get('ip') or '').split('/')[0], []).append(x)
        self._tix = (key, vn, lf); return vn, lf

    def _fresh(self, x):
        """색인이 가리키는 개체가 아직 인벤토리의 그 개체인가(호스트 · Edge 를 다시 읽어 개체가 바뀌었으면 색인을 다시 만든다)"""
        I = getattr(self.f, 'idx', None)
        return I is None or not x.get('id') or I.get(x['id']) is x

    def locate(self, ip, src='', proto='', port=0, nat=True):
        """ip가 NSX 어디에 있는지. ip로 들어오는 트래픽이 지나는 DNAT 연쇄(nat_chain)도 함께: src · proto · port를 주면 규칙의 출발지 · 서비스 조건까지 맞춘다"""
        a, r = ipa.ip_address(ip), {'ip': ip}
        ch = nat_chain(self, src, ip, proto, port) if nat else []
        if ch:
            r['nat'] = ch; tx = [x for x in ch if x['type'] != 'NO_DNAT']; z = tx[0] if tx else ch[0]
            if tx: r.update(dnat=tx[-1]['new'], dnat_port=tx[-1].get('nport') or 0)      # dnat: 연쇄 끝의 주소(그 주소로 VM · VIP · Avi를 다시 찾는다)
            r.update(nat_rule=z['rule'], nat_gw=z['gw'], nat_fm=z['fm'], nat_gws=[x['gw'] for x in ch])      # nat_fm: GFW가 어느 주소로 맞추는지(MATCH_INTERNAL · MATCH_EXTERNAL · BYPASS)
        if ip in self.vsip: r['vs'] = list(self.vsip[ip])
        for v in [self.vifip[ip]] if ip in self.vifip else []:
            if True:
                m = self.vm.get(v['owner_vm_id'], {}); p = self.byport.get(v.get('lport_attachment_id'), {}); r.update(vm=m.get('display_name'), power=m.get('power_state'), host=(m.get('source') or {}).get('target_display_name'), mac=v.get('mac_address'), port=p.get('path'), hostid=m.get('host_id'))
                hx = self.f.idx.get(getattr(self.f, 'px', '') + 'host:' + (m.get('host_id') or ''))      # 캐시만 쓴다(QA PERF-03): 요청 안에서 호스트 SSH를 열지 않는다
                if hx and hx.get('lazy'): r.update(host_lazy=True, hid=hx['id'])      # 호스트 상세(vNIC · DFW 필터 · 업링크)를 아직 불러오지 않음: 화면이 불러오기 단추를 보인다
                k_ = (m.get('display_name'), (v.get('mac_address') or '').lower()); n = self.tix()[0].get(k_)
                if n is not None and not self._fresh(n): self._tix = (None, None, None); n = self.tix()[0].get(k_)
                if n: r.update(vnic=n['id'], filter=bool(n.get('filter')), hid=getattr(self.f, 'px', '') + 'host:' + (m.get('host_id') or ''), uplinks=self.uplinks(m.get('host_id'), n['portset']))
                break
        best = self.seg_of(a)
        if not best and a.is_link_local and r.get('port'):      # IPv6 link-local: 서브넷이 없으므로 VM의 NSX 포트가 속한 세그먼트로(같은 L2 안에서만 닿는다)
            sp = str(r['port']).split('/ports/')[0]; best = next(((0, s) for _, s in self.nets if s.get('path') == sp), None) or next(((0, s) for s in self.seg if s.get('path') == sp), None)
        if best:
            r.update(seg=best[1].get('display_name'), gw=best[1].get('connectivity_path', ''), gw_name=self.names.get(best[1].get('connectivity_path', ''), ''), gwmac='02:50:56:56:44:52')
            if any(str(u.get('gateway_address') or '').split('/')[0] == ip for u in best[1].get('subnets') or []): r['gwip'] = True      # 세그먼트 게이트웨이 주소(분산 라우터 downlink): VM이 없는 것이 정상이다
        if not r.get('vm'):      # Edge 인터페이스(T0 업링크 · 서비스 포트)의 주소
            L = list(self.tix()[1].get(ip) or [])
            if L and not all(self._fresh(x) for x in L): self._tix = (None, None, None); L = list(self.tix()[1].get(ip) or [])
            L.sort(key=lambda x: x.get('ha') != 'Active')
            if L:
                x = L[0]; g = self.srgw.get(x.get('router'), '')
                r.update(lif=x['id'], lif_name='%s / %s / %s' % (x.get('edge_name'), x.get('router'), x['name']), lif_ha=x.get('ha'), lif_gw=g, edge=x.get('edge_name'))
        return r

    def uplinks(self, hostid, ps):
        h = self.f.idx.get(getattr(self.f, 'px', '') + 'host:' + (hostid or '')); return [x['id'] for x in (h or {}).get('children', []) if x['kind'] == 'vmnic' and x['portset'] == ps]

    def srs(self, gw):
        """게이트웨이의 서비스 라우터(SR) 상태를 Edge 목록에서: seen = [(Edge, HA 상태)], unread = [(Edge, 읽지 못한 이유)].
        Active SR(lifs)이 없을 때 '분산 라우팅만(SR 없음)'으로 단정해도 되는지 가른다: Edge를 하나라도 읽지 못했으면 SR이 그 Edge에 있을 수 있다"""
        n = self.names.get(gw, ''); seen, unread, ecl = [], [], {}
        for e in (self.f.tree_ or {}).get('edges') or []:
            if e.get('error'): unread.append((e.get('name') or e.get('ip') or '?', str(e['error'])[:120])); ecl[unread[-1][0]] = (e.get('cluster_id') or '', e.get('cluster') or '')
            for r in e.get('children') or []:
                if r.get('kind') == 'sr' and r.get('name') == 'SR-' + n: seen.append((e.get('name') or '?', r.get('ha') or '?'))
        if unread:      # 읽지 못한 Edge 중 이 게이트웨이의 Edge 클러스터에 속한 것만 본다(관계없는 Edge 하나의 장애로 모든 게이트웨이가 '확인하지 못함'이 되지 않게)
            ec = self.gw_ecs(gw)
            if ec is not None:      # Edge 클러스터가 없으면(분산 라우팅만) Edge 상태와 관계없다. 클러스터는 id로 비교하고(이름은 바뀔 수 있다), id가 없는 옛 인벤토리는 이름으로, 둘 다 모르면 남긴다
                def mine(x):
                    i, n_ = ecl.get(x[0]) or ('', '')
                    return i in ec if i else n_ in ec.values() if n_ else True
                unread = [x for x in unread if ec and mine(x)]
        return seen, unread

    def gw_ecs(self, gw):
        """게이트웨이에 지정된 Edge 클러스터 {id: 이름}(locale-services의 edge_cluster_path). 빈 dict = Edge 클러스터 없음, None = 읽지 못함(그러면 모든 Edge를 본다)"""
        C = self.__dict__.setdefault('_ecs', {})
        if gw in C: return C[gw]
        r = None
        try:
            ids = {m.group(1) for l in self.f.nsx.all('/policy/api/v1' + gw + '/locale-services') or [] for m in [re.search(r'/edge-clusters/([^/]+)$', str(l.get('edge_cluster_path') or ''))] if m}
            if not ids: r = {}
            else:
                try: nm = {k.get('id'): k.get('display_name') or '' for k in self.f.nsx.all('/api/v1/edge-clusters') or []}
                except Exception: nm = {}      # 이름을 못 읽어도 id로 비교할 수 있다
                r = {i: nm.get(i) or i for i in ids}
        except Exception: r = None
        C[gw] = r; return r

    def ha_mode(self, gw):
        return ((self.t1p.get(gw) if '/tier-1s/' in str(gw) else next((x for x in self.t0 if x.get('path') == gw), None)) or {}).get('ha_mode') or ''

    def t0of(self, gw):
        if not gw: return ''
        if '/tier-0s/' in gw: return gw
        return (self.t1p.get(gw) or {}).get('tier0_path', '')

    def arm(self, gw):
        """T0에 붙지 않은 LB 전용 T1(one-arm)이면 서비스 인터페이스가 놓인 세그먼트의 게이트웨이"""
        for x in self.lifs(gw, ('service',)):
            try: g = self.locate(str(x['ip']).split('/')[0]).get('gw')
            except ValueError: continue
            if g: return g
        return ''

    def lifs(self, gw, ptypes):
        n = self.names.get(gw, ''); out = []
        for e in self.f.tree_['edges']:
            for r in e.get('children', []):
                if r['kind'] == 'sr' and r['ha'] == 'Active' and r['name'] == 'SR-' + n: out += [x for x in r['children'] if x['ptype'] in ptypes and x['router'] == r['name']]
        return out


class MultiTopo:
    """여러 NSX 의 Topo 묶음(hub.topo()). 목록(seg · t1 · vs …)은 인스턴스를 이어 붙여 읽기만 한다(환경 지도처럼 목록을 세는 곳).
    경로 · 이름으로 찾는 일은 parts(인스턴스별 (Fabric, Topo, 이름))로 한다 — Policy 경로는 인스턴스끼리 겹칠 수 있어(/infra/tier-1s/T1-01) 합친 사전은 만들지 않는다.
    locate 는 그 IP 를 아는 인스턴스의 Topo 로 찾고 결과에 inst(표시) · inst_name 을 단다"""
    def __init__(self, parts):
        self.parts = [(f, f.topo(), nm) for f, nm in parts]
        for k in Topo.LISTS: setattr(self, k, [x for _, t, _ in self.parts for x in getattr(t, k)])
        self.f = self.parts[0][0]

    def part_of(self, ip):
        """IP 가 잡히는 인스턴스. 둘 이상에 있으면(주소 공간이 겹치는 NSX) 첫 NSX 로 짐작하지 않고 거절한다(QA A-16)"""
        hit = [p for p in self.parts if p[1].has(ip)]
        if len(hit) > 1: raise ValueError('%s is in more than one NSX instance (%s). Pick the NSX instance in the instance switcher first' % (ip, ', '.join(nm for _, _, nm in hit)))
        return hit[0] if hit else self.parts[0]

    def has(self, ip): return any(t.has(ip) for _, t, _ in self.parts)

    def locate(self, ip, *a, **k):
        f, t, nm = self.part_of(ip); r = t.locate(ip, *a, **k); r['inst'] = getattr(f, 'px', ''); r['inst_name'] = nm; return r


def topo_parts(f):
    """[(Fabric, Topo, 인스턴스 이름)] — 허브(여러 NSX)면 인스턴스마다, Fabric 하나면 하나. 이름은 인스턴스가 둘 이상일 때만 채운다"""
    if hasattr(f, 'topos'):
        P = f.topos(); nm = (lambda g: f.name(g)) if len(P) > 1 and hasattr(f, 'name') else (lambda g: '')
        return [(g, t, nm(g)) for g, t in P]
    return [(f, f.topo(), '')]


def diagnose(f, q):
    """경로 진단 = 경로 · 구간 확인(_diagnose) + 밖 → NSX 구간 안내 · 북남 라우팅 · 방화벽 규칙(path_extra)"""
    t0 = time.time(); d = _diagnose(f, q); t1 = time.time()
    try: path_extra(f, q, d)
    except Exception as e: d.setdefault('fw', {'err': 'Not readable: %s' % (str(e)[:160] or type(e).__name__), 'gfw': [], 'dfw': []})
    try: places(f, q, d)
    except Exception as e:      # 흐름도의 장소 표시는 덧붙이는 정보다: 실패해도 진단 결과는 그대로. 다만 그림이 구역 없이 그려지는 이유를 알린다
        d['place_err'] = str(e)[:160] or type(e).__name__
        d['checks'].append({'sev': 'unk', 'name': 'Diagram', 'msg': 'Where each hop runs (host, Edge) could not be worked out: %s. The diagram shows the hops without their hosts and Edges. Sync the inventory and run the diagnosis again' % d['place_err'], 'id': '', 'view': ''})
    t2 = time.time(); nat_summary(q, d)
    d['took'] = {'path': round(t1 - t0, 2), 'fw': round(t2 - t1, 2), 'all': round(time.time() - t0, 2)}      # 단계별 실제 소요 시간(화면의 조사 과정 표시)
    return d


def nat_summary(q, d):
    """요약 한 줄: 주소가 바뀐 경로(목적지 DNAT 연쇄 · 출발지 SNAT 연쇄)"""
    N = [h['nat'] for h in d.get('hops') or [] if h.get('kind') == 'nat' and isinstance(h.get('nat'), dict) and h['nat'].get('new')]
    port = int(q['port']) if str(q.get('port') or '').isdigit() and q.get('proto') != 'icmp' else 0; d['natpath'] = []
    for k, L, a, p, m in (('dst', [x for x in N if x.get('dir') != 'out'], str(q.get('dst') or ''), port, 'Destination address on the path: %s'), ('src', [x for x in N if x.get('dir') == 'out'], str(q.get('src') or ''), 0, 'Source address on the path: %s')):
        tx = nat_text(a, L, p)
        if tx: d['natpath'].append({'side': k, 'text': tx}); d['checks'].append({'sev': 'info', 'name': 'NAT path', 'msg': m % tx, 'id': '', 'view': ''})


def same_ip(src, dst):
    if ipa.ip_address(src) == ipa.ip_address(dst): raise ValueError('The source and the destination are the same address (%s). Enter the address of the other end as the destination' % src)


def ename(f, ip):
    """Edge 관리 IP → Edge 이름(못 찾으면 IP)"""
    return next((e['name'] for e in (f.tree_ or {}).get('edges', []) if e.get('ip') == ip), ip)


TLS_PORTS = {'443', '8443', '636', '993', '995', '465', '5671', '6443'}      # L4 TCP 가상 서버가 이 포트면 TLS가 LB를 그대로 지난다고 본다(추론)
LB_KIND = {'l4tcp': 'L4 TCP', 'l4udp': 'L4 UDP', 'l7http': 'L7 HTTP', 'ssl_off': 'HTTPS · SSL offload', 'ssl_e2e': 'HTTPS · SSL end-to-end', 'ssl_pass': 'TLS passthrough (L4 TCP)'}


def lb_kind(t, v):
    """가상 서버 유형: 애플리케이션 프로필 종류 + client · server SSL 바인딩. 프로필을 읽지 못했으면 경로 이름으로 짐작한다(NSX 기본: 프로필이 없으면 TCP)"""
    ap = v.get('application_profile_path') or ''; a = (getattr(t, 'profp', {}) or {}).get(ap) or {}
    rt = a.get('resource_type') or ('LBFastUdpProfile' if 'udp' in ap.lower() else 'LBHttpProfile' if 'http' in ap.lower() else 'LBFastTcpProfile')
    cs, ss = v.get('client_ssl_profile_binding'), v.get('server_ssl_profile_binding')
    pr = any(str(x.get('ssl_mode') or '') == 'SSL_PASSTHROUGH' for r in v.get('rules') or [] for x in r.get('actions') or [])
    if rt == 'LBFastUdpProfile': k = 'l4udp'
    elif rt == 'LBFastTcpProfile': k = 'ssl_pass' if set(map(str, v.get('ports') or [])) & TLS_PORTS else 'l4tcp'
    else: k = 'ssl_e2e' if cs and ss else 'ssl_off' if cs else 'l7http'
    return k, rt, a, pr


def lb_info(f, t, v, po, s, gw, vip, one, lbx):
    """흐름도의 LB 상자: VIP → Pool 멤버. 유형 · SNAT · TLS · 지속성 · 상태 확인은 NSX 구성(동기화한 가상 서버 · Pool · 프로필)에서 읽는다"""
    sn = po.get('snat_translation') or {}; st = sn.get('type') or ''
    snat = {'LBSnatAutoMap': 'Automap', 'LBSnatDisabled': 'Disabled', 'LBSnatIpPool': 'IP pool'}.get(st, st.replace('LBSnat', '') if st else ('Automap' if po else ''))
    ips = [str(x.get('ip_address') or '') for x in sn.get('ip_addresses') or []]
    if snat == 'Automap':
        L = t.lifs(gw, ('service',)) or t.lifs(gw, ('uplink',)); ips = [str(L[0].get('ip') or '').split('/')[0]] if L and L[0].get('ip') else []
    P = getattr(t, 'profp', {}) or {}; nm = lambda p: (P.get(p) or {}).get('display_name') or str(p or '').rsplit('/', 1)[-1]
    k, rt, a, pr = lb_kind(t, v); cs, ss = v.get('client_ssl_profile_binding') or {}, v.get('server_ssl_profile_binding') or {}
    pp = v.get('lb_persistence_profile_path') or ''; pe = P.get(pp) or {}
    mon = [{'name': nm(m), 'type': (P.get(m) or {}).get('resource_type', '').replace('LB', '').replace('MonitorProfile', '') or '?', 'port': (P.get(m) or {}).get('monitor_port') or '', 'url': (P.get(m) or {}).get('request_url') or ''} for m in po.get('active_monitor_paths') or []]
    return {'vs': v.get('display_name', ''), 'vip': vip, 'ports': list(v.get('ports') or []), 'enabled': v.get('enabled', True), 'pool': po.get('display_name', ''), 'algo': po.get('algorithm') or ('ROUND_ROBIN' if po else ''),
            'snat': snat, 'snat_ips': [i for i in ips if i][:4], 'lb': s.get('display_name', ''), 'gw': gw, 'gw_name': t.names.get(gw, ''), 'onearm': bool(one), 'edge': ename(f, lbx[0]['edge']) if lbx else '', 'vs_state': '', 'members': [],
            'kind': k, 'kind_name': LB_KIND[k], 'l7': k in ('l7http', 'ssl_off', 'ssl_e2e'), 'tls_client': k in ('ssl_off', 'ssl_e2e', 'ssl_pass'), 'tls_server': k in ('ssl_e2e', 'ssl_pass'), 'tls_end': k in ('ssl_off', 'ssl_e2e'), 'pass_rule': pr,
            'app': {'name': nm(v.get('application_profile_path')) if v.get('application_profile_path') else 'default-tcp-lb-app-profile', 'type': rt.replace('LB', '').replace('Profile', ''), 'xff': a.get('x_forwarded_for') or '', 'idle': a.get('idle_timeout'), 'read': bool(a)},
            'cssl': {'profile': nm(cs.get('ssl_profile_path')), 'cert': nm(cs.get('default_certificate_path')), 'auth': cs.get('client_auth') or ''} if cs else None,
            'sssl': {'profile': nm(ss.get('ssl_profile_path')), 'cert': nm(ss.get('client_certificate_path')) if ss.get('client_certificate_path') else '', 'auth': ss.get('server_auth') or ''} if ss else None,
            'persist': {'name': nm(pp), 'type': (pe.get('resource_type') or '').replace('LB', '').replace('PersistenceProfile', '') or '?', 'cookie': pe.get('cookie_name') or '', 'mode': pe.get('cookie_mode') or ''} if pp else None,
            'mon': mon, 'pmon': nm(po.get('passive_monitor_path')) if po.get('passive_monitor_path') else '', 'mux': bool(po.get('tcp_multiplexing_enabled'))}


def places(f, q, d):
    """흐름도용: 구간마다 놓인 곳(place: host · edge · phys · out, 이름)과 SNAT. 장비에 접속하지 않는다(동기화한 목록만)"""
    t = f.topo(); hops = d.get('hops') or []; idx = f.idx
    def of(h):
        for i in h.get('ids') or []:
            x = idx.get(i)
            if not x: continue
            if x['kind'] in ('lif', 'lb', 'sr', 'pport'): return ('edge', x.get('edge_name') or ename(f, x.get('edge')))
            if x['kind'] in ('vnic', 'vmnic', 'vmk'): return ('host', x.get('host_name') or '')
        return None
    segp = {x.get('path'): x for x in t.seg}
    def vlan_vm(h):      # VM의 vNIC가 NSX 오버레이 세그먼트가 아님(vSwitch · VDS 포트 그룹 또는 NSX VLAN 세그먼트): Edge까지 Geneve가 아니라 물리망(VLAN)을 지난다
        ip = str(h.get('sub') or '').split(' ')[0].split(':')[0]
        try: X = t.locate(ip, nat=False)
        except ValueError: return False
        if not X.get('vm'): return False
        sp = (next((x for x in t.ports if x.get('path') == X.get('port')), {}) or {}).get('parent_path') if X.get('port') else None
        return not sp or bool((segp.get(sp) or {}).get('vlan_ids'))
    for h in hops:
        if h.get('place'): continue      # 진단이 이미 정한 곳(L2 bridge 구간 · bridge 너머 VLAN 쪽 주소)
        p = of(h)
        if p and p[0] == 'host' and h['kind'] in ('src', 'dst') and vlan_vm(h): h['place'] = {'t': 'host', 'n': p[1] or '', 'vlan': True}; continue
        if not p and h['kind'] == 'phys': p = ('phys', '')
        if not p and h['kind'] in ('src', 'dst'):
            ip = str(h.get('sub') or '').split(' ')[0].split(':')[0]
            try: X = t.locate(ip)
            except ValueError: X = {}
            p = ('host', X['host']) if X.get('vm') and X.get('host') else ('out', '') if not (X.get('seg') or X.get('vm') or X.get('lif')) else None
            if p and p[0] == 'host' and not X.get('seg'): h['place'] = {'t': 'host', 'n': p[1], 'vlan': True}; continue      # NSX 세그먼트가 아닌 포트 그룹(VLAN)의 VM: 물리망을 지나 Edge uplink로 간다
            if not p and X.get('lif'): p = ('edge', X.get('edge') or '')      # Edge 인터페이스 주소
            if not p and X.get('gwip'): h['_inh'] = 1      # 세그먼트 게이트웨이 주소(분산 라우터): VM이 없는 것이 정상, 앞 구간(출발지 호스트)의 분산 라우터가 답한다
            elif not p:      # NSX 세그먼트 대역인데 VM을 찾지 못함(꺼짐 · 지워짐 · VM이 아닌 장비 · 동기화 전), 또는 VM의 호스트를 모름: 앞 구간의 호스트를 물려받지 않는다
                h['place'] = {'t': 'unknown', 'n': '', 'why': 'nohost' if X.get('vm') else 'novm', 'seg': X.get('seg') or ''}; continue
        if not p and h.get('lb'): p = ('edge', h['lb'].get('edge') or '')
        if not p and h.get('unread'): h['place'] = {'t': 'edge', 'n': '', 'unread': True}; continue      # SR을 읽지 못한 게이트웨이: Edge 위인지조차 확인하지 못했지만 SR이라면 Edge다. 이름은 비운다
        if p: h['place'] = {'t': p[0], 'n': p[1] or ''}
    for k, h in enumerate(hops):      # NAT · 분산 라우터 · 세그먼트: 앞뒤 구간에서 물려받는다(출발지 · 목적지 · Pool 멤버는 물려받지 않는다)
        if h.get('place') or h['kind'] in ('src', 'dst') and not h.pop('_inh', 0): continue
        if h['kind'] == 'nat':
            g = (h.get('nat') or {}).get('gw'); z = next((x for x in hops if x.get('gw') == g and x.get('place')), None)
            if z: h['place'] = dict(z['place']); continue
        near = [x for x in hops[k - 1::-1] if x.get('place') and x['place']['t'] in ('host', 'edge')] if k else []
        nxt = [x for x in hops[k + 1:] if x.get('place') and x['place']['t'] in ('host', 'edge')]
        if h.get('dr'):
            z = (near[0] if near else None) or next((x for x in nxt if x['place']['t'] == 'host'), None)      # 분산 라우터는 패킷이 있는 곳에서 처리된다: 앞 구간이 Edge SR이면 그 Edge(Traceflow 실측: T1 SR 뒤 T0 · T1 DR이 같은 Edge)
            h['place'] = dict(z['place']) if z else {'t': 'host', 'n': ''}; h['place']['dr'] = True
        elif near or nxt: h['place'] = dict((near or nxt)[0]['place'])
    tp = getattr(t, 'tep', {}) or {}      # 흐름도의 Geneve 구간에 TEP 주소(구성 기준: 전송 노드 상태 API, Traceflow 관찰 아님)
    d['teps'] = {n: tp[n] for n in {(h.get('place') or {}).get('n') for h in hops} if n and n in tp}


def _diagnose(f, q):
    src, dst = ipq(q.get('src'), 'Source IP'), ipq(q.get('dst'), 'Destination IP'); proto = q.get('proto') or 'tcp'; port = int(q['port']) if q.get('port') else 0
    if proto not in ('tcp', 'udp', 'icmp') or not 0 <= port <= 65535: raise ValueError('Invalid protocol or port')
    same_ip(src, dst)
    t = f.topo(); A, B0 = t.locate(src, nat=False), t.locate(dst, src, proto, port); hops, chk, pts = [], [], []
    SA, SB = bridgediag.bseg(t, A), bridgediag.bseg(t, B0)      # L2 bridge 세그먼트(bridge_profiles)에 놓인 쪽
    for X, S_ in ((A, SA), (B0, SB)):
        if S_ and X.get('vm') and not X.get('seg'): X['seg'] = S_.get('display_name')      # 게이트웨이 서브넷이 없는 bridge 세그먼트의 VM: 포트로 세그먼트를 안다
    jobs, bg = [], CtxPool(8)
    def hop(kind, name, sub='', ids=(), leg='', gw='', dr=False): hops.append(dict({'kind': kind, 'name': name, 'sub': sub, 'ids': [i for i in ids if i], 'leg': leg}, **({'gw': gw, 'dr': dr} if gw else {})))      # gw: 이 구간의 게이트웨이 경로(방화벽 단계용), dr: 분산 라우터만 지남(SR · GFW 없음)
    def add(sev, name, msg, tid='', view=''): chk.append({'sev': sev, 'name': name, 'msg': msg, 'id': tid, 'view': view})
    pe = '' if proto == 'icmp' else ' port %d' % port if port else ''; 
    flt = lambda a, b: 'host %s and host %s and %s%s' % (a, b, proto, pe)      # pe: 포트 변환 DNAT 뒤에는 바뀐 포트
    def pt(i, e):
        if i and (i, e) not in pts: pts.append((i, e))
    final, leg = dst, flt(src, dst)
    def endpoint(X, who, e):
        if not X.get('vm'): return
        if X.get('power') != 'VM_RUNNING': add('bad', who, 'VM %s power state %s' % (X['vm'], X.get('power')))
        else: add('ok', who, 'Found VM %s, powered on, on host %s, %s' % (X['vm'], X.get('host'), ('connected to segment %s' % X['seg']) if X.get('seg') else 'segment not identified: no NSX segment has a gateway subnet that contains this IP'), X.get('vnic', ''))
        if X.get('vnic') and not X.get('port'):      # 표준 vSwitch · NSX가 관리하지 않는 포트 그룹: 호스트에 DFW 필터가 붙어 있어도 규칙이 적용되지 않는다(P1 4.2.3 실측: vSwitch0 VM에 Applied To DROP 규칙 → 통신 성공)
            add('info', who + ' DFW', 'DFW is not applied: VM %s is on a port group that NSX does not manage (no NSX segment port)' % X['vm'], X['vnic']); pt(X['vnic'], e)
        elif X.get('vnic'):
            x = f.idx[X['vnic']]
            if X['filter']:
                jobs.append(bg.submit(dfw, x, who)); pt(x['id'] + '#pre', e); pt(x['id'] + '#post', e)
            else: add('warn', who + ' DFW', 'No DFW filter (in the Exclusion List or not on an NSX segment)', x['id']); pt(x['id'], e)
        else:
            h = f.idx.get(getattr(f, 'px', '') + 'host:' + (X.get('hostid') or '')) or {}
            if h.get('lazy'): add('unk', who, 'Host details are not loaded, so the vNIC and DFW were not checked. Load the host details and run the diagnosis again', h['id'], 'hostload')      # PERF-03: 진단이 스스로 호스트에 접속하지 않는다
            else: add('unk', who, 'The vNIC and DFW were not checked: %s' % h['nossh'] if h.get('nossh') else 'The vNIC was not found on the host. Sync the inventory', h.get('id', '') if h.get('nossh') else '')
    def dfw(x, who):
                try:
                    def drops():
                        o_ = f.ssh('host', x['host']).run('vsipioctl getfilterstat -f %s' % x['filter']); m_ = re.search(r'v4 drop:\s*(\d+)\s+(\d+)', o_ or '')
                        if not m_: raise LookupError('The host did not return DFW drop counters for filter %s (%s)' % (x['filter'], ((o_ or '').strip().splitlines() or ['no output'])[0][:80]))
                        return [int(z) for z in m_.groups()]
                    a = drops(); time.sleep(2); b = drops(); d = sum(b) - sum(a)
                    if d: add('warn', who + ' DFW', 'DFW dropped %d packets on this vNIC during the 2-second check. Some traffic of this VM is being blocked now, not necessarily this traffic: the firewall rule check shows whether a rule drops this traffic' % d, x['id'], 'rules')
                    elif sum(b): add('info', who + ' DFW', 'No DFW drop during the 2-second check. Earlier, DFW dropped %d packets on this vNIC (counter Rx %d, Tx %d, since the filter was created). It is not known which traffic was dropped or when. Select View to see the rules' % (sum(b), b[0], b[1]), x['id'], 'rules')
                    else: add('ok', who + ' DFW', 'DFW has dropped no packet on this vNIC (2-second check and total counter are 0)', x['id'], 'rules')
                except LookupError as ex: add('unk', who + ' DFW', str(ex))
                except Exception as ex: add('unk', who + ' DFW', 'DFW drop counters could not be read: %s' % (str(ex)[:120] or type(ex).__name__))
    T0 = t.t0of(A.get('gw')) or t.t0of(B0.get('gw')) or t.t0of(B0.get('nat_gw')) or next((t.t0of((next((s for s in t.lbs if s['path'] == v.get('lb_service_path')), {})).get('connectivity_path', '')) for v in B0.get('vs', [])), '')
    T0 = T0 or t.t0of(B0.get('lif_gw')) or t.t0of(A.get('lif_gw'))
    if not T0 and len(t.t0) == 1: T0 = t.t0[0]['path']
    def north(e, gw, out=False, el=None):
        """T0와 T1을 지나는 구간. 밖에서 들어오면 T0 → T1, 안에서 나가면 T1 → T0 순서다. el: 게이트웨이별 필터(SNAT으로 출발지가 바뀐 뒤)"""
        z = t.t0of(gw) or T0; u = t.lifs(z, ('uplink',)); e1 = (el or {}).get(gw, e); e = (el or {}).get(z, e)
        l1 = t.lifs(gw, ('uplink',)) if gw and '/tier-1s/' in gw else []
        def p0():
            if u: t0hop(z, u, e, l1)
            elif z: srmiss('T0', z, e)
        def p1():
            if gw and '/tier-1s/' in gw:
                l = l1
                if l: hop('T1', t.names.get(gw), 'Active %s' % l[0]['edge_name'], [x['id'] for x in l], e1, gw); [pt(x['id'], e1) for x in l]; gfw(l[0], e1)
                else: srmiss('T1', gw, e1)
        (p1(), p0()) if out else (p0(), p1())
        for x in u: gfw(x, e)
    def t0hop(z, u, e, l1=()):
        """T0 SR 구간. Active SR이 둘 이상의 Edge에 있으면(Active/Active, ECMP) 어느 Edge가 이 흐름을 처리하는지 구성만으로는 모른다: 단정하지 않고 Edge 목록을 그대로 보인다"""
        ed = list(dict.fromkeys(x['edge_name'] for x in u)); e0 = next((x['edge_name'] for x in l1 if x['edge_name'] in ed), '')
        if e0: u = sorted(u, key=lambda x: x['edge_name'] != e0)      # T1 SR과 같은 Edge의 T0 SR을 먼저(같은 Edge 안 링크로 넘어간다)
        aa = len(ed) > 1 or t.ha_mode(z) == 'ACTIVE_ACTIVE'
        hop('T0', t.names.get(z, z), ('ECMP (Active/Active) on %s: %s' % (', '.join(ed), ', '.join(x['name'] for x in u))) if aa else '%s Active: %s' % (u[0]['edge_name'], ', '.join(x['name'] for x in u)), [x['id'] for x in u], e, z); [pt(x['id'], e) for x in u]
        if aa:
            hops[-1]['ecmp'] = ed
            add('info', 'T0 ECMP', 'Tier-0 %s is Active/Active on %d Edge(s) (%s). Which Edge carries this flow depends on the ECMP hash of the physical router and the Edge, so the diagram does not pick one. Use Traceflow or the Edge sessions to see the Edge' % (t.names.get(z, z), len(ed), ', '.join(ed)))
    def srmiss(kind, g, e):
        """Active SR(업링크)을 찾지 못한 게이트웨이: Edge를 읽지 못했으면 '읽지 못함'과 이유, SR이 있는데 Active가 없으면 그 상태, SR이 아예 없으면 분산 라우팅(T1만)"""
        nm = t.names.get(g, g); seen, unread = t.srs(g)
        ec = t.gw_ecs(g) if kind == 'T1' and not seen and not unread else None
        if kind == 'T1' and not seen and not unread and not ec: hop('T1', nm, 'Distributed routing (no SR)', (), e, g, True); return
        if ec:      # Edge 클러스터가 지정돼 있는데 그 SR을 어느 Edge에서도 보지 못함: 분산 라우팅으로 단정하지 않는다
            why = 'No service router found on edge cluster %s' % ', '.join(sorted(ec.values()))
            msg = 'Tier-1 %s has edge cluster %s, but its service router (SR) was not found on any Edge that was read. Whether this traffic passes a service router and its gateway firewall is not known. Sync the inventory and run the diagnosis again' % (nm, ', '.join(sorted(ec.values())))
        elif unread:
            why = 'Edge not read: %s' % '; '.join('%s (%s)' % x for x in unread)
            msg = 'The active service router of %s was not identified because Edge information could not be read: %s. Whether this traffic passes a service router (SR) and its gateway firewall is not known. Check SSH to the Edge and sync again' % (nm, '; '.join('%s — %s' % x for x in unread))
        else:
            why = 'No Active SR (%s)' % ', '.join('%s %s' % x for x in seen) if seen else 'No active uplink found'
            msg = ('The service router of %s is not Active on any Edge (%s). The Edges may be switching over (HA failover). Run the diagnosis again' % (nm, ', '.join('%s %s' % x for x in seen))) if seen else 'No active uplink found for %s' % nm
        hop(kind, nm, why, (), e, g); hops[-1]['unread'] = why
        add('unk', kind, msg)
    def gwhop(g, e):
        """연쇄 NAT의 다음 게이트웨이(SR) 구간. 이미 그린 게이트웨이는 다시 그리지 않는다"""
        if not g or any(h.get('gw') == g for h in hops): return
        l = t.lifs(g, ('uplink',))
        if not l: srmiss('T0' if '/tier-0s/' in g else 'T1', g, e); return
        if '/tier-0s/' in g: t0hop(g, l, e)
        else: hop('T1', t.names.get(g, g), 'Active %s' % l[0]['edge_name'], [x['id'] for x in l], e, g)
        for x in l: pt(x['id'], e); gfw(x, e)
    def nathop(s_, e):
        """NAT 단계 하나: 카드(바뀌기 전 → 뒤 주소 · 포트, 규칙, 게이트웨이)와 판정 행"""
        ap = lambda a, p: '%s:%d' % (a, p) if p else a; gn = s_['gw_name'] or '?'
        o_, n_ = ap(s_['orig'], s_['port'] if s_.get('nport') and s_.get('dir') != 'out' else 0), ap(s_['new'], s_['nport'] if s_.get('dir') != 'out' else 0)
        if s_['type'] in ('NO_DNAT', 'NO_SNAT'):
            hop('nat', '%s %s' % (s_['type'], s_['rule']), '%s not translated on %s' % (s_['orig'], gn), (), e); hops[-1]['nat'] = s_
            add('info', s_['type'], 'Rule %s on %s matched first, so %s is not translated on this gateway' % (s_['rule'], gn, s_['orig']))
        else:
            hop('nat', '%s %s' % (s_['type'], s_['rule']), '%s → %s on %s' % (o_, n_, gn), (), e); hops[-1]['nat'] = s_
            add('ok', s_['type'], '%s → %s (%s, %s)' % (o_, n_, s_['rule'], gn))
        if s_.get('scope'): add('info', 'NAT', 'NAT rule %s on %s applies only on %s. Lynceus does not check which interface the traffic uses (inference)' % (s_['rule'], gn, ', '.join(s_['scope'])))
        if s_.get('svc_unk') and s_['type'] != 'REFLEXIVE': add('info', 'NAT', 'NAT rule %s on %s applies only to its service, which could not be matched to this traffic (port not given or service not readable). It is assumed to apply' % (s_['rule'], gn))
        if s_.get('loop'): add('bad', 'NAT loop', 'NAT rule %s on %s translates back to %s, which was already on the path. The path stops here' % (s_['rule'], gn, s_['new']))
        if s_.get('cut'): add('warn', 'NAT', 'The NAT chain was followed for %d steps only' % NAT_MAX)
    done = set()
    def gfw(x, e):
        if not x.get('gfw') or (x['id'], e) in done: return
        done.add((x['id'], e)); jobs.append(bg.submit(gfw1, x, e))
    def gfw1(x, e):
        ips = re.findall(r'host (\S+)', e); pr = re.search(r'\b(tcp|udp|icmp)\b', e); po = re.search(r'port (\d+)', e)
        try:
            n = [s for s in f.sessions(x) if all(i in (s['src'].rsplit(':', 1)[0], s['dst'].rsplit(':', 1)[0]) for i in ips) and (not pr or pr.group(1) in str(s.get('proto', '')).lower()) and (not po or po.group(1) in (s['src'].rsplit(':', 1)[-1], s['dst'].rsplit(':', 1)[-1]))]      # 같은 두 주소 사이의 다른 서비스 세션은 세지 않는다
            st = sorted({s['state'] for s in n if s.get('state')})
            half = [s for s in n if re.search(r'SYN_SENT|SYN_RCVD|SYN', s['state'])]
            add('warn' if half else 'ok' if n else 'info', 'GFW sessions %s / %s' % (x['router'], x['name']), '%d%s' % (len(n), ' — ' + ', '.join(st[:4]) if st else '') if n else 'No session for these addresses now (no traffic, or it does not reach this point)', x['id'], 'ses')
        except Exception as ex: add('unk', 'GFW sessions %s' % x['name'], str(ex))
    hop('src', A.get('vm') or src, '%s%s' % (src, ' · Edge interface ' + A['lif_name'] if A.get('lif') and not A.get('vm') else ' · ' + A['seg'] if A.get('seg') else ' · Outside NSX' if not A.get('vm') else '' if onnsx(A) else ' · ' + PG_OUT), [A.get('vnic') or A.get('lif')], leg)
    if A.get('lif'): add('info', 'Source', 'The address %s is the interface %s on Edge %s (%s)' % (src, A['lif_name'], A.get('edge') or '?', A.get('lif_ha') or 'HA state unknown'), A['lif'])
    elif A.get('vm') and not onnsx(A): add('info', 'Source', '%s (VM %s) is on a port group that is not an NSX overlay segment. Its traffic reaches NSX over the physical network and the Tier-0 uplink' % (src, A['vm']))
    elif not A.get('vm') and not A.get('seg'): add('info', 'Source', '%s appears to be outside NSX' % src)
    endpoint(A, 'Source', leg)
    for u in A.get('uplinks', [])[:2]: pt(u, leg)
    def brhop(s_, e):
        """L2 bridge 구간 카드: 세그먼트 s_ 의 bridge 가 Active 인 Edge(못 읽었으면 구성상 Primary) · VLAN · 상태 · 판정"""
        bi = bridgediag.info(f, t, s_); ed = next((x for x in bi['edges'] if x['name'] == (bi['active'] or bi['primary'])), {})
        hop('bridge', 'Bridge ' + bi['profile'], bridgediag.text(bi), [ed.get('id')], e); hops[-1]['bridge'] = bi
        hops[-1]['place'] = dict({'t': 'edge', 'n': ed.get('name') or ''}, **({} if bi['active'] else {'cfg': True}))
        for sv_, m_ in bi['find']: add(sv_, 'L2 bridge', m_, ed.get('id') or '')
        return bi
    def vside(h, bi, s_):      # bridge 너머 VLAN 쪽 주소(NSX VM 아님): 물리망 구역에, 흐름선은 VLAN id
        h['place'] = {'t': 'phys', 'n': ''}; h['bridged'] = {'vlan': bi['vlan'] or '?', 'seg': s_.get('display_name') or ''}
    if SA and not A.get('vm') and not A.get('lif') and not A.get('gwip'):      # 출발지가 bridge 세그먼트 서브넷의 VLAN 쪽 장비: 먼저 bridge 를 지나 오버레이로 들어온다
        bi = brhop(SA, leg); vside(hops[0], bi, SA); hops.insert(1, hops.pop())
        add('info', 'Source', '%s is in segment %s but is not an NSX VM: it is taken to be a device on VLAN %s, bridged into the segment by bridge %s (inference)' % (src, SA.get('display_name'), bi['vlan'] or '?', bi['profile']))
    if SA and A.get('vm') and not SA.get('connectivity_path') and SB is not SA and not B0.get('vs') and not B0.get('nat'):
        # 게이트웨이가 없는(Tier-1 · Tier-0 에 붙지 않은) bridge 세그먼트: 밖으로 나가는 길은 bridge 하나뿐이다
        hop('sw', SA.get('display_name'), 'Overlay segment without a gateway · the bridge is its only way out', (), leg)
        bi = brhop(SA, leg)
        if B0.get('vm') or B0.get('lif') or onnsx(B0):
            hop('phys', 'Physical network', 'VLAN %s · routing beyond the bridge is not followed' % (bi['vlan'] or '?'), (), leg)
            hop('dst', B0.get('vm') or final, '%s · %s' % (final, B0.get('seg') or 'NSX'), [B0.get('vnic')], leg); endpoint(B0, 'Destination', leg)
        else: hop('dst', final, '%s · VLAN %s side of bridge %s' % (final, bi['vlan'] or '?', bi['profile']), (), leg); vside(hops[-1], bi, SA)
        add('info', 'L2 bridge', 'Segment %s has no gateway (it is not connected to a Tier-1 or Tier-0 gateway), so its traffic to %s leaves through bridge %s onto VLAN %s. Lynceus does not follow the physical network beyond the bridge' % (SA.get('display_name'), final, bi['profile'], bi['vlan'] or '?'))
        return finish(f, t, hops, chk, pts, A, jobs, bg)
    B = B0; ext = not A.get('gw')
    if A.get('gw') and '/tier-1s/' in A['gw'] and (B.get('dnat') or B.get('vs')): hop('T1', t.names.get(A['gw'], A['gw']), 'Gateway of %s (distributed routing on the source host)' % (A.get('seg') or src), (), leg, A['gw'])
    if B.get('nat'):      # DNAT 연쇄: T0 → T1 순서로 게이트웨이마다(nat_chain)
        for k, s_ in enumerate(B['nat']):
            if k == 0 and ext: north(leg, s_['gw'])
            elif k: gwhop(s_['gw'], leg)
            nathop(s_, leg)
            if s_['type'] == 'NO_DNAT': continue
            final = s_['new']
            if s_.get('nport'): port = s_['nport']; pe = '' if proto == 'icmp' else ' port %d' % port
            leg = flt(src, final)
        if B.get('dnat'): B = t.locate(final, nat=False); ext = False
    if B.get('vs'):
        def pin(p, L):      # 포트 범위(8000-8010)도 확인한다
            for q in L:
                a, _, b = str(q).partition('-')
                if a.isdigit() and int(a) <= int(p) <= int(b or a): return True
            return False
        v = next((x for x in B['vs'] if not port or pin(port, x.get('ports', []))), None)
        if not v:
            add('bad', 'LB', '%s is a load balancer VIP, but no virtual server listens on port %s (ports present: %s)' % (final, port, ', '.join(p for x in B['vs'] for p in x.get('ports', [])) or 'none'))
            hop('dst', final, 'VIP · no virtual server on port %s' % port, (), leg); return finish(f, t, hops, chk, pts, A, jobs, bg)
        else:
            s = next((x for x in t.lbs if x['path'] == v.get('lb_service_path')), {}); gw = s.get('connectivity_path', '')
            if ext: north(leg, gw if t.t0of(gw) else B.get('gw') or t.arm(gw) or gw)      # VIP 세그먼트가 다른 게이트웨이에 있으면 그 게이트웨이를 지난다
            lbx, lbnote, lbsure = hclive.pick_active(f, [x for x in walk(f.tree_) if x['kind'] == 'lb' and x['name'] == s.get('display_name')], s.get('display_name') or '')      # QA COV-R1: Active 위치는 지금 Edge 에 물어 정한다
            svc = t.lifs(gw, ('service',)) or t.lifs(gw, ('uplink',))
            one = bool(t.lifs(gw, ('service',))) and gw != B.get('gw'); sseg = (t.locate(str(svc[0].get('ip') or '').split('/')[0]).get('seg') if one and svc and svc[0].get('ip') else '') or ''      # one-arm LB T1: 세그먼트 → LB T1 서비스 인터페이스 → 세그먼트
            if one: hop('sw', sseg or 'Service interface segment', 'Segment of the LB service interface', (), leg)
            hop('LB', 'LB ' + v.get('display_name', ''), 'VIP %s:%s%s%s' % (final, ','.join(v.get('ports', [])), ' · Active %s' % ename(f, lbx[0]['edge']) if lbx else '', ' · one-arm %s service interface' % t.names.get(gw, '') if one else ''), [x['id'] for x in lbx + svc], leg, gw); [pt(x['id'], leg) for x in svc]; [gfw(x, leg) for x in svc]
            if one: hops[-1]['onearm'] = True; hop('sw', sseg or 'Service interface segment', 'Back out of the service interface to the pool members', (), leg)
            if not v.get('enabled', True): add('warn', 'LB', 'The NSX virtual server is disabled. The connection can still work if another LB (such as Avi) serves the same VIP')
            po = next((x for x in t.pool if x['path'] == v.get('pool_path')), {}); hc = {}
            LBI = next(h for h in reversed(hops) if h['kind'] == 'LB')['lb'] = lb_info(f, t, v, po, s, gw, final, one, lbx)
            if LBI['snat'] == 'Disabled':      # 투명 모드: 서버가 클라이언트 주소를 보고 그 주소로 답한다. 답이 LB를 다시 지나야 한다(NSX 4.2 Load Balancer Topologies)
                if one: add('bad', 'LB SNAT', 'SNAT is disabled on pool %s, but this load balancer is one-arm (service interface of %s). The servers reply to the client address %s directly, so the replies do not pass the load balancer. NSX: one-arm mode requires virtual server SNAT' % (LBI['pool'], LBI['gw_name'], src), '', '')
                else: add('warn', 'LB SNAT', 'SNAT is disabled on pool %s: the servers see the client address %s. Their replies must route back through %s (inline load balancer), so the default gateway of the pool members must lead to that gateway' % (LBI['pool'], src, LBI['gw_name']), '', '')
                if A.get('seg') and any(t.locate(m['ip_address']).get('seg') == A['seg'] for m in po.get('members', [])): add('bad', 'LB SNAT', 'The client and a pool member are on the same segment %s and SNAT is disabled. NSX: if the client and pool member are in the same segment, SNAT must be enabled' % A['seg'])
            for sv_, m_ in lbnote: add(sv_, 'LB', m_)
            if not lbx and not any(z[0] in ('bad', 'unk') for z in lbnote): add('unk', 'LB', 'Load balancer %s was not found active on any Edge, so its virtual server and pool members were not checked. Sync the inventory' % (s.get('display_name') or '?'))
            Lad = add if lbsure else hclive.capped(add)      # Active 위치를 지금 확인하지 못했으면 VS · 멤버 결과는 판정하지 않는다(unk)
            for x in lbx:
                try:
                    hc.update({r[0]: r for r in V.lb_hc(f, x)['rows']})
                    vr = [r for r in V.lb_vs(f, x)['rows'] if r[0] == v.get('display_name')]
                    for r in vr: Lad('ok' if str(r[3]['v']).lower() == 'up' else 'bad', 'LB virtual server', '%s %s' % (r[0], r[3]['v']), x['id'], 'vs'); LBI['vs_state'] = str(r[3]['v'])
                    if not vr: add('unk', 'LB virtual server', 'The Edge did not return the status of virtual server %s' % v.get('display_name'), x['id'], 'vs')
                except Exception as ex: add('unk', 'LB', str(ex))
            PM = po.get('members') or []; drawn = []
            for m in PM:   # 상태는 멤버 전부(숨은 Down이 없도록). ICMP 모니터 행은 포트 없이 member:0 (NSX 4.2.3 Edge health-check-table 실측)
                mp = int(m.get('port') or port or 0); r = hc.get('%s:%s' % (m['ip_address'], mp)) or hc.get('%s:0' % m['ip_address']); st = r[2]['v'] if r else 'No health check information'
                LBI['members'].append({'ip': m['ip_address'], 'port': mp, 'state': st if r else '', 'why': r[7] if r and st != 'up' else '', 'admin': m.get('admin_state') or 'ENABLED'})
                Lad('ok' if st == 'up' else 'bad' if r else 'unk', 'Pool member', '%s:%s %s%s' % (m['ip_address'], mp, st, ' — ' + r[7] if r and st != 'up' else ''), lbx[0]['id'] if lbx else '', 'hc')
            # 그림에는 앞 16개 + 그 뒤의 Up이 아닌 멤버(최대 8개). 나머지는 수와 Down 수를 LB 상자에 남긴다
            st_ = lambda k: LBI['members'][k]['state']
            ix = list(range(min(16, len(PM)))) + sorted((k for k in range(16, len(PM)) if st_(k) != 'up'), key=lambda k: not st_(k))[:8]      # 뒤쪽은 Down(상태 있음) 먼저, 그다음 상태를 읽지 못한 멤버
            hid = [k for k in range(len(PM)) if k not in ix]
            LBI['more'] = {'n': len(hid), 'down': sum(bool(st_(k)) and st_(k) != 'up' for k in hid), 'unread': sum(not st_(k) for k in hid), 'total': len(PM)} if hid else None
            if hid: add('info', 'LB Pool', 'Pool %s has %d members. The diagram shows %d of them (members that are down or not read are shown first when the list is long). %d member(s) not drawn: %d down, %d status not read' % (LBI['pool'], len(PM), len(ix), len(hid), LBI['more']['down'], LBI['more']['unread']))
            for m in (PM[k] for k in ix):
                mp = int(m.get('port') or port or 0)
                M = t.locate(m['ip_address']); e2 = 'host %s and tcp port %d' % (m['ip_address'], mp) if mp else 'host %s' % m['ip_address']
                hop('dst', M.get('vm') or m['ip_address'], '%s:%s · %s' % (m['ip_address'], mp, M.get('host', '?')), [M.get('vnic')], e2); pt(svc[0]['id'] if svc else '', e2); endpoint(M, 'Pool member %s' % (M.get('vm') or m['ip_address']), e2)
            if not po.get('members'): add('unk', 'LB Pool', 'No static members (Group members or no pool)')
            add('info', 'LB', 'LB changes the addresses, so the client side and server side have separate filters')
            return finish(f, t, hops, chk, pts, A, jobs, bg)
    if onnsx(B) and not B.get('lif'):      # NSX 세그먼트(게이트웨이 서브넷이 있는 것)의 주소. 포트 그룹(VLAN · 표준 vSwitch)의 VM은 NSX 밖 경로(아래 else: 물리망 · SNAT)로 간다
        g1, g2 = A.get('gw'), B.get('gw')
        if B.get('gwip') and (A.get('seg') == B.get('seg') or g1 and g1 == g2):      # 목적지가 출발지 세그먼트(또는 같은 게이트웨이의 세그먼트)의 게이트웨이 주소: 출발지 호스트의 분산 라우터(DR)가 답한다
            g_ = B.get('gw') or ''
            hop('T1' if '/tier-1s/' in g_ else 'T0', B.get('gw_name') or B.get('seg'), 'Segment gateway · distributed router on %s' % (A.get('host') or 'the source host'), (), leg, g_, True)
            add('ok', 'Destination', '%s is the gateway of segment %s (%s). The distributed router answers on the host of the source VM' % (final, B.get('seg'), B.get('gw_name') or '?'))
        elif A.get('seg') and A.get('seg') == B.get('seg'): hop('sw', B['seg'], 'Same segment · L2', (), leg)
        elif ext and g2: north(leg, g2)
        elif g1 and not g2: north(leg, g1, True)
        elif g1 and g1 == g2: hop('T1' if '/tier-1s/' in g1 else 'T0', t.names.get(g1), 'Same gateway · distributed routing on the host', (), leg, g1, True)
        elif g1 and g2:      # 다른 게이트웨이 사이: T1 → (T0 분산 라우터) → T1. SR이 있는 T1은 그 Active Edge의 SR을 지나고, 그 뒤 분산 라우터는 그 Edge에서 처리된다
            z0 = t.t0of(g1) if '/tier-1s/' in g1 else g1; z2 = t.t0of(g2) if '/tier-1s/' in g2 else g2
            G = [g1] + ([z0] if z0 and z0 not in (g1, g2) and z0 == z2 else []) + [g2]
            if z0 != z2: add('warn', 'Routing', '%s and %s are not under the same Tier-0 (%s, %s). Lynceus does not follow routing between Tier-0 gateways' % (t.names.get(g1, g1), t.names.get(g2, g2), t.names.get(z0, z0 or 'none'), t.names.get(z2, z2 or 'none')))
            for g in G:
                l = t.lifs(g, ('uplink',)) if '/tier-1s/' in g else []
                hop('T1' if '/tier-1s/' in g else 'T0', t.names.get(g), 'Active %s' % l[0]['edge_name'] if l else 'Distributed routing' if '/tier-1s/' in g else 'Distributed routing (Tier-0 SR is not passed between Tier-1 gateways)', [x['id'] for x in l], leg, g, not l); [pt(x['id'], leg) for x in l]; [gfw(x, leg) for x in l]
        SB_ = bridgediag.bseg(t, B) if not B.get('vm') and not B.get('gwip') and not (SA and SA is bridgediag.bseg(t, B) and not A.get('vm')) else None
        if SB_:      # 목적지가 bridge 세그먼트 서브넷의 VLAN 쪽 장비(NSX VM 아님): 세그먼트 → bridge(Active Edge) → VLAN
            bi = brhop(SB_, leg)
            hop('dst', final, '%s · VLAN %s side of bridge %s' % (final, bi['vlan'] or '?', bi['profile']), (), leg); vside(hops[-1], bi, SB_)
            add('info', 'Destination', '%s is in segment %s but is not an NSX VM: it is taken to be a device on VLAN %s, reached through bridge %s (inference)' % (final, SB_.get('display_name'), bi['vlan'] or '?', bi['profile']))
            return finish(f, t, hops, chk, pts, A, jobs, bg)
        hop('dst', B.get('vm') or final, '%s · %s' % (final, B.get('seg') or 'Physical / non-NSX'), [B.get('vnic')], leg)
        if not B.get('vm') and not B.get('gwip'): add('warn', 'Destination', 'The address is in segment %s but no VM has this IP' % B.get('seg'))
        endpoint(B, 'Destination', leg)
        for u in B.get('uplinks', [])[:2]: pt(u, leg)
    else:
        sn = []
        if not B.get('dnat') and A.get('gw'):      # 나가는 방향 SNAT 연쇄: T1 → T0
            gws = [A['gw']] + ([t.t0of(A['gw']) or T0] if '/tier-1s/' in A['gw'] else []); sn = [] if B.get('lif') else snat_chain(t, src, final, gws, proto, port); el, cur = {}, src
            for g in gws:
                cur = next((x['new'] for x in sn if x['gw'] == g and x['type'] != 'NO_SNAT'), cur); el[g] = flt(cur, final)
            north(leg, A['gw'], True, el)
            for s_ in sn:      # NAT 카드를 그 게이트웨이 바로 뒤에
                k = next((i for i, h in enumerate(hops) if h.get('gw') == s_['gw']), len(hops) - 1); n0 = len(hops); nathop(s_, el.get(s_['gw'], leg)); hops.insert(k + 1, hops.pop(n0))
            leg = flt(cur, final)
        if B.get('lif'):      # Edge 인터페이스 자신(BGP · BFD 피어가 붙는 T0 업링크 주소 등)
            x = f.idx.get(B['lif']) or {}
            hop('dst', final, 'Edge interface %s (%s)' % (B['lif_name'], B.get('lif_ha') or '?'), [B['lif']], leg); pt(B['lif'], leg)
            a_ = (final, B['lif_name'], B.get('edge') or '?', '%s as of the inventory sync' % B['lif_ha'] if B.get('lif_ha') else 'HA state unknown')
            if B.get('lif_ha') == 'Active': add('ok', 'Destination', 'The address %s is the interface %s on Edge %s (%s)' % a_, B['lif'])
            else: add('info', 'Destination', 'The address %s is the interface %s on Edge %s (%s). The gateway is not Active on this Edge: routing sessions such as BGP can still use this address, but data traffic goes through the Active Edge' % a_, B['lif'])
            if x: gfw(x, leg)
            return finish(f, t, hops, chk, pts, A, jobs, bg)
        if B.get('vm'):      # 포트 그룹(NSX 세그먼트 아님)의 VM: 물리망 너머의 목적지로 그리고, VM · DFW 확인은 그대로
            hop('dst', B['vm'], '%s · %s' % (final, PG_OUT), [B.get('vnic')], leg); endpoint(B, 'Destination', leg)
            add('info', 'Destination', '%s (VM %s) is on a port group that is not an NSX overlay segment. Traffic leaves NSX through the Tier-0 uplink and reaches it over the physical network' % (final, B['vm']))
            for u in B.get('uplinks', [])[:2]: pt(u, leg)
        else: hop('dst', final, 'Outside NSX', (), leg); add('info', 'Destination', ('%s after DNAT is not an NSX VM or VIP. If it is a VIP of another LB such as Avi, continue on that device' if B0.get('dnat') else '%s does not exist in NSX. Check the physical network beyond the T0 uplink') % final)
    return finish(f, t, hops, chk, pts, A, jobs, bg)


def inside(ip, net):
    try: return ipa.ip_address(ip) in ipa.ip_network(net, False)
    except ValueError: return False


# ── NAT 해석(T0 · T1 게이트웨이 NAT 규칙, NSX Policy API PolicyNatRule 4.2 기준) ─────────────────
# 근거(NSX 4.2.3 Manager가 주는 Policy API 스키마 PolicyNatRule, Manager의 /api/v1/spec/openapi/nsx_policy_api.json에서 확인):
#  - sequence_number가 rule_priority를 정하고(1:1), 섹션마다 우선순위 대역이 있다: INTERNAL 0-1023, USER 1024부터, DEFAULT 2147482624부터.
#    값이 작을수록 먼저 본다 → 게이트웨이마다 rule_priority(없으면 섹션 시작값 + sequence_number) 오름차순으로 보고 처음 맞는 규칙 하나만 쓴다.
#  - DNAT · NO_DNAT: destination_network 필수, source_network는 선택(비면 ANY). SNAT · NO_SNAT · REFLEXIVE: source_network 필수, destination_network 선택.
#    값은 IP 하나 · 쉼표로 나눈 IP · CIDR(범위 · IP 집합은 지원 안 함).
#  - NO_DNAT · NO_SNAT: 바꾸지 않는 예외 규칙(translated 칸 없음). 먼저 맞으면 그 게이트웨이에서는 주소가 그대로다.
#  - REFLEXIVE: 상태 없는 1:1(개수가 같은 네트워크끼리 결정적 변환). 나가는 쪽은 source_network → translated_network,
#    들어오는 쪽은 그 반대(translated_network로 오는 목적지를 source_network로).
#  - service: 비면 ANY. 스키마 설명: DNAT이면 서비스의 destination_port가 Manager에 translated_port로, translated_ports가 Manager에 destination_port로
#    실현된다(서비스가 없으면 translated_ports는 무시). 즉 Policy 규칙에서 translated_ports = 들어오는 원래 포트(맞출 포트), 서비스 포트 = 바뀐 포트다.
#    NSX 4.2.3 실측: service HTTP(TCP 80) + translated_ports 8080 → Manager 규칙 match 8080 · translated 80, 클라이언트 :8080 → 내부 :80 접속 성공,
#    :80은 맞지 않음. translated_ports 없이 service만 두면 그 프로토콜의 모든 포트가 맞고 서비스 포트로 바뀐다. SNAT이면 서비스의 destination_port는 쓰지 않는다.
#  - scope: 이 규칙을 적용할 인터페이스(비면 게이트웨이 전체). 트래픽이 어느 인터페이스로 들어오는지는 Lynceus가 모르므로 맞는 것으로 보고 알린다(추론).
#  - firewall_match: MATCH_INTERNAL_ADDRESS(기본) · MATCH_EXTERNAL_ADDRESS · BYPASS(NAT_FM 참고).
# 게이트웨이 사이 순서(NSX Reference Design Guide 4.2 북남 패킷 흐름): 밖에서 들어오는 패킷은 T0 SR(uplink) → T1 SR(router link) 순서로 지나므로
#  DNAT도 T0 → T1 순서로 적용되고, 바뀐 주소로 다음 게이트웨이를 찾는다. 나가는 패킷은 T1 → T0 순서라 SNAT도 T1 → T0 순서다.
NAT_MAX = 6      # 연쇄 단계 상한(넘으면 멈추고 알린다)
PG_OUT = 'port group, not an NSX overlay segment'


def onnsx(X):
    """NSX 오버레이 위의 주소: 게이트웨이 서브넷이 있는 세그먼트, 또는 VPC 서브넷의 포트. 포트 그룹(VLAN · 표준 vSwitch)의 VM은 아니다"""
    return bool(X.get('seg') or '/vpcs/' in str(X.get('port') or ''))      # VLAN 포트 그룹 · 표준 vSwitch · NSX VLAN 세그먼트의 VM
NAT_SECT = {'INTERNAL': 0, 'USER': 1024, 'DEFAULT': 2147482624}
NAT_FMN = {'MATCH_INTERNAL_ADDRESS': 'MATCH_INTERNAL', 'MATCH_EXTERNAL_ADDRESS': 'MATCH_EXTERNAL'}


def nat_fm(n):
    """firewall_match → MATCH_INTERNAL · MATCH_EXTERNAL · BYPASS(API 값은 *_ADDRESS)"""
    v = str(n.get('firewall_match') or 'MATCH_INTERNAL_ADDRESS'); return NAT_FMN.get(v, v)


def nat_gw(n):
    return str(n.get('path') or '').split('/nat/')[0]


def nat_prio(n):
    """작을수록 먼저. rule_priority가 없으면 섹션 시작값 + sequence_number"""
    try: return int(n['rule_priority'])
    except (KeyError, TypeError, ValueError): pass
    m = re.search(r'/nat/([A-Z]+)/', str(n.get('path') or ''))
    try: q = int(n.get('sequence_number') or 0)
    except (TypeError, ValueError): q = 0
    return NAT_SECT.get(m.group(1) if m else 'USER', 1024) + q


def _natnets(v):
    """'10.0.0.1' · '10.0.0.1, 10.0.0.2' · '10.0.0.0/24' → 네트워크 목록. 비면 None(ANY)"""
    if v in (None, '', []): return None
    out = []
    for z in (v if isinstance(v, list) else str(v).split(',')):
        try: out.append(ipa.ip_network(str(z).strip(), False))
        except ValueError: pass
    return out


def _natin(ip, v):
    """ip가 NAT 칸(v)에 드는지: 맞은 네트워크 · True(칸이 비어 ANY) · None(안 맞음)"""
    N = _natnets(v)
    if N is None: return True
    if not ip: return None
    try: a = ipa.ip_address(ip)
    except ValueError: return None
    return next((n for n in N if n.version == a.version and a in n), None)


def _natmap(ip, frm, to):
    """frm(맞은 네트워크) 안의 ip → to. 크기가 같으면 같은 자리(1:1), 아니면 to의 첫 주소"""
    T_ = _natnets(to) or []
    if not T_: return ''
    t0 = T_[0]
    if isinstance(frm, (ipa.IPv4Network, ipa.IPv6Network)) and frm.num_addresses == t0.num_addresses and frm.num_addresses > 1:
        return str(t0.network_address + (int(ipa.ip_address(ip)) - int(frm.network_address)))
    return str(t0.network_address)


def _natport(port, tp, svc_dp):
    """DNAT 포트 변환(Policy 규칙 기준): 들어오는 포트(port)가 translated_ports(tp, '8080' · '8000-8010') 안이면 서비스 목적지 포트(svc_dp)로.
    tp가 비면 모든 포트가 서비스 포트로. 돌려주는 값: (맞음 True · 안 맞음 False · 모름 None, 바뀐 포트 또는 0)"""
    sp = [str(q).strip() for q in svc_dp or [] if str(q).strip()]
    tp = str(tp or '').strip()
    if tp:
        x, _, y = tp.partition('-')
        if not x.isdigit(): return None, 0
        if not port: return None, 0
        if not int(x) <= port <= int(y or x): return False, 0
        off = port - int(x)
    else: off = 0
    if not sp: return True, 0
    a, _, b = sp[0].partition('-')
    if not a.isdigit(): return True, 0
    np_ = int(a) + off if b else int(a)
    return True, (np_ if np_ != port else 0)


def nat_svc(t, n, proto, port, snat=False):      # snat=True: 프로토콜만 맞춘다(서비스의 목적지 포트를 맞추지 않음)
    """규칙의 서비스가 이 트래픽에 맞는지: (True · False · None(못 읽음 · 포트 모름), 서비스 목적지 포트 목록)"""
    sp = str(n.get('service') or '').strip()
    if not sp or sp == 'ANY': return True, []
    E = t.svc_.get(sp)
    if E is None and sp not in t.svc_:
        try: E = (t.f.nsx.get(PAPI + sp) or {}).get('service_entries') or []
        except Exception: E = None
        t.svc_[sp] = E
    if E is None: return None, []
    dp = [p for e in E for p in e.get('destination_ports') or []]
    if not proto: return None, dp
    unk = False
    for e in E:
        m = _entry(dict(e, destination_ports=[]) if snat else e, proto, port)      # SNAT은 서비스의 목적지 포트를 쓰지 않는다
        if m: return True, dp
        if m is None: unk = True
    return (None if unk else False), dp


def _step(t, n, kind, orig, new, port=0, nport=0, svc=None):
    g = nat_gw(n); sc = [str(x).rstrip('/').rsplit('/', 1)[-1] for x in n.get('scope') or [] if x]
    return {'type': kind, 'rule': n.get('display_name') or n.get('id') or '?', 'gw': g, 'gw_name': t.names.get(g, g.rsplit('/', 1)[-1]), 'orig': orig, 'new': new,
            'port': port or 0, 'nport': nport or 0, 'fm': nat_fm(n), 'prio': nat_prio(n), 'src_net': str(n.get('source_network') or ''), 'scope': sc, 'svc_unk': svc is None, 'path': n.get('path', '')}


def _natix(t, kinds):
    """게이트웨이 → 그 게이트웨이의 켜진 규칙(kinds, 우선순위 순). Topo 마다 한 번(규칙 1만 · 게이트웨이 3천에서 게이트웨이마다 전체를 다시 훑지 않게).
    t.nat 목록이 바뀌면(같은 Topo 에 다른 목록) 다시 만든다"""
    try: C = t.__dict__.setdefault('_natix', {})
    except AttributeError: C = {}
    k = (kinds, id(t.nat), len(t.nat)); h = C.get(kinds)
    if h and h[0] == k: return h[1]
    o = {}
    for n in t.nat:
        if n.get('enabled', True) and n.get('action') in kinds: o.setdefault(nat_gw(n), []).append(n)
    for L in o.values(): L.sort(key=nat_prio)
    C[kinds] = (k, o); return o


def nat_rules(t, gw, kinds):
    return list(_natix(t, tuple(kinds)).get(gw) or [])


def dnat_at(t, gw, src, dst, proto='', port=0, rules=None):
    """게이트웨이 gw에서 목적지 dst로 들어오는 패킷에 처음 맞는 DNAT · NO_DNAT · REFLEXIVE(들어오는 쪽) 규칙 → 단계(없으면 None)"""
    for n in rules if rules is not None else nat_rules(t, gw, ('DNAT', 'NO_DNAT', 'REFLEXIVE')):
        a = n.get('action')
        if a == 'REFLEXIVE':      # 들어오는 쪽: translated_network로 오는 목적지 → source_network
            m = _natin(dst, n.get('translated_network'))
            if not m or m is True: continue
            return _step(t, n, 'REFLEXIVE', dst, _natmap(dst, m, n.get('source_network')), port, 0)
        m = _natin(dst, n.get('destination_network'))
        if not m or m is True: continue      # DNAT · NO_DNAT는 destination_network가 필수
        if src and not _natin(src, n.get('source_network')): continue
        if not src and n.get('source_network'): continue      # 출발지를 모르면 출발지 조건이 있는 규칙은 맞는다고 보지 않는다
        ok, dp = nat_svc(t, n, proto, 0, True)      # 서비스는 프로토콜만 맞춘다: 서비스의 목적지 포트는 바뀐 포트다(위 근거)
        if ok is False: continue
        np_ = 0
        if str(n.get('service') or '').strip() not in ('', 'ANY'):
            pm, np_ = _natport(port, n.get('translated_ports'), dp)
            if pm is False: continue
            if pm is None: ok = None
        if a == 'NO_DNAT': return _step(t, n, 'NO_DNAT', dst, dst, port, 0, ok)
        return _step(t, n, 'DNAT', dst, _natmap(dst, m, n.get('translated_network')), port, np_, ok)
    return None


def snat_at(t, gw, src, dst, proto='', port=0):
    """게이트웨이 gw에서 나가는 패킷(출발지 src)에 처음 맞는 SNAT · NO_SNAT · REFLEXIVE 규칙 → 단계(없으면 None)"""
    for n in nat_rules(t, gw, ('SNAT', 'NO_SNAT', 'REFLEXIVE')):
        m = _natin(src, n.get('source_network'))
        if not m: continue
        if dst and n.get('destination_network') and not _natin(dst, n.get('destination_network')): continue
        ok, _ = nat_svc(t, n, proto, port, snat=True)
        if ok is False: continue
        a = n.get('action')
        if a == 'NO_SNAT': return dict(_step(t, n, 'NO_SNAT', src, src, 0, 0, ok), dir='out')
        tp = str(n.get('translated_ports') or '').strip()
        return dict(_step(t, n, a, src, _natmap(src, m if m is not True else None, n.get('translated_network')), 0, int(tp) if tp.isdigit() else 0, ok), dir='out', tports=tp)
    return None


def _rank(g):
    return 0 if '/tier-0s/' in g else 1 if '/tier-1s/' in g else -1      # VPC · Transit Gateway NAT는 vpc_chain이 다룬다


def _dnat_cands(t, ip):
    """목적지 ip 로 DNAT · NO_DNAT · REFLEXIVE(들어오는 쪽) 규칙이 맞을 수 있는 게이트웨이(그 규칙의 주소 칸에 ip 가 든다). dnat_at 은 이 칸이 맞지 않으면
    규칙을 건너뛰므로 후보 밖 게이트웨이는 결과가 None 이다 — 게이트웨이 3천 · 규칙 1만에서 단계마다 모든 게이트웨이의 규칙을 다시 맞추지 않게"""
    try: C = t.__dict__.setdefault('_natix', {})
    except AttributeError: C = {}
    k = ('cand', id(t.nat), len(t.nat)); h = C.get('cand')
    if not h or h[0] != k:
        ix = {}
        for g, L in _natix(t, ('DNAT', 'NO_DNAT', 'REFLEXIVE')).items():
            for n in L:
                for z in _natnets(n.get('translated_network') if n.get('action') == 'REFLEXIVE' else n.get('destination_network')) or []:
                    ix.setdefault((z.version, z.prefixlen), {}).setdefault(int(z.network_address), set()).add(g)
        h = C['cand'] = (k, ix)
    try: a = ipa.ip_address(ip)
    except ValueError: return set()
    mb = 32 if a.version == 4 else 128; ai = int(a); o = set()
    for (v, pl), d in h[1].items():
        if v == a.version: o |= d.get(ai & (((1 << pl) - 1) << (mb - pl)) if pl else 0, set())
    return o


def nat_chain(t, src, dst, proto='', port=0, limit=None):
    """목적지 dst로 들어오는 패킷의 DNAT 연쇄: T0 → T1 순서로 게이트웨이마다 처음 맞는 규칙을 적용하고, 바뀐 주소 · 포트로 다음 게이트웨이를 찾는다.
    한 게이트웨이는 한 번만, T1을 지난 뒤에는 T0로 돌아가지 않는다. 같은 주소가 다시 나오면(순환) 그 단계에 loop를 표시하고 멈춘다"""
    limit = limit or NAT_MAX; gws = sorted((g for g in _natix(t, ('DNAT', 'NO_DNAT', 'REFLEXIVE')) if _rank(g) >= 0), key=lambda g: (_rank(g), g))
    out, cur, cp, done, seen, lo = [], dst, port, set(), {dst}, 0
    while gws and len(out) < limit:
        hit = None; cand = _dnat_cands(t, cur)
        for g in gws:
            if g in done or _rank(g) < lo or g not in cand: continue
            hit = dnat_at(t, g, src, cur, proto, cp)
            if hit: break
        if not hit: break
        done.add(hit['gw']); lo = max(lo, _rank(hit['gw'])); out.append(hit)
        if hit['type'] == 'NO_DNAT': continue
        cur, cp = hit['new'], hit['nport'] or cp
        if cur in seen: hit['loop'] = True; break
        seen.add(cur)
    if out and len(out) >= limit and not out[-1].get('loop'): out[-1]['cut'] = True
    return out


def snat_chain(t, src, dst, gws, proto='', port=0):
    """나가는 패킷의 SNAT 연쇄: 경로의 게이트웨이(gws, 나가는 순서 T1 → T0)마다 처음 맞는 규칙, 앞 게이트웨이가 바꾼 출발지로 다음을 맞춘다"""
    out, cur = [], src
    for g in gws:
        if not g or _rank(g) < 0: continue
        s = snat_at(t, g, cur, dst, proto, port)
        if s:
            out.append(s)
            if s['type'] != 'NO_SNAT' and s['new']: cur = s['new']
    return out


def nat_text(start, steps, port=0):
    """주소가 바뀐 경로 한 줄: 203.0.113.10 → [T0-01 DNAT] 10.0.9.11 → [T1-01 DNAT] 10.0.4.11"""
    ap = lambda a, p: '%s:%d' % (a, p) if p else a
    o, cp = [ap(start, port)], port
    for s in steps:
        if s['type'] in ('NO_DNAT', 'NO_SNAT'): continue
        if s.get('dir') == 'out': o.append('[%s %s] %s' % (s['gw_name'], s['type'], s['new'])); continue
        cp = s.get('nport') or cp; o.append('[%s %s] %s' % (s['gw_name'], s['type'], ap(s['new'], cp)))
    return ' → '.join(o) if len(o) > 1 else ''


# ── 경로 위 방화벽 규칙 · 북남 라우팅 (NSX API 읽기 GET만, ESX root 로그인 없이) ─────────────────
# 게이트웨이(Edge SR) 한 대 안에서 NAT · 게이트웨이 방화벽(GFW) · LB가 처리되는 순서. 바꿀 때는 여기만 고친다.
# 근거: NSX Reference Design Guide 4.2 262쪽 "the order is NAT, then central firewall, at last load balancing"(두 방향 같음).
# GFW가 NAT 앞 · 뒤 어느 주소로 맞추는지는 NAT 규칙의 firewall_match가 정한다(NAT_FM).
# 'in' = 북쪽(uplink)에서 들어와 남쪽(downlink)으로 가는 패킷, 'out' = 남쪽에서 북쪽으로 나가는 패킷
GW_STAGES = {'in': ('nat', 'gfw', 'lb'), 'out': ('nat', 'gfw', 'lb')}
# firewall_match(NatFirewallMatch): MATCH_INTERNAL(기본) = DNAT 뒤 목적지 · SNAT 전 출발지, MATCH_EXTERNAL = DNAT 전 목적지 · SNAT 뒤 출발지, BYPASS = 그 흐름은 GFW를 건너뜀
NAT_FM = {'MATCH_INTERNAL': {'DNAT': 'translated', 'SNAT': 'original'}, 'MATCH_EXTERNAL': {'DNAT': 'original', 'SNAT': 'translated'}, 'BYPASS': None}
GFW_CAT = ('Emergency', 'SystemRules', 'SharedPreRules', 'LocalGatewayRules', 'AutoServiceRules', 'Default')
DFW_CAT = ('Ethernet', 'Emergency', 'Infrastructure', 'Environment', 'Application', 'Default')
FW_MAX_RULES, FW_MAX_POL, FW_MAX_GRP, FW_MAX_HIT, FW_TTL, FW_GAP = 2000, 400, 150, 30, 60, 3      # 규칙 · 정책 · 그룹 조회 · 적중 수 조회 상한, 정책 보관(초), 적중 수 두 번 읽는 간격(초)
EPQ = '?enforcement_point_path=/infra/sites/default/enforcement-points/default'
PAPI = '/policy/api/v1'
PNUM = {'tcp': 6, 'udp': 17, 'icmp': 1, 'icmp6': 58}
_FWC, _FWL = {}, threading.Lock()


def gw_stages(direction):
    """게이트웨이 안 처리 순서(방향별). 경로 진단의 방화벽 판정은 이 함수만 본다"""
    return GW_STAGES['out' if direction == 'out' else 'in']


def seen_after(stage, before, direction):
    """stage가 before보다 뒤에 처리되면 True: 그 단계는 before가 바꾼 주소를 본다"""
    o = gw_stages(direction); return before in o and stage in o and o.index(before) < o.index(stage)


def _nets(L):
    """'10.0.0.1' · '10.0.0.0/24' · '10.0.0.1-10.0.0.9' → 네트워크 목록(틀린 값은 건너뜀)"""
    out = []
    for a in L or []:
        a = str(a).strip()
        try:
            if '-' in a: x, y = a.split('-', 1); out += list(ipa.summarize_address_range(ipa.ip_address(x.strip()), ipa.ip_address(y.strip())))
            else: out.append(ipa.ip_network(a, False))
        except (ValueError, TypeError): pass
    return out


# QA PERF4-N10: 읽기 실패도 짧게 보관하고(FW_ERR_TTL초, 이유와 함께), 보관이 끝난 순간 동시에 온 진단은 한 번만 읽는다(single-flight).
# 예전에는 NSX가 답하지 않으면 진단마다 NSX 호출 3건을 다시 보내 어플라이언스 전체 NSX 한도(초당 20건)를 진단끼리 나눠 썼다(12명 1.7초).
FW_ERR_TTL, FW_ERR_MIN, FW_WAIT = 20, 5, 15      # 실패 보관(초) · fresh=1이 실패 보관을 건너뛸 수 있는 최소 경과(초) · 다른 진단이 읽는 중일 때 기다리는 상한(초)
_FWE, _FWF = {}, {}      # 실패 보관 {키: {t, why, conn, f}} · 읽는 중 {키: {ev, t0, f}}
FW_ACT = 'Check the NSX Manager connection in Integrations'


def nsx_conn_err(why):
    """연결 · 응답 실패(장비가 답하지 않음 · 5xx)인가. 권한(403) · 인증 · 없음(404)은 아니다 — 다른 NSX 읽기를 건너뛸지 정할 때 쓴다"""
    w = str(why or '')
    return bool(re.search(r'Could not connect|Unreachable · |HTTPSConnectionPool|[Cc]onnect(ion)? timed out|[Rr]ead timed out|Connection (refused|reset|aborted)|NSX API 50[0-4] ', w + ' '))


class FwUnread(RuntimeError):
    """방화벽 정책을 읽지 못함(이유 · 할 일 포함). 경로 진단은 이 문장을 그대로 '확인 불가(unk)'의 이유로 보인다"""
    def __init__(self, why, conn=False, left=0, slow=0):
        self.why, self.conn, self.left, self.slow = why, conn, max(1, int(left + .999)), slow
        if slow: m = 'NSX firewall policy is still being read · NSX Manager has not answered for %d seconds. %s and run the diagnosis again' % (slow, FW_ACT)
        else: m = 'NSX firewall policy could not be read · %s. %s. Lynceus reads it again in %d seconds' % (why, FW_ACT, self.left)
        RuntimeError.__init__(self, m)


RETRY_RX = re.compile(r'retry in \d+ s')


def _why(e):
    """보관한 실패의 이유. 회로 차단 문장의 'retry in N s'는 보관할 때의 값이 아니라 지금 남은 초로 다시 쓴다(QA: 보관 중 같은 숫자가 계속 보였다)"""
    return RETRY_RX.sub('retry in %d s' % retry_left(e['ru']), e['why']) if e.get('ru') else e['why']


def _reopen_at(x, why):
    """실패에 담긴 회로 차단의 다시 여는 시각(절대). Unreachable이면 그 값, 문장에 'retry in N s'가 있으면 지금 + N, 없으면 0"""
    u = getattr(x, 'until', 0)
    if u: return u
    m = re.search(r'retry in (\d+) s', why)
    return time.time() + int(m.group(1)) if m else 0


def fw_down(f):
    """이 NSX가 방금 답하지 않았으면(방화벽 정책 읽기 실패 보관 중, 연결 · 5xx) 그 이유, 아니면 ''. 경로 진단의 다른 NSX 읽기가 같은 장애에 다시 보내지 않게"""
    now = time.time(); i = id(f)
    with _FWL:
        L = [e for k, e in _FWE.items() if k[0] == i and e['f'] is f and e['conn'] and now - e['t'] < FW_ERR_TTL + FW_WAIT]      # QA PERF4-N15: 보관이 끝나도 방화벽 정책 다시 읽기(fw_base, 진단마다 먼저 실행)가 성공해 지우거나 실패해 새로 쓸 때까지는 장애로 본다 — 보관이 끝난 순간 라우팅 · LB 읽기가 그 다시 읽기와 함께 나가지 않게(상한 FW_ERR_TTL + FW_WAIT)
        S = [w for k, w in _FWF.items() if k[0] == i and w['f'] is f and now - w['t0'] >= FW_WAIT]      # 읽는 중인데 대기 상한을 넘었다: 같은 NSX에 더 보내지 않는다
    return _why(L[-1]) if L else 'NSX Manager has not answered for %d seconds' % (now - S[0]['t0']) if S else ''


def fw_base(f, fresh=False):
    """방화벽 정책 · 규칙 · 서비스 · 프로젝트 VPC. 인벤토리 동기화마다 한 번 읽고(최대 10분) 진단끼리 같이 쓴다.
    읽는 것은 한 번에 하나(single-flight): 다른 진단은 그 결과를 FW_WAIT초까지 기다린다. 실패는 FW_ERR_TTL초 보관해 FwUnread로 바로 답한다"""
    key = (id(f), (getattr(f, 'topo_', None) or (0,))[0]); end = time.time() + FW_WAIT      # QA PERF11-N6: 기다림 상한은 들어온 시각부터 FW_WAIT초(앞서 읽던 쪽이 바뀌어도 늘지 않는다)
    for _ in range(3):
        with _FWL:
            now = time.time(); c = _FWC.get(key); e = _FWE.get(key); w = _FWF.get(key)
            if e and e['f'] is not f: e = None      # 같은 id를 받은 다른 인벤토리(보관한 실패는 그 객체를 붙잡아 id가 다시 쓰이지 않게 한다)
            if c and now - c['t'] < FW_TTL and not fresh: return c      # 규칙을 바꾼 직후 바로 보려면 fresh(API: fresh=1)
            if e and now - e['t'] < FW_ERR_TTL and not (fresh and now - e['t'] >= FW_ERR_MIN): raise FwUnread(_why(e), e['conn'], e['t'] + FW_ERR_TTL - now)
            if w is None: w = _FWF[key] = {'ev': threading.Event(), 't0': now, 'f': f}; lead = True
            else: lead = False
        if lead: break
        if not w['ev'].wait(max(0, end - time.time())): raise FwUnread('', True, 0, max(1, int(time.time() - w['t0'])))      # 상한을 넘었다: 기다리던 쪽도 확인 불가로 답한다
        fresh = False      # 기다리는 동안 끝난 읽기는 이 진단에도 충분히 새롭다
    else: raise FwUnread('', True, 0, FW_WAIT)
    try: c = _fw_read(f)
    except Exception as x:
        why = str(x)[:300] or type(x).__name__
        if 'Device busy' not in why and not why.startswith('Checking whether '):      # 이 어플라이언스의 호출 자리가 잠깐 찼을 뿐(NSX 실패 아님)은 보관하지 않는다
            with _FWL:
                for k in list(_FWE)[:-3]: _FWE.pop(k, None)
                _FWE[key] = {'t': time.time(), 'why': why, 'conn': nsx_conn_err(why), 'f': f, 'ru': _reopen_at(x, why)}      # ru: 회로를 다시 여는 시각(이유 문장의 남은 초를 읽을 때마다 다시 계산)
        raise FwUnread(why, nsx_conn_err(why), FW_ERR_TTL) from x
    else:
        with _FWL:
            for k in list(_FWC)[:-3]: _FWC.pop(k, None)
            _FWC[key] = c; _FWE.pop(key, None)
        return c
    finally:
        with _FWL: _FWF.pop(key, None)
        w['ev'].set()


def _fw_read(f):
    g = f.nsx; c = {'t': time.time(), 'pol': {}, 'rules': [], 'svc': {}, 'mem': {}, 'lr': None, 'st': {}, 'vpc': [], 'errs': [], 'cut': False}
    L = [('/infra/domains/default/gateway-policies', 0, ''), ('/infra/domains/default/security-policies', 0, '')]
    try: pjs = [p for p in g.all(PAPI + '/orgs/default/projects') if p.get('id') and p['id'] != 'default'][:50]
    except Exception as e:
        pjs = []
        if nsx_conn_err(str(e)) and not re.search(r'NSX API 50[0-4] ', str(e)): raise      # 연결이 되지 않는다(시간 초과 · 거부 · 회로 차단). 5xx는 그 목록만의 문제일 수 있어 정책 목록은 읽어 본다: 정책 두 목록도 같은 이유로 실패한다(호출 3건 → 1건, 기다림 1/3)
        if ' 404 ' not in str(e) + ' ': c['errs'].append('Projects: %s' % str(e)[:100])      # 프로젝트가 없는 버전(4.1 이전)은 404
    for pj in pjs:
        b = '/orgs/default/projects/' + pj['id']; L += [(b + '/infra/domains/default/gateway-policies', 1, b), (b + '/infra/domains/default/security-policies', 1, b)]
        try: vs = g.all(PAPI + b + '/vpcs')[:100]
        except Exception as e: vs = []; c['errs'].append('VPCs of project %s: %s' % (pj.get('display_name') or pj['id'], str(e)[:100]))
        tge = False
        try: tg = transit_gateways(g, b) if vs else []
        except Exception as e:
            tg = []; tge = ' 404 ' not in str(e) + ' '
            if tge: c['errs'].append('Transit gateways of project %s: %s' % (pj.get('display_name') or pj['id'], str(e)[:100]))
        for v in vs:
            vb = b + '/vpcs/' + v['id']; L += [(vb + '/gateway-policies', 2, vb), (vb + '/security-policies', 2, vb)]
            ur, vn = ['transit gateways'] if tge else [], v.get('display_name') or v['id']      # 못 읽은 것은 '없음'이 아니라 '못 읽음'(경로 진단이 확인 불가로 표시)
            try: nets = _nets([a for s in g.all(PAPI + vb + '/subnets') for a in s.get('ip_addresses') or []])
            except Exception as e: nets = []; ur.append('subnets'); c['errs'].append('Subnets of VPC %s: %s' % (vn, str(e)[:100]))
            try: nat = [n for n in g.all(PAPI + vb + '/nat/USER/nat-rules') if n.get('enabled', True)]      # VPC NAT(DNAT · SNAT)
            except Exception as e:
                nat = []
                if ' 404 ' not in str(e) + ' ': ur.append('NAT rules'); c['errs'].append('NAT rules of VPC %s: %s' % (vn, str(e)[:100]))
            tp = ''
            try: tp = g.get(PAPI + v['vpc_connectivity_profile']).get('transit_gateway_path', '') if v.get('vpc_connectivity_profile') else ''
            except Exception: pass
            c['vpc'].append({'path': vb, 'name': v.get('display_name') or v['id'], 'project': pj.get('display_name') or pj['id'], 'nets': nets, 'nat': nat,
                             't0': (pj.get('tier_0s') or [''])[0], 'tgw': next((x for x in tg if x['path'] == tp), tg[0] if tg else None), 'unread': ur})
    pols, bad0 = [], 0
    for p, sp, own in L:
        try: R = g.all(PAPI + p)
        except Exception as e:
            if sp == 0: bad0 += 1; c['errs'].append('%s: %s' % (p.rsplit('/', 1)[-1], str(e)[:200]))
            continue
        for x in R:
            if not x.get('path'): continue
            x['_sp'], x['_own'], x['_gw'] = sp, own, p.endswith('/gateway-policies'); c['pol'][x['path']] = x; pols.append(x)
    if bad0 == 2: raise RuntimeError('; '.join(c['errs'][-2:]))
    # 상한(정책 FW_MAX_POL · 규칙 FW_MAX_RULES, 분산 · 게이트웨이 따로)은 처리 순서(범주 → 공간 → 정책 순번 → 규칙 순번)대로 앞에서부터 채운다.
    # 그러면 읽지 못한 규칙은 모두 읽은 규칙보다 뒤에 처리된다 — 처음 맞는 규칙이 경계(cutk, 읽지 못한 첫 규칙의 순서 값)보다 앞이면 판정은 그대로 맞고,
    # 맞는 규칙이 없거나 경계 뒤면 '확인하지 못함'(fw_lim). 예전에는 읽은 순서대로 잘라 뒤 범주의 차단 규칙을 빼고도 '차단 규칙 없음'으로 판정할 수 있었다
    c['cutk'] = {}
    def pk(x, cats): k = x.get('category') or 'Application'; return (cats.index(k) if k in cats else len(cats) - 1.5, x.get('_sp', 0), x.get('sequence_number') or 0)
    keep = []
    for kind, cats in (('dfw', DFW_CAT), ('gfw', GFW_CAT)):
        P = sorted([x for x in pols if bool(x['_gw']) == (kind == 'gfw')], key=lambda x: pk(x, cats))
        if len(P) > FW_MAX_POL: c['cut'] = True; c['cutk'][kind] = pk(P[FW_MAX_POL], cats) + (float('-inf'),); P = P[:FW_MAX_POL]
        keep += [(x, kind, cats) for x in P]
    def rules(z):
        x = z[0]
        try: return sorted([dict(r, _pol=x['path']) for r in g.all(PAPI + x['path'] + '/rules')], key=lambda r: r.get('sequence_number') or 0)
        except Exception as e: c['errs'].append('Rules of %s: %s' % (x.get('display_name') or x['path'], str(e)[:100])); return []
    used = {'dfw': 0, 'gfw': 0}
    with CtxPool(6) as ex:
        for (x, kind, cats), R in zip(keep, ex.map(rules, keep)):
            n = max(FW_MAX_RULES - used[kind], 0)
            if len(R) > n:      # 경계 = 읽지 못한 첫 규칙의 순서 값(이 정책 안이면 그 규칙 순번, 정책째 못 읽으면 그 정책의 맨 앞)
                c['cut'] = True; b = pk(x, cats) + (R[n].get('sequence_number') or 0 if n else float('-inf'),); R = R[:n]
                if kind not in c['cutk'] or b < c['cutk'][kind]: c['cutk'][kind] = b
            used[kind] += len(R); c['rules'] += R
    try: c['svc'] = {s['path']: s.get('service_entries') or [] for s in g.all(PAPI + '/infra/services') if s.get('path')}
    except Exception as e: c['errs'].append('Services: %s' % str(e)[:100])
    return c


def _vmips(t):
    m = getattr(t, '_vmips', None)
    if m is None:
        m = {}
        for v in t.vif:
            n = (t.vm.get(v.get('owner_vm_id')) or {}).get('display_name')
            for y in v.get('ip_address_info', []): m.setdefault(n, []).extend(y.get('ip_addresses', []))
        t._vmips = m
    return m


FW_PAR = 8      # 그룹 멤버를 동시에 읽는 수(읽기 전용 GET. 한 진단이 그룹 150개를 하나씩 읽어 60초가 걸렸다)


def fw_prefetch(c, f, t, paths, budget, cap=None):
    """판정에 쓸 그룹 멤버를 미리 함께 읽어 둔다(결과는 fw_members의 2분 보관에 들어간다). 상한(budget)은 그대로 지킨다"""
    now, seen, P = time.time(), set(), []
    for p in paths:
        if not p or not str(p).startswith('/') or p in seen: continue
        seen.add(p); m = c['mem'].get(p)
        if m and now - m[0] < 120: continue
        if len(P) >= min(budget[0], cap or budget[0]): break
        P.append(p)
    if len(P) < 2: return
    budget[0] -= len(P)
    with cf.ThreadPoolExecutor(min(FW_PAR, len(P))) as ex: list(ex.map(lambda p: fw_members(c, f, t, p, [1]), P))


def fw_members(c, f, t, p, budget):
    """그룹 → IP 네트워크 목록(NSX가 계산한 실제 멤버). 못 읽으면 None. 멤버는 바뀌므로 2분만 기억한다"""
    m = c['mem'].get(p)
    if m and time.time() - m[0] < 120: return m[1]
    if budget[0] <= 0: return None
    budget[0] -= 1; g = f.nsx
    try:
        try: L = g.all(PAPI + p + '/members/consolidated-effective-ip-addresses')
        except Exception:      # 옛 버전: 고정 IP 멤버 + VM 멤버(동기화한 인벤토리의 VM 주소)
            L = list(g.all(PAPI + p + '/members/ip-addresses')); vi = _vmips(t)
            try: L += [i for v in g.all(PAPI + p + '/members/virtual-machines') for i in vi.get(v.get('display_name'), [])]
            except Exception: pass
        v = _nets(L)
    except Exception: v = None
    c['mem'][p] = (time.time(), v); return v


def _side(c, f, t, groups, excl, ip, budget):
    """출발지 · 목적지 · 적용 대상 칸 하나가 ip를 포함하는지: True · False · None(못 읽음)"""
    G = [x for x in groups or [] if x]
    if not G or 'ANY' in G: return True
    if not ip: return None
    a = ipa.ip_address(ip); hit = unk = False
    for x in G:
        N = fw_members(c, f, t, x, budget) if x.startswith('/') else _nets([x])
        if N is None: unk = True
        elif any(a in n for n in N if n.version == a.version): hit = True; break
    r = True if hit else None if unk else False
    return r if not excl or r is None else not r


def _ports(L, p):
    for q in L or []:
        a, _, b = str(q).strip().partition('-')
        if a.isdigit() and int(a) <= p <= int(b or a): return True
    return False


def _entry(e, proto, port):
    k = e.get('resource_type', '')
    if k in ('L4PortSetServiceEntry', 'ALGTypeServiceEntry'):
        lp = str(e.get('l4_protocol') or ('UDP' if str(e.get('alg', '')).upper() == 'TFTP' else 'TCP')).lower()
        if lp != proto: return False
        dp = e.get('destination_ports') or []
        return True if not dp else _ports(dp, port) if port else None
    if k == 'ICMPTypeServiceEntry':      # 경로 진단 · Traceflow의 ICMP는 echo 요청: IPv4는 ICMPv4 type 8, IPv6는 ICMPv6 type 128
        if proto not in ('icmp', 'icmp6'): return False
        if str(e.get('protocol') or 'ICMPv4').upper() != ('ICMPV6' if proto == 'icmp6' else 'ICMPV4'): return False
        ty = e.get('icmp_type')
        return ty in (None, '') or int(ty) == (128 if proto == 'icmp6' else 8)
    if k == 'IPProtocolServiceEntry': return e.get('protocol_number') == PNUM.get(proto)
    if k in ('IGMPTypeServiceEntry', 'EtherTypeServiceEntry'): return False
    return None


def _svc(c, f, r, proto, port, budget):
    """규칙의 서비스가 이 프로토콜 · 포트를 포함하는지: True · False · None(못 읽음)"""
    S = [x for x in r.get('services') or [] if x]; E = list(r.get('service_entries') or [])
    if (not S or 'ANY' in S) and not E: return True
    unk = False
    for s in S:
        if s == 'ANY':
            if not E: return True
            continue      # 규칙 안에 직접 쓴 포트(service_entries)가 있으면 services의 ANY는 '모든 서비스'가 아니다(NSX가 UI의 Raw Port-Protocol을 services ANY + service_entries로 저장한다. P1 4.2.3 실측: services ANY + TCP 9102 규칙은 9101에 맞지 않음)
        if s not in c['svc'] and budget[0] > 0:
            budget[0] -= 1
            try: c['svc'][s] = f.nsx.get(PAPI + s).get('service_entries') or []
            except Exception: c['svc'][s] = None
        es = c['svc'].get(s)
        if es is None: unk = True
        else: E += es
    for e in E:
        m = _entry(e, proto, port)
        if m: return True
        if m is None: unk = True
    return None if unk else False


def _match(c, f, t, r, src, dst, proto, port, budget):
    out = True
    for fn in (lambda: _svc(c, f, r, proto, port, budget), lambda: _side(c, f, t, r.get('source_groups'), r.get('sources_excluded'), src, budget), lambda: _side(c, f, t, r.get('destination_groups'), r.get('destinations_excluded'), dst, budget)):
        v = fn()
        if v is False: return False
        if v is None: out = None
    return out


def _scope(c, r):
    """규칙의 적용 대상(없으면 정책의 적용 대상). ANY는 빈 목록"""
    p = c['pol'].get(r['_pol']) or {}
    return [x for x in r.get('scope') or [] if x and x != 'ANY'] or [x for x in p.get('scope') or [] if x and x != 'ANY']


def _okey(c, r, cats):
    """처리 순서: 범주 → 공간(기본 · 프로젝트 · VPC) → 정책 순번 → 규칙 순번"""
    p = c['pol'].get(r['_pol']) or {}; k = p.get('category') or 'Application'
    return (cats.index(k) if k in cats else len(cats) - 1.5, p.get('_sp', 0), p.get('sequence_number') or 0, r.get('sequence_number') or 0)


LIM_WHY = 'Only the first %d policies and %d rules in processing order were read (limit). No rule among them decides this traffic, and a rule after them may match it. Narrow the policies or check the rule in NSX Manager'


def fw_lim(c, kind, first):
    """상한 때문에 판정할 수 없는가: 그 종류(dfw · gfw)를 끝까지 읽지 못했고, 처음 맞는 규칙이 없거나 읽지 못한 첫 규칙(경계)보다 앞이 아니다"""
    b = (c.get('cutk') or {}).get(kind)
    if b is None: return False
    return first is None or _okey(c, first, GFW_CAT if kind == 'gfw' else DFW_CAT) >= b


def _gfw_rules(c, gw):
    """게이트웨이 gw에 적용되는 게이트웨이 방화벽 규칙(적용 대상이 그 게이트웨이 · 그 인터페이스 · ANY)"""
    out = []
    for r in c['rules']:
        p = c['pol'].get(r['_pol']) or {}
        if not p.get('_gw'): continue
        if p.get('_sp') == 2: ok = p.get('_own') == gw      # VPC 게이트웨이 정책은 그 VPC에만
        else: s = _scope(c, r); ok = not s or any(x == gw or x.startswith(gw + '/') for x in s)
        if ok: out.append((r, True))
    return sorted(out, key=lambda z: _okey(c, z[0], GFW_CAT))


def _dfw_rules(c, f, t, ip, vpc, budget):
    """ip를 쓰는 VM에 적용되는 분산 방화벽 규칙(적용 대상 그룹에 ip가 있거나 ANY)"""
    out = []
    try: fw_prefetch(c, f, t, [g for r in c['rules'] if not (c['pol'].get(r['_pol']) or {}).get('_gw') for g in (_scope(c, r) or [])], budget)
    except Exception: pass      # 미리 읽기는 속도용: 실패하면 아래에서 하나씩 읽는다
    for r in c['rules']:
        p = c['pol'].get(r['_pol']) or {}
        if p.get('_gw'): continue
        if p.get('_sp') == 2 and (not vpc or p.get('_own') != vpc['path']): continue
        s = _scope(c, r)
        if p.get('_sp') == 1 and not s and not (vpc and vpc['path'].startswith(p.get('_own', '') + '/')): continue
        ap = True if not s else _side(c, f, t, s, False, ip, budget)
        if ap is not False: out.append((r, ap))
    return sorted(out, key=lambda z: _okey(c, z[0], DFW_CAT))


def _dir_ok(r, dirn):
    """규칙의 방향(direction: IN · OUT · IN_OUT)이 이 지점의 방향과 맞는지. dirn: VM vNIC이면 VM에서 나가는 쪽 OUT · 들어오는 쪽 IN,
    게이트웨이면 북쪽(uplink)에서 들어오는 흐름 IN · 북쪽으로 나가는 흐름 OUT. None이면 보지 않는다(P1 4.2.3 실측: DFW OUT 규칙은 목적지 VM에서, GFW OUT 규칙은 들어오는 흐름에 맞지 않음)"""
    d = str(r.get('direction') or 'IN_OUT').upper()
    return not dirn or d == 'IN_OUT' or d == dirn


def _ipp_ok(r, ip):
    """ip_protocol(IPV4 · IPV6 · IPV4_IPV6)이 이 주소 종류와 맞는지"""
    v = str(r.get('ip_protocol') or 'IPV4_IPV6').upper()
    try: a = ipa.ip_address(ip)
    except ValueError: return True
    return v == 'IPV4_IPV6' or v == 'IPV%d' % a.version


def _cond(r):
    """주소 · 서비스만으로는 이 트래픽에 맞는지 정할 수 없는 규칙의 조건(없으면 ''): 문맥 프로필(FQDN · App ID · URL)은 패킷 내용(DNS 이름 · 애플리케이션)을, 시간 창은 시각을 본다"""
    pr = [str(x).rstrip('/').rsplit('/', 1)[-1] for x in r.get('profiles') or [] if x and x != 'ANY']
    if pr: return 'context profile %s (FQDN, App ID or URL)' % ', '.join(pr[:3])
    if r.get('scheduler_path'): return 'time window %s (scheduler)' % str(r['scheduler_path']).rstrip('/').rsplit('/', 1)[-1]
    return ''


def _eval(c, f, t, L, src, dst, proto, port, budget, dirn=None):
    """L(처리 순서) 안에서: 처음 일치하는 규칙, 일치하는 차단 규칙(최대 10), 처음 일치하는 허용 규칙, 판정 전에 평가하지 못한 규칙,
    판정 전에 조건부로 맞는 규칙(문맥 프로필 · 시간 창: 주소 · 서비스는 맞지만 이 트래픽에 적용되는지는 확인 필요)"""
    first = allow = None; drops, unk, cond, skip = [], [], [], False
    if proto == 'icmp' and ':' in str(dst): proto = 'icmp6'      # IPv6 주소의 ICMP는 ICMPv6
    try: fw_prefetch(c, f, t, [g for r, ap in L if not r.get('disabled') and _dir_ok(r, dirn) and _svc(c, f, r, proto, port, budget) is not False for g in (r.get('source_groups') or []) + (r.get('destination_groups') or [])], budget, 40)      # 처음 일치 뒤 규칙까지 읽어 상한을 다 쓰지 않게 40개까지만
    except Exception: pass
    for r, ap in L:
        if r.get('disabled') or not _dir_ok(r, dirn) or not _ipp_ok(r, dst): continue
        p = c['pol'].get(r['_pol']) or {}
        if skip and p.get('category') in DFW_CAT[:4]: continue
        m = _match(c, f, t, r, src, dst, proto, port, budget)
        if m is False: continue
        a = str(r.get('action') or '').upper()
        if a == 'ALLOW' and p.get('category') == 'Ethernet': continue      # L2(Ethernet) 허용은 L3 규칙 평가로 넘긴다: 조건부 · 평가하지 못한 것도 L3 판정의 근거가 아니다
        if m is None or ap is None:
            if first is None: unk.append(r)
            continue
        if _cond(r):      # 조건부 일치: 판정 규칙(first)으로 삼지 않는다. 판정 전에 맞는 조건부 규칙은 동작(허용 · 차단)과 함께 따로 모은다:
            if first is None and a in ('ALLOW', 'DROP', 'REJECT') and len(cond) < 10: cond.append(r)      # 조건부 차단 → 일반 허용 = '차단될 수 있음', 조건부 허용 → 일반 차단 = '허용될 수 있음'(확인 필요)
            continue
        if a == 'JUMP_TO_APPLICATION': skip = True; continue
        if a in ('DROP', 'REJECT') and len(drops) < 10: drops.append(r)
        if a == 'ALLOW' and allow is None: allow = r
        if first is None and a in ('ALLOW', 'DROP', 'REJECT'): first = r
        if allow is not None and len(drops) >= 10: break
    return first, drops, allow, unk, cond


def _hits(f, path, gw=''):
    """규칙 적중 수(NSX 규칙 통계). 게이트웨이별 값이 있으면 gw 것만 더한다"""
    j = f.nsx.get(PAPI + path + '/statistics' + EPQ); out = []; K = ('lr_path', 'logical_router_path', 'gateway_path')
    def w(o):
        if isinstance(o, dict):
            if 'hit_count' in o: out.append(o); return
            for v in o.values(): w(v)
        elif isinstance(o, list):
            for v in o: w(v)
    w(j)
    if gw:
        sc = [o for o in out if any(k in o for k in K)]
        if sc: out = [o for o in sc if any(str(o.get(k) or '') == gw or str(o.get(k) or '').startswith(gw + '/') for k in K)]
    return sum(int(o.get('hit_count') or 0) for o in out)


def _gw_rules(c, f, gw):
    """게이트웨이 gw에 적용된 GFW 규칙: GET <gw>/gateway-firewall(그 게이트웨이에 적용된 정책과 규칙). 못 읽으면 전체 규칙에서 적용 대상으로 고른다"""
    k = c.setdefault('gwr', {})
    if gw not in k:
        try:
            out = []
            for p in f.nsx.all(PAPI + gw + '/gateway-firewall'):
                if not p.get('path'): continue
                q = c['pol'].setdefault(p['path'], dict({x: y for x, y in p.items() if x != 'rules'}, _sp=1 if '/projects/' in p['path'] else 0, _own='', _gw=True))
                out += [(dict(r, _pol=p['path']), True) for r in p.get('rules') or []]
            k[gw] = sorted(out, key=lambda z: _okey(c, z[0], GFW_CAT))
        except Exception: k[gw] = None
    return k[gw] if k[gw] is not None else _gfw_rules(c, gw)


def fw_enabled(c, f, gw):
    """T0 · T1의 게이트웨이 방화벽 켜짐 여부: 게이트웨이 객체의 disable_firewall. 못 읽으면 Manager API 방화벽 상태. (True/False/None, 이유)"""
    if gw in c['st']: return c['st'][gw]
    v = (None, 'enable state not readable')
    try:
        j = f.nsx.get(PAPI + gw)
        if 'disable_firewall' in j: v = (False, 'disabled on this gateway (disable_firewall)') if j.get('disable_firewall') else (True, '')
    except Exception: pass
    if v[0] is None and gw.startswith('/infra/tier-'):
        try:
            if c['lr'] is None:
                c['lr'] = {}
                for x in f.nsx.all('/api/v1/logical-routers'):
                    for tg in x.get('tags') or []:
                        if tg.get('scope') == 'policyPath': c['lr'][tg.get('tag')] = x.get('id')
            i = c['lr'].get(gw)
            if i:
                j = f.nsx.get('/api/v1/firewall/status/logical_routers/' + i); s, gs = str(j.get('status') or '').upper(), str(j.get('global_status') or '').upper()
                v = (False, 'disabled on this gateway') if s == 'DISABLED' else (False, 'disabled for all gateways') if gs == 'DISABLED' else (True, '') if s or gs else v
            else: v = (None, 'the gateway was not found in the Manager API')
        except Exception as e: v = (None, 'enable state not readable: %s' % (str(e)[:100] or type(e).__name__))
    c['st'][gw] = v; return v


NS_T1 = {'vip': 'TIER1_LB_VIP', 'nat': 'TIER1_NAT', 'seg': 'TIER1_CONNECTED', 'static': 'TIER1_STATIC_ROUTES'}
NS_T0 = {'vip': ('TIER1_LB_VIP',), 'nat': ('TIER1_NAT',), 'seg': ('TIER1_CONNECTED',), 'static': ('TIER1_STATIC',)}      # T0 재분배 종류 이름은 T1 광고 이름과 다르다(TIER1_STATIC_ROUTES → TIER1_STATIC, 실측 4.2.3)
NS_T0_OWN = {'vip': (), 'nat': ('TIER0_NAT',), 'seg': ('TIER0_SEGMENT', 'TIER0_CONNECTED'), 'static': ('TIER0_STATIC',)}


def north_south(f, t, add, kind, gw, what, ip=''):
    """밖 ↔ NSX: 주소가 T1 → T0로 광고되는지, T0가 BGP로 재분배하는지, Active Edge의 BGP 이웃이 Established인지.
    kind 'static': one-arm LB VIP처럼 게이트웨이의 정적 경로로 닿는 주소(ip)는 그 정적 경로가 있는지도 본다"""
    if not gw: return add('unk', 'Route advertisement', 'The gateway of %s was not found, so route advertisement was not checked' % what)
    dn = fw_down(f)      # QA PERF4-N10: NSX가 방금 답하지 않았다(보관 중) — 같은 장애에 진단마다 다시 보내지 않는다
    if kind == 'static':
        n = t.names.get(gw, gw)
        if dn: R = None; add('unk', 'Static route', 'NSX Manager did not answer · %s. The static routes of %s were not read. %s and run the diagnosis again' % (dn, n, FW_ACT))
        else:
            try: R = sorted([r for r in f.nsx.all(PAPI + gw + '/static-routes') if r.get('network') and inside(ip, r['network'])], key=lambda r: -ipa.ip_network(r['network'], False).prefixlen)      # 가장 구체적인 경로
            except Exception as e: R = None; add('unk', 'Static route', 'The static routes of %s could not be read: %s' % (n, str(e)[:100] or type(e).__name__))
        if R: add('ok', 'Static route', '%s has static route %s to %s (next hop %s)' % (n, R[0].get('network'), what, ', '.join(str(h.get('ip_address')) for h in R[0].get('next_hops') or []) or '?'))
        elif R is not None: return add('bad', 'Static route', '%s has no static route to %s. The VIP of a load balancer Tier-1 that is not connected to a Tier-0 is reached through a static route to its service interface' % (n, what))
    t0 = t.t0of(gw); T = NS_T0_OWN[kind]
    if '/tier-1s/' in gw:
        x = t.t1p.get(gw) or {}; n = t.names.get(gw, gw); need = NS_T1[kind]; have = x.get('route_advertisement_types') or []
        if not x: add('unk', 'Route advertisement', 'Tier-1 %s was not found in the synced configuration' % n)
        elif need in have: add('ok', 'Route advertisement', 'Tier-1 %s advertises %s to the Tier-0 (%s)' % (n, what, need))
        else: add('bad', 'Route advertisement', 'Tier-1 %s does not advertise %s to the Tier-0: %s is off (on: %s)' % (n, what, need, ', '.join(have) or 'none'))
        if not t0: return add('warn', 'Route advertisement', 'Tier-1 %s is not connected to a Tier-0. The upstream gateway or the physical network needs a static route to %s' % (n, what))
        T = NS_T0[kind]
    if not t0 or not T: return
    n0 = t.names.get(t0, t0)
    if dn: return add('unk', 'Route redistribution', 'NSX Manager did not answer · %s. The route redistribution and BGP neighbours of Tier-0 %s were not read. %s and run the diagnosis again' % (dn, n0, FW_ACT))
    try: LS = f.nsx.all(PAPI + t0 + '/locale-services')
    except Exception as e: return add('unk', 'Route redistribution', 'The locale services of Tier-0 %s could not be read: %s' % (n0, str(e)[:100] or type(e).__name__))
    types, on, rn = set(), None, []
    for ls in LS:
        rc = ls.get('route_redistribution_config') or {}
        if rc: on = bool(on) or rc.get('bgp_enabled', True) is not False
        for r in rc.get('redistribution_rules') or []:
            ty = set(r.get('route_redistribution_types') or []); types |= ty
            if ty & set(T): rn.append(r.get('name') or '?')
        types |= set(ls.get('route_redistribution_types') or [])      # 옛 형식(로캘 서비스에 바로 있는 목록)
    if on is False: add('bad', 'Route redistribution', 'Tier-0 %s has BGP route redistribution turned off' % n0)
    elif set(T) & types: add('ok', 'Route redistribution', ('Tier-0 %s redistributes %s into BGP (%s, rule %s)' % (n0, what, ', '.join(sorted(set(T) & types)), ', '.join(rn[:3]))) if rn else ('Tier-0 %s redistributes %s into BGP (%s)' % (n0, what, ', '.join(sorted(set(T) & types)))))
    else: add('bad', 'Route redistribution', 'Tier-0 %s does not redistribute %s into BGP: %s is not in any redistribution rule' % (n0, what, ' or '.join(T)))
    up = t.lifs(t0, ('uplink',)); act = {str(x.get('ip') or '').split('/')[0] for x in up} - {''}; seen = 0
    for ls in LS:
        b = PAPI + ls.get('path', t0 + '/locale-services/' + str(ls.get('id'))) + '/bgp'
        try:
            if f.nsx.get(b).get('enabled') is False: add('info', 'BGP neighbour', 'BGP is turned off on Tier-0 %s. The physical network needs static routes to %s' % (n0, what)); seen += 1; continue
            st = f.nsx.get(b + '/neighbors/status').get('results', [])
        except Exception as e: add('unk', 'BGP neighbour', 'The BGP neighbour state of Tier-0 %s could not be read: %s' % (n0, str(e)[:100] or type(e).__name__)); seen += 1; continue
        mine = [s for s in st if str(s.get('source_address') or '') in act] if act else st
        if len(mine) > BGP_SHOW: add('info', 'BGP neighbour', 'Tier-0 %s has %d BGP neighbours; only the first %d are checked here' % (n0, len(mine), BGP_SHOW))
        for s in mine[:BGP_SHOW]:
            seen += 1; ok_ = str(s.get('connection_state') or '').upper() == 'ESTABLISHED'
            add('ok' if ok_ else 'bad', 'BGP neighbour', 'Tier-0 %s neighbour %s from %s: %s' % (n0, s.get('neighbor_address') or '?', s.get('source_address') or 'unknown source', s.get('connection_state') or 'state unknown'))
    if not seen: add('warn', 'BGP neighbour', 'No BGP neighbour was found on the Active Edge of Tier-0 %s (%s). If the physical network uses static routes, check them on the ToR' % (n0, ', '.join(sorted({x.get('edge_name') or '' for x in up} - {''})) or 'no Active uplink found'))


def _rrow(c, r, kind, hits=None, delta=None):
    p = c['pol'].get(r['_pol']) or {}; last = lambda x: str(x).rstrip('/').rsplit('/', 1)[-1]
    return {'name': r.get('display_name') or r.get('id') or '?', 'policy': p.get('display_name') or last(r['_pol']), 'action': r.get('action', ''), 'scope': [last(x) for x in _scope(c, r)] or ['Any'],
            'hits': hits, 'delta': delta, 'rule_id': r.get('rule_id'), 'path': r.get('path', ''), 'q': '%s where rule id = %s' % (kind, r['rule_id']) if r.get('rule_id') else ''}


BGP_SHOW = 12      # 경로 진단이 판정해 보여 주는 BGP 이웃 수(넘으면 몇 개 중 몇 개인지 알린다)


def path_extra(f, q, d):
    """경로 진단 결과에 더한다: 밖(물리망) 구간 안내, 북남 라우팅 확인, 경로 순서대로 게이트웨이 방화벽 · 분산 방화벽 규칙 판정"""
    src, dst = ipq(q.get('src'), 'Source IP'), ipq(q.get('dst'), 'Destination IP'); proto = q.get('proto') or 'tcp'; port = int(q['port']) if q.get('port') else 0
    t = f.topo(); A, B0 = t.locate(src, nat=False), t.locate(dst, src, proto, port); hops, chk = d['hops'], d['checks']
    def add(sev, name, msg, tid='', view=''): chk.append({'sev': sev, 'name': name, 'msg': msg, 'id': tid, 'view': view})
    _t = [time.time()]; c, cerr = None, ''
    try: c = fw_base(f, str(q.get('fresh') or '') in ('1', 'true')) if getattr(f, 'nsx', None) else None; cerr = '' if c else 'NSX is not registered'
    except FwUnread as e: cerr = str(e)[:700]      # 이유 · 할 일 · 다시 읽는 시각까지(QA PERF4-N10)
    except Exception as e: cerr = str(e)[:200] or type(e).__name__
    _t.append(time.time())
    def vpc_of(ip):
        a = ipa.ip_address(ip)
        return next((v for v in (c or {}).get('vpc', []) if any(a in n for n in v['nets'] if n.version == a.version)), None)
    vA, vB = vpc_of(src), vpc_of(dst); V = (c or {}).get('vpc', [])
    vD = vB or next((v for v in V if _dnat(v.get('nat'), dst) or v.get('tgw') and v['tgw'].get('kind') == 'CTGW' and _dnat(v['tgw'].get('nat'), dst)), None)      # 목적지 VPC(VPC · Transit Gateway DNAT로 닿는 경우 포함)
    # 못 읽은 VPC 자료는 이 판정을 바꿀 수 있을 때만 확인 불가(QA OPS-N1b: 관계없는 VPC 하나가 모든 경로 진단을 확인 불가로 만들었다)
    seen = lambda X: bool(onnsx(X) or X.get('lif') or X.get('vs') or X.get('dnat'))      # VPC 밖에서 이미 자리를 찾은 주소
    sA, sB = bool(vA) or seen(A), bool(vB or vD) or seen(B0)
    for v in V:
        ur = (v.get('unread') or []) + ((v.get('tgw') or {}).get('unread') or [])
        if not ur: continue
        sub, nat = [z for z in ur if z == 'subnets'], [z for z in ur if z != 'subnets']      # 그 밖(NAT 규칙 · Transit Gateway 목록 · 연결 · NAT)은 목적지가 DNAT로 닿는지에 쓰인다
        if (sub and not (sA and sB)) or (nat and not sB): add('unk', 'VPC', 'VPC %s: %s could not be read now, so whether the source or destination is in this VPC or reached through its DNAT is not known. Run again' % (v['name'], ' and '.join(ur)))
        else: add('info', 'VPC', 'VPC %s: %s could not be read now. The source and destination were found elsewhere, so this does not change the result' % (v['name'], ' and '.join(ur)))
    # VPC 게이트웨이도 경로 그림의 한 구간
    if vA and hops: hops.insert(1, {'kind': 'VPC', 'name': vA['name'], 'sub': 'VPC gateway · project %s' % vA['project'], 'ids': [], 'leg': hops[0].get('leg', ''), 'gw': vA['path']})
    for h, v in ((hops[0] if hops else {}, vA), (hops[-1] if hops else {}, vB)):
        if v and 'Physical / non-NSX' in str(h.get('sub', '')): h['sub'] = h['sub'].replace('Physical / non-NSX', 'VPC %s subnet' % v['name'])
    Bx = B0
    if vD and vD is not vA and hops:
        fin_, st_ = vpc_chain(t, hops, vD, src, dst, port, proto, bool(vA))
        if st_: Bx = dict(B0, dnat=fin_, nat_gw=st_[0]['gw'], nat_rule=st_[0]['rule'], nat_fm=st_[0]['fm'], nat=st_)
        chk[:] = [x for x in chk if 'does not exist in NSX' not in x['msg']]
        add('info', 'VPC', 'Path into VPC %s, in this order when present: Tier-0 gateway firewall, transit gateway (centralized: NAT possible, distributed: no NAT), VPC gateway north-south firewall (default allow), VPC DNAT, east-west DFW (the default rule drops inbound traffic). Routing inside the transit gateway is not checked by Lynceus (inference)' % vD['name'])
    # Avi: VIP가 T1 · VPC 정적 경로로 Avi SE에 닿는 경우(Avi Controller에는 접속하지 않는다)
    fa = str(Bx.get('dnat') or dst).split('/')[0]; av = None
    try: av = avi_of(c, f, t, fa) if c and not t.locate(fa).get('vm') else None
    except Exception: av = None
    VL = B0.get('vs') or (t.locate(fa).get('vs') if fa != dst else None) or []      # DNAT 뒤 주소가 VIP인 경우도
    vs = next((v for v in VL if not port or _ports(v.get('ports'), port)), None)
    if av:
        mem = (next((x for x in t.pool if vs and x.get('path') == vs.get('pool_path')), {}) or {}).get('members') or []
        avi_hops(t, hops, av, src, fa, port, proto, mem); av['members'] = mem
        chk[:] = [x for x in chk if 'is not an NSX VM or VIP' not in x['msg'] and 'was not found active on any Edge' not in x['msg'] and not (x['name'] == 'Pool member' and x['sev'] == 'unk')]      # Avi가 받는 VIP: NSX LB 기준 문구는 맞지 않는다
        add('info', 'Avi', 'VIP %s is reached through static route %s on %s to Avi service engines %s. Avi virtual service not read by Lynceus: check its state and pool on the Avi Controller' % (fa, av['route'], t.names.get(av['gw'], av['gw'].rsplit('/', 1)[-1]), ', '.join(X['vm'] for _, X in av['se'])))
        cd = sorted({n for _, X in av['se'] for n in X.get('cand') or []})
        if cd: add('info', 'Avi', 'Avi SE VMs on segment %s: %s. VM Tools does not report which SE has which data address' % (av['se'][0][1].get('seg') or '?', ', '.join(cd)))
        if vs: add('info', 'Avi', 'An NSX virtual server %s also uses VIP %s (%s). Its pool members are shown as the likely Avi pool members (inference)' % (vs.get('display_name'), fa, 'enabled' if vs.get('enabled', True) else 'disabled'))
        vs = None
    lbgw = (t.lbp.get((vs or {}).get('lb_service_path')) or {}).get('connectivity_path', '')
    outX = lambda X, v: not (onnsx(X) or X.get('lif') or X.get('vs') or X.get('dnat') or v)      # 포트 그룹(VLAN · 표준 vSwitch)의 VM도 NSX 밖: 물리망을 지난다(NSX 세그먼트인지로 판정)
    sOut, dOut = outX(A, vA), outX(B0, vD) and not av
    # 밖 → 물리망 → Edge uplink 구간(Lynceus가 확인하지 않음)
    ph = lambda: {'kind': 'phys', 'name': 'ToR / L3 switch', 'sub': 'Not checked by Lynceus (physical network)', 'ids': [], 'leg': '', 'phys': True}
    what = ('NAT address %s' % dst) if Bx.get('dnat') else ('VIP %s' % dst) if vs or av else ('segment %s' % B0['seg']) if B0.get('seg') else dst
    d['outside'] = []
    if sOut and not dOut:
        if hops: hops.insert(1, ph())
        m = '%s is outside NSX. Lynceus does not check the physical network between it and the Edge uplink (client → ToR / L3 switch → Edge uplink). Ask the network team to run traceroute from the client to %s and to check that the ToR has a route to %s through the Edge uplinks' % (src, dst, what)
        d['outside'].append({'side': 'src', 'ip': src, 'msg': m}); add('info', 'Physical network', m)
        if vD: pass      # VPC 북남 라우팅(Transit Gateway)은 확인하지 않는다(위 VPC 안내)
        elif B0.get('dnat'): north_south(f, t, add, 'nat', B0.get('nat_gw'), what)
        elif av: north_south(f, t, add, 'static', av['gw'], what, fa)
        elif vs and not t.t0of(lbgw) and B0.get('gw'): north_south(f, t, add, 'seg', B0['gw'], '%s (in segment %s)' % (what, B0.get('seg')))      # one-arm LB T1이 T0에 붙지 않았으면 VIP는 세그먼트 경로로 닿는다
        elif vs and not t.t0of(lbgw): north_south(f, t, add, 'static', t.arm(lbgw), what, dst)      # 또는 서비스 인터페이스 쪽 게이트웨이 T1의 정적 경로(VIP → LB T1 서비스 인터페이스)로 닿는다
        elif vs: north_south(f, t, add, 'vip', lbgw, what)
        elif B0.get('seg'): north_south(f, t, add, 'seg', B0.get('gw'), what)
    elif dOut and not sOut:
        if len(hops) > 1 and hops[-1]['kind'] == 'dst': hops.insert(len(hops) - 1, ph())
        sn = next((h['nat'] for h in reversed(hops) if h.get('kind') == 'nat' and (h.get('nat') or {}).get('dir') == 'out' and h['nat']['type'] != 'NO_SNAT'), None)      # 밖에서 보이는 출발지 = SNAT 연쇄의 마지막 주소
        back = ('SNAT address %s' % sn['new']) if sn else ('segment %s' % A['seg']) if A.get('seg') else src
        m = '%s is outside NSX. Lynceus does not check the physical network beyond the Edge uplink (Edge uplink → ToR / L3 switch → destination). Ask the network team to run traceroute from %s to %s and to check that the ToR has a route back to %s through the Edge uplinks' % (dst, src, dst, back)
        d['outside'].append({'side': 'dst', 'ip': dst, 'msg': m}); add('info', 'Physical network', m)
        if sn: north_south(f, t, add, 'nat', sn['gw'], back)
        elif A.get('seg'): north_south(f, t, add, 'seg', A.get('gw'), back)
    if vs and vs.get('lb_service_path') and getattr(f, 'nsx', None): lb_drops(f, add, vs['lb_service_path'], vs)
    _t.append(time.time()); d['fw'] = fw_section(f, t, c, cerr, hops, src, dst, proto, port, A, Bx, sOut, lbgw, vs, vpc_of, av)
    _t.append(time.time()); d['took_fw'] = {'rules': round(_t[1] - _t[0], 2), 'north': round(_t[2] - _t[1], 2), 'eval': round(_t[3] - _t[2], 2)}


# ── VPC(9.x) 경로: 있는 단계만 이 순서로 그린다(바꿀 때는 여기만)
# T0 GFW → Transit Gateway(CTGW: NAT 가능 · DTGW: NAT 없음) → VPC 게이트웨이 uplink 북남 GFW(기본 허용) → VPC DNAT → Avi VIP → 동서 DFW(기본 규칙이 들어오는 트래픽 차단)
VPC_STAGES = ('t0', 'tgw', 'vpc_gw', 'vpc_dnat', 'avi', 'dfw')


def transit_gateways(g, b):
    """프로젝트의 Transit Gateway와 종류. 연결이 gateway-connections(중앙형)면 CTGW, distributed-vlan-connections면 DTGW(종류 판정은 연결 경로 이름으로 한 추론)"""
    out = []; L = g.all(PAPI + b + '/transit-gateways')      # 목록을 못 읽으면 호출한 곳이 '못 읽음'으로 남긴다
    for x in L[:20]:
        p = x.get('path') or b + '/transit-gateways/' + str(x.get('id')); k = ''; ur = []
        try:
            A = [str(a.get('connection_path') or '') for a in g.all(PAPI + p + '/attachments')]
            k = 'CTGW' if any('/gateway-connections/' in a for a in A) else 'DTGW' if any('/distributed-vlan-connections/' in a for a in A) else ''
        except Exception: ur.append('transit gateway %s attachments' % (x.get('display_name') or x.get('id')))
        nat = []
        if k == 'CTGW':
            try: nat = [n for n in g.all(PAPI + p + '/nat/USER/nat-rules') if n.get('enabled', True)]
            except Exception: ur.append('transit gateway %s NAT rules' % (x.get('display_name') or x.get('id')))
        out.append({'path': p, 'name': x.get('display_name') or x.get('id'), 'kind': k, 'nat': nat, 'unread': ur})
    return out


def _dnat(rules, ip, src='', proto='', port=0, t=None):
    """VPC · Transit Gateway NAT 규칙 목록에서 목적지 ip로 들어오는 패킷에 처음 맞는 규칙의 단계(우선순위 · 출발지 · 서비스 조건, NO_DNAT · REFLEXIVE는 nat_chain과 같게). 없으면 None"""
    L = sorted([n for n in rules or [] if n.get('enabled', True) and n.get('action') in ('DNAT', 'NO_DNAT', 'REFLEXIVE')], key=nat_prio)
    if not L: return None
    class _T: names = {}; svc_ = {}; f = None
    return dnat_at(t or _T, '', src, ip, proto, port, L)


def static_routes(c, f, t):
    """모든 T0 · T1 · VPC의 정적 경로(동기화마다 한 번, 게이트웨이 150개까지)"""
    if c.get('sr') is not None: return c['sr']
    G = [x['path'] for x in t.t0 + t.t1 if x.get('path')] + [v['path'] for v in c.get('vpc', [])]
    def one(gw):
        try: return [(gw, r) for r in f.nsx.all(PAPI + gw + '/static-routes')]
        except Exception: return []
    with CtxPool(6) as ex: c['sr'] = [z for L in ex.map(one, G[:150]) for z in L]
    return c['sr']


def avi_of(c, f, t, ip):
    """VIP ip가 정적 경로로 Avi 서비스 엔진(SE) VM에 닿으면 그 경로와 SE. Avi Controller에는 접속하지 않는다"""
    if not c: return None
    best = None
    for gw, r in static_routes(c, f, t):
        try: n = ipa.ip_network(r.get('network') or '', False)
        except ValueError: continue
        if ipa.ip_address(ip) in n and n.prefixlen > 0 and (not best or n.prefixlen > best[0].prefixlen): best = (n, gw, r)
    if not best: return None
    n, gw, r = best; se = []
    for h in r.get('next_hops') or []:
        X = t.locate(str(h.get('ip_address') or '')) if h.get('ip_address') else {}
        if X.get('vm'): se.append((h['ip_address'], X)); continue
        if not X.get('seg'): continue
        # SE 데이터 vNIC는 VM Tools가 주소를 알려 주지 않는 경우가 많다: 그 세그먼트에 포트가 있는 Avi SE VM을 후보로(어느 SE가 어느 주소인지는 모름)
        sp = next((s['path'] for _, s in t.nets if s.get('display_name') == X['seg']), '')
        at = {(p.get('attachment') or {}).get('id') for p in t.ports if p.get('parent_path') == sp}
        cand = sorted({(t.vm.get(v.get('owner_vm_id')) or {}).get('display_name') or '' for v in t.vif if v.get('lport_attachment_id') in at} - {''})
        cand = [n for n in cand if 'avi' in n.lower() or '-se' in n.lower() or 'se-' in n.lower()]
        se.append((h['ip_address'], {'vm': 'Avi SE %s' % h['ip_address'], 'seg': X['seg'], 'cand': cand}))
    hint = 'avi' in ' '.join([str(r.get('display_name') or ''), str(r.get('id') or '')] + [X['vm'] for _, X in se if 'cand' not in X] + [n for _, X in se for n in X.get('cand') or []]).lower() or 'vsvip' in str(r.get('display_name') or '').lower()
    if not se or not hint: return None
    return {'gw': gw, 'route': r.get('display_name') or r.get('id') or str(n), 'net': str(n), 'se': se}


def avi_hops(t, hops, av, src, final, port, proto, members):
    """마지막 게이트웨이 뒤(LB · 목적지)를 정적 경로 → SE → Avi 가상 서비스 → (알면) 멤버로 다시 그린다"""
    k = next((i for i, h in enumerate(hops) if h['kind'] in ('LB', 'dst')), len(hops)); del hops[k:]
    leg = 'host %s and host %s and %s%s' % (src, final, proto, ' port %d' % port if port and proto != 'icmp' else '')
    gw = av['gw']
    if not any(h.get('gw') == gw for h in hops):
        l = t.lifs(gw, ('uplink',)); hops.append({'kind': 'T1' if '/tier-1s/' in gw else 'T0' if '/tier-0s/' in gw else 'VPC', 'name': t.names.get(gw, gw.rsplit('/', 1)[-1]), 'sub': 'Active %s · static route %s' % (l[0]['edge_name'], av['route']) if l else 'Static route %s' % av['route'], 'ids': [x['id'] for x in l], 'leg': leg, 'gw': gw})
    sg = av['se'][0][1].get('seg')
    if sg: hops.append({'kind': 'sw', 'name': sg, 'sub': 'Avi SE data segment', 'ids': [], 'leg': leg})
    for ip, X in av['se']: hops.append({'kind': 'SE', 'name': X['vm'], 'sub': '%s · next hop of static route %s' % (ip, av['route']), 'ids': [X.get('vnic')] if X.get('vnic') else [], 'leg': 'host %s and host %s' % (src, final)})
    hops.append({'kind': 'avi', 'name': 'Avi virtual service', 'sub': 'VIP %s%s · Avi virtual service not read by Lynceus' % (final, ':%d' % port if port else ''), 'ids': [], 'leg': leg})
    if len(members) > 16: hops[-1]['more'] = {'n': len(members) - 16, 'down': None, 'total': len(members)}      # Avi: 멤버 상태는 읽지 않는다(Down 수 모름)
    for m in members[:16]:
        M = t.locate(m['ip_address']); mp = int(m.get('port') or port or 0)
        hops.append({'kind': 'dst', 'name': M.get('vm') or m['ip_address'], 'sub': '%s:%s · member of the NSX pool with the same VIP (inference)' % (m['ip_address'], mp), 'ids': [M.get('vnic')] if M.get('vnic') else [], 'leg': 'host %s%s' % (m['ip_address'], ' and tcp port %d' % mp if mp else '')})


def vpc_chain(t, hops, v, src, dst, port, proto, srcvpc):
    """목적지 VPC까지 VPC_STAGES 순서로 있는 단계만 넣는다. 돌려주는 값: (최종 주소, NAT 단계 목록 — Transit Gateway DNAT → VPC DNAT 연쇄)"""
    leg = 'host %s and host %s and %s%s' % (src, dst, proto, ' port %d' % port if port and proto != 'icmp' else '')
    k = len(hops) - 1 if hops and hops[-1]['kind'] == 'dst' else len(hops); new = []; final, nat = dst, []
    for s in VPC_STAGES:
        if s == 't0' and v.get('t0') and not srcvpc and not any(h.get('gw') == v['t0'] for h in hops):
            u = t.lifs(v['t0'], ('uplink',)); new.append({'kind': 'T0', 'name': t.names.get(v['t0'], v['t0'].rsplit('/', 1)[-1]), 'sub': '%s Active (as of the inventory sync): %s' % (u[0]['edge_name'], ', '.join(x['name'] for x in u)) if u else 'Tier-0 of project %s' % v['project'], 'ids': [x['id'] for x in u], 'leg': leg, 'gw': v['t0']})
        elif s == 'tgw' and v.get('tgw'):
            g = v['tgw']; new.append({'kind': 'TGW', 'name': g['name'], 'sub': {'CTGW': 'Centralized transit gateway (NAT possible)', 'DTGW': 'Distributed transit gateway (no NAT)'}.get(g['kind'], 'Transit gateway (type not read)'), 'ids': [], 'leg': leg})
            n = _dnat(g.get('nat'), final, src, proto, port, t) if g['kind'] == 'CTGW' else None
            if n: n.update(gw=g['path'], gw_name=g['name']); new.append({'kind': 'nat', 'name': '%s %s' % (n['type'], n['rule']), 'sub': '%s → %s on %s' % (final, n['new'], g['name']), 'ids': [], 'leg': leg, 'nat': n}); nat.append(n); final = n['new'] if n['type'] != 'NO_DNAT' else final
        elif s == 'vpc_gw':
            new.append({'kind': 'VPC', 'name': v['name'], 'sub': 'VPC gateway · project %s' % v['project'], 'ids': [], 'leg': leg, 'gw': v['path']})
        elif s == 'vpc_dnat':
            n = _dnat(v.get('nat'), final, src, proto, port, t)
            if n: n.update(gw=v['path'], gw_name='VPC %s' % v['name']); new.append({'kind': 'nat', 'name': '%s %s' % (n['type'], n['rule']), 'sub': '%s → %s on VPC %s' % (final, n['new'], v['name']), 'ids': [], 'leg': leg, 'nat': n}); nat.append(n); final = n['new'] if n['type'] != 'NO_DNAT' else final
    hops[k:k] = new
    if final != dst and hops and hops[-1]['kind'] == 'dst':      # 목적지 구간을 DNAT 뒤 VM으로
        M = t.locate(final); hops[-1].update(name=M.get('vm') or final, sub='%s · VPC %s subnet' % (final, v['name']), ids=[M['vnic']] if M.get('vnic') else [], leg='host %s and host %s and %s%s' % (src, final, proto, ' port %d' % port if port and proto != 'icmp' else ''))
    return final, nat


def kb_flag(c, f, t, row, L, pre, ip, budget):
    """DNAT 전 주소 · VIP를 목적지로 쓴 DFW 규칙: 멤버 vNIC의 DFW는 바뀐 주소만 보므로 그 규칙은 맞지 않는다(KB 413861)"""
    if not pre: return
    hit = []
    for r, _ in L:
        G = [x for x in r.get('destination_groups') or [] if x]
        if r.get('disabled') or not G or 'ANY' in G or r.get('destinations_excluded'): continue
        for a in sorted(pre):
            if _side(c, f, t, G, False, a, budget) is True and _side(c, f, t, G, False, ip, budget) is not True: hit.append((r, a)); break
    if not hit: return
    row['kb'] = [{'name': r.get('display_name') or r.get('id') or '?', 'addr': a, 'q': 'dfw rule where rule id = %s' % r['rule_id'] if r.get('rule_id') else ''} for r, a in hit[:5]]
    r, a = hit[0]; m = 'DFW rule %s uses address %s, which VM %s never sees (KB 413861)' % (r.get('display_name') or r.get('id'), a, row['name'].split(' (')[0])
    w = 'NAT and the load balancer change the destination before it reaches the DFW of this VM, so a rule written for the NAT or VIP address does not match here. Use the translated address in rules for this VM'
    if row.get('sev') in ('ok', 'info'): row.update(sev='warn', msg=m, why=w + ('. ' + row['why'] if row.get('why') else ''))
    else: row['why'] = (row.get('why') + '. ' if row.get('why') else '') + m


def lb_drops(f, add, lbp, vs):
    """LB 서비스 통계에서 이 가상 서버가 접근 목록 · LB 규칙 동작으로 버린 수(누적)"""
    n = vs.get('display_name') or vs.get('path'); dn = fw_down(f)
    if dn: return add('unk', 'LB access list', 'NSX Manager did not answer · %s. The statistics of load balancer %s were not read. %s and run the diagnosis again' % (dn, lbp.rsplit('/', 1)[-1], FW_ACT))
    try: j = f.nsx.get(PAPI + lbp + '/statistics')
    except Exception as e: return add('unk', 'LB access list', 'The statistics of load balancer %s could not be read: %s' % (lbp.rsplit('/', 1)[-1], str(e)[:100] or type(e).__name__))
    st = next((v.get('statistics') or {} for r in j.get('results') or [] for v in r.get('virtual_servers') or [] if v.get('virtual_server_path') == vs.get('path')), None)
    if st is None: return add('unk', 'LB access list', 'Load balancer statistics have no entry for virtual server %s' % n)
    K = [k for k in ('dropped_packets_by_access_list', 'dropped_sessions_by_lbrule_action') if k in st]
    if not K: return add('info', 'LB access list', 'Virtual server %s reports no access list or LB rule drop counter' % n)
    v = {k: int(st.get(k) or 0) for k in K}
    if any(v.values()): add('warn', 'LB access list', 'Virtual server %s dropped traffic: %s (cumulative)' % (n, ', '.join('%s %d' % (k, x) for k, x in v.items())))
    else: add('ok', 'LB access list', 'Virtual server %s dropped nothing by access list or LB rule action (%s)' % (n, ', '.join(K)))


def fw_section(f, t, c, cerr, hops, src, dst, proto, port, A, B0, sOut, lbgw, vs, vpc_of, av=None):
    """방화벽 규칙: (a) 경로 순서대로 게이트웨이마다 GFW, (b) 경로 위 VM마다 DFW. 차단 규칙 적중 수는 FW_GAP초 간격으로 두 번 읽는다"""
    fw = {'order': {k: list(v) for k, v in GW_STAGES.items()}, 'gfw': [], 'dfw': [], 'note': '', 'err': '' if c else 'Not readable: %s' % cerr, 'trace': {'src': src, 'dst': dst, 'port': port or '', 'proto': proto}}
    budget = [FW_MAX_GRP]; final = str(B0.get('dnat') or dst).split('/')[0]; lbsrc = ''
    if lbgw:
        L = t.lifs(lbgw, ('service',)) or t.lifs(lbgw, ('uplink',)); lbsrc = str(L[0].get('ip') or '').split('/')[0] if L else ''
    po = next((x for x in t.pool if vs and x.get('path') == vs.get('pool_path')), {}); m0 = (po.get('members') or [{}])[0]
    up = {g for g in (A.get('gw'), t.t0of(A.get('gw'))) if g} if not sOut else set()
    DN = [x for x in B0.get('nat') or [] if x.get('type') != 'NO_DNAT'] or ([{'gw': B0['nat_gw'], 'orig': dst, 'new': final, 'nport': 0, 'fm': NAT_FMN.get(B0.get('nat_fm'), B0.get('nat_fm')) or 'MATCH_INTERNAL', 'rule': B0.get('nat_rule') or '?'}] if B0.get('dnat') and B0.get('nat_gw') else [])
    dn = {x['gw']: x for x in DN}      # 게이트웨이마다 그곳의 DNAT 단계(연쇄)
    sn_ = {h['nat']['gw']: h['nat'] for h in hops if h.get('kind') == 'nat' and (h.get('nat') or {}).get('dir') == 'out' and h['nat'].get('type') != 'NO_SNAT'}      # 게이트웨이마다 SNAT 단계(연쇄)
    pre = {dst} | {x['orig'] for x in DN}      # DNAT 전 주소들(KB 413861 확인용)
    tgt = {g for g in (B0.get('gw'), lbgw, t.locate(final, nat=False).get('gw') if final != dst else '') if g} | set(dn)
    rows, hit = [], []      # hit: (행, 규칙, gw) 적중 수를 읽을 대상
    def judge(row, L, s_, d_, p_, kind, where, gw, q_, dirn=None):
        first, drops, allow, unk, cond = _eval(c, f, t, L, s_, d_, proto, p_, budget, dirn)
        lim = fw_lim(c, 'gfw' if kind == 'GFW' else 'dfw', first) and not (kind == 'GFW' and gw and (c.get('gwr') or {}).get(gw) is not None)      # 게이트웨이별 읽기(<gw>/gateway-firewall)는 상한이 없다
        fd = first is not None and str(first.get('action')).upper() in ('DROP', 'REJECT')
        cw = [r for r in cond if (str(r.get('action') or '').upper() == 'ALLOW') == fd]      # 판정을 바꿀 수 있는 조건부 규칙만: 처음 맞는 일반 규칙이 차단이면 그 앞의 조건부 허용, 허용(또는 없음)이면 그 앞의 조건부 차단
        ua = [r for r in unk if str(r.get('action') or '').upper() == 'ALLOW'][:3] if fd and not cw else []      # 처음 맞는 차단보다 앞의 평가하지 못한 허용 규칙(그룹 · 서비스를 읽지 못함): 맞으면 허용된다
        row['rules'] = [dict(_rrow(c, r, q_), cond=_cond(r)) for r in cw] + [dict(_rrow(c, r, q_), nr=1) for r in ua] + [_rrow(c, r, q_) for r in drops]; row['allow'] = _rrow(c, allow, q_) if allow else None; row['_first'] = first
        drops = cw + ua + drops
        for k, r in enumerate(drops): hit.append((row['rules'][k], r, gw))
        if allow: hit.append((row['allow'], allow, gw))
        bu = [r for r in unk if str(r.get('action') or '').upper() in ('DROP', 'REJECT')]
        if fd and cw:      # 조건부 허용 규칙 뒤의 일반 차단: 이 트래픽이 그 조건(애플리케이션 · 도메인 이름 · 시각)에 맞으면 허용된다. 주소만으로는 정할 수 없다
            k_ = cw[0]; nm_ = k_.get('display_name') or k_.get('id')
            row.update(sev='unk', msg='May be allowed by %s (%s on %s): check needed' % (nm_, kind, where), why='The first plain rule that matches, %s, drops this traffic. Before it, %s allows these addresses and this service only when the traffic matches its %s, which the addresses alone do not show. If the traffic matches, it is allowed; otherwise it is dropped. Check the rule hit counts, or verify with Traceflow or the firewall log' % (first.get('display_name') or first.get('id'), nm_, _cond(k_)))
        elif ua:      # 평가하지 못한 허용 규칙 뒤의 차단: 그 규칙이 이 트래픽에 맞으면 허용된다. 차단으로 단정하지 않는다
            k_ = ua[0]; nm_ = k_.get('display_name') or k_.get('id')
            row.update(sev='unk', msg='May be allowed by %s (rule could not be evaluated): check needed' % nm_, why='The first rule that matches, %s, drops this traffic on %s of %s. Before it, allow rule %s could not be evaluated (its members, services or Applied To could not be read, or the rule check limit was reached). If that rule matches this traffic, the traffic is allowed. Check the connection to NSX Manager and run the diagnosis again' % (first.get('display_name') or first.get('id'), kind, where, nm_))
        elif fd:      # 처리 순서에서 처음 맞는 규칙이 차단: 이 트래픽은 여기서 막힌다(적중 수는 근거를 더할 뿐, NSX 통계는 수 분마다 갱신된다)
            row.update(sev='bad', msg=('Rejected by %s (%s on %s)' if str(first.get('action')).upper() == 'REJECT' else 'Blocked by %s (%s on %s)') % (first.get('display_name') or first.get('id'), kind, where))
        elif cw:
            k_ = cw[0]; nm_ = k_.get('display_name') or k_.get('id')
            row.update(sev='warn', msg='May be blocked by %s (%s on %s): check needed' % (nm_, kind, where), why='The rule matches these addresses and this service, but it also has a %s. Whether it applies depends on the application or the domain name of the traffic (or the time), which the addresses alone do not show. Check the rule hit count, or verify with Traceflow or the firewall log' % _cond(k_))      # 적중 수는 규칙 줄에 따로 보인다(늘었어도 이 트래픽인지는 모른다)
        elif bu: row.update(sev='unk', msg='Not readable', why='%d drop rule(s) before the first matching rule could not be evaluated: group members or services could not be read (%s)' % (len(bu), ', '.join((r.get('display_name') or r.get('id') or '?') for r in bu[:3])))
        elif first is not None: row.update(sev='ok', msg='No drop rule matched on %s of %s' % (kind, where), why='Drop rules that also match come after the first matching allow rule and are not reached' if drops else '')
        else: row.update(sev='ok', msg='No drop rule matched on %s of %s' % (kind, where), why='No rule matches this traffic%s' % (' (%d rule(s) could not be evaluated)' % len(unk) if unk else ''))
        if lim and row.get('sev') in ('ok', 'bad'): row.update(sev='unk', msg='Not readable', why=LIM_WHY % (FW_MAX_POL, FW_MAX_RULES), lim=1)      # 상한에 걸림: 정상 · 차단으로 단정하지 않는다
    # (a) 게이트웨이 방화벽: 경로에 있는 게이트웨이만, 경로 순서대로
    seen = set(); svc_ = {h['gw'] for h in hops if h.get('gw') and not h.get('dr')}
    for h in hops:
        g = h.get('gw')
        if not g or g in seen or h.get('dr') and g in svc_: continue      # 같은 게이트웨이를 SR로 지나는 구간이 따로 있으면 그쪽으로 판정
        seen.add(g); vpc = h['kind'] == 'VPC'
        nm = h['name'] if vpc else t.names.get(g, h['name']); role = 'VPC gateway' if vpc else 'Tier-0' if '/tier-0s/' in g else 'one-arm LB Tier-1' if h.get('onearm') else 'Tier-1'
        dr = 'out' if g in up and g not in tgt else 'in'
        H = re.findall(r'host (\S+)', h.get('leg') or ''); s_ = H[0] if len(H) > 1 else lbsrc or src; d_ = H[-1] if H else dst; pm = re.search(r'port (\d+)', h.get('leg') or ''); p_ = int(pm.group(1)) if pm else port
        byp = ''      # 이 게이트웨이의 NAT 규칙이 GFW를 건너뛰게 하면(firewall_match BYPASS) 그 규칙 이름
        st = dn.get(g)
        if st and d_ == st['orig']:      # DNAT(연쇄의 이 게이트웨이 단계): firewall_match가 GFW가 보는 목적지를 정한다
            fm = NAT_FM.get(st.get('fm') or 'MATCH_INTERNAL', NAT_FM['MATCH_INTERNAL'])
            if fm is None: byp = st.get('rule') or '?'
            elif fm['DNAT'] == 'translated' and seen_after('gfw', 'nat', dr): d_ = st['new']; p_ = st.get('nport') or p_
        sn = sn_.get(g) if dr == 'out' else None
        if sn and not byp:      # SNAT(밖으로 나가는 방향, 연쇄의 이 게이트웨이 단계): 이 게이트웨이에 닿는 출발지는 앞 게이트웨이 SNAT 뒤 주소. MATCH_EXTERNAL이면 바뀐 출발지, BYPASS면 GFW를 건너뜀
            s_ = sn['orig']; fm = NAT_FM.get(sn.get('fm') or 'MATCH_INTERNAL', NAT_FM['MATCH_INTERNAL'])
            if fm is None: byp = sn.get('rule') or '?'
            elif fm['SNAT'] == 'translated' and seen_after('gfw', 'nat', dr): s_ = sn['new']
        if g == lbgw and seen_after('gfw', 'lb', dr) and m0.get('ip_address'): s_, d_, p_ = lbsrc or s_, m0['ip_address'], int(m0.get('port') or p_ or 0)
        lif = (t.lifs(g, ('uplink',)) or t.lifs(g, ('service',))) if not vpc else []
        row = {'gw': g, 'name': nm, 'role': role, 'dir': dr, 'order': list(gw_stages(dr)), 'src': s_, 'dst': d_, 'port': p_, 'rules': [], 'allow': None, 'id': lif[0]['id'] if lif else '', 'why': ''}
        rows.append(row)
        if c is None: row.update(sev='unk', msg='Not readable', why=cerr); continue
        if h.get('unread') and not vpc:      # Edge를 읽지 못해 SR을 확인하지 못함: 규칙은 NSX Manager에서 읽으므로 판정하되, 그 게이트웨이의 SR을 지나는지는 모른다고 밝힌다
            sr_, _ = t.srs(g); row['edge_unread'] = h['unread']
            L = _gw_rules(c, f, g); en, why = fw_enabled(c, f, g)
            if en is False: row.update(sev='info', msg='Gateway Firewall not used on %s' % nm, why='Gateway firewall is %s' % why); continue
            if not L: row.update(sev='unk', msg='Not readable', why='No gateway policy rule is applied to this gateway, but whether the traffic passes its service router is not known'); continue      # 읽지 못한 이유는 edge_unread에 따로(문장을 잇지 않는다: 화면 번역이 문장 단위다)
            judge(row, L, s_, d_, p_, 'GFW', nm, g, 'gfw rule', 'OUT' if dr == 'out' else 'IN')
            if row.get('sev') == 'bad' and not sr_: fr = row.get('_first') or {}; row.update(sev='warn', msg='May be blocked by %s (GFW on %s): check needed' % (fr.get('display_name') or fr.get('id') or '?', nm), why='If this traffic passes a service router of %s, the rule blocks it. Whether it does could not be confirmed' % nm)
            elif row.get('sev') == 'ok': row.update(sev='unk', msg='Not readable', why='No gateway firewall rule blocks this traffic, but whether the traffic passes the service router of %s could not be confirmed' % nm)
            continue
        if h.get('dr') or (not vpc and '/tier-1s/' in g and not lif):
            row.update(sev='info', msg='Gateway Firewall not used on %s' % nm, why='This traffic is routed by the distributed router on the host and does not pass a service router (SR), where the gateway firewall runs'); continue
        if byp: row.update(sev='info', msg='GFW skipped: NAT rule %s uses Bypass' % byp, why='The NAT rule has firewall_match BYPASS, so the gateway firewall of %s does not inspect this flow' % nm); continue
        en, why = fw_enabled(c, f, g) if not vpc else (None, '')
        L = _gw_rules(c, f, g) if not vpc else _gfw_rules(c, g)
        if h.get('onearm'): row['infer'] = 'After the load balancer, traffic goes back to the pool members through the distributed router of the gateway Tier-1. The service router firewall of the gateway Tier-1 is not passed again (inference)'
        if en is False: row.update(sev='info', msg='Gateway Firewall not used on %s' % nm, why='Gateway firewall is %s' % why); continue
        if not L and (c.get('cutk') or {}).get('gfw') is not None and (vpc or (c.get('gwr') or {}).get(g) is None): row.update(sev='unk', msg='Not readable', why=LIM_WHY % (FW_MAX_POL, FW_MAX_RULES), lim=1); continue      # 전체 목록에서 고른 규칙이 상한에 잘렸다
        if not L and vpc: row.update(sev='ok', msg='No drop rule matched on GFW of %s' % nm, why='No VPC gateway policy rule was read. The north-south firewall of a VPC gateway allows traffic by default (inference)'); continue
        if not L: row.update(sev='info', msg='Gateway Firewall not used on %s' % nm, why='No gateway policy rule is applied to this gateway' + (' (%s)' % why if why else '')); continue
        judge(row, L, s_, d_, p_, 'GFW', nm, '' if vpc else g, 'gfw rule', None if h.get('onearm') or vpc else 'OUT' if dr == 'out' else 'IN')
        if why: row['why'] = (row.get('why') + '. ' if row.get('why') else '') + 'Gateway firewall ' + why
    fw['gfw'] = rows
    # (b) 분산 방화벽: 경로 위 NSX VM마다(출발지 · 목적지 · Pool 멤버)
    eps = []
    if A.get('vm'): eps.append(('Source', A, src, src, dst, port))
    Bf = t.locate(final, nat=False) if final != dst else B0
    if Bf.get('vm'): eps.append(('Destination', Bf, final, src, final, port))
    PMs = po.get('members') or []
    if len(PMs) > 4: fw['dfw_more'] = {'checked': 4, 'total': len(PMs)}; fw['dfw_note2'] = 'DFW was checked on the first 4 of %d pool members only. Check the DFW of the other members on their VM pages' % len(PMs)
    for m in PMs[:4]:
        M = t.locate(m['ip_address'])
        if M.get('vm'): eps.append(('Pool member %s' % M['vm'], M, m['ip_address'], lbsrc or src, m['ip_address'], int(m.get('port') or port or 0)))
    if av:      # Avi: SE vNIC의 DFW(클라이언트 → VIP), 멤버 vNIC의 DFW(SE 데이터 주소 → 멤버, SE가 SNAT한다고 본 추론)
        for ip, X in av['se']: eps.append((X['vm'] if X['vm'].startswith('Avi SE') else 'Avi SE %s' % X['vm'], X, ip, src, final, port))
        if len(av.get('members') or []) > 4: fw['dfw_more'] = {'checked': 4, 'total': len(av['members'])}; fw['dfw_note2'] = 'DFW was checked on the first 4 of %d pool members only. Check the DFW of the other members on their VM pages' % len(av['members'])
        for m in (av.get('members') or [])[:4]:
            M = t.locate(m['ip_address'])
            if M.get('vm'): eps.append(('Pool member %s' % M['vm'], M, m['ip_address'], av['se'][0][0], m['ip_address'], int(m.get('port') or port or 0)))
        if not av.get('members'): fw['avi_note'] = 'Pool members of the Avi virtual service are not known to Lynceus, so their DFW was not checked'
        fw['infer'] = 'Avi: the service engine is assumed to replace the client address with its data address toward the pool members (inference)'
    for who, X, ip, s_, d_, p_ in eps:
        row = {'who': who, 'name': X['vm'] if ip in str(X.get('vm')) else '%s (%s)' % (X.get('vm'), ip), 'src': s_, 'dst': d_, 'port': p_, 'rules': [], 'allow': None, 'id': X.get('vnic') or '', 'why': ''}
        fw['dfw'].append(row)
        if c is None: row.update(sev='unk', msg='Not readable', why=cerr); continue
        if X.get('vnic') and not X.get('filter'): row.update(sev='info', msg='DFW not applied to %s' % row['name'], why='The vNIC has no DFW filter (in the Exclusion List or not on an NSX segment)'); continue
        if X.get('vnic') and not X.get('port') and not who.startswith('Avi SE'): row.update(sev='info', msg='DFW not applied to %s' % row['name'], why='The VM is on a port group that NSX does not manage (standard vSwitch or a distributed port group without NSX), so DFW rules are not enforced on it'); continue
        L = _dfw_rules(c, f, t, ip, vpc_of(ip), budget)
        judge(row, L, s_, d_, p_, 'DFW', 'VM ' + str(X.get('vm')), '', 'dfw rule', 'OUT' if who == 'Source' else 'IN')
        if who != 'Source': kb_flag(c, f, t, row, L, (pre - {final}) if who.startswith('Avi SE') else ((pre | {final}) - {ip}), d_ if who.startswith('Avi SE') else ip, budget)      # SE는 VIP를 목적지로 본다. 출발지 VM은 DNAT 전 주소를 그대로 보므로 KB 413861 대상이 아니다
    if not eps: fw['dfw_note'] = 'No VM on an NSX segment is on this path, so the distributed firewall does not apply'
    # 적중 수: 차단 규칙은 FW_GAP초 간격으로 두 번 읽어 늘었는지 본다(허용 규칙은 한 번)
    if hit:
        hit = hit[:FW_MAX_HIT]; dk = [z for z in hit if str(z[1].get('action')).upper() in ('DROP', 'REJECT')]
        def rd(z):
            try: return _hits(f, z[1]['path'], z[2]) if z[1].get('path') else None
            except Exception: return None
        with CtxPool(6) as ex:
            a = list(ex.map(rd, dk))
            if dk: time.sleep(FW_GAP)
            b = list(ex.map(rd, hit))
        bi = {id(z): v for z, v in zip(hit, b)}
        for z in hit: z[0]['hits'] = bi[id(z)]
        for z, x in zip(dk, a): y = bi[id(z)]; z[0]['delta'] = (y - x) if x is not None and y is not None else None
    for row in fw['gfw'] + fw['dfw']:
        first = row.pop('_first', None)
        if row.get('sev') != 'bad': continue      # 확정 차단만 설명을 바꾼다(조건부 · Edge를 읽지 못한 경우는 위에서 정한 이유를 유지)
        if first is None or str(first.get('action')).upper() not in ('DROP', 'REJECT'): continue
        r = next((z for z in row['rules'] if z['path'] == first.get('path')), None); kind = 'GFW' if 'gw' in row else 'DFW'; where = row['name'] if 'gw' in row else 'VM ' + row['name'].split(' (')[0]
        if r and r.get('delta'): row['why'] = 'This is the first rule that matches in processing order. Its hit count rose by %d in %d seconds, so it is dropping traffic now' % (r['delta'], FW_GAP)
        elif r and r.get('hits') is None: row['why'] = 'This is the first rule that matches in processing order. Its hit count could not be read'
        elif r: row['why'] = 'This is the first rule that matches in processing order, so this traffic is dropped here. Hit count %d: NSX Manager updates rule statistics every few minutes, so the count does not show traffic of the last minutes' % r['hits']
    if c:
        fw['note'] = 'Rules read: %d, %d seconds ago (kept up to %d seconds, Run again reads them anew after that)%s%s' % (len(c['rules']), max(0, int(time.time() - c['t'])), FW_TTL, '. Only the first %d rules were scanned' % FW_MAX_RULES if c['cut'] else '', '. Not read: ' + '; '.join(c['errs'][:3]) if c['errs'] else '')
    return fw


def finish(f, t, hops, chk, pts, A, jobs, bg):
    for j in jobs: j.result()
    bg.shutdown()
    own = {f.idx[i.split('#')[0]].get('edge') or f.idx[i.split('#')[0]].get('host') for i, _ in pts if i.split('#')[0] in f.idx}
    for e in f.tree_['edges'] + f.tree_['hosts']:
        if e.get('error') and e.get('ip') in own: chk.append({'sev': 'unk', 'name': e['name'], 'msg': e['error'], 'id': '', 'view': ''})
    mg = {}
    for i, e in pts:
        if e not in mg.setdefault(i, []): mg[i].append(e)
    pts = [(i, v[0] if len(v) == 1 else ' or '.join('(%s)' % z for z in v)) for i, v in mg.items()]
    def nm(i): x = f.idx[i.split('#')[0]]; s = i.partition('#')[2]; return ('%s / %s / %s' % (x['edge_name'], x['router'], x['name']) if x['kind'] == 'lif' else ({'pre': '%s (before DFW)', 'post': '%s (after DFW)'}.get(s, '%s') % ('%s.%s' % (x['vm'], x['name']))) if x['kind'] == 'vnic' else '%s / %s' % (x.get('host_name'), x['name']))
    o = {'bad': 0, 'warn': 1, 'unk': 2, 'info': 3, 'ok': 4}
    return {'hops': hops, 'checks': sorted(chk, key=lambda c: o[c['sev']]), 'points': [{'id': i, 'expr': e, 'name': nm(i)} for i, e in pts], 'trace': bool(A.get('port'))}


def tep_mtu(f, size, src=None, dst=None):
    size = int(size)
    if not 500 <= size <= 8972: raise ValueError('The size must be 500 to 8972')
    ep, jobs = {}, []
    for h in f.tree_['hosts']:
        if h.get('error') or h.get('nossh') or h.get('lazy') and not src: continue
        if src and h['id'] not in src and h['id'] not in (dst or ()): continue
        if h.get('lazy'): f.load_host(h)
        for l in f.ssh('host', h['ip']).run('esxcfg-vmknic -l').splitlines():
            m = re.match(r'(vmk\d+)\s.*IPv4\s+(\d+\.\d+\.\d+\.\d+)\s.*\s(\d{4})\s+\d+\s+true\s+\S+\s+vxlan', l)
            if m: ep.setdefault(h['name'], []).append((h['ip'], m.group(1), m.group(2), int(m.group(3))))
    edges = {}
    for e in f.tree_['edges']:
        if e.get('error') or dst and e['id'] not in dst: continue
        for t in js(f.cli(e['ip'], 'get tunnel-ports | json')): edges[t.get('local-vtep-ip')] = e['name']
    tg = [(x[2], n) for n, v in ep.items() for x in v] + [(i, n) for i, n in edges.items() if i]
    sn = {h['name'] for h in f.tree_['hosts'] if not src or h['id'] in src}; dn_ = {x['name'] for k in ('hosts', 'edges') for x in f.tree_[k] if not dst or x['id'] in dst}
    for n, v in ep.items():
        if n not in sn: continue
        for ip, vmk, a, mtu in v: jobs += [(n, ip, vmk, a, mtu, d, dn) for d, dn in tg if d != a and dn != n and dn in dn_]
    def one(j):
        n, ip, vmk, a, mtu, d, dn = j; o = f.ssh('host', ip).run('vmkping ++netstack=vxlan -d -s %d -c 3 -i 0.2 -W 1 -I %s %s 2>&1' % (size, vmk, d), timeout=20, ok=None); m = re.search(r'(\d+) packets transmitted, (\d+) packets received', o); r = re.search(r'min/avg/max = \S+?/([\d.]+)', o); good = m and m.group(1) == m.group(2)
        return [n, vmk, a, dn, d, mtu, {'!': 'ok' if good else 'bad', 'v': 'Pass' if good else 'Failed'}, float(r.group(1)) if r else '', '' if good else (re.search(r'(Message too long|.*error.*)', o) or [m.group(0) if m else o.strip()[:80]])[0]]
    if not ep: raise ValueError('ESX root login is required on a source host. Select Run again and log in when asked')
    if not jobs: raise ValueError('No TEP pairs to test for this selection')
    if len(jobs) > 400: raise ValueError('Too many combinations (%d)' % len(jobs))
    with CtxPool(4) as p: rows = list(p.map(one, jobs))
    rows.sort(key=lambda r: r[6]['!'] == 'ok')
    return V.T(['Hosts', 'vmk', 'Source TEP', 'Peer', 'Destination TEP', 'vmk MTU', 'Result', 'Avg RTT (ms)', 'Error'], rows, (5, 7), 'ICMP data %d bytes + headers 28 bytes = %d bytes, DF set. The direction that starts at Edge TEPs is not tested' % (size, size + 28))


TFC = {'PHYS': 'Physical NIC', 'LR': 'Router (Tier-0/Tier-1)', 'LS': 'Segment', 'DFW': 'Distributed Firewall', 'EDGE_FW': 'Gateway Firewall', 'FW_BRIDGE': 'Bridge firewall', 'BRIDGE': 'Bridge', 'EDGE_TUNNEL': 'Edge tunnel', 'EDGE_HOSTSWITCH': 'Edge switch', 'LB': 'Load balancer', 'NAT': 'NAT', 'IPSEC': 'IPsec VPN', 'SPOOFGUARD': 'SpoofGuard', 'SERVICE_INSERTION': 'Service insertion', 'DLB': 'Distributed load balancer', 'VMC': 'VMC', 'ROUTE': 'Route lookup', 'L2VPN': 'L2 VPN', 'ARP': 'ARP', 'IDFW': 'Identity firewall'}


TF_WAIT, TF_STABLE = 45, 3      # 관찰 결과를 기다리는 최대 초, 같은 수가 이어져야 끝났다고 보는 횟수(1.5초 간격)


def tf_wait(f, p):
    """Policy Traceflow는 상태 값(operation_state)을 주지 않는다(4.2.3 실측: GET 결과에 없음).
    관찰 결과는 PUT 뒤 약 10~15초에 한꺼번에 · 또는 장비별로 나뉘어 도착한다: 개수가 TF_STABLE번 이어서 같고 끝(Delivered · Dropped)이 있으면 끝난 것으로 본다.
    NSX가 요청을 실현하지 못하면(예: 출발지 · 목적지 같음) observations가 400과 이유를 준다 → 그 이유를 그대로 알린다"""
    end, last, same, o = time.time() + TF_WAIT, -1, 0, []
    while time.time() < end:
        time.sleep(1.5)
        try: o = f.nsx.get(p + '/observations').get('results', []) or []
        except RuntimeError as e:
            m = re.search(r'realized with error ([^"]+)', str(e))
            if m: raise ValueError('NSX could not run this Traceflow: %s' % m.group(1).strip().rstrip('.'))
            if ' 404 ' in str(e):      # 아직 실현 전이거나, 누군가 지운 것: 설정 개체가 없으면 지워진 것이다
                try: f.nsx.get(p)
                except RuntimeError as e2:
                    if ' 404 ' in str(e2): raise ValueError('The Traceflow object was deleted on NSX Manager while it was running (by a user, or by another Lynceus that uses the same appliance identity). Run it again')
                continue
            raise
        n = len(o); same = same + 1 if n and n == last else 0; last = n
        fin = any(('Delivered' in x.get('resource_type', '') or 'Dropped' in x.get('resource_type', '')) for x in o)
        if same >= TF_STABLE and fin or same >= TF_STABLE * 3: return o, True
    return o, False


def traceflow(f, q):
    src, dst = ipq(q.get('src'), 'Source IP'), ipq(q.get('dst'), 'Destination IP'); same_ip(src, dst); t = f.topo(); A, B = t.locate(src), t.locate(dst); proto = q.get('proto', 'tcp')
    if proto not in ('tcp', 'udp', 'icmp'): raise ValueError('Invalid protocol')
    if q.get('port') and proto != 'icmp' and not str(q.get('port')).isdigit() or q.get('port') and proto != 'icmp' and not 0 < int(q['port']) <= 65535: raise ValueError('Invalid port')
    if not A.get('port'): raise ValueError('The source IP must belong to a VM on an NSX segment' + (' (%s is on a port group that is not an NSX segment)' % A['vm'] if A.get('vm') else ''))
    th = {'tcp': {'tcp_header': {'src_port': 40000, 'dst_port': int(q.get('port') or 80), 'tcp_flags': 2}}, 'udp': {'udp_header': {'src_port': 40000, 'dst_port': int(q.get('port') or 53)}}, 'icmp': {'icmp_echo_request_header': {'id': 1, 'sequence': 1}}}[proto]
    mac = B['mac'] if B.get('mac') and B.get('seg') and B['seg'] == A.get('seg') else A.get('gwmac', '02:50:56:56:44:52'); tid = 'nsx-ts-%s-%s' % (INST or 'x', secrets.token_hex(6)); TF_LIVE.add(tid); TF_REC(tid, f, 1); p = '/policy/api/v1/infra/traceflows/' + tid
    body = {'source_id': A['port'], 'timeout': 10, 'is_transient': True, 'packet': {'resource_type': 'FieldsPacketData', 'transport_type': 'UNICAST', 'routed': True, 'frame_size': 128, 'eth_header': {'src_mac': A['mac'], 'dst_mac': mac}, 'ip_header': {'src_ip': src, 'dst_ip': dst, 'protocol': {'tcp': 6, 'udp': 17, 'icmp': 1}[proto], 'ttl': 64}, 'transport_header': th}}
    try: f.nsx.req('PUT', p, json=body)
    except Exception as e:      # 응답을 받지 못했으면 NSX가 이미 만들었을 수 있다: 남은 것 정리 목록에 둔다
        if not re.search(r'NSX API 4\d\d ', str(e)): TF_LEFT[tid] = f
        else: TF_REC(tid, f, 0)
        TF_LIVE.discard(tid); raise
    try: o, done = tf_wait(f, p)
    finally:
        try: f.nsx.req('DELETE', p); TF_REC(tid, f, 0)
        except Exception as e:
            if ' 404 ' not in str(e): TF_LEFT[tid] = f; raise      # 지우지 못했다(연결 끊김 등): 1분마다 다시 지운다(server.auto_clean)
            TF_REC(tid, f, 0)
        finally: TF_LIVE.discard(tid)
    rows = []; RN = {}
    def rule(i):                                  # 방화벽 룰 번호 → 이름(NSX 검색, 못 찾으면 번호만)
        if i not in RN:
            RN[i] = rule_name(f, i)
        return 'Rule %s%s' % (i, ' "%s"' % RN[i] if RN[i] else '')
    obs = []
    for n, x in enumerate(o, 1):
        k = x.get('resource_type', '').replace('TraceflowObservation', '').replace('Policy', ''); ct = x.get('component_type') or ''
        why_ = ' · '.join(z for z in (x.get('reason') or x.get('arp_fail_reason') or '', rule(x['acl_rule_id']) if x.get('acl_rule_id') else '') if z)      # 방화벽이 버리면 reason(FW_RULE)과 룰 번호 · 이름을 함께
        cl_ = TFC.get(ct, ct.replace('_', ' ').title() if ct else ''); cn_ = x.get('component_name', '')
        rows.append([n, {'!': 'bad' if 'Dropped' in k else 'ok' if 'Delivered' in k else '', 'v': k}, x.get('transport_node_name'), cl_, '' if cn_ in (cl_, 'Edge Firewall', 'Physical') and cl_ in ('Distributed Firewall', 'Gateway Firewall', 'Physical NIC') else cn_, why_])
        rid = x.get('acl_rule_id'); rp = x.get('acl_rule_path') or ''
        obs.append({k_: v_ for k_, v_ in {'n': n, 'ev': k.replace('Logical', ''), 'logical': k.endswith('Logical'), 'node': x.get('transport_node_name') or '', 'ntype': x.get('transport_node_type') or '', 'comp': ct, 'cname': x.get('component_name') or '',
            'path': x.get('component_path') if str(x.get('component_path') or '').startswith('/') else '', 'rule_id': rid, 'rule': (RN.get(rid) or rp.rstrip('/').rsplit('/', 1)[-1]) if rid else '', 'rule_path': rp,
            'action': ('DROP' if 'Dropped' in k else 'ALLOW') if rid and ct in ('DFW', 'EDGE_FW', 'FW_BRIDGE', 'IDFW') else '', 'reason': x.get('reason') or x.get('arp_fail_reason') or '',
            'local': x.get('local_ip_address') or '', 'remote': x.get('remote_ip_address') or '', 'uplink': x.get('uplink_name') or '', 'vlan': x.get('vlan'), 'vni': x.get('vni'),
            'port': x.get('lport_name') or '', 'iface': str(x.get('interface_path') or '').rsplit('/', 1)[-1], 'route': x.get('route_prefix') or '', 'nh': x.get('next_hop') or '',
            'tdst': x.get('translated_dst_ip') or '', 'tsrc': x.get('translated_src_ip') or '', 'nat_rule': str(x.get('nat_rule_path') or '').rsplit('/', 1)[-1]}.items() if v_ not in ('', None, False) or k_ in ('logical',)})
    v = V.T(['Order', 'Result', 'Node', 'Component', 'Name', 'Reason · Rule'], rows, (0,), 'This is a test packet created by NSX, not real traffic')
    v['flow'] = {'obs': obs, 'src': src, 'dst': dst, 'proto': proto, 'port': int(q.get('port') or {'tcp': 80, 'udp': 53}.get(proto, 0)) if proto != 'icmp' else 0, 'src_vm': A.get('vm') or '', 'dst_vm': B.get('vm') or '', 'done': done}
    vip_ = B.get('vs') or (B.get('dnat') and t.vsip.get(str(B['dnat']).split('/')[0])) or []
    if vip_:      # LB 뒤(VIP → 멤버)는 Traceflow가 따라가지 않는다: 동기화한 구성의 Pool 멤버를 함께 보낸다(상태는 경로 진단에서)
        vv = vip_[0]; po = next((x for x in t.pool if x['path'] == vv.get('pool_path')), {})
        v['flow']['lb'] = {'vs': vv.get('display_name', ''), 'vip': vv.get('ip_address', ''), 'ports': vv.get('ports') or [], 'pool': po.get('display_name', ''), 'algo': po.get('algorithm') or '', 'members': [{'ip': m['ip_address'], 'port': int(m.get('port') or 0) or '', 'vm': t.locate(m['ip_address']).get('vm') or ''} for m in (po.get('members') or [])[:16]]}
    d = [r for r in rows if r[1]['!'] == 'bad']; g = [r for r in rows if r[1]['!'] == 'ok']; last = rows[-1] if rows else None
    vip = B.get('vs') or (B.get('dnat') and t.vsip.get(str(B['dnat']).split('/')[0])); lb = bool(vip)
    if d: v['verdict'] = {'sev': 'bad', 'msg': 'Dropped at %s, %s: %s' % (d[0][2], ' '.join(z for z in (d[0][3], d[0][4]) if z), d[0][5])}
    elif not rows: v['verdict'] = {'sev': 'unk', 'msg': 'NSX returned no observation within %d seconds. Check that the source VM is powered on and that the host of the source VM is connected to NSX Manager, then run it again' % TF_WAIT}
    elif lb: v['verdict'] = {'sev': 'warn', 'msg': 'Reached the load balancer of VIP %s%s. Traceflow stops there: the load balancer opens its own connection to a pool member, which this test does not follow. To see the rest, capture packets at the pool member.' % (dst, (' (last step %s, %s)' % (last[2], last[3])) if last else '')}
    elif g and obs and obs[-1].get('comp') == 'LR' and (B.get('gwip') or B.get('lif')): v['verdict'] = {'sev': 'ok', 'msg': 'Delivered to %s, an address of the gateway %s itself (%s)' % (dst, next((x['cname'] for x in reversed(obs) if x.get('comp') == 'LR' and x.get('cname') not in ('Logical Router', '')), '?'), g[-1][2])}
    elif g and obs and obs[-1].get('ntype') == 'EDGE' and obs[-1].get('comp') == 'LR': v['verdict'] = {'sev': 'ok', 'msg': 'Left NSX through uplink %s of %s on %s toward %s. Traceflow does not follow the packet into the physical network' % (obs[-1].get('iface') or obs[-1].get('port') or '?', next((x['cname'] for x in reversed(obs) if x.get('comp') == 'LR' and x.get('path')), 'the gateway'), g[-1][2], B.get('vm') or dst)}
    elif g: v['verdict'] = {'sev': 'ok', 'msg': 'Delivered to %s%s' % (B.get('vm') or dst, (' on %s' % g[-1][2]) if g[-1][2] else '')}
    else: v['verdict'] = {'sev': 'unk', 'msg': 'Neither delivery nor drop was observed%s. The packet may have left NSX (for example to a physical router) where Traceflow cannot follow it.' % ((' (last step %s, %s)' % (last[2], last[3])) if last else '')}
    if rows and not done: v['verdict']['msg'] += '. Observations were still arriving when the wait ended (%d seconds), so later steps may be missing' % TF_WAIT
    return v


def tcp(path):
    """TCP 이상을 흐름별로 센다. 캡처가 중간에 시작 · 종료되면 일부는 실제 이상이 아닐 수 있다."""
    F = {}
    for i, q in enumerate(analyzer.pcap_packets(path)):
        if i > 200000: break
        if q.get('proto') != 'tcp' or 'seq' not in q: continue
        a, b = (q['src'], q['sport']), (q['dst'], q['dport']); k = tuple(sorted((a, b))); s = F.setdefault(k, {'cli': None, 'syn': None, 'sa': None, 'seen': set(), 'ret': 0, 'rst': 0, 'zero': 0, 'n': 0, 'by': 0, 't0': q['t'], 't1': q['t'], 'fin': 0, 'synret': 0, 'rstby': ''})
        fl = q.get('flags', ''); s['n'] += 1; s['by'] += q.get('len', 0); s['t1'] = q['t']
        if 'S' in fl and 'A' not in fl:
            if s['syn'] is not None: s['synret'] += 1
            else: s['syn'] = q['t']; s['cli'] = a
        elif 'S' in fl and s['sa'] is None: s['sa'] = q['t']; s['cli'] = b
        if 'R' in fl: s['rst'] += 1; s['rstby'] = a[0]
        if 'F' in fl: s['fin'] += 1
        if q.get('win') == 0 and 'R' not in fl and 'S' not in fl: s['zero'] += 1
        if q.get('plen', 0) > 0:
            z = (a, q['seq'], q['plen'])
            if z in s['seen']: s['ret'] += 1
            s['seen'].add(z)
    rows = []
    for k, s in F.items():
        c = s['cli'] or k[0]; d = k[1] if k[0] == c else k[0]; p = []
        if s['syn'] is not None and s['sa'] is None and not s['rst']: p.append('No SYN response')
        if s['synret']: p.append('SYN retrans %d' % s['synret'])
        if s['ret']: p.append('Retrans %d' % s['ret'])
        if s['rst']: p.append('RST %d (%s)' % (s['rst'], s['rstby']))
        if s['zero']: p.append('Zero Window %d' % s['zero'])
        rows.append(['%s:%s' % c, '%s:%s' % d, s['n'], s['by'], round(s['t1'] - s['t0'], 3), round((s['sa'] - s['syn']) * 1000, 2) if s['syn'] is not None and s['sa'] is not None else '', {'!': 'bad', 'v': ', '.join(p)} if p else ''])
    rows.sort(key=lambda r: (not r[6], -r[2])); bad = sum(1 for r in rows if r[6])
    return V.T(['Client', 'Server', 'Packets', 'Bytes', 'Duration (s)', 'SYN→SYN/ACK(ms)', 'Issues'], rows[:500], (2, 3, 4, 5), 'Of %d TCP flows, %d show issues. Retransmissions count data captured again with the same sequence, so points such as an uplink where the same packet passes twice can show more than the actual number' % (len(rows), bad))

