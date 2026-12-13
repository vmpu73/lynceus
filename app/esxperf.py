"""ESX 성능 분석(CPU · 메모리 · NUMA · 스토리지 지연)과 스토리지 연결 진단(iSCSI · 경로 · APD/PDL). 모두 읽기 전용.

자료 출처(추가 자격 증명이 필요 없는 것부터):
  1. vCenter PerformanceManager 실시간 값(20초). 앱에 등록된 vCenter 연결을 그대로 쓴다. 처음 1시간(180개), 그 뒤 최근 3개.
  2. vCenter 속성(호스트 config.storageDevice · iSCSI 포트 바인딩 QueryBoundVnics · 클러스터 VMCP · 데이터스토어)과 이벤트(QueryEvents, 정해진 eventTypeId만).
  3. ESX root 로그인이 이미 있을 때만: esxtop 배치(기존 실시간 스트림을 함께 씀, esxtop.py), sched-stats(NUMA), localcli 조회 명령, vobd · vmkernel 로그 grep.
     암호는 입력 · 추측하지 않는다. 없으면 화면이 안내 카드를 보인다.
호출 비용 상한: 호스트마다 vCenter 성능 15초, 스토리지 60초, root 명령 60초 캐시. 여러 화면이 열려도 같은 값을 나눠 쓴다.
"""
import re, threading, time, xml.etree.ElementTree as ET
import hostq
from xml.sax.saxutils import escape

# ── 기준(임계값)과 근거. src: 근거 ID → SRC. inf=True 는 공식 문서에서 숫자를 찾지 못한 값(추론)
SRC = {
    'doc-cpu': ('vSphere 8 Monitoring and Performance, esxtop CPU Panel', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-monitoring-and-performance/performance-monitoring-utilities-resxtop-and-esxtop/using-esxtop-or-resxtop-in-interactive-mode/cpu-panel.html'),
    'doc-cpu7': ('vSphere 7 Monitoring and Performance, Virtual machine CPU (%) chart: usage above 90% and ready above 20% affect performance', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/7-0/vsphere-monitoring-and-performance/monitoring-inventory-objects/overview-performance-charts/virtual-machines/cpu-vm.html'),
    'kb386180': ('Broadcom KB 386180, CPU Ready Time issues in ESXi environments (baseline 5%, warning 10%)', 'https://knowledge.broadcom.com/external/article/386180'),
    'kb2002181': ('Broadcom KB 2002181 (306576), Converting between CPU summation and CPU % ready values', 'https://knowledge.broadcom.com/external/article?legacyId=2002181'),
    'kb308290': ('Broadcom KB 308290, ESXTOP overview for performance troubleshooting', 'https://knowledge.broadcom.com/external/article/308290'),
    'doc-mem': ('vSphere 8 Monitoring and Performance, esxtop Memory Panel', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-monitoring-and-performance/performance-monitoring-utilities-resxtop-and-esxtop/using-esxtop-or-resxtop-in-interactive-mode/memory-panel.html'),
    'vc-ctr': ('vCenter performance counter description (mem.state: high, clear, soft, hard, low)', ''),
    'doc-disk': ('vSphere 8 Monitoring and Performance, Hosts Disk (Number) chart: device latency above 15 ms, kernel latency 0-1 ms (above 4 ms too much), queue latency always 0', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-monitoring-and-performance/monitoring-inventory-objects/overview-performance-charts/hosts/disk-number-host.html'),
    'doc-dev': ('vSphere 8 Monitoring and Performance, esxtop Storage Device Panel', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-monitoring-and-performance/performance-monitoring-utilities-resxtop-and-esxtop/using-esxtop-or-resxtop-in-interactive-mode/storage-device-panel.html'),
    'kb1008205': ('Broadcom KB 1008205 (344099), Using esxtop to identify storage performance issues for ESXi', 'https://knowledge.broadcom.com/external/article?legacyId=1008205'),
    'doc-apd': ('vSphere 8 Storage, Identifying ESXi Storage Connectivity Problems (PDL and APD)', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-storage/managing-esxi-storage-devices/identifying-esxi-storage-connectivity-problems.html'),
    'doc-apdto': ('vSphere 8 Storage, Handling Transient APD Conditions: default APD timeout 140 seconds', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-storage/managing-esxi-storage-devices/identifying-esxi-storage-connectivity-problems/handling-apd-conditions.html'),
    'doc-pdl': ('vSphere 8 Storage, Detecting PDL Conditions: sense data 0x5 0x25 0x0 on all paths', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-storage/managing-esxi-storage-devices/identifying-esxi-storage-connectivity-problems/detecting-permanent-device-loss.html'),
    'kb2004684': ('Broadcom KB 2004684 (318712), Permanent Device Loss (PDL) and All-Paths-Down (APD) on ESXi host', 'https://knowledge.broadcom.com/external/article?legacyId=2004684'),
    'kb2032940': ('Broadcom KB 2032940 (318850), vCenter Server alarm Cannot connect to Storage and All Paths Down', 'https://knowledge.broadcom.com/external/article?legacyId=2032940'),
    'doc-vmcp': ('vSphere 8 Availability, Configure VMCP Responses', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-availability/creating-and-using-vsphere-ha-clusters/configuring-cluster-settings/configuring-responses-to-failures/configure-vmcp-responses.html'),
    'doc-bind': ('vSphere 8 Storage, Multiple Network Adapters in iSCSI or iSER Configuration (one active uplink per VMkernel adapter, same subnet)', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-storage/configuring-iscsi-and-iser-adapters-and-storage-with-esxi/setting-up-network-for-iscsi-and-iser-with-esxi/multiple-network-adapters-in-iscsi-or-iser-configuration.html'),
    'doc-jumbo': ('vSphere 8 Storage, Using Jumbo Frames with iSCSI and iSER (all network components must support jumbo frames)', 'https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/8-0/vsphere-storage/configuring-iscsi-and-iser-adapters-and-storage-with-esxi/using-jumbo-frames-with-iscsi-and-iser.html'),
    'kb2038869': ('Broadcom KB 2038869 (317719), Considerations for using software iSCSI port binding in ESXi', 'https://knowledge.broadcom.com/external/article?legacyId=2038869'),
    'kb409946': ('Broadcom KB 409946, iSCSI storage latency on ESXi hosts is reported very high (KAVG below 2 ms: the delay is not in the VMkernel)', 'https://knowledge.broadcom.com/external/article/409946'),
    'kb344099s': ('Broadcom KB 344099 (1008205): DAVG, KAVG and GAVG should not exceed 10 ms for sustained periods of time', 'https://knowledge.broadcom.com/external/article?legacyId=1008205'),
    'kb391804': ('Broadcom KB 391804, High latency is observed on storage and virtual machines (high DAVG, KAVG and GAVG with a high QUED count)', 'https://knowledge.broadcom.com/external/article/391804'),
    'vc-ev': ('vCenter event catalog (EventManager.description): event IDs and message text', ''),
}
# key: (라벨, 경고, 심각, 단위, 근거 목록, 추론 여부, 설명)
TH = {
    'rdy': ('CPU ready per vCPU', 5, 10, '%', ['kb386180', 'kb2002181', 'doc-cpu7'], False, 'Time a vCPU was ready to run but had no physical CPU.'),
    'cstp': ('Co-stop per vCPU', 3, None, '%', ['doc-cpu'], True, 'Time vCPUs of one VM waited for each other. No official number was found; 3% is a field rule.'),
    'swpwt': ('Waiting for swap-in per vCPU', 1, 5, '%', ['doc-cpu', 'kb308290'], True, 'The VM waits for pages to be read back from swap.'),
    'mlmtd': ('Held back by a CPU limit per vCPU', 1, None, '%', ['doc-cpu', 'kb308290'], False, 'A CPU limit on the VM or its resource pool stopped it.'),
    'swin': ('Swap-in rate', 0.01, None, 'KB/s', ['doc-mem'], True, 'Any swap-in means a VM waits for disk to get its memory back.'),
    'balloon': ('Balloon (reclaimed by the guest driver)', 1, None, 'MB', ['doc-mem'], True, 'The host asked guests to give memory back.'),
    'zip': ('Memory compression rate', 0.01, None, 'KB/s', ['doc-mem'], True, 'The host compresses VM memory to avoid swapping.'),
    'mstate': ('Memory state', 2, 3, '', ['vc-ctr', 'doc-mem'], True, '0 high, 1 clear, 2 soft (balloon), 3 hard (compress, swap), 4 low (swap, block).'),
    'nl': ('Local NUMA memory', 80, 50, '%', ['doc-mem'], True, 'Share of a VM memory on its home node. Lower is worse; 80% and 50% are field rules.'),
    'davg': ('Device latency (DAVG)', 15, 25, 'ms', ['doc-disk', 'kb1008205', 'kb308290'], False, 'Time the array and fabric took per command.'),
    'kavg': ('VMkernel latency (KAVG)', 2, 4, 'ms', ['kb409946', 'doc-disk', 'kb344099s'], False, 'Time spent in the VMkernel per command. Warning above 2 ms (Broadcom KB 409946 treats KAVG below 2 ms as normal), critical above 4 ms (vSphere documentation: above 4 ms is too much).'),
    'qavg': ('Queue latency (QAVG)', 1, None, 'ms', ['doc-disk'], True, 'Time waiting in the VMkernel queue. Official guidance is 0; 1 ms allows for rounding.'),
    'qued': ('Commands queued in the VMkernel (QUED, esxtop)', 1, None, '', ['doc-dev', 'kb391804'], True, 'Commands waiting because the device queue is full. No official number was found: any queued command for 1 minute out of 2 is a field rule.'),
    'gavg': ('Guest latency (GAVG, VM disk)', 20, 50, 'ms', ['doc-dev'], True, 'What the VM sees: device plus VMkernel latency.'),
}


def tinfo():
    """화면용 기준표(근거 이름 · 주소 포함)"""
    return {k: {'label': a, 'w': w, 'b': b, 'unit': u, 'src': [{'id': s, 'name': SRC[s][0], 'url': SRC[s][1]} for s in ss], 'inf': inf, 'about': d, 'op': '>' if k in STRICT else '≥', 'low': k == 'nl'} for k, (a, w, b, u, ss, inf, d) in TH.items()}


def judge(k, v, low=False):
    """기준 k로 값 v를 판정. low: 낮을수록 나쁨(NUMA 로컬 %)"""
    if v is None: return 'unk'
    _, w, b, *_ = TH[k]
    if low: return 'bad' if b is not None and v < b else 'warn' if v < w else 'ok'
    if k in STRICT: return 'bad' if b is not None and v > b else 'warn' if v > w else 'ok'
    return 'bad' if b is not None and v >= b else 'warn' if v >= w else 'ok'


# 공식 문구가 '초과(above)'인 기준: 경계값 자체는 정상(KAVG 1 ms 가 경고로 뜨던 문제)
STRICT = {'davg', 'kavg', 'qavg'}
SEV_ORDER = {'bad': 0, 'warn': 1, 'unk': 2, 'info': 3, 'ok': 4}      # 판정 상태 4가지(ok · warn · bad · unk) + 참고(info)


def unk(area, what, why, todo, obj=''):
    """읽기 · 실행 · 해석에 실패해 판정하지 못한 항목. 화면은 회색 '확인하지 못함'으로 보이고, 요약은 정상(Normal)이라고 말하지 않는다"""
    return {'st': 'unk', 'area': area, 'k': '', 'text': 'Not checked: %s' % what, 'why': why, 'todo': todo, 'obj': obj, 'v': None, 'src': [], 'inf': False}


def worst(F):
    """판정 목록의 요약 상태. 확인하지 못한 항목이 하나라도 있으면 ok 가 아니다"""
    st = {z['st'] for z in F}
    return 'bad' if 'bad' in st else 'warn' if 'warn' in st else 'unk' if 'unk' in st else 'ok'


# ── vCenter 실시간 성능
HOST_C = ['cpu.usage.average', 'cpu.ready.summation', 'cpu.costop.summation', 'cpu.swapwait.summation', 'mem.state.latest', 'mem.swapinRate.average', 'mem.swapoutRate.average', 'mem.swapused.average', 'mem.vmmemctl.average',
          'mem.compressionRate.average', 'mem.decompressionRate.average', 'mem.compressed.average', 'mem.active.average', 'mem.granted.average', 'mem.consumed.average', 'mem.totalCapacity.average', 'mem.llSwapUsed.average']
HOST_I = ['disk.deviceLatency.average', 'disk.kernelLatency.average', 'disk.queueLatency.average', 'disk.totalLatency.average', 'disk.numberReadAveraged.average', 'disk.numberWriteAveraged.average', 'disk.read.average', 'disk.write.average', 'disk.maxQueueDepth.average',
          'storageAdapter.totalReadLatency.average', 'storageAdapter.totalWriteLatency.average', 'storageAdapter.numberReadAveraged.average', 'storageAdapter.numberWriteAveraged.average']
VM_C = ['cpu.usage.average', 'cpu.ready.summation', 'cpu.costop.summation', 'cpu.swapwait.summation', 'cpu.maxlimited.summation', 'mem.vmmemctl.average', 'mem.vmmemctltarget.average', 'mem.swapped.average', 'mem.swapinRate.average', 'mem.swapoutRate.average',
        'mem.compressed.average', 'mem.active.average', 'mem.granted.average', 'mem.consumed.average']
VM_I = ['virtualDisk.totalReadLatency.average', 'virtualDisk.totalWriteLatency.average', 'virtualDisk.numberReadAveraged.average', 'virtualDisk.numberWriteAveraged.average']
VM_MAX = 64       # 한 호스트에서 읽는 VM 수 상한(켜진 VM, vCPU가 많은 순)
FIRST, NEXT = 180, 15     # 처음 1시간, 그 뒤 5분(판정이 늘 최근 5분을 보게)


def qperf(vc, specs, n):
    """specs: [(형식, moid, [카운터 이름], [인스턴스 '*' 카운터 이름])]. 반환 {moid: {'t': [epoch], (이름, 인스턴스): [값]}}"""
    k = vc.counters(); inv = {v: a for a, v in k.items()}; out = {}
    for z in range(0, len(specs), 16):      # 한 번에 VM 16대까지(요청 크기 제한)
        q = ''
        for typ, mo, cs, ins in specs[z:z + 16]:
            m = ''.join('<metricId><counterId>%s</counterId><instance></instance></metricId>' % k[c] for c in cs if c in k) + ''.join('<metricId><counterId>%s</counterId><instance>*</instance></metricId>' % k[c] for c in ins if c in k)
            if m: q += '<querySpec><entity type="%s">%s</entity><maxSample>%d</maxSample>%s<intervalId>20</intervalId><format>csv</format></querySpec>' % (typ, escape(mo), n, m)
        if not q: continue
        for r in vc.call('QueryPerf', vc.sc['perfManager'], q):
            d = out.setdefault(r.findtext('entity'), {}); d['t'] = [iso(s) for s in (r.findtext('sampleInfoCSV') or '').split(',')[1::2]]
            for v in r.findall('value'):
                d[(inv.get(v.findtext('id/counterId'), '?'), v.findtext('id/instance') or '')] = [float(s) for s in (v.findtext('value') or '').split(',') if s != '']
    return out


def iso(s):
    try: return time.mktime(time.strptime(s[:19], '%Y-%m-%dT%H:%M:%S')) - time.timezone
    except Exception: return 0


def _pct(ms, n=1):
    """cpu.*.summation(20초 동안 ms) → % (KB 2002181: summation / (20 s × 1000) × 100), n = vCPU 수로 나눈 vCPU당 값"""
    return round(ms / 200 / max(1, n), 2) if ms is not None and ms >= 0 else None


def _ser(a, fn=lambda v: v):
    return [None if v is None or v < 0 else fn(v) for v in a]


def vc_perf(f, x, since=0):
    """호스트와 그 위 켜진 VM의 실시간 값. since가 있으면 최근 15개(5분)만"""
    vc = f.vcs[x['vc']]; vms = sorted([c for c in x.get('children', []) if c.get('kind') == 'vm' and c.get('mo') and c.get('on') is not False], key=lambda c: -(c.get('vcpu') or 0))
    cut = max(0, len(vms) - VM_MAX); vms = vms[:VM_MAX]
    n = NEXT if since else FIRST
    raw = qperf(vc, [('HostSystem', x['mo'], HOST_C, HOST_I)] + [('VirtualMachine', v['mo'], VM_C, VM_I) for v in vms], n)
    h = raw.get(x['mo']) or {}; g = lambda d, c, i='': d.get((c, i)) or []
    cores = x.get('cores') or 1
    H = {'cpu': _ser(g(h, 'cpu.usage.average'), lambda v: round(v / 100, 2)), 'rdy': [_pct(v, cores) for v in g(h, 'cpu.ready.summation')], 'cstp': [_pct(v, cores) for v in g(h, 'cpu.costop.summation')],
         'mstate': _ser(g(h, 'mem.state.latest'), int), 'swin': _ser(g(h, 'mem.swapinRate.average')), 'swout': _ser(g(h, 'mem.swapoutRate.average')), 'swused': _ser(g(h, 'mem.swapused.average'), lambda v: round(v / 1024, 1)),
         'balloon': _ser(g(h, 'mem.vmmemctl.average'), lambda v: round(v / 1024, 1)), 'zip': _ser(g(h, 'mem.compressionRate.average')), 'unzip': _ser(g(h, 'mem.decompressionRate.average')), 'zipped': _ser(g(h, 'mem.compressed.average'), lambda v: round(v / 1024, 1)),
         'active': _ser(g(h, 'mem.active.average'), lambda v: round(v / 1048576, 2)), 'granted': _ser(g(h, 'mem.granted.average'), lambda v: round(v / 1048576, 2)), 'consumed': _ser(g(h, 'mem.consumed.average'), lambda v: round(v / 1048576, 2)),
         'cap': _ser(g(h, 'mem.totalCapacity.average'), lambda v: round(v / 1024, 2)), 'llswap': _ser(g(h, 'mem.llSwapUsed.average'), lambda v: round(v / 1024, 1))}
    dev, hba = {}, {}
    for ck, a in h.items():
        if not isinstance(ck, tuple) or not ck[1]: continue
        c, i = ck
        if c.startswith('disk.'):
            k = {'disk.deviceLatency.average': 'davg', 'disk.kernelLatency.average': 'kavg', 'disk.queueLatency.average': 'qavg', 'disk.totalLatency.average': 'gavg', 'disk.numberReadAveraged.average': 'rio', 'disk.numberWriteAveraged.average': 'wio', 'disk.read.average': 'rkb', 'disk.write.average': 'wkb', 'disk.maxQueueDepth.average': 'dqlen'}.get(c)
            if k: dev.setdefault(i, {})[k] = _ser(a)
        elif c.startswith('storageAdapter.'):
            k = {'storageAdapter.totalReadLatency.average': 'rlat', 'storageAdapter.totalWriteLatency.average': 'wlat', 'storageAdapter.numberReadAveraged.average': 'rio', 'storageAdapter.numberWriteAveraged.average': 'wio'}.get(c)
            if k: hba.setdefault(i, {})[k] = _ser(a)
    V = {}
    for v in vms:
        d = raw.get(v['mo']) or {}; nc = v.get('vcpu') or 1
        if not d.get('t'): continue
        disks = {}
        for ck, a in d.items():
            if not isinstance(ck, tuple) or not ck[1] or not ck[0].startswith('virtualDisk.'): continue
            c, i = ck
            disks.setdefault(i, {})[{'virtualDisk.totalReadLatency.average': 'rlat', 'virtualDisk.totalWriteLatency.average': 'wlat', 'virtualDisk.numberReadAveraged.average': 'rio', 'virtualDisk.numberWriteAveraged.average': 'wio'}[c]] = _ser(a)
        V[v['name']] = {'id': v['id'], 'vcpu': nc, 'ram': v.get('ram'), 't': d['t'], 'rdy': [_pct(z, nc) for z in g(d, 'cpu.ready.summation')], 'cstp': [_pct(z, nc) for z in g(d, 'cpu.costop.summation')],
                        'swpwt': [_pct(z, nc) for z in g(d, 'cpu.swapwait.summation')], 'mlmtd': [_pct(z, nc) for z in g(d, 'cpu.maxlimited.summation')], 'cpu': _ser(g(d, 'cpu.usage.average'), lambda z: round(z / 100, 2)),
                        'balloon': _ser(g(d, 'mem.vmmemctl.average'), lambda z: round(z / 1024, 1)), 'btarget': _ser(g(d, 'mem.vmmemctltarget.average'), lambda z: round(z / 1024, 1)), 'swapped': _ser(g(d, 'mem.swapped.average'), lambda z: round(z / 1024, 1)),
                        'swin': _ser(g(d, 'mem.swapinRate.average')), 'swout': _ser(g(d, 'mem.swapoutRate.average')), 'zipped': _ser(g(d, 'mem.compressed.average'), lambda z: round(z / 1024, 1)),
                        'active': _ser(g(d, 'mem.active.average'), lambda z: round(z / 1024, 1)), 'granted': _ser(g(d, 'mem.granted.average'), lambda z: round(z / 1024, 1)), 'consumed': _ser(g(d, 'mem.consumed.average'), lambda z: round(z / 1024, 1)), 'disks': disks}
    conf = sum((c.get('ram') or 0) for c in x.get('children', []) if c.get('kind') == 'vm' and c.get('on') is not False)
    t = h.get('t') or []
    return {'src': 'vc', 'iv': 20, 't': t, 'host': H, 'vms': V, 'dev': dev, 'hba': hba, 'cut': cut, 'nvm': len(vms), 'conf_mb': conf, 'ram_gb': (x.get('ram') or 0) or None}


def last(a):
    for v in reversed(a or []):
        if v is not None: return v
    return None


def peak(a):
    z = [v for v in a or [] if v is not None]; return max(z) if z else None


# 지속 조건(QA COV-06): 표본 하나 · 5분 최고값만으로 위험이라고 하지 않는다. 20초 표본 15개(5분) 중
#   심각: 6개 이상(2분)이 심각 기준 이상 · 경고: 3개 이상(1분)이 경고 기준 이상 · 그 밖에 기준을 넘은 표본이 있으면 참고(순간).
# NSX 알람의 지속 조건(DPDK 2분, 제어 채널 15분 중 3분, 관리 채널 15분 중 5분)과 같은 방식이다. 숫자(1분 · 2분)는 공식 근거가 없는 운영 규칙(추론)
SUS_BAD, SUS_WARN = 6, 3


def sustain(k, a, low=False, nbad=SUS_BAD, nwarn=SUS_WARN):
    """표본 목록 a 를 기준 k 로 → (상태, 대표값, 기준을 넘은 표본 수, 표본 수). 상태 ok · warn · bad · info(순간) · unk(표본 없음)"""
    z = [v for v in a or [] if v is not None]
    if not z: return 'unk', None, 0, 0
    J = [judge(k, v, low) for v in z]; nb = J.count('bad'); nw = nb + J.count('warn')
    pk = (min if low else max)(z)
    if nb >= nbad: return 'bad', pk, nb, len(z)
    if nw >= nwarn: return 'warn', pk, nw, len(z)
    if nw: return 'info', pk, nw, len(z)
    return 'ok', pk, 0, len(z)


def verdict(p, numa=None, top=None):
    """성능 판정: 판정 한 줄 목록. 각 항목 {st, area, k, text, obj, v}. 지난 5분(최근 15개) 최고값으로 판단한다"""
    F, W = [], 15
    def add(st, area, k, text, obj='', v=None):
        if st in ('warn', 'bad'): F.append({'st': st, 'area': area, 'k': k, 'text': text, 'obj': obj, 'v': v})
    tail = lambda a: (a or [])[-W:]
    def sus(k, a, text, area, obj='', low=False):
        st, pk, n, t = sustain(k, tail(a), low)
        if st in ('warn', 'bad'): add(st, area, k, '%s (%d of %d samples, 20 s each)' % (text % pk, n, t), obj, pk)
        elif st == 'info': F.append({'st': 'info', 'area': area, 'k': k, 'text': '%s once (%d of %d samples): momentary, not sustained' % (text % pk, n, t), 'obj': obj, 'v': pk})
    for n, v in (p.get('vms') or {}).items():
        for k, area in (('rdy', 'cpu'), ('cstp', 'cpu'), ('swpwt', 'cpu'), ('mlmtd', 'cpu')):
            sus(k, v.get(k), '%s: %s reached %%.1f%%%% (warning at %s%%%%)' % (n, TH[k][0], TH[k][1]), 'cpu', n)
        st, m, cnt, t = sustain('balloon', tail(v.get('balloon')))
        if st in ('warn', 'bad'): add('warn', 'mem', 'balloon', '%s: %.0f MB reclaimed by the balloon driver' % (n, m), n, m)
        st, m, cnt, t = sustain('swin', tail(v.get('swin')))
        if st in ('warn', 'bad'): add('bad' if sustain('swpwt', tail(v.get('swpwt')))[0] == 'bad' else 'warn', 'mem', 'swin', '%s: swap-in %.0f KB/s (swapped %.0f MB)' % (n, m, last(v.get('swapped')) or 0), n, m)
        for dk, d in (v.get('disks') or {}).items():
            lat = [max(a or 0, b or 0) if a is not None or b is not None else None for a, b in zip(tail(d.get('rlat')), tail(d.get('wlat')))]
            sus('gavg', lat, '%s %s: virtual disk latency %%.0f ms' % (n, dk), 'disk', n)
    h = p.get('host') or {}
    st, pk, n, t = sustain('mstate', tail(h.get('mstate')))      # QA COV-06: 표본 한 번이 아니라 지속 여부로
    if st in ('warn', 'bad', 'info'):
        txt = 'Host memory state reached %s' % ['high', 'clear', 'soft', 'hard', 'low'][min(4, int(pk))]
        if st == 'info': F.append({'st': 'info', 'area': 'mem', 'k': 'mstate', 'text': '%s once (%d of %d samples): momentary, not sustained' % (txt, n, t), 'obj': '', 'v': pk})
        else: add(st, 'mem', 'mstate', '%s (%d of %d samples, 20 s each)' % (txt, n, t), '', pk)
    for k in ('swin', 'zip'):
        st, m, cnt, t = sustain(k, tail(h.get(k)))
        if st in ('warn', 'bad'): add('warn', 'mem', k, 'Host %s %.0f KB/s' % (TH[k][0].lower(), m), '', m)
    for dn, d in (p.get('dev') or {}).items():
        for k in ('davg', 'kavg', 'qavg'):
            sus(k, d.get(k), '%s: %s %%.1f ms (warning above %s ms)' % (dn, TH[k][0], TH[k][1]), 'disk', dn)
    # QUED(esxtop 5초 기록이 있을 때만): 최근 2분(24개) 중 1분(12개) 이상 대기 명령이 있으면 경고(추론)
    if top:
        q = {}
        for _, d in top[-24:]:
            for dn, z in (d.get('dev') or {}).items(): q.setdefault(dn, []).append(z.get('qued'))
        for dn, a in q.items():
            st, pk, cnt, t = sustain('qued', a, nwarn=12, nbad=10 ** 9)
            if st == 'warn': add('warn', 'disk', 'qued', '%s: %d commands queued in the VMkernel (%d of %d samples, 5 s each)' % (dn, pk, cnt, t), dn, pk)
    for v in (numa or {}).get('vms', []):
        if v.get('local') is not None and v.get('mem_mb', 0) >= 256 and judge('nl', v['local'], True) != 'ok': add(judge('nl', v['local'], True), 'numa', 'nl', '%s: %.0f%% of memory is local to its NUMA home node' % (v['name'], v['local']), v['name'], v['local'])
    F.sort(key=lambda z: (SEV_ORDER.get(z['st'], 5), z['area'], -(z['v'] or 0)))
    return F


# ── root(esxtop · sched-stats · localcli) 사용 가능 여부
def root_ok(f, x):
    """이 호스트에 ESX root 로그인이 이미 있는가(앱에 저장 · 화면 로그인 · 장비별 목록). 접속은 하지 않는다"""
    if x.get('error') or not x.get('ip') or x.get('down'): return False
    if x.get('nonsx') and not hasattr(f, 'host_mark'): return f.own_cred(x['ip'])      # 1.0.0.1 규칙: NSX 미준비 호스트는 자기 로그인만
    return f.can('host', x['ip'])


# esxtop 값 기록(호스트마다 5초 간격 1시간): 화면을 다시 열면 이어서 보인다
RING, RLOCK, RMAX = {}, threading.Lock(), 720


def compact(d):
    """esxtop.shape() 결과 → 차트용 작은 점(호스트 값 + VM · 장치별 핵심 값)"""
    m = d.get('mem', {}); vm = {}
    for v in d.get('vm', []):
        k1 = v.get('vcpu') or 0      # Vcpu 행이 없으면(esxtop 설정에 따라) vCPU당 값을 알 수 없다: 0%(정상)가 아니라 None('읽지 못함')
        per = lambda key: round(v.get(key, 0) / k1, 2) if k1 else None
        vm[v['name']] = {'rdy': v.get('rdy1'), 'rdymax': v.get('rdymax'), 'cstp': per('cstp'), 'swpwt': per('swpwt'), 'mlmtd': per('mlmtd'), 'balloon': v.get('balloon'), 'btarget': v.get('btarget'),
                         'swapped': v.get('swap'), 'swin': round((v.get('swr') or 0) * 1024, 1), 'swout': round((v.get('sww') or 0) * 1024, 1), 'zipped': v.get('zip'), 'nhn': v.get('nhn'), 'nlocal': v.get('nlocal'), 'nrem': v.get('nrem'), 'nl': v.get('nl'), 'vcpu': v.get('vcpu')}
    dev = {z['name']: {k: z.get(k) for k in ('davg', 'kavg', 'gavg', 'qavg', 'cmds', 'rmb', 'wmb', 'actv', 'qued', 'dqlen')} for z in d.get('device', [])}
    vd = {z['name']: {'rlat': z.get('latr'), 'wlat': z.get('latw'), 'rio': z.get('rd'), 'wio': z.get('wr')} for z in d.get('vdisk', [])}
    return {'cpu': d.get('cpu', {}).get('avg'), 'load1': d.get('cpu', {}).get('load1'), 'mstate': m.get('state'), 'swused': m.get('swap'), 'balloon': m.get('balloon'), 'zipped': m.get('zip'), 'over': m.get('over'),
            'swin': m.get('swr'), 'swout': m.get('sww'), 'free': m.get('free'), 'total': m.get('total'), 'numa': d.get('numa_mem') or {}, 'numau': d.get('numa') or {}, 'vm': vm, 'dev': dev, 'vdisk': vd}


def keep(hid, t, d):
    """server.topper가 esxtop 값마다 부른다. 5초에 한 점만 남긴다(2초 스트림을 줄여 저장)"""
    try:
        with RLOCK:
            r = RING.setdefault(hid, [])
            if r and t - r[-1][0] < 4.5: return
            r.append((t, compact(d)))
            if len(r) > RMAX: del r[:len(r) - RMAX]
            if len(RING) > 16:      # 호스트 16대까지 기억(가장 오래 쓰지 않은 것부터 버림)
                old = min(RING, key=lambda k: RING[k][-1][0] if RING[k] else 0); RING.pop(old, None)
    except Exception: pass


def ring(hid, since=0):
    with RLOCK: return [p for p in RING.get(hid, []) if p[0] > since]


# ── NUMA(sched-stats, root). 60초에 한 번까지
NUMA_CMD = 'echo @nl; vsish -e ls /memory/nodeList; echo @pn; sched-stats -t numa-pnode; echo @cl; sched-stats -t numa-clients; echo @mg; sched-stats -t numa-migration; echo @cn; sched-stats -t numa-cnode; echo @vm; localcli vm process list; echo @cpu; vsish -e cat /hardware/cpu/cpuInfo'
NCACHE, NC_S = {}, 60


def numa_view(p, prev=None, dt=0):
    """numa.host_parse 결과 → 노드별 · VM별 값. prev: 앞 조회 {vm: 이동 누적}, dt: 지난 초"""
    nodes = [{'id': z['id'], 'free_gb': round(z['free'] / 1048576, 2), 'total_gb': round(z['total'] / 1048576, 2), 'load': z['load'], 'vcpu': z['vcpu']} for z in p.get('nodes', [])]
    vms = []
    for v in p.get('vms', []):
        t = v['loc'] + v['rem']; homes = sorted(set(v['home'])); mig = v['mig']
        rate = round((mig - prev[v['name']]) * 60 / dt, 2) if prev and v['name'] in prev and dt >= 20 else None
        vms.append({'name': v['name'], 'home': homes, 'clients': len(v['home']), 'local': round(100 * v['loc'] / t, 1) if t else None, 'mem_mb': round(t / 1024), 'rem_mb': round(v['rem'] / 1024), 'mig': mig, 'mig_min': rate,
                    'span': len(homes) > 1 or len([1 for z in v['nodes'].values() if z >= 20]) > 1})
    vms.sort(key=lambda z: (z['local'] if z['local'] is not None else 101))
    return {'n': p.get('n'), 'nodes': nodes, 'vms': vms, 'cores': p.get('co'), 'single': p.get('n') == 1 and not nodes and not p.get('unread'), 'unread': dict(p.get('unread') or {})}      # 실측(중첩 ESX 8.0.3, 노드 1개): sched-stats numa-* 가 머리글만 낸다


NUMA_PART = {'cl': 'VM NUMA placement and local memory (sched-stats numa-clients)', 'vm': 'VM names for NUMA placement (localcli vm process list)', 'mg': 'NUMA moves per VM (sched-stats numa-migration)',
             'cn': 'CPU time per NUMA node per VM (sched-stats numa-cnode)', 'pn': 'NUMA node load and free memory (sched-stats numa-pnode)', 'cpu': 'Cores per NUMA node (cpuInfo)', 'nl': 'NUMA node list'}


def numa_read(f, x):
    import numa as N
    now = time.time(); c = NCACHE.get(x['id'])
    if c and now - c[0] < NC_S: return c[1]
    with hostq.slot(x['ip'], 'numa', 'A NUMA read'): p = N.host_parse(__import__('devices').run_legacy(f.ssh('host', x['ip']), NUMA_CMD, timeout=40))      # 구역마다 종료 코드(QA RK-OPS-03 · FO-07)
    if N.unread(p): raise RuntimeError(N.unread(p))      # 노드 수 0 = 읽지 못함(한 노드로 단정하지 않는다)
    prev = c[2] if c else None; dt = now - c[0] if c else 0
    out = dict(numa_view(p, prev, dt), t=now); NCACHE[x['id']] = (now, out, {v['name']: v['mig'] for v in p.get('vms', [])})
    return out


# ── 스토리지 진단
EV_IDS = ['esx.problem.storage.apd.start', 'esx.problem.storage.apd.timeout', 'esx.clear.storage.apd.exit', 'esx.problem.scsi.device.state.permanentloss', 'esx.problem.scsi.device.state.permanentloss.noopens',
          'esx.problem.scsi.device.state.permanentloss.pluggedback', 'esx.problem.scsi.device.state.permanentloss.withreservationheld', 'esx.clear.scsi.device.state.permanentloss.deviceonline',
          'esx.problem.psastor.device.state.permanentloss', 'esx.problem.psastor.device.state.permanentloss.noopens', 'esx.clear.psastor.device.state.permanentloss.deviceonline',
          'esx.problem.storage.connectivity.lost', 'esx.clear.storage.connectivity.restored', 'esx.problem.storage.redundancy.degraded', 'esx.problem.storage.redundancy.lost', 'esx.clear.storage.redundancy.restored',
          'esx.problem.storage.connectivity.pathstatechanges', 'esx.problem.storage.connectivity.devicepor', 'esx.problem.storage.connectivity.pathpor',
          'esx.problem.vmfs.heartbeat.timedout', 'esx.problem.vmfs.heartbeat.recovered', 'esx.problem.vmfs.heartbeat.unrecoverable',
          'esx.problem.scsi.device.io.latency.high', 'esx.clear.scsi.device.io.latency.improved',
          'esx.problem.storage.iscsi.target.connect.error', 'esx.problem.storage.iscsi.target.login.error', 'esx.problem.storage.iscsi.discovery.connect.error', 'esx.problem.storage.iscsi.discovery.login.error',
          'esx.problem.storage.iscsi.target.permanently.lost', 'esx.problem.storage.iscsi.target.permanently.removed',
          'com.vmware.vc.HA.VmcpStorageFailureDetectedForVm', 'com.vmware.vc.HA.VmcpStorageFailureCleared', 'com.vmware.vc.HA.VmcpTerminatingVm', 'com.vmware.vc.HA.VmcpTerminateVmAborted', 'com.vmware.vc.HA.VmcpNotTerminateVmWithInaccessibleDatastore']
# 사건 종류: 시간표의 한 줄 분류(kind)와 심각도
def ev_kind(i):
    i = i.replace('vob.', 'esx.')
    if 'apd.start' in i: return 'apd', 'bad'
    if 'apd.timeout' in i: return 'apdto', 'bad'
    if 'apd.exit' in i: return 'apdx', 'ok'
    if 'permanentloss.deviceonline' in i: return 'pdlx', 'ok'
    if 'permanentloss.pluggedback' in i: return 'pdlback', 'warn'      # 'plugged back in after being marked permanently inaccessible. No data consistency guarantees.'
    if 'permanentloss.noopens' in i: return 'pdln', 'warn'
    if 'permanentloss' in i: return 'pdl', 'bad'
    if 'redundancy.restored' in i or 'connectivity.restored' in i: return 'pathok', 'ok'
    if 'redundancy' in i: return 'redund', 'warn'
    if 'connectivity.lost' in i: return 'conn', 'bad'
    if 'heartbeat.recovered' in i: return 'hbok', 'ok'
    if 'heartbeat' in i: return 'hb', 'bad' if 'unrecoverable' in i else 'warn'
    if 'latency.improved' in i: return 'latok', 'ok'
    if 'latency' in i: return 'lat', 'warn'
    if 'iscsi' in i: return 'iscsi', 'bad'
    if 'Vmcp' in i: return 'vmcp', 'ok' if 'Cleared' in i else 'warn'
    if 'pathstatechanges' in i or 'por' in i: return 'flap', 'warn'
    return 'other', 'warn'


DEVRE = re.compile(r'\b((?:naa|eui|t10|mpx)\.[0-9A-Za-z:._-]+)')


def vc_events(vc, mo, days=7):
    """이 호스트의 스토리지 사건(정해진 eventTypeId만). QueryEvents 한 번(최대 1,000건)"""
    z = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
    flt = '<filter><entity><entity type="HostSystem">%s</entity><recursion>self</recursion></entity><time><beginTime>%s</beginTime></time>%s<maxCount>1000</maxCount></filter>' % (escape(mo), z(time.time() - days * 86400), ''.join('<eventTypeId>%s</eventTypeId>' % e for e in EV_IDS))
    r = vc.call('QueryEvents', ('EventManager', 'EventManager'), flt)
    return [ev_row(e) for e in r]


def ev_row(e):
    i = e.findtext('eventTypeId') or ''; m = e.findtext('fullFormattedMessage') or ''; k, st = ev_kind(i); dv = DEVRE.search(m)
    vo = VOLRE.search(m)
    return {'t': iso(e.findtext('createdTime') or ''), 'id': i, 'msg': m, 'kind': k, 'st': st, 'dev': dv.group(1) if dv else '', 'ds': vo.group(2) if vo else (e.findtext('ds/name') or ''), 'vm': e.findtext('vm/name') or '', 'src': 'vCenter'}


X = '{http://www.w3.org/2001/XMLSchema-instance}type'


def storage_model(sd, bound, ds, vmds, vms_by_ds, ccfg, now=None):
    """vCenter에서 읽은 것 → 진단 모델. 순수 함수(시험이 XML 그대로 넣는다).
    sd: config.storageDevice 요소, bound: {vmhba: QueryBoundVnics 결과 요소 목록}, ds: [{name, type, disks, ok, mo}], vmds: 무시, vms_by_ds: {ds 이름: [VM 이름]}, ccfg: 클러스터 configurationEx 요소 또는 None"""
    lun = {}
    for s in sd.findall('scsiLun'):
        lun[s.findtext('key')] = {'name': s.findtext('canonicalName'), 'disp': s.findtext('displayName') or '', 'ops': [o.text for o in s.findall('operationalState')], 'qd': s.findtext('queueDepth'), 'vendor': (s.findtext('vendor') or '').strip(), 'model': (s.findtext('model') or '').strip(), 'local': s.findtext('localDisk') == 'true', 'cdrom': (s.findtext('lunType') or s.findtext('deviceType') or '').lower() == 'cdrom', 'ssd': s.findtext('ssd') == 'true'}
    hbas = {}
    for h in sd.findall('hostBusAdapter'):
        hbas[h.findtext('key')] = {'dev': h.findtext('device'), 'type': (h.get(X) or '').replace('Host', '').replace('Hba', ''), 'model': h.findtext('model') or '', 'status': h.findtext('status') or '', 'iqn': h.findtext('iScsiName') or '', 'sw': h.findtext('isSoftwareBased') == 'true',
                                   'send': ['%s:%s' % (t.findtext('address'), t.findtext('port') or '3260') for t in h.findall('configuredSendTarget')], 'static': list(dict.fromkeys('%s:%s' % (t.findtext('address'), t.findtext('port') or '3260') for t in h.findall('configuredStaticTarget')))}
    devs, paths = [], []
    mp = sd.find('multipathInfo')
    for l in mp.findall('lun') if mp is not None else []:
        L = lun.get(l.findtext('lun')) or {}; pol = l.find('policy'); P = []
        for p in l.findall('path'):
            tr = p.find('transport'); a = hbas.get(p.findtext('adapter'), {})
            tt = (tr.get(X) or '') if tr is not None else ''
            P.append({'name': p.findtext('name'), 'state': p.findtext('pathState') or p.findtext('state') or 'unknown', 'work': p.findtext('isWorkingPath') == 'true', 'hba': a.get('dev') or (p.findtext('adapter') or '').split('-')[-1],
                      'proto': 'iSCSI' if 'InternetScsi' in tt else 'FC' if 'FibreChannel' in tt else 'NVMe' if 'Nvme' in tt else 'SAS' if 'SerialAttached' in tt else 'local' if ('Block' in tt or 'Pcie' in tt or 'Parallel' in tt) else tt.replace('Host', '').replace('TargetTransport', ''),
                      'iqn': tr.findtext('iScsiName') if tr is not None else '', 'portal': tr.findtext('address') if tr is not None else ''})
        name = L.get('name') or l.findtext('id')
        st = path_state(P, L)
        devs.append({'name': name, 'disp': L.get('disp', ''), 'ops': L.get('ops', []), 'qd': L.get('qd'), 'psp': pol.findtext('policy') if pol is not None else '', 'prefer': pol.findtext('prefer') if pol is not None else '', 'local': bool(L.get('local') or P and all(p['proto'] == 'local' for p in P)), 'one_ok': bool(L.get('local') or P and all(p['proto'] in ('local', 'SAS') for p in P)), 'cdrom': bool(L.get('cdrom')),
                     'npath': len(P), 'nact': sum(1 for p in P if p['state'] == 'active'), 'ndead': sum(1 for p in P if p['state'] == 'dead'), 'st': st[0], 'why': st[1], 'ds': [], 'vms': []})
        for p in P: p['dev'] = name; paths.append(p)
    by = {d['name']: d for d in devs}
    for d in ds:
        for n in d.get('disks', []):
            if n in by: by[n]['ds'].append(d['name']); by[n]['vms'] += vms_by_ds.get(d['name'], [])
    vmk = []
    for h, L in bound.items():
        for e in L:
            sp = e.find('vnic/spec'); ip = sp.findtext('ip/ipAddress') if sp is not None else ''
            vmk.append({'hba': h, 'vmk': e.findtext('vnicDevice'), 'ip': ip, 'mask': sp.findtext('ip/subnetMask') if sp is not None else '', 'mtu': int(sp.findtext('mtu') or 1500) if sp is not None else None, 'pnic': e.findtext('pnicDevice') or '', 'pg': e.findtext('portgroupName') or '', 'sw': e.findtext('switchName') or '',
                        'path': e.findtext('pathStatus') or '', 'comp': e.findtext('complianceStatus/status') or '', 'compw': ' '.join(x.findtext('description') or '' for x in e.findall('complianceStatus/reason')), 'up': e.find('pnic/linkSpeed') is not None, 'speed': int(e.findtext('pnic/linkSpeed/speedMb') or 0)})
    portals = sorted({p['portal'] for p in paths if p['portal']})
    vmcp = None
    if ccfg is not None:
        das = ccfg.find('dasConfig'); s = das.find('defaultVmSettings/vmComponentProtectionSettings') if das is not None else None
        vmcp = {'ha': das.findtext('enabled') == 'true' if das is not None else False, 'on': (das.findtext('vmComponentProtecting') if das is not None else '') == 'enabled', 'hostmon': (das.findtext('hostMonitoring') if das is not None else '') == 'enabled',
                'apd': s.findtext('vmStorageProtectionForAPD') if s is not None else '', 'pdl': s.findtext('vmStorageProtectionForPDL') if s is not None else '', 'delay': int(s.findtext('vmTerminateDelayForAPDSec') or 180) if s is not None and s.findtext('vmTerminateDelayForAPDSec') else None,
                'cleared': s.findtext('vmReactionOnAPDCleared') if s is not None else '', 'apdto': s.findtext('enableAPDTimeoutForHosts') == 'true' if s is not None else None}
    iscsi = [dict(h, key=k) for k, h in hbas.items() if 'InternetScsi' in h['type'] or h['iqn']]
    return {'dev': devs, 'path': paths, 'hba': sorted(({'dev': h['dev'], 'type': h['type'], 'model': h['model'], 'status': h['status'], 'iqn': h['iqn']} for h in hbas.values()), key=lambda z: z['dev'] or ''), 'iscsi': iscsi, 'vmk': vmk, 'portals': portals, 'ds': ds, 'vmcp': vmcp}


def path_state(P, L):
    """장치 하나의 경로 판정 → (상태, 이유). 모든 경로가 dead면 APD(공식 정의: 사용할 수 있는 경로가 없음)"""
    ops = [o for o in (L.get('ops') or []) if o != 'ok']
    if not P: return 'unk', 'No path information'
    dead = sum(1 for p in P if p['state'] == 'dead'); act = sum(1 for p in P if p['state'] == 'active')
    if dead == len(P): return 'bad', 'All %d paths are dead: All Paths Down' % len(P)
    if 'lostCommunication' in ops or 'timeout' in ops: return 'bad', 'Device state %s' % ', '.join(ops)
    if 'off' in ops: return 'off', 'Device turned off'
    if dead: return 'warn', '%d of %d paths are dead' % (dead, len(P))
    if act == 0 and not any(p['state'] == 'standby' for p in P): return 'warn', 'No active path'
    if ops: return 'warn', 'Device state %s' % ', '.join(ops)
    return 'ok', ''


def dwhy(d):
    """장치 판정 문장(문장 틀마다 하나: 화면 번역이 문장 전체에 맞게)"""
    w, n = d.get('why') or '', d['name']
    if d['ndead'] and d['ndead'] < d['npath']: return '%s: %d of %d paths are dead' % (n, d['ndead'], d['npath'])
    if w.startswith('Device state '): return '%s: device state %s' % (n, w[13:])
    if w == 'Device turned off': return '%s: device turned off' % n
    if w == 'No active path': return '%s: no active path' % n
    if w == 'No path information': return '%s: no path information' % n
    return '%s: %s' % (n, w)


def ip4(s):
    try: a = [int(z) for z in s.split('.')]; return (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3] if len(a) == 4 else None
    except Exception: return None


def checks(m, events, root=None):
    """스토리지 판정 목록과 APD/PDL 결론. events: 시간순 사건(vCenter + 로그), root: localcli 결과(있으면)"""
    F = []
    def add(st, area, text, src=(), obj='', inf=False): F.append({'st': st, 'area': area, 'text': text, 'src': list(src), 'obj': obj, 'inf': inf})
    shared = [d for d in m['dev'] if not d['local'] and not d.get('cdrom')]
    for d in m['dev']:      # APD · dead path · 미점검은 모든 장치(QA NEW-01: 공유 SAS 스토리지가 빠지지 않게). 로컬 구분은 단일 경로 경고에만 쓴다
        if d.get('cdrom'): continue
        if d['st'] == 'bad' and d['ndead'] == d['npath']: add('bad', 'apd', '%s: all %d paths are dead (All Paths Down). Datastores: %s. VMs: %s' % (d['name'], d['npath'], ', '.join(d['ds']) or '-', ', '.join(sorted(set(d['vms']))[:12]) or '-'), ['doc-apd', 'kb2004684'], d['name'])
        elif d['st'] in ('bad', 'warn'): add(d['st'], 'path', dwhy(d), ['vc-ev'], d['name'])
        elif d['st'] == 'unk': F.append(unk('path', 'paths of %s' % d['name'], 'localcli returned no path for this device' if m.get('src') == 'localcli' else 'vCenter returned no path for this device', 'Run localcli storage core path list in an ESX shell, then refresh' if m.get('src') == 'localcli' else 'Rescan the storage of this host in vCenter, then refresh', d['name']))      # QA EOO-N6
        elif d['st'] == 'off': add('info', 'path', dwhy(d), ['vc-ev'], d['name'])
        if d['npath'] == 1 and not d.get('one_ok', d['local']): add('warn', 'path', '%s has only one path: no redundancy' % d['name'], ['vc-ev'], d['name'], True)
    # iSCSI 포트 바인딩 · MTU · 서브넷
    for v in m['vmk']:
        if v['comp'] and v['comp'] != 'compliant': add('bad', 'iscsi', '%s bound to %s is %s: %s' % (v['vmk'], v['hba'], v['comp'], v['compw'] or 'check the uplinks of its port group'), ['doc-bind', 'kb2038869'], v['vmk'])
        if not v['up']: add('bad', 'iscsi', '%s: uplink %s has no link' % (v['vmk'], v['pnic'] or '-'), ['doc-bind'], v['vmk'])
    mt = {v['mtu'] for v in m['vmk'] if v['mtu']}
    if len(mt) > 1: add('warn', 'iscsi', 'iSCSI VMkernel adapters use different MTU values (%s). Every component of the path must use the same frame size' % ', '.join(map(str, sorted(mt))), ['doc-jumbo'], '', False)
    for v in m['vmk']:
        a, k = ip4(v['ip'] or ''), ip4(v['mask'] or '')
        if a is None or k is None: continue
        far = [p for p in m['portals'] if ip4(p.split(':')[0]) is not None and (ip4(p.split(':')[0]) & k) != (a & k)]
        if far: add('warn', 'iscsi', '%s (%s) is bound for port binding but target portal %s is in another subnet. Port binding requires initiator and target ports in the same subnet' % (v['vmk'], v['ip'], ', '.join(far)), ['doc-bind', 'kb2038869'], v['vmk'])
    if m['iscsi'] and not m['vmk'] and any(h['sw'] for h in m['iscsi']): add('info', 'iscsi', 'The software iSCSI adapter has no bound VMkernel adapter. That is valid when targets are in another subnet; with one subnet, port binding gives multipathing per VMkernel adapter', ['doc-bind', 'kb2038869'], '', False)
    psp = {d['psp'] for d in shared if d['npath'] > 1}
    if psp & {'VMW_PSP_FIXED', 'VMW_PSP_MRU'}: add('info', 'path', 'Path selection policy %s uses one path at a time. Follow the array vendor guidance for iSCSI (many vendors recommend Round Robin)' % '/'.join(sorted(psp)), [], '', True)
    vc = m.get('vmcp')
    if vc and vc['ha'] and not vc['on']: add('warn', 'vmcp', 'vSphere HA is on but VM Component Protection is off: VMs on a datastore in APD or PDL are not restarted on another host', ['doc-vmcp'], '', False)
    elif vc and vc['on'] and (not vc['apd'] or vc['apd'] == 'disabled'): add('info', 'vmcp', 'VM Component Protection is on, but the APD response is Disabled', ['doc-vmcp'])
    # 장치 상태(localcli)
    for d in (root or {}).get('devstat', []):
        s = d.get('status', '').lower()
        if s and s != 'on': add('bad', 'apd' if 'timeout' in s or s == 'dead' else 'pdl' if 'perm' in s or 'loss' in s else 'path', '%s: device status is %s (localcli storage core device list)' % (d['name'], d.get('status')), ['kb2004684'], d['name'], True)
    for s in (root or {}).get('sessions_missing', []): add('bad', 'iscsi', 'No iSCSI session to target %s on %s' % (s['target'], s['hba']), [], s['target'], True)
    # VMFS 하트비트 끊김(Lost access to volume): 데이터스토어마다 횟수 · 가장 긴 시간 · 아직 복구되지 않은 것
    for h in hb_summary(events):
        dsok = next((z['ok'] for z in m.get('ds', []) if z['name'] == h['ds']), None)
        if h['open'] and dsok: add('info', 'hb', 'Access to datastore %s was lost at %s and no recovery event was found, but the datastore is accessible now (the recovery event may be outside the events read)' % (h['ds'], tstr(h['open'])), ['vc-ev'], h['ds'])
        elif h['open']: add('bad', 'hb', 'Access to datastore %s is lost since %s and not yet restored' % (h['ds'], tstr(h['open'])), ['vc-ev', 'kb2004684'], h['ds'])
        elif h['n']: add('warn', 'hb', 'Datastore %s lost access %d times in the last 7 days and recovered each time (longest %s, last %s). Short losses point to the network or the array: check the iSCSI network and the array logs at those times' % (h['ds'], h['n'], dur_s(h['max']), tstr(h['last'])), ['vc-ev'], h['ds'])
    # 사건 → 진행 중인 APD/PDL
    allc = state_from_events(events, m); cur = [c for c in allc if c['st'] == 'bad']
    for c in allc: add(c['st'], c['area'], c['text'], c['src'], c['dev'])
    F.sort(key=lambda z: SEV_ORDER.get(z['st'], 5))
    return F, cur


VOLRE = re.compile(r'volume (\S+) \(([^)]+)\)')


def dedupe(ev):
    """같은 사건이 vCenter · vobd.log · vmkernel.log(vob. 과 esx. 두 줄)에 함께 남는다: ID · 장치 · 데이터스토어가 같고 5초 안이면 하나만(먼저 온 vCenter 것을 남긴다)"""
    out, seen = [], {}
    for e in sorted(ev, key=lambda z: (z['t'], z.get('src') != 'vCenter')):
        k = (e['id'], e.get('dev') or '', e.get('ds') or ''); s = seen.get(k)
        # 다른 출처의 같은 사건, 또는 같은 로그의 vob. · esx. 두 줄(문구 같음)만 하나로. vCenter 가 같은 초에 두 번 보낸 사건은 둘 다 남긴다
        if s and e['t'] - s[0] <= 5 and (e.get('src') != s[1] or (e.get('src') != 'vCenter' and e['msg'] == s[2])): continue
        seen[k] = (e['t'], e.get('src'), e['msg']); out.append(e)
    return out


def hb_summary(events):
    """VMFS 하트비트 사건을 데이터스토어마다 짝지어(끊김 → 복구) 횟수 · 가장 긴 시간 · 열린 것"""
    S = {}
    for e in sorted(events, key=lambda z: z['t']):
        if e['kind'] not in ('hb', 'hbok'): continue
        m = VOLRE.search(e['msg']); ds = (m.group(2) if m else '') or e.get('ds') or e.get('dev') or '?'      # 로그 경로는 parse_logs 가 e['ds'] 에 이름을 넣는다(QA NEW-02)
        z = S.setdefault(ds, {'ds': ds, 'n': 0, 'max': 0, 'last': 0, 'open': 0, 'lost': []})
        if e['kind'] == 'hb':
            z['n'] += 1; z['last'] = e['t']
            if not z['open']: z['open'] = e['t']
        elif z['open']:
            z['max'] = max(z['max'], e['t'] - z['open']); z['lost'].append([z['open'], e['t']]); z['open'] = 0
    return sorted(S.values(), key=lambda z: -z['n'])


def state_from_events(events, m=None):
    """시간순 사건에서 아직 끝나지 않은 APD · PDL을 찾는다 → [{st, area, text, dev, since}]"""
    open_, out, now = {}, [], time.time()
    vms = {d['name']: d for d in (m or {}).get('dev', [])}
    for e in sorted(events, key=lambda z: z['t']):
        dv = e.get('dev') or ''
        if not dv: continue
        k = e['kind']
        if k == 'apd': open_.setdefault(dv, {})['apd'] = e['t']
        elif k == 'apdto': open_.setdefault(dv, {}).setdefault('apd', e['t']); open_[dv]['to'] = e['t']
        elif k == 'apdx': open_.setdefault(dv, {}).pop('apd', None); open_[dv].pop('to', None)
        elif k == 'pdl': open_.setdefault(dv, {})['pdl'] = e['t']
        elif k == 'pdlx': open_.setdefault(dv, {}).pop('pdl', None)
        elif k == 'pdlback': o = open_.setdefault(dv, {}); o.pop('pdl', None); o['back'] = e['t']      # 다시 연결됨: PDL 은 끝, 데이터 일관성 경고만
    known = bool(vms)
    for dv, s in open_.items():
        d = vms.get(dv); aff = ', '.join(sorted(set((d or {}).get('vms', [])))[:12]) or 'none found on this host'; ds = ', '.join((d or {}).get('ds', [])) or '-'
        # 사건만으로 '진행 중'이라고 하지 않는다: 지금 경로 상태(vCenter · localcli)와 맞춰 본다(종료 사건이 이벤트 상한 · 로그 회전 · 재부팅으로 빠질 수 있다)
        alive = bool(d and d.get('npath') and d.get('nact', 0) > 0 and d.get('ndead', 0) < d['npath'] and (d.get('status') or 'on') == 'on'
                     and d.get('st') not in ('bad', 'off') and not set(d.get('ops') or []) & {'lostCommunication', 'off', 'error'})      # QA NEW-03: 장치 상태도 살아 있어야
        gone = known and d is None
        for kind, key in (('pdl', 'pdl'), ('apd', 'apd')):
            if key not in s: continue
            t0 = s[key]; src = ['doc-pdl', 'kb2004684'] if kind == 'pdl' else ['doc-apd', 'doc-apdto', 'kb2004684', 'kb2032940']
            if alive:
                out.append({'st': 'info', 'area': kind, 'dev': dv, 'since': t0, 'src': src, 'text': '%s started on %s at %s and no end event was found, but %d of %d paths are active now: the device appears to have recovered (the end event may be outside the events and log lines read)' % ('PDL' if kind == 'pdl' else 'APD', dv, tstr(t0), d['nact'], d['npath'])})
            elif gone:
                out.append({'st': 'warn', 'area': kind, 'dev': dv, 'since': t0, 'src': src, 'text': '%s started on %s at %s and the device is no longer presented to this host. Check whether the LUN was unmapped on purpose, then detach the device on every host' % ('PDL' if kind == 'pdl' else 'APD', dv, tstr(t0))})
            elif kind == 'pdl':
                out.append({'st': 'bad', 'area': 'pdl', 'dev': dv, 'since': t0, 'src': src, 'text': 'PDL on %s since %s: the array reported the device as permanently lost. Datastores: %s. VMs affected: %s' % (dv, tstr(t0), ds, aff)})
            else:
                dur = int(now - t0)
                out.append({'st': 'bad', 'area': 'apd', 'dev': dv, 'since': t0, 'src': src,
                            'text': ('APD in progress on %s since %s (%s). ' % (dv, tstr(t0), dur_s(dur))) + ('The APD timeout was reached at %s: I/O other than VM I/O is now fast-failed. ' % tstr(s['to']) if 'to' in s else 'No APD timeout event was found, but the APD started more than 140 s ago (the default APD timeout): I/O other than VM I/O is probably fast-failed already. ' if dur > APD_TO else 'The host retries I/O until the APD timeout (default 140 s). ') + 'Datastores: %s. VMs affected: %s' % (ds, aff)})
        if 'back' in s and 'pdl' not in s:
            out.append({'st': 'warn', 'area': 'pdl', 'dev': dv, 'since': s['back'], 'src': ['doc-pdl', 'vc-ev'], 'text': '%s was plugged back in at %s after it was marked permanently lost. ESX gives no data consistency guarantee for it: check the datastore and the VMs on it' % (dv, tstr(s['back']))})
    return out


APD_TO = 140      # Misc.APDTimeout 기본값(초)


def tstr(t): return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)) if t else '-'


def dur_s(s):
    if s < 120: return '%d s' % s
    if s < 7200: return '%d min' % (s // 60)
    return '%.1f h' % (s / 3600)


# ── root 명령 결과 파서(localcli = esxcli 같은 명령 공간, hostd를 거치지 않는다)
def blocks(t):
    """esxcli 목록 형식: 들여쓰지 않은 줄 = 이름, '   키: 값' = 속성 → [{'_': 이름, 키: 값}]"""
    out, cur = [], None
    for l in (t or '').splitlines():
        if not l.strip(): continue
        if not l.startswith(' '): cur = {'_': l.strip().rstrip(':')}; out.append(cur); continue
        k, sep, v = l.strip().partition(':')
        if cur is not None and sep: cur[k.strip()] = v.strip()
    return out


def table(t):
    """esxcli 표 형식(머리 줄, ---- 줄, 값 줄). 열 위치는 ---- 줄로 자른다"""
    L = [l for l in (t or '').splitlines() if l.strip()]
    i = next((n for n, l in enumerate(L) if re.match(r'^-{2,}(\s+-{2,})*\s*$', l)), None)
    if i is None or i == 0: return []
    sp = [(m.start(), m.end()) for m in re.finditer(r'-+', L[i])]
    cut = lambda l: [l[a:(sp[j + 1][0] if j + 1 < len(sp) else None)].strip() for j, (a, b) in enumerate(sp)]
    hd = cut(L[i - 1]); return [dict(zip(hd, cut(l))) for l in L[i + 1:]]


def parse_devices(t): return [{'name': b['_'], 'status': b.get('Status', ''), 'disp': b.get('Display Name', ''), 'local': b.get('Is Local', ''), 'shared': b.get('Is Shared Clusterwide', ''), 'type': b.get('Device Type', ''), 'qd': b.get('Device Max Queue Depth', ''), 'perennial': b.get('Is Perennially Reserved', '')} for b in blocks(t)]


def parse_paths(t): return [{'name': b.get('Runtime Name') or b['_'], 'dev': b.get('Device', ''), 'state': b.get('State', ''), 'hba': b.get('Adapter', ''), 'target': b.get('Target Identifier', ''), 'transport': b.get('Transport', '')} for b in blocks(t)]


def parse_nmp(t): return [{'name': b['_'], 'psp': b.get('Path Selection Policy', ''), 'satp': b.get('Storage Array Type', ''), 'work': [z.strip() for z in b.get('Working Paths', '').split(',') if z.strip()]} for b in blocks(t)]


def parse_sessions(t):
    """esxcli iscsi session list: 블록마다 Adapter · Target · ISID · TargetPortalGroupTag"""
    return [{'hba': b.get('Adapter', ''), 'target': b.get('Target', '') or b['_'].split(',')[0], 'isid': b.get('ISID', ''), 'tpgt': b.get('TargetPortalGroupTag', ''), 'auth': b.get('AuthenticationMethod', '')} for b in blocks(t)]


def parse_conns(t):
    """esxcli iscsi session connection list: 연결마다 상태 · 원격 · 로컬 주소(어느 vmk가 어느 포털로 가는지)"""
    return [{'hba': b.get('Adapter', ''), 'target': b.get('Target', ''), 'state': b.get('State', ''), 'remote': b.get('RemoteAddress', ''), 'local': b.get('LocalAddress', ''), 'isid': b.get('ISID', ''), 'cid': b.get('CID', '')} for b in blocks(t)]


def parse_ifaces(t):
    """esxcli network ip interface list: vmk마다 MTU · 포트 그룹 · 사용 여부"""
    return [{'vmk': b.get('Name') or b['_'], 'mtu': int(b.get('MTU') or 0) or None, 'pg': b.get('Portgroup', '') or b.get('DVPort ID', ''), 'enabled': b.get('Enabled', ''), 'stack': b.get('Netstack Instance', '')} for b in blocks(t)]


LOGRE = [
    (re.compile(r'\[((?:esx|vob)\.(?:problem|clear)\.[\w.]+)\]\s*(.*)'), None),
    (re.compile(r'(Device or filesystem with identifier \[?\S+?\]? has (?:entered|exited) the All Paths Down(?: Timeout)? state.*)'), None),
    (re.compile(r'(state in doubt.*)'), 'doubt'),
    (re.compile(r'(Valid sense data: 0x5 0x25 0x0.*)'), 'pdlsense'),
    (re.compile(r'((?:Lost access to volume|Successfully restored access to volume).*)'), None),
    (re.compile(r'((?:Path redundancy to storage device|Lost path redundancy to storage device|Lost connectivity to storage device).*)'), None),
    (re.compile(r'(.*has been removed or is permanently inaccessible.*)'), None),
    (re.compile(r'(iscsid: (?:Login Failed|Session.*(?:offline|failed)|.*connection.*(?:error|fail)).*)', re.I), 'iscsi'),
]
TSRE = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)')
TEXT2ID = [(r'entered the All Paths Down Timeout', 'esx.problem.storage.apd.timeout'), (r'entered the All Paths Down state', 'esx.problem.storage.apd.start'), (r'exited the All Paths Down', 'esx.clear.storage.apd.exit'),
           (r'permanently inaccessible', 'esx.problem.scsi.device.state.permanentloss'), (r'Lost access to volume', 'esx.problem.vmfs.heartbeat.timedout'), (r'Successfully restored access to volume', 'esx.problem.vmfs.heartbeat.recovered'),
           (r'Path redundancy to storage device .* degraded', 'esx.problem.storage.redundancy.degraded'), (r'Lost path redundancy', 'esx.problem.storage.redundancy.lost'), (r'Lost connectivity to storage device', 'esx.problem.storage.connectivity.lost')]


HBDS = re.compile(r'heartbeat\.\w+\] [0-9a-f]{8}-[0-9a-f-]+ ([^\s)]+)')
SENTRE = re.compile(r'vobd\[\d+\]:\s+The event \(')      # vobd 가 같은 사건을 hostd 로 보냈다는 줄: 사건 자체가 아니다(실측)


def parse_logs(t, file=''):
    """vobd.log · vmkernel.log의 스토리지 줄 → 사건 목록(시간, ID, 장치, 원문)"""
    out = []
    for l in (t or '').splitlines():
        tm = TSRE.match(l)
        if not tm or SENTRE.search(l): continue
        for rx, kind in LOGRE:
            m = rx.search(l)
            if not m: continue
            if m.lastindex and m.lastindex >= 2: i, msg = m.group(1).replace('vob.', 'esx.'), m.group(2)
            else:
                msg = m.group(1); i = next((v for p, v in TEXT2ID if re.search(p, msg)), '')
                if not i: i = {'doubt': 'vmkernel.nmp.state_in_doubt', 'pdlsense': 'vmkernel.scsi.pdl_sense', 'iscsi': 'vmkernel.iscsi.login'}.get(kind, 'vmkernel.storage')
            k, st = ev_kind(i) if not i.startswith('vmkernel.') else ({'vmkernel.nmp.state_in_doubt': ('doubt', 'warn'), 'vmkernel.scsi.pdl_sense': ('pdlsense', 'bad'), 'vmkernel.iscsi.login': ('iscsi', 'bad')}.get(i, ('other', 'warn')))
            dv = DEVRE.search(l); vo = VOLRE.search(msg); ds = vo.group(2) if vo else ''
            if not ds and 'heartbeat' in i: hm = HBDS.search(l); ds = hm.group(1) if hm else ''      # vobd 형식: [esx.problem.vmfs.heartbeat.timedout] <VMFS UUID> <데이터스토어 이름>      # vobd 형식: [esx.problem.vmfs.heartbeat.timedout] <VMFS UUID> <데이터스토어 이름>
            out.append({'t': iso(tm.group(1)), 'id': i, 'msg': msg.strip()[:400], 'kind': k, 'st': st, 'dev': dv.group(1).rstrip('].,') if dv else '', 'ds': ds, 'vm': '', 'src': file or 'log'})
            break
    return out


ROOT_CMD = ("echo @dev; localcli storage core device list; echo @path; localcli storage core path list; echo @nmp; localcli storage nmp device list; echo @ses; localcli iscsi session list 2>/dev/null; echo @con; localcli iscsi session connection list 2>/dev/null; "
            "echo @if; localcli network ip interface list; echo @vobd; grep -hE 'apd|APD|permanent|redundancy|heartbeat|connectivity|iscsi' /var/log/vobd.log 2>/dev/null | tail -n 300; "
            "echo @vmk; grep -hE 'All Paths Down|state in doubt|0x5 0x25 0x0|permanently inaccessible|Lost access to volume|iscsid:.*(Login Failed|offline|error)' /var/log/vmkernel.log 2>/dev/null | tail -n 300")


ROOT_PART = {'dev': 'device list', 'path': 'path list', 'nmp': 'NMP devices', 'ses': 'iSCSI sessions', 'con': 'iSCSI connections', 'if': 'network interfaces', 'vobd': 'vobd.log', 'vmk': 'vmkernel.log', 'all': 'all parts'}      # ROOT_CMD 구역 → 화면 이름
ROOT_OK = {'ses': __import__('devices').ANY, 'con': __import__('devices').ANY, 'vobd': __import__('devices').ANY, 'vmk': __import__('devices').ANY}      # 선택 구역: 종료 코드를 보지 않는다(iSCSI 없음 · 로그 grep 0건)


def root_parse(o):
    P = {m.group(1): m.group(2) for m in re.finditer(r'^@(\w+)\n(.*?)(?=^@\w+\n|\Z)', o, re.M | re.S)}
    r = {'devstat': [d for d in parse_devices(P.get('dev', '')) if d['status']], 'paths': parse_paths(P.get('path', '')), 'nmp': parse_nmp(P.get('nmp', '')), 'sessions': parse_sessions(P.get('ses', '')), 'conns': parse_conns(P.get('con', '')), 'ifaces': parse_ifaces(P.get('if', ''))}
    r['events'] = parse_logs(P.get('vobd', ''), 'vobd.log') + parse_logs(P.get('vmk', ''), 'vmkernel.log'); r['_raw'] = o
    # 명령 오류(해석 전에 확인): localcli 는 실패해도 종료 코드 대신 'Errors:' 문장을 낸다. 오류가 난 구역은 '읽지 못함'(QA FO 공통 규칙)
    r['err'] = {k: errline(v) for k, v in P.items() if k in ('dev', 'path', 'nmp', 'if') and CMDERR.search(v)}
    if not P: r['err'] = {'all': (o or '').strip().splitlines()[0][:160] if (o or '').strip() else 'no output'}
    return r


CMDERR = re.compile(r'^\s*(Errors?:|Unknown command|Invalid option|.*: not found$|Unable to )', re.M)


def errline(v):
    """오류 문장 한 줄. 'Errors:' 처럼 머리말만 있는 줄이면 이어지는 내용 줄을 붙인다(QA NEW-05: 이유가 'Errors:' 뿐이던 것)"""
    L = [l.strip() for l in v.splitlines()]
    i = next(i for i, l in enumerate(L) if CMDERR.search(l))
    out = L[i]
    for l in L[i + 1:i + 3]:
        if not l or not out.endswith(':') and len(out) > 12: break
        out = (out + ' ' + l).strip()
    return out[:200]


SCACHE, SC_S = {}, 60
RLAST = {}      # 호스트마다 마지막 localcli 결과(다른 조회가 도는 동안 5분까지 다시 쓴다)


def storage(f, x, logs=True):
    """스토리지 진단 한 번(60초 캐시). vCenter 속성 · 이벤트 + (root가 있으면) localcli · 로그"""
    now = time.time(); c = SCACHE.get(x['id'])
    if c and now - c[0] < SC_S: return dict(c[1], cached=round(now - c[0]))
    err, m, ev, root, rsrc, G, evsrc, busy = [], None, [], None, 'none', [], [], None
    if x.get('mo') and x.get('vc') in f.vcs:
        vc = f.vcs[x['vc']]
        o = vc.objprops('HostSystem', [x['mo']], ['config.storageDevice', 'configManager.iscsiManager', 'datastore', 'parent'], raw=True).get(x['mo']) or {}
        sd = o.get('config.storageDevice'); bound = {}
        if sd is None: raise RuntimeError('vCenter returned no storage information for this host')
        im = o.get('configManager.iscsiManager')
        for h in sd.findall('hostBusAdapter'):
            if 'InternetScsi' in (h.get(X) or '') and im is not None and im.text:
                try: bound[h.findtext('device')] = list(vc.call('QueryBoundVnics', ('IscsiManager', im.text), '<iScsiHbaName>%s</iScsiHbaName>' % escape(h.findtext('device'))))
                except RuntimeError as e: err.append('iSCSI port binding: %s' % e); G.append(unk('iscsi', 'iSCSI port binding of %s' % h.findtext('device'), 'vCenter did not answer QueryBoundVnics: %s' % e, 'Refresh. If it repeats, check the vCenter connection of this host', h.findtext('device')))
        dsl = [z.text for z in o.get('datastore', [])] if o.get('datastore') is not None else []
        dd = vc.objprops('Datastore', dsl, ['name', 'info', 'summary.type', 'summary.accessible', 'vm'], raw=True) if dsl else {}
        vmn = {c.get('mo'): c['name'] for c in x.get('children', []) if c.get('kind') == 'vm'}
        ds, vbd = [], {}
        for k, d in dd.items():
            nm = d['name'].text if d.get('name') is not None else k
            ds.append({'mo': k, 'name': nm, 'type': d['summary.type'].text if d.get('summary.type') is not None else '', 'ok': (d['summary.accessible'].text if d.get('summary.accessible') is not None else '') == 'true',
                       'disks': [e.findtext('diskName') for e in d['info'].iter('extent')] if d.get('info') is not None else [], 'nfs': (d['info'].findtext('nas/remoteHost') or '') + (':' + d['info'].findtext('nas/remotePath') if d['info'].findtext('nas/remotePath') else '') if d.get('info') is not None else ''})
            vbd[nm] = [vmn.get(z.text) for z in d['vm']] if d.get('vm') is not None else []
            vbd[nm] = [n for n in vbd[nm] if n]; ds[-1]['vms'] = vbd[nm]
        cc = None
        par = o.get('parent')
        if par is not None and par.get('type') == 'ClusterComputeResource':
            try: cc = vc.objprops('ClusterComputeResource', [par.text], ['configurationEx'], raw=True).get(par.text, {}).get('configurationEx')
            except RuntimeError as e: err.append('Cluster settings: %s' % e); G.append(unk('vmcp', 'vSphere HA VM Component Protection', 'The cluster settings could not be read: %s' % e, 'Refresh. If it repeats, check the vCenter connection'))
        m = storage_model(sd, bound, ds, None, vbd, cc)
        try: ev = vc_events(vc, x['mo']); evsrc.append('vc')
        except RuntimeError as e: err.append('vCenter events: %s' % e); G.append(unk('events', 'APD, PDL, path and datastore access events of the last 7 days', 'vCenter events could not be read: %s' % e, 'Refresh. Until the events are read, an APD or PDL that already ended is not shown'))
    if root_ok(f, x):
        what = 'Device status, iSCSI sessions and host logs (localcli)'
        wait = hostq.backoff(x['ip'], 'stor')
        if wait:      # 앞 명령이 시간 초과: 스토리지에 문제가 있는 호스트에 명령을 쌓지 않는다
            rsrc = 'wait'; busy = {'s': max(wait, SC_S), 'why': 'The last localcli storage command on this host did not finish in time, so Lynceus waits before it sends the next one', 'todo': 'No login is needed. Paths and events from vCenter are shown meanwhile'}; G.append(unk('device', what, 'The last localcli storage command on this host did not finish in time. Lynceus does not send it again for %d s so that commands do not pile up on a host with a storage problem' % wait, 'Wait and refresh. Paths and events from vCenter are shown'))
        else:
            try:
                with hostq.slot(x['ip'], 'stor', 'A storage read'): root = root_parse(__import__('devices').run_legacy(f.ssh('host', x['ip']), ROOT_CMD, ROOT_OK, timeout=60))
                root['err'].update({k: 'part not read (%s)' % v for k, v in (getattr(root.pop('_raw', None), 'bad', None) or {}).items()})      # 못 읽은 구역(QA RK-OPS-03)은 오류 구역과 같이 '읽지 못함'
                rsrc = 'ok'; RLAST[x['id']] = (now, root)
            except hostq.Busy as e:
                c = RLAST.get(x['id'])
                if c and now - c[0] < 300: root, rsrc = c[1], 'ok'
                else: rsrc = 'wait'; busy = {'s': SC_S, 'why': str(e), 'todo': 'No login is needed. Lynceus reads the host again after the running command ends'}; G.append(unk('device', what, str(e), 'Refresh after the running command ends'))
            except Exception as e: rsrc = 'err'; err.append('ESX root: %s' % (str(e) or type(e).__name__)); G.append(unk('device', what, 'The command on the host failed: %s' % (str(e) or type(e).__name__), 'Check the ESX root login of this host, then refresh'))
            if root is not None and (root.get('err') or not (root['devstat'] or root['paths'])):
                G.append(unk('device', what, 'localcli returned %s' % ('an error: ' + '; '.join('%s: %s' % (ROOT_PART.get(k, k), v) for k, v in sorted(root['err'].items()))[:400] if root.get('err') else 'no device'), 'Run the same command in an ESX shell to see the full message, then refresh'))
                if rsrc == 'ok': rsrc = 'unk'      # 일부 구역을 못 읽음: root 판정도 '확인하지 못함'(QA OPS-N2)
            if root is not None:
                ev += root['events']; evsrc.append('log')
                if m is None: m = model_from_root(root)
                merge_root(m, root)
    elif x.get('ip'): rsrc = 'login'
    if m is None and rsrc in ('err', 'wait'):      # QA NEW-05: 로그인은 있는데 명령이 실패한 경우를 '로그인 없음'으로 말하지 않는다
        raise RuntimeError('This host is not connected through a vCenter in Lynceus and the localcli storage command on the host did not succeed: %s' % ('; '.join(z['why'] for z in G if z.get('area') == 'device') or '; '.join(err) or 'no answer'))
    if m is None: raise RuntimeError('This host has no vCenter and no ESX root login, so its storage cannot be read')
    ev = dedupe(ev)
    if not m['dev']: G.append(unk('device', 'storage devices', 'Neither vCenter nor localcli returned a storage device for this host', 'Refresh. If it repeats, check the host storage in vCenter'))
    if not (x.get('mo') and x.get('vc') in f.vcs): G.append(unk('events', 'vCenter paths, port binding and events', 'This host is not connected through a vCenter in Lynceus; only the host itself (localcli and the last 300 log lines) was read', 'Add the vCenter of this host to read 7 days of events'))
    F, cur = checks(m, ev, root)
    F = sorted(F + G, key=lambda z: SEV_ORDER.get(z['st'], 5))
    out = {'busy': busy, 'evsrc': evsrc, 'state': worst([z for z in F if z['st'] != 'info']), 't': now, 'model': m, 'events': ev[-500:], 'nev': len(ev), 'find': F, 'current': cur, 'hb': [dict(h, lost=h['lost'][-50:]) for h in hb_summary(ev)], 'root': rsrc, 'err': err, 'src': tinfo_src(), 'diagram': diagram(m, root)}
    SCACHE[x['id']] = (now, out)
    return out


def tinfo_src(): return {k: {'name': a, 'url': b} for k, (a, b) in SRC.items()}


def merge_root(m, root):
    """localcli 결과를 vCenter 모델에 더한다: 장치 상태, 세션 · 연결(어느 vmk가 어느 포털로 가는지)"""
    st = {d['name']: d for d in root.get('devstat', [])}
    for d in m['dev']:
        r = st.get(d['name'])
        if not r: continue
        d['status'] = r['status']
        if r.get('shared') in ('true', 'false'): d['local'] = r['shared'] == 'false'; d['one_ok'] = d.get('one_ok') or d['local']
        if 'cd-rom' in r.get('type', '').lower(): d['cdrom'] = True
    vip = {v['ip']: v['vmk'] for v in m['vmk']}
    m['conns'] = [dict(c, vmk=vip.get((c['local'] or '').split(':')[0], '')) for c in root.get('conns', [])]
    m['sessions'] = root.get('sessions', [])
    mt = {i['vmk']: i['mtu'] for i in root.get('ifaces', [])}
    for v in m['vmk']:
        if v['vmk'] in mt and mt[v['vmk']]: v['mtu'] = mt[v['vmk']]
    # 바인딩된 vmk마다 세션이 있어야 한다(포트 바인딩: vmk × 포털마다 세션)
    have = {(c['hba'], c['vmk'], (c['remote'] or '').rsplit(':', 1)[0]) for c in m['conns'] if c['vmk']}
    miss = []
    if m['conns']:
        for v in m['vmk']:
            for p in m['portals']:
                if (v['hba'], v['vmk'], p.rsplit(':', 1)[0]) not in have: miss.append({'hba': v['hba'], 'target': '%s via %s' % (p, v['vmk'])})
    root['sessions_missing'] = miss


LOCAL_TR = ('sas', 'sata', 'pcie', 'block', 'parallel', 'usb')      # localcli 경로 Transport 중 호스트 안쪽(로컬) 장치. 실측 8.0.3: iscsi · pcie · sata


def root_local(d, P):
    """localcli 장치가 호스트 안쪽(로컬)인가: Is Shared Clusterwide → Is Local → 전송(SAS 제외: 공유 SAS 스토리지가 있다)"""
    if d.get('shared') in ('true', 'false'): return d['shared'] == 'false'
    if d.get('local') in ('true', 'false'): return d['local'] == 'true'
    return bool(P) and all(p['proto'] in LOCAL_TR and p['proto'] != 'sas' for p in P)


def model_from_root(root):
    """vCenter가 없을 때 localcli만으로 만든 모델(경로 상태 · 장치)"""
    paths = [{'name': p['name'], 'state': p['state'], 'work': False, 'hba': p['hba'], 'proto': 'iSCSI' if 'iqn' in p['target'] else p['transport'], 'iqn': '', 'portal': (re.search(r'(\d+\.\d+\.\d+\.\d+:\d+)', p['target']) or [None, ''])[1], 'dev': p['dev']} for p in root.get('paths', [])]
    nmp = {n['name']: n for n in root.get('nmp', [])}; devs = []
    for d in root.get('devstat', []):
        P = [p for p in paths if p['dev'] == d['name']]; s = path_state(P, {})
        devs.append({'name': d['name'], 'disp': d['disp'], 'ops': [], 'qd': d['qd'], 'psp': (nmp.get(d['name']) or {}).get('psp', ''), 'prefer': '', 'local': root_local(d, P), 'one_ok': root_local(d, P) or bool(P) and all(p['proto'] in LOCAL_TR for p in P), 'cdrom': 'cd-rom' in d.get('type', '').lower(), 'npath': len(P), 'nact': sum(1 for p in P if p['state'] == 'active'), 'ndead': sum(1 for p in P if p['state'] == 'dead'), 'st': s[0], 'why': s[1], 'ds': [], 'vms': []})
    return {'dev': devs, 'path': paths, 'hba': [], 'iscsi': [], 'vmk': [], 'portals': sorted({p['portal'] for p in paths if p['portal']}), 'ds': [], 'vmcp': None, 'src': 'localcli'}


def diagram(m, root=None, only_shared=True):
    """VM → 데이터스토어 → 장치 → 경로 → 어댑터 → vmk → 대상 포털. 뷰모델 {groups, nodes, links, legend}(ux-core LTopo 형식과 같은 이름)"""
    N, Lk, G = [], [], []
    devs = [d for d in m['dev'] if not (only_shared and d['local'] and not d['ds'])]
    dn = {d['name'] for d in devs}
    vmds = {}
    for d in m['ds']:
        if d['type'] == 'VMFS' and not set(d['disks']) & dn: continue
        N.append({'id': 'ds:' + d['name'], 'label': d['name'], 'sub': d['type'] + (' · ' + d['nfs'] if d.get('nfs') else ''), 'icon': 'ds', 'st': 'ok' if d['ok'] else 'bad', 'layer': 1, 'tip': [['Type', d['type']], ['Accessible', 'Yes' if d['ok'] else 'No']]})
        for n in d['disks']:
            if n in dn: Lk.append({'a': 'ds:' + d['name'], 'b': 'dev:' + n, 'st': 'ok' if d['ok'] else 'bad'})
    vmset = {}
    for d in devs:
        for v in d['vms']: vmset.setdefault(v, set()).update(d['ds'])
    for d in m['ds']:
        if d['type'] != 'VMFS':
            for v in (d.get('vms') or []): vmset.setdefault(v, set()).add(d['name'])
    for v, dss in sorted(vmset.items()):
        st = 'ok'
        for z in dss:
            dd = next((q for q in devs if z in q['ds']), None)
            if dd and dd['st'] == 'bad': st = 'bad'
        N.append({'id': 'vm:' + v, 'label': v, 'sub': '%d datastore%s' % (len(dss), '' if len(dss) == 1 else 's'), 'icon': 'vm', 'st': st, 'layer': 0, 'vm': v})
        for z in dss: Lk.append({'a': 'vm:' + v, 'b': 'ds:' + z, 'st': st})
    for d in devs:
        N.append({'id': 'dev:' + d['name'], 'label': d['name'], 'sub': '%s · %s · %d/%d paths active' % (d['disp'].split(' (')[0][:28], (d['psp'] or '').replace('VMW_PSP_', ''), d['nact'], d['npath']), 'icon': 'disk', 'st': d['st'], 'layer': 2, 'why': d['why'],
                  'tip': [['Paths', '%d active · %d dead · %d total' % (d['nact'], d['ndead'], d['npath'])], ['Policy', d['psp'] or '-'], ['Queue depth', d['qd'] or '-'], ['State', ', '.join(d['ops']) or '-']] + ([['localcli status', d['status']]] if d.get('status') else [])})
    hb = set(); pt = set(); vk = {v['vmk']: v for v in m['vmk']}
    conns = (m.get('conns') or [])
    for p in m['path']:
        if p['dev'] not in dn: continue
        st = {'active': 'ok', 'standby': 'idle', 'disabled': 'off', 'dead': 'bad'}.get(p['state'], 'unk')
        N.append({'id': 'path:' + p['name'], 'label': p['name'], 'sub': p['state'] + (' · working' if p['work'] else ''), 'icon': 'path', 'st': st, 'layer': 3, 'group': 'g:' + p['dev'], 'small': True})
        Lk.append({'a': 'dev:' + p['dev'], 'b': 'path:' + p['name'], 'st': st, 'style': 'dash' if st == 'bad' else 'dot' if st == 'idle' else 'solid'})
        Lk.append({'a': 'path:' + p['name'], 'b': 'hba:' + p['hba'], 'st': st, 'style': 'dash' if st == 'bad' else 'dot' if st == 'idle' else 'solid'}); hb.add(p['hba'])
        if p['portal']: pt.add(p['portal'])
    for h in sorted(hb):
        a = next((z for z in m['hba'] if z['dev'] == h), {}); bv = [v for v in m['vmk'] if v['hba'] == h]
        N.append({'id': 'hba:' + h, 'label': h, 'sub': (a.get('model') or '')[:30], 'icon': 'hba', 'st': 'ok' if a.get('status') in ('online', 'unknown', '') else 'warn', 'layer': 4})
        for v in bv:
            Lk.append({'a': 'hba:' + h, 'b': 'vmk:' + v['vmk'], 'st': 'ok' if v['up'] else 'bad'})
        if not bv:
            for p in sorted({p['portal'] for p in m['path'] if p['hba'] == h and p['portal'] and p['dev'] in dn}): Lk.append({'a': 'hba:' + h, 'b': 'portal:' + p, 'st': 'ok', 'faint': True})
    for v in m['vmk']:
        ok = v['up'] and (not v['comp'] or v['comp'] == 'compliant')
        N.append({'id': 'vmk:' + v['vmk'], 'label': v['vmk'], 'sub': '%s · MTU %s · %s' % (v['ip'], v['mtu'], v['pnic']), 'icon': 'vmk', 'st': 'ok' if ok else 'bad', 'layer': 5, 'tip': [['Port group', v['pg']], ['Switch', v['sw']], ['Uplink', '%s %s' % (v['pnic'], ('%d Mb/s' % v['speed']) if v['up'] else 'down')], ['Path status', v['path']]]})
        mine = {(c['remote'] or '').rsplit(':', 1)[0] for c in conns if c.get('vmk') == v['vmk']}
        for p in sorted(pt):
            ip = p.rsplit(':', 1)[0]
            if conns and ip not in mine: continue      # localcli 연결 목록이 있으면 실제로 연결된 포털만
            # 경로 상태: 이 포털로 가는 경로 중 하나라도 살아 있으면 정상
            ps = [q for q in m['path'] if q['portal'] == p and q['hba'] == v['hba']]
            st = 'bad' if ps and all(q['state'] == 'dead' for q in ps) else 'ok'
            Lk.append({'a': 'vmk:' + v['vmk'], 'b': 'portal:' + p, 'st': st, 'faint': not conns, 'style': 'dash' if st == 'bad' else 'solid'})
    for p in sorted(pt):
        ps = [q for q in m['path'] if q['portal'] == p and q['dev'] in dn]; dead = all(q['state'] == 'dead' for q in ps) if ps else False
        iq = next((q['iqn'] for q in ps if q['iqn']), '')
        N.append({'id': 'portal:' + p, 'label': p, 'sub': iq[-34:], 'icon': 'portal', 'st': 'bad' if dead else 'ok', 'layer': 6, 'tip': [['Target', iq], ['Paths', '%d (%d dead)' % (len(ps), sum(1 for q in ps if q['state'] == 'dead'))]]})
    for d in devs: G.append({'id': 'g:' + d['name'], 'label': d['name'], 'st': d['st']})
    cols = ['VMs', 'Datastores', 'Devices', 'Paths', 'Adapters', 'VMkernel (iSCSI)', 'Target portals']
    return {'cols': cols, 'groups': G, 'nodes': N, 'links': Lk, 'legend': [{'st': 'ok', 'label': 'Active'}, {'st': 'idle', 'label': 'Standby'}, {'st': 'bad', 'label': 'Dead / lost'}, {'st': 'warn', 'label': 'Degraded'}, {'st': 'off', 'label': 'Off'}]}


# ── 화면 API
PCACHE, PC_S = {}, 15


def perf(f, x, since=0):
    """성능 탭 한 번 읽기. vCenter가 있으면 실시간 값, root가 있으면 esxtop 기록 · NUMA까지"""
    now = time.time(); key = (x['id'], bool(since))
    c = PCACHE.get(key)
    if c and now - c[0] < PC_S and (not since or since < c[1].get('t_last', 0)): p = c[1]
    else:
        if x.get('mo') and x.get('vc') in f.vcs:
            try: p = vc_perf(f, x, since)
            except Exception as e: p = {'src': 'err', 'err': str(e) or type(e).__name__, 't': [], 'host': {}, 'vms': {}, 'dev': {}, 'hba': {}}
        else: p = {'src': 'none', 't': [], 'host': {}, 'vms': {}, 'dev': {}, 'hba': {}}
        p['t_last'] = (p.get('t') or [0])[-1]; PCACHE[key] = (now, p)
    out = dict(p); out['root'] = 'ok' if root_ok(f, x) else 'login' if x.get('ip') else 'none'
    out['top'] = [[t, d] for t, d in ring(x['id'], float(since or 0))]
    nm = None
    if out['root'] == 'ok':
        try: nm = numa_read(f, x)
        except Exception as e: out['numa_err'] = str(e) or type(e).__name__
    out['numa'] = nm
    out['find'] = sorted(verdict(p, nm, ring(x['id'], time.time() - 120)) + perf_gaps(out), key=lambda z: SEV_ORDER.get(z['st'], 5))
    out['state'] = worst(out['find'])
    out['th'] = tinfo(); out['now'] = now
    return out


def perf_gaps(p):
    """성능 판정에서 읽지 못한 범위 → 확인하지 못한 항목(unk)"""
    G = []
    if p.get('src') == 'none': G.append(unk('cpu', 'CPU, memory and storage latency', 'This host is not connected through a vCenter in Lynceus, so no real-time value was read', 'Add the vCenter of this host, or log in with ESX root and use the esxtop 5 s view'))
    elif p.get('src') == 'err': G.append(unk('cpu', 'CPU, memory and storage latency', 'vCenter real-time values could not be read: %s' % p.get('err'), 'Refresh. If it repeats, check the vCenter connection'))
    elif not p.get('t'): G.append(unk('cpu', 'CPU, memory and storage latency', 'vCenter returned no real-time sample for this host', 'Check that the host is connected in vCenter, then refresh'))
    if p.get('cut'): G.append(unk('cpu', '%d VMs' % p['cut'], 'Only the %d powered-on VMs with the most vCPUs are read' % VM_MAX, 'Check the other VMs in the vCenter performance charts'))
    if p.get('t') and p.get('src') == 'vc':      # QA NEW-04: 표본은 왔지만 일부 값이 비어 있으면 그 범위는 '읽지 못함'
        allnone = lambda a: not any(z is not None for z in (a or []))
        nv = [n for n, v in (p.get('vms') or {}).items() if allnone(v.get('rdy')) and allnone(v.get('cpu'))]
        if nv: G.append(unk('cpu', '%d VMs' % len(nv), 'vCenter returned real-time samples without CPU values for %s' % ', '.join(sorted(nv)[:8]), 'Check the performance charts of these VMs in vCenter, then refresh', nv[0] if len(nv) == 1 else ''))
        h = p.get('host') or {}
        if not h or all(allnone(a) for a in h.values() if isinstance(a, list)): G.append(unk('cpu', 'host CPU and memory', 'vCenter returned real-time samples without host CPU or memory values', 'Check the host performance charts in vCenter, then refresh'))
        if not p.get('dev'): G.append(unk('disk', 'storage latency', 'vCenter returned no device latency sample for this host', 'Check the host disk performance chart in vCenter, then refresh'))
    for k, v in sorted(((p.get('numa') or {}).get('unread') or {}).items()):      # QA EOO-N3: sched-stats 일부 구역 실패 → 그 구역을 쓰는 항목은 '읽지 못함'
        G.append(unk('numa', NUMA_PART.get(k, k), 'This part of the NUMA read failed on the host (%s): %s' % (k, v), 'Check the ESX root login of this host, then refresh'))
    if p.get('numa_err'): G.append(unk('numa', 'NUMA placement', 'sched-stats could not be read: %s' % p['numa_err'], 'Check the ESX root login of this host, then refresh'))
    return G


def summary(f, x):
    """개체 탭(Performance) 일반 조회용: 판정 표(상태 비교 · 수집이 쓰는 기본 형식). 읽지 못한 범위는 'Not checked' 행"""
    p = perf(f, x)
    rows = [frow(z) for z in p['find']]
    if not rows:
        what = 'CPU, memory and storage latency (vCenter, last 5 minutes)' + (', NUMA placement (sched-stats)' if p.get('numa') else '')
        rows = [[{'!': 'ok', 'v': 'Normal'}, '', 'No value is above its threshold: %s' % what]]
        if not p.get('numa'): rows.append([{'!': 'info', 'v': 'Info'}, 'numa', 'NUMA placement was not read (needs an ESX root login)'])
    return {'cols': ['Result', 'Area', 'Finding'], 'rows': rows, 'num': [], 'note': 'vCenter real-time values (20 s).'}


def frow(z):
    t = z['text'] if z['st'] != 'unk' else '%s. %s. %s' % (z['text'], z['why'].rstrip('.'), z['todo'].rstrip('.'))
    return [{'!': z['st'], 'v': {'bad': 'Critical', 'warn': 'Warning', 'info': 'Info', 'unk': 'Not checked'}.get(z['st'], z['st'])}, z['area'], t]


def stor_summary(f, x):
    """개체 탭(Storage) 일반 조회용 판정 표. 읽지 못한 범위는 'Not checked' 행"""
    d = storage(f, x)
    rows = [frow(z) for z in d['find']]
    if not [r for r in rows if r[0]['!'] != 'info']:
        rng = 'vCenter events of the last 7 days' + (' and the last 300 lines of vobd.log and vmkernel.log' if 'log' in d.get('evsrc', []) else '') if 'vc' in d.get('evsrc', []) else 'the last 300 lines of vobd.log and vmkernel.log'
        rows.insert(0, [{'!': 'ok', 'v': 'Normal'}, '', 'All storage paths are up and no APD or PDL is in progress (read: %s)' % rng])
    return {'cols': ['Result', 'Area', 'Finding'], 'rows': rows, 'num': [], 'note': ''}


def routes(app, need, ctx):
    """server.py: esxperf.routes(a, need, ctx) — ctx: fab(), off(), J"""
    J, off = ctx['J'], ctx['off']

    def host(r):
        f = ctx['fab'](); x = f.idx.get(r.match_info['id'])
        if not x or x.get('kind') != 'host': raise ValueError('Host not found. Sync the inventory')
        return f.of(x), x

    @need('viewer')
    async def g_perf(r):
        f, x = host(r); since = float(r.query.get('since') or 0)
        if r.query.get('top'): return J({'top': [[t, d] for t, d in ring(x['id'], since)], 'now': time.time()})     # esxtop 5초 보기: 기록만(vCenter · NUMA 다시 읽지 않음)
        return J(await off(perf, f, x, since))

    @need('viewer')
    async def g_stor(r):
        f, x = host(r); return J(await off(storage, f, x))

    app.router.add_get('/api/esxperf/{id}', g_perf); app.router.add_get('/api/esxstor/{id}', g_stor)
