"""내보낸 OVF에 배포 속성을 넣고 OVA로 묶는다: ovf_props.py <폴더> <out.ova> <버전> [--ovf-only]
--ovf-only: OVF만 고치고 묶지 않는다(배포 마법사 항목 확인용)"""
import glob, hashlib, os, re, struct, sys, tarfile

def die(m): sys.exit('ovf_props.py: ' + m)


def set_disk_capacity(s, gb):
    """<Disk> 하나의 ovf:capacity 를 gb 로, 단위를 'byte * 2^30' 으로 바꾼다. 속성 순서와 무관하다.
    <Disk> 가 정확히 하나가 아니거나 capacity 가 정확히 한 번 바뀌지 않으면 멈춘다(조용히 20 GB 로 나가지 않도록)"""
    tags = re.findall(r'<(?:\w+:)?Disk\s[^>]*>', s)
    if len(tags) != 1: die('expected exactly one <Disk> element in the OVF, found %d' % len(tags))
    t = tags[0]
    t2, n = re.subn(r'(\sovf:capacity=")[^"]*(")', r'\g<1>%d\g<2>' % gb, t)
    if n != 1: die('Disk capacity not replaced (ovf:capacity matched %d times in %s)' % (n, t))
    if re.search(r'\sovf:capacityAllocationUnits="', t2):
        t2, n = re.subn(r'(\sovf:capacityAllocationUnits=")[^"]*(")', r'\g<1>byte * 2^30\g<2>', t2)
        if n != 1: die('Disk capacityAllocationUnits not replaced (%d) in %s' % (n, t))
    else: t2 = re.sub(r'(\sovf:capacity=")', r' ovf:capacityAllocationUnits="byte * 2^30"\g<1>', t2, count=1)
    s, n = re.subn(re.escape(t), lambda m: t2, s, count=1)
    if n != 1: die('Disk element could not be replaced')
    return s


DATA_FMT = 'http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized'


def vmdk_capacity(path):
    """내보낸 VMDK(streamOptimized · monolithicSparse)의 가상 크기(바이트): 머리(KDMV)의 capacity 와 내장 설명자의 RW 섹터 합.
    둘 중 하나라도 읽을 수 없으면 멈춘다. 반환 (머리 capacity, 설명자 RW 합)"""
    with open(path, 'rb') as fh:
        h = fh.read(512)
        if len(h) < 64 or h[:4] != b'KDMV': die('%s is not a sparse VMDK (no KDMV header); cannot check the OS disk size' % os.path.basename(path))
        cap, = struct.unpack_from('<Q', h, 12); dofs, dsz = struct.unpack_from('<QQ', h, 28)
        if not dofs or not dsz: die('%s has no embedded descriptor; cannot check the OS disk size' % os.path.basename(path))
        fh.seek(dofs * 512); desc = fh.read(dsz * 512).split(b'\0', 1)[0].decode('ascii', 'replace')
    rw = [int(x) for x in re.findall(r'^\s*(?:RW|RDONLY|NOACCESS)\s+(\d+)\s', desc, re.M)]
    if not rw: die('%s: the descriptor has no extent line (RW, RDONLY or NOACCESS); cannot check the OS disk size' % os.path.basename(path))
    return cap * 512, sum(rw) * 512


def check_os_disk(s, folder, gb):
    """C-OSDISK: OVA 의 OS 디스크는 정확히 gb GB 여야 한다(ff.OS_DISK_GB). OVF 의 <Disk> capacity 만 고치면 실제 VMDK(빌드 VM 의 디스크)가 더 클 때
    파티션이 OVF 크기 밖으로 나가 배포가 실패하거나 파일 시스템이 깨진다(200 GB 원본에서 실제로 발생). 파일 있는 <Disk> 마다 VMDK 머리 capacity ·
    설명자 RW 섹터 · OVF capacity 를 모두 대조하고 하나라도 다르면 OVA 를 만들기 전에 멈춘다"""
    want = int(gb) << 30; files = dict(re.findall(r'<File\s[^>]*?ovf:href="([^"]+)"[^>]*?ovf:id="([^"]+)"', s))
    ids = {v: k for k, v in files.items()}; n = 0
    for t in re.findall(r'<(?:\w+:)?Disk\s[^>]*>', s):
        ref = re.search(r'ovf:fileRef="([^"]+)"', t)
        if not ref: continue
        href = ids.get(ref.group(1))
        if not href: die('OVF disk fileRef %s has no <File>' % ref.group(1))
        cap, rw = vmdk_capacity(os.path.join(folder, href))
        m = re.search(r'ovf:capacity="(\d+)"', t); u = re.search(r'ovf:capacityAllocationUnits="byte \* 2\^(\d+)"', t)
        ovf = int(m.group(1)) << (int(u.group(1)) if u else 0) if m else None
        if not (cap == rw == ovf == want):
            die('OS disk size mismatch in %s: VMDK header %d GB, descriptor RW %d GB, OVF capacity %s GB, required %d GB (ff.OS_DISK_GB). '
                'Build from a source VM whose OS disk is exactly %d GB (RELEASING.md 3-3)' % (href, cap >> 30, rw >> 30, (ovf >> 30) if ovf is not None else '?', gb, gb))
        n += 1
    if n != 1: die('expected exactly one OS disk with a file in the OVF, found %d' % n)


def configs(ff):
    """배포 구성(DeploymentOption) 목록: 크기 등급 × 붙일 월드 수(1 · 2 · 3) + 각각의 AI assistant 구성(Tiny 제외).
    id: 1월드는 예전 이름 그대로(tiny · small · medium · large · xlarge, small-ai …), 2 · 3월드는 <등급>-w2 · <등급>-w3(-ai).
    값: cpu · ram(VM에 줄 양, ff.need) · data(데이터 디스크 기본 GB) · ai(AI 예약분 포함 여부)"""
    out = []
    for z in ff.ALL:
        k = z['key']
        for w in range(1, z['nsx'] + 1):
            c, m, d = ff.need(k, w); cid = k if w == 1 else '%s-w%d' % (k, w)
            out.append(dict(z, cfg=cid, w=w, cpu=c, ram=m, data=d, ai=0))
            if z['ai_cpu']: out.append(dict(z, cfg=cid + '-ai', w=w, cpu=c + ff.AI_CPU, ram=m + ff.AI_MEM_GB, data=d, ai=1))
    return out


def add_data_disks(s, cfgs):
    """두 번째 VMDK(데이터 디스크)를 넣는다. 파일 없는 빈 디스크(<Disk> 에 ovf:fileRef 없음)라 OVA 크기는 늘지 않고, 배포할 때 vCenter 가 thin 으로 만든다.
    배포 구성마다 기본 크기가 다르므로 크기마다 <Disk> 하나(diskId data-<GB>)와 그 크기를 쓰는 구성들을 ovf:configuration 에 적은 하드 디스크 <Item> 하나를 넣는다.
    OS 디스크 <Item>(ResourceType 17, AddressOnParent 0)을 본떠 같은 컨트롤러의 다음 자리(AddressOnParent 1)에 둔다. 조건이 맞지 않으면 멈춘다.
    cfgs: [(구성 id, GB)]"""
    by = {}
    for cid, gb in cfgs: by.setdefault(int(gb), []).append(cid)
    if not by: die('no deployment configurations for the data disk')
    disks = ''.join('<Disk ovf:capacity="%d" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="data-%d" ovf:format="%s"/>\n' % (gb, gb, DATA_FMT) for gb in sorted(by))
    s, n = re.subn(r'(</(?:\w+:)?DiskSection>)', lambda m: disks + m.group(1), s, count=1)
    if n != 1: die('the OVF has no DiskSection for the data disk')
    it = [x for x in re.findall(r'[ \t]*<Item(?:\s[^>]*)?>.*?</Item>\s*', s, re.S) if re.search(r'<rasd:ResourceType>17</rasd:ResourceType>', x)]
    if len(it) != 1: die('expected exactly one hard disk <Item> (the OS disk) in the OVF, found %d' % len(it))
    os_it = it[0]
    if not re.search(r'<rasd:HostResource>ovf:/disk/[^<]+</rasd:HostResource>', os_it): die('the OS disk <Item> has no HostResource ovf:/disk/...')
    ids = [int(x) for x in re.findall(r'<rasd:InstanceID>(\d+)</rasd:InstanceID>', s)]
    nid = max(ids or [0]) + 1; add = ''
    for gb in sorted(by):
        y = re.sub(r'^([ \t]*)<Item(?:\s[^>]*)?>', lambda m: '%s<Item ovf:configuration="%s">' % (m.group(1), ' '.join(by[gb])), os_it, count=1)
        y = re.sub(r'(<rasd:HostResource>)ovf:/disk/[^<]+', r'\g<1>ovf:/disk/data-%d' % gb, y)
        y = re.sub(r'(<rasd:InstanceID>)\d+', r'\g<1>%d' % nid, y)
        y = re.sub(r'(<rasd:ElementName>)[^<]*', r'\g<1>Hard disk 2 (data)', y)
        if re.search(r'<rasd:AddressOnParent>', y): y = re.sub(r'(<rasd:AddressOnParent>)\d+', r'\g<1>1', y)
        else: y = y.replace('</Item>', '<rasd:AddressOnParent>1</rasd:AddressOnParent></Item>', 1)
        add += y; nid += 1
    s = s.replace(os_it, os_it + add, 1)
    return s


HW = 'vmx-14'      # ESXi 6.7 이상. vmx-10 은 게스트에 AVX2 · BMI2 를 보이지 않아 내장 AI · 음성 실행기(llama.cpp · whisper.cpp)가 몇 배 느리다(실측)


def set_hw_version(s, hw=HW):
    """<vssd:VirtualSystemType>vmx-NN</...> 를 hw 로 바꾼다. 정확히 하나가 아니면 멈춘다(빌드 VM 의 옛 하드웨어 버전이 조용히 나가지 않게)"""
    s2, n = re.subn(r'(<(?:\w+:)?VirtualSystemType>)\s*vmx-\d+\s*(</(?:\w+:)?VirtualSystemType>)', lambda m: m.group(1) + hw + m.group(2), s)
    if n != 1: die('expected exactly one VirtualSystemType vmx-NN in the OVF, found %d' % n)
    return s2


def rename_refs(s, vm, new='lynceus'):
    """빌드 VM 이름(내보낸 파일 이름의 앞부분)을 결과 이름 lynceus 로 바꾼다. VM 이름과 상관없이 항상 바꾼다.
    바꾸는 곳은 속성 값으로 한정한다: 파일 참조(ovf:href="<vm>-…" · "<vm>.…"), VirtualSystem ovf:id, <Name>. 제품 이름 · 설명 · 배포 구성 글은
    건드리지 않는다(VM 이름이 Lynceus · Small-build 여도 "Lynceus Real-time …"이 바뀌지 않게)"""
    if vm == new: return s
    if len(vm) < 3: die('build VM name %r is too short to rename safely; rename the exported files to %s.* first' % (vm, new))
    v = re.escape(vm)
    s = re.sub(r'(ovf:href=")%s([-.][^"]*")' % v, lambda m: m.group(1) + new + m.group(2), s)
    s = re.sub(r'(<VirtualSystem\s[^>]*ovf:id=")%s(")' % v, lambda m: m.group(1) + new + m.group(2), s)
    s = re.sub(r'(<(?:\w+:)?Name>)%s(</(?:\w+:)?Name>)' % v, lambda m: m.group(1) + new + m.group(2), s)
    return s


def verify_refs(s, folder, ovf_path, new='lynceus'):
    """이름 바꾸기 결과 확인: OVF 파일 이름이 lynceus.ovf, OVF 의 vmdk 참조가 모두 lynceus-*.vmdk 이고 실제 파일과 같으며 lynceus-disk-0.vmdk 가 있다"""
    if os.path.basename(ovf_path) != new + '.ovf': die('OVF file name is %s, expected %s.ovf' % (os.path.basename(ovf_path), new))
    refs = re.findall(r'<File\s[^>]*ovf:href="([^"]+\.vmdk)"', s)
    bad = [r for r in refs if not r.startswith(new + '-')]
    if not refs or bad: die('OVF disk references are %s; expected only %s-*.vmdk' % (refs or 'none', new))
    if new + '-disk-0.vmdk' not in refs: die('OVF does not reference %s-disk-0.vmdk (found %s)' % (new, refs))
    have = sorted(os.path.basename(q) for q in glob.glob(os.path.join(folder, '*.vmdk')))
    if sorted(refs) != have: die('OVF disk references %s do not match the files in %s: %s' % (sorted(refs), folder, have))


def set_vm_name(s, ver):
    """VirtualSystem 의 <Name>(배포 마법사의 기본 VM 이름)을 Lynceus-<버전> 으로"""
    s, n = re.subn(r'(<VirtualSystem\s[^>]*>(?:(?!<VirtualSystem\s).)*?<(?:\w+:)?Name>)[^<]*(</(?:\w+:)?Name>)', lambda m: m.group(1) + 'Lynceus-' + ver + m.group(2), s, count=1, flags=re.S)
    if not n: die('the OVF has no VirtualSystem <Name> to set')
    return s


def check_version(s, ver, out=None, repo_version=None):
    """C5: 버전은 한 곳(저장소 VERSION)에서만 온다. OVF 의 ProductSection Version · FullVersion · VM 이름 · OVA 파일 이름이 모두 그 버전이고,
    다른 Lynceus 버전 번호(예: 원본 VM 이 배포된 1.0.0.0)가 OVF 어디에도 남지 않아야 한다. 아니면 멈춘다"""
    if not re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ver or ''): die('version %r is not a four-part Lynceus version' % ver)
    if repo_version is not None and repo_version != ver: die('version %s does not match the repository VERSION %s' % (ver, repo_version))
    ps = re.search(r'<(?:\w+:)?ProductSection\b.*?</(?:\w+:)?ProductSection>', s, re.S)
    if not ps: die('the OVF has no ProductSection')
    for tag in ('Version', 'FullVersion'):
        m = re.search(r'<(?:\w+:)?%s>([^<]*)</(?:\w+:)?%s>' % (tag, tag), ps.group(0))
        if not m or m.group(1).strip() != ver: die('ProductSection %s is %r, expected %s' % (tag, m and m.group(1), ver))
    nm = re.search(r'<VirtualSystem\s[^>]*>(?:(?!<VirtualSystem\s).)*?<(?:\w+:)?Name>([^<]*)<', s, re.S)
    if not nm or ver not in nm.group(1): die('the VM name %r does not carry version %s' % (nm and nm.group(1), ver))
    if re.search(r'<(?:\w+:)?Annotation(?:Section)?\b', s): die('the OVF still has a VM annotation')
    other = sorted({v for v in re.findall(r'(?<![\d.])1\.\d+\.\d+\.\d+(?![\d.])', s) if v != ver})
    if other: die('the OVF still names other Lynceus versions: %s' % ', '.join(other))
    if out is not None and os.path.basename(out) != 'Lynceus-%s.ova' % ver: die('OVA file name %s does not say version %s (expected Lynceus-%s.ova)' % (os.path.basename(out), ver, ver))


EXPORT_LEFTOVER = re.compile(r'(?i)\bUser:\s|\\Administrator\b|Administrator@|@vsphere\.local|Generated by VMware')


def strip_export_metadata(s):
    """vCenter 내보내기가 남긴 흔적을 OVF 에서 지운다:
    - XML 주석 전부(vCenter 가 내보낼 때 OVF 둘째 줄에 넣는 주석에 만든 프로그램 · 내보낸 계정과 도메인 · 시각이 들어 있다)
    - VM 메모(<Annotation>, <AnnotationSection>): 빌드 VM 의 메모가 고객 vCenter 의 VM 메모로 그대로 간다
    지운 뒤에도 계정 · 도메인 흔적(User: · \\Administrator · Administrator@ · @vsphere.local)이 남으면 멈춘다(조용히 출고되지 않게)"""
    s = re.sub(r'[ \t]*<!--.*?-->[ \t]*\r?\n?', '', s, flags=re.S)
    s = re.sub(r'[ \t]*<(\w+:)?AnnotationSection\b.*?</(\w+:)?AnnotationSection>\s*', '', s, flags=re.S)
    s = re.sub(r'[ \t]*<(\w+:)?Annotation\b[^>]*/>\s*', '', s)
    s = re.sub(r'[ \t]*<(\w+:)?Annotation\b[^>]*>.*?</(\w+:)?Annotation>\s*', '', s, flags=re.S)
    m = EXPORT_LEFTOVER.search(s)
    if m: die('OVF still carries export account text after cleanup: %r' % s[max(0, m.start() - 30):m.end() + 30])
    return s


def sha256(p):
    with open(p, 'rb') as fh: return hashlib.file_digest(fh, 'sha256').hexdigest()


def write_manifest(ovf, files):
    """OVF 를 고친 뒤 .mf 를 다시 쓴다(OVF · 디스크의 SHA256). 내보내기가 만든 옛 .mf(빌드 VM 이름)는 지운다. 쓴 뒤 다시 읽어 대조한다"""
    d = os.path.dirname(ovf); mf = re.sub(r'\.ovf$', '.mf', ovf)
    for old in glob.glob(os.path.join(glob.escape(d), '*.mf')):
        if os.path.abspath(old) != os.path.abspath(mf): os.remove(old)
    with open(mf, 'w') as fh: fh.write(''.join('SHA256(%s)= %s\n' % (os.path.basename(p), sha256(p)) for p in files))
    verify_manifest(mf)
    return mf


def verify_manifest(mf):
    """.mf 의 줄마다 같은 폴더의 파일을 다시 해시해 맞는지 확인한다. 줄이 없거나 하나라도 다르면 멈춘다"""
    d = os.path.dirname(mf); n = 0
    for ln in open(mf).read().splitlines():
        m = re.fullmatch(r'SHA256\(([^)]+)\)= ([0-9a-f]{64})', ln.strip())
        if not m: die('bad manifest line in %s: %r' % (mf, ln))
        if sha256(os.path.join(d, m.group(1))) != m.group(2): die('manifest hash mismatch for %s' % m.group(1))
        n += 1
    if not n: die('manifest %s is empty' % mf)
    return n


SCANNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tests', 'qa', 'test_payload_scan.py')


def gate_scan(out):
    """출고 검사: 만든 OVA(OVF · .mf · 디스크 grain 전체)를 tests/qa/test_payload_scan.py 로 검사한다.
    찾은 것이 있거나 검사기를 돌릴 수 없으면 OVA 를 <out>.rejected 로 바꾸고(.sha256 은 지운다) 멈춘다"""
    import subprocess
    rc = subprocess.call([sys.executable, '-I', SCANNER, out]) if os.path.isfile(SCANNER) else 2
    if rc != 0:
        os.replace(out, out + '.rejected')
        if os.path.exists(out + '.sha256'): os.remove(out + '.sha256')
        die('payload scan %s (exit %d): %s renamed to %s.rejected. Do not ship it; fix the build VM (deploy/seal.sh) and rebuild' % ('found lab-specific text' if rc == 1 else 'could not run', rc, out, out))
    if os.path.exists(out + '.rejected'): os.remove(out + '.rejected')      # 앞선 빌드가 남긴 거부본은 이번 결과와 헷갈리므로 지운다


def main():
    global ff
    ONLY = '--ovf-only' in sys.argv; sys.argv = [a for a in sys.argv if a != '--ovf-only']
    if len(sys.argv) < 4: die('usage: ovf_props.py <folder> <out.ova> <version> [--ovf-only]')
    d, out, ver = sys.argv[1:4]; F = glob.glob(d + '/**/*.ovf', recursive=True)
    if not F: die('no .ovf under %s' % d)
    f = F[0]; s = strip_export_metadata(open(f).read())
    PR =[('ip', 'string', 'IP address/Prefix (e.g. 10.0.0.10/24, blank for DHCP)', 'Network', 0), ('gateway', 'string', 'Gateway', 'Network', 0), ('dns', 'string', 'DNS servers (comma separated)', 'Network', 0), ('ntp', 'string', 'NTP servers (comma separated)', 'Network', 0), ('hostname', 'string', 'Host name', 'Network', 0), ('web_password', 'string', 'Web admin password (10 or more characters)', 'Passwords', 1), ('os_password', 'string', 'Console and SSH (ntsadmin) password (10 or more characters, at least 3 of lower case, upper case, digits and symbols, no character more than 3 times in a row, no colon)', 'Passwords', 1), ('root_password', 'string', 'root password for the VM console (10 or more characters, at least 3 of lower case, upper case, digits and symbols, no colon). SSH login as root stays off. Clear the password values in vApp Options after the first login', 'Passwords', 1)]
    ps, cat = '', ''
    for k, t, l, c, p in PR:
        if c != cat: ps += '<Category>%s</Category>\n' % c; cat = c
        ps += '<Property ovf:key="%s" ovf:type="%s"%s ovf:userConfigurable="true"><Label>%s</Label></Property>\n' % (k, t, ' ovf:password="true" ovf:qualifiers="MinLen(10)"' if p else ' ovf:value=""', l)
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app'))
    s = re.sub(r'<(\w+:)?ProductSection.*?</(\w+:)?ProductSection>', '', s, flags=re.S)
    # AI 구성 표시: 숨은 속성 ai_reserve(기본 0, AI 구성에서만 1 — OVF Property의 구성별 Value). nts-firstboot가 ovfEnv에서 읽는다.
    # 예전 방식(vmw:ExtraConfig ovf:configuration=…)은 vCenter CreateImportSpec이 구성을 가리지 않고 모든 구성에 넣었다(실측 2026-12-06: Small 배포에도 1 → Tiny로 판정)
    ps += '<Property ovf:key="ai_reserve" ovf:type="string" ovf:userConfigurable="false" ovf:value="0"><Label>AI assistant reserve</Label>%s</Property>\n' % ''.join('<Value ovf:value="1" ovf:configuration="%s"/>' % z['cfg'] for z in configs(__import__('ff')) if z['ai'])
    sec = '<ProductSection ovf:required="false"><Info>Lynceus</Info><Product>Lynceus Real-time Network Diagnostics</Product><Version>%s</Version><FullVersion>%s</FullVersion>\n%s</ProductSection>\n' % (ver, ver, ps)
    m = re.search(r'<VirtualHardwareSection[^>]*>', s); tag = m.group(0)
    s = s.replace(tag, re.sub(r'\s+ovf:transport="[^"]*"', '', tag)[:-1] + ' ovf:transport="com.vmware.guestInfo">', 1)
    # Form factor — 배포할 때 고르면 vCPU와 메모리가 정해진다
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app')); import ff
    # AI assistant 구성: 기본 크기 + 내장 AI 예약분(ff.AI_CPU · AI_MEM_GB). 한도는 기본 크기와 같다(Tiny에는 없다)
    # 등급 × 월드 수(1 · 2 · 3): 필요한 vCPU · 메모리 · 데이터 디스크는 고정분 + 월드 수 × 월드당(ff.need, docs/크기기준.md)
    CF = configs(ff)
    # 진단 어플라이언스에 필요 없는 장치는 넣지 않는다: 직렬 포트(21) · 병렬 포트(20) · 플로피(14) · CD/DVD(15, OVF 속성은 VMware Tools로 받는다). 원본 VM에 달려 있으면 OVA에 그대로 들어가
    # 배포한 VM에 '물리 직렬 포트 · 장치 없음' 경고가 붙었다(실측 2026-12-06)
    s = re.sub(r'[ \t]*<Item(?: [^>]*)?>(?:(?!</Item>).)*?<rasd:ResourceType>(?:14|15|20|21)</rasd:ResourceType>.*?</Item>\s*', '', s, flags=re.S)
    it = re.findall(r'[ \t]*<Item>.*?</Item>\s*', s, re.S); cpu = next(x for x in it if '<rasd:ResourceType>3</rasd:ResourceType>' in x); mem = next(x for x in it if '<rasd:ResourceType>4</rasd:ResourceType>' in x)
    for x, q in ((cpu, 1), (mem, 1024)):
        n = ''
        for z in CF:
            v = z['cpu'] if x is cpu else z['ram'] * 1024; y = x.replace('<Item>', '<Item ovf:configuration="%s">' % z['cfg'], 1); y = re.sub(r'(<rasd:VirtualQuantity>)\d+', r'\g<1>%d' % v, y); y = re.sub(r'(<rasd:ElementName>)[^<]*', r'\g<1>%s' % ('%d virtual CPU(s)' % v if x is cpu else '%dMB of memory' % v), y); n += y
        s = s.replace(x, n, 1)
    # 가상 디스크(thin): 데이터스토어는 쓴 만큼만 차지한다. 게스트는 부팅 때마다 OS 파티션과 데이터 디스크 파일 시스템을 늘린다(nts-firstboot)
    s = set_disk_capacity(s, ff.OS_DISK_GB)      # OS 디스크(첫 VMDK, 고정)
    s = add_data_disks(s, [(z['cfg'], z['data']) for z in CF])      # 데이터 디스크(두 번째 VMDK, 구성마다 기본 크기, 배포 뒤 키울 수 있다)
    s = set_hw_version(s)
    s = re.sub(r'<vmw:CoresPerSocket[^>]*>\d+</vmw:CoresPerSocket>\s*', '', s)
    def lab(z): return '%s%s%s (%d vCPU, %d GB)' % (z['name'], '' if z['w'] == 1 else ' · %d worlds' % z['w'], ' + AI Assistant' if z['ai'] else '', z['cpu'], z['ram'])
    def desc(z):
        w = '%d world%s (NSX instances with their vCenters)' % (z['w'], '' if z['w'] == 1 else 's')
        if z['ai']: return 'Same limits as %s with %s, plus resources for the built-in AI assistant. Data disk %d GB (can be enlarged later). Upload the model pack in Settings › AI Assistant after deployment.' % (z['name'], w, z['data'])
        return ('For %s. Per world: up to %s hosts, %s VMs, %s Edges, %s T1 gateways, %s segments, %s virtual servers, %d vCenter%s. %d concurrent live objects, %d GB of recordings. OS disk %d GB, data disk %d GB (can be enlarged later)'
                % (w, format(z['hosts'], ','), format(z['vms'], ','), format(z['edges'], ','), format(z['t1'], ','), format(z['segs'], ','), format(z['vs'], ','), z['vcs'], '' if z['vcs'] == 1 else 's', z['live'], z['recgb'], ff.OS_DISK_GB, z['data']))
    dep = '<DeploymentOptionSection><Info>Form factor</Info>\n' + ''.join('<Configuration ovf:id="%s"%s><Label>%s</Label><Description>%s</Description></Configuration>\n' % (z['cfg'], ' ovf:default="true"' if z['cfg'] == 'small' else '', lab(z), desc(z)) for z in CF) + '</DeploymentOptionSection>\n'
    s = re.sub(r'(<VirtualSystem[ >])', lambda m: dep + m.group(1), s, count=1)
    s = s.replace('</VirtualSystem>', sec + '</VirtualSystem>', 1); s = re.sub(r'<vmw:ExtraConfig[^>]*vmw:key="(guestinfo|nvram|migrate|pciBridge)[^>]*/>\s*', '', s); s = re.sub(r'<File ovf:href="[^"]*\.nvram"[^>]*/>\s*', '', s)
    # AI 구성 표시: 게스트가 guestinfo.lynceus.ai_reserve=1 을 읽고(nts-firstboot) 모델이 없어도 기본 크기로 판정한다(같은 12 vCPU 18 GB의 Medium과 구분)
    # (예전 ExtraConfig 표식은 넣지 않는다 — 위 ai_reserve 속성 참고)
    s = set_vm_name(s, ver)
    try: repo_ver = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'VERSION')).read().strip()
    except OSError: repo_ver = None
    check_version(s, ver, None if ONLY else out, repo_ver)
    if ONLY: open(f, 'w').write(s); print(f, 'updated (OVF only, no OVA)'); return
    vm = os.path.basename(f)[:-4]  # 빌드 VM 이름(nts-build, nts-build-2338 등) — 결과 파일 이름은 lynceus
    s = rename_refs(s, vm)
    for p in ([] if vm == 'lynceus' else glob.glob(os.path.dirname(f) + '/%s-*.vmdk' % glob.escape(vm))): os.rename(p, os.path.join(os.path.dirname(p), 'lynceus' + os.path.basename(p)[len(vm):]))
    for q in glob.glob(os.path.dirname(f) + '/*.vmdk'): s = re.sub(r'(<File ovf:href="%s"[^>]*ovf:size=")\d+' % re.escape(os.path.basename(q)), r'\g<1>%d' % os.path.getsize(q), s)  # 내보내기는 가상 디스크 크기를 적는다 — vSphere Client 진행률이 어긋난다
    nv = re.search(r'<File[^>]*nvram', s); assert not nv
    check_os_disk(s, os.path.dirname(f), ff.OS_DISK_GB)      # C-OSDISK: 실제 VMDK 크기 = OVF capacity = ff.OS_DISK_GB
    new_f = os.path.dirname(f) + '/lynceus.ovf'; verify_refs(s, os.path.dirname(f), new_f)
    if os.path.abspath(new_f) != os.path.abspath(f): os.remove(f)
    check_version(s, ver, out, repo_ver)      # 이름 바꾸기 뒤 다시(파일 참조에 옛 버전이 섞이지 않았는지)
    f = new_f; open(f, 'w').write(s)
    fs = [f] + sorted(glob.glob(os.path.dirname(f) + '/*.vmdk'))
    mf = write_manifest(f, fs)      # OVF 를 다시 쓴 뒤의 해시(내보내기가 만든 .mf 는 옛 OVF 기준이라 쓰지 않는다)
    with tarfile.open(out, 'w', format=tarfile.USTAR_FORMAT) as t:
        for p in [f, mf] + fs[1:]:
            i = t.gettarinfo(p, os.path.basename(p)); i.uid = i.gid = 0; i.uname = i.gname = ''; i.mode = 0o644
            with open(p, 'rb') as fh: t.addfile(i, fh)
    open(out + '.sha256', 'w').write('%s  %s\n' % (sha256(out), os.path.basename(out))); print(out, os.path.getsize(out) >> 20, 'MB')
    gate_scan(out)      # 찾은 것이 있으면 .rejected 로 바꾸고 멈춘다


if __name__ == '__main__':
    main()
