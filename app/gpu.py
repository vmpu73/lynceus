"""Compute device of the built-in AI: CPU or an NVIDIA GPU given to the VM by PCI passthrough (Settings › AI Assistant › Compute device).

Choice (conf 'compute'): auto (default) = GPU when every check below passes, otherwise CPU; cpu = always CPU; gpu = GPU, but when a
check fails the reason is shown and the CPU is used (the assistant never stays broken). The checks, in order (the first failing one is
the reason shown):
  pci       an NVIDIA display device (PCI vendor 10de, class 03xx) is on this VM                    /sys/bus/pci/devices (lspci as fallback)
  driver    the NVIDIA driver is installed for the running kernel                                  GPU driver pack record /var/lib/lynceus-gpu/driver.json, module files
  loaded    the nvidia kernel module is loaded (not nouveau)                                       /proc/driver/nvidia/version, /sys/module/nvidia
  vulkan    the Vulkan runtime is there: libvulkan.so.1 and the NVIDIA Vulkan ICD                  file system
  runtime   the GPU build of the AI runtime is installed (/opt/lynceus-llm-gpu, lynceus-llm-gpu.service)
  smi       nvidia-smi reaches the GPU (name, memory, driver version)                              GPU probe unit output
  vkdev     llama.cpp itself sees a Vulkan device of the GPU                                       GPU probe unit output (llama-server --list-devices)
  vram      free GPU memory holds the model file + 1.5 GB (8192-token context, compute buffers, driver)
  start     the GPU runtime started the last time it was tried (a failed start falls back to CPU until Re-check)
Lynceus runs without device access (PrivateDevices=yes), so nvidia-smi and the Vulkan device list come from the one-shot unit
lynceus-gpu-probe.service (user lynceus-llm, GPU devices only), which writes /run/lynceus-gpu/last/. Nothing here runs as root.

GPU driver pack: a signed package (.lup, kind 'driver', tools/sign_update.py driver) with the NVIDIA .deb files for one kernel.
The administrator uploads it here; it is verified (signature, every checksum) and pre-checked, then staged as
<data>/update/gpu-driver.lup. Install and Remove write a request and start lynceus-update.service (the same root applier as
Software Update; polkit allows nts to start that one unit). The applier verifies the pack again in its root-only spool and runs the
root-owned deploy/nvidia-driver-install.sh. Progress: /var/lib/lynceus-update/gpu-status.json. Every step is audited.
Test hooks: NT_GPU_ROOT (fake file system root), NT_UPD_ROOT (applier state folder), NT_GPU_PROBE_DIR."""
import hashlib, json, os, re, secrets, shutil, subprocess, time
import updpkg, verscheme

ROOT = os.environ.get('NT_GPU_ROOT', '')
GPU_BIN, GPU_UNIT, PROBE_UNIT, UPD_UNIT = '/opt/lynceus-llm-gpu/llama-server', 'lynceus-llm-gpu.service', 'lynceus-gpu-probe.service', 'lynceus-update.service'
UNIT_DIRS = ('/etc/systemd/system', '/lib/systemd/system')
DRV_STATE = '/var/lib/lynceus-gpu/driver.json'
INSTALLER = '/usr/local/lib/lynceus-update/nvidia-driver-install.sh'
CTX_MB = 1536      # GPU memory besides the weights: KV cache of the 8192-token context (~0.5 GB for a 7B GQA model), compute buffers, driver
PROBE_MAX_AGE = 60
MAX_PACK = 2 << 30
CHOICES = ('auto', 'cpu', 'gpu')
TITLES = {'pci': 'NVIDIA GPU on this VM', 'driver': 'NVIDIA driver installed', 'loaded': 'NVIDIA driver loaded', 'vulkan': 'Vulkan runtime',
          'runtime': 'GPU runtime (llama.cpp Vulkan)', 'smi': 'GPU reachable (nvidia-smi)', 'vkdev': 'Vulkan device seen by llama.cpp',
          'vram': 'GPU memory for the model', 'start': 'Last GPU start'}


def P(p): return ROOT + p
def upd_root(): return os.environ.get('NT_UPD_ROOT', '/var/lib/lynceus-update')
def probe_dir(): return os.environ.get('NT_GPU_PROBE_DIR') or P('/run/lynceus-gpu/last')


def _read(p, n=65536):
    try:
        with open(p, errors='replace') as f: return f.read(n)
    except OSError: return None


def kernel(): return (_read(P('/proc/sys/kernel/osrelease')) or '').strip() if ROOT else os.uname().release


# ── parsers (unit-tested with captured outputs) ──
def parse_lspci(text):
    """lspci -Dnn lines -> NVIDIA display devices. '0000:0b:00.0 3D controller [0302]: NVIDIA Corporation GA102GL [A10] [10de:2236] (rev a1)'"""
    out = []
    for l in (text or '').splitlines():
        m = re.match(r'^([0-9a-fA-F]{4}:)?([0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7])\s+(.*?)\s*\[(03[0-9a-fA-F]{2})\]:\s*(.*?)\s*\[10de:([0-9a-fA-F]{4})\]', l)
        if m: out.append({'addr': (m.group(1) or '0000:') + m.group(2), 'class': '0x' + m.group(4).lower() + '00', 'device': '0x' + m.group(6).lower(), 'name': m.group(5), 'driver': ''})
    return out


def pci_nvidia():
    """NVIDIA display devices (vendor 0x10de, class 0x03xxxx) from sysfs; lspci when sysfs is not there"""
    base = P('/sys/bus/pci/devices')
    if os.path.isdir(base):
        out = []
        for d in sorted(os.listdir(base)):
            v, c = (_read(os.path.join(base, d, 'vendor')) or '').strip(), (_read(os.path.join(base, d, 'class')) or '').strip()
            if v.lower() == '0x10de' and c.lower().startswith('0x03'):
                drv = ''
                try: drv = os.path.basename(os.readlink(os.path.join(base, d, 'driver')))
                except OSError: pass
                out.append({'addr': d, 'class': c, 'device': (_read(os.path.join(base, d, 'device')) or '').strip(), 'name': '', 'driver': drv})
        return out
    try: return parse_lspci(subprocess.run(['lspci', '-Dnn'], capture_output=True, text=True, timeout=5).stdout)
    except Exception: return []


def parse_smi(text):
    """nvidia-smi --query-gpu=index,pci.bus_id,name,memory.total,memory.used,memory.free,driver_version --format=csv,noheader,nounits"""
    out = []
    for l in (text or '').splitlines():
        p = [x.strip() for x in l.split(',')]
        if len(p) >= 7 and p[0].isdigit():
            try: out.append({'index': int(p[0]), 'bus': p[1], 'name': ','.join(p[2:len(p) - 4]).strip(), 'total_mb': int(float(p[-4])), 'used_mb': int(float(p[-3])), 'free_mb': int(float(p[-2])), 'driver': p[-1]})
            except ValueError: pass
    return out


def parse_devices(text):
    """llama-server --list-devices: '  Vulkan0: NVIDIA L4 (23034 MiB, 22758 MiB free)'"""
    out = []
    for l in (text or '').splitlines():
        m = re.match(r'^\s*(Vulkan\d{1,2}):\s*(.*?)\s*\((\d+) MiB,\s*(\d+) MiB free\)\s*$', l)
        if m: out.append({'id': m.group(1), 'name': m.group(2), 'total_mb': int(m.group(3)), 'free_mb': int(m.group(4))})
    return out


def parse_vulkaninfo(text):
    """vulkaninfo --summary: deviceName / deviceType / driverName per GPU"""
    out, cur = [], None
    for l in (text or '').splitlines():
        m = re.match(r'^\s*(deviceName|deviceType|driverName|driverInfo|vendorID)\s*=\s*(.*)$', l)
        if not m: continue
        if m.group(1) == 'vendorID': cur = {'vendor': m.group(2).strip()}; out.append(cur); continue
        if cur is None: cur = {}; out.append(cur)
        cur[m.group(1)] = m.group(2).strip()
    return out


def driver_info():
    st = None
    try: st = json.load(open(P(DRV_STATE)))
    except (OSError, ValueError): pass
    k = kernel()
    ver = ''
    t = _read(P('/proc/driver/nvidia/version'))
    if t:
        m = re.search(r'Kernel Module(?: for [^ ]+)?\s+([0-9][0-9.]+)', t); ver = m.group(1) if m else ''
    if not ver: ver = (_read(P('/sys/module/nvidia/version')) or '').strip()
    loaded = bool(t) or os.path.isdir(P('/sys/module/nvidia'))
    import glob      # Ubuntu linux-modules-nvidia: kernel/nvidia-<series>/nvidia.ko; DKMS: updates/dkms (no walk over all modules: this runs at every runtime start)
    md = P('/lib/modules/%s' % k)
    mods = bool(glob.glob(md + '/kernel/nvidia*/nvidia.ko*') or glob.glob(md + '/updates/dkms/nvidia.ko*') or glob.glob(md + '/kernel/drivers/video/nvidia.ko*'))
    smi_bin = any(os.path.exists(P(x)) for x in ('/usr/bin/nvidia-smi', '/usr/local/bin/nvidia-smi'))
    return {'pack': st, 'kernel': k, 'module_files': mods, 'smi_installed': smi_bin, 'loaded': loaded, 'version': ver,
            'nouveau': os.path.isdir(P('/sys/module/nouveau')), 'installed': bool(mods or (st and st.get('kernel') == k))}


def vulkan_info():
    lib = any(os.path.exists(P(d + '/libvulkan.so.1')) for d in ('/usr/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu', '/usr/lib64', '/usr/lib'))
    icd = any(os.path.exists(P(d + '/nvidia_icd.json')) for d in ('/usr/share/vulkan/icd.d', '/etc/vulkan/icd.d'))
    return {'loader': lib, 'nvidia_icd': icd}


def runtime_info():
    unit = any(os.path.exists(P(d + '/' + GPU_UNIT)) for d in UNIT_DIRS)
    probe = any(os.path.exists(P(d + '/' + PROBE_UNIT)) for d in UNIT_DIRS)
    ver = (_read(P('/opt/lynceus-llm-gpu/VERSION')) or '').strip()
    return {'installed': os.path.exists(P(GPU_BIN)) and unit, 'binary': os.path.exists(P(GPU_BIN)), 'unit': unit, 'probe_unit': probe, 'version': ver}


def read_probe():
    d = probe_dir()
    t = _read(os.path.join(d, 'time'))
    if t is None: return None
    def rc(n):
        v = (_read(os.path.join(d, n + '.rc')) or '').strip()
        return int(v) if v.lstrip('-').isdigit() else None
    smi, dev, vk = _read(os.path.join(d, 'smi.txt')) or '', _read(os.path.join(d, 'devices.txt')) or '', _read(os.path.join(d, 'vulkan.txt'))
    try: tt = float(t.strip())
    except ValueError: tt = 0
    return {'t': tt, 'smi_rc': rc('smi'), 'smi': parse_smi(smi), 'smi_text': smi.strip()[:600], 'dev_rc': rc('devices'), 'devices': parse_devices(dev), 'dev_text': dev.strip()[-1200:],
            'vulkaninfo': parse_vulkaninfo(vk) if vk else None}


def run_probe(timeout=90):
    """Start the probe one-shot (polkit: nts may start it). Returns '' or an error"""
    try:
        r = subprocess.run(['systemctl', '--no-ask-password', 'start', PROBE_UNIT], capture_output=True, text=True, timeout=timeout)
        return '' if r.returncode == 0 else ((r.stderr or r.stdout).strip()[:300] or 'systemctl exit %d' % r.returncode)
    except Exception as e: return str(e)[:300]


def collect(probe=True, force=False, runner=run_probe):
    """Everything the decision needs. Runs the probe unit only when the cheap checks pass (on a VM without GPU nothing is started)"""
    o = {'pci': pci_nvidia(), 'driver': driver_info(), 'vulkan': vulkan_info(), 'runtime': runtime_info(), 'probe': None, 'probe_error': ''}
    cheap_ok = o['pci'] and o['driver']['loaded'] and o['runtime']['installed'] and o['runtime']['probe_unit']
    if probe and cheap_ok:
        pr = read_probe()
        if force or not pr or time.time() - pr['t'] > PROBE_MAX_AGE:
            o['probe_error'] = runner() or ''
            pr = read_probe()
        o['probe'] = pr
    elif cheap_ok: o['probe'] = read_probe()
    return o


def _first(s, n=160):
    s = (s or '').strip().splitlines()
    return (s[-1] if s else '')[:n]


def decide(choice, info, need_mb=0, failed='', active_gpu=False):
    """-> {'device': 'gpu'|'cpu', 'choice', 'reason', 'code', 'checks': [...], 'gpu': {...}|None, 'vk_device': 'VulkanN'|''}
    need_mb: GPU memory the model needs (file size + CTX_MB). active_gpu: the GPU runtime is running now (its own use is in 'used')"""
    choice = choice if choice in CHOICES else 'auto'
    C = []; gpu = None; vk = ''
    def add(i, ok, detail): C.append({'id': i, 'title': TITLES[i], 'ok': bool(ok), 'detail': detail})
    pci, drv, vul, rt, pr = info.get('pci') or [], info.get('driver') or {}, info.get('vulkan') or {}, info.get('runtime') or {}, info.get('probe')
    k = drv.get('kernel', '')
    add('pci', pci, ('%d device(s): %s' % (len(pci), ', '.join('%s %s%s' % (d['addr'], d.get('device') or '', (' (%s)' % d['driver']) if d.get('driver') else '') for d in pci))) if pci else 'No NVIDIA GPU (PCI vendor 10de) on this VM')
    pk = drv.get('pack') or {}
    if drv.get('installed'): add('driver', True, 'NVIDIA %s%s' % (pk.get('driver') or drv.get('version') or '', ' (GPU driver pack, kernel %s)' % pk['kernel'] if pk.get('kernel') else ''))
    elif pk.get('kernel') and pk['kernel'] != k: add('driver', False, 'The NVIDIA driver was installed for kernel %s; this appliance now runs kernel %s. Upload a GPU driver pack built for %s' % (pk['kernel'], k, k))
    else: add('driver', False, 'NVIDIA driver not installed. Upload the GPU driver pack below')
    if drv.get('loaded'): add('loaded', True, 'nvidia module %s loaded' % (drv.get('version') or ''))
    elif drv.get('nouveau'): add('loaded', False, 'NVIDIA driver not loaded: the nouveau driver holds the GPU. Restart the VM after installing the GPU driver pack')
    elif pk.get('reboot_required'): add('loaded', False, 'NVIDIA driver installed but not loaded. Restart the VM')
    else: add('loaded', False, 'NVIDIA driver not loaded' + (' (check Secure Boot and the VM settings in the installation guide)' if drv.get('installed') else ''))
    miss = [x for x, y in (('libvulkan1', vul.get('loader')), ('NVIDIA Vulkan ICD', vul.get('nvidia_icd'))) if not y]
    add('vulkan', not miss, 'libvulkan.so.1 and the NVIDIA Vulkan ICD are installed' if not miss else 'Vulkan runtime missing: %s (installed by the GPU driver pack)' % ', '.join(miss))
    add('runtime', rt.get('installed'), ('llama.cpp Vulkan build %s' % rt.get('version', '')).strip() if rt.get('installed') else 'GPU runtime not installed: this Lynceus package has no Vulkan build of llama.cpp (/opt/lynceus-llm-gpu)')
    pre = all(c['ok'] for c in C)
    if pre:
        if not pr: add('smi', False, 'The GPU probe did not run%s' % (': ' + info['probe_error'] if info.get('probe_error') else ''))
        else:
            sm = pr.get('smi') or []
            add('smi', pr.get('smi_rc') == 0 and sm, ('%s · %d MiB · driver %s' % (sm[0]['name'], sm[0]['total_mb'], sm[0]['driver'])) if sm and pr.get('smi_rc') == 0 else 'nvidia-smi cannot reach the GPU: %s' % (_first(pr.get('smi_text')) or 'exit %s' % pr.get('smi_rc')))
            dv = [d for d in pr.get('devices') or [] if 'llvmpipe' not in d['name'].lower()]
            nv = [d for d in dv if 'nvidia' in d['name'].lower()] or dv
            if nv:
                best = max(nv, key=lambda d: d['free_mb']); vk = best['id']
                add('vkdev', True, '%s: %s (%d MiB, %d MiB free)' % (best['id'], best['name'], best['total_mb'], best['free_mb']))
                s0 = next((x for x in sm if best['name'] and (x['name'] in best['name'] or best['name'] in x['name'])), sm[0] if sm else {})
                gpu = {'name': best['name'] or s0.get('name', ''), 'total_mb': s0.get('total_mb') or best['total_mb'], 'free_mb': s0.get('free_mb', best['free_mb']) if s0 else best['free_mb'],
                       'used_mb': s0.get('used_mb'), 'driver': s0.get('driver') or drv.get('version', ''), 'vk': best['id'], 'bus': s0.get('bus', '')}
                avail = gpu['total_mb'] if active_gpu else min(best['free_mb'], gpu['free_mb'] if gpu['free_mb'] is not None else best['free_mb'])
                if need_mb: add('vram', avail >= need_mb, '%s needed (model %s + context and buffers %s), %s %s' % (_gb(need_mb), _gb(need_mb - CTX_MB), _gb(CTX_MB), _gb(avail), 'on the GPU' if active_gpu else 'free on the GPU')
                                if avail >= need_mb else 'GPU memory too small: the model needs %s (model %s + context and buffers %s), the GPU has %s free of %s' % (_gb(need_mb), _gb(need_mb - CTX_MB), _gb(CTX_MB), _gb(avail), _gb(gpu['total_mb'])))
            else: add('vkdev', False, 'llama.cpp sees no Vulkan GPU: %s' % (_first(pr.get('dev_text')) or 'exit %s' % pr.get('dev_rc')))
    if failed: add('start', False, 'The GPU runtime failed to start: %s. Select Re-check to try the GPU again' % failed)
    bad = next((c for c in C if not c['ok']), None)
    if not gpu and pre:
        sm = (pr or {}).get('smi') or []
        if sm: gpu = {'name': sm[0]['name'], 'total_mb': sm[0]['total_mb'], 'free_mb': sm[0]['free_mb'], 'used_mb': sm[0]['used_mb'], 'driver': sm[0]['driver'], 'vk': '', 'bus': sm[0]['bus']}
    if choice == 'cpu': dev, reason, code = 'cpu', 'CPU selected in Settings', 'chosen'
    elif bad: dev, reason, code = 'cpu', bad['detail'] if bad['id'] != 'pci' else 'No NVIDIA GPU (PCI vendor 10de) on this VM', bad['id']
    else: dev, reason, code = 'gpu', '', ''
    if choice == 'gpu' and dev == 'cpu': reason = 'GPU selected but not usable, using the CPU: %s' % reason
    return {'device': dev, 'choice': choice, 'reason': reason, 'code': code, 'checks': C, 'gpu': gpu, 'vk_device': vk if dev == 'gpu' else vk or ''}


def _gb(mb): return '%.1f GB' % (mb / 1024.0)


def summary(d):
    """One line for the screen: 'Using GPU: NVIDIA L4, 24.0 GB' or 'Using CPU: <reason>'"""
    if d['device'] == 'gpu' and d.get('gpu'): return 'Using GPU: %s, %s' % (d['gpu']['name'], _gb(d['gpu']['total_mb']))
    return 'Using CPU: %s' % d['reason'] if d.get('reason') else 'Using CPU'


class Gpu:
    """Owned by ai.Assistant (ai.gpu). rt = ai.Runtime (model folder, unit state)"""
    def __init__(self, store, rt, conf):
        self.s, self.rt, self.conf = store, rt, conf
        self.failed = ''; self.last = None; self.t_last = 0
        self.dir = os.path.join(store.root, 'update'); os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.inc = os.path.join(self.dir, 'incoming'); os.makedirs(self.inc, mode=0o700, exist_ok=True)

    def need_mb(self):
        try: return int(os.path.getsize(self.rt.model_path()) / 2 ** 20) + CTX_MB
        except OSError: return 0

    def choice(self): return (self.conf() or {}).get('compute', 'auto')

    def evaluate(self, probe=True, force=False):
        info = collect(probe=probe, force=force)
        d = decide(self.choice(), info, self.need_mb(), self.failed, active_gpu=getattr(self.rt, 'active_dev', '') == 'gpu')
        d['summary'] = summary(d); d['t'] = time.time(); self.last, self.t_last = dict(d, info=info), time.time()
        return d

    def pick(self):
        """Called by Runtime before it starts: -> ('gpu', 'VulkanN') or ('cpu', reason). Writes the device file the GPU unit reads"""
        if self.choice() == 'cpu': return 'cpu', 'CPU selected in Settings'
        d = self.evaluate(probe=True)
        if d['device'] != 'gpu': return 'cpu', d['reason']
        try:
            p = os.path.join(self.rt.dir, 'gpu-device'); t = p + '.tmp'
            with open(t, 'w') as f: f.write(d['vk_device'] or 'Vulkan0')
            os.chmod(t, 0o640); os.replace(t, p)
        except OSError: pass
        return 'gpu', d['vk_device'] or 'Vulkan0'

    def start_failed(self, msg):
        self.failed = (msg or 'it stopped while loading the model')[:300]
        try: self.s.audit('system', 'ai.gpu.fallback', reason=self.failed[:200])
        except Exception: pass

    def recheck(self, who):
        self.failed = ''; d = self.evaluate(probe=True, force=True)
        self.s.audit(who, 'ai.gpu.recheck', device=d['device'], reason=d['reason'][:200], gpu=(d.get('gpu') or {}).get('name', ''))
        return self.status()

    # ── driver pack ──
    @property
    def staged(self): return os.path.join(self.dir, 'gpu-driver.lup')
    @property
    def staged_meta(self): return os.path.join(self.dir, 'gpu-driver.json')

    def run_status(self):
        try:
            with open(os.path.join(upd_root(), 'gpu-status.json')) as f: return json.load(f)
        except (OSError, ValueError): return None

    def busy(self):
        for n in ('status.json', 'gpu-status.json'):
            try: st = json.load(open(os.path.join(upd_root(), n)))
            except (OSError, ValueError): continue
            if st.get('state') in ('queued', 'running') and time.time() - (st.get('t_upd') or st.get('t0') or 0) < 3600: return True
        return False

    def updater(self):
        unit = any(os.path.exists(os.path.join(d, UPD_UNIT)) for d in UNIT_DIRS)
        rule = os.path.exists('/usr/local/lib/lynceus-update/polkit-ok')
        inst = os.path.exists(INSTALLER)
        ok = unit and rule and inst
        return {'installed': ok, 'why': '' if ok else 'The driver installer is not available on this appliance (%s). Update Lynceus to a version with GPU support' % ', '.join(x for x, y in (('update unit', unit), ('polkit rule', rule), ('nvidia-driver-install.sh', inst)) if not y)}

    def staged_info(self):
        try: m = json.load(open(self.staged_meta))
        except (OSError, ValueError): return None
        return m if os.path.exists(self.staged) else None

    def precheck_upload(self, n):
        if n and n > MAX_PACK: raise updpkg.Refused('too_large', 'The driver pack is larger than %d GB' % (MAX_PACK >> 30))
        free = shutil.disk_usage(self.s.root).free
        if n and free - 2 * n < updpkg.MINFREE: raise updpkg.Refused('disk', 'Not enough disk space to receive and check the driver pack: %s needed, %s free' % (updpkg.fbytes(2 * n + updpkg.MINFREE), updpkg.fbytes(free)))
        if self.busy(): raise updpkg.Refused('busy', 'An update or a driver installation is running. Wait until it finishes')

    def begin(self):
        p = os.path.join(self.inc, secrets.token_hex(8) + '.part')
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600); return {'p': p, 'f': os.fdopen(fd, 'wb'), 'n': 0, 'h': hashlib.sha256()}

    def write(self, u, b):
        u['n'] += len(b)
        if u['n'] > MAX_PACK: raise updpkg.Refused('too_large', 'The driver pack is larger than %d GB' % (MAX_PACK >> 30))
        if shutil.disk_usage(self.s.root).free < updpkg.MINFREE: raise updpkg.Refused('disk', 'The disk would have less than 1 GB free. The upload was stopped')
        u['f'].write(b); u['h'].update(b)

    def abort(self, u):
        try: u['f'].close()
        except Exception: pass
        try: os.unlink(u['p'])
        except OSError: pass

    def checks(self, man):
        d = man.get('driver') or {}; k = kernel(); C = []
        def add(i, t, ok, detail): C.append({'id': i, 'title': t, 'state': 'pass' if ok else 'fail', 'detail': detail})
        add('kind', 'Package type', man.get('kind') == 'driver', 'GPU driver pack: NVIDIA %s (%s), %d packages' % (d.get('version', '?'), d.get('series', '?'), len(d.get('packages') or [])) if man.get('kind') == 'driver' else 'This is not a GPU driver pack (it is a Lynceus %s package; use Administration › Software Update)' % man.get('kind'))
        add('kernel', 'Kernel', d.get('kernel') == k, 'Built for kernel %s, this appliance runs %s' % (d.get('kernel'), k) if d.get('kernel') == k else 'The pack is for kernel %s; this appliance runs kernel %s. Use a driver pack built for %s (tools/fetch_nvidia_debs.sh)' % (d.get('kernel'), k, k))
        pci = pci_nvidia()
        add('pci', 'NVIDIA GPU on this VM', bool(pci), '%d NVIDIA device(s) on PCI' % len(pci) if pci else 'No NVIDIA GPU (PCI vendor 10de) on this VM. Add the GPU as a PCI passthrough device in vSphere first')
        u = self.updater(); add('installer', 'Driver installer', u['installed'], 'Installed (root applier lynceus-update.service)' if u['installed'] else u['why'])
        try: vmin = verscheme.meets_min(getattr(self.s, 'version', '') or '99.0.0.0', man.get('min_from') or '')      # a pack built with an earlier-numbering min_from (2.0.0) is met by every 1.0.0.0+
        except ValueError: vmin = True
        if not vmin: add('version', 'Lynceus version', False, 'The pack needs Lynceus %s or later' % man.get('min_from'))
        return {'checks': C, 'ok': all(c['state'] == 'pass' for c in C)}

    def finish(self, u, name, who):
        u['f'].close()
        try: man = updpkg.verify_file(u['p'])
        except updpkg.Refused as e:
            self.abort(u); self.s.audit(who, 'ai.gpu.driver.upload', file=name[:120], size=u['n'], ok=False, code=e.code, error=str(e)[:300]); e.audited = True; raise
        if man.get('kind') != 'driver':
            self.abort(u); e = updpkg.Refused('wrong_kind', 'This is a Lynceus %s package, not a GPU driver pack. Use Administration › Software Update' % man.get('kind'))
            self.s.audit(who, 'ai.gpu.driver.upload', file=name[:120], size=u['n'], ok=False, code=e.code); e.audited = True; raise e
        sha = u['h'].hexdigest(); pc = self.checks(man); d = man['driver']
        meta = {'name': name[:200], 'size': u['n'], 'sha256': sha, 't': time.time(), 'who': who, 'precheck': pc, 'key_id': man.get('key_id'), 'files': len(man['files']),
                'driver': {k: d.get(k) for k in ('vendor', 'series', 'version', 'kernel', 'source')}, 'packages': len(d.get('packages') or []), 'notes': man.get('notes')}
        os.replace(u['p'], self.staged)
        with open(self.staged_meta + '.tmp', 'w') as f: json.dump(meta, f)
        os.replace(self.staged_meta + '.tmp', self.staged_meta)
        self.s.audit(who, 'ai.gpu.driver.upload', file=name[:120], size=u['n'], sha256=sha, ok=True, version=d.get('version'), kernel=d.get('kernel'), key_id=man.get('key_id'), precheck=pc['ok'], fail=[c['id'] for c in pc['checks'] if c['state'] == 'fail'])
        return meta

    def discard(self, who):
        m = self.staged_info()
        for p in (self.staged, self.staged_meta):
            try: os.unlink(p)
            except OSError: pass
        self.s.audit(who, 'ai.gpu.driver.discard', version=((m or {}).get('driver') or {}).get('version'))

    def _start(self, req):
        if self.busy(): raise updpkg.Refused('busy', 'An update or a driver installation is running. Wait until it finishes')
        u = self.updater()
        if not u['installed']: raise updpkg.Refused('no_updater', u['why'])
        p = os.path.join(self.dir, 'request.json')
        with open(p + '.tmp', 'w') as f: json.dump(req, f)
        os.chmod(p + '.tmp', 0o600); os.replace(p + '.tmp', p)
        r = subprocess.run(['systemctl', '--no-ask-password', 'start', '--no-block', UPD_UNIT], capture_output=True, text=True, timeout=30)
        if r.returncode: raise updpkg.Refused('no_updater', 'Could not start the installer service: %s' % ((r.stderr or r.stdout).strip()[:300] or 'systemctl exit %d' % r.returncode))

    def install(self, who):
        m = self.staged_info()
        if not m: raise updpkg.Refused('none', 'No GPU driver pack is uploaded')
        man = updpkg.verify_file(self.staged, deep=False)
        pc = self.checks(man); m['precheck'] = pc
        if not pc['ok']: raise updpkg.Refused('precheck', 'The pre-check failed: %s' % '; '.join(c['detail'] for c in pc['checks'] if c['state'] == 'fail'))
        rid = time.strftime('%Y%m%d%H%M%S') + secrets.token_hex(3)
        self.s.audit(who, 'ai.gpu.driver.install.request', id=rid, version=m['driver'].get('version'), kernel=m['driver'].get('kernel'), sha256=m['sha256'])
        self._start({'id': rid, 'action': 'driver-install', 'who': who, 'sha256': m['sha256'], 't': time.time()}); self.s.put('gpu_drv_run', rid)
        return rid

    def remove(self, who):
        rid = time.strftime('%Y%m%d%H%M%S') + secrets.token_hex(3)
        self.s.audit(who, 'ai.gpu.driver.remove.request', id=rid, version=((driver_info().get('pack') or {}).get('driver')))
        self._start({'id': rid, 'action': 'driver-remove', 'who': who, 't': time.time()}); self.s.put('gpu_drv_run', rid)
        return rid

    def sync(self):
        """Audit a finished driver run once (the applier writes gpu-status.json)"""
        st = self.run_status()
        if not st or st.get('state') not in ('done', 'failed') or not re.fullmatch(r'[0-9a-f]{14,24}', str(st.get('id', ''))): return st
        if self.s.get('gpu_drv_synced') == st['id']: return st
        who = str(st.get('who') or 'system')[:64]
        for s_ in st.get('steps') or []: self.s.audit(who, 'ai.gpu.driver.step', id=st['id'], step=s_.get('id'), state=s_.get('state'), detail=str(s_.get('detail') or '')[:200])
        self.s.audit(who, 'ai.gpu.driver.result', id=st['id'], action=st.get('action'), result=st['state'], message=str(st.get('message') or '')[:300])
        self.s.put('gpu_drv_synced', st['id'])
        if st.get('action') == 'driver-install' and st['state'] == 'done':
            m = self.staged_info()
            if m and m.get('sha256') == st.get('sha256'):
                for p in (self.staged, self.staged_meta):
                    try: os.unlink(p)
                    except OSError: pass
        self.failed = ''      # the GPU state changed: try it again on the next start
        return st

    def status(self, probe=True):
        st = self.sync()
        d = self.evaluate(probe=probe)      # probe=False: uses the last probe output only (no unit started)
        info = (self.last or {}).get('info') or {}
        drv = info.get('driver') or {}
        return {'choice': self.choice(), 'device': d['device'], 'reason': d['reason'], 'code': d['code'], 'summary': d['summary'], 'checks': d['checks'], 'gpu': d.get('gpu'),
                'vk_device': d.get('vk_device', ''), 'in_use': getattr(self.rt, 'active_dev', '') or '', 'failed': self.failed,
                'driver': {'installed': drv.get('installed'), 'loaded': drv.get('loaded'), 'version': drv.get('version') or ((drv.get('pack') or {}).get('driver') or ''),
                           'kernel': drv.get('kernel'), 'pack': {k: (drv.get('pack') or {}).get(k) for k in ('driver', 'series', 'kernel', 'reboot_required', 't')} if drv.get('pack') else None},
                'vulkan_devices': ((info.get('probe') or {}).get('devices') or []), 'runtime': info.get('runtime'), 'need_mb': self.need_mb(),
                'pack': self.staged_info(), 'run': st, 'updater': self.updater(), 'kernel': kernel()}


def routes(app, need, ai):
    """ai.routes() calls this: /api/ai/gpu (admin)"""
    import asyncio
    from aiohttp import web
    g = ai.gpu
    def off(f, *a): return asyncio.get_running_loop().run_in_executor(None, f, *a)
    def bad(e, code=400): return web.json_response({'error': str(e), 'code': getattr(e, 'code', '')}, status=code)

    @need('admin')
    async def get(r): return web.json_response(await off(g.status, r.query.get('probe', '1') != '0'))

    @need('admin')
    async def recheck(r): return web.json_response(await off(g.recheck, r['u']['name']))

    @need('admin')
    async def upload(r):
        """Raw body (like the model pack upload): ?name=<file name>"""
        name = (r.query.get('name') or 'driver.lup')[:200]
        if not name.lower().endswith('.lup'): return bad(ValueError('Select a GPU driver pack (.lup file)'))
        try: await off(g.precheck_upload, r.content_length or 0)
        except updpkg.Refused as e: g.s.audit(r['u']['name'], 'ai.gpu.driver.upload', ok=False, code=e.code, error=str(e)[:300]); return bad(e)
        u = await off(g.begin)
        try:
            async for b in r.content.iter_chunked(1 << 20): await off(g.write, u, b)
            m = await off(g.finish, u, name, r['u']['name'])
        except updpkg.Refused as e:
            g.abort(u)
            if not getattr(e, 'audited', False): g.s.audit(r['u']['name'], 'ai.gpu.driver.upload', ok=False, code=e.code, error=str(e)[:300])
            return bad(e)
        except BaseException:
            g.abort(u); raise
        return web.json_response(m)

    @need('admin')
    async def act(r):
        b = await r.json(); op = r.match_info['op']
        if op in ('install', 'remove') and not b.get('confirm'): return bad(ValueError('Confirm first'))
        try:
            if op == 'install': return web.json_response({'id': await off(g.install, r['u']['name'])})
            if op == 'remove': return web.json_response({'id': await off(g.remove, r['u']['name'])})
            if op == 'discard': await off(g.discard, r['u']['name']); return web.json_response({'ok': True})
        except updpkg.Refused as e: return bad(e)
        return bad(ValueError('Invalid request'))

    app.router.add_get('/api/ai/gpu', get); app.router.add_post('/api/ai/gpu/recheck', recheck); app.router.add_post('/api/ai/gpu/driver', upload)
    app.router.add_post('/api/ai/gpu/driver/{op:install|remove|discard}', act)
