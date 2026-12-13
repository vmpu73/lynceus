"""Voice input — 오프라인 음성 입력. 브라우저가 녹음한 16 kHz 모노 WAV를 어플라이언스 안의 whisper.cpp whisper-server(MIT)로 받아 적는다.

원칙
- 인터넷을 쓰지 않는다. 브라우저 Web Speech API(Chrome은 음성을 Google로 보낸다)를 쓰지 않는다.
- 실행기: /opt/lynceus-voice/whisper-server, systemd lynceus-voice.service, 127.0.0.1:8082(IPAddressAllow=localhost).
  업로드된 모델 파일(신뢰할 수 없는 입력)을 해석하므로 nts가 아니라 전용 사용자 lynceus-voice로 돌고, /var/lib/nsx-troubleshooter(app.db · secret.key)는 보지 못한다.
  낮은 우선순위(Nice · CPUWeight)로, 필요할 때 시작하고 쉬면 멈춘다(AI와 같은 polkit 방식, start · stop만).
- 모델 폴더: 어플라이언스는 /var/lib/lynceus-voice-models(소유 nts, 그룹 lynceus-voice, 2750). current.bin만 0640, 나머지는 0600.
- 모델은 OVA에 넣지 않는다. 관리자가 음성 팩(ggml 모델 .bin + model.json + LICENSE.txt)을 Settings › Voice input 에서 올린다. 기본 꺼짐.
- 음성은 메모리에서만 처리하고 루프백 HTTP로 실행기에 넘긴 뒤 버린다. 디스크(앱 데이터 폴더 포함)에 쓰지 않는다. 받아 적은 글도 저장하지 않는다.
- 감사: voice.transcribe 에 음성 길이 · 처리 시간 · 성공 여부만 남긴다(음성 · 글 없음).
- 사용자마다 분당 10건 · 동시에 1건, 어플라이언스 전체 동시 2건(실행기는 한 번에 하나씩 처리한다).
- 실시간 미리보기(부분 변환, partial=1): 녹음 중 지금까지의 음성을 줄인 audio_ctx로 빠르게 변환한다. 사용자마다 동시에 1건 · 분당 40건,
  실행기가 다른 요청(최종 변환 · 다른 사용자의 미리보기)을 처리 중이거나 아직 모델을 읽는 중이면 기다리지 않고 건너뛴다(skipped).
  최종 변환이 언제나 먼저다. 감사 로그는 최종 변환 1건만 남긴다(부분 변환은 남기지 않는다).
- 환각 억제: 말소리 구간(20 ms 프레임 RMS)이 0.25초보다 짧으면 실행기를 부르지 않는다. 결과에서 같은 덩어리 반복(これこれこれこれ),
  인식 힌트 목록을 그대로 읊은 문장, ko · en 인식에 섞인 일본어 가나를 버린다.
의존성: 표준 라이브러리 + aiohttp(이미 사용 중)."""
import packerr
import asyncio, collections, hashlib, http.client, json, os, re, shutil, socket, struct, threading, time, urllib.parse
from aiohttp import web

ROLES = {'viewer': 1, 'operator': 2, 'admin': 3}
DEF = {'enabled': 0, 'lang': 'ui', 'hotkey': 'alt+space', 'idle_min': 10, 'prompt': ''}
LANGS = ('ui', 'auto', 'en', 'ko')
# 음성 입력 키. 'mod' = macOS Command, 그 밖 Ctrl. mod+i · mod+alt+v 는 VS Code의 받아쓰기 키(Chat · Editor)와 같다.
# 'custom:' 은 사용자가 Settings에서 눌러 기록한 조합(수정 키 + KeyboardEvent.code)
HOTKEYS = ('alt+space', 'ctrl+shift+space', 'mod+i', 'mod+alt+v')
HK_CUSTOM = re.compile(r'^custom:(ctrl\+)?(alt\+)?(shift\+)?(meta\+)?(Space|Key[A-Z]|Digit[0-9]|F[1-9]|F1[0-2]|Backquote|Period|Comma|Slash|Semicolon|Quote|BracketLeft|BracketRight|Minus|Equal|Backslash)$')
P_RATE_N, P_MIN_S, P_CTX_MAX_S = 40, 1.0, 10.0  # 부분 변환: 사용자마다 분당 40건, 음성 1초 이상부터, 줄인 audio_ctx는 10초까지
SPEECH_FRAME_RMS, SPEECH_MIN_S = 0.01, 0.25    # 말소리 프레임(20 ms, RMS -40 dBFS 초과)이 합쳐서 0.25초보다 짧으면 받아 적지 않는다
MAX_S = 30                                     # 한 번에 받아 적는 최대 길이(초)
WAV_MAX = 44 + 16000 * 2 * (MAX_S + 1) + 4096  # 16 kHz · 16비트 · 모노 31초 + 머리
RATE_N, RATE_WIN, GLOBAL_MAX = 10, 60, 2
RT_DIR = '/opt/lynceus-voice'; RT_BIN = RT_DIR + '/whisper-server'; RT_UNIT = 'lynceus-voice.service'; RT_URL = 'http://127.0.0.1:8082'
RT_MODELS = '/var/lib/lynceus-voice-models'      # deploy/install.sh 가 만든다. 없으면(개발 · 시험) <data>/voice
PACK_MAX = 4 << 30; PACK_MINFREE = int(os.environ.get('NT_PACK_MINFREE_MB') or 2048) << 20
# 인식을 돕는 첫 문맥(initial prompt). 제품 · 기능 이름을 원래 철자로 적게 한다
TERMS = 'NSX, NSX Edge, DPDK, Tier-0, Tier-1, vMotion, DFW, ESX, vCenter, BGP, BFD, Geneve, VIP, Pool'
PROMPT = {'en': 'NSX troubleshooting: ' + TERMS + '.', 'ko': 'NSX 장애 분석: ' + TERMS + '.', 'auto': TERMS + '.'}
# 소리가 없거나 거의 없을 때 Whisper가 흔히 지어내는 문장(학습 자료의 자막 꼬리말)
HALLU = re.compile(r'^\s*(thank you\.?|thanks for watching!?|you|bye\.?|시청해\s?주셔서 감사합니다\.?|구독과 좋아요.*|감사합니다\.?|MBC 뉴스.*)\s*$', re.I)
NOISE = re.compile(r'\[(BLANK_AUDIO|MUSIC|NOISE|SOUND|음악|박수|웃음)[^\]]*\]|\((music|applause|laughs?|음악|박수|웃음)[^)]*\)|♪+', re.I)
# ggml Whisper 모델 머리: 'lmgg' + int32 11개. n_audio_layer로 크기를, n_vocab으로 영어 전용 · 다국어를 안다
SIZE = {4: 'tiny', 6: 'base', 12: 'small', 24: 'medium', 32: 'large'}


class VoiceError(Exception):
    def __init__(self, kind, msg): super().__init__(msg); self.kind = kind


def _now(): return time.time()


def ggml_meta(path):
    """Whisper ggml 모델 머리를 읽는다(실행하지 않는다)"""
    with open(path, 'rb') as f: b = f.read(48)
    if len(b) < 48 or b[:4] != b'lmgg': raise ValueError('This is not a Whisper model in ggml format (ggml-*.bin)')
    h = struct.unpack('<11i', b[4:48]); nv, nal, ftype = h[0], h[4], h[10]
    if not (50000 < nv < 52000 and 0 < nal < 64): raise ValueError('Damaged Whisper model header')
    return {'size_label': SIZE.get(nal, '%d layers' % nal) + ('-v3' if nv == 51866 else ''), 'multilingual': nv >= 51865,
            'ftype': {0: 'f32', 1: 'f16', 2: 'q4_0', 3: 'q4_1', 6: 'q5_0', 7: 'q5_1', 8: 'q8_0'}.get(ftype % 1000, str(ftype))}


def wav_info(b):
    """16 kHz · 16비트 · 모노 PCM WAV만 받는다. 길이(초)와 소리 크기(RMS, 0~1)를 돌려준다"""
    if len(b) < 44 or b[:4] != b'RIFF' or b[8:12] != b'WAVE': raise VoiceError('format', 'Send a WAV file (16 kHz, 16-bit, mono)')
    i, fmt, data = 12, None, None
    while i + 8 <= len(b):
        cid, n = b[i:i + 4], struct.unpack('<I', b[i + 4:i + 8])[0]
        if cid == b'fmt ': fmt = struct.unpack('<HHIIHH', b[i + 8:i + 24])
        elif cid == b'data': data = (i + 8, min(n, len(b) - i - 8)); break
        i += 8 + n + (n & 1)
    if not fmt or not data: raise VoiceError('format', 'The WAV file has no audio data')
    tag, ch, rate, _, _, bits = fmt
    if tag != 1 or ch != 1 or rate != 16000 or bits != 16: raise VoiceError('format', 'The audio must be 16 kHz, 16-bit, mono PCM (got %d Hz, %d bit, %d channel(s))' % (rate, bits, ch))
    n = data[1] // 2; secs = n / 16000.0
    if secs > MAX_S + 0.5: raise VoiceError('too_long', 'The recording is longer than %d seconds' % MAX_S)
    if secs < 0.3: raise VoiceError('too_short', 'The recording is too short')
    import array
    a = array.array('h'); a.frombytes(b[data[0]:data[0] + n * 2])
    if struct.pack('=h', 1) != struct.pack('<h', 1): a.byteswap()
    step = max(1, n // 16000)       # 1초에 1만 6천 개 중 대표값만 본다(빠르게)
    s = a[::step]
    rms = (sum(x * x for x in s) / len(s)) ** 0.5 / 32768 if s else 0.0
    # 말소리 길이: 20 ms(320개) 프레임마다 4개 중 1개로 RMS를 구해 -40 dBFS를 넘는 프레임 수를 센다
    lim = (SPEECH_FRAME_RMS * 32768) ** 2 * 80; voiced = 0
    for i in range(0, n - 319, 320):
        f = a[i:i + 320:4]
        if sum(x * x for x in f) > lim: voiced += 1
    return {'secs': round(secs, 2), 'rms': rms, 'voiced': round(voiced * 0.02, 2)}


# 같은 2~4글자 덩어리가 4번 이상 이어짐(これこれこれこれ, グレーグレー…), 같은 낱말 3번 이상(NSX, NSX, NSX)
REPEAT = re.compile(r'((?:(?![\d.,:;/_\-])\S){2,4}?)\1{3,}')      # 숫자 · 기호만의 반복(10.10.10.10)은 제외
REPEAT_W = re.compile(r'(?:^|[\s,.;])((?=[^\s,.;]*[^\W\d_])[^\s,.;]{2,})(?:[\s,.;]+\1){2,}(?=$|[\s,.;])', re.I)
KANA = re.compile(r'[\u3040-\u30ff\u31f0-\u31ff]')


def _terms(prompt):
    return [w.strip().lower() for w in re.split(r'[,:]', re.sub(r'\.\s*$', '', prompt or '')) if w.strip()][1:] if ':' in (prompt or '') else [w.strip().lower() for w in re.split(r',', re.sub(r'\.\s*$', '', prompt or '')) if w.strip()]


def echo(text, prompt):
    """인식 힌트 목록을 그대로 읊었는가: 힌트 낱말 3개 이상이 힌트와 같은 순서로 이어져 나오고, 결과 낱말의 70% 이상이 힌트 낱말"""
    T = _terms(prompt)
    if len(T) < 3: return False
    W = [w.lower() for w in re.split(r'\s*[,.]\s*|\s+', text) if w.strip()]
    if len(W) < 3: return False
    hit = sum(1 for w in W if w in T)
    if hit / len(W) < 0.7: return False
    run = best = 0; last = -2
    for w in W:
        i = T.index(w) if w in T else -9
        run = run + 1 if i == last + 1 and i >= 0 else (1 if i >= 0 else 0); last = i; best = max(best, run)
    return best >= 3


def clean(text, rms, lang='', prompt=''):
    """받아 적은 글 후처리. 환각(무음 · 잡음에서 지어낸 문장 · 반복 · 힌트 읊기 · 다른 문자)이면 빈 문자열"""
    t = NOISE.sub(' ', str(text or '')); t = re.sub(r'\s+', ' ', t).strip()
    if HALLU.match(t) and rms < 0.02: return ''      # 조용한 녹음에서 나온 지어낸 문장
    if REPEAT.search(t.replace(' ', '')) or REPEAT_W.search(t): return ''
    if lang in ('ko', 'en') and KANA.search(t): return ''
    if prompt and echo(t, prompt): return ''
    return t


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=60): super().__init__('localhost', timeout=timeout); self.path_ = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(self.timeout); s.connect(self.path_); self.sock = s


class Runtime:
    """whisper-server 관리: 음성 팩 · 시작 · 멈춤 · 상태. 기본은 systemd(lynceus-voice.service, polkit 규칙으로 nts에게 start · stop만 허용).
    개발 · 시험: NT_VOICE_EXEC(명령 한 줄)가 있으면 그 명령을 자식 프로세스로 띄우고, NT_VOICE_URL(http://127.0.0.1:포트)로 부른다."""
    def __init__(self, store):
        self.s = store; self.dir = os.environ.get('NT_VOICE_DIR') or (RT_MODELS if os.path.isdir(RT_MODELS) else os.path.join(store.root, 'voice')); os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.url = os.environ.get('NT_VOICE_URL') or RT_URL; self.exe = os.environ.get('NT_VOICE_EXEC') or ''; self.proc = None
        self.last = 0.0; self.t_start = 0.0; self.uploading = False; self.err = ''; self.lock = threading.Lock(); self.t_boot = _now()      # t_boot: when this Lynceus process started
        for f in os.listdir(self.dir):
            if f.endswith('.part'):
                try: os.unlink(os.path.join(self.dir, f))
                except OSError: pass

    # ── 음성 팩 ──
    def model_path(self): return os.path.join(self.dir, 'current.bin')

    def pack(self):
        try: m = json.load(open(os.path.join(self.dir, 'pack.json')))
        except (OSError, ValueError): return None
        return m if os.path.exists(self.model_path()) else None

    def precheck(self, n):
        if n and n > PACK_MAX: raise ValueError('The voice model is larger than 4 GB')
        if n and shutil.disk_usage(self.dir).free - n < PACK_MINFREE: raise ValueError('Not enough disk space: the voice model needs %.1f GB and 2 GB must stay free' % (n / 2 ** 30))

    def begin(self, name):
        if self.uploading: raise ValueError('Another voice pack upload is running')
        n = re.sub(r'[^0-9A-Za-z._-]+', '_', os.path.basename(str(name or 'model.bin')))[:120]
        if not re.search(r'\.(bin|zip|tar)$', n, re.I): raise ValueError('Upload a Whisper ggml model (.bin), or a voice pack (.zip or .tar) with the .bin, model.json and LICENSE.txt')
        p = os.path.join(self.dir, 'upload.part'); f = open(p, 'wb'); os.chmod(p, 0o600); self.uploading = True
        return {'name': n, 'f': f, 'p': p, 'h': hashlib.sha256(), 'n': 0, 'head': b''}

    @staticmethod
    def kind(head):
        if head[:4] == b'lmgg': return 'bin'
        if head[:4] == b'PK\x03\x04': return 'zip'
        if head[257:262] == b'ustar': return 'tar'
        return ''

    def write(self, u, b):
        u['n'] += len(b)
        if u['n'] > PACK_MAX + (16 << 20): raise ValueError('The voice model is larger than 4 GB')
        if len(u['head']) < 512:
            u['head'] += b[:512 - len(u['head'])]
            if (len(u['head']) >= 512 or u['head'][:4] in (b'lmgg', b'PK\x03\x04')) and not self.kind(u['head']):
                raise ValueError('This is not a Whisper ggml model (.bin) or a voice pack (.zip or .tar)')
        if shutil.disk_usage(self.dir).free - len(b) < PACK_MINFREE: raise ValueError('The disk would have less than 2 GB free. The voice model was not saved')
        u['f'].write(b); u['h'].update(b)

    @staticmethod
    def _meta_json(b):
        try: j = json.loads(b.decode('utf-8-sig'))
        except (ValueError, UnicodeDecodeError): raise ValueError('model.json in the pack is not valid JSON')
        if not isinstance(j, dict): raise ValueError('model.json in the pack must be a JSON object')
        o = {k: str(j.get(k) or '').strip()[:L] for k, L in (('name', 200), ('version', 60), ('license', 120), ('source_url', 500), ('sha256', 64))}
        if o['source_url'] and not re.match(r'^https?://', o['source_url']): o['source_url'] = ''
        if o['sha256'] and not re.fullmatch(r'[0-9a-fA-F]{64}', o['sha256']): raise ValueError('sha256 in model.json must be 64 hexadecimal characters')
        o['sha256'] = o['sha256'].lower(); return o

    def _copy(self, src, n):
        if n > PACK_MAX: raise ValueError('The voice model in the pack is larger than 4 GB')
        if shutil.disk_usage(self.dir).free - n < PACK_MINFREE: raise ValueError('Not enough disk space to unpack the voice model')
        p = os.path.join(self.dir, 'extract.part'); h = hashlib.sha256()
        with open(p, 'wb') as o:
            os.chmod(p, 0o600)
            while True:
                b = src.read(1 << 20)
                if not b: break
                o.write(b); h.update(b)
        return p, h.hexdigest()

    def _unpack(self, path, kind):
        LIC = re.compile(r'(^|/)licen[cs]e(\.txt|\.md)?$', re.I); g, mj, lic = None, None, None
        junk = lambda n: n.rsplit('/', 1)[-1].startswith('._') or n.startswith('__MACOSX/')      # macOS가 tar · zip에 넣는 속성 파일(._이름)
        if kind == 'zip':
            import zipfile
            with zipfile.ZipFile(path) as z:
                F = [i for i in z.infolist() if not i.is_dir() and not junk(i.filename)]; G = [i for i in F if i.filename.lower().endswith('.bin')]
                if any(i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for i in F): raise ValueError('The pack uses an unsupported zip compression. Use stored or deflate (standard zip)')      # bzip2 · LZMA 해제 메모리 고갈(CVE-2026-15310) 차단
                if len(G) != 1: raise ValueError('The pack must contain exactly one .bin model file (found %d)' % len(G))
                for i in F:
                    if i.filename.lower().rsplit('/', 1)[-1] == 'model.json' and i.file_size < 65536: mj = self._meta_json(z.read(i))
                    elif LIC.search(i.filename) and i.file_size < 1 << 20: lic = z.read(i)
                with z.open(G[0]) as src: g = self._copy(src, G[0].file_size) + (os.path.basename(G[0].filename),)
        else:
            import tarfile
            with tarfile.open(path, 'r:*') as t:
                for m in t:
                    if not m.isfile() or junk(m.name): continue
                    n = m.name.lower()
                    if n.endswith('.bin'):
                        if g: raise ValueError('The pack must contain exactly one .bin model file')
                        g = self._copy(t.extractfile(m), m.size) + (os.path.basename(m.name),)
                    elif n.rsplit('/', 1)[-1] == 'model.json' and m.size < 65536: mj = self._meta_json(t.extractfile(m).read())
                    elif LIC.search(m.name) and m.size < 1 << 20: lic = t.extractfile(m).read()
                if not g: raise ValueError('The pack must contain exactly one .bin model file (found 0)')
        return g, mj or {}, lic

    def finish(self, u, who, expect=''):
        u['f'].close(); self.uploading = False; ex = None
        try:
            kind = self.kind(open(u['p'], 'rb').read(512))
            if not kind: raise ValueError('This is not a Whisper ggml model (.bin) or a voice pack (.zip or .tar)')
            if kind == 'bin': src, sha, mj, lic, fname, size = u['p'], u['h'].hexdigest(), {}, None, u['name'], u['n']
            else: (ex, sha, fname), mj, lic = self._unpack(u['p'], kind); src = ex; size = os.path.getsize(ex)
            if size < 1 << 20: raise ValueError('The file is too small to be a voice model')
            exp = re.sub(r'\s', '', str(expect or '')).lower()
            for e_, w_ in ((exp, 'the SHA-256 you entered'), (mj.get('sha256', ''), 'sha256 in model.json')):
                if e_ and e_ != sha: raise ValueError('SHA-256 of the voice model does not match %s (expected %s…, got %s…). The file is damaged or not the right one' % (w_, e_[:12], sha[:12]))
            meta = ggml_meta(src)
        except Exception:
            self.abort(u)
            for x_ in (ex, os.path.join(self.dir, 'extract.part')):      # 묶음에서 꺼내다 실패한 조각도 지운다
                if not x_: continue
                try: os.unlink(x_)
                except OSError: pass
            raise
        os.replace(src, self.model_path())
        try: os.chmod(self.model_path(), 0o640)      # whisper-server(사용자 lynceus-voice)는 폴더 그룹(setgid)으로 이 파일만 읽는다. 다른 파일은 0600
        except OSError: pass
        if kind != 'bin':
            try: os.unlink(u['p'])
            except OSError: pass
        lp = os.path.join(self.dir, 'LICENSE.txt')
        if lic:
            with open(lp, 'wb') as f_: os.chmod(lp, 0o600); f_.write(lic)
        elif os.path.exists(lp): os.unlink(lp)
        m = {'file': fname, 'pack': kind, 'size': size, 'sha256': sha, 'sha_checked': bool(exp or mj.get('sha256')), 'name': mj.get('name') or 'Whisper ' + meta['size_label'],
             'version': mj.get('version', ''), 'license': mj.get('license') or '', 'source_url': mj.get('source_url', ''), 'license_file': bool(lic),
             'warn': '' if lic else 'No licence file is attached. Check the licence of this model before you use it',
             'size_label': meta['size_label'], 'multilingual': meta['multilingual'], 'ftype': meta['ftype'], 't': _now(), 'who': who}
        if not meta['multilingual']: m['warn'] = (m['warn'] + '. ' if m['warn'] else '') + 'This is an English-only model: Korean speech is not recognised'
        pj = os.path.join(self.dir, 'pack.json')
        with open(pj, 'w') as f_: os.chmod(pj, 0o600); json.dump(m, f_)
        return m

    def license_text(self):
        try: return open(os.path.join(self.dir, 'LICENSE.txt'), 'rb').read(1 << 20).decode('utf-8', 'replace')
        except OSError: return ''

    def abort(self, u):
        self.uploading = False
        try: u['f'].close()
        except Exception: pass
        try: os.unlink(u['p'])
        except OSError: pass

    def remove(self):
        m = self.pack()
        for f in ('current.bin', 'pack.json', 'LICENSE.txt'):
            try: os.unlink(os.path.join(self.dir, f))
            except OSError: pass
        return m

    # ── 실행기 제어 ──
    def installed(self): return bool(self.exe) or os.path.exists(RT_BIN)

    def _ctl(self, verb):
        import subprocess
        if self.exe:
            if verb == 'start' and not (self.proc and self.proc.poll() is None):
                import shlex; self.proc = subprocess.Popen(shlex.split(self.exe.replace('{model}', self.model_path())), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            if verb == 'stop' and self.proc and self.proc.poll() is None:
                self.proc.terminate()
                try: self.proc.wait(10)
                except Exception: self.proc.kill()
            return
        r = subprocess.run(['systemctl', '--no-ask-password', verb, RT_UNIT], capture_output=True, text=True, timeout=30)
        if r.returncode: raise VoiceError('runtime', 'Could not %s the voice runtime: %s' % (verb, (r.stderr or r.stdout).strip()[:300] or 'systemctl exit %d' % r.returncode))

    def _pid(self):
        if self.exe: return self.proc.pid if self.proc and self.proc.poll() is None else 0
        import subprocess
        try:
            o = subprocess.run(['systemctl', 'show', RT_UNIT, '-p', 'MainPID', '-p', 'ActiveState'], capture_output=True, text=True, timeout=5).stdout
            d = dict(l.split('=', 1) for l in o.splitlines() if '=' in l); return int(d.get('MainPID') or 0) if d.get('ActiveState') in ('active', 'activating', 'reloading') else 0
        except Exception: return 0

    @staticmethod
    def _rss(pid):
        if not pid: return 0
        try: return int(next(l for l in open('/proc/%d/status' % pid) if l.startswith('VmRSS')).split()[1]) // 1024
        except (OSError, StopIteration):
            try:
                import subprocess; return int(subprocess.run(['ps', '-o', 'rss=', '-p', str(pid)], capture_output=True, text=True, timeout=3).stdout.strip() or 0) // 1024
            except Exception: return 0

    def conn(self, timeout=60):
        if self.url.startswith('unix:'): return UnixHTTP(self.url[5:], timeout)
        u = urllib.parse.urlsplit(self.url); return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)

    def _health(self):
        """/health 가 200이면 모델을 다 읽고 준비됨(503이면 읽는 중)"""
        try:
            c = self.conn(2); c.request('GET', '/health'); r = c.getresponse(); r.read(2000); c.close()
            return 'running' if r.status == 200 else 'loading' if r.status == 503 else 'error'
        except Exception: return 'down'

    def state(self):
        pid = self._pid(); h = self._health() if pid or not self.exe else 'down'
        st = 'not_installed' if not self.installed() else 'running' if h == 'running' else 'loading' if pid and h in ('loading', 'down') else 'stopped'
        return {'state': st, 'pid': pid, 'ram_mb': self._rss(pid), 'since': self.t_start if pid else 0, 'idle_s': int(_now() - self.last) if self.last else None, 'error': self.err}

    async def ensure(self, limit=120):
        loop = asyncio.get_running_loop(); self.last = _now()
        st = await loop.run_in_executor(None, self.state)
        if st['state'] == 'running': return 0.0
        if st['state'] == 'not_installed': raise VoiceError('runtime', 'The voice runtime is not installed on this appliance (%s)' % RT_BIN)
        if not self.pack(): raise VoiceError('runtime', 'No voice model is installed. An administrator uploads a voice pack in Settings › Voice input')
        t0 = _now()
        if st['state'] == 'stopped': await loop.run_in_executor(None, self._ctl, 'start'); self.t_start = _now()
        while _now() - t0 < limit:
            await asyncio.sleep(0.25)
            if await loop.run_in_executor(None, self._health) == 'running': self.err = ''; return round(_now() - t0, 2)
            if self.exe and self.proc and self.proc.poll() is not None or not self.exe and not await loop.run_in_executor(None, self._pid) and _now() - t0 > 5:
                self.err = 'The voice runtime stopped while loading the model. The file may be damaged or the VM is out of memory'; raise VoiceError('runtime', self.err)
        raise VoiceError('timeout', 'The voice model did not finish loading within %d s' % limit)

    async def stop(self): await asyncio.get_running_loop().run_in_executor(None, self._ctl, 'stop'); self.t_start = 0

    async def idle_loop(self, conf):
        while True:
            await asyncio.sleep(30)
            try:
                c = conf()
                if self.exe and not (self.proc and self.proc.poll() is None): continue
                st = await asyncio.get_running_loop().run_in_executor(None, self.state)
                if st['state'] in ('running', 'loading') and not self.last:
                    # Lynceus restarted while the runtime unit kept running: treat the Lynceus start as the last use, so the idle timer stops it
                    self.last = self.t_boot; self.t_start = self.t_start or self.t_boot
                if st['state'] in ('running', 'loading') and (not c.get('enabled') or _now() - self.last > 60 * int(c.get('idle_min') or 10)): await self.stop()
            except asyncio.CancelledError: raise
            except Exception: pass

    def infer(self, wav, lang, prompt, timeout=90, partial=0.0):
        """multipart/form-data 로 루프백 /inference 를 부른다. 음성은 메모리에서 바로 보낸다(파일로 쓰지 않는다).
        (글, 인식 언어)를 돌려준다. partial(음성 초)이면 미리보기용: 10초 이하는 음성 길이에 맞춘 audio_ctx((초+2)×50, 64 단위 올림, 최소 384),
        온도 재시도 없음, 실행기가 바쁘면 기다리지 않고 VoiceError('skipped').
        근거(맥 M4 Pro, whisper.cpp b5907 small, CPU 4스레드): 전체 문맥 0.75~0.83초, 줄인 문맥 0.17~0.28초(영어 결과 같음).
        10초를 넘는 음성에 줄인 문맥을 쓰면 반복 루프가 자주 생겨(10 · 20초에서 확인) 오히려 느려지므로 전체 문맥을 쓴다."""
        bd = '----lynceus' + hashlib.sha1(os.urandom(8), usedforsecurity=False).hexdigest()
        F = [('response_format', 'verbose_json'), ('no_language_probabilities', 'true'), ('token_timestamps', 'false'), ('temperature', '0.0'),
             ('temperature_inc', '0.0' if partial else '0.2'), ('language', lang), ('no_timestamps', 'true'), ('suppress_nst', 'true'), ('no_speech_thold', '0.6')]
        if partial and partial <= P_CTX_MAX_S: F.append(('audio_ctx', str(max(384, -(-int((partial + 2.0) * 50) // 64) * 64))))
        F += [('prompt', prompt)] if prompt else []
        body = b''.join(b'--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (bd.encode(), k.encode(), v.encode()) for k, v in F)
        body += b'--%s\r\nContent-Disposition: form-data; name="file"; filename="a.wav"\r\nContent-Type: audio/wav\r\n\r\n' % bd.encode() + wav + b'\r\n--%s--\r\n' % bd.encode()
        # whisper-server는 한 번에 하나씩 처리한다. 최종 변환은 순서대로 기다리고, 미리보기는 바쁘면 건너뛴다
        if not self.lock.acquire(blocking=not partial): raise VoiceError('skipped', 'The voice runtime is busy')
        try:
            c = self.conn(timeout)
            try:
                c.request('POST', '/inference', body=body, headers={'Content-Type': 'multipart/form-data; boundary=' + bd}); r = c.getresponse(); t = r.read(1 << 20)
            except (OSError, http.client.HTTPException) as e: raise VoiceError('runtime', 'The voice runtime did not answer: %s' % (str(e) or type(e).__name__))
            finally: c.close()
        finally: self.lock.release()
        if r.status != 200: raise VoiceError('runtime', 'The voice runtime returned HTTP %d: %s' % (r.status, t[:200].decode('utf-8', 'replace')))
        try: j = json.loads(t.decode('utf-8', 'replace'))
        except ValueError: return t.decode('utf-8', 'replace'), lang
        return str(j.get('text') or ''), str(j.get('language') or lang)


class Voice:
    def __init__(self, store):
        self.s = store; self.rt = Runtime(store); self.rate = collections.defaultdict(collections.deque); self.busy = set(); self.running = 0; self.lock = threading.Lock()
        self.prate = collections.defaultdict(collections.deque); self.pbusy = set()

    def conf(self): return dict(DEF, **(self.s.get('voice') or {}))

    def ready(self): return bool(self.rt.pack() and self.rt.installed())

    def conf_public(self, role):
        c = self.conf(); pk = self.rt.pack()
        o = {'enabled': c['enabled'], 'can_use': bool(c['enabled'] and self.ready()), 'lang': c['lang'], 'hotkey': c['hotkey'], 'max_s': MAX_S,
             'pack': {k: pk.get(k, '') for k in ('name', 'size_label', 'license', 'source_url', 'license_file', 'multilingual')} if pk else None}
        if role == 'admin': o.update(idle_min=c['idle_min'], prompt=c['prompt'], installed=self.rt.installed())
        return o

    def put_conf(self, b):
        c = self.conf()
        if 'enabled' in b: c['enabled'] = 1 if b['enabled'] in (1, True, '1', 'on') else 0
        if b.get('lang') in LANGS: c['lang'] = b['lang']
        if 'hotkey' in b:
            if not (b['hotkey'] in HOTKEYS or HK_CUSTOM.match(str(b['hotkey']))): raise ValueError('Choose a voice input key from the list, or record a key with at least one modifier key')
            c['hotkey'] = b['hotkey']
        if 'idle_min' in b and str(b['idle_min']).strip() != '':
            v = int(b['idle_min'])
            if not 1 <= v <= 240: raise ValueError('idle_min must be 1 to 240')
            c['idle_min'] = v
        if 'prompt' in b: c['prompt'] = re.sub(r'[\r\n\t]+', ' ', str(b['prompt'] or '')).strip()[:400]
        if c['enabled'] and not self.rt.pack(): raise ValueError('Upload a voice pack before turning voice input on')
        self.s.put('voice', c); return c

    def status(self):
        c = self.conf(); return {'enabled': c['enabled'], 'pack': self.rt.pack(), 'runtime': dict(self.rt.state(), installed=self.rt.installed()), 'idle_min': c['idle_min']}

    def admit(self, who):
        now = _now(); q = self.rate[who]
        while q and q[0] < now - RATE_WIN: q.popleft()
        with self.lock:
            if who in self.busy: raise VoiceError('busy', 'Your previous recording is still being transcribed')
            if len(q) >= RATE_N: raise VoiceError('rate', 'Limit reached: %d recordings per minute. Wait a moment and try again' % RATE_N)
            if self.running >= GLOBAL_MAX: raise VoiceError('busy', 'Voice input is busy for other users. Try again in a few seconds')
            self.busy.add(who); self.running += 1; q.append(now)

    def release(self, who):
        with self.lock: self.busy.discard(who); self.running = max(0, self.running - 1)

    def admit_partial(self, who):
        """미리보기(부분 변환): 사용자마다 동시에 1건 · 분당 40건. 최종 변환이 진행 중이면(누구의 것이든) 건너뛴다"""
        now = _now(); q = self.prate[who]
        while q and q[0] < now - RATE_WIN: q.popleft()
        with self.lock:
            if who in self.pbusy or who in self.busy or self.running or len(q) >= P_RATE_N: return False
            self.pbusy.add(who); q.append(now); return True

    def release_partial(self, who):
        with self.lock: self.pbusy.discard(who)

    def lang_of(self, ui):
        c = self.conf()['lang']
        if c == 'ui': return 'ko' if ui == 'ko' else 'en'
        return c

    async def transcribe(self, wav, ui_lang, admit_who=None, partial=False, det=''):
        """partial: 미리보기(줄인 audio_ctx, 바쁘거나 모델을 읽는 중이면 skipped). det: 자동 감지에서 앞 미리보기가 고른 언어(ko · en)"""
        c = self.conf(); info = wav_info(wav); lang = self.lang_of(ui_lang); t0 = _now(); ui = 'ko' if ui_lang == 'ko' else 'en'
        if lang == 'auto' and partial and det in ('ko', 'en'): lang = det
        if admit_who: self.admit(admit_who)
        try:
            if partial:
                load = 0.0
                if await asyncio.get_running_loop().run_in_executor(None, self.rt._health) != 'running': raise VoiceError('skipped', 'The voice model is still loading')
            else: load = await self.rt.ensure()
            out = lambda t, l, **k: dict({'text': t, 'secs': info['secs'], 'ms': int((_now() - t0) * 1000), 'lang': l, 'silent': not t, 'load_s': load}, **k)
            if info['rms'] < 0.003 or info['voiced'] < SPEECH_MIN_S: return out('', lang if lang != 'auto' else ui, nospeech=True)
            P = lambda l: c['prompt'] or PROMPT.get(l, PROMPT['auto'])
            loop = asyncio.get_running_loop(); run = lambda l: loop.run_in_executor(None, lambda: self.rt.infer(wav, l, P(l), 90, info['secs'] if partial else 0.0))
            t, got = await run(lang)
            if lang == 'auto' and got not in ('ko', 'en'):
                # 자동 감지가 한국어 · 영어가 아닌 언어(일본어 등)를 고르면 화면 언어로 다시 받아 적는다(짧은 발화 · 잡음에서 흔한 오인식)
                t, got = await run(ui); got = ui
            self.rt.last = _now(); txt_ = clean(t, info['rms'], got if got in ('ko', 'en') else lang, P(got))
            return out(txt_, got if lang == 'auto' else lang, dropped=bool(t.strip() and not txt_))
        finally:
            del wav
            if admit_who: self.release(admit_who)


async def read_body(r, cap=WAV_MAX):
    """aiohttp client_max_size(128 KB)보다 큰 음성을 조각마다 메모리로 읽는다. 디스크에 쓰지 않는다"""
    big = VoiceError('too_big', 'The recording is larger than %d KB (%d seconds of 16 kHz mono audio)' % (cap >> 10, MAX_S))
    if (r.content_length or 0) > cap: raise big
    buf = bytearray()
    async for b in r.content.iter_chunked(65536):
        buf += b
        if len(buf) > cap: raise big
    return bytes(buf)


def routes(app, need, vo):
    """server.py 가 부른다: VOICE_.routes(a, need, VOI)"""
    J = lambda x, status=200: web.json_response(x, status=status, dumps=lambda o: json.dumps(o, ensure_ascii=False))
    ERRS = {'too_big': 413, 'busy': 429, 'rate': 429, 'format': 400, 'too_long': 400, 'too_short': 400, 'off': 400, 'runtime': 503, 'timeout': 504}

    @need('viewer')
    async def conf(r):
        if r.method == 'POST':
            if not r['adm']('ai'): return J({'error': 'Permission denied'}, 403)
            b = await r.json(); c = vo.put_conf(b); vo.s.audit(r['u']['name'], 'voice.settings', enabled=c['enabled'], lang=c['lang'], hotkey=c['hotkey'], idle_min=c['idle_min'], prompt='custom' if c['prompt'] else 'default')
        return J(vo.conf_public(r['u']['role']))

    @need('viewer')
    async def warm(r):
        """녹음을 시작할 때 부른다: 사용자가 말하는 동안 모델을 읽어 둔다"""
        if not vo.conf()['enabled']: return J({'error': 'Voice input is turned off'}, 400)
        vo.rt.last = _now()
        st = await asyncio.get_running_loop().run_in_executor(None, vo.rt.state)
        if st['state'] == 'stopped' and vo.rt.pack():
            async def go():
                try: await vo.rt.ensure()
                except Exception: pass
            asyncio.ensure_future(go())
        return J({'state': st['state']})

    @need('viewer')
    async def transcribe(r):
        u = r['u']['name']
        if not vo.conf()['enabled']: return J({'error': 'Voice input is turned off. An administrator turns it on in Settings › Voice input', 'kind': 'off'}, 400)
        if r.query.get('partial') == '1':
            # 미리보기: 감사 로그 없음, 바쁘면 건너뜀(200 skipped). 화면은 다음 간격에 다시 요청한다
            if not vo.admit_partial(u): return J({'text': '', 'partial': True, 'skipped': 'busy'})
            wav = b''
            try:
                wav = await read_body(r)
                if wav_info(wav)['secs'] < P_MIN_S: return J({'text': '', 'partial': True, 'skipped': 'short'})
                x = await vo.transcribe(wav, r.query.get('lang', 'en'), partial=True, det=r.query.get('det', '')); x['partial'] = True; return J(x)
            except VoiceError as e:
                if e.kind == 'skipped': return J({'text': '', 'partial': True, 'skipped': 'runtime'})
                return J({'error': str(e), 'kind': e.kind, 'partial': True}, ERRS.get(e.kind, 502))
            finally:
                del wav; vo.release_partial(u)
        t0 = _now(); ok, secs, wav = False, 0.0, b''
        try:
            vo.admit(u)      # 사용자별 · 동시 제한을 본문(최대 약 1 MB)을 읽기 전에 확인한다
            try: wav = await read_body(r); x = await vo.transcribe(wav, r.query.get('lang', 'en'))
            finally: vo.release(u)
            ok, secs = True, x['secs']; return J(x)
        except VoiceError as e: return J({'error': str(e), 'kind': e.kind}, ERRS.get(e.kind, 502))
        finally:
            del wav
            vo.s.audit(u, 'voice.transcribe', secs=secs, ms=int((_now() - t0) * 1000), ok=ok)      # 음성 · 글은 남기지 않는다

    @need('admin')
    async def test(r):
        """관리자가 고른 WAV로 받아 적기를 시험한다(시간 · 메모리 표시)"""
        t0 = _now()
        try:
            vo.admit(r['u']['name'])
            try: wav = await read_body(r); x = await vo.transcribe(wav, r.query.get('lang', 'en'))
            finally: vo.release(r['u']['name'])
            st = await asyncio.get_running_loop().run_in_executor(None, vo.rt.state); x.update(ok=True, ram_mb=st['ram_mb'], total_ms=int((_now() - t0) * 1000))
        except VoiceError as e: x = {'ok': False, 'error': str(e), 'kind': e.kind}
        vo.s.audit(r['u']['name'], 'voice.test', secs=x.get('secs'), ms=x.get('ms'), ok=x['ok']); return J(x)

    @need('viewer')
    async def mlic(r):
        t = vo.rt.license_text()
        if not t: return J({'error': 'No licence file is attached to the installed voice model'}, 404)
        return web.Response(text=t, content_type='text/plain', charset='utf-8', headers={'X-Content-Type-Options': 'nosniff'})

    @need('admin')
    async def rt_get(r): return J(await asyncio.get_running_loop().run_in_executor(None, vo.status))

    @need('admin')
    async def rt_post(r):
        b = await r.json(); op = b.get('op')
        try:
            if op == 'start': await vo.rt.ensure()
            elif op == 'stop': await vo.rt.stop()
            elif op == 'remove':
                await vo.rt.stop(); m = vo.rt.remove(); c = vo.conf()
                if c['enabled']: c['enabled'] = 0; vo.s.put('voice', c)
                vo.s.audit(r['u']['name'], 'voice.model.remove', name=(m or {}).get('name'), sha=(m or {}).get('sha256', '')[:16])
            else: raise ValueError('Invalid request')
        except VoiceError as e: return J({'error': str(e), 'kind': e.kind}, ERRS.get(e.kind, 502))
        if op != 'remove': vo.s.audit(r['u']['name'], 'voice.runtime.' + op)
        return J(await asyncio.get_running_loop().run_in_executor(None, vo.status))

    @need('admin')
    async def model_up(r):
        loop = asyncio.get_running_loop(); vo.rt.precheck(r.content_length or 0); u = vo.rt.begin(r.query.get('name'))
        try:
            async for b in r.content.iter_chunked(1 << 20): await loop.run_in_executor(None, vo.rt.write, u, b)
            if (await loop.run_in_executor(None, vo.rt.state))['state'] in ('running', 'loading'): await vo.rt.stop()
            m = await loop.run_in_executor(None, vo.rt.finish, u, r['u']['name'], r.query.get('sha', ''))
        except BaseException as e:
            vo.rt.abort(u)
            de = packerr.convert(e, vo.rt.dir, 'voice') if isinstance(e, Exception) else None      # 디스크 쓰기 오류(EIO · ENOSPC 등): 부분 파일을 지우고 할 일을 문장으로
            if de is None: raise
            print('voice pack upload: disk write error errno %s (%s)' % (de.errno_, e), flush=True)
            return J({'error': str(de), 'kind': 'disk', 'errno': de.errno_}, status=de.status)
        vo.s.audit(r['u']['name'], 'voice.model.upload', name=m['name'], file=m['file'], pack=m['pack'], size=m['size'], sha=m['sha256'], license=m['license'], license_file=m['license_file'], source=m['source_url'], sha_checked=m['sha_checked'])
        return J(m)

    async def idle_start(app_): app_['voice_idle'] = asyncio.create_task(vo.rt.idle_loop(vo.conf))
    async def idle_end(app_):
        t = app_.get('voice_idle')
        if t: t.cancel()
        try:
            if vo.rt.exe: await vo.rt.stop()
        except Exception: pass
    app.on_startup.append(idle_start); app.on_cleanup.append(idle_end)
    g, p = app.router.add_get, app.router.add_post
    g('/api/voice/conf', conf); p('/api/voice/conf', conf); p('/api/voice/warm', warm); p('/api/voice/transcribe', transcribe); p('/api/voice/test', test)
    g('/api/voice/model/license', mlic); g('/api/voice/runtime', rt_get); p('/api/voice/runtime', rt_post); p('/api/voice/model', model_up)
