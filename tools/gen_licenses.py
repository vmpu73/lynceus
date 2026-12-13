#!/usr/bin/env python3
"""Build static/licenses.json: the open source / third-party components that ship with Lynceus.

Facts only. Python packages come from requirements.txt plus everything they pull in (walked through
the installed package metadata). When the appliance list of installed versions is available
(/opt/nsx-troubleshooter/installed.txt, written by deploy/install.sh with `pip freeze`), those
versions win. A licence is taken from the package metadata (License-Expression, then License,
then the "License ::" classifier). If none of these says it, the entry reads "see package".

    python3 tools/gen_licenses.py [--installed /opt/nsx-troubleshooter/installed.txt] [--out static/licenses.json] [--allow-missing]

Run it with an interpreter that has requirements.txt installed (a venv). Dependencies are chosen for the appliance (Python 3.12, Linux,
see APPLIANCE): packages that only Python 3.12 installs (typing_extensions) are read from --wheels when this interpreter does not have them. If a package is missing, has no version or no
licence the script stops; --allow-missing writes the list anyway (not for a release).
"""
import argparse, json, os, re, sys
import importlib.metadata as md

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLS = {  # trove classifier -> SPDX id; only the ones whose meaning is exact
    'License :: OSI Approved :: Apache Software License': 'Apache-2.0', 'License :: OSI Approved :: MIT License': 'MIT',
    'License :: OSI Approved :: BSD License': 'BSD', 'License :: OSI Approved :: Python Software Foundation License': 'PSF-2.0',
    'License :: OSI Approved :: ISC License (ISCL)': 'ISC', 'License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)': 'MPL-2.0',
    'License :: OSI Approved :: GNU Lesser General Public License v2 or later (LGPLv2+)': 'LGPL-2.0-or-later',
    'License :: OSI Approved :: GNU Library or Lesser General Public License (LGPL)': 'LGPL'}
norm = lambda n: re.sub(r'[-_.]+', '-', n).lower()
# static/vendor/xterm 의 파일은 jsDelivr @xterm/xterm@5.5.0(lib/xterm.js · css/xterm.css · LICENSE)과 @xterm/addon-fit@0.10.0 에서 받았다.
# 빌드본(xterm.js)에는 버전 문자열이 없으므로 package.json 이 없으면 파일 SHA-256 으로 버전을 정한다(파일을 바꾸면 이 표도 바꾼다)
XTERM_SHA = {'1f991ac3b4b283ebf96e60ae23a00a52765dd3a2e46fa6fdda9f1aab032f7495': '5.5.0'}


# 메타데이터의 라이선스 문구가 SPDX 이름이 아닌 패키지: 같은 뜻의 SPDX ID로 적는다(ldap3 메타데이터 'LGPL v3' = LICENSE.txt 의 GNU LGPL 3판)
SPDX_FIX = {'ldap3': 'LGPL-3.0'}


def lic(d):
    if norm(d.metadata.get('Name') or '') in SPDX_FIX: return SPDX_FIX[norm(d.metadata['Name'])]
    m = d.metadata
    if m.get('License-Expression'): return m['License-Expression'].strip()
    t = (m.get('License') or '').strip()
    if t and '\n' not in t and len(t) < 80 and t.upper() not in ('UNKNOWN', 'NONE'): return t
    c = [CLS[x] for x in (m.get_all('Classifier') or []) if x in CLS]
    return ' OR '.join(dict.fromkeys(c)) if c else 'see package'


# 어플라이언스(Ubuntu 24.04, Python 3.12)의 환경 표식: 생성하는 Python(예: 3.14)이 아니라 어플라이언스에서 설치되는 의존성을 고른다
# (예: aiohttp · aiosignal 의 typing_extensions; python_version < "3.13" 은 어플라이언스에서 참이다)
APPLIANCE = {'python_version': '3.12', 'python_full_version': '3.12.3', 'sys_platform': 'linux', 'platform_system': 'Linux', 'platform_machine': 'x86_64',
             'os_name': 'posix', 'implementation_name': 'cpython', 'platform_python_implementation': 'CPython', 'extra': ''}
WHEELS = {}      # --wheels 폴더의 휠: 이 인터프리터에 없는(어플라이언스에서만 설치되는) 패키지의 메타데이터


def mark(m):
    try:
        from packaging.markers import Marker; return Marker(m.strip()).evaluate(APPLIANCE)
    except Exception: return True


def dist(n):
    try: return md.distribution(n)
    except md.PackageNotFoundError:
        if norm(n) in WHEELS: return WHEELS[norm(n)]
        raise


def load_wheels(d):
    import glob, zipfile
    for w in glob.glob(os.path.join(d, '*.whl')):
        z = zipfile.Path(w); di = next((x for x in z.iterdir() if x.name.endswith('.dist-info')), None)
        if di: WHEELS[norm(os.path.basename(w).split('-')[0])] = md.PathDistribution(di)


def walk(names):
    seen, out = set(), []
    todo = list(names)
    while todo:
        n = todo.pop(0); k = norm(n)
        if k in seen: continue
        seen.add(k)
        try: d = dist(n)
        except md.PackageNotFoundError: out.append({'name': n, 'version': '', 'license': 'see package'}); continue
        out.append({'name': d.metadata['Name'], 'version': d.version, 'license': lic(d), 'url': d.metadata.get('Home-page') or next((u.split(',', 1)[1].strip() for u in (d.metadata.get_all('Project-URL') or []) if ',' in u), '')})
        for r in d.requires or []:
            if 'extra ==' in r: continue      # optional extras are not installed with the appliance
            if ';' in r and not mark(r.split(';', 1)[1]): continue      # e.g. python_version < "3.11" on a newer Python
            todo.append(re.split(r'[\s;<>=!~\[(]', r, maxsplit=1)[0])
    return out


def xterm_version():
    d = os.path.join(ROOT, 'static', 'vendor', 'xterm'); pj = os.path.join(d, 'package.json')
    if os.path.exists(pj):
        v = (json.load(open(pj)).get('version') or '').strip()
        if v: return v
    js = os.path.join(d, 'xterm.js')
    if not os.path.exists(js): return ''
    import hashlib
    return XTERM_SHA.get(hashlib.sha256(open(js, 'rb').read()).hexdigest(), '')


def main():
    a = argparse.ArgumentParser(); a.add_argument('--installed', default='/opt/nsx-troubleshooter/installed.txt'); a.add_argument('--out', default=os.path.join(ROOT, 'static', 'licenses.json'))
    a.add_argument('--allow-missing', action='store_true', help='write the list even if packages are missing or have no version/licence (not for a release)')
    a.add_argument('--wheels', help='folder of .whl files for packages that the appliance (Python 3.12) installs but this interpreter does not, e.g. pip download typing_extensions --no-deps -d DIR'); o = a.parse_args()
    if o.wheels: load_wheels(o.wheels)
    req = [re.split(r'[<>=!~\s\[]', l.strip(), maxsplit=1)[0] for l in open(os.path.join(ROOT, 'requirements.txt')) if l.strip() and not l.startswith('#')]
    py = walk(req)
    if os.path.exists(o.installed):      # versions actually installed on the appliance
        inst = {norm(x.split('==')[0]): x.split('==')[1].strip() for x in open(o.installed) if '==' in x}
        for p in py: p['version'] = inst.get(norm(p['name']), p['version'])
    py.sort(key=lambda x: x['name'].lower())
    bad = [p['name'] for p in py if not (p.get('version') or '').strip() or p['license'] == 'see package']
    if bad and not o.allow_missing:
        sys.exit('gen_licenses.py: these Python packages are not installed in this interpreter or have no version/licence: %s.\n'
                 'Run it from a venv with requirements.txt installed (python3 -m venv /tmp/lv && /tmp/lv/bin/pip install -r requirements.txt), '
                 'or pass --allow-missing (not for a release).' % ', '.join(bad))
    other = [{'name': 'pip', 'version': 'bundled with the Python 3.12 venv', 'license': 'MIT', 'url': 'https://pip.pypa.io', 'note': 'Installed into the application venv by python3 -m venv. Not used at run time.'},
             {'name': 'Ubuntu 24.04 packages and the Python 3.12 runtime', 'version': 'see appliance', 'license': 'various (PSF-2.0 for Python)', 'url': 'https://ubuntu.com/legal/open-source-licences',
              'note': 'The operating system, Python, tcpdump and the other system packages keep their own licences in /usr/share/doc/<package>/copyright on the appliance.'},
             {'name': 'Wireshark (tshark)', 'version': 'see appliance', 'license': 'GPL-2.0-or-later', 'url': 'https://www.wireshark.org', 'note': 'Separate program run by Lynceus to decode packets. Not linked.'}]
    xt = os.path.join(ROOT, 'static', 'vendor', 'xterm', 'LICENSE')
    if os.path.exists(xt):
        t = open(xt).read(); xv = xterm_version()
        if not xv and not o.allow_missing: sys.exit('gen_licenses.py: xterm.js version unknown (no static/vendor/xterm/package.json and xterm.js is not in XTERM_SHA). Update XTERM_SHA')
        other.append({'name': 'xterm.js', 'version': xv,
                                           'license': 'MIT' if 'Permission is hereby granted, free of charge' in t else 'see package', 'url': 'https://github.com/xtermjs/xterm.js', 'file': '/static/vendor/xterm/LICENSE'})
    # 내장 AI · 음성 입력 실행기: 묶음에 들어 있으면(deploy/llm · deploy/voice, 또는 static/vendor 의 LICENSE) 목록에 넣는다.
    # 'requires' 는 어플라이언스 경로다. deploy/runtime-setup.sh 가 설치 · 업그레이드 때 그 경로가 하나도 없는 항목을 static/licenses.json 에서 뺀다
    # (실행기가 설치되지 않은 어플라이언스에는 그 고지를 보이지 않는다). 'file' 은 runtime-setup.sh 가 static/vendor/ 에 두는 사본이다
    def runtime(rdir, vendor):
        for d in (os.path.join(ROOT, 'deploy', rdir), os.path.join(ROOT, 'static', 'vendor', vendor)):
            if os.path.exists(os.path.join(d, 'LICENSE')):
                t = open(os.path.join(d, 'LICENSE')).read(); vf = os.path.join(d, 'VERSION')
                return ('MIT' if 'Permission is hereby granted, free of charge' in t else 'see package'), (open(vf).read().strip() if os.path.exists(vf) else 'see appliance')
        return None
    LLM, VOICE = '/opt/lynceus-llm/llama-server', '/opt/lynceus-voice/whisper-server'
    llm, voice = runtime('llm', 'llama.cpp'), runtime('voice', 'whisper.cpp')
    if llm:
        other.append({'id': 'llama.cpp', 'name': 'llama.cpp (llama-server)', 'version': llm[1], 'license': llm[0], 'requires': [LLM],
                      'url': 'https://github.com/ggml-org/llama.cpp', 'file': '/static/vendor/llama.cpp/LICENSE', 'when': 'Included when the AI runtime is installed',
                      'note': 'Separate program that runs the AI model inside the appliance (127.0.0.1 only). Not linked. The AI model is not included; its licence comes with the model pack.'})
        other.append({'id': 'qwen-model', 'name': 'Qwen3.5 9B (GGUF) language model', 'version': 'from the model pack', 'license': 'Apache-2.0', 'requires': [LLM],
                      'url': 'https://huggingface.co/unsloth/Qwen3.5-9B-GGUF', 'when': 'Applies when an administrator uploads this model pack',
                      'note': 'Recommended model for the AI assistant. Model weights by the Qwen team (Alibaba Cloud), released under the Apache License 2.0 '
                              '(GGUF conversion unsloth/Qwen3.5-9B-GGUF of Qwen/Qwen3.5-9B; the LICENSE comes with the model pack). Not included in Lynceus.'})
    if voice:
        other.append({'id': 'whisper.cpp', 'name': 'whisper.cpp (whisper-server)', 'version': voice[1], 'license': voice[0], 'requires': [VOICE],
                      'url': 'https://github.com/ggml-org/whisper.cpp', 'file': '/static/vendor/whisper.cpp/LICENSE', 'when': 'Included when the voice runtime is installed',
                      'note': 'Voice input runtime (127.0.0.1 only). Not linked. Whisper speech models are not included; an administrator uploads a voice pack.'})
        other.append({'id': 'whisper-model', 'name': 'OpenAI Whisper speech models (ggml format)', 'version': 'from the voice pack', 'license': 'MIT', 'requires': [VOICE],
                      'url': 'https://github.com/openai/whisper', 'when': 'Applies when an administrator uploads a Whisper voice pack',
                      'note': 'Model weights by OpenAI, released under the MIT licence; converted to ggml format by the whisper.cpp project. Not included in Lynceus.'})
    if llm or voice:
        # libgomp.so.1 (GNU OpenMP): 두 실행기의 CPU 백엔드가 쓴다. 시스템(Ubuntu libgomp1)에 있으면 그것을, 없으면 묶음의 deploy/libgomp 사본을 쓴다.
        # 버전은 runtime-setup.sh 가 실제로 쓰는 것으로 고친다
        gv = os.path.join(ROOT, 'deploy', 'libgomp', 'VERSION')
        other.append({'id': 'libgomp', 'name': 'libgomp (GNU OpenMP runtime library, from Ubuntu libgomp1)', 'version': open(gv).read().strip() if os.path.exists(gv) else 'see appliance',
                      'license': 'GPL-3.0-or-later WITH GCC-exception-3.1', 'requires': [LLM, VOICE], 'url': 'https://packages.ubuntu.com/noble/libgomp1',
                      'file': '/static/vendor/libgomp/copyright', 'when': 'Included when the AI or voice runtime is installed',
                      'note': 'Used by llama-server and whisper-server. Unmodified Ubuntu 24.04 build. Licence: GPL-3.0 with the GCC Runtime Library Exception 3.1 (copyright file). '
                              'When the copy in the Lynceus package is used, /static/vendor/libgomp/SOURCE names the corresponding source (Ubuntu source package gcc-14).'})
    fonts = []      # 버전: 글꼴 파일 name 표의 Version(ClarityCity-Regular.woff2 1.000, pretendard-regular.woff2 1.309). 글꼴을 바꾸면 고친다
    cc = os.path.join(ROOT, 'static', 'fonts', 'LICENSE-ClarityCity.txt')
    if os.path.exists(cc): fonts.append({'name': 'Clarity City', 'version': '1.000', 'license': 'OFL-1.1' if 'SIL Open Font License' in open(cc).read() else 'see package', 'url': 'https://github.com/vmware/clarity-city', 'file': '/static/fonts/LICENSE-ClarityCity.txt'})
    if any(f.startswith('pretendard') for f in os.listdir(os.path.join(ROOT, 'static', 'fonts'))):
        pl = os.path.join(ROOT, 'static', 'fonts', 'LICENSE-Pretendard.txt')
        fonts.append({'name': 'Pretendard', 'version': '1.309', 'license': 'OFL-1.1', 'url': 'https://github.com/orioncactus/pretendard', **({'file': '/static/fonts/LICENSE-Pretendard.txt'} if os.path.exists(pl) else {})})
    out = {'python': py, 'other': other, 'fonts': fonts}
    with open(o.out, 'w') as f: json.dump(out, f, ensure_ascii=False, indent=1)
    print('%s: %d Python packages, %d programs, %d fonts' % (o.out, len(py), len(other), len(fonts)))


if __name__ == '__main__': sys.exit(main())
