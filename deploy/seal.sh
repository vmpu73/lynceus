#!/bin/bash
# 내보내기 직전: 빌드 흔적(계정, 키, 주소, 로그)을 지우고 끈다. 이 뒤로는 빌드 VM에 로그인할 수 없다.
# 초기화 표식(/var/lib/lynceus-firstboot)과 AI 구성 표식(/etc/lynceus-ai.deploy)도 지운다: 남으면 고객 배포 때 OVF 암호 · 웹 admin 이
# 적용되지 않는다. ntsadmin 은 출고 상태(잠김)로 되돌린다(첫 부팅의 chpasswd · usermod -U 가 연다)
#
# 앱 데이터: 빌드 VM 은 시험 환경에 붙어 쓰던 어플라이언스의 복제본이라 인벤토리 JSON · SQLite 감사 기록 · 장비 이름이 디스크에 있다.
#   1) Lynceus 서비스를 먼저 멈춘다(열린 채 지운 파일은 블록이 풀리지 않고, 끄는 동안 다시 쓸 수 있다).
#   2) 데이터 폴더 · 업데이트 보관본(previous, 옛 app.db 사본) · AI 대화 캐시를 지우고, SQLite 파일(app.db · -wal · -shm · 백업 .db)은
#      행이 아니라 파일 자체를 지운다. 남은 SQLite 파일이 하나라도 있으면 끄지 않고 멈춘다(ova_build 가 'seal did not power off' 로 중단).
#   3) 지운 파일의 내용은 빈 블록에 그대로 남아 OVA 의 VMDK grain 으로 나간다(1.0.0.0 OVA 에서 실제로 발견). 그래서 스왑을 0으로 덮은 뒤
#      마지막 쓰기 단계로 파일 시스템마다(/ · /boot · /boot/efi · 그 밖의 디스크 파일 시스템) 빈 공간을 0으로 채우고, 0이 아닌 빈 블록이
#      하나라도 남으면 멈춘다(아래 '>>> zero-fill' 절).
#   OVA 를 만든 뒤 tests/qa/test_payload_scan.py 가 디스크 grain 까지 검사한다(deploy/ovf_props.py). 찾은 것이 있으면 출고하지 않는다.
#
# 실패 처리: 핵심 삭제 단계는 must · clear 로 감싼다. 하나라도 실패하면 이유를 로그와 콘솔에 남기고 끄지 않은 채 멈춘다
#   (꺼지지 않으면 ova_build 가 'seal did not power off' 로 내보내기를 하지 않는다. 계속 진행해 덜 지운 OVA 를 만드는 것보다 안전하다).
# 로그와 실행 파일: 디스크에 남지 않게 한다.
#   - 이 스크립트는 처음에 자신을 /run(tmpfs)으로 복사해 거기서 다시 실행한다. 디스크의 /tmp/seal.sh 는 열린 채 남지 않아 지운 뒤 0 채우기가 덮는다.
#   - 표준 출력 · 오류(set -x 추적 포함)는 /run/lynceus-seal.log(tmpfs)로만 보낸다. 호출하는 쪽이 디스크 파일로 넘겨도 여기서 바꾼다.
#     실패 이유는 /dev/console 에도 쓴다(VM 콘솔에서 바로 보인다).
#   - 0 채우기 전에 journald 를 /run 으로 옮긴다(journalctl --relinquish-var). 그 뒤 seal 이 쓰는 것은 /run 과 스왑 장치(0 · 스왑 머리)뿐이다.
# set -e(REL2-N7): 확인하지 않은 명령이 실패해도 멈춘다. ERR 트랩이 실패한 줄과 명령을 fail 로 남긴다(꺼지지 않는다).
#   실패가 정상인 명령(dd 의 'No space left', 찾은 것이 없을 때 grep 의 1)은 그 자리에서 종료 코드를 직접 판정한다.
#   함수 · 반복문 끝에 'a && b' 를 두지 않는다(a 가 거짓이면 함수 · 반복문의 결과가 1 이 되어 set -e 가 멈춘다). if 로 쓴다
set -euE
if [ "${LYN_SEAL_STAGED:-}" != 1 ]; then
  install -m 0700 "$0" /run/lynceus-seal.sh || { echo "seal: cannot stage itself in /run" > /dev/console; exit 1; }
  LYN_SEAL_STAGED=1 exec /bin/bash /run/lynceus-seal.sh < /dev/null > /run/lynceus-seal.log 2>&1
fi
exec < /dev/null > /run/lynceus-seal.log 2>&1      # 혹시 직접 실행해도 로그는 tmpfs 로만
set -x
fail(){ set +xe; trap - ERR; echo "seal: FAILED: $* — not sealing, the VM stays on (log: /run/lynceus-seal.log)"; echo "seal: FAILED: $*" > /dev/console 2>/dev/null
  command -v vmware-rpctool >/dev/null 2>&1 && vmware-rpctool "info-set guestinfo.seal.result failed: ${*:0:200}" >/dev/null 2>&1; if declare -F rc_restore >/dev/null; then rc_restore || echo "seal: reserved_clusters not restored"; fi; hostlog; exit 1; }      # ova_build 가 govc 로 읽어 보여 준다
# seal 로그를 OVA 밖에 남긴다: /run/lynceus-seal.log 는 tmpfs 라 끄면 사라지고, seal 이 ntsadmin 을 잠근 뒤로는 guest.download 도 안 된다.
# set -x 추적 줄(+)을 뺀 줄을 VMware Tools 의 log RPC 로 보내면 ESXi 가 빌드 VM 폴더의 vmware.log 에 'Guest: lynceus-seal: …' 로 적는다
# (데이터스토어에 남고 디스크 이미지에는 들어가지 않는다). ova_build 가 내려받아 <결과 폴더>/seal-<판>.log 로 뽑는다. 암호 · 키 값은 로그에 찍지 않는다
hostlog(){ command -v vmware-rpctool >/dev/null 2>&1 || return 0; grep -av '^+' /run/lynceus-seal.log 2>/dev/null | head -n 3000 | cut -c1-900 |
  while IFS= read -r l; do vmware-rpctool "log lynceus-seal: $l" >/dev/null 2>&1 || true; done; vmware-rpctool "log lynceus-seal: --- end of seal log ---" >/dev/null 2>&1 || true; }
must(){ "$@" || fail "$*"; }
trap 'fail "line $LINENO: $BASH_COMMAND (exit $?)"' ERR
clear(){ local d; for d in "$@"; do [ -e "$d" ] || continue; find "$d" -xdev -mindepth 1 -delete || fail "clear $d"; [ -z "$(ls -A "$d")" ] || fail "clear $d (not empty)"; done; }      # 폴더는 두고 안을 비운다. 비었는지 다시 확인한다
# only <폴더> <남아도 되는 이름...>: 폴더 아래(하위 전부)에 허용한 이름 말고 무엇이 있으면 그 목록을 로그 · 콘솔에 남기고 멈춘다(앞으로 생길 상태 파일도 잡는다)
only(){ local d=$1; shift; local extra; [ -d "$d" ] && [ ! -L "$d" ] || fail "$d is missing or not a folder"; extra=$(cd "$d" && find . -mindepth 1 | sed 's|^\./||' | { grep -vxF -f <(printf '%s\n' "$@" '') || [ $? -eq 1 ]; })
  [ -z "$extra" ] || { set +x; echo "seal: left in $d:"; echo "$extra"; { echo "seal: left in $d:"; echo "$extra"; } > /dev/console 2>/dev/null; fail "$d must hold only: ${*:-nothing}"; }; }
# no_archives <폴더...>: 압축 · 묶음 파일은 출고 검사가 안을 다 보지 못하므로(REL2-N2) 남아 있으면 멈춘다.
# 빼는 곳: venv(패키지), static(화면 파일 압축본 *.gz 는 정상 출고물이다. 아래 C1 대조가 서명된 파일 목록의 SHA-256 과 하나씩 맞춰 본다, REL4-N1)
no_archives(){ local a d; set -- $(for d in "$@"; do if [ -e "$d" ]; then echo "$d"; fi; done)      # 없는 폴더(/var/crash 등)는 뺀다. 남은 폴더의 검색 실패는 멈춘다
  [ $# -gt 0 ] || return 0; a=$(find "$@" -xdev \( -path /opt/nsx-troubleshooter/venv -o -path /opt/nsx-troubleshooter/static \) -prune -o -type f \( -iname '*.tgz' -o -iname '*.tar' -o -iname '*.gz' -o -iname '*.zip' -o -iname '*.xz' -o -iname '*.zst' -o -iname '*.bz2' -o -iname '*.7z' -o -iname '*.lup' -o -iname '*.ova' \) -print) || fail "the archive search did not finish in: $*"
  [ -z "$a" ] || { set +x; echo "seal: archives left: $a" > /dev/console 2>/dev/null; fail "archives are still on the disk (the payload scan cannot look inside them): $a"; }; }
# reset_home <홈> <소유자>: 개발 흔적(풀어 둔 소스 · 시험 수신기 · 압축 · known_hosts · 기록)을 모두 지우고 출고 기본 파일만 다시 놓는다. 계정과 폴더 권한은 그대로
reset_home(){ local h=$1 u=$2 f src; clear "$h"
  for f in .bashrc .profile .bash_logout; do src=/etc/skel/$f; if [ "$h" = /root ] && [ -f /usr/share/base-files/dot.${f#.} ]; then src=/usr/share/base-files/dot.${f#.}; fi
    if [ -f "$src" ]; then must install -o "$u" -g "$(id -gn "$u")" -m 0644 "$src" "$h/$f"; fi; done; }
# 자격 증명 흔적 확인(REL3-C7): 값은 찍지 않는다. 종류 · 경로 · 개수만
# shadow_hashed <파일>: 잠금 표식(! · *)만 있는 것이 아닌 계정 이름(해시가 남았거나 비어 있음)
shadow_hashed(){ awk -F: '$2 == "" {print $1 " (empty)"; next} $2 !~ /^[!*]+$/ {print $1}' "$1" 2>/dev/null; }
# key_files <폴더...>: PEM · OpenSSH 개인 키 본문(머리 줄 + base64 40자 이상)이 든 파일 경로. 코드 속 머리 글자 상수는 본문이 없어 잡히지 않는다.
#   본문 판정은 출고 검사기(tests/qa/test_payload_scan.py KEY_BODY)와 같은 식이다(시험이 두 식이 같은지 확인한다): 머리와 본문 사이 · 본문 줄 사이의
#   공백 · 탭 · \r · \n, 글자 그대로의 \n \r(JSON · 소스 문자열), PEM 머리 줄(Proc-Type · DEK-Info · Comment, 암호화한 옛 PEM 키)을 건너뛴다.
#   크기 상한 없음: 1 MiB 씩 64 KiB 겹쳐 읽는다(예전 4 MiB 상한은 큰 파일을 건너뛰었다).
#   '/' 를 주면 마운트된 디스크 파일 시스템 전부(/proc/mounts 의 ext2 · ext3 · ext4 · xfs · btrfs · vfat, /boot · /boot/efi 포함)를 각자의 장치 안에서 본다.
#   /proc · /sys · /run · /dev 아래는 보지 않는다
key_files(){ python3 -I - "$@" <<'PY'
import os, re, sys
HDR = re.compile(rb'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----')
BODY = re.compile(rb'(?:[ \t\r\n]|\\[nr])*(?:(?:Proc-Type|DEK-Info|Comment):[^\r\n\\]{0,200}(?:\r?\n|\\[nr])(?:[ \t\r\n]|\\[nr])*){0,4}'
                  rb'(?:[A-Za-z0-9+/=](?:[ \t\r\n]|\\[nr])*){40}')
skip = ('/proc', '/sys', '/run', '/dev')
REAL = ('ext2', 'ext3', 'ext4', 'xfs', 'btrfs', 'vfat')
CH, OV = 1 << 20, 64 << 10
MT = os.environ.get('KEY_MOUNTS', '/proc/mounts')      # 시험용(KEY_ROOT 처럼): 마운트 목록 파일
def has_key(p):
    with open(p, 'rb') as f:
        buf = b''
        while True:
            d = f.read(CH); eof = not d; buf += d
            for m in HDR.finditer(buf):
                if not eof and m.start() >= len(buf) - OV: break      # 끝 가까운 머리는 다음 조각과 이어 본다
                if BODY.match(buf, m.end()): return True
            if eof: return False
            buf = buf[-OV:]
def under(p): return p == '/' or not (p + '/').startswith(tuple(x + '/' for x in skip))
tops = []
for top in sys.argv[1:]:
    if top == '/':
        for l in open(MT):
            f = l.split()
            if len(f) > 2 and f[2] in REAL:
                mp = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), f[1])      # /proc/mounts 는 공백 등을 \040 처럼 8진으로 적는다
                if under(mp) and mp not in tops: tops.append(mp)
        if '/' not in tops and MT == '/proc/mounts': tops.insert(0, '/')      # 뿌리가 목록에 없는 형식이어도 본다
    elif top not in tops: tops.append(top)
seen = set()
for top in tops:
    if not os.path.exists(top): continue
    dev = os.lstat(top).st_dev
    for d, ds, fs in os.walk(top):
        ds[:] = [x for x in ds if under(os.path.join(d, x)) and os.lstat(os.path.join(d, x)).st_dev == dev]
        for f in fs:
            p = os.path.join(d, f)
            if p in seen: continue
            seen.add(p)
            try:
                if not os.path.isfile(p) or os.path.islink(p): continue
                if has_key(p): print(p)
            except OSError: pass
PY
}
# key_allowed: 표준 입력의 키 파일 경로마다 'ALLOW <경로>' 또는 'DENY <경로>'. 허용은 패키지가 설치한 그대로의 파일뿐이다(REL4-N18):
#   - /usr 아래(/usr/local 제외)의 시험 폴더(tests · testing · testdata · fixtures · vectors) · /usr/share/doc 의 파일도 아래 패키지 원본 조건으로만(REL3-N1)
#   - /usr 의 __pycache__/*.pyc 이고(시험 폴더 조건 없음) 같은 자리 원본 .py 가 아래 패키지 원본 조건을 만족하며, magic 이 파일 이름 태그의 Python 판(디스크에 그 판이 있음),
#     머리의 원본 mtime · 크기(PEP 552 hash 기반이면 source hash)가 원본과 같고, .pyc 안의 키 글자가 원본에도 그대로 있다(pyc_matches, 출고 검사기와 같은 글자)
#   - 패키지 원본(pkg_file): /usr/lib · /usr/share · /usr/bin · /usr/sbin 의 dpkg 파일이고 MD5 가 패키지 md5sums 와 같다(바뀌지 않은 Ubuntu 패키지 파일. 예: 라이브러리 안의 상수).
#     제외: md5sums 가 없는 패키지의 파일, conffile(*.conffiles), dpkg-divert 로 옮긴 경로(diversions 의 양쪽), 경로 어디든 심볼릭 링크가 있는 파일,
#     /opt · venv(pip) 아래 파일(경로 접두어로 이미 밖이지만 따로 막는다)
#   - venv 의 site-packages 아래 시험 폴더이고, pip 가 설치한 그대로(*.dist-info/RECORD 의 sha256 과 같고 링크 없음, REL3-N2)
#   examples · docs 폴더(venv) · /usr/local · 패키지 목록에 없거나 내용이 바뀐 파일 · /var · /etc 의 파일은 허용하지 않는다(실수로 둔 실제 키가 통과하지 않게)
# 경로는 표준 입력으로 받으므로 프로그램은 heredoc 이 아니라 -c 로 넘긴다. KEY_ROOT 는 시험용(파일을 읽을 뿌리, 기본 /)
KEY_ALLOWED_PY=$(cat <<'PY'
import base64, glob, hashlib, os, re, sys
info, venv, root = sys.argv[1], sys.argv[2], sys.argv[3]      # python3 -c: argv[0] = '-c'
test = re.compile(r'/(?:tests?|testing|testdata|test_data|fixtures?|vectors)/')
pyc = re.compile(r'^(.*)/__pycache__/([^/.]+)\.(cpython-\d+)(?:\.opt-\d)?\.pyc$')
HDR = re.compile(rb'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----')      # key_files 와 같은 식
BODY = re.compile(rb'(?:[ \t\r\n]|\\[nr])*(?:(?:Proc-Type|DEK-Info|Comment):[^\r\n\\]{0,200}(?:\r?\n|\\[nr])(?:[ \t\r\n]|\\[nr])*){0,4}'
                  rb'(?:[A-Za-z0-9+/=](?:[ \t\r\n]|\\[nr])*){40}')
PYC_MAGIC = {'cpython-38': 3413, 'cpython-39': 3425, 'cpython-310': 3439, 'cpython-311': 3495, 'cpython-312': 3531, 'cpython-313': 3571, 'cpython-314': 3627}
def pyc_matches(pyc, src, mtime, size, tag, texts):
    if len(pyc) < 16 or tag not in PYC_MAGIC or pyc[:4] != PYC_MAGIC[tag].to_bytes(2, 'little') + b'\r\n': return False
    flags = int.from_bytes(pyc[4:8], 'little')
    if flags == 0:
        if int.from_bytes(pyc[8:12], 'little') != int(mtime) & 0xFFFFFFFF or int.from_bytes(pyc[12:16], 'little') != size & 0xFFFFFFFF: return False
    elif flags in (1, 3):
        import importlib.util
        if importlib.util.MAGIC_NUMBER != pyc[:4] or importlib.util.source_hash(src) != pyc[8:16]: return False
    else: return False
    lines = [l for t in texts for l in t.splitlines() if l.strip()]
    joined = src.replace(b'\\\n', b'')      # 문자열 안의 줄 끝 역슬래시(줄 잇기)는 컴파일하면 사라진다
    return bool(lines) and all(l in src or l in joined for l in lines)
def py_dir(tag): return '/usr/lib/python3.%s' % tag[len('cpython-3'):]
dpkg, md5 = set(), {}
for f in glob.glob(os.path.join(info, '*.list')):
    try: dpkg.update(l.rstrip('\n') for l in open(f, errors='replace'))
    except OSError: pass
conff, div = set(), set()
for f in glob.glob(os.path.join(info, '*.conffiles')):
    try: conff.update(l.split()[0] for l in open(f, errors='replace') if l.strip())
    except OSError: pass
try:
    D = [l.rstrip('\n') for l in open(os.path.join(os.path.dirname(info.rstrip('/')), 'diversions'), errors='replace')]
    for k in range(0, len(D) - 2, 3): div.update(D[k:k + 2])      # 세 줄씩: 원래 경로 · 옮긴 경로 · 옮긴 패키지
except OSError: pass
for f in glob.glob(os.path.join(info, '*.md5sums')):
    try:
        for l in open(f, errors='replace'):
            h, _, q = l.rstrip('\n').partition('  ')
            if q: md5['/' + q] = h
    except OSError: pass
rec = {}      # venv 파일 경로 → RECORD 의 sha256(urlsafe base64, 채움 없음)
for r in glob.glob(os.path.join(root, venv.lstrip('/'), 'lib', 'python3*', 'site-packages', '*.dist-info', 'RECORD')):
    sp = os.path.dirname(os.path.dirname(r))[len(root.rstrip('/')):] or '/'
    try:
        for l in open(r, errors='replace'):
            f = l.rstrip('\n').split(',')
            if len(f) >= 2 and f[1].startswith('sha256='): rec[os.path.normpath(os.path.join(sp, f[0]))] = f[1][7:]
    except OSError: pass
RROOT = os.path.realpath(root)
def no_link(p):      # 파일 자신과 상위 폴더 어디에도 심볼릭 링크가 없다(링크가 패키지 밖 파일을 가리키지 않게)
    full = os.path.join(root, p.lstrip('/'))
    return not os.path.islink(full) and os.path.realpath(full) == os.path.join(RROOT, p.lstrip('/'))
def pkg_file(p):
    if p not in md5 or p in conff or p in div or p.startswith(('/opt/', venv.rstrip('/') + '/')): return False
    if not p.startswith(('/usr/lib/', '/usr/share/', '/usr/bin/', '/usr/sbin/')) or not no_link(p): return False
    try: return hashlib.md5(open(os.path.join(root, p.lstrip('/')), 'rb').read()).hexdigest() == md5[p]
    except OSError: return False
def venv_file(p):      # pip 가 설치한 그대로: RECORD 의 sha256 과 같고 링크가 없다(REL3-N2)
    q = os.path.normpath(p)
    if q not in rec or not no_link(q): return False
    try: d = hashlib.sha256(open(os.path.join(root, q.lstrip('/')), 'rb').read()).digest()
    except OSError: return False
    return base64.urlsafe_b64encode(d).rstrip(b'=').decode() == rec[q]
def pyc_ok(p, m):      # .pyc: 같은 자리 원본 .py 가 pkg_file 이고 magic · 머리 · 걸린 키 글자가 원본과 맞다(출고 검사기 Pkg.pyc_ok 와 같은 조건)
    src = '%s/%s.py' % m.group(1, 2)
    if not os.path.isdir(os.path.join(root, py_dir(m.group(3)).lstrip('/'))) or not no_link(p) or not pkg_file(src): return False
    try:
        a = open(os.path.join(root, p.lstrip('/')), 'rb').read(); fs_ = os.path.join(root, src.lstrip('/')); b = open(fs_, 'rb').read(); st = os.stat(fs_)
    except OSError: return False
    texts = []
    for k in HDR.finditer(a):
        e = BODY.match(a, k.end())
        if e: texts.append(a[k.start():e.end()])
    return pyc_matches(a, b, st.st_mtime, st.st_size, m.group(3), texts)
for p in (l.strip() for l in sys.stdin):
    if not p: continue
    usr = p.startswith('/usr/') and not p.startswith('/usr/local/')
    m = pyc.match(p)
    # 시험 폴더 · /usr/share/doc 의 dpkg 파일도 pkg_file(md5 · 링크 · conffile · divert)로만 판정한다(REL3-N1: 예전 'p in dpkg' 분기는 내용이 바뀐 파일과 링크를 통과시켰다)
    ok = (usr and m is not None and pyc_ok(p, m)) or \
         (usr and pkg_file(p)) or \
         (p.startswith(venv + '/lib/') and '/site-packages/' in p and test.search(p) and venv_file(p))
    print(('ALLOW ' if ok else 'DENY ') + p)
PY
)
key_allowed(){ python3 -I -c "$KEY_ALLOWED_PY" "${DPKG_INFO:-/var/lib/dpkg/info}" "${LYN_VENV:-/opt/nsx-troubleshooter/venv}" "${KEY_ROOT:-/}"; }

# >>> osdisk (tests/qa/test_ff_osdisk.py 가 이 표식 사이를 잘라 가짜 /sys/block 으로 돌린다)
# C-OSDISK: OVA 의 OS 디스크는 이 디스크 그대로 나간다. 크기가 ff.OS_DISK_GB 와 다르거나(OVF capacity 와 어긋남) 파티션이 디스크 끝(GPT 보조 표 34섹터 앞)을
# 넘으면 배포가 실패하거나 파일 시스템이 깨지므로 아무것도 지우기 전에 멈춘다. osdisk_check <디스크 이름(sda)> <GB>, /sys/block 은 SYSB 로 바꿀 수 있다
osdisk_check(){ local d=$1 gb=$2 sb=${SYSB:-/sys/block} sz p st ps
  [ -r "$sb/$d/size" ] || fail "OS disk $d: $sb/$d/size is not readable"
  sz=$(cat "$sb/$d/size")
  [ "$sz" = $((gb * 2097152)) ] || fail "OS disk $d is $((sz / 2097152)) GB ($sz sectors); the OVA needs exactly $gb GB (ff.OS_DISK_GB). Move the OS to a $gb GB disk first (RELEASING.md 3-3)"
  for p in "$sb/$d/$d"*; do
    [ -r "$p/start" ] || continue
    st=$(cat "$p/start"); ps=$(cat "$p/size")
    if [ $((st + ps)) -gt $((sz - 33)) ]; then fail "partition ${p##*/} ends at sector $((st + ps - 1)), beyond the usable end of the $gb GB OS disk ($((sz - 34)))"; fi
  done
  echo "seal: OS disk $d $gb GB, partitions inside the disk"; }
# <<< osdisk
OSDEV=$(lsblk -no PKNAME "$(findmnt -no SOURCE /)" | head -1)
OSGB=$(python3 -I -c 'import sys; sys.path.insert(0, "/opt/nsx-troubleshooter/app"); import ff; print(ff.OS_DISK_GB)') || fail "cannot read ff.OS_DISK_GB from the installed app"
osdisk_check "$OSDEV" "$OSGB"

# 호스트 이름: 파일만 바꾸면 끄는 동안 rsyslog · journald 가 빌드 VM 이름으로 계속 쓴다(1.0.0.0 OVA 의 syslog · auth.log · journal 에서 실제로 발견).
# 실행 중 이름부터 바꾼다. 고객 VM 의 이름은 첫 부팅 때 nts-firstboot 가 OVF 속성 hostname(비우면 nsx-troubleshooter)으로 정한다
must hostnamectl set-hostname nsx-troubleshooter
must sh -c 'echo nsx-troubleshooter > /etc/hostname; printf "127.0.0.1 localhost\n127.0.1.1 nsx-troubleshooter\n" > /etc/hosts'

LYN_SERVICES='nsx-troubleshooter lynceus-update lynceus-llm lynceus-llm-gpu lynceus-voice lynceus-gpu-probe'
systemctl stop $LYN_SERVICES 2>/dev/null || true      # 없는 서비스(GPU 판 등)는 오류. 멈췄는지는 다음 줄이 하나씩 확인한다
for s in $LYN_SERVICES; do if systemctl is-active -q "$s"; then fail "$s did not stop"; fi; done
# 로그를 쓰는 서비스와 예약 작업: 이 뒤로 디스크 로그가 늘지 않게 멈추고 이번 부팅 동안만 가린다(--runtime: /run 에만 남아 출고 디스크의 설정은 그대로).
# journald 는 /run 의 설정 조각으로 이번 부팅 동안만 Storage=volatile 로 다시 띄운다(끄는 동안의 기록도 /run/log/journal 로만 간다)
# OS 보안 설정(deploy/os-hardening.sh) 확인: 결과 전체를 seal 로그(호스트 vmware.log 로도 나감)에 남긴다. 설정 파일이 빠졌으면 멈춘다
# (원본 VM 을 이번 판으로 업그레이드하지 않은 것). 나머지 FAIL 은 기록만 한다: 첫 OVA 검증 뒤 엄격하게 바꿀 수 있다(docs/SECURITY-HARDENING-OS.md)
for f in /etc/ssh/sshd_config.d/60-lynceus.conf /etc/sysctl.d/60-lynceus-net.conf /etc/issue.net /usr/local/sbin/lynceus-hardening-check; do
  [ -f "$f" ] || fail "OS hardening file $f is missing (upgrade the source VM with this version first: deploy/os-hardening.sh)"; done
if /usr/local/sbin/lynceus-hardening-check; then echo "seal: OS hardening check passed"; else echo "seal: OS hardening check reported FAIL lines (see above); not a seal stop"; fi
# auditd: 로그를 비우기 전에 멈춘다(규칙이 -e 2 로 잠겨 있어도 데몬은 멈출 수 있다). auditd.service 는 RefuseManualStop 이라 systemctl stop 대신 신호로 멈추고
# 이번 부팅 동안만 가린다(--runtime: 고객 VM 은 첫 부팅부터 auditd 가 켜진다)
if systemctl is-active -q auditd.service; then systemctl mask --runtime auditd.service 2>/dev/null || true; must auditctl --signal stop; fi
for i in $(seq 1 20); do if pidof auditd >/dev/null; then sleep 1; else break; fi; done
if pidof auditd >/dev/null; then fail "auditd did not stop"; fi
LOGGERS='rsyslog.service syslog.socket sysstat.service sysstat-collect.timer sysstat-summary.timer cron.service logrotate.timer apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service man-db.timer motd-news.timer'
systemctl stop $LOGGERS 2>/dev/null || true; systemctl mask --runtime $LOGGERS 2>/dev/null || true      # 설치되지 않은 단위는 오류. 핵심 셋은 다음 줄이 확인한다
for s in rsyslog.service sysstat.service cron.service; do if systemctl is-active -q "$s"; then fail "$s did not stop"; fi; done
must mkdir -p /run/systemd/journald.conf.d
must sh -c 'printf "[Journal]\nStorage=volatile\n" > /run/systemd/journald.conf.d/zz-lynceus-seal.conf'
must systemctl restart systemd-journald
must journalctl --relinquish-var

# 네트워크 구성: 빌드 VM 의 주소가 든 netplan 을 남기지 않는다. 고객 VM 의 구성은 첫 부팅 때 nts-firstboot 가 OVF 속성(ip · gateway · dns, 비우면 DHCP)으로
# /etc/netplan/50-nts.yaml 을 새로 쓴다(남겨 둘 출고 구성 파일은 없다). 확장자와 상관없이 /etc/netplan 아래를 전부 지우고, 아래에서 고정 주소가 남았는지 확인한다.
must touch /etc/cloud/cloud-init.disabled
clear /etc/netplan /run/netplan
# SSH: 호스트 키는 nts-firstboot 가 첫 초기 구성에서 ssh-keygen -A 로 새로 만든다(고객 VM 마다 다른 키)
# sshd_config.d: 빌드 VM 의 조각(cloud-init 50-cloud-init.conf 등)은 지우고 Lynceus 보안 설정(60-lynceus.conf, deploy/os-hardening.sh)만 남긴다
must find /etc/ssh/sshd_config.d -mindepth 1 -maxdepth 1 ! -name 60-lynceus.conf -exec rm -rf {} +
must rm -f /etc/sudoers.d/90-* /etc/ssh/ssh_host_*
must sh -c 'printf "PermitRootLogin no\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nMaxAuthTries 3\nLoginGraceTime 30\nMaxStartups 10:30:60\n" > /etc/ssh/sshd_config.d/10-nts.conf'
# cloud-init 인스턴스 자료(빌드 VM 의 네트워크 · 호스트 · write_files 정보)
if command -v cloud-init >/dev/null; then must cloud-init clean --logs --seed; fi
clear /var/lib/cloud
# 로그인 안내(motd) 캐시: 'IPv4 address for ens192: <빌드 VM 주소>' 같은 줄이 남는다
clear /var/lib/update-notifier
must rm -rf /var/cache/motd-news /var/lib/landscape/landscape-sysinfo.cache /run/motd.dynamic /var/lib/ubuntu-release-upgrader/release-upgrade-available
# 계정: 출고 상태(잠김 + 암호 변경 필요)로 되돌린다. 첫 부팅의 nts-firstboot 가 초기화 표식이 없으므로 OVF 암호로 chpasswd · usermod -U 를 하고
# chage -d 0 으로 다시 첫 로그인 때 암호를 바꾸게 한다(새 1.0.0.0 배포와 같은 흐름). 빌드 VM 에서 바꾼 암호 기한 · 실패 횟수도 기본값으로
for u in root ntsadmin; do must usermod -p '!' "$u"; done      # 잠금 + 해시 자체를 지운다(빌드 암호의 해시가 '!' 뒤에 남지 않게). 첫 부팅이 chpasswd 로 새로 넣는다
must passwd -l root; must passwd -l ntsadmin
for u in root ntsadmin; do must chage -d 0 -m 0 -M 99999 -W 7 -I -1 -E -1 "$u"; if command -v faillock >/dev/null; then must faillock --user "$u" --reset; fi; done
must rm -rf /home/ubuntu
# 홈: /root(seal.sh 사본 · .ssh/known_hosts · 기록 포함)와 /home 아래 모든 홈을 비우고 기본 파일(.bashrc · .profile · .bash_logout)만 다시 놓는다
reset_home /root root
for h in /home/*; do if [ ! -d "$h" ]; then continue; fi; reset_home "$h" "$(stat -c %U "$h")"; done
must sed -i -E '/^ubuntu:/d' /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/subuid /etc/subgid
must sed -i -E 's/([:,])ubuntu(,|$)/\1\2/; s/,,/,/; s/:,/:/; s/,$//' /etc/group /etc/gshadow
# 계정 파일 백업(이전 해시가 든 /etc/shadow- 등, 매일 cron 이 만드는 /var/backups/*.bak)과 빌드 VM 에서 만든 자체 서명 키(snakeoil, 첫 부팅이 다시 만든다)
must rm -f /etc/shadow- /etc/gshadow- /etc/passwd- /etc/group- /var/backups/shadow.bak* /var/backups/gshadow.bak* /var/backups/passwd.bak* /var/backups/group.bak*
must rm -f /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem
# fwupd 의 기기별 클라이언트 키 · 인증서(/var/lib/fwupd/pki/secret.key · client.pem): 빌드 VM 에서 만들어진 개인 키다. 고객 VM 에서 fwupd 가 처음 필요할 때 새로 만든다
# 멈추기만 하면 fwupd-refresh.timer 나 D-Bus 활성화로 다시 떠서 0 채우기 동안 키를 다시 만들 수 있다(REL5-N2). 이번 부팅 동안만 가린다(--runtime: 출고 디스크 설정은 그대로)
systemctl stop fwupd-refresh.timer fwupd.service 2>/dev/null || true; systemctl mask --runtime fwupd.service fwupd-refresh.timer 2>/dev/null || true
if systemctl is-active -q fwupd.service; then fail "fwupd.service did not stop"; fi
clear /var/lib/fwupd/pki
# 앱 데이터: 인벤토리 · 감사 기록(app.db) · 백업(backups/*.db) · 녹화 · 수집 묶음 전부, 초기화 · AI 구성 표식, 모델
clear /var/lib/nsx-troubleshooter /var/lib/lynceus-models /var/lib/lynceus-voice-models
clear /etc/nsx-troubleshooter      # 빌드 VM 의 암호 키: 고객 VM 은 첫 시작 때 자기 키를 만든다(모든 고객이 같은 키를 쓰지 않게)
must rm -rf /var/lib/lynceus-firstboot /etc/lynceus-ai.deploy /etc/lynceus-ai.deploy.tmp /etc/lynceus-datadisk.json /etc/lynceus-datadisk.json.tmp      # 데이터 디스크 결과(nts-firstboot): 고객 VM 은 첫 부팅에서 새로 쓴다
# 빌드 VM 의 첫 부팅이 멈춘 적이 있으면 /etc/issue 에 멈춘 이유가 적혀 있다(nts-firstboot issue_note). 보관해 둔 원래 판으로 되돌린다
if [ -f /etc/issue.lynceus-orig ] && [ ! -L /etc/issue.lynceus-orig ]; then must mv -f /etc/issue.lynceus-orig /etc/issue; fi
must rm -f /etc/issue.lynceus-orig /etc/issue.tmp /etc/issue.lynceus-orig.tmp
# 업데이트 보관본(previous/app.db.* = 업그레이드 직전 데이터베이스 사본)과 되돌리기 작업 폴더: 새 OVA 에는 되돌릴 이전 판이 없다. 화면 업데이트 적용기의 빌드 중 흔적
must rm -rf /opt/nsx-troubleshooter/previous /opt/nsx-troubleshooter/rollback-current
# 업데이트 적용기 상태: 상태 파일(status.json · gpu-status.json · rootpw-status.json · rootpw-pending.json · 잠금)과 spool(.lup 사본) · work(<실행 id> 풀린 판)를 비우고
# 적용기 기록(/var/log/lynceus-update.log, 회전본 포함)을 지운다. 업데이트 이력은 app.db 의 update_history 표에만 있고 app.db 는 아래에서 파일째 지운다.
# 폴더 셋(755 · 700 · 700)은 runtime-setup.sh 가 만든 그대로 둔다(적용기도 시작할 때 다시 확인한다). 마지막에 이 셋 말고 아무것도 없는지 확인한다
must rm -f /var/lib/lynceus-update/status.json /var/lib/lynceus-update/gpu-status.json /var/lib/lynceus-update/rootpw-status.json /var/lib/lynceus-update/rootpw-pending.json \
  /var/lib/lynceus-update/lock /var/lib/lynceus-update/*.json /var/lib/lynceus-update/*.tmp      # rootpw-pending.json: 콘솔 확인을 기다리는 root 암호(SEC-05)
clear /var/lib/lynceus-update/spool /var/lib/lynceus-update/work
must rm -f /var/log/lynceus-update.log*
# OS 보안 점검 보고서(/var/lib/lynceus-hardening): 빌드 원본에서 쓴 보고서(빌드 VM 이름 · seal 도중 결과)가 OVA 에 남으면 새 장비의 보안 적용 현황에
# 첫 점검(부팅 2분 뒤) 전까지 다른 장비의 결과가 보인다(QA 결함 24). 타이머 · 서비스를 멈추고 지운다. 보고서가 없으면 화면은 missing 으로 보인다
systemctl stop lynceus-hardening-report.timer lynceus-hardening-report.service 2>/dev/null || true
must rm -f /var/lib/lynceus-hardening/report.txt /var/lib/lynceus-hardening/report.tmp
# 시간 동기화: 빌드 VM 의 NTP 서버(nts-firstboot 가 쓴 것). 첫 부팅 때 OVF 속성 ntp 로 다시 쓴다
must rm -f /etc/systemd/timesyncd.conf.d/nts.conf
# 충돌 기록 · 코어 덤프(압축 .zst 라 출고 검사가 안을 못 본다 · 앱 메모리 = 인벤토리)
clear /var/crash /var/lib/systemd/coredump
# 내장 AI 의 대화 캐시(llama-server --slot-save-path: 질문 · 인벤토리 문맥이 들어 있다)
clear /var/cache/lynceus-llm /var/cache/lynceus-llm-gpu
# SQLite 파일 자체를 지운다(행만 지우면 페이지 · 빈 공간 · WAL 에 남는다). Lynceus 가 쓰는 위치와 관리자 홈 · 임시 폴더
# -delete 를 쓰지 않는다: GNU find 는 -delete 가 -depth 를 켜고 -depth 에서는 -prune 이 듣지 않아 오류로 끝난다(시험 빌드에서 실제로 멈춤). -exec rm 으로 지운다
DBDIRS=; for d in /var/lib/nsx-troubleshooter /opt/nsx-troubleshooter /var/lib/lynceus-update /root /home /tmp /var/tmp; do if [ -d "$d" ]; then DBDIRS="$DBDIRS $d"; fi; done
must find $DBDIRS -xdev -path /opt/nsx-troubleshooter/venv -prune -o -type f \
  \( -name '*.db' -o -name '*.db-wal' -o -name '*.db-shm' -o -name '*.db-journal' -o -name '*.sqlite' -o -name '*.sqlite3' -o -name 'app.db.*' \) -print -exec rm -f {} +
must truncate -s0 /etc/machine-id; must rm -f /var/lib/dbus/machine-id /var/lib/systemd/random-seed
# 업그레이드 뒤 남은 옛 파일 · 판 확인(C1 · C5, 필수): upgrade.sh 의 put() 은 app · static 을 지우고 새 판으로 통째로 바꾸므로 빠진 파일이 남지 않는다.
# ova_build 가 빌드에 쓴 .lup(LYN_BUILD_LUP, 필수)와 비교 스크립트를 /tmp 에 올린다. 없으면 대조 없이 OVA 가 나가므로 멈춘다(REL4-N3).
# 설치된 판(/opt/nsx-troubleshooter/VERSION)이 .lup 의 판과 다르면 멈춘다: ova_build 는 .lup 판이 저장소 VERSION 과 같을 때만 시작하므로
# 옛 판이 설치된 원본으로 새 판 이름의 OVA 를 만들 수 없다(REL4-N4). runtime-setup.sh 가 설치 때 만드는 파일은 tree_vs_lup.py 의 RUNTIME 목록으로 따로 센다(REL4-N2)
[ -f /tmp/lynceus-build.lup ] || fail "/tmp/lynceus-build.lup is missing: ova_build uploads the .lup of LYN_BUILD_LUP; the installed tree cannot be compared"
[ -f /tmp/tree_vs_lup.py ] || fail "/tmp/lynceus-build.lup is there but /tmp/tree_vs_lup.py is not"
WANT=$(python3 -I /tmp/tree_vs_lup.py --version /tmp/lynceus-build.lup) || fail "cannot read the version of /tmp/lynceus-build.lup"
HAVE=$(cat /opt/nsx-troubleshooter/VERSION 2>/dev/null || true)      # 없으면 아래 줄이 'none' 으로 멈춘다
[ -n "$WANT" ] && [ "$HAVE" = "$WANT" ] || fail "the installed Lynceus is version '${HAVE:-none}', the build package is '$WANT' (upgrade the source VM first)"
python3 -I /tmp/tree_vs_lup.py /tmp/lynceus-build.lup /opt/nsx-troubleshooter || fail "the installed Lynceus tree differs from the signed file list of the build package (see the list above)"
# OS 패키지 보안 최소 판(2026-12 Ubuntu noble 보안 공지 기준, docs/SECURITY-HARDENING-OS.md). 설치된 패키지가 이보다 낮으면 봉인하지 않는다:
# OVA 의 OS 패치 수준은 원본 VM 을 마지막으로 갱신한 날에 묶이므로(.lup 은 OS 패키지를 바꾸지 않는다) 빌드 전에 apt-get full-upgrade · 재부팅을 한다
# 최소 판은 Ubuntu noble-security 에 실제로 나온 판만 적는다(USN · sec-audit E2 표). 2026-12-12 libssl3t64 를 나오지 않은 3.19 로 적어 seal 이 멈췄다(수정판은 3.18, 2026-12-02)
OSMIN='openssh-server 1:9.6p1-3ubuntu13.20
sudo 1.9.15p5-3ubuntu5.24.04.4
pkexec 124-2ubuntu1.24.04.4
libc6 2.39-0ubuntu8.13
systemd 255.4-1ubuntu8.18
libpam-modules 1.5.3-5ubuntu5.7
libssl3t64 3.0.13-0ubuntu3.18
libgnutls30t64 3.8.3-1.1ubuntu3.6
libexpat1 2.6.1-2ubuntu0.9
libsqlite3-0 3.45.1-1ubuntu2.12
libxml2 2.9.14+dfsg-1.3ubuntu3.10
python3.12 3.12.3-1ubuntu0.18
zlib1g 1:1.3.dfsg-3.1ubuntu2.3
liblzma5 5.6.1+really5.4.5-1ubuntu0.4
libpcap0.8t64 1.10.4-4.1ubuntu3.2
tcpdump 4.99.4-3ubuntu4.24.04.1
open-vm-tools 2:12.5.0-1~ubuntu0.24.04.2
libcurl4t64 8.5.0-2ubuntu10.16
libssh-4 0.10.6-2ubuntu0.6
gpg 2.4.4-2ubuntu17.6
apt 2.8.4ubuntu0.1
util-linux 2.39.3-9ubuntu6.7
coreutils 9.4-3ubuntu6.3
procps 2:4.0.4-4ubuntu3.3
less 590-2ubuntu2.1
libkrb5-3 1.20.1-6ubuntu2.12
libnghttp2-14 1.59.0-1ubuntu0.5
libgcrypt20 1.10.3-2ubuntu0.2
libtasn1-6 4.19.0-3ubuntu0.24.04.2
rsync 3.2.8-0ubuntu0.24.04.1
cups-daemon 2.4.7-1.2ubuntu7.17
avahi-daemon 0.8-13ubuntu6.2'
LOW=
while read -r p_ v_; do
  h_=$(dpkg-query -W -f '${Status} ${Version}' "$p_" 2>/dev/null | sed -n 's/^install ok installed //p')
  [ -n "$h_" ] || continue
  dpkg --compare-versions "$h_" ge "$v_" || LOW="$LOW $p_ $h_<$v_;"
done <<< "$OSMIN"
[ -z "$LOW" ] || fail "OS packages below the security minimum (run apt-get full-upgrade and reboot the source VM):$LOW"
KABI=$(uname -r | sed -nE 's/^6\.8\.0-([0-9]+)-.*/\1/p')
[ -z "$KABI" ] || [ "$KABI" -ge 155 ] || fail "kernel $(uname -r) is below 6.8.0-155 (2026 actively exploited kernel flaws). Install the new kernel and reboot the source VM"
for p_ in needrestart udisks2; do ! dpkg-query -W -f '${Status}' "$p_" 2>/dev/null | grep -q ' installed$' || fail "$p_ is installed; the appliance does not use it (local privilege escalation history). apt-get purge $p_"; done
dpkg-query -W -f '${Package} ${Version}\n' | sort > /run/lynceus-os-packages.txt; echo "OS packages: $(wc -l < /run/lynceus-os-packages.txt) installed, all at or above the security minimum (list: /run/lynceus-os-packages.txt)"
# 임시 폴더: /tmp/seal.sh(이미 /run 사본으로 실행 중이라 열려 있지 않다)와 빌드 흔적
clear /tmp /var/tmp
# 커널 헤더(linux-headers): 실행에 쓰지 않는다. GPU 드라이버 팩은 미리 빌드된 모듈(linux-modules-nvidia-*)만 쓰고 DKMS 는 거부한다
# (deploy/nvidia-driver-install.sh). 그 안의 커널 selftest 스크립트에 사설 대역 예시 주소가 있어 출고 검사에 걸리므로 패키지째 지운다.
# 지우면서 함께 빠지는 것은 헤더를 끌어오는 메타 패키지(linux-generic · linux-virtual 등)뿐이어야 한다: 모의 실행으로 먼저 확인하고, 그 밖의 것이 빠지면 멈춘다
HDR=$(dpkg-query -W -f '${Package} ${Status}\n' 'linux-headers-*' 2>/dev/null | awk '/ installed$/{print $1}' || true)      # 패키지가 하나도 없으면 dpkg-query 는 1
if [ -n "$HDR" ]; then
  [ -z "$(ls -A /var/lib/dkms 2>/dev/null)" ] || fail "DKMS modules are installed; they need the kernel headers"
  for m in $(dpkg-query -W -f '${Package} ${Status}\n' 'linux-image-generic*' 'linux-image-virtual*' 2>/dev/null | awk '/ installed$/{print $1}' || true); do must apt-mark manual "$m"; done      # 커널 메타 패키지는 남긴다
  RM=$(apt-get -s purge $HDR 2>/dev/null | awk '/^Purg /{print $2}' | grep -vE '^linux-headers-|^linux-(generic|virtual)(-hwe-[0-9.]+)?$' || true)
  [ -z "$RM" ] || fail "removing the kernel headers would also remove: $RM"
  must env DEBIAN_FRONTEND=noninteractive apt-get -y -q purge $HDR
fi
[ -z "$(ls -d /usr/src/linux-headers-* 2>/dev/null)" ] || fail "kernel headers are still in /usr/src"
must apt-get clean; must rm -rf /var/lib/apt/lists/*
# 로그: journald 는 위에서 /run(tmpfs)으로 옮겼다. 디스크의 저널을 지우고, 회전된 로그(.gz · .N · .old)는 파일째 지우고 나머지는 비운다
clear /var/log/journal
must find /var/log -xdev -type f \( -name '*.gz' -o -name '*.[0-9]' -o -name '*.[0-9].log' -o -name '*.old' -o -name '*.xz' -o -name '*.zst' \) -delete
must find /var/log -xdev -type f -exec truncate -s0 {} +

# 확인: Lynceus 데이터베이스 파일이 하나라도 남았으면 봉인하지 않는다(끄지 않으면 OVA 빌드가 멈춘다)
LEFT=$(find / -xdev -path /proc -prune -o -path /opt/nsx-troubleshooter/venv -prune -o -type f \( -name 'app.db' -o -name 'app.db-*' -o -name 'app.db.*' -o -name 'app-schema*.db' \) -print) || fail "the search for Lynceus database files did not finish"
[ -z "$LEFT" ] || fail "Lynceus database files are still on the disk: $LEFT"
NET=$(grep -rlsE 'addresses|Address=|gateway4|via:' /etc/netplan /etc/systemd/network /etc/network/interfaces /etc/network/interfaces.d 2>/dev/null || true)      # 1 = 없음, 2 = 경로 없음(구성 없음과 같다)
[ -z "$NET" ] || fail "a fixed network configuration is still on the disk (a customer VM could take the build VM address): $NET"
[ -z "$(ls -A /etc/ssh/ssh_host_* 2>/dev/null)" ] || fail "SSH host keys are still on the disk"
# 데이터 디스크(두 번째 VMDK)는 고객 VM 의 첫 부팅에서 nts-firstboot 가 포맷 · fstab 에 넣는다. 빌드 VM 의 fstab 줄이 남으면 고객 VM 이 "데이터 디스크 없음"으로 멈춘다
DDIR=$(getent passwd nts | cut -d: -f6); [ -n "$DDIR" ] || fail "the nts account has no home (data) folder"      # 앱 데이터 폴더 = nts 의 홈(install.sh useradd -d)
! grep -qE "^[^#]*[[:space:]]$DDIR[[:space:]]" /etc/fstab || fail "/etc/fstab still mounts a data disk at $DDIR (the build VM must not have a data disk)"
! mountpoint -q "$DDIR" || fail "$DDIR is a mount point (detach the data disk from the build VM before sealing; the OVA adds an empty one)"
# 확인: 빌드 흔적이 남을 수 있는 폴더는 비었거나 기본 파일만 있어야 한다(REL2-N7 · REL3-N2). 남은 이름은 로그와 콘솔에 찍고 멈춘다
only /var/lib/lynceus-update spool work
[ ! -e /var/lib/lynceus-hardening ] || only /var/lib/lynceus-hardening      # 점검 보고서 폴더는 비어 있어야 한다(QA 결함 24)
# 폴더 셋은 runtime-setup.sh 가 만든 권한 그대로여야 한다(C2, REL4-N5)
for x in "/var/lib/lynceus-update 755" "/var/lib/lynceus-update/spool 700" "/var/lib/lynceus-update/work 700"; do set -- $x
  [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%a %U' "$1")" = "$2 root" ] || fail "$1 must be a folder, mode $2, owner root (now: $(stat -c '%a %U %F' "$1" 2>/dev/null || echo missing))"; done
# 설치 폴더 바로 아래에는 출고 구성만(업데이트 · 되돌리기 중간 사본 venv.new · venv.cur · previous.old 등이 남지 않게, REL4-N3). 실행기 폴더의 .old · .new 도
X=$(find /opt/nsx-troubleshooter -mindepth 1 -maxdepth 1 ! -name app ! -name static ! -name venv ! -name VERSION ! -name requirements.txt ! -name installed.txt ! -name INTEGRITY.json -print)
[ -z "$X" ] || fail "/opt/nsx-troubleshooter must hold only app static venv VERSION requirements.txt installed.txt; also there: $X"
X=$(find /opt -mindepth 1 -maxdepth 1 \( -name '*.old' -o -name '*.new' \) -print); [ -z "$X" ] || fail "interrupted update copies are still in /opt: $X"
only /var/lib/nsx-troubleshooter
only /root .bashrc .profile .bash_logout
for h in /home/*; do if [ -d "$h" ]; then only "$h" .bashrc .profile .bash_logout; fi; done
for d in /tmp /var/tmp /var/crash /var/lib/systemd/coredump /var/lib/cloud /etc/netplan /var/lib/fwupd/pki /etc/nsx-troubleshooter /var/cache/lynceus-llm /var/cache/lynceus-llm-gpu /var/lib/lynceus-models /var/lib/lynceus-voice-models; do if [ -d "$d" ]; then only "$d"; fi; done
for f in /opt/nsx-troubleshooter/previous /opt/nsx-troubleshooter/rollback-current /etc/systemd/timesyncd.conf.d/nts.conf /var/lib/lynceus-firstboot /etc/lynceus-datadisk.json /etc/lynceus-ai.deploy /etc/issue.lynceus-orig; do
  [ ! -e "$f" ] || fail "$f is still on the disk"; done
! grep -q 'Lynceus first boot stopped' /etc/issue || fail "/etc/issue still carries a first boot failure message"
[ -z "$(ls /var/log/lynceus-update.log* 2>/dev/null)" ] || fail "the update applier log is still on the disk"
no_archives /home /root /tmp /var/tmp /var/crash /var/lib/systemd/coredump /var/lib/nsx-troubleshooter /var/lib/lynceus-update /opt/nsx-troubleshooter
[ "$(hostname)" = nsx-troubleshooter ] || fail "the running host name is still $(hostname)"
# 자격 증명(REL3-C7). 값은 찍지 않고 종류 · 경로 · 개수만 남긴다
n=$(ls /etc/ssh/ssh_host_*_key 2>/dev/null | wc -l); [ "$n" -eq 0 ] || fail "credential: SSH host private keys in /etc/ssh: $n (nts-firstboot makes new ones with ssh-keygen -A)"
[ -r /etc/shadow ] && [ -r /etc/gshadow ] || fail "credential: /etc/shadow or /etc/gshadow cannot be read, so the account check would see nothing"      # 못 읽으면 빈 결과로 통과하지 않게
b=$(shadow_hashed /etc/shadow | tr '\n' ' '); [ -z "$b" ] || fail "credential: /etc/shadow has a password hash or an empty password for: $b(values not shown)"
b=$(awk -F: '$2 ~ /[$]/ {print $1}' /etc/gshadow 2>/dev/null | tr '\n' ' '); [ -z "$b" ] || fail "credential: /etc/gshadow has a group password hash for: $b(values not shown)"
for f in /etc/shadow- /etc/gshadow- /var/backups/shadow.bak /var/backups/gshadow.bak; do [ ! -e "$f" ] || fail "credential: account backup $f is still on the disk"; done
k=$(find /root /home -xdev \( -name authorized_keys -o -name authorized_keys2 -o -name 'id_*' \)) || fail "credential: the SSH user key search did not finish"; [ -z "$k" ] || fail "credential: SSH user keys in homes: $(echo "$k" | wc -l) ($k)"
k=$(grep -rlsE '[0-9a-f]{32}[$][0-9a-f]{64}|pbkdf2' /var/lib/nsx-troubleshooter /var/lib/lynceus-update || [ $? -eq 1 ]) || fail "credential: the password hash search did not run"; [ -z "$k" ] || fail "credential: password hashes in app data: $(echo "$k" | wc -l) file(s) ($k)"
k=$(key_files /var/lib/nsx-troubleshooter /var/lib/lynceus-update) || fail "credential: the key file search did not run (python3)"
k=$(printf '%s\n' "$k"; find /var/lib/nsx-troubleshooter /var/lib/lynceus-update -xdev -type f \( -name '*.key' -o -name '*.pem' -o -name 'id_*' \)) || fail "credential: the key file name search did not finish"
[ -z "$k" ] || fail "credential: key files in app data: $(echo "$k" | sort -u | wc -l) ($(echo "$k" | sort -u | tr '\n' ' '))"
KF=$(key_files /) || fail "credential: the key file search over / did not run (python3)"; KF=$(printf '%s\n' "$KF" | key_allowed) || fail "credential: the key path check did not run (python3)"
 KA=$(echo "$KF" | grep -c '^ALLOW ' || true); KX=$(echo "$KF" | sed -n 's/^DENY //p')
echo "credential: private keys in package test paths installed by dpkg or pip (allowed): $KA"
[ -z "$KX" ] || fail "credential: private keys outside the package test paths: $(echo "$KX" | wc -l) ($(echo "$KX" | tr '\n' ' '))"
for u in root ntsadmin; do
  [ "$(awk -F: -v u="$u" '$1 == u {print $3}' /etc/shadow)" = 0 ] || fail "$u is not set to change the password at the next login"
  awk -F: -v u="$u" '$1 == u {exit ($2 ~ /^!/) ? 0 : 1}' /etc/shadow || fail "$u is not locked"
done

must fstrim -av; sync
MPS=$(findmnt -rn -o TARGET -t ext2,ext3,ext4,xfs,btrfs,vfat) || fail "findmnt did not run"; [ -n "$MPS" ] || fail "no disk file system found to zero-fill"
DEVS=" $(for mp in $MPS; do stat -c %d "$mp"; done | tr '\n' ' ')"
# 열린 채 지운 파일(REL2-N8): 프로세스가 열고 있으면 지워도 블록이 풀리지 않아 0 채우기가 덮지 못하고, 끌 때 풀린 뒤 그 내용이 OVA 로 나간다.
# 디스크 파일 시스템 위의 그런 파일을 /proc/PID/fd 로 찾아 크기를 0 으로 줄인다(블록이 지금 풀린다). 경로 · 크기만 찍고 내용은 읽지 않는다.
# 패키지가 바꾼 실행 파일 · 라이브러리(/usr · /lib …)는 빌드 자료가 아니고, 줄이면 그것을 매핑한 프로세스가 죽을 수 있으므로 기록만 한다
open_deleted(){ local l p d z; for l in /proc/[0-9]*/fd/*; do p=$(readlink "$l" 2>/dev/null) || continue
    case $p in *' (deleted)') ;; *) continue ;; esac
    d=$(stat -L -c %d "$l" 2>/dev/null) || continue; case "$DEVS" in *" $d "*) ;; *) continue ;; esac
    case $p in /usr/*|/lib/*|/lib32/*|/lib64/*|/bin/*|/sbin/*) echo "note: a replaced package file is still open, left as is (not build data; truncating a mapped file could crash its process): $p" >&2; continue ;; esac
    z=$(stat -L -c %s "$l" 2>/dev/null) || continue; echo "$l $z $p"; done; }
OD=$(open_deleted); echo "open deleted files on disk before truncation:"; echo "${OD:-none}"
while read -r l z p; do if [ -n "$l" ] && [ "$z" != 0 ]; then : > "$l" 2>/dev/null || fail "cannot truncate the open deleted file $p ($l)"; fi; done <<< "$OD"
OD=$(open_deleted | awk '$2 != 0'); [ -z "$OD" ] || fail "open deleted files on disk still hold data after truncation: $OD"
# 스왑: 메모리에서 밀려난 앱 데이터가 남을 수 있다. 끄고 0으로 덮은 뒤 같은 UUID 로 다시 만든다(fstab 이 그대로 맞는다)
while read -r dev typ; do
  must swapoff "$dev"
  if [ "$typ" = file ]; then sz=$(( $(stat -c %s "$dev") / 1048576 )); must dd if=/dev/zero of="$dev" bs=1M count="$sz" conv=notrunc status=none; must mkswap "$dev"
  else u=$(blkid -s UUID -o value "$dev" || true); dd if=/dev/zero of="$dev" bs=1M status=none 2>/dev/null || true      # 장치 끝에서 'No space left' 로 끝난다
    [ -z "$(head -c 1048576 "$dev" | tr -d '\0' | head -c 1)" ] || fail "swap $dev was not zeroed"; must mkswap ${u:+-U "$u"} "$dev"; fi
  echo "zeroed swap $dev"
done < <(awk 'NR > 1 {print $1, $2}' /proc/swaps)
# 가득 찬 상태에서 부르는 정리(아래 zero-fill 3단계): 0 채우기 동안 쓰인 로그 줄(vmtoolsd 의 게스트 작업 기록 등)과 열린 채 지워진 파일을 비운다.
# 여기서 풀린 블록은 zero-fill 이 바로 다시 0으로 채운다. 로그 서비스는 위에서 멈췄고 journald 는 /run 에만 쓴다
full_state_cleanup(){ local OD l z p
  clear /var/log/journal
  must find /var/log -xdev -type f -size +0 -exec truncate -s0 {} +
  OD=$(open_deleted); while read -r l z p; do if [ -n "$l" ] && [ "$z" != 0 ]; then : > "$l" 2>/dev/null || fail "cannot truncate the open deleted file $p ($l)"; fi; done <<< "$OD"
  OD=$(open_deleted | awk '$2 != 0'); [ -z "$OD" ] || fail "open deleted files on disk still hold data in the zero-fill: $OD"; }
# >>> zero-fill (tests/qa/test_seal_zerofill.sh 가 이 표식 사이를 그대로 잘라 loop 파일 시스템에서 실행한다)
# 빈 공간을 0으로: 지운 파일의 내용이 빈 블록에 남아 OVA 의 VMDK grain 으로 나가지 않게 한다. 이 단계가 seal 의 마지막 쓰기 단계다(뒤에는 읽기 · fstrim · 끄기뿐).
# 통과 조건은 크기 허용 없이 "0이 아닌 빈 블록 0개"다. 파일 시스템마다(/ · /boot · /boot/efi · 그 밖의 디스크 파일 시스템):
#   1) ext4 의 reserved_clusters(root 도 못 쓰는 예약, 기본 4096 블록 = 16 MiB)를 seal 동안만 0으로 둔다. 두지 않으면 dd 가 그만큼을 남기고
#      ENOSPC 로 멈춘다(내부 시험 OVA 에서 남은 0이 아닌 빈 블록 루트 1,898 · /boot 82개가 모두 이 자리였다). 원래 값은 끝에서 되돌린다.
#   2) dd(1 MiB) 뒤 남은 조각을 블록(vfat 은 클러스터) 하나 단위 dd 로 다시 채운다. 빈 블록 수(statfs f_bfree)가 정확히 0이 아니면 멈춘다.
#   3) 가득 찬 상태에서 full_state_cleanup(로그 · 저널 · 열린 채 지운 파일 비우기)을 하고, 그때 풀린 블록을 다시 채워 0을 확인한다.
#   4) 가득 찬 상태에서 파일 시스템을 얼리고(fsfreeze: 저널을 제자리에 쓰고 쓰기를 막는다) 장치에서 비트맵 · FAT 을 읽어 남은 빈 블록의 내용을 본다.
#      0이 아닌 빈 블록이 하나라도 있으면 멈춘다.
#   5) 0 파일의 extent 트리 블록(데이터가 아닌 메타데이터)은 지우면 내용이 남은 채 빈 블록이 된다. 지우기 전에 번호를 적고, 지운 뒤 얼린 상태에서
#      그 블록이 비어 있을 때만 0으로 덮고 다시 읽어 확인한다.
#   6) 지운 뒤 늘어난 빈 블록 수가 0 파일이 차지하던 블록 수를 넘으면(0 채우기 뒤에 다른 것이 풀렸다) 멈춘다.
FREE_PY=$(cat <<'PY'
import os, struct, sys
def rd(fd, off, n):
    b = os.pread(fd, n, off)
    if len(b) != n: raise SystemExit('short read at %d' % off)
    return b
def u(fmt, b, o): return struct.unpack_from(fmt, b, o)[0]
def ext4(fd):
    sb = rd(fd, 1024, 1024)
    if u('<H', sb, 0x38) != 0xEF53: raise SystemExit('not an ext2/3/4 superblock')
    if u('<I', sb, 0x64) & 0x200: raise SystemExit('bigalloc is not supported')
    bs = 1024 << u('<I', sb, 0x18); b64 = u('<I', sb, 0x60) & 0x80
    cnt = u('<I', sb, 4) | ((u('<I', sb, 0x150) << 32) if b64 else 0)
    first, bpg, ipg, isz = u('<I', sb, 0x14), u('<I', sb, 0x20), u('<I', sb, 0x28), u('<H', sb, 0x58)
    dsz = u('<H', sb, 0xFE) if b64 else 32
    ng = (cnt - first + bpg - 1) // bpg; gdt = rd(fd, (first + 1) * bs, ng * dsz); gs = []
    for g in range(ng):
        d = gdt[g * dsz:(g + 1) * dsz]; w = dsz >= 64
        gs.append((u('<I', d, 0) | ((u('<I', d, 0x20) << 32) if w else 0), u('<I', d, 8) | ((u('<I', d, 0x28) << 32) if w else 0),
                   u('<H', d, 0x12), u('<H', d, 0xC) | ((u('<H', d, 0x2C) << 16) if w else 0)))
    return dict(bs=bs, cnt=cnt, first=first, bpg=bpg, ipg=ipg, isz=isz, gs=gs)
def ext4_free(fd, g):
    """(block, run) of free blocks from the on-disk bitmaps; groups never initialised (BLOCK_UNINIT) with free blocks are reported, not guessed"""
    runs, uninit = [], 0
    for i, (bb, it, fl, fr) in enumerate(g['gs']):
        if fl & 2:
            if fr: uninit += 1
            continue
        bm = rd(fd, bb * g['bs'], g['bs']); base = g['first'] + i * g['bpg']
        for k in range(min(g['bpg'], g['cnt'] - base)):
            if not bm[k >> 3] >> (k & 7) & 1:
                b = base + k
                if runs and runs[-1][0] + runs[-1][1] == b: runs[-1][1] += 1
                else: runs.append([b, 1])
    return runs, uninit
def fat(fd):
    bpb = rd(fd, 0, 512); bps, spc, res, nf = u('<H', bpb, 11), bpb[13], u('<H', bpb, 14), bpb[16]
    rde, ts = u('<H', bpb, 17), u('<H', bpb, 19) or u('<I', bpb, 32); fsz = u('<H', bpb, 22) or u('<I', bpb, 36)
    rds = (rde * 32 + bps - 1) // bps; ds = res + nf * fsz + rds; nc = (ts - ds) // spc
    if nc < 4085: raise SystemExit('FAT12 is not supported')
    t = rd(fd, res * bps, fsz * bps); w = 2 if nc < 65525 else 4; m = 0xFFFF if w == 2 else 0x0FFFFFFF
    runs = []
    for c in range(2, nc + 2):
        if (u('<H', t, c * 2) if w == 2 else u('<I', t, c * 4)) & m == 0:
            if runs and runs[-1][0] + runs[-1][1] == c: runs[-1][1] += 1
            else: runs.append([c, 1])
    return runs, bps * spc, ds * bps
def nonzero(fd, runs, size, off0, base):
    z = bytes(size * 256); bad = []
    for s, n in runs:
        k = 0
        while k < n:
            m = min(256, n - k); buf = rd(fd, off0 + (s - base + k) * size, m * size)
            if buf != z[:len(buf)]: bad += [s + k + j for j in range(m) if buf[j * size:(j + 1) * size].count(0) != size]
            k += m
    return bad
def openro(dev):
    fd = os.open(dev, os.O_RDONLY); os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED); return fd      # 장치 캐시의 옛 내용이 아니라 디스크를 읽는다
cmd, dev = sys.argv[1], sys.argv[2]
if cmd == 'scan':      # scan DEV TYPE: 0이 아닌 빈 블록 수
    fd = openro(dev)
    if sys.argv[3] == 'vfat': runs, size, off0 = fat(fd); un = 0; bad = nonzero(fd, runs, size, off0, 2)
    else: g = ext4(fd); runs, un = ext4_free(fd, g); bad = nonzero(fd, runs, g['bs'], 0, 0)
    print('free %d nonzero %d uninit %d%s' % (sum(n for _, n in runs), len(bad), un, (' first ' + ' '.join(map(str, bad[:20]))) if bad else ''))
elif cmd == 'tree':      # tree DEV INODE: extent 트리 블록(인덱스 · 잎) 번호
    fd = openro(dev); g = ext4(fd); ino = int(sys.argv[3]) - 1
    it = g['gs'][ino // g['ipg']][1]; inode = rd(fd, it * g['bs'] + (ino % g['ipg']) * g['isz'], g['isz'])
    if not u('<I', inode, 0x20) & 0x80000: raise SystemExit('inode %d does not use extents' % (ino + 1))
    out = []
    def walk(node):
        if u('<H', node, 0) != 0xF30A: raise SystemExit('bad extent header')
        if u('<H', node, 6) == 0: return
        for i in range(u('<H', node, 2)):
            o = 12 + 12 * i; c = u('<I', node, o + 4) | (u('<H', node, o + 8) << 32); out.append(c); walk(rd(fd, c * g['bs'], g['bs']))
    walk(inode[0x28:0x28 + 60]); print(' '.join(map(str, out)))
elif cmd == 'zero':      # zero DEV BLOCK...: 지금 비어 있는 블록만 0으로 덮고 다시 읽어 확인한다
    fd = openro(dev); g = ext4(fd); bad = 0
    for b in map(int, sys.argv[3:]):
        gi, k = (b - g['first']) // g['bpg'], (b - g['first']) % g['bpg']; bb = g['gs'][gi][0]
        if rd(fd, bb * g['bs'], g['bs'])[k >> 3] >> (k & 7) & 1: print('in use %d (left as is)' % b); continue
        w = os.open(dev, os.O_WRONLY); os.pwrite(w, bytes(g['bs']), b * g['bs']); os.fsync(w); os.close(w)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        if rd(fd, b * g['bs'], g['bs']).count(0) != g['bs']: print('still not zero %d' % b); bad += 1
        else: print('zeroed %d' % b)
    sys.exit(1 if bad else 0)
PY
)
freepy(){ python3 -I -c "$FREE_PY" "$@"; }
ZRC=/run/lynceus-seal-reserved      # 바꾸기 전 reserved_clusters 값(sysfs 경로 값), 끝에서 되돌린다
rc_restore(){ local p v; [ -f "$ZRC" ] || return 0; while read -r p v; do echo "$v" > "$p" || return 1; done < "$ZRC"; rm -f "$ZRC"; }
freeze(){ fsfreeze -f "$1" 2>/dev/null && return 0; [ "$2" = vfat ] || return 1; sync; }      # vfat 은 얼리기를 지원하지 않는 커널이 있다: 저널이 없으므로 sync 로 FAT 을 디스크에 쓴다
thaw(){ fsfreeze -u "$1" 2>/dev/null || [ "$2" = vfat ]; }
fill(){ local mp=$1 tag=$2 i      # tag a: 첫 채우기(1 MiB dd), b: 로그 비운 뒤 다시 채우기(남은 조각만, 앞 파일은 건드리지 않는다)
  if [ "$tag" = a ]; then dd if=/dev/zero of="$mp/zero.seal" bs=1M status=none 2>/dev/null || true; sync; fi
  for i in 1 2 3 4 5 6 7 8; do      # 남은 조각: 파일을 닫을 때 풀리는 선할당(preallocation)까지 다시 채운다
    if [ "$(stat -f -c %f "$mp")" = 0 ]; then break; fi
    dd if=/dev/zero of="$mp/zero.seal.$tag$i" bs="$(stat -f -c %S "$mp")" status=none 2>/dev/null || true; sync; done; }      # 블록(클러스터) 하나 단위
: > "$ZRC"
for mp in $MPS; do
  typ=$(findmnt -n -o FSTYPE --mountpoint "$mp"); dev=$(findmnt -n -o SOURCE --mountpoint "$mp")
  case "$typ" in ext4|vfat) ;; *) fail "zero-fill: $mp is $typ; the free block check reads only ext4 and vfat" ;; esac
  if [ "$typ" = ext4 ]; then r=/sys/fs/ext4/$(basename "$(readlink -f "$dev")")/reserved_clusters; [ -w "$r" ] || fail "$r cannot be set (zero-fill would leave the reserved clusters)"
    echo "$r $(cat "$r")" >> "$ZRC"; echo 0 > "$r" || fail "cannot set $r to 0"; fi
  fill "$mp" a; [ -s "$mp/zero.seal" ] || fail "zero-fill wrote nothing on $mp"
  free=$(stat -f -c %f "$mp"); echo "zero-fill on $mp ($typ $dev): $(( $(stat -c %s "$mp/zero.seal") / 1048576 )) MiB written, $free blocks still free"
  [ "$free" = 0 ] || fail "zero-fill on $mp left $free free blocks that were not overwritten"
done
full_state_cleanup      # 가득 찬 상태에서: 이 사이에 풀린 블록은 아래에서 다시 채운다
for mp in $MPS; do
  typ=$(findmnt -n -o FSTYPE --mountpoint "$mp"); dev=$(findmnt -n -o SOURCE --mountpoint "$mp")
  fill "$mp" b; free=$(stat -f -c %f "$mp"); [ "$free" = 0 ] || fail "after the log cleanup $mp has $free free blocks that were not overwritten"
  freeze "$mp" "$typ" || fail "cannot freeze $mp to read its free-space map"
  s=$(freepy scan "$dev" "$typ") || { thaw "$mp" "$typ"; fail "the free block check on $mp did not run"; }
  thaw "$mp" "$typ" || fail "cannot thaw $mp"
  echo "free block check on $mp (full): $s"
  case "$s" in *" nonzero 0 uninit 0") ;; *) fail "free blocks on $mp are not all zero: $s" ;; esac
  # 0 파일이 차지한 블록(statfs 블록 단위, extent 트리 블록 포함)과 트리 블록 번호를 지우기 전에 적는다
  n=0; tb=""; for f in "$mp"/zero.seal "$mp"/zero.seal.*; do if [ -e "$f" ]; then n=$(( n + $(stat -c '%b * %B' "$f") / $(stat -f -c %S "$mp") ))
    if [ "$typ" = ext4 ]; then freeze "$mp" ext4 || fail "cannot freeze $mp"; t=$(freepy tree "$dev" "$(stat -c %i "$f")") || { thaw "$mp" ext4; fail "cannot read the extent tree of $f"; }; thaw "$mp" ext4 || fail "cannot thaw $mp"; tb="$tb $t"; fi; fi; done
  rm -f "$mp"/zero.seal "$mp"/zero.seal.*; sync
  if [ -n "${tb// /}" ]; then freeze "$mp" ext4 || fail "cannot freeze $mp"; z=$(freepy zero "$dev" $tb) || { thaw "$mp" ext4; fail "extent tree blocks of the zero file on $mp were not zeroed: $z"; }; thaw "$mp" ext4 || fail "cannot thaw $mp"
    echo "extent tree blocks of the zero file on $mp: $(echo "$z" | awk '/^zeroed/{n++} END{print n+0}') zeroed, $(echo "$z" | awk '/^in use/{n++} END{print n+0}') in use again"; fi      # grep -c 는 0건이면 1로 끝나 ERR 트랩이 걸린다
  free=$(stat -f -c %f "$mp"); echo "after removing the zero file on $mp: $free free blocks, the zero file held $n"
  [ "$free" -le "$n" ] || fail "$(( free - n )) more blocks became free on $mp after the zero-fill than the zero file held (something was deleted after the zero-fill)"
  [ $(( n - free )) -le 256 ] || fail "$(( n - free )) blocks on $mp were taken while the zero file was removed"
done
rc_restore || fail "cannot restore reserved_clusters"
# <<< zero-fill
df -k -x tmpfs -x devtmpfs -x squashfs -x overlay || true      # 0 채우기 뒤 여유 공간 기록(/run 로그에만)
# 끄기 직전: 0 채우기 뒤에 열린 채 지워진 파일이 생겼으면 멈춘다. 지금 비우면 그 내용이 빈 블록에 남으므로(0 채우기가 끝났다) 비우지 않는다
OD=$(open_deleted | awk '$2 != 0'); [ -z "$OD" ] || fail "open deleted files on disk hold data after the zero-fill (truncating them now would leave their data in free blocks): $OD"
# fwupd 키가 0 채우기 동안 다시 생기지 않았는지 끄기 직전에 다시 본다(REL5-N2)
if [ -d /var/lib/fwupd/pki ]; then only /var/lib/fwupd/pki; fi
must fstrim -av; sync
if command -v vmware-rpctool >/dev/null 2>&1; then vmware-rpctool "info-set guestinfo.seal.result ok $WANT" >/dev/null 2>&1 || echo "note: guestinfo.seal.result could not be set"; fi      # ova_build 가 판까지 확인한다
set +x; hostlog; set -x
# 여기부터 끌 때까지 디스크에 쓰는 것: systemd 가 종료 때 새로 쓰는 random-seed(무작위 바이트)와 파일 시스템 메타데이터뿐이다(시험 환경 자료 없음)
systemctl poweroff
