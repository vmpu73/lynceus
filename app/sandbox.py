"""패킷 해석기(tshark) 격리 — Linux Landlock(커널 5.13+, 네트워크 제한은 6.7+ ABI 4).
업로드된 pcap 을 해석하다 dissector 취약점이 코드 실행으로 이어져도, 그 프로세스는
  - 읽기: 프로그램 · 라이브러리(/usr · /lib), 꼭 필요한 /etc 파일 몇 개, 해석할 캡처 파일, 자기 임시 폴더
  - 쓰기: 자기 임시 폴더(HOME)
  - TCP 접속 · 대기: 불가(ABI 4 이상)
만 할 수 있다. 데이터 폴더(app.db) · 암호 키(/etc/nsx-troubleshooter/secret.key)는 열 수 없다(E4-03).
권한 없는 사용자도 쓸 수 있고(no_new_privs), 이미 열려 있는 파일(표준 출력 파일)은 그대로 쓴다.
커널이 지원하지 않거나 시험 실행이 실패하면 STATE 에 이유를 남기고 격리 없이 돈다(보안 상태 카드에 표시)."""
import ctypes, os, struct

STATE = {'on': None, 'abi': 0, 'why': 'not checked'}

_SYS = {'x86_64': (444, 445, 446), 'aarch64': (444, 445, 446)}
# 파일 시스템 권한 비트(ABI 1~3)
EXEC, WFILE, RFILE, RDIR = 1, 2, 4, 8
RMDIR, RMFILE, MKCHR, MKDIR, MKREG, MKSOCK, MKFIFO, MKBLK, MKSYM = 16, 32, 64, 128, 256, 512, 1024, 2048, 4096
REFER, TRUNC = 8192, 16384
NET_BIND, NET_CONNECT = 1, 2
ETC_FILES = ('/etc/ld.so.cache', '/etc/ld.so.conf', '/etc/ld.so.conf.d', '/etc/wireshark', '/etc/services', '/etc/protocols', '/etc/ethers',
             '/etc/manuf', '/etc/localtime', '/etc/nsswitch.conf', '/etc/passwd', '/etc/group', '/etc/hosts', '/etc/host.conf', '/etc/gai.conf', '/etc/ssl/openssl.cnf')
RO_DIRS = ('/usr', '/lib', '/lib64', '/bin', '/sbin', '/sys/devices/system/cpu', '/proc/self', '/usr/share/zoneinfo')
DEV_FILES = ('/dev/null', '/dev/urandom', '/dev/random')


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def abi():
    """Landlock ABI 판(0 = 쓸 수 없음)"""
    m = os.uname().machine
    if os.uname().sysname != 'Linux' or m not in _SYS: return 0
    r = _libc().syscall(_SYS[m][0], None, 0, 1)      # LANDLOCK_CREATE_RULESET_VERSION
    return r if r > 0 else 0


def _all_fs(v):
    a = EXEC | WFILE | RFILE | RDIR | RMDIR | RMFILE | MKCHR | MKDIR | MKREG | MKSOCK | MKFIFO | MKBLK | MKSYM
    if v >= 2: a |= REFER
    if v >= 3: a |= TRUNC
    return a


def apply(read=(), write=()):
    """이 프로세스(와 앞으로 exec 할 프로그램)를 가둔다. preexec_fn 안에서 부른다. 실패하면 OSError"""
    v = abi()
    if not v: raise OSError('Landlock is not available')
    lc = _libc(); cr, ad, rs = _SYS[os.uname().machine]; fs = _all_fs(v)
    attr = struct.pack('=QQ', fs, NET_BIND | NET_CONNECT) if v >= 4 else struct.pack('=Q', fs)
    buf = ctypes.create_string_buffer(attr, len(attr))
    rf = lc.syscall(cr, buf, len(attr), 0)
    if rf < 0: raise OSError(ctypes.get_errno(), 'landlock_create_ruleset')
    try:
        def rule(path, acc):
            if not os.path.exists(path): return
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                if not os.path.isdir(path): acc &= EXEC | WFILE | RFILE | (TRUNC if v >= 3 else 0)      # 파일에는 파일 권한만
                pb = ctypes.create_string_buffer(struct.pack('=Qi', acc & fs, fd), 12)
                if lc.syscall(ad, rf, 1, pb, 0) < 0: raise OSError(ctypes.get_errno(), 'landlock_add_rule %s' % path)
            finally: os.close(fd)
        for p in RO_DIRS + ETC_FILES: rule(p, EXEC | RFILE | RDIR)
        for p in DEV_FILES: rule(p, RFILE | WFILE)
        for p in read: rule(p, RFILE | RDIR)
        for p in write: rule(p, _all_fs(v) & ~(MKCHR | MKBLK | MKSOCK | MKFIFO | EXEC))
        if lc.prctl(38, 1, 0, 0, 0) != 0: raise OSError(ctypes.get_errno(), 'PR_SET_NO_NEW_PRIVS')
        if lc.syscall(rs, rf, 0) < 0: raise OSError(ctypes.get_errno(), 'landlock_restrict_self')
    finally: os.close(rf)


def paths_of(args):
    """tshark 인자에서 읽을 파일(-r)과 쓸 파일의 폴더(-w)"""
    rd, wr = [], []
    for i, a in enumerate(args[:-1]):
        if a == '-r': rd.append(args[i + 1])
        elif a == '-w': wr.append(os.path.dirname(os.path.abspath(args[i + 1])))
    return rd, wr
