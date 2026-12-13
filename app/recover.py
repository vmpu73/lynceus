"""장비 콘솔 · SSH 복구 명령(lynceus-recover). 웹 화면에 들어갈 수 없을 때 root 가 쓴다.
  lynceus-recover allow-ips            관리 접속 허용 주소 보기
  lynceus-recover allow-ips --clear    허용 주소 목록 비우기(모든 주소 허용)
  lynceus-recover allow-ips --set "10.1.2.0/24, 10.20.30.5"
  lynceus-recover mfa-reset <계정>     2단계 인증 등록 지우기(다음 로그인에서 다시 등록)
  lynceus-recover admins               로컬 관리자 계정과 2단계 인증 등록 여부
  lynceus-recover rotate-key           장비 암호 키 교체(저장된 모든 비밀을 새 키로 다시 암호화, 래퍼가 웹 서비스를 멈췄다 다시 시작)
모든 변경은 감사 기록(who = console:<sudo 사용자>)에 남는다. 웹 서비스가 돌고 있어도 2초 안에 반영된다(허용 주소는 2초 캐시, 2단계 인증은 매 로그인 DB 조회).
환경: NT_DATA(데이터 폴더) · NT_KEYFILE(키 파일) — 래퍼 deploy/lynceus-recover 가 서비스 계정(nts)으로 이 값을 넣어 실행한다."""
import argparse, os, re, sys, ipaddress
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def nets(txt):
    out = []
    for x in re.split(r'[\s,]+', str(txt or '').strip()):
        if not x: continue
        try: out.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError: raise SystemExit('Not an IP address or network: %s' % x[:60])
    if len(out) > 64: raise SystemExit('Up to 64 addresses or networks')
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog='lynceus-recover', description='Lynceus console recovery (run as root on the appliance console or over SSH)')
    sp = ap.add_subparsers(dest='cmd', required=True)
    a = sp.add_parser('allow-ips', help='show or change the management access allow-list'); g = a.add_mutually_exclusive_group()
    g.add_argument('--clear', action='store_true', help='empty the list: every address may open the web page')
    g.add_argument('--set', metavar='LIST', help='replace the list (addresses or CIDR, comma separated)')
    m = sp.add_parser('mfa-reset', help='remove the two-step verification of an account'); m.add_argument('user')
    sp.add_parser('admins', help='list local administrator accounts')
    sp.add_parser('rotate-key', help='replace the key that encrypts saved device passwords (the web service is stopped during the change)')
    o = ap.parse_args(argv)
    from store import Store
    st = Store(os.environ.get('NT_DATA') or '/var/lib/nsx-troubleshooter')
    who = 'console:%s' % (os.environ.get('LYN_RECOVER_BY') or os.environ.get('SUDO_USER') or 'root')
    try:
        if o.cmd == 'allow-ips':
            c = st.get('settings') or {}; cur = c.get('allow_ips', '')
            if not o.clear and o.set is None: print(cur or '(empty: every address is allowed)'); return 0
            new = '' if o.clear else ', '.join(nets(o.set))
            c['allow_ips'] = new; st.put('settings', c); st.audit(who, 'recover.allow_ips', was=cur[:400], now=new[:400])
            print('Management access allow-list %s' % ('cleared: every address is allowed' if not new else 'set to: ' + new)); return 0
        if o.cmd == 'mfa-reset':
            r = st.q('select name, role, ext from user where name=?', o.user)
            if not r: print('Account not found: %s' % o.user, file=sys.stderr); return 2
            if r[0]['ext']: print('%s is a directory account: two-step verification is reset the same way, but the password is managed in the directory' % o.user)
            st.mfa_set(o.user, ''); st.audit(who, 'recover.mfa_reset', name=o.user)
            print('Two-step verification removed for %s. It is set up again at the next login%s' % (o.user, ' (required for administrators by the security policy)' if st.mfa_required(r[0]['role']) else '')); return 0
        if o.cmd == 'rotate-key':
            n, inner, mf = st.rotate_key(); st.audit(who, 'recover.rotate_key', settings=n, secrets=inner, mfa=mf)
            print('Key replaced: %d settings, %d saved passwords and tokens, %d two-step verification secrets encrypted again with the new key' % (n, inner, mf)); return 0
        if o.cmd == 'admins':
            for u in st.q('select name, off, ext from user where role=? order by name', 'admin'):
                print('%-24s %s%s  two-step verification: %s' % (u['name'], 'disabled ' if u['off'] else '', 'directory' if u['ext'] else 'local', 'set' if st.mfa_secret(u['name']) else 'not set'))
            return 0
    finally:
        st.flush_audit()


if __name__ == '__main__': sys.exit(main())
