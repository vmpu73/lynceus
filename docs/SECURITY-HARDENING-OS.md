# Lynceus 어플라이언스 OS 보안 설정

이 문서는 Lynceus OVA 어플라이언스(Ubuntu 24.04 LTS)의 운영체제 보안 설정 항목, 각 항목의 근거 기준, 적용 경로와 확인 방법을 정리한다. 대상은 보안 점검 담당자, 어플라이언스 관리자, 릴리스 담당자이다.

## 1. 개요

### 1-1. 근거 기준

- CIS Ubuntu Linux 24.04 LTS Benchmark Level 1(이하 CIS). 권고 번호는 벤치마크 판마다 바뀔 수 있으므로, 이 문서는 절 번호와 권고 제목(영문 원문)을 함께 적는다. 감사 시에는 사용하는 벤치마크 판의 제목으로 대조한다.
- 국가정보원 보안기능 확인서 평가 항목 중 식별 및 인증, 보안 감사, 보안 관리, 자체 보호에 해당하는 운영체제 수준 요구 사항(이하 NIS).
- 사내 점검 결과서 `D-appliance-audit.md`의 발견 사항 D-06, D-07, D-08, D-10, D-11, D-12, D-13, D-14.

### 1-2. 적용 경로

모든 설정은 `deploy/os-hardening.sh` 한 곳에서 적용한다. 이 스크립트는 `deploy/runtime-setup.sh`가 호출하므로 다음 세 경로에 같은 설정이 들어간다.

| 경로 | 호출 순서 | 비고 |
|---|---|---|
| 새 OVA 빌드 | `deploy/install.sh` → `deploy/runtime-setup.sh` → `deploy/os-hardening.sh` | `install.sh`가 apt로 `auditd`, `libpam-pwquality`, `cracklib-runtime`을 설치한다. |
| 화면 업데이트(.lup) | `lynceus-updater` → `deploy/upgrade.sh` → `deploy/runtime-setup.sh` → `deploy/os-hardening.sh` | 인터넷 없이 동작한다. 패키지가 없으면 묶음의 `deploy/os-debs/`에서만 설치한다. |
| SSH 업그레이드 | `sudo bash deploy/upgrade.sh` → 위와 같음 | 같은 스크립트이다. |

- 멱등성: 각 단계는 현재 상태를 먼저 비교하고 다를 때만 바꾼다. 두 번째 실행에서는 아무것도 바꾸지 않으며 `already in place, nothing changed`를 출력한다.
- 실패 처리: 한 단계가 실패하면 경고(`WARNING`)를 출력하고 나머지 단계를 계속한다. 업그레이드 자체는 중단하지 않는다.
- 되돌리기와의 관계: 업데이트 되돌리기(`deploy/rollback.sh`, `upgrade.sh`의 자동 되돌리기)는 OS 설정을 되돌리지 않는다. OS 설정은 Lynceus 판과 무관하며 이전 판도 그대로 동작한다.
- 출고 봉인: `deploy/seal.sh`는 SSH 설정 조각 중 `60-lynceus.conf`만 남기고, 봉인 직전에 확인 도구를 실행해 결과를 봉인 기록에 남긴다. 핵심 설정 파일(`60-lynceus.conf`, `60-lynceus-net.conf`, `/etc/issue.net`, 확인 도구)이 없으면 봉인을 중단한다.
- 설치 스크립트의 umask: 관리자 셸의 기본 umask가 027로 바뀌므로 `install.sh`, `runtime-setup.sh`, `upgrade.sh`, `rollback.sh`는 시작할 때 umask 022를 지정한다. 서비스 사용자(nts, 실행기 사용자)가 설치 파일과 Python 환경을 읽을 수 있어야 하기 때문이다.

### 1-3. 확인 도구

어플라이언스에서 다음 명령으로 모든 항목을 읽기 전용으로 점검한다. 설정을 바꾸지 않는다.

```
sudo lynceus-hardening-check
```

- 원본: `deploy/hardening-check.sh`(설치 위치 `/usr/local/sbin/lynceus-hardening-check`).
- 출력: 항목마다 `PASS`, `FAIL`, `WARN`, `INFO` 중 하나와 항목 ID, 확인한 값. 마지막 줄에 합계를 출력한다.
- 종료 코드: 0은 FAIL 없음, 1은 FAIL 하나 이상, 2는 root 권한 없음.
- `WARN`은 이 스크립트가 바꾸는 설정이 아니지만 운영 조치가 필요한 상태를 뜻한다(NTP 서버 미지정, 배포 시 암호 사용 중, 컴파일러 설치 등).
- 9절(호스트 방화벽, F-01~F-03): ufw가 활성 상태인지, 기본 정책이 들어오는 연결 거부인지, 들어오는 연결 허용이 22/tcp와 443/tcp뿐인지 확인한다. 방화벽 규칙은 `deploy/install.sh`가 설정한다.
- 보안 적용 현황 연결: `lynceus-hardening-report.timer`가 부팅 2분 뒤와 하루 한 번 이 점검을 root로 실행해 결과를 `/var/lib/lynceus-hardening/report.txt`(모든 계정 읽기 가능, 비밀 정보 없음)에 남긴다. 웹 서비스는 root 권한 없이 이 파일만 읽어 **Settings › Security status**의 Appliance operating system 구역에 항목별로 표시한다.
  - 행과 항목: Network = F, SSH and OS accounts = S · P · B, Kernel and audit = N · A, Other OS checks = T · V · O. Service account 행은 웹 서비스 프로세스 자신의 상태(root 아님, 실효 권한은 CAP_NET_BIND_SERVICE뿐, NoNewPrivileges)를 직접 확인한다.
  - 표시: 해당 항목에 FAIL이 하나라도 있으면 실패(설정 화면 Security status 타일의 실패 수에 포함), WARN만 있으면 권장, 결과 파일이 없거나 점검이 끝까지 실행되지 않았으면 실패, 결과 파일 또는 그 폴더가 root 소유가 아니거나 그룹 · 다른 사용자 쓰기 권한이 있거나 심볼릭 링크이면 실패(조작된 PASS 보고서 차단, 배포 값은 폴더 0755 · 파일 0644 · root 소유), 결과가 26시간보다 오래되면 검토 필요. 개발 실행(NT_APPLIANCE 없음)에서는 해당 없음으로 표시한다.
  - 즉시 다시 점검하려면 `sudo systemctl start lynceus-hardening-report.service`를 실행한 뒤 Security status 창을 다시 연다.

## 2. 통제 항목

### 2-1. SSH 서버 (점검 결과 D-06)

설정 파일: `deploy/60-lynceus-sshd.conf` → `/etc/ssh/sshd_config.d/60-lynceus.conf`. 설치 직후 `sshd -t`로 문법과 값을 검사하고, 실패하면 이전 파일로 되돌린다. 호스트 키가 없는 상태(봉인 이미지)에서는 임시 키로 검사한다. 검사가 통과하면 실행 중인 sshd에 설정을 다시 읽게 한다(열린 세션은 유지된다).

| ID | 설정 | 값 | 기준 | 확인 |
|---|---|---|---|---|
| S-01 | PermitRootLogin | no | CIS 5.1 Ensure sshd PermitRootLogin is disabled | `sudo sshd -T \| grep permitrootlogin` |
| S-02 | PasswordAuthentication | yes | 운영 결정(아래 설명) | `sudo sshd -T \| grep passwordauthentication` |
| S-03 | PermitEmptyPasswords | no | CIS 5.1 Ensure sshd PermitEmptyPasswords is disabled | `sshd -T` |
| S-04 | MaxAuthTries | 4(실효값 3) | CIS 5.1 Ensure sshd MaxAuthTries is configured(4 이하) | `sshd -T \| grep maxauthtries` |
| S-05 | LoginGraceTime | 60(실효값 30) | CIS 5.1 Ensure sshd LoginGraceTime is configured(1~60초) | `sshd -T` |
| S-06 | ClientAliveInterval, ClientAliveCountMax | 300, 2(유휴 10분 후 종료) | CIS 5.1 Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured, NIS 세션 관리 | `sshd -T` |
| S-07 | X11Forwarding | no | CIS 5.1 Ensure sshd X11Forwarding is disabled | `sshd -T` |
| S-08 | AllowTcpForwarding | no | CIS 5.1 Ensure sshd AllowTcpForwarding is disabled | `sshd -T` |
| S-09 | AllowAgentForwarding | no | 에이전트 전달 차단(STIG 계열 권고) | `sshd -T` |
| S-10 | Banner | /etc/issue.net | CIS 5.1 Ensure sshd Banner is configured | `sshd -T \| grep banner` |
| S-11 | Ciphers | aes256-gcm@openssh.com, aes128-gcm@openssh.com, aes256-ctr, aes192-ctr, aes128-ctr | CIS 5.1 Ensure sshd Ciphers are configured, KCMVP 검증 대상 알고리즘 계열 | `sshd -T \| grep ciphers` |
| S-12 | MACs | hmac-sha2-512-etm, hmac-sha2-256-etm, hmac-sha2-512, hmac-sha2-256 | CIS 5.1 Ensure sshd MACs are configured | `sshd -T \| grep macs` |
| S-13 | KexAlgorithms | ecdh-sha2-nistp256/384/521, diffie-hellman-group14-sha256, diffie-hellman-group16-sha512 | CIS 5.1 Ensure sshd KexAlgorithms is configured | `sshd -T \| grep kexalgorithms` |
| S-14 | AllowGroups | lynceus-ssh | CIS 5.1 Ensure sshd access is configured | `sshd -T \| grep allowgroups` |
| S-15 | lynceus-ssh 그룹 구성원 | ntsadmin | S-14의 전제 | `id ntsadmin` |
| S-16 | LogLevel | VERBOSE | CIS 5.1 Ensure sshd LogLevel is configured | `sshd -T \| grep loglevel` |
| (추가) | HostbasedAuthentication no, IgnoreRhosts yes, PermitUserEnvironment no, MaxSessions 10, PermitTunnel no, GatewayPorts no | | CIS 5.1 해당 권고 | `sshd -T` |

- 암호 로그인(S-02): 어플라이언스 관리자는 배포 시 지정하고 첫 로그인에서 바꾼 ntsadmin 암호로 로그인한다. 대신 계정 잠금(P-01~P-04)과 암호 복잡도(P-05~P-12)를 함께 적용한다. 키 로그인만 허용할지는 운영 기관이 결정한다.
- 알고리즘(S-11~S-13): curve25519, chacha20-poly1305, SHA-1 계열을 제외하고 NIST 곡선과 AES, SHA-2만 남긴다. OpenSSH 8 이상 클라이언트는 기본 설정으로 접속된다.
- 우선순위(S-04, S-05): sshd는 대부분의 키워드에서 처음 읽은 값을 쓴다. `/etc/ssh/sshd_config.d/`의 파일은 이름 순서로 읽으므로, `deploy/seal.sh`가 쓰는 `10-nts.conf`의 MaxAuthTries 3, LoginGraceTime 30이 먼저 적용된다. 두 값 모두 CIS 기준보다 엄격하다. 확인 도구는 실효값이 기준 이내인지를 본다.
- 접속 계정 추가(S-14): 다른 OS 계정에 SSH 로그인을 허용하려면 `sudo usermod -aG lynceus-ssh <계정>`을 실행한다. ntsadmin을 그룹에 넣지 못하면 AllowGroups 줄을 빼고 설치하며 경고를 출력한다(관리자 접속 차단 방지).

### 2-2. 계정 잠금과 암호 정책 (점검 결과 D-07)

| ID | 설정 | 값 | 기준 | 확인 |
|---|---|---|---|---|
| P-01, P-02 | pam_faillock | common-auth의 preauth, authfail, common-account의 성공 시 초기화 | CIS 5.3.3.1 Configure pam_faillock module, NIS 식별 및 인증(인증 실패 처리) | `grep faillock /etc/pam.d/common-auth /etc/pam.d/common-account` |
| P-03 | deny | 5 | CIS 5.3.3.1 Ensure password failed attempts lockout is configured(5 이하) | `grep -E '^(deny\|unlock_time)' /etc/security/faillock.conf` |
| P-04 | unlock_time | 600초 | NIS 인증 실패 시 일정 시간 잠금 | 위와 같음 |
| P-05, P-06 | pam_pwquality | 패키지 설치, common-password 등록 | CIS 5.3.3.2 Configure pam_pwquality module | `grep pwquality /etc/pam.d/common-password` |
| P-07 | minlen | 10 | CIS 5.3.3.2 Ensure minimum password length is configured | `cat /etc/security/pwquality.conf.d/60-lynceus.conf` |
| P-08 | minclass | 3 | CIS 5.3.3.2 Ensure password complexity is configured, NIS 암호 조합 규칙 | 위와 같음 |
| P-09 | maxrepeat | 3 | CIS 5.3.3.2 Ensure password same consecutive characters is configured | 위와 같음 |
| P-10 | usercheck | 1 | 계정 이름 포함 금지 | 위와 같음 |
| P-11 | dictcheck | 1 | CIS 5.3.3.2 Ensure password dictionary check is enabled | 위와 같음 |
| P-12 | enforce_for_root | 설정 | CIS 5.3.3.2 Ensure password quality is enforced for the root user | 위와 같음 |
| P-13~P-15 | /etc/login.defs | PASS_MAX_DAYS 90, PASS_MIN_DAYS 1, PASS_WARN_AGE 7 | CIS 5.4.1.1, 5.4.1.2, 5.4.1.3 | `grep ^PASS_ /etc/login.defs` |
| P-16 | root, ntsadmin 암호 기간 | 최소 1일, 최대 90일, 경고 7일 | 위와 같음(기존 계정에는 chage 적용) | `sudo chage -l ntsadmin` |
| P-17 | 배포 시 암호 사용 여부 | 경고만 | NIS 보안 관리(초기 암호 변경) | 확인 도구 WARN |
| P-18, P-19 | 기본 umask | /etc/login.defs UMASK 027, /etc/profile.d/60-lynceus-umask.sh | CIS 5.4.3.3 Ensure default user umask is configured | `grep ^UMASK /etc/login.defs`, 로그인 후 `umask` |

- pam_faillock은 `pam-auth-update` 프로파일 두 개(`deploy/lynceus-faillock.pam`, `deploy/lynceus-faillock-notify.pam` → `/usr/share/pam-configs/`)로 등록한다. PAM 파일을 직접 편집하지 않는다. 등록 결과가 예상과 다르면 직전 사본으로 되돌리고 경고를 출력한다.
- root는 잠금 대상에서 제외한다(even_deny_root 미설정). root는 SSH 로그인이 막혀 있고 VM 콘솔에서만 쓰는 복구 계정이므로, 잠기면 복구 수단이 사라진다. CIS에서 root 잠금은 Level 2 권고이다.
- 잠금 해제: `sudo faillock --user ntsadmin --reset`.
- 사전 검사(P-11)에는 cracklib 사전(`/var/cache/cracklib`, 패키지 cracklib-runtime)이 필요하다. 사전이 없으면 모든 암호가 거부되므로 dictcheck를 0으로 설치하고 경고를 출력한다.
- 첫 부팅: `deploy/nts-firstboot`은 OVF 속성 os_password, root_password를 같은 정책으로 먼저 검사한다(libpwquality가 있으면 그 라이브러리로, 없으면 같은 수치로). 정책에 맞지 않으면 이유를 콘솔과 `/etc/issue`에 남기고 멈춘다(enforce_for_root 때문에 chpasswd가 거부하기 전에 원인을 알린다). 성공하면 두 계정에 최소 1일, 최대 90일, 경고 7일을 적용한다. 출고 이미지는 `deploy/seal.sh`가 기간 없음(99999)으로 되돌려 두고, 실제 정책 값은 고객 VM의 첫 부팅에서 들어간다.
- 기존 어플라이언스: 업그레이드로 최대 90일이 적용되면 마지막 변경일이 90일을 넘은 계정은 다음 로그인에서 암호를 바꾸라는 안내를 받는다(계정이 잠기지는 않는다).
- OVF 배포 마법사의 암호 속성 설명(`deploy/ovf_props.py`)에 복잡도 조건을 적었다.

### 2-3. 커널과 네트워크 매개변수 (점검 결과 D-11)

설정 파일: `deploy/60-lynceus-net.conf` → `/etc/sysctl.d/60-lynceus-net.conf`. 설치 즉시 systemd-sysctl로 적용하고, 부팅할 때마다 다시 적용된다.

| 매개변수 | 값 | 기준 |
|---|---|---|
| net.ipv4.ip_forward, net.ipv6.conf.all.forwarding | 0 | CIS 3.3 Ensure ip forwarding is disabled |
| net.ipv4.conf.all/default/*.rp_filter | 1 | CIS 3.3 Ensure reverse path filtering is enabled |
| net.ipv4.conf.all/default.accept_redirects, net.ipv6.conf.all/default.accept_redirects | 0 | CIS 3.3 Ensure ICMP redirects are not accepted |
| net.ipv4.conf.all/default.secure_redirects | 0 | CIS 3.3 Ensure secure ICMP redirects are not accepted |
| net.ipv4.conf.all/default.send_redirects | 0 | CIS 3.3 Ensure packet redirect sending is disabled |
| net.ipv4/ipv6 accept_source_route(all, default) | 0 | CIS 3.3 Ensure source routed packets are not accepted |
| net.ipv4.conf.all/default.log_martians | 1 | CIS 3.3 Ensure suspicious packets are logged |
| net.ipv4.tcp_syncookies | 1 | CIS 3.3 Ensure tcp syn cookies is enabled |
| net.ipv4.icmp_echo_ignore_broadcasts | 1 | CIS 3.3 Ensure broadcast ICMP requests are ignored |
| net.ipv4.icmp_ignore_bogus_error_responses | 1 | CIS 3.3 Ensure bogus ICMP responses are ignored |
| kernel.randomize_va_space | 2 | CIS 1.5 Ensure address space layout randomization is enabled |
| fs.suid_dumpable | 0 | CIS 1.5 Ensure core dumps are restricted |
| kernel.kptr_restrict | 2 | 커널 주소 노출 방지(STIG 계열 권고) |
| kernel.dmesg_restrict | 1 | 커널 로그 열람 제한(STIG 계열 권고) |
| fs.protected_hardlinks, fs.protected_symlinks | 1 | 링크를 이용한 권한 상승 방지 |

- 확인: `sudo lynceus-hardening-check`의 3절, 또는 `sysctl net.ipv4.conf.all.rp_filter` 등.
- rp_filter: Ubuntu 기본 파일(`/usr/lib/sysctl.d/50-default.conf`)은 모든 인터페이스를 2로 둔다. 커널은 all 값과 인터페이스 값 중 큰 값을 쓰므로 인터페이스 값(`net.ipv4.conf.*.rp_filter`)도 1로 지정한다. 인터페이스가 여러 개이고 경로가 비대칭인 VM에서는 나중 순서 파일(예: `70-local.conf`)로 2를 지정한다.
- 영향: Lynceus의 패킷 분석은 파일 입력만 다루고 라우팅을 하지 않으므로 위 값과 충돌하지 않는다.

### 2-4. 운영체제 감사(auditd) (점검 결과 D-10)

규칙 파일: `deploy/60-lynceus-audit.rules` → `/etc/audit/rules.d/60-lynceus.rules`(augenrules로 적재).

| 키 | 대상 | 기준 |
|---|---|---|
| identity | /etc/passwd, shadow, group, gshadow, opasswd, login.defs, pwquality.conf, faillock.conf, /etc/pam.d | CIS 6.2.3 Ensure events that modify user/group information are collected |
| scope | /etc/sudoers, /etc/sudoers.d, polkit 규칙 | CIS 6.2.3 Ensure changes to system administration scope (sudoers) is collected |
| sshd | /etc/ssh/sshd_config, sshd_config.d | SSH 설정 변경 기록 |
| lynceus | /opt/nsx-troubleshooter/app, static, venv, /etc/systemd/system, /usr/local/sbin, /usr/local/lib/lynceus-update | NIS 자체 보호(실행 파일 변경 기록) |
| lynceus-secret | /var/lib/nsx-troubleshooter/secret.key(읽기 포함) | NIS 자체 보호(암호화 키 접근 기록) |
| time-change | adjtimex, settimeofday, clock_settime, /etc/localtime, timesyncd 설정 | CIS 6.2.3 Ensure events that modify date and time information are collected |
| priv-cmd | sudo, su 실행, /var/log/sudo.log | CIS 6.2.3 Ensure use of privileged commands are collected |
| user_emulation | 다른 사용자 권한으로 실행한 명령(euid와 uid가 다른 execve) | CIS 6.2.3 Ensure actions as another user are always logged |
| kernel_modules | init_module, finit_module, delete_module, kmod 실행 | CIS 6.2.3 Ensure kernel module loading unloading and modification is collected |
| logins | /var/log/lastlog, /var/run/faillock | CIS 6.2.3 Ensure login and logout events are collected |
| (마지막 줄) | -e 2 | CIS 6.2.3 Ensure the audit configuration is immutable |

auditd.conf 설정(로그 보관): max_log_file 50, num_logs 10, max_log_file_action ROTATE, space_left 500, space_left_action SYSLOG, admin_space_left 200, admin_space_left_action SUSPEND, disk_full_action SUSPEND, disk_error_action SYSLOG.

- 확인: `sudo auditctl -s`(enabled 2), `sudo auditctl -l`, `sudo ausearch -k identity`, `sudo aureport -k`.
- 잠금(-e 2): 실행 중에는 root도 규칙을 바꾸거나 감사를 끌 수 없다. 규칙 변경은 재부팅 후 적용된다. 업그레이드에서 규칙이 바뀌면 다음 재부팅부터 적용된다는 안내를 출력한다.
- 보관 정책 차이: CIS의 auditd 보관 권고(로그 삭제 금지 keep_logs, 공간 부족 시 시스템 정지)는 Level 2이다. 어플라이언스는 OS 디스크를 데이터 폴더와 함께 쓰므로 50 MB 10개(최대 약 500 MB)로 순환하고, 공간이 부족하면 시스템을 멈추지 않고 기록을 중단(SUSPEND)하며 syslog로 경고한다.
- 첫 부팅 시 데이터 디스크는 auditd가 규칙을 적재한 뒤에 마운트되므로 secret.key 감시는 두 번째 부팅부터 데이터 디스크를 따라간다.
- 봉인: `deploy/seal.sh`는 로그를 비우기 전에 auditd를 신호로 멈추고 이번 부팅 동안만 가린다. 고객 VM은 첫 부팅부터 auditd가 동작한다.

### 2-5. 로그인 경고 배너 (점검 결과 D-13)

| 파일 | 내용 | 기준 |
|---|---|---|
| /etc/issue.net(SSH 로그인 전) | 영문과 한국어 경고문: 인가된 관리자만 사용, 모든 활동 감시 및 기록, 무단 사용 금지 | CIS 경고 배너 절 Ensure remote login warning banner is configured properly |
| /etc/issue(VM 콘솔 로그인 전) | 영문 경고문 | CIS 경고 배너 절 Ensure local login warning banner is configured properly |

- 운영체제 이름과 버전을 표시하지 않는다(Ubuntu 기본 `\n \l`, OS 버전 문구 제거).
- VM 텍스트 콘솔에는 한글 글꼴이 없어 한국어가 깨지므로 /etc/issue는 영문만 쓰고, 한국어 안내는 SSH 배너(/etc/issue.net)에 둔다.
- 첫 부팅이 멈춘 상태(`/etc/issue.lynceus-orig` 존재)에서는 배너를 보관본에 써서, 첫 부팅이 끝나면 배너가 돌아오도록 한다.
- 확인: `cat /etc/issue /etc/issue.net`, SSH 접속 시 로그인 전 화면.

### 2-6. 시간 동기화 (점검 결과 D-08)

- 동기화 서비스: systemd-timesyncd(Ubuntu 기본). 첫 부팅에서 `deploy/nts-firstboot`이 OVF 속성 ntp 값을 `/etc/systemd/timesyncd.conf.d/nts.conf`에 쓴다.
- NTP 서버를 지정하지 않으면 배포는 계속하되 VM 콘솔에 경고를 출력한다. 로그인할 때마다 `/etc/update-motd.d/60-lynceus-status`가 다음 경우에 경고를 표시한다.
  - NTP 서버가 비어 있음.
  - 시계가 동기화되지 않음(`timedatectl show -p NTPSynchronized`가 no).
- 기준: CIS 2.3 Ensure time synchronization is in use, NIS 보안 감사(신뢰할 수 있는 시각).
- 확인: `timedatectl timesync-status`, `sudo lynceus-hardening-check`의 6절.
- 조치: `/etc/systemd/timesyncd.conf.d/nts.conf`의 `NTP=`에 서버를 공백으로 구분해 적고 `sudo systemctl restart systemd-timesyncd`를 실행한다. 서버는 2대 이상을 권고한다.

### 2-7. 불필요한 서비스와 컴파일러 (점검 결과 D-14)

다음 단위가 설치되어 있으면 중지, 비활성화, mask한다. 설치되어 있지 않은 단위는 건드리지 않는다. 되돌리기는 `sudo systemctl unmask <단위>`.

| 단위 | 이유 | 기준 |
|---|---|---|
| avahi-daemon(.service, .socket) | mDNS 광고 | CIS 2.1 Ensure avahi daemon services are not in use |
| cups, cups-browsed | 인쇄 | CIS 2.1 Ensure cups is not in use |
| rpcbind(.service, .socket), nfs-server | RPC, NFS | CIS 2.1 Ensure rpcbind services are not in use, nfs |
| smbd, nmbd, slapd, isc-dhcp-server(6), named, vsftpd, apache2, snmpd, squid, dovecot, xinetd, telnetd | 어플라이언스가 쓰지 않는 네트워크 서비스 | CIS 2.1 해당 권고 |
| ModemManager | 모뎀 관리 | 불필요 서비스 |
| fwupd-refresh.timer, motd-news.timer | 인터넷 접속 시도 | 점검 결과 D-14 |
| apport, apport-autoreport.path | 프로세스 메모리가 든 충돌 보고서 작성 | CIS 1.5 Ensure Automatic Error Reporting is not enabled |

- 컴파일러(gcc, g++, cc, make, clang)는 실행에 필요하지 않지만 제거하지 않고 확인 도구에서 WARN으로만 보고한다. 오프라인 상태에서 패키지를 제거하면 의존 관계로 다른 패키지가 함께 빠질 수 있기 때문이다. 제거는 새 OVA 빌드 원본에서 `apt-get purge`의 모의 실행 결과를 확인한 뒤 진행한다.
- Lynceus가 기본으로 사용하는 단위(nsx-troubleshooter, ssh, open-vm-tools, systemd-timesyncd, ufw, polkit, auditd, AI와 음성 실행기)는 대상이 아니다.

### 2-8. 배포 시 암호(OVF 속성) (점검 결과 D-12)

| 조치 | 내용 | 확인 |
|---|---|---|
| 디스크에 남기지 않음 | 첫 부팅은 `vmtoolsd --cmd 'info-get guestinfo.ovfEnv'` 결과를 메모리에서만 읽는다. 파일로 쓰지 않으며 오류 문장에도 값을 넣지 않는다. OVF 전송 방식은 guestInfo만 쓰므로 ISO 사본도 없다. | 확인 도구 O-02(디스크에 ovf-env 사본 없음) |
| 첫 부팅 상태 파일 | `/var/lib/lynceus-firstboot` 0700 root, 네트워크 설정 `/etc/netplan/50-nts.yaml` 0600 | O-03, O-04 |
| VMware Tools 명령 제한 | `/usr/bin/vmware-rpctool`, `/usr/bin/vmtoolsd`를 dpkg-statoverride로 0750 root:root 지정. 다른 계정(nts 포함)이 설치된 도구로 guestinfo를 읽을 수 없다. vmtoolsd 서비스는 root로 동작하므로 영향이 없다. | O-01 |
| 초기 암호 사용 경고 | root 또는 ntsadmin이 배포 시 암호를 아직 쓰고 있으면 로그인 안내와 확인 도구(P-17)에 경고 | 로그인 화면 |
| 복잡도 사전 검사 | 2-2절 참조 | |

할 수 없는 것과 남은 위험:

- vApp 속성 값은 vCenter의 VM 구성에 평문으로 남고, VM을 켤 때마다 guestinfo.ovfEnv로 다시 전달된다. 게스트 안에서는 이 값을 지울 수 없다.
- VMware Tools의 게스트 RPC는 하이퍼바이저 백도어 포트를 쓰므로 권한 검사가 없다. 위 statoverride는 설치된 도구의 실행만 막으며, 백도어를 직접 호출하는 프로그램은 막지 못한다.
- 따라서 운영 절차로 다음을 수행한다.
  1. 배포 후 첫 로그인에서 ntsadmin 암호를 바꾼다(강제됨). VM 콘솔에서 root로 로그인해 root 암호도 바꾼다(강제됨).
  2. vSphere Client에서 VM > Configure > vApp Options > Properties의 web_password, os_password, root_password 값을 비운다. 또는 vApp Options를 끈다. 초기 구성을 마친 어플라이언스는 속성이 없거나 비어 있어도 현재 구성으로 정상 기동한다(`deploy/nts-firstboot`).

### 2-9. 설치 패키지

| 패키지 | 용도 | 새 OVA | 기존 어플라이언스(업데이트) |
|---|---|---|---|
| auditd | 2-4절 | `deploy/install.sh`의 apt 목록 | 묶음의 `deploy/os-debs/`가 있으면 apt로 오프라인 설치 |
| libpam-pwquality | 2-2절 | 같음 | 같음 |
| cracklib-runtime | 사전 검사 사전 | 같음 | 같음 |

- `deploy/os-debs/` 준비: 인터넷이 되는 Ubuntu 24.04 amd64 머신(패키지가 설치되지 않은 상태)에서 `bash deploy/os-debs-stage.sh`를 실행한다. apt가 저장소 서명과 체크섬을 확인해 받고, SHA256SUMS를 만든다. 어플라이언스는 SHA256SUMS를 다시 대조한 뒤 `apt-get install --no-download`로 설치하며, 설치된 판보다 낮은 판은 설치하지 않는다. .lup 패키지는 모든 파일을 다시 서명한다.
- `deploy/os-debs/`는 `deploy/llm`, `deploy/libgomp`처럼 빌드 입력이므로 저장소에 넣지 않는다(`.gitignore`에 `deploy/os-debs/` 추가 필요).
- 현재 OVA는 원본 VM을 업그레이드해 복제하는 방식이므로, 원본 VM에 위 패키지가 없으면 `deploy/os-debs/`가 든 묶음으로 업그레이드하거나 원본 VM에서 한 번 apt로 설치해야 한다.

## 3. 점검 결과 대응

| 점검 결과 | 조치 | 상태 |
|---|---|---|
| D-06 sshd 강화 | 2-1절 | 반영 |
| D-07 faillock, pwquality, 암호 기간 | 2-2절 | 반영 |
| D-08 시간 동기화 | 2-6절(경고 표시). 동기화 상태를 앱 감사 기록과 알림으로 남기는 기능은 앱 영역 | OS 측 반영, 앱 측 남음 |
| D-10 auditd | 2-4절 | 반영(원격 전달 audisp-remote는 미반영) |
| D-11 sysctl | 2-3절 | 반영 |
| D-12 OVF 암호 | 2-8절 | 게스트에서 가능한 범위 반영, vCenter 측은 운영 절차 |
| D-13 경고 배너 | 2-5절(OS). 웹 로그인 배너 기본 문구는 앱 영역 | OS 측 반영 |
| D-14 불필요 서비스 | 2-7절(mask). 패키지 제거와 허용 목록 대조는 남음 | 일부 반영 |

## 4. 남은 사항

- 확인 도구와 설정은 실제 OVA에서 아직 실행해 보지 않았다. 첫 OVA 검증에서 `sudo lynceus-hardening-check` 결과를 확인한 뒤, `deploy/seal.sh`가 FAIL 하나라도 있으면 봉인을 멈추도록 바꾸는 것을 권고한다(지금은 핵심 파일 누락만 중단).
- 웹 화면의 root 암호 변경(`deploy/lynceus_rootpw.py`, chpasswd 사용)도 pwquality 정책을 따른다. 화면 안내 문구(10~128자, 콜론 제외)와 앱의 사전 검사에는 복잡도 조건이 없으므로, 정책에 맞지 않는 암호는 chpasswd 오류로 거부된다. 앱 문구와 검사를 정책에 맞추는 일은 앱 영역이다.
- `docs/설치구성가이드.md`의 OVF 암호 속성 설명은 새 문구(복잡도 조건)로 고쳐야 한다.
- pam_faillock unlock_time은 요구 사항대로 600초로 두었다. CIS 5.3.3.1의 권고는 0 또는 900초 이상이므로 CIS 완전 준수가 필요하면 `/etc/security/faillock.conf`의 값을 900으로 바꾼다(확인 도구는 600 이상을 통과로 본다).
- 부팅 매개변수 audit=1, audit_backlog_limit(CIS 6.2.1, Level 2)는 GRUB 갱신과 재부팅이 필요해 반영하지 않았다.
- auditd 기록의 원격 전달(audisp-remote, rsyslog)은 수신 서버 설정 화면이 필요하므로 반영하지 않았다.
