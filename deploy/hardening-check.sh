#!/bin/bash
# Lynceus appliance OS hardening check (read-only: changes nothing). Installed as /usr/local/sbin/lynceus-hardening-check by
# deploy/os-hardening.sh. Run on the appliance:  sudo lynceus-hardening-check      (or: sudo bash deploy/hardening-check.sh)
# Prints one line per item: PASS / FAIL / WARN, the item id (as in docs/SECURITY-HARDENING-OS.md), what was checked and the value seen.
#   FAIL = a hardening setting is missing or weaker than the target. WARN = needs attention but is not a setting of this script
#   (no NTP server, initial password still in use, compilers installed ...).
# Exit code: 0 = no FAIL, 1 = at least one FAIL, 2 = not run as root (root is needed to read sshd -T, auditctl, /etc/shadow, ufw status).
# lynceus-hardening-report.service runs it as root at boot and daily and keeps the output in /var/lib/lynceus-hardening/report.txt
# (world-readable, no secrets): the web service reads that file for Settings > Security status > Appliance operating system.
set -u
[ "$(id -u)" = 0 ] || { echo "Run with sudo (sshd -T, auditctl and /etc/shadow need root)"; exit 2; }
NP=0; NF=0; NW=0
pass() { NP=$((NP + 1)); printf 'PASS  %-8s %s\n' "$1" "$2"; }
fail() { NF=$((NF + 1)); printf 'FAIL  %-8s %s\n' "$1" "$2"; }
warn() { NW=$((NW + 1)); printf 'WARN  %-8s %s\n' "$1" "$2"; }
info() { printf 'INFO  %-8s %s\n' "$1" "$2"; }
ok() { local id=$1 txt=$2; shift 2; if "$@"; then pass "$id" "$txt"; else fail "$id" "$txt"; fi; }
le() { [ -n "$1" ] && [ "$1" -le "$2" ] 2>/dev/null; }
ge() { [ -n "$1" ] && [ "$1" -ge "$2" ] 2>/dev/null; }
has_pkg() { dpkg-query -W -f '${Status}' "$1" 2>/dev/null | grep -q ' installed$'; }
# subset <list a> <list b>: every comma separated item of a is in b
subset() { local x; for x in ${1//,/ }; do case ",$2," in *",$x,"*) ;; *) return 1 ;; esac; done; return 0; }

echo "== Lynceus OS hardening check ($(hostname), $(date -Is))"

# ── 1 SSH server ──────────────────────────────────────────────────────────────────────────────────────
echo "-- 1 SSH server (sshd -T: effective values)"
[ -f /etc/ssh/sshd_config.d/60-lynceus.conf ] && pass S-00 "drop-in /etc/ssh/sshd_config.d/60-lynceus.conf present" || fail S-00 "drop-in /etc/ssh/sshd_config.d/60-lynceus.conf missing"
# ssh.service 는 소켓 활성화(ssh.socket)라 첫 SSH 접속 전에는 /run/sshd(권한 분리 폴더)가 없어 sshd -T 가 멈춘다(QA 결함 29: 재부팅마다 하루 동안 S-01 FAIL).
# 점검은 root 로 돈다: ssh.service 가 시작할 때 만드는 것과 같은 폴더(root 0755)를 먼저 만들어 실제 설정값을 읽는다
[ -d /run/sshd ] || install -d -m 0755 -o root -g root /run/sshd
if T=$(/usr/sbin/sshd -T 2>&1); then
  v() { echo "$T" | awk -v k="$1" '$1 == k {sub(/^[^ ]+ /, ""); print; exit}'; }
  x=$(v permitrootlogin); ok S-01 "PermitRootLogin no (now: $x)" [ "$x" = no ]
  x=$(v passwordauthentication); [ "$x" = yes ] && pass S-02 "PasswordAuthentication yes (administrator password login, protected by faillock and pwquality)" || warn S-02 "PasswordAuthentication $x (administrators cannot log in with a password)"
  x=$(v permitemptypasswords); ok S-03 "PermitEmptyPasswords no (now: $x)" [ "$x" = no ]
  x=$(v maxauthtries); ok S-04 "MaxAuthTries 4 or less (now: $x)" le "$x" 4
  x=$(v logingracetime); ok S-05 "LoginGraceTime 1..60 s (now: $x)" eval 'ge "$x" 1 && le "$x" 60'
  a=$(v clientaliveinterval); b=$(v clientalivecountmax); ok S-06 "idle session ends within 10 minutes: ClientAliveInterval x ClientAliveCountMax (now: $a x $b)" eval 'ge "$a" 1 && ge "$b" 1 && le "$((a * b))" 600'
  x=$(v x11forwarding); ok S-07 "X11Forwarding no (now: $x)" [ "$x" = no ]
  x=$(v allowtcpforwarding); ok S-08 "AllowTcpForwarding no (now: $x)" [ "$x" = no ]
  x=$(v allowagentforwarding); ok S-09 "AllowAgentForwarding no (now: $x)" [ "$x" = no ]
  x=$(v banner); ok S-10 "Banner /etc/issue.net (now: $x)" [ "$x" = /etc/issue.net ]
  x=$(v ciphers); ok S-11 "Ciphers only AES-GCM / AES-CTR (now: $x)" subset "$x" 'aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr'
  x=$(v macs); ok S-12 "MACs only HMAC-SHA2 (now: $x)" subset "$x" 'hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256'
  x=$(v kexalgorithms); ok S-13 "KexAlgorithms only NIST ECDH / DH group14-sha256 / group16-sha512 (now: $x)" subset "$x" 'ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512'
  x=$(v allowgroups); ok S-14 "AllowGroups lynceus-ssh (now: ${x:-not set})" [ "$x" = lynceus-ssh ]
  if id -nG ntsadmin 2>/dev/null | tr ' ' '\n' | grep -qx lynceus-ssh; then pass S-15 "ntsadmin is in group lynceus-ssh"; else fail S-15 "ntsadmin is not in group lynceus-ssh (SSH login of the administrator would be refused)"; fi
  x=$(v loglevel); ok S-16 "LogLevel VERBOSE or INFO (now: $x)" eval '[ "$x" = VERBOSE ] || [ "$x" = INFO ]'
else
  fail S-01 "sshd -T did not run: $(echo "$T" | head -2 | tr '\n' ' ')"
fi

# ── 2 PAM, passwords, umask ───────────────────────────────────────────────────────────────────────────
echo "-- 2 PAM, password policy, umask"
ca=/etc/pam.d/common-auth
ok P-01 "pam_faillock preauth and authfail in $ca" eval "grep -qE '^[^#]*pam_faillock\.so[[:space:]]+preauth' $ca && grep -qE '^[^#]*pam_faillock\.so[[:space:]]+authfail' $ca"
ok P-02 "pam_faillock in /etc/pam.d/common-account (reset after a good login)" grep -qE '^[^#]*pam_faillock\.so' /etc/pam.d/common-account
fv() { awk -v k="$1" '{s=$0; sub(/^[ \t]+/, "", s)} s !~ /^#/ { n = split(s, a, /[ \t=]+/); if (a[1] == k) v = a[2] } END { print v }' /etc/security/faillock.conf 2>/dev/null; }
x=$(fv deny); ok P-03 "faillock deny 5 or less (now: ${x:-default 3})" eval 'le "${x:-3}" 5 && ge "${x:-3}" 1'
x=$(fv unlock_time); ok P-04 "faillock unlock_time 600 s or more, or 0 = until an administrator unlocks (now: ${x:-default 600})" eval '[ "${x:-600}" = 0 ] || ge "${x:-600}" 600'
has_pkg libpam-pwquality && pass P-05 "package libpam-pwquality installed" || fail P-05 "package libpam-pwquality not installed"
ok P-06 "pam_pwquality in /etc/pam.d/common-password" grep -qE '^[^#]*pam_pwquality\.so' /etc/pam.d/common-password
# every uncommented setting of the key in pwquality.conf and pwquality.conf.d/*.conf must meet the target (whichever file wins)
pq() { cat /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null | awk -v k="$1" '{s=$0; sub(/^[ \t]+/, "", s)} s !~ /^#/ { n = split(s, a, /[ \t=]+/); if (a[1] == k) print (n > 1 && a[2] != "" ? a[2] : "set") }'; }
pq_all() { local k=$1 op=$2 t=$3 vals x; vals=$(pq "$k"); [ -n "$vals" ] || return 1; for x in $vals; do "$op" "$x" "$t" || return 1; done; return 0; }
ok P-07 "pwquality minlen 10 or more (set: $(pq minlen | tr '\n' ' '))" pq_all minlen ge 10
ok P-08 "pwquality minclass 3 or more (set: $(pq minclass | tr '\n' ' '))" pq_all minclass ge 3
ok P-09 "pwquality maxrepeat 1..3 (set: $(pq maxrepeat | tr '\n' ' '))" eval 'pq_all maxrepeat le 3 && pq_all maxrepeat ge 1'
ok P-10 "pwquality usercheck 1 (set: $(pq usercheck | tr '\n' ' '))" pq_all usercheck ge 1
x=$(pq dictcheck | tail -1); if [ "$x" = 1 ]; then pass P-11 "pwquality dictcheck 1"; elif [ "$x" = 0 ]; then warn P-11 "pwquality dictcheck 0 (no cracklib dictionary on this appliance)"; else fail P-11 "pwquality dictcheck not set"; fi
[ -n "$(pq enforce_for_root)" ] && pass P-12 "pwquality enforce_for_root" || fail P-12 "pwquality enforce_for_root not set"
ld() { awk -v k="$1" '$1 == k {v = $2} END {print v}' /etc/login.defs; }
x=$(ld PASS_MAX_DAYS); ok P-13 "login.defs PASS_MAX_DAYS 90 or less (now: $x)" eval 'le "$x" 90 && ge "$x" 1'
x=$(ld PASS_MIN_DAYS); ok P-14 "login.defs PASS_MIN_DAYS 1 or more (now: $x)" ge "$x" 1
x=$(ld PASS_WARN_AGE); ok P-15 "login.defs PASS_WARN_AGE 7 or more (now: $x)" ge "$x" 7
for u in root ntsadmin; do
  IFS=: read -r _ h lc mn mx wn _ < <(awk -F: -v u="$u" '$1 == u' /etc/shadow) || { warn P-16 "$u: no /etc/shadow entry"; continue; }
  ok P-16 "$u password age: max 90 or less, min 1 or more, warning 7 or more (now: max $mx, min $mn, warn $wn)" eval 'le "$mx" 90 && ge "$mn" 1 && ge "$wn" 7'
  case $h in '!'*|'*'*) locked=1 ;; *) locked=0 ;; esac
  if [ "$lc" = 0 ] && [ "$locked" = 0 ]; then warn P-17 "$u still has the password set at deployment (must change at next login; clear the vApp property values in vCenter)"; fi
done
x=$(ld UMASK); ok P-18 "login.defs UMASK 027 or stricter (now: $x)" eval '[ -n "$x" ] && [ $(( 0$x & 027 )) = $(( 027 )) ]'
ok P-19 "/etc/profile.d/60-lynceus-umask.sh sets umask 027" grep -qx 'umask 027' /etc/profile.d/60-lynceus-umask.sh

# ── 3 kernel and network parameters ───────────────────────────────────────────────────────────────────
echo "-- 3 kernel and network parameters (live values)"
sc() { local k=$1 want=$2 p=/proc/sys/${1//.//} got; got=$(cat "$p" 2>/dev/null) || { warn N-00 "$k not available on this kernel"; return; }; [ "$got" = "$want" ] && pass N "$k = $got" || fail N "$k = $got (want $want)"; }
sc net.ipv4.ip_forward 0
sc net.ipv6.conf.all.forwarding 0
sc net.ipv4.conf.all.rp_filter 1
sc net.ipv4.conf.default.rp_filter 1
bad=; for p in /proc/sys/net/ipv4/conf/*/rp_filter; do i=${p%/rp_filter}; i=${i##*/}; [ "$i" = all ] || [ "$i" = lo ] && continue; [ "$(cat "$p")" = 1 ] || bad="$bad $i=$(cat "$p")"; done
[ -z "$bad" ] && pass N "rp_filter 1 on every interface" || fail N "rp_filter not 1 on:$bad (the kernel uses the larger of all and the interface value)"
for k in net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects \
         net.ipv4.conf.all.secure_redirects net.ipv4.conf.default.secure_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects \
         net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route net.ipv6.conf.all.accept_source_route net.ipv6.conf.default.accept_source_route \
         fs.suid_dumpable; do sc $k 0; done
for k in net.ipv4.conf.all.log_martians net.ipv4.conf.default.log_martians net.ipv4.tcp_syncookies net.ipv4.icmp_echo_ignore_broadcasts \
         net.ipv4.icmp_ignore_bogus_error_responses kernel.dmesg_restrict fs.protected_hardlinks fs.protected_symlinks; do sc $k 1; done
sc kernel.kptr_restrict 2
sc kernel.yama.ptrace_scope 2
sc kernel.randomize_va_space 2
[ -f /etc/sysctl.d/60-lynceus-net.conf ] && pass N-01 "/etc/sysctl.d/60-lynceus-net.conf present (applied at every boot)" || fail N-01 "/etc/sysctl.d/60-lynceus-net.conf missing (values are lost at reboot)"

# ── 4 auditd ──────────────────────────────────────────────────────────────────────────────────────────
echo "-- 4 OS audit (auditd)"
if has_pkg auditd; then
  pass A-01 "package auditd installed"
  systemctl is-active -q auditd && pass A-02 "auditd running" || fail A-02 "auditd not running"
  systemctl is-enabled -q auditd && pass A-03 "auditd enabled at boot" || fail A-03 "auditd not enabled at boot"
  [ -f /etc/audit/rules.d/60-lynceus.rules ] && pass A-04 "/etc/audit/rules.d/60-lynceus.rules present" || fail A-04 "/etc/audit/rules.d/60-lynceus.rules missing"
  S=$(auditctl -s 2>/dev/null); L=$(auditctl -l 2>/dev/null)
  echo "$S" | grep -q '^enabled 2' && pass A-05 "rules locked until reboot (enabled 2)" || fail A-05 "rules not locked ($(echo "$S" | grep '^enabled' || echo 'auditctl -s failed'))"
  for k in identity scope sshd lynceus lynceus-secret time-change priv-cmd user_emulation kernel_modules logins; do
    echo "$L" | grep -q -- "-k $k\$\|key=$k\$" && pass A-06 "loaded rules with key $k" || fail A-06 "no loaded rule with key $k (rules change after a reboot when locked)"
  done
  for kv in "max_log_file_action ROTATE" "disk_full_action SUSPEND"; do set -- $kv
    x=$(awk -F= -v k="$1" '{gsub(/[ \t]/, "", $1); gsub(/^[ \t]+|[ \t]+$/, "", $2)} $1 == k {print $2}' /etc/audit/auditd.conf | tail -1)
    [ "${x^^}" = "$2" ] && pass A-07 "auditd.conf $1 = $x" || warn A-07 "auditd.conf $1 = ${x:-not set} (Lynceus setting: $2)"; done
else fail A-01 "package auditd not installed"; fi

# ── 5 login banner ────────────────────────────────────────────────────────────────────────────────────
echo "-- 5 login warning banner"
for f in /etc/issue /etc/issue.net; do
  if [ -f "$f" ] && grep -q 'AUTHORIZED ACCESS ONLY' "$f"; then
    if grep -qiE 'ubuntu|\\[rmsv]' "$f"; then fail B-01 "$f shows the OS name or version"; else pass B-01 "$f carries the warning banner, no OS name or version"; fi
  else fail B-01 "$f has no warning banner"; fi
done
grep -q '인가된' /etc/issue.net 2>/dev/null && pass B-02 "/etc/issue.net has the Korean notice" || fail B-02 "/etc/issue.net has no Korean notice"

# ── 6 time synchronization ────────────────────────────────────────────────────────────────────────────
echo "-- 6 time synchronization"
if systemctl is-active -q systemd-timesyncd 2>/dev/null; then pass T-01 "systemd-timesyncd running"
elif systemctl is-active -q chrony 2>/dev/null; then pass T-01 "chrony running"
else fail T-01 "no time synchronization service running (systemd-timesyncd or chrony)"; fi
srv=$(sed -n 's/^[[:space:]]*NTP=//p' /etc/systemd/timesyncd.conf.d/*.conf /etc/systemd/timesyncd.conf 2>/dev/null | tr -s ' ' | sed 's/^ //' | tr '\n' ' ')
[ -n "${srv// /}" ] && pass T-02 "NTP servers configured: $srv" || warn T-02 "no NTP server configured (OVF property ntp was empty). Audit times rely on the VM clock"
x=$(timedatectl show -p NTPSynchronized --value 2>/dev/null); [ "$x" = yes ] && pass T-03 "clock synchronized" || warn T-03 "clock not synchronized (NTPSynchronized=$x)"
[ -x /etc/update-motd.d/60-lynceus-status ] && pass T-04 "login message warns about time and initial passwords (/etc/update-motd.d/60-lynceus-status)" || fail T-04 "/etc/update-motd.d/60-lynceus-status missing"

# ── 7 unneeded services, compilers ────────────────────────────────────────────────────────────────────
echo "-- 7 unneeded services and compilers"
for u in avahi-daemon.service avahi-daemon.socket cups.service cups.socket cups-browsed.service rpcbind.service rpcbind.socket nfs-server.service smbd.service \
         nmbd.service slapd.service isc-dhcp-server.service named.service vsftpd.service apache2.service snmpd.service squid.service dovecot.service xinetd.service \
         telnetd.service ModemManager.service fwupd-refresh.timer motd-news.timer apport.service; do
  st=$(systemctl show -p LoadState --value "$u" 2>/dev/null); [ "$st" = loaded ] || continue
  if systemctl is-active -q "$u" || systemctl is-enabled -q "$u" 2>/dev/null; then fail V-01 "$u is enabled or running"; else pass V-01 "$u present but disabled"; fi
done
CC=$(for p in gcc g++ cc make clang; do command -v "$p" 2>/dev/null; done | tr '\n' ' ')
[ -z "$CC" ] && pass V-03 "no compiler or make installed" || warn V-03 "compilers / build tools installed: $CC(not needed at run time)"
x=$(ss -Hltn 2>/dev/null | awk '{print $4}' | sed -E 's/.*:([0-9]+)$/\1/' | sort -un | tr '\n' ' ')
info V-04 "TCP ports listening (information; expected 22 and 443, plus 127.0.0.1-only ports of the AI and voice runtimes): $x"

# ── 8 deployment passwords (OVF environment) ──────────────────────────────────────────────────────────
echo "-- 8 deployment passwords (OVF environment)"
for b in /usr/bin/vmware-rpctool /usr/bin/vmtoolsd; do
  [ -f "$b" ] || continue; m=$(stat -c '%a %U' "$b"); [ "$m" = "750 root" ] && pass O-01 "$b only for root ($m)" || fail O-01 "$b can be run by other accounts ($m): they can read guestinfo.ovfEnv"
done
f=$(find /etc /root /home /tmp /var/tmp /var/lib /var/log /run -xdev \( -iname 'ovf-env*.xml' -o -iname '*ovfenv*' \) 2>/dev/null | head -5)
[ -z "$f" ] && pass O-02 "no copy of the OVF environment on disk" || fail O-02 "OVF environment copies on disk: $f"
x=$(stat -c %a /etc/netplan/50-nts.yaml 2>/dev/null); [ -z "$x" ] || [ "$x" = 600 ] && pass O-03 "/etc/netplan/50-nts.yaml mode ${x:-absent} (0600)" || fail O-03 "/etc/netplan/50-nts.yaml mode $x (want 600)"
x=$(stat -c '%a %U' /var/lib/lynceus-firstboot 2>/dev/null); [ -z "$x" ] || [ "$x" = "700 root" ] && pass O-04 "first boot state folder ${x:-absent} (0700 root)" || fail O-04 "/var/lib/lynceus-firstboot is $x (want 700 root)"
info O-05 "vCenter keeps the deployment passwords in the vApp properties of this VM: after the first login clear them (VM > Configure > vApp Options > Properties) - not checkable from inside the VM"

# ── 9 host firewall ───────────────────────────────────────────────────────────────────────────────────
echo "-- 9 host firewall (ufw)"
if command -v ufw >/dev/null 2>&1; then
  U=$(ufw status verbose 2>&1)
  echo "$U" | grep -q '^Status: active' && pass F-01 "ufw active" || fail F-01 "ufw not active ($(echo "$U" | head -1))"
  echo "$U" | grep -qE '^Default: deny \(incoming\)' && pass F-02 "default policy deny incoming" || fail F-02 "default policy is not deny incoming ($(echo "$U" | grep '^Default' || echo 'no Default line'))"
  x=$(echo "$U" | awk '/ALLOW IN/ {print $1}' | sed 's/ (v6)//' | sort -u | tr '\n' ' ')
  y=$(echo "$x" | tr ' ' '\n' | grep -vxE '22/tcp|443/tcp|' | tr '\n' ' ')
  [ -z "${y// /}" ] && pass F-03 "incoming allowed only on 22/tcp and 443/tcp (now: ${x:-none})" || fail F-03 "incoming allowed on other ports: $y"
else fail F-01 "ufw not installed"; fi

echo "== result: PASS $NP, FAIL $NF, WARN $NW"
[ "$NF" = 0 ]
