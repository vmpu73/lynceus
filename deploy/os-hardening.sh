#!/bin/bash
# Appliance OS hardening (CIS Ubuntu 24.04 L1 and NIS security function review items). Run as root from the unpacked package folder:
#   sudo bash deploy/os-hardening.sh
# deploy/runtime-setup.sh runs it, so a new OVA (deploy/install.sh) and every update (.lup applier and SSH deploy/upgrade.sh) get the
# same settings. It works offline (apt is used only with the package's own deploy/os-debs/*.deb). Running it twice changes nothing the
# second time. A step that cannot be done prints a WARNING and the script goes on; the exit code is 0 unless it was not run as root.
# Everything it does (details and references: docs/SECURITY-HARDENING-OS.md, check on the appliance: sudo lynceus-hardening-check):
#   1  packages        auditd and libpam-pwquality: if missing, installed from deploy/os-debs (deploy/os-debs-stage.sh) when the package has them
#   2  banner          /etc/issue (English, the text console has no Hangul font) and /etc/issue.net (English and Korean), no OS name or version
#   3  accounts        /etc/login.defs PASS_MAX_DAYS 90 / PASS_MIN_DAYS 1 / PASS_WARN_AGE 7 / UMASK 027, chage for root and ntsadmin,
#                      /etc/profile.d/60-lynceus-umask.sh (umask 027 for login shells)
#   4  PAM             pam_faillock (deny 5, unlock 600 s; root is not locked so the VM console stays usable for recovery) and
#                      pam_pwquality (deploy/60-lynceus-pwquality.conf) through pam-auth-update profiles
#   5  SSH             group lynceus-ssh (ntsadmin), /etc/ssh/sshd_config.d/60-lynceus.conf from deploy/60-lynceus-sshd.conf, checked with sshd -t
#   6  sysctl          /etc/sysctl.d/60-lynceus-net.conf from deploy/60-lynceus-net.conf, applied now and at every boot
#   7  auditd          /etc/audit/rules.d/60-lynceus.rules from deploy/60-lynceus-audit.rules (locked with -e 2), bounded log rotation
#   8  login message   /etc/update-motd.d/60-lynceus-status: warns when no NTP server is set or the clock is not synchronized, and when
#                      root or ntsadmin still has the password given at deployment (OVF property)
#   9  services        unneeded network services are disabled and masked when present (list in UNNEEDED below); compilers are reported only
#   10 guest RPC tools vmware-rpctool and vmtoolsd mode 0750 (dpkg-statoverride): other accounts cannot run them to read guestinfo.ovfEnv
#   11 check tool      /usr/local/sbin/lynceus-hardening-check (deploy/hardening-check.sh, read-only PASS / WARN / FAIL report) and
#                      lynceus-hardening-report.timer (root runs it at boot and daily into /var/lib/lynceus-hardening/report.txt for Security status)
# Not undone by an update rollback (deploy/rollback.sh, upgrade.sh back()): these are OS settings, independent of the Lynceus version.
set -u
umask 022
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
WARN=0; CHANGED=0
say() { echo "os-hardening: $*"; }
warn() { echo "os-hardening: WARNING: $*"; WARN=$((WARN + 1)); }
changed() { CHANGED=$((CHANGED + 1)); say "$*"; }
# put <source> <target> <mode>: install only when the content or mode differs. 0 = changed, 1 = already the same
put() { local s=$1 d=$2 m=$3; if [ -f "$d" ] && [ ! -L "$d" ] && cmp -s "$s" "$d" && [ "$(stat -c %a "$d")" = "${m#0}" ]; then return 1; fi; install -D -m "$m" -o root -g root "$s" "$d"; return 0; }
have_pkg() { dpkg-query -W -f '${Status}' "$1" 2>/dev/null | grep -q ' installed$'; }
# set_kv <file> <key> <value> <separator: ' ' or ' = '>: the first uncommented key line gets the value (others with the same key are
# commented out), or a new line is added. Mode and owner stay. 0 = changed
set_kv() {
  local f=$1 k=$2 v=$3 sep=$4 t
  [ -f "$f" ] || return 1
  t=$(mktemp) || return 1
  awk -v k="$k" -v v="$v" -v sep="$sep" '
    BEGIN { done = 0 }
    { line = $0; s = line; sub(/^[ \t]+/, "", s)
      if (s !~ /^#/) { n = split(s, a, /[ \t=]+/)
        if (a[1] == k) { if (!done) { print k sep v; done = 1 } else print "# " line; next } }
      print line }
    END { if (!done) print k sep v }' "$f" > "$t" || { rm -f "$t"; return 1; }
  if cmp -s "$t" "$f"; then rm -f "$t"; return 1; fi
  cat "$t" > "$f"; rm -f "$t"; return 0
}

# ── 1 packages ─────────────────────────────────────────────────────────────────────────────────────────
NEED=(); have_pkg auditd || NEED+=(auditd); have_pkg libpam-pwquality || NEED+=(libpam-pwquality)
if [ ${#NEED[@]} -gt 0 ]; then
  if ls deploy/os-debs/*.deb >/dev/null 2>&1 && [ -f deploy/os-debs/SHA256SUMS ]; then
    if (cd deploy/os-debs && sha256sum --quiet -c SHA256SUMS); then
      DEBS=(); for f in deploy/os-debs/*.deb; do DEBS+=("./$f"); done
      # apt only with the files in the package: no download (the appliance has no internet), no source lists. apt refuses downgrades
      if apt-get install -y -q --no-download -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/dev/null "${DEBS[@]}"; then
        changed "installed from deploy/os-debs: ${NEED[*]}"
      else warn "the packages in deploy/os-debs could not be installed (${NEED[*]} missing): auditd rules and the password quality check are not active"; fi
    else warn "deploy/os-debs/SHA256SUMS does not match the files; nothing installed from it"; fi
  else
    warn "missing Ubuntu packages: ${NEED[*]}. This package has no deploy/os-debs (deploy/os-debs-stage.sh). A new OVA has them (deploy/install.sh)."
  fi
fi

# ── 2 login banner ─────────────────────────────────────────────────────────────────────────────────────
if put deploy/lynceus-issue.net /etc/issue.net 644; then changed "installed /etc/issue.net (warning banner, SSH)"; fi
# A first boot that stopped keeps the reason in /etc/issue and the original in /etc/issue.lynceus-orig (deploy/nts-firstboot issue_note):
# then the banner goes into the kept original, which comes back when the first boot completes
ISS=/etc/issue; [ -f /etc/issue.lynceus-orig ] && [ ! -L /etc/issue.lynceus-orig ] && ISS=/etc/issue.lynceus-orig
if put deploy/lynceus-issue $ISS 644; then changed "installed $ISS (warning banner, VM console)"; command -v agetty >/dev/null && agetty --reload >/dev/null 2>&1; fi

# ── 3 accounts: password lifetime and umask ─────────────────────────────────────────────────────────────
for kv in "PASS_MAX_DAYS 90" "PASS_MIN_DAYS 1" "PASS_WARN_AGE 7" "UMASK 027"; do
  set -- $kv; if set_kv /etc/login.defs "$1" "$2" ' '; then changed "/etc/login.defs: $1 $2"; fi
done
for u in root ntsadmin; do
  getent passwd "$u" >/dev/null || continue
  cur=$(awk -F: -v u="$u" '$1 == u {print $4 ":" $5 ":" $6}' /etc/shadow)      # min:max:warn
  if [ "$cur" != "1:90:7" ]; then
    if chage -m 1 -M 90 -W 7 "$u"; then changed "chage $u: minimum 1, maximum 90, warning 7 days (was ${cur:-?})"; else warn "chage $u failed"; fi
    # 업그레이드: 마지막 변경일이 90일 넘게 지난 장비에 -M 90 만 걸면 그 즉시 만료된다. 앱 암호(migrations 002)와 같이 이번 적용 시점부터 센다.
    # 0(첫 로그인 때 변경, seal.sh 의 chage -d 0)은 그대로 둔다
    last=$(awk -F: -v u="$u" '$1 == u {print $3}' /etc/shadow); today=$(( $(date +%s) / 86400 ))
    if [ -n "$last" ] && [ "$last" != 0 ] && [ $(( today - last )) -ge 83 ]; then
      if chage -d "$(date +%Y-%m-%d)" "$u"; then changed "chage $u: password age counted from today (last change was $(( today - last )) days ago), so the new 90-day limit does not expire it at once"; else warn "chage -d $u failed"; fi
    fi
  fi
done
T=$(mktemp); printf '%s\n' '# Lynceus: default file mode for login shells (CIS 5.4.3.3). Installed by deploy/os-hardening.sh' 'umask 027' > "$T"
if put "$T" /etc/profile.d/60-lynceus-umask.sh 644; then changed "installed /etc/profile.d/60-lynceus-umask.sh (umask 027)"; fi
rm -f "$T"
grep -qE '^[^#]*pam_umask\.so' /etc/pam.d/common-session 2>/dev/null || warn "pam_umask is not in /etc/pam.d/common-session; UMASK 027 applies to login shells through /etc/profile.d only"

# ── 4 PAM: failed login lockout and password quality ───────────────────────────────────────────────────
FL=/etc/security/faillock.conf
if [ -f $FL ]; then
  for kv in "deny 5" "unlock_time 600" "fail_interval 900"; do set -- $kv; if set_kv $FL "$1" "$2" ' = '; then changed "$FL: $1 = $2"; fi; done
else warn "$FL is missing (libpam-modules); pam_faillock uses its built-in defaults"; fi
PC=/usr/share/pam-configs; PCH=0
if put deploy/lynceus-faillock.pam $PC/lynceus-faillock 644; then PCH=1; fi
if put deploy/lynceus-faillock-notify.pam $PC/lynceus-faillock-notify 644; then PCH=1; fi
pam_ok() { grep -qE '^[^#]*pam_faillock\.so[[:space:]]+preauth' /etc/pam.d/common-auth && grep -qE '^[^#]*pam_faillock\.so[[:space:]]+authfail' /etc/pam.d/common-auth \
  && grep -qE '^[^#]*pam_faillock\.so' /etc/pam.d/common-account && grep -qE '^[^#]*pam_unix\.so' /etc/pam.d/common-auth; }
# A copy of the PAM files is taken right before each pam-auth-update and put back if the result is not as expected
PAMBK=$(mktemp -d)
pam_snap() { rm -f "$PAMBK"/common-*; cp -a /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session "$PAMBK/" 2>/dev/null || true; }
pam_restore() { local f; for f in "$PAMBK"/common-*; do if [ -f "$f" ]; then cat "$f" > "/etc/pam.d/${f##*/}"; fi; done; }
if [ "$PCH" = 1 ] || ! pam_ok; then
  pam_snap
  if pam-auth-update --enable lynceus-faillock lynceus-faillock-notify && pam_ok; then changed "PAM: pam_faillock enabled (pam-auth-update)"
  else pam_restore; warn "PAM: pam_faillock could not be enabled with pam-auth-update (local changes in /etc/pam.d/common-*?); PAM files left as they were"; fi
fi
if have_pkg libpam-pwquality; then
  T=$(mktemp); cp deploy/60-lynceus-pwquality.conf "$T"
  # dictcheck without the cracklib dictionary rejects every password ("error loading dictionary"): turn it off then
  if ! ls /var/cache/cracklib/cracklib_dict.pwd >/dev/null 2>&1; then sed -i 's/^dictcheck = 1$/dictcheck = 0/' "$T"; warn "cracklib dictionary not found (/var/cache/cracklib, package cracklib-runtime): dictcheck = 0"; fi
  if put "$T" /etc/security/pwquality.conf.d/60-lynceus.conf 644; then changed "installed /etc/security/pwquality.conf.d/60-lynceus.conf"; fi
  rm -f "$T"
  if ! grep -qE '^[^#]*pam_pwquality\.so' /etc/pam.d/common-password; then
    pam_snap
    if pam-auth-update --enable pwquality && grep -qE '^[^#]*pam_pwquality\.so' /etc/pam.d/common-password; then changed "PAM: pam_pwquality enabled"
    else pam_restore; warn "PAM: pam_pwquality could not be enabled; PAM files left as they were"; fi
  fi
else warn "libpam-pwquality is not installed: OS password quality is not enforced (only the length check of deploy/nts-firstboot)"; fi
rm -rf "$PAMBK"

# ── 5 SSH server ───────────────────────────────────────────────────────────────────────────────────────
SC=/etc/ssh/sshd_config.d/60-lynceus.conf; SRC=deploy/60-lynceus-sshd.conf
if [ -x /usr/sbin/sshd ]; then
  T=$(mktemp); cp $SRC "$T"
  # AllowGroups only when the login account is in the group: otherwise nobody could log in over SSH
  getent group lynceus-ssh >/dev/null || { groupadd -r lynceus-ssh && changed "created group lynceus-ssh"; }
  if getent passwd ntsadmin >/dev/null && ! id -nG ntsadmin | tr ' ' '\n' | grep -qx lynceus-ssh; then usermod -aG lynceus-ssh ntsadmin && changed "added ntsadmin to lynceus-ssh"; fi
  if ! getent passwd ntsadmin >/dev/null || ! id -nG ntsadmin | tr ' ' '\n' | grep -qx lynceus-ssh; then
    sed -i '/^AllowGroups /d' "$T"; warn "ntsadmin is not in group lynceus-ssh; SSH is installed without AllowGroups"; fi
  if ! cmp -s "$T" $SC 2>/dev/null; then
    OLDC=$(mktemp); HADOLD=0; [ -f $SC ] && { cp -a $SC "$OLDC"; HADOLD=1; }
    install -D -m 644 -o root -g root "$T" $SC
    # sshd -t needs the privilege separation folder and a host key. Before the first boot (sealed image) there is no host key:
    # check with a temporary key then (nts-firstboot makes the real keys with ssh-keygen -A)
    install -d -m 755 /run/sshd; HK=(); KD=
    if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then KD=$(mktemp -d); ssh-keygen -q -t ecdsa -N '' -f "$KD/k" >/dev/null && HK=(-h "$KD/k"); fi
    if OUT=$(/usr/sbin/sshd -t "${HK[@]}" 2>&1); then
      changed "installed $SC (sshd -t passed)"
      systemctl try-reload-or-restart ssh.service >/dev/null 2>&1 || true      # running sshd re-reads it; open sessions stay
    else
      if [ "$HADOLD" = 1 ]; then cp -a "$OLDC" $SC; else rm -f $SC; fi
      warn "sshd -t rejected the new $SC, previous state restored: $OUT"
    fi
    rm -f "$OLDC"; [ -n "$KD" ] && rm -rf "$KD"
  fi
  rm -f "$T"
else warn "/usr/sbin/sshd not found; SSH settings skipped"; fi

# ── 6 sysctl ───────────────────────────────────────────────────────────────────────────────────────────
SY=/etc/sysctl.d/60-lynceus-net.conf
if put deploy/60-lynceus-net.conf $SY 644; then
  changed "installed $SY"
  if [ -x /usr/lib/systemd/systemd-sysctl ]; then /usr/lib/systemd/systemd-sysctl $SY || warn "systemd-sysctl reported errors for $SY"
  else sysctl -q -e -p $SY || warn "sysctl reported errors for $SY"; fi
fi
# ufw 는 시작할 때마다 자기 sysctl 파일(/etc/default/ufw 의 IPT_SYSCTL, 기본 /etc/ufw/sysctl.conf)을 다시 적용한다. 그 파일의 기본값
# log_martians=0 이 부팅 뒤 위 설정을 덮었다(빌드 원본 재부팅 뒤 실측). 그 파일은 ufw 의 dpkg conffile 이라 고치지 않고(고치면 ufw 업그레이드 때
# conffile 질문이 생긴다), ufw.service 가 시작한 직후 위 설정을 다시 적용하는 drop-in 을 둔다. 지금 한 번 더 적용한다(ufw --force enable 뒤에도 같은 값)
UD=/etc/systemd/system/ufw.service.d/60-lynceus-sysctl.conf; T=$(mktemp)
printf '%s\n' '# Lynceus: ufw applies its own sysctl file when it starts; apply the Lynceus network settings again after it (deploy/os-hardening.sh)' \
  '[Service]' "ExecStartPost=-/usr/lib/systemd/systemd-sysctl $SY" > "$T"
if [ -L "$(dirname "$UD")" ] || [ -L "$UD" ]; then warn "$UD or its folder is a symbolic link; not installed"
elif put "$T" "$UD" 644; then changed "installed $UD (applies $SY again after ufw starts)"; systemctl daemon-reload || warn "systemctl daemon-reload failed"; fi
rm -f "$T"
if [ -x /usr/lib/systemd/systemd-sysctl ]; then /usr/lib/systemd/systemd-sysctl $SY || warn "systemd-sysctl reported errors for $SY"; fi

# ── 7 auditd ───────────────────────────────────────────────────────────────────────────────────────────
if have_pkg auditd; then
  AC=/etc/audit/auditd.conf; ACH=0
  # Bounded logs (10 x 50 MB): the OS disk is shared with the data folder (Lynceus refuses new work under 1 GB free). Warnings go to syslog;
  # when the disk is nearly full auditd suspends writing instead of halting the appliance (CIS 6.2.2.x is L2 and asks for halt / keep_logs)
  for kv in "max_log_file 50" "num_logs 10" "max_log_file_action ROTATE" "space_left 500" "space_left_action SYSLOG" "admin_space_left 200" \
            "admin_space_left_action SUSPEND" "disk_full_action SUSPEND" "disk_error_action SYSLOG"; do
    set -- $kv; if set_kv $AC "$1" "$2" ' = '; then ACH=1; changed "$AC: $1 = $2"; fi; done
  systemctl is-enabled -q auditd 2>/dev/null || { systemctl enable auditd >/dev/null 2>&1 && changed "auditd enabled"; }
  systemctl is-active -q auditd || systemctl start auditd || warn "auditd did not start"
  [ "$ACH" = 1 ] && { auditctl --signal reload >/dev/null 2>&1 || pkill -HUP -x auditd || true; }
  if put deploy/60-lynceus-audit.rules /etc/audit/rules.d/60-lynceus.rules 640; then
    changed "installed /etc/audit/rules.d/60-lynceus.rules"
    if auditctl -s 2>/dev/null | grep -q '^enabled 2'; then say "audit rules are locked (-e 2) on this boot: the new rules load at the next reboot"
    elif augenrules --load >/dev/null 2>&1; then say "audit rules loaded and locked until the next reboot"
    else warn "augenrules --load failed; check: sudo augenrules --check; sudo auditctl -l"; fi
  fi
else warn "auditd is not installed: OS audit rules not active"; fi

# ── 8 login message: time synchronization and initial passwords ────────────────────────────────────────
if put deploy/lynceus-motd-status /etc/update-motd.d/60-lynceus-status 755; then changed "installed /etc/update-motd.d/60-lynceus-status"; fi
if ! systemctl is-enabled -q systemd-timesyncd 2>/dev/null && ! systemctl is-enabled -q chrony 2>/dev/null; then warn "neither systemd-timesyncd nor chrony is enabled: the clock is not synchronized"; fi

# ── 9 unneeded services and compilers ──────────────────────────────────────────────────────────────────
# Network services an appliance does not use (none of them is installed by deploy/install.sh); fwupd-refresh and motd-news reach the
# internet; apport writes crash reports with process memory. Only units that exist are touched. Undo: systemctl unmask <unit>
UNNEEDED='avahi-daemon.service avahi-daemon.socket cups.service cups.socket cups.path cups-browsed.service rpcbind.service rpcbind.socket
  nfs-server.service smbd.service nmbd.service slapd.service isc-dhcp-server.service isc-dhcp-server6.service named.service vsftpd.service
  apache2.service snmpd.service squid.service dovecot.service xinetd.service telnetd.service ModemManager.service
  fwupd-refresh.timer motd-news.timer apport.service apport-autoreport.path'
for u in $UNNEEDED; do
  st=$(systemctl show -p LoadState --value "$u" 2>/dev/null || true)
  [ "$st" = loaded ] || continue      # not-found = not installed, masked = already done
  systemctl disable --now "$u" >/dev/null 2>&1 || true
  if systemctl mask "$u" >/dev/null 2>&1; then changed "disabled and masked $u"; else warn "could not mask $u"; fi
done
[ -f /etc/default/apport ] && { if set_kv /etc/default/apport enabled 0 '='; then changed "/etc/default/apport: enabled=0"; fi; }
CC=$(for p in gcc g++ cc make clang; do command -v "$p" 2>/dev/null; done | tr '\n' ' ')
[ -z "$CC" ] || say "note: compilers or build tools are installed ($CC). Lynceus does not need them at run time; they are left in place (removing packages offline could remove others). See docs/SECURITY-HARDENING-OS.md"

# ── 10 VMware guest RPC tools ──────────────────────────────────────────────────────────────────────────
# The OVF environment (guestinfo.ovfEnv) carries the deployment passwords for as long as the vApp properties keep them in vCenter.
# Any process can ask VMware Tools for it; making the tools root-only stops other accounts from doing it with the installed tools
# (it does not stop a program that talks to the hypervisor directly). vmtoolsd itself runs as root (open-vm-tools.service)
for b in /usr/bin/vmware-rpctool /usr/bin/vmtoolsd; do
  [ -f "$b" ] || continue
  if ! dpkg-statoverride --list "$b" >/dev/null 2>&1; then
    if dpkg-statoverride --update --add root root 0750 "$b"; then changed "$b: mode 0750 root:root (dpkg-statoverride)"; else warn "dpkg-statoverride failed for $b"; fi
  fi
done

# ── 10b needrestart and udisks2 ────────────────────────────────────────────────────────────────────────
# needrestart runs as root after every apt install (GPU or OS patch pack) and reads the environment of running processes; with interpreter
# scanning on, a compromised service account could make it execute code as root (CVE-2024-48990 class, CVE-2026-124757). Scanning is turned off
# and it only lists services; the build removes the package (deploy/install.sh). udisks2 (disk management over D-Bus) is not used by the appliance
if have_pkg needrestart; then
  NR=/etc/needrestart/conf.d/60-lynceus.conf; T_=$(mktemp); printf '# Lynceus: no interpreter scanning, list only (CVE-2024-48990 class)\n$nrconf{interpscan} = 0;\n$nrconf{restart} = '"'"'l'"'"';\n$nrconf{kernelhints} = 0;\n' > "$T_"
  if put "$T_" "$NR" 644; then changed "$NR: interpreter scanning off, list only"; fi; rm -f "$T_"
fi
for u in udisks2.service; do
  if systemctl cat "$u" >/dev/null 2>&1 && [ "$(systemctl is-enabled "$u" 2>/dev/null)" != masked ]; then systemctl disable --now "$u" >/dev/null 2>&1 || true; systemctl mask "$u" >/dev/null 2>&1 && changed "masked $u"; fi
done

# ── 11 check tool ──────────────────────────────────────────────────────────────────────────────────────
if put deploy/hardening-check.sh /usr/local/sbin/lynceus-hardening-check 755; then changed "installed /usr/local/sbin/lynceus-hardening-check"; fi
# 점검 보고서(/var/lib/lynceus-hardening/report.txt): 부팅 2분 뒤 · 하루 한 번 root 가 읽기 전용 점검을 돌려 남기고, 웹 서비스가 보안 적용 현황에 보인다
for u in lynceus-hardening-report.service lynceus-hardening-report.timer; do
  if put deploy/$u /etc/systemd/system/$u 644; then changed "installed $u"; R=1; fi
done
[ "${R:-0}" = 1 ] && systemctl daemon-reload
systemctl enable -q lynceus-hardening-report.timer 2>/dev/null && systemctl start lynceus-hardening-report.timer 2>/dev/null || warn "lynceus-hardening-report.timer not enabled"
systemctl start lynceus-hardening-report.service 2>/dev/null || warn "first OS hardening check report not written (Security status shows no OS check result until the timer runs)"

if [ "$CHANGED" = 0 ]; then say "OS hardening: already in place, nothing changed (warnings: $WARN)"; else say "OS hardening: $CHANGED change(s), warnings: $WARN. Check: sudo lynceus-hardening-check"; fi
exit 0
