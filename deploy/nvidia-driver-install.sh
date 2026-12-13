#!/bin/bash
# NVIDIA 드라이버 오프라인 설치 · 제거(Lynceus 내장 AI 의 GPU 사용, PCI passthrough 로 붙인 NVIDIA GPU 용). 인터넷을 쓰지 않는다.
#   sudo bash nvidia-driver-install.sh check     <폴더>   설치 전 확인만(아무것도 바꾸지 않는다)
#   sudo bash nvidia-driver-install.sh install   <폴더>   확인 → 설치 → 모듈 적재 → 확인
#   sudo bash nvidia-driver-install.sh uninstall          이 스크립트가 넣은 패키지 · 설정을 모두 되돌린다
#   bash nvidia-driver-install.sh status                  설치 상태(JSON)
# <폴더> = GPU 드라이버 팩을 푼 폴더(tools/fetch_nvidia_debs.sh 가 만든 것): *.deb, SHA256SUMS(모든 .deb), KERNEL(대상 커널 uname -r), PACKAGES(이름=버전).
# 보통은 화면(Settings › AI Assistant › GPU driver pack)에서 서명된 드라이버 팩(.lup)을 올리면 적용기(deploy/lynceus-updater, root)가
# 서명 · 체크섬을 다시 확인한 뒤 이 스크립트를 부른다. 같은 스크립트를 SSH 에서 직접 실행할 수도 있다.
#
# 확인(하나라도 어긋나면 아무것도 바꾸지 않고 멈춘다)
#   - NVIDIA PCI 장치(vendor 10de, 표시 장치 class 03xx)가 이 VM 에 있어야 한다(vSphere 에서 PCI passthrough 로 붙인 GPU)
#   - 팩의 커널(KERNEL)이 지금 커널(uname -r)과 같아야 한다: 미리 빌드된 커널 모듈(linux-modules-nvidia-<계열>-<커널>)은 그 커널에서만 적재된다.
#     OS 업데이트로 커널이 바뀌면 그 커널용 팩을 다시 만들어야 한다(tools/fetch_nvidia_debs.sh)
#   - SHA256SUMS 의 모든 .deb 체크섬, 목록에 없는 .deb 없음
#   - Secure Boot: 켜져 있으면 Canonical 이 서명한 모듈(linux-signatures-nvidia-<커널>)이 팩에 있어야 한다(Ubuntu shim 이 신뢰한다)
#   - 다른 방법(NVIDIA .run 설치기, DKMS 판)으로 넣은 드라이버가 없어야 한다
#   - 의존성: apt 로 저장소 없이(SourceList=/dev/null) 모의 설치해 팩 안의 .deb 와 이미 설치된 패키지만으로 맞는지, 지울 패키지가 없는지 본다
# 설치: nouveau 차단(/etc/modprobe.d/lynceus-nvidia.conf, initramfs 갱신) → apt 로 .deb 설치(다운로드 없음) → nvidia 모듈 적재 → nvidia-persistenced
#   (장치 노드 /dev/nvidia* 를 만든다) → nvidia-smi 로 확인. nouveau 가 이미 GPU 를 잡고 있으면 VM 을 다시 시작해야 한다(결과에 표시).
# 되돌리기: 설치 중 실패하면 이번에 새로 넣은 패키지와 설정을 지운다. uninstall 도 같은 기록(/var/lib/lynceus-gpu/driver.json)으로 지운다.
#   이 팩 전에 이미 있던 패키지는 지우지 않는다.
# 진행: '@@STEP <id> <제목>' 줄(적용기가 화면 단계로 바꾼다). 기록: /var/log/lynceus-gpu-driver.log
# 시험용 환경 변수: NDI_SYSROOT(/sys · /proc 대신 읽을 가짜 루트), NDI_STATE(기록 폴더), NDI_LOG, NDI_ETC(/etc 대신)
set -Eeuo pipefail
ACT=${1:-}; SRC=${2:-}
R=${NDI_SYSROOT:-}; ST=${NDI_STATE:-/var/lib/lynceus-gpu}; LOG=${NDI_LOG:-/var/log/lynceus-gpu-driver.log}; ETC=${NDI_ETC:-/etc}
BL=$ETC/modprobe.d/lynceus-nvidia.conf
APTX=(-o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/dev/null -o APT::Get::List-Cleanup=false)
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
step() { echo "@@STEP $1 $2"; }
log() { echo "$*"; { echo "$(date -Is 2>/dev/null || date) $*" >> "$LOG"; } 2>/dev/null || true; }
die() { echo "REFUSED: $*" >&2; { echo "$(date -Is 2>/dev/null || date) REFUSED: $*" >> "$LOG"; } 2>/dev/null || true; exit 3; }      # stderr: also visible when called inside $( )
NV_MIN=580.196.11      # 보안 최소 판: NVIDIA 보안 공지 5950(2026-12-07, CVE-2026-65152 커널 드라이버 권한 검사) 수정판. 9 · 5월 공지 건도 포함
usage() { echo "usage: nvidia-driver-install.sh check|install <folder> | uninstall | status"; exit 2; }

nvidia_pci() {      # NVIDIA 표시 장치(class 0x03xxxx) 주소 목록. sysfs 가 없으면 lspci 로 본다
  local d v c out=
  if [ -d "$R/sys/bus/pci/devices" ]; then
    for d in "$R"/sys/bus/pci/devices/*; do
      [ -f "$d/vendor" ] || continue
      v=$(cat "$d/vendor" 2>/dev/null); c=$(cat "$d/class" 2>/dev/null)
      [ "$v" = 0x10de ] && case "$c" in 0x03*) out="$out ${d##*/}";; esac
    done
  elif command -v lspci >/dev/null 2>&1; then
    out=$(lspci -Dnn 2>/dev/null | sed -nE 's/^([0-9a-f:.]+) [^[]*\[03[0-9a-f]{2}\].*\[10de:[0-9a-f]{4}\].*/\1/p' | tr '\n' ' ')
  fi
  echo $out
}
secure_boot() {      # on | off | unknown
  local f
  if command -v mokutil >/dev/null 2>&1; then
    case "$(mokutil --sb-state 2>&1)" in *"SecureBoot enabled"*) echo on; return;; *"SecureBoot disabled"*|*"not supported"*) echo off; return;; esac
  fi
  for f in "$R"/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c; do
    [ -f "$f" ] && { [ "$(od -An -t u1 -j4 -N1 "$f" 2>/dev/null | tr -d ' ')" = 1 ] && echo on || echo off; return; }
  done
  [ -d "$R/sys/firmware/efi" ] && echo unknown || echo off      # BIOS 펌웨어에는 Secure Boot 가 없다
}
sha_check() {      # SHA256SUMS 의 모든 줄이 맞고, 목록에 없는 .deb 가 없는지
  local n=0 line h f got
  [ -f "$SRC/SHA256SUMS" ] || die "SHA256SUMS is missing in $SRC"
  while read -r h f; do
    [ -n "$h" ] || continue; f=${f#\*}
    case "$f" in */*|..*) die "SHA256SUMS names a file outside the folder: $f";; esac
    [ -f "$SRC/$f" ] || die "$f is listed in SHA256SUMS but missing"
    got=$( (sha256sum "$SRC/$f" 2>/dev/null || shasum -a 256 "$SRC/$f") | cut -d' ' -f1)
    [ "$got" = "$h" ] || die "$f does not match its SHA-256 in SHA256SUMS (the pack was changed or damaged)"
    n=$((n + 1))
  done < "$SRC/SHA256SUMS"
  for f in "$SRC"/*.deb; do [ -e "$f" ] || continue; awk -v n="${f##*/}" '{x=$2; sub(/^\*/, "", x)} x==n {ok=1} END {exit !ok}' "$SRC/SHA256SUMS" || die "${f##*/} is not listed in SHA256SUMS"; done
  [ "$n" -gt 0 ] || die "no packages in $SRC"
  echo "$n"
}
debs() { local f; for f in "$SRC"/*.deb; do [ -e "$f" ] && printf '%s\n' "$(cd "$(dirname "$f")" && pwd)/${f##*/}"; done; }
pkgnames() { sed -nE 's/^([a-z0-9][a-z0-9.+-]*)=.*/\1/p' "$SRC/PACKAGES"; }
installed_ver() { dpkg-query -W -f '${Status} ${Version}\n' "$1" 2>/dev/null | sed -nE 's/^install ok installed (.*)$/\1/p'; }
jget() { python3 -I -c 'import json,sys
try: v=json.load(open(sys.argv[1])).get(sys.argv[2])
except Exception: v=None
print(" ".join(v) if isinstance(v,list) else (v if v is not None else ""))' "$ST/driver.json" "$1" 2>/dev/null || true; }

prechecks() {
  step check "Check the GPU, the kernel and the driver pack"
  [ -n "$SRC" ] && [ -d "$SRC" ] || usage
  for f in KERNEL PACKAGES SHA256SUMS; do [ -f "$SRC/$f" ] || die "$f is missing in $SRC; this is not a GPU driver pack folder"; done
  local pci k want n sb
  pci=$(nvidia_pci)
  [ -n "$pci" ] || die "No NVIDIA GPU (PCI vendor 10de) on this VM. Add the GPU to the VM as a PCI passthrough device in vSphere first (see the installation guide), then install the driver"
  log "NVIDIA GPU on PCI: $pci"
  k=$(uname -r); want=$(head -1 "$SRC/KERNEL" | tr -d ' \r')
  [ "$k" = "$want" ] || die "This driver pack is for kernel $want; this appliance runs kernel $k. The prebuilt NVIDIA kernel modules load only on the kernel they were built for. Build a driver pack for $k (tools/fetch_nvidia_debs.sh on an Ubuntu 24.04 VM with kernel $k)"
  [ -d "$R/lib/modules/$k" ] || [ -n "$R" ] || die "/lib/modules/$k does not exist"
  n=$(sha_check); log "checksums: $n packages match SHA256SUMS"
  local nu nv; nu=$(ls "$SRC"/nvidia-utils-*.deb 2>/dev/null | head -1)
  [ -n "$nu" ] || die "The pack has no nvidia-utils package; this is not a complete driver pack"
  nv=$(dpkg-deb -f "$nu" Version 2>/dev/null)
  dpkg --compare-versions "${nv%%-*}" ge "$NV_MIN" || die "Driver $nv is older than $NV_MIN, which fixes published NVIDIA kernel driver vulnerabilities (security bulletin 5950, CVE-2026-65152). Build a new pack with tools/fetch_nvidia_debs.sh"
  log "driver version: $nv (minimum $NV_MIN)"
  ls "$SRC"/linux-modules-nvidia-*-"$k"_*.deb >/dev/null 2>&1 || die "The pack has no NVIDIA kernel module package for kernel $k (linux-modules-nvidia-<series>-$k)"
  sb=$(secure_boot); log "Secure Boot: $sb"
  if [ "$sb" != off ]; then
    ls "$SRC"/linux-signatures-nvidia-"$k"_*.deb >/dev/null 2>&1 || die "Secure Boot is $sb but the pack has no signed module package (linux-signatures-nvidia-$k); the module would be rejected"
    log "Secure Boot: the modules are signed by Canonical (linux-signatures-nvidia-$k), which the Ubuntu shim trusts"
  fi
  if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f '${Package} ${Status}\n' 'nvidia-dkms-*' 2>/dev/null | grep -q 'install ok installed'; then die "An NVIDIA DKMS driver is installed; remove it first (this pack uses the prebuilt, signed modules)"; fi
  [ ! -e /usr/bin/nvidia-uninstall ] || die "An NVIDIA driver installed with the .run installer is present (/usr/bin/nvidia-uninstall); remove it first"
  if [ -d "$R/sys/module/nouveau" ]; then log "nouveau is loaded: it is blocked by this installation and the VM must be restarted once afterwards"; fi
  step deps "Check dependencies offline"
  local sim; sim=$(debs | xargs apt-get -s install -y --no-download "${APTX[@]}" 2>&1) || die "apt cannot install the pack offline: $(echo "$sim" | grep -E '^(E:| [a-z].* : Depends)' | head -5 | tr '\n' ' ')"
  if echo "$sim" | grep -q '^Remv '; then die "Installing the pack would remove packages: $(echo "$sim" | sed -nE 's/^Remv ([^ ]+).*/\1/p' | tr '\n' ' ')"; fi
  log "dependencies: $(echo "$sim" | grep -c '^Inst ') packages to install, none to remove"
}

do_install() {
  prechecks
  local k pkgs new= pre= p v base rb=0 loaded=no
  k=$(uname -r); pkgs=$(pkgnames | tr '\n' ' ')
  base=$(jget preinstalled)
  if [ -f "$ST/driver.json" ]; then pre=$base; new=$(jget installed)
  else for p in $pkgs; do v=$(installed_ver "$p"); [ -n "$v" ] && pre="$pre $p"; done; fi
  for p in $pkgs; do v=$(installed_ver "$p"); [ -z "$v" ] && case " $pre " in *" $p "*) ;; *) new="$new $p";; esac; done
  undo_install() {
    trap - ERR; trap 'exec >>"$LOG" 2>&1 </dev/null' PIPE; set +e
    log "Install failed: removing what this run added"
    [ -n "$new" ] && apt-get purge -y "${APTX[@]}" $new >> "$LOG" 2>&1
    [ "${BLNEW:-0}" = 1 ] && rm -f "$BL" && { command -v update-initramfs >/dev/null && update-initramfs -u >> "$LOG" 2>&1; }
    log "RESULT failed: nothing of this pack is left installed"
    exit 1
  }
  trap undo_install ERR
  trap 'exec >>"$LOG" 2>&1 </dev/null; undo_install' PIPE      # QA UPG-03(같은 적용기): 출력을 읽던 적용기가 죽으면 출력을 로그로 돌리고 이번에 넣은 것을 지운다
  step blacklist "Block the nouveau driver"
  BLNEW=0
  if [ ! -f "$BL" ]; then BLNEW=1; install -d -m 755 "$(dirname "$BL")"; printf '# Lynceus: the NVIDIA driver of the AI assistant GPU (deploy/nvidia-driver-install.sh). Removed by its uninstall.\nblacklist nouveau\noptions nouveau modeset=0\n' > "$BL"; chmod 644 "$BL"; fi
  step packages "Install the NVIDIA driver packages (offline)"
  debs | xargs apt-get install -y --no-download "${APTX[@]}" >> "$LOG" 2>&1
  for p in $pkgs; do [ -n "$(installed_ver "$p")" ] || { log "package $p is not installed after apt"; false; }; done
  log "installed: $(echo $pkgs | wc -w | tr -d ' ') packages ($(cat "$SRC/PACKAGES" | grep -E '^nvidia-utils-' | head -1))"
  step initramfs "Update the initial RAM disk"
  if [ "$BLNEW" = 1 ] && command -v update-initramfs >/dev/null; then update-initramfs -u >> "$LOG" 2>&1; fi
  trap - ERR; trap 'exec >>"$LOG" 2>&1 </dev/null' PIPE      # 설치가 끝난 뒤: 출력만 로그로 돌리고 계속한다
  step load "Load the driver"
  if [ -d "$R/sys/module/nouveau" ]; then rb=1; log "nouveau holds the GPU: restart the VM to load the NVIDIA driver"
  elif modprobe nvidia >> "$LOG" 2>&1; then loaded=yes; modprobe nvidia_uvm >> "$LOG" 2>&1 || true
    systemctl enable nvidia-persistenced >> "$LOG" 2>&1 || true; systemctl restart nvidia-persistenced >> "$LOG" 2>&1 || true
  else rb=1; log "modprobe nvidia failed ($(dmesg 2>/dev/null | grep -iE 'nvidia|Key was rejected' | tail -2 | tr '\n' ' ')). Restart the VM; if it still fails, check Secure Boot and the VM settings in the installation guide"; fi
  [ "$loaded" = yes ] || systemctl enable nvidia-persistenced >> "$LOG" 2>&1 || true
  step verify "Check the driver"
  local smi=''; [ "$loaded" = yes ] && smi=$(nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader 2>&1 | head -4 || true)
  [ -n "$smi" ] && log "nvidia-smi: $smi"
  local icd=no; for f in /usr/share/vulkan/icd.d/nvidia_icd.json /etc/vulkan/icd.d/nvidia_icd.json; do [ -f "$f" ] && icd=yes; done
  log "Vulkan ICD (NVIDIA): $icd"
  install -d -m 755 "$ST"
  python3 -I - "$ST/driver.json" "$SRC" "$k" "$new" "$pre" "$rb" "$loaded" "$icd" "$smi" <<'EOF'
import json, os, sys, time
p, src, k, new, pre, rb, loaded, icd, smi = sys.argv[1:]
pk = [l.strip() for l in open(os.path.join(src, 'PACKAGES')) if '=' in l]
drv = next((l.split('=', 1)[1] for l in pk if l.startswith('nvidia-utils-')), '')
ser = next((l.split('=', 1)[0][len('nvidia-utils-'):] for l in pk if l.startswith('nvidia-utils-')), '')
o = {'state': 'installed', 'kernel': k, 'driver': drv, 'series': ser, 'packages': pk, 'installed': sorted(set(new.split())), 'preinstalled': sorted(set(pre.split())),
     'reboot_required': rb == '1', 'loaded': loaded == 'yes', 'vulkan_icd': icd == 'yes', 'nvidia_smi': smi, 't': time.time()}
t = p + '.tmp'; json.dump(o, open(t, 'w'), indent=1); os.chmod(t, 0o644); os.replace(t, p)
EOF
  if [ "$rb" = 1 ]; then log "RESULT installed: restart the VM to load the NVIDIA driver"; else log "RESULT installed: driver loaded"; fi
}

do_uninstall() {
  step remove "Remove the NVIDIA driver packages added by the GPU driver pack"
  [ -f "$ST/driver.json" ] || { log "No GPU driver pack is installed (no $ST/driver.json); nothing to remove"; exit 0; }
  local new; new=$(jget installed)
  systemctl stop lynceus-llm-gpu.service >> "$LOG" 2>&1 || true
  systemctl disable --now nvidia-persistenced >> "$LOG" 2>&1 || true
  modprobe -r nvidia_drm nvidia_modeset nvidia_uvm nvidia >> "$LOG" 2>&1 || log "the driver is in use or not loaded; it is gone after the next restart"
  if [ -n "$new" ]; then apt-get purge -y "${APTX[@]}" $new >> "$LOG" 2>&1 || { log "RESULT failed: apt could not remove: $new"; exit 1; }; fi
  step blacklist "Allow nouveau again"
  if [ -f "$BL" ]; then rm -f "$BL"; command -v update-initramfs >/dev/null && update-initramfs -u >> "$LOG" 2>&1 || true; fi
  rm -f "$ST/driver.json"
  log "RESULT removed: $(echo $new | wc -w | tr -d ' ') packages removed; packages that were there before the pack are kept"
}

case "$ACT" in
  check) [ "$(id -u)" = 0 ] || [ -n "$R" ] || { echo "Run with sudo"; exit 1; }; prechecks; log "RESULT ok: the pack can be installed";;
  install) [ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }; log "install from $SRC"; do_install;;
  uninstall) [ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }; do_uninstall;;
  status) cat "$ST/driver.json" 2>/dev/null || echo '{"state": "none"}';;
  *) usage;;
esac
