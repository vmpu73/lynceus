#!/bin/bash
# 내장 AI 실행기(llama.cpp llama-server, MIT)와 음성 입력 실행기(whisper.cpp whisper-server, MIT)를 설치하거나 최신으로 맞춘다.
# deploy/install.sh(새 OVA 빌드)와 deploy/upgrade.sh(설치된 어플라이언스 업그레이드)가 같은 이 스크립트를 부른다. 묶음을 푼 폴더에서 root 로:
#   sudo bash deploy/runtime-setup.sh
# - 인터넷 없이 동작한다(apt 를 쓰지 않는다). 여러 번 실행해도 결과가 같다(바뀐 것이 없으면 실행 중인 실행기도 건드리지 않는다).
# - 실행기마다 두 부분이다.
#   기본: 전용 시스템 사용자(lynceus-llm · lynceus-voice), 모델 폴더(/var/lib/lynceus-models · /var/lib/lynceus-voice-models, nts:<사용자> 2750 setgid),
#         Lynceus 서비스 drop-in(nsx-troubleshooter.service.d/50 · 51, 모델 폴더 쓰기 허용 + 위치). 묶음에 실행기가 있으면 항상 맞춘다.
#   실행: /opt/lynceus-llm · /opt/lynceus-voice, systemd unit, polkit 규칙(nts 에게 그 unit 의 start · stop 만 허용), 라이선스 사본.
#         필요한 것(libgomp.so.1 · polkit)이 없으면 넣지 않고 기능을 꺼 둔다. Lynceus 는 그대로 동작하고 화면에는 '설치되지 않음' 으로 보인다.
# - libgomp.so.1: 시스템(Ubuntu libgomp1)에 있으면 그것을 쓴다. 없고 묶음에 deploy/libgomp/(deploy/libgomp-stage.sh 가 준비)가 있으면
#   그 사본을 실행기 폴더에 넣는다(실행기 RUNPATH=$ORIGIN). 둘 다 없으면 기능을 꺼 둔다.
# - 종료 코드: 0 = 끝남(기능이 꺼진 경우 포함), 0 이 아니면 예상하지 못한 오류(upgrade.sh 가 되돌린다).
# 환경 변수: RS_JOURNAL=<파일> 새로 만든 사용자 · 폴더를 적는다(upgrade.sh 가 되돌릴 때 쓴다).
#           RS_NO_RESTART=1 drop-in 이 바뀌어도 Lynceus 서비스를 다시 시작하지 않는다(부르는 쪽이 다시 시작한다).
set -Eeuo pipefail
umask 022      # 실행기 · 규칙 파일은 다른 사용자가 읽어야 한다. sudo 로 부른 관리자 셸의 umask 027(deploy/os-hardening.sh)을 물려받지 않게
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
id nts >/dev/null 2>&1 || { echo "runtime-setup: user nts does not exist; this is not a Lynceus appliance"; exit 1; }
D=/opt/nsx-troubleshooter; SD=/etc/systemd/system; DI=$SD/nsx-troubleshooter.service.d; PR=/etc/polkit-1/rules.d
J=${RS_JOURNAL:-/dev/null}; RELOAD=0; DROPIN=0; ANY=0; GOMP_USED=
say() { echo "runtime-setup: $*"; }
# 내용이 다를 때만 설치한다(같으면 아무것도 하지 않는다). 바뀌면 0, 같으면 1
put_file() { local src=$1 dst=$2 mode=$3; if [ -f "$dst" ] && cmp -s "$src" "$dst"; then return 1; fi; install -D -m "$mode" "$src" "$dst"; return 0; }
put_text() { local dst=$1 mode=$2 t; t=$(mktemp); printf '%s\n' "$3" > "$t"; if put_file "$t" "$dst" "$mode"; then rm -f "$t"; return 0; fi; rm -f "$t"; return 1; }
stop_unit() { systemctl is-active -q "$1" 2>/dev/null && { say "stopping $1"; systemctl stop "$1"; } || true; }

# polkit: Lynceus(사용자 nts)는 실행기를 systemctl start · stop 으로 켜고 끈다. polkit 규칙 없이는 할 수 없다(Lynceus 서비스는 NoNewPrivileges 라 sudo 도 안 된다)
# (Ubuntu 패키지 polkitd: /usr/bin/pkcheck 와 polkit.service. command -v 는 실행할 수 없는 파일도 찾으므로 일반 실행 파일인지 따로 본다)
POLKIT=1; PK=$(command -v pkcheck 2>/dev/null || true); [ -n "$PK" ] && [ -f "$PK" ] && [ -x "$PK" ] || POLKIT=0
systemctl cat polkit.service >/dev/null 2>&1 || POLKIT=0
[ -d /etc/polkit-1 ] || POLKIT=0

# 실행기 폴더 후보에서 빠진 공유 라이브러리를 찾는다(실행 파일 + CPU 백엔드 전부. 백엔드는 실행할 때 dlopen 되므로 하나씩 본다)
# 없으면 '<이름> => not found', 있지만 읽을 수 없으면(손상 · 빈 파일) 'error while loading shared libraries: <경로>: …' 로 나온다. 둘 다 빠진 것으로 본다
missing_libs() { local f; for f in "$1/$2" "$1"/libggml-cpu-*.so; do { ldd "$f" 2>&1 || true; } | sed -nE -e 's/^[[:space:]]*([^[:space:]]+) => not found.*/\1/p' -e 's#.*error while loading shared libraries: ([^:]*/)?([^/:]+):.*#\2#p'; done | sort -u | tr '\n' ' '; }

# 실행기 하나: $1=llm|voice $2=실행 파일 $3=사용자 $4=모델 폴더 $5=drop-in 이름 $6=환경 변수 $7=unit $8=polkit 규칙 $9=라이선스 폴더(static/vendor/…) $10=기능 이름
setup() {
  local R=$1 BIN=$2 U=$3 MD=$4 DROP=$5 ENV=$6 UNIT=$7 RULE=$8 VEN=$9 NAME=${10} OPT=/opt/lynceus-$1 NEWD miss why=
  if [ ! -x "deploy/$R/$BIN" ]; then say "$NAME: not in this package (deploy/$R); left as it is"; return 0; fi
  ANY=1
  # 기본: 사용자 · 모델 폴더 · drop-in
  if ! id "$U" >/dev/null 2>&1; then useradd -r -U -M -s /usr/sbin/nologin -d /nonexistent "$U"; echo "user $U" >> "$J"; say "created system user $U"; fi
  [ -d "$MD" ] || echo "dir $MD" >> "$J"
  install -d -o nts -g "$U" -m 2750 "$MD"
  if put_text "$DI/$DROP" 644 "$(printf '[Service]\nReadWritePaths=%s\nEnvironment=%s=%s\n' "$MD" "$ENV" "$MD")"; then DROPIN=1; RELOAD=1; say "installed $DI/$DROP"; fi
  # 실행: 새 폴더에 먼저 맞춰 보고(libgomp · 라이브러리 확인) 된 경우에만 바꾼다
  NEWD=$OPT.new; rm -rf "$NEWD"; install -d -m 755 "$NEWD"; cp -a "deploy/$R/." "$NEWD/"
  miss=$(missing_libs "$NEWD" "$BIN")
  if [[ " $miss " == *" libgomp.so.1 "* ]] && [ -f deploy/libgomp/libgomp.so.1 ]; then
    install -m 644 deploy/libgomp/libgomp.so.1 "$NEWD/libgomp.so.1"; install -m 644 deploy/libgomp/copyright "$NEWD/libgomp.copyright"; install -m 644 deploy/libgomp/SOURCE "$NEWD/libgomp.SOURCE"
    miss=$(missing_libs "$NEWD" "$BIN"); [ -n "$miss" ] || { GOMP_USED=bundled; say "$NAME: this appliance has no libgomp.so.1; using the copy in the package (deploy/libgomp, $(cat deploy/libgomp/VERSION))"; }
  fi
  [ -z "$miss" ] || why="shared libraries not found: $miss(install the Ubuntu package that provides them, for libgomp.so.1 it is libgomp1, or use a package that includes deploy/libgomp)"
  [ "$POLKIT" = 1 ] || why="${why:+$why; }polkit is not installed (pkcheck / polkit.service), so Lynceus cannot start and stop the runtime (Ubuntu package polkitd)"
  if [ -n "$why" ]; then
    rm -rf "$NEWD"
    stop_unit "$UNIT"
    [ -e "$SD/$UNIT" ] && { rm -f "$SD/$UNIT"; RELOAD=1; }
    rm -rf "$OPT"; rm -f "$PR/$RULE"
    say "WARNING: $NAME is turned OFF. $why."
    say "         Lynceus works without it. To turn it on later, fix the above and run again from this folder: sudo bash deploy/runtime-setup.sh"
    return 0
  fi
  [ -n "$GOMP_USED" ] || GOMP_USED=system
  chown -R root:root "$NEWD"; chmod -R go-w,a+rX "$NEWD"
  if [ -d "$OPT" ] && diff -rq --no-dereference "$NEWD" "$OPT" >/dev/null 2>&1; then rm -rf "$NEWD"
  else stop_unit "$UNIT"; rm -rf "$OPT.old"; [ -e "$OPT" ] && mv "$OPT" "$OPT.old"; mv "$NEWD" "$OPT"; rm -rf "$OPT.old"; say "installed $OPT ($(cat "$OPT/VERSION" 2>/dev/null || echo '?'))"; fi
  if ! { [ -f "$SD/$UNIT" ] && cmp -s "deploy/$UNIT" "$SD/$UNIT"; }; then stop_unit "$UNIT"; install -m 644 "deploy/$UNIT" "$SD/$UNIT"; RELOAD=1; say "installed $SD/$UNIT"; fi
  install -d -m 755 "$PR"; put_file "deploy/$RULE" "$PR/$RULE" 644 && say "installed $PR/$RULE" || true
  # 라이선스 사본(About > Open source / third-party licenses 에서 연다). 시스템 libgomp 를 쓰면 Ubuntu 의 저작권 파일을 둔다
  install -d -m 755 "$D/static/vendor/$VEN"; install -m 644 "$OPT/LICENSE" "$D/static/vendor/$VEN/LICENSE"; [ -f "$OPT/VERSION" ] && install -m 644 "$OPT/VERSION" "$D/static/vendor/$VEN/VERSION"
  say "$NAME: ready (started on demand by Lynceus)"
}

setup llm llama-server lynceus-llm /var/lib/lynceus-models 50-lynceus-models.conf NT_MODELS lynceus-llm.service 50-lynceus-llm.rules llama.cpp "AI assistant runtime (llama.cpp)"
# 내장 AI 실행기 GPU 판(llama.cpp Vulkan 빌드, deploy/llm-gpu-stage.sh 가 준비): CPU 판이 설치됐을 때만 나란히 /opt/lynceus-llm-gpu 에 넣는다.
# 함께 넣는 것: lynceus-llm-gpu.service(GPU 장치만 허용, Conflicts=lynceus-llm.service), lynceus-gpu-probe.service(GPU 상태 읽기 one-shot),
# /usr/local/lib/lynceus-llm/ 의 시작 스크립트 · 확인 스크립트. libvulkan.so.1 은 OVA 에 없어도 된다: GPU 드라이버 팩(deploy/nvidia-driver-install.sh)이 넣고,
# 그 전에는 Lynceus 가 'Vulkan runtime missing' 으로 보고 CPU 를 쓴다. 다른 라이브러리가 빠지면 GPU 판만 꺼 둔다(CPU 판은 그대로).
GL=/usr/local/lib/lynceus-llm; GOPT=/opt/lynceus-llm-gpu
gpu_off() {
  stop_unit lynceus-llm-gpu.service
  for u in lynceus-llm-gpu.service lynceus-gpu-probe.service; do [ -e "$SD/$u" ] && { rm -f "$SD/$u"; RELOAD=1; }; done
  rm -rf "$GOPT" "$GOPT.new" "$GL"
}
if [ -x deploy/llm-gpu/llama-server ]; then
  if [ ! -x /opt/lynceus-llm/llama-server ]; then say "AI assistant GPU runtime: the CPU runtime is not installed, so the GPU runtime is not installed either"; gpu_off
  else
    NEWD=$GOPT.new; rm -rf "$NEWD"; install -d -m 755 "$NEWD"; cp -a deploy/llm-gpu/. "$NEWD/"
    [ -f /opt/lynceus-llm/libgomp.so.1 ] && install -m 644 /opt/lynceus-llm/libgomp.so.1 "$NEWD/libgomp.so.1"      # CPU 판이 묶음 사본을 쓰면 같은 사본을 쓴다
    miss=$(for f in "$NEWD/llama-server" "$NEWD"/libggml-cpu-*.so "$NEWD/libggml-vulkan.so"; do { ldd "$f" 2>&1 || true; } | sed -nE -e 's/^[[:space:]]*([^[:space:]]+) => not found.*/\1/p' -e 's#.*error while loading shared libraries: ([^:]*/)?([^/:]+):.*#\2#p'; done | { grep -vx 'libvulkan.so.1' || true; } | sort -u | tr '\n' ' ')      # 빠진 것이 없으면 grep 이 1 로 끝나 pipefail 로 전체가 멈췄다
    if [ -n "$miss" ]; then rm -rf "$NEWD"; gpu_off; say "WARNING: AI assistant GPU runtime is turned OFF (shared libraries not found: $miss). The CPU runtime is not affected"
    else
      chown -R root:root "$NEWD"; chmod -R go-w,a+rX "$NEWD"
      if [ -d "$GOPT" ] && diff -rq --no-dereference "$NEWD" "$GOPT" >/dev/null 2>&1; then rm -rf "$NEWD"
      else stop_unit lynceus-llm-gpu.service; rm -rf "$GOPT.old"; [ -e "$GOPT" ] && mv "$GOPT" "$GOPT.old"; mv "$NEWD" "$GOPT"; rm -rf "$GOPT.old"; say "installed $GOPT ($(cat "$GOPT/VERSION" 2>/dev/null || echo '?'))"; fi
      install -d -m 755 "$GL"
      for f in lynceus-llm-start lynceus-gpu-probe; do put_file "deploy/$f" "$GL/$f" 755 && say "installed $GL/$f" || true; done
      for u in lynceus-llm-gpu.service lynceus-gpu-probe.service; do
        if ! { [ -f "$SD/$u" ] && cmp -s "deploy/$u" "$SD/$u"; }; then stop_unit "$u"; install -m 644 "deploy/$u" "$SD/$u"; RELOAD=1; say "installed $SD/$u"; fi; done
      install -d -m 755 "$D/static/vendor/llama.cpp"; install -m 644 "$GOPT/VERSION" "$D/static/vendor/llama.cpp/VERSION.gpu"
      say "AI assistant GPU runtime (llama.cpp Vulkan): ready (used when Settings > AI Assistant > Compute device resolves to GPU)"
    fi
  fi
else say "AI assistant GPU runtime: not in this package (deploy/llm-gpu); left as it is"; fi

setup voice whisper-server lynceus-voice /var/lib/lynceus-voice-models 51-lynceus-voice.conf NT_VOICE_DIR lynceus-voice.service 51-lynceus-voice.rules whisper.cpp "Voice input runtime (whisper.cpp)"

# 화면 업데이트 적용기(Administration › Software Update): root 로 한 번 도는 unit(lynceus-update.service) + 적용기 · 되돌리기 스크립트
# + polkit 규칙(nts 에게 그 unit 의 start 만 허용). 적용기는 nts 가 올린 패키지를 root 전용 spool 에 복사해 서명 · 체크섬을 스스로 다시 확인한다.
# polkit 이 없으면 규칙만 넣지 않는다(화면에는 '설치되지 않음', SSH 업그레이드는 그대로 된다)
UL=/usr/local/lib/lynceus-update
if [ -f deploy/lynceus-updater ] && [ -f deploy/lynceus-update.service ]; then
  install -d -m 755 "$UL"
  put_file deploy/lynceus-updater "$UL/lynceus-updater" 755 && say "installed $UL/lynceus-updater" || true
  put_file deploy/rollback.sh "$UL/rollback.sh" 755 && say "installed $UL/rollback.sh" || true
  [ -f deploy/lynceus_rootpw.py ] && { put_file deploy/lynceus_rootpw.py "$UL/lynceus_rootpw.py" 644 && say "installed $UL/lynceus_rootpw.py" || true; }      # OS root 암호 설정(Administration › Users, 적용기가 root 로 부른다)
  [ -f deploy/nvidia-driver-install.sh ] && { put_file deploy/nvidia-driver-install.sh "$UL/nvidia-driver-install.sh" 755 && say "installed $UL/nvidia-driver-install.sh" || true; }      # GPU 드라이버 팩 설치 · 제거(적용기가 root 로 부른다)
  install -d -m 755 -o root -g root /var/lib/lynceus-update; install -d -m 700 -o root -g root /var/lib/lynceus-update/spool /var/lib/lynceus-update/work
  if put_file deploy/lynceus-update.service "$SD/lynceus-update.service" 644; then RELOAD=1; say "installed $SD/lynceus-update.service"; fi
  # rules.d 는 polkit 패키지가 0750 root:polkitd 로 되돌리므로(재부팅 때) nts 는 규칙 파일을 볼 수 없다: 웹 화면은 적용기 폴더의 표식(polkit-ok)으로 판단한다
  if [ "$POLKIT" = 1 ]; then [ -d "$PR" ] || install -d -m 755 "$PR"; put_file deploy/52-lynceus-update.rules "$PR/52-lynceus-update.rules" 644 && say "installed $PR/52-lynceus-update.rules" || true; put_text "$UL/polkit-ok" 644 "polkit rule $PR/52-lynceus-update.rules installed" || true
  else rm -f "$PR/52-lynceus-update.rules" "$UL/polkit-ok"; say "WARNING: polkit is not installed, so Software Update in the web UI is OFF (use the SSH procedure)"; fi
fi

# libgomp 저작권 파일 사본(실행기를 하나라도 넣었을 때)
G=$D/static/vendor/libgomp
if [ "$GOMP_USED" = bundled ]; then install -d -m 755 "$G"; install -m 644 deploy/libgomp/copyright "$G/copyright"; install -m 644 deploy/libgomp/SOURCE "$G/SOURCE"; install -m 644 deploy/libgomp/VERSION "$G/VERSION"
elif [ "$GOMP_USED" = system ] && [ -f /usr/share/doc/libgomp1/copyright ]; then install -d -m 755 "$G"; install -m 644 /usr/share/doc/libgomp1/copyright "$G/copyright"
  printf 'libgomp1 %s (Ubuntu package installed on this appliance)\n' "$(dpkg-query -W -f '${Version}' libgomp1 2>/dev/null || echo '?')" > "$G/VERSION"; chmod 644 "$G/VERSION"; fi

# 라이선스 목록(static/licenses.json): 'requires' 의 경로가 이 어플라이언스에 하나도 없는 항목은 빼고, libgomp 버전은 실제 쓰는 것으로 적는다.
# 묶음에 들어 있던 원래 목록은 licenses.full.json 으로 두고 매번 그것에서 다시 고른다(나중에 기능을 켜고 다시 실행하면 고지가 돌아온다. 업그레이드는 static 을 통째로 바꾸므로 새 목록에서 다시 시작한다)
L=$D/static/licenses.json; PY=$D/venv/bin/python; [ -x "$PY" ] || PY=python3
if [ -f "$L" ]; then "$PY" -I - "$L" "$G/VERSION" <<'EOF'
import json, os, sys
import shutil
p, gv = sys.argv[1], sys.argv[2]; full = p[:-5] + '.full.json'
if not os.path.exists(full): shutil.copyfile(p, full); os.chmod(full, 0o644)
old = json.dumps(json.load(open(p)), sort_keys=True); j = json.load(open(full))
keep = []
for o in j.get('other', []):
    req = o.get('requires')
    if req and not any(os.path.exists(x) for x in req): continue
    if o.get('id') == 'libgomp' and os.path.exists(gv): o['version'] = open(gv).read().strip()
    keep.append(o)
j['other'] = keep
if json.dumps(j, sort_keys=True) != old:
    t = p + '.tmp'; json.dump(j, open(t, 'w'), ensure_ascii=False, indent=1); os.chmod(t, 0o644); os.replace(t, p); print('runtime-setup: updated', p)
if os.path.exists(p + '.gz'): os.remove(p + '.gz')      # 압축본이 있으면 바뀐 목록 대신 나가므로 지운다(pack.sh 는 만들지 않는다)
EOF
fi

# 로그인 안내(MOTD)의 OS 업그레이드 · ESM 광고 끄기(인터넷 없는 어플라이언스, OS는 새 OVA로만 바꾼다). deploy/lynceus-motd.sh 설명 참고
[ -f deploy/lynceus-motd.sh ] && { bash deploy/lynceus-motd.sh || say "WARNING: the login message settings could not be changed (deploy/lynceus-motd.sh)"; }
# OS 보안 설정(SSH · PAM · 계정 · sysctl · auditd · 경고 배너 · 불필요 서비스): 새 OVA 와 모든 업데이트에 같은 설정. 실패는 경고만 하고 계속한다.
# deploy/os-hardening.sh 설명 · docs/SECURITY-HARDENING-OS.md 참고. 업데이트를 되돌려도 OS 설정은 그대로 둔다(Lynceus 판과 무관)
[ -f deploy/os-hardening.sh ] && { bash deploy/os-hardening.sh || say "WARNING: the OS hardening could not be applied completely (deploy/os-hardening.sh)"; }

[ "$RELOAD" = 1 ] && systemctl daemon-reload
if [ "$DROPIN" = 1 ] && [ "${RS_NO_RESTART:-0}" != 1 ] && systemctl is-active -q nsx-troubleshooter; then say "restarting nsx-troubleshooter (new drop-in)"; systemctl restart nsx-troubleshooter; fi
[ "$ANY" = 1 ] || say "no runtime in this package; nothing to do"
exit 0
