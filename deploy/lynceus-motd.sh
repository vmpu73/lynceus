#!/bin/bash
# 어플라이언스 OS의 업그레이드 · 광고 안내 끄기(인터넷 없는 어플라이언스: OS 업그레이드는 새 OVA로만 한다).
# deploy/runtime-setup.sh가 부른다 → 새 OVA(deploy/install.sh)와 모든 업데이트(.lup · SSH deploy/upgrade.sh)에 같은 설정이 들어간다.
# 여러 번 실행해도 결과가 같고, 이미 맞으면 아무것도 바꾸지 않는다. 파일이 없으면 건너뛴다(실패하지 않는다).
#   - /etc/update-manager/release-upgrades: Prompt=never(do-release-upgrade 안내 · 새 릴리스 확인을 하지 않는다)
#   - /etc/default/motd-news: ENABLED=0(MOTD 뉴스를 인터넷에서 받지 않는다)
#   - /etc/update-motd.d 의 안내 스크립트 실행 권한 제거(run-parts는 실행 권한이 있는 파일만 돌린다):
#     10-help-text(문서 · 지원 링크), 50-motd-news, 88-esm-announce · 91-contract-ua-esm-status(ESM 광고),
#     90-updates-available(apt 업데이트 수), 91-release-upgrade(New release ... Run 'do-release-upgrade'), 95-hwe-eol(HWE 업그레이드 안내)
#   - 이미 만들어진 안내 캐시(새 릴리스 · 뉴스)를 지운다
# 시험용: LM_ROOT=<폴더>이면 그 폴더를 / 로 본다.
set -u
R=${LM_ROOT:-}
say() { echo "runtime-setup: $*"; }
CH=0
setkv() { sed -E "s/^[[:space:]]*$2[[:space:]]*=.*/$2=$3/" "$1" > "$1.lm-tmp" && cat "$1.lm-tmp" > "$1"; rm -f "$1.lm-tmp"; }      # 파일 권한 · 소유자를 그대로 둔다
f=$R/etc/update-manager/release-upgrades
if [ -f "$f" ]; then
  if grep -qE '^[[:space:]]*Prompt[[:space:]]*=' "$f"; then
    grep -qE '^[[:space:]]*Prompt[[:space:]]*=[[:space:]]*never[[:space:]]*$' "$f" || { setkv "$f" Prompt never; CH=1; }
  else printf '\n[DEFAULT]\nPrompt=never\n' >> "$f"; CH=1; fi
elif [ -d "$R/etc/update-manager" ]; then printf '[DEFAULT]\nPrompt=never\n' > "$f"; chmod 644 "$f"; CH=1; fi
f=$R/etc/default/motd-news
if [ -f "$f" ]; then
  if grep -qE '^[[:space:]]*ENABLED[[:space:]]*=' "$f"; then
    grep -qE '^[[:space:]]*ENABLED[[:space:]]*=[[:space:]]*0[[:space:]]*$' "$f" || { setkv "$f" ENABLED 0; CH=1; }
  else echo 'ENABLED=0' >> "$f"; CH=1; fi
fi
for n in 10-help-text 50-motd-news 88-esm-announce 90-updates-available 91-contract-ua-esm-status 91-release-upgrade 95-hwe-eol; do
  f=$R/etc/update-motd.d/$n; [ -f "$f" ] && [ -x "$f" ] && { chmod a-x "$f"; CH=1; }
done
for f in $R/var/lib/ubuntu-release-upgrader/release-upgrade-available $R/var/cache/motd-news $R/var/lib/update-notifier/updates-available $R/run/motd.dynamic; do
  [ -e "$f" ] && { rm -f "$f"; CH=1; }
done
[ "$CH" = 1 ] && say "OS upgrade and advertising notices in the login message turned off (Prompt=never, MOTD news off)" || say "OS upgrade and advertising notices in the login message: already off"
exit 0
