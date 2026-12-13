#!/bin/bash
# 설치된 어플라이언스를 새 버전으로 올린다. 묶음을 푼 폴더에서: sudo bash deploy/upgrade.sh
# 순서: 지금 상태 보관(app · static · VERSION + 실행기 파일) → 초기화 표식 옮기기 → Lynceus 멈춤 → 새 app · static 복사 → deploy/runtime-setup.sh(AI · 음성 실행기, 인터넷 없이)
#       → systemd 다시 읽기 → Lynceus 다시 시작 → 응답 확인. 어느 단계든 실패하면 보관한 상태로 되돌린다(새로 만든 unit · 규칙 · drop-in 은 지운다).
# 실행기에 필요한 것(libgomp.so.1 · polkit)이 없으면 그 기능만 꺼 두고 업그레이드는 계속한다(runtime-setup.sh 참고).
# 중단: 보관이 끝난 뒤 Ctrl+C(INT) · kill(TERM) · SSH 끊김(HUP)이 오면 보관한 상태로 되돌린다. 끊긴 뒤의 출력은 $LOG 에 남는다.
#       되돌리는 동안에는 INT · TERM · HUP 을 무시한다(두 번째 신호로 되돌리기가 멈추지 않도록). 보관 전에 멈추면 아무것도 바뀌지 않은 상태다.
# Lynceus 1.0.0.0 부터(화면 업데이트 Administration › Software Update 와 같은 스크립트, 적용기 deploy/lynceus-updater 가 부른다. '@@STEP <id> <제목>' 줄 = 화면의 진행 단계):
#   - Python 패키지가 바뀌었으면 묶음의 deploy/wheels/*.whl 로 인터넷 없이 venv 사본(venv.new)에 설치해 두고, 멈춘 뒤 바꿔 끼운다. 이전 venv 는 previous/venv 로 보관(되돌리기용).
#     wheels 가 없으면 예전처럼 멈춘다(새 OVA 배포).
#   - 데이터베이스: Lynceus 를 멈춘 뒤 백업(previous/app.db, 스키마가 바뀌면 필수) → app/migrate.py up(사용자 nts). 실패하면 백업을 되돌린다.
#   - 끝나면 previous/complete 를 남긴다: 화면의 'Roll back to previous version'(deploy/rollback.sh)이 이 보관본으로 되돌린다.
set -Eeuo pipefail
umask 022      # 새 venv · 파일은 서비스 사용자 nts 가 읽어야 한다. SSH 경로(sudo)에서 관리자 셸의 umask 027(deploy/os-hardening.sh)을 물려받지 않게
cd "$(dirname "$0")/.."; D=/opt/nsx-troubleshooter; B=$D/previous; NEW=$(cat VERSION); OLD=$(cat $D/VERSION 2>/dev/null || echo 1.0.0)
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
# 버전 경로: app/verscheme.py 한 곳의 규칙(Major.Minor.Maintenance.Patch). 다운그레이드 · Major 변경(새 OVA 필요) · 다른 Maintenance 의 patch 는 거부.
# 네 자리가 아닌 설치 버전은 거부한다(새 OVA 배포). 같은 버전 다시 설치(--allow-same)는 사람이 SSH 로 직접 실행할 때만 허용한다:
# 화면 업데이트 적용기(deploy/lynceus-updater)는 LU_RUN 을 주고 부르므로 이때는 같은 버전도 거부한다(사전 점검 app/updpkg.py 와 같은 규칙).
# OVA 빌드는 이 SSH 경로로 같은 번호의 이전 빌드 위에 이번 판을 올린다(RELEASING.md 3-3)
VPY=$D/venv/bin/python; [ -x $VPY ] || VPY=python3
SAME=--allow-same; [ -z "${LU_RUN:-}" ] || SAME=
VMSG=$($VPY -I app/verscheme.py check "$OLD" "$NEW" deploy/release.json $SAME 2>&1) || { echo "Version check failed: $VMSG"; echo "Nothing was changed"; exit 1; }
echo "Version check: $VMSG"
step() { echo "@@STEP $1 $2"; }
DATA=/var/lib/nsx-troubleshooter; VENV_NEW=0
# Python 패키지가 바뀌었으면 묶음 안의 wheel(deploy/wheels, tools/fetch_wheels.sh 로 준비)로 인터넷 없이 바꾼다. wheel 이 없으면 새 OVA 가 필요하다
if ! cmp -s requirements.txt $D/requirements.txt; then
  if ls deploy/wheels/*.whl >/dev/null 2>&1; then VENV_NEW=1
  else echo "Python packages changed in this version and this package has no offline wheels (deploy/wheels). Deploy the new OVA"; exit 1; fi
fi
SD=/etc/systemd/system; PR=/etc/polkit-1/rules.d; LOG=/var/log/lynceus-upgrade.log
# runtime-setup.sh 가 바꿀 수 있는 파일 · 폴더 전부(되돌릴 때 이 목록만 원래대로 만든다)
RT=(/opt/lynceus-llm /opt/lynceus-voice $SD/lynceus-llm.service $SD/lynceus-voice.service
    /opt/lynceus-llm-gpu $SD/lynceus-llm-gpu.service $SD/lynceus-gpu-probe.service /usr/local/lib/lynceus-llm      # AI 실행기 GPU 판(있을 때만)
    $SD/nsx-troubleshooter.service.d/50-lynceus-models.conf $SD/nsx-troubleshooter.service.d/51-lynceus-voice.conf
    $PR/50-lynceus-llm.rules $PR/51-lynceus-voice.rules
    $D/static/vendor/llama.cpp $D/static/vendor/whisper.cpp $D/static/vendor/libgomp
    $SD/nsx-troubleshooter.service $SD/nts-firstboot.service /usr/local/sbin/nts-firstboot
    $SD/nsx-troubleshooter.service.d/60-lynceus-hardening.conf      # 본 서비스 · 초기 설정 unit 도 새 판으로 바꾸므로 함께 보관
    $SD/lynceus-update.service $PR/52-lynceus-update.rules /usr/local/lib/lynceus-update)      # 화면 업데이트 적용기(runtime-setup.sh 가 넣는다)
echo "$OLD -> $NEW"
SCH0=$(runuser -u nts -- env NT_DATA=$DATA $D/venv/bin/python -I -c 'import sqlite3,sys
try: print(sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("select max(version) from schema_version").fetchone()[0] or 0)
except Exception: print(0)' $DATA/app.db 2>/dev/null || echo 0)
SCH1=$(ls app/migrations 2>/dev/null | sed -nE 's/^([0-9]{3})_[a-z0-9_]+\.py$/\1/p' | sort -n | tail -1); SCH1=$((10#${SCH1:-0}))
if [ "$VENV_NEW" = 1 ]; then
  # 실행 중인 서비스는 건드리지 않고 사본에 먼저 설치해 본다(실패하면 아무것도 바뀌지 않은 채 끝난다)
  step venv "Prepare the Python environment offline"
  rm -rf $D/venv.new; cp -a $D/venv $D/venv.new
  $D/venv.new/bin/python -m pip install -q --disable-pip-version-check --no-index --no-cache-dir --find-links deploy/wheels -r requirements.txt || { rm -rf $D/venv.new; echo "The Python packages could not be installed from deploy/wheels. Nothing was changed"; exit 1; }
  for x in $($D/venv/bin/python -I -c 'import re,sys
o={re.split("[=<>!~ ]",l)[0].strip().lower() for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")}
n={re.split("[=<>!~ ]",l)[0].strip().lower() for l in open(sys.argv[2]) if l.strip() and not l.startswith("#")}
print(" ".join(sorted(o-n)))' $D/requirements.txt requirements.txt); do $D/venv.new/bin/python -m pip uninstall -q -y "$x" || true; done
  $D/venv.new/bin/python -m pip check -q --disable-pip-version-check || { rm -rf $D/venv.new; echo "The new Python environment is not consistent (pip check). Nothing was changed"; exit 1; }
  $D/venv.new/bin/python -I -c 'import aiohttp, paramiko, cryptography, requests' || { rm -rf $D/venv.new; echo "The new Python environment cannot import the Lynceus packages. Nothing was changed"; exit 1; }
  echo "Python environment prepared: $(diff <(grep -v '^[[:space:]]*\(#\|$\)' $D/requirements.txt | sort) <(grep -v '^[[:space:]]*\(#\|$\)' requirements.txt | sort) | sed -nE 's/^> //p' | tr '\n' ' ')"      # 주석 · 빈 줄은 목록에서 뺀다
fi
step backup "Keep the installed version"
# 지난 업데이트가 남긴 보관본은 이 업데이트가 끝날 때까지 $B.old 로 둔다(이번 업데이트가 실패해 되돌리면 그대로 다시 쓴다: 화면의 '이전 버전으로 되돌리기'가 사라지지 않게)
rm -rf $B.old; [ -d $B ] && mv $B $B.old; mkdir $B; cp -a $D/app $D/static $B/; echo "$OLD" > $B/VERSION; echo "$SCH0" > $B/schema
[ -f $D/requirements.txt ] && cp $D/requirements.txt $B/; [ -f $D/installed.txt ] && cp $D/installed.txt $B/
printf '%s\n' "${RT[@]}" > $B/runtime.list      # deploy/rollback.sh 가 같은 목록으로 되돌린다
HAVE=(); for p in "${RT[@]}"; do [ -e "$p" ] && HAVE+=("${p#/}"); done
[ ${#HAVE[@]} -eq 0 ] || tar -C / -cpf $B/runtime.tar "${HAVE[@]}"      # static/vendor 는 위 static 사본에도 있다. 여기서는 실행기와 함께 되돌리려고 둔다
: > $B/runtime.journal; [ -d $SD/nsx-troubleshooter.service.d ] && echo keep > $B/dropin-dir || echo new > $B/dropin-dir
put() { rm -rf $D/app $D/static; cp -r "$1/app" "$1/static" $D/; cp "$1/VERSION" $D/VERSION; [ -f "$1/requirements.txt" ] && cp "$1/requirements.txt" $D/requirements.txt; chown -R root:root $D/app $D/static $D/VERSION; chmod -R go-w,a+rX $D/app $D/static $D/VERSION; }
ok() { for i in $(seq 1 20); do sleep 1; [ "$(curl -sk -m 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ] && return 0; done; return 1; }
back() {      # 보관한 상태로: 실행기를 멈추고, 목록의 파일을 지운 뒤 보관본을 풀고, 새로 만든 폴더 · 사용자를 지운다
  systemctl stop lynceus-llm.service lynceus-llm-gpu.service lynceus-voice.service 2>/dev/null || true
  for p in "${RT[@]}"; do rm -rf "$p" "$p.new" "$p.old"; done
  [ -f $B/runtime.tar ] && tar -C / -xpf $B/runtime.tar
  [ "$(cat $B/dropin-dir)" = new ] && rmdir $SD/nsx-troubleshooter.service.d 2>/dev/null
  tac $B/runtime.journal | while read -r k v; do case $k in dir) rmdir "$v" 2>/dev/null && echo "removed $v";; user) userdel "$v" 2>/dev/null && echo "removed user $v";; esac; done
  [ "${VSW:-0}" = 1 ] && [ -d $B/venv ] && { rm -rf $D/venv; mv $B/venv $D/venv; echo "Python environment of $OLD restored"; }; rm -rf $D/venv.new
  [ "${MIGRATED:-0}" = 1 ] && [ -f $B/app.db ] && { rm -f $DATA/app.db-wal $DATA/app.db-shm; install -o nts -g nts -m 600 $B/app.db $DATA/app.db; echo "database restored from the backup taken before the update"; }
  rm -f $B/complete
  systemctl daemon-reload; put $B; [ -f $D/app/integrity.py ] && $D/venv/bin/python -I $D/app/integrity.py build $D >/dev/null 2>&1 || rm -f $D/INTEGRITY.json; systemctl restart nsx-troubleshooter
  rm -rf $B; [ -d $B.old ] && mv $B.old $B; true      # 지난 업데이트의 보관본을 되살린다
}
fail() {
  trap '' INT TERM HUP; trap - ERR; set +e      # 되돌리기는 끝까지 한다(두 번째 신호 무시, 이 뒤에 띄우는 명령도 무시를 물려받는다)
  [ -n "${FAILING:-}" ] && return; FAILING=1
  echo "Upgrade failed ($1). Rolling back to $OLD"; echo "@@STEP rollback Roll back automatically"; back
  if ok; then echo "Rollback completed: $OLD"; else echo "Rollback done but Lynceus did not answer; check: journalctl -u nsx-troubleshooter"; fi
  exit 1
}
trap 'fail "command failed at line $LINENO"' ERR
# 보관이 끝난 뒤부터 중단 = 되돌리기. SSH 가 끊기면(HUP) 단말에 쓸 수 없으므로 출력을 $LOG 로 돌린 뒤 되돌린다
trap 'fail "interrupted (SIGINT)"' INT
trap 'fail "interrupted (SIGTERM)"' TERM
trap 'exec >>"$LOG" 2>&1 </dev/null; echo "$(date -Is) terminal closed (SIGHUP) during upgrade $OLD -> $NEW"; fail "terminal closed (SIGHUP)"' HUP
# QA UPG-03: 출력을 읽던 적용기(lynceus-updater)가 죽거나 멈춰 파이프가 닫히면 다음 출력에서 SIGPIPE 로 이 스크립트가 중간 상태로 끝났다.
# 출력을 $LOG 로 돌리고 되돌린다(되돌리는 중이면 출력만 돌린다: fail 은 한 번만 돈다)
trap 'exec >>"$LOG" 2>&1 </dev/null; echo "$(date -Is) output closed (SIGPIPE) during upgrade $OLD -> $NEW"; fail "the update applier stopped reading the output (SIGPIPE)"' PIPE

# 초기화 표식을 root 만 쓸 수 있는 곳에 지금 옮겨 적는다(다음 부팅까지 기다리면 그 사이 nts 권한으로 <데이터>/.initialized 를 지워
# 다음 부팅에 OVF 초기 암호가 다시 적용될 수 있다). 되돌릴 때 지우지 않는다(이전 판은 이 파일을 보지 않는다)
install -d -m 700 -o root -g root /var/lib/lynceus-firstboot
[ -f /var/lib/nsx-troubleshooter/.initialized ] && [ ! -L /var/lib/nsx-troubleshooter/.initialized ] && [ ! -e /var/lib/lynceus-firstboot/.initialized ] && : > /var/lib/lynceus-firstboot/.initialized
# 파일을 바꾸는 동안 옛 프로세스가 새 모듈 · 화면 파일을 섞어 읽지 않게 먼저 멈춘다(실패하면 back 이 다시 시작한다)
step stop "Stop Lynceus"
systemctl stop nsx-troubleshooter
# 데이터베이스 백업: 서비스를 멈춘 뒤라 백업 뒤의 변경이 없다(되돌릴 때 잃는 것이 없다). 스키마가 바뀌면 백업이 반드시 있어야 한다.
# 스키마가 같으면 참고 사본(여유 공간의 1/4 보다 작을 때만. 루트와 데이터가 같은 파일 시스템: 앱은 여유 1 GB 미만이면 새 작업을 거부한다)
step database "Back up and update the database"; echo "database: schema $SCH0 -> $SCH1"
DB=$DATA/app.db
if [ -f $DB ] && { [ "$SCH1" -gt "$SCH0" ] || [ "$(stat -c%s $DB)" -lt $(( $(df --output=avail -B1 $D | tail -1) / 4 )) ]; }; then
  if (umask 077; $D/venv/bin/python -I -c 'import sqlite3,sys; s=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()' $DB $B/app.db 2>/dev/null); then echo "database backup: $B/app.db"
  else rm -f $B/app.db; [ "$SCH1" -gt "$SCH0" ] && fail "the database could not be backed up before the schema update"; echo "database copy skipped"; fi
else echo "database copy skipped (not enough free space for a copy)"; fi
if [ "$VENV_NEW" = 1 ]; then
  mv $D/venv $B/venv; VSW=1; mv $D/venv.new $D/venv
  for f in $D/venv/bin/*; do [ -f "$f" ] && [ ! -L "$f" ] && head -c 200 "$f" | grep -q "^#!$D/venv.new/" && sed -i "1s#$D/venv.new/#$D/venv/#" "$f" || true; done
  echo "Python environment switched (previous kept in $B/venv)"
fi
step files "Install the new version"
put .
# 본 서비스 unit · 초기 설정(전원 켤 때마다 디스크 확장 · OVF 값 적용)도 새 판과 다를 때만 바꾼다
for u in nsx-troubleshooter.service nts-firstboot.service; do cmp -s deploy/$u $SD/$u || install -m 644 deploy/$u $SD/$u; done
cmp -s deploy/nts-firstboot /usr/local/sbin/nts-firstboot || install -m 755 deploy/nts-firstboot /usr/local/sbin/nts-firstboot
cmp -s deploy/lynceus-recover /usr/local/sbin/lynceus-recover || install -m 755 deploy/lynceus-recover /usr/local/sbin/lynceus-recover      # 콘솔 복구 명령(허용 주소 · 2단계 인증)
# 추가 커널 보호 drop-in: 업그레이드한 어플라이언스에도 새 OVA 와 같이 넣는다(SEC-06). 없던 곳에 새로 넣어도 새 판이 시작하지 못하면
# back()/rollback.sh 가 RT 목록대로 이 파일을 지우고(보관본에 없으면 없는 상태로) 폴더도 새로 만든 것이면 지운다
install -d -o nts -g nts -m 700 /etc/nsx-troubleshooter      # 암호 키 폴더: 새 판이 시작할 때 데이터 폴더의 키를 여기로 옮긴다(app/store.py). 되돌리면 rollback.sh 가 데이터 폴더에 다시 둔다
H=$SD/nsx-troubleshooter.service.d/60-lynceus-hardening.conf; install -d -m 755 ${H%/*}; cmp -s deploy/60-lynceus-hardening.conf $H || install -m 644 deploy/60-lynceus-hardening.conf $H
if [ -f $DB ]; then
  MIGRATED=1
  runuser -u nts -- env NT_DATA=$DATA NT_KEYFILE=/etc/nsx-troubleshooter/secret.key $D/venv/bin/python -I $D/app/migrate.py up || fail "database schema update"
fi
step runtimes "Update runtimes and services"
RS_NO_RESTART=1 RS_JOURNAL=$B/runtime.journal bash deploy/runtime-setup.sh || fail "deploy/runtime-setup.sh"
[ -f $D/app/integrity.py ] && { $D/venv/bin/python -I $D/app/integrity.py build $D || echo "WARNING: the program file integrity baseline was not written; the security check shows no baseline"; }      # runtime-setup.sh 가 static/vendor 에 쓴 뒤에 만든다. 프로그램 파일 기준 목록(root 소유, 서비스는 읽기만)
systemctl daemon-reload      # drop-in · unit 이 바뀌었을 수 있다(runtime-setup.sh 도 바뀌면 다시 읽는다. 한 번 더 읽어도 해가 없다)
step start "Start Lynceus"
[ "$VENV_NEW" = 1 ] && $D/venv/bin/python -m pip freeze --disable-pip-version-check > $D/installed.txt
systemctl restart nsx-troubleshooter
if ok; then date -Is > $B/complete; rm -rf $B.old; trap - ERR INT TERM HUP PIPE; echo "Completed: $NEW"; else fail "the new version did not start"; fi      # 끝난 뒤 출력이 닫혀도 되돌리지 않는다
