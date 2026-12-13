#!/bin/bash
# Go back to the version kept by the last update (/opt/nsx-troubleshooter/previous, made by deploy/upgrade.sh).
# Started by the update applier (Administration › Software Update › Roll back to previous version) or by hand over SSH:
#   sudo bash /usr/local/lib/lynceus-update/rollback.sh
# Order: check the kept version → stop Lynceus → database back to the kept schema (down steps of the installed, newer version;
#        when a step cannot be undone, the database backup taken right before the update is restored: changes made since are lost)
#        → app · static · VERSION · Python environment · runtimes/units/rules as they were → start → check. If going back fails
#        after files were changed, the version that was running is put back.
# After a successful rollback the kept version is used up (rolling back twice is not possible; apply a package instead).
set -Eeuo pipefail
umask 022      # 되돌린 파일은 서비스 사용자가 읽어야 한다(SSH 경로에서 관리자 셸의 umask 027 을 물려받지 않게)
D=/opt/nsx-troubleshooter; B=$D/previous; DATA=/var/lib/nsx-troubleshooter; SD=/etc/systemd/system; T=$D/rollback-current
step() { echo "@@STEP $1 $2"; }
[ "$(id -u)" = 0 ] || { echo "Run with sudo"; exit 1; }
step check "Check the kept version"
[ -f $B/complete ] && [ -f $B/VERSION ] && [ -d $B/app ] && [ -d $B/static ] || { echo "No complete previous version is kept in $B"; exit 1; }
OLD=$(cat $B/VERSION); CUR=$(cat $D/VERSION); OLDS=$(cat $B/schema 2>/dev/null || echo 1)
mig() { runuser -u nts -- env NT_DATA=$DATA NT_KEYFILE=/etc/nsx-troubleshooter/secret.key $D/venv/bin/python -I $D/app/migrate.py "$@"; }
CURS=$(mig status | sed -nE 's/.*"current": ([0-9]+).*/\1/p'); CURS=${CURS:-0}
echo "rolling back $CUR (schema $CURS) -> $OLD (schema $OLDS)"
ok() { for i in $(seq 1 30); do sleep 1; [ "$(curl -sk -m 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" = 200 ] && return 0; done; return 1; }
put() { rm -rf $D/app $D/static; cp -a "$1/app" "$1/static" $D/; cp "$1/VERSION" $D/VERSION; [ -f "$1/requirements.txt" ] && cp "$1/requirements.txt" $D/requirements.txt; chown -R root:root $D/app $D/static $D/VERSION; chmod -R go-w,a+rX $D/app $D/static $D/VERSION; }
mapfile -t RT < <(cat $B/runtime.list 2>/dev/null || true)

# keep what runs now, to put it back if the rollback fails half way
rm -rf $T; mkdir -p $T; cp -a $D/app $D/static $D/VERSION $T/; [ -f $D/requirements.txt ] && cp $D/requirements.txt $T/
HAVE=(); for p in "${RT[@]}"; do [ -e "$p" ] && HAVE+=("${p#/}"); done
[ ${#HAVE[@]} -eq 0 ] || tar -C / -cpf $T/runtime.tar "${HAVE[@]}"
VSW=0; DBR=0
undo() {
  trap '' INT TERM HUP; trap - ERR; set +e
  [ -n "${UNDOING:-}" ] && return; UNDOING=1      # SIGPIPE 가 되돌리는 중에 다시 와도 한 번만
  echo "Rollback failed ($1). Putting $CUR back"
  systemctl stop nsx-troubleshooter 2>/dev/null
  [ "$VSW" = 1 ] && [ -d $D/venv.cur ] && { rm -rf $D/venv; mv $D/venv.cur $D/venv; }
  for p in "${RT[@]}"; do rm -rf "$p"; done; [ -f $T/runtime.tar ] && tar -C / -xpf $T/runtime.tar
  put $T
  [ -f $D/app/integrity.py ] && $D/venv/bin/python -I $D/app/integrity.py build $D >/dev/null 2>&1
  [ "$DBR" = 1 ] && [ -f $T/app.db ] && { rm -f $DATA/app.db-wal $DATA/app.db-shm; install -o nts -g nts -m 600 $T/app.db $DATA/app.db; }
  systemctl daemon-reload; systemctl restart nsx-troubleshooter
  ok && echo "$CUR is running again" || echo "$CUR did not answer; check: journalctl -u nsx-troubleshooter"
  exit 1
}
trap 'undo "command failed at line $LINENO"' ERR
trap 'undo interrupted' INT TERM HUP
# QA UPG-03: 적용기가 출력을 더 읽지 않으면(SIGPIPE) 출력을 로그로 돌리고 돌던 판으로 되돌린다(중간 상태로 끝나지 않게)
trap 'exec >>/var/log/lynceus-upgrade.log 2>&1 </dev/null; echo "$(date -Is) output closed (SIGPIPE) during rollback $CUR -> $OLD"; undo "the update applier stopped reading the output (SIGPIPE)"' PIPE

step stop "Stop Lynceus"
systemctl stop nsx-troubleshooter
step database "Take the database back to the kept schema"; echo "database: schema $CURS -> $OLDS"
if [ "$CURS" -gt "$OLDS" ]; then
  (umask 077; $D/venv/bin/python -I -c 'import sqlite3,sys; s=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True); d=sqlite3.connect(sys.argv[2]); s.backup(d); d.close(); s.close()' $DATA/app.db $T/app.db)
  DBR=1
  if mig down "$OLDS"; then echo "database: steps above $OLDS undone (data kept)"
  elif [ -f $B/app.db ]; then
    echo "database: a step cannot be undone; restoring the backup taken before the update (changes made since then are lost)"
    rm -f $DATA/app.db-wal $DATA/app.db-shm; install -o nts -g nts -m 600 $B/app.db $DATA/app.db
  else undo "the database cannot be taken back to schema $OLDS and no backup was kept"; fi
else echo "database: schema $CURS, nothing to change"; fi
step files "Restore the kept version"
systemctl stop lynceus-llm.service lynceus-llm-gpu.service lynceus-voice.service 2>/dev/null || true
if [ -d $B/venv ]; then mv $D/venv $D/venv.cur; VSW=1; mv $B/venv $D/venv; echo "Python environment of $OLD restored"; fi
for p in "${RT[@]}"; do rm -rf "$p" "$p.new" "$p.old"; done
[ -f $B/runtime.tar ] && tar -C / -xpf $B/runtime.tar
[ -f $B/dropin-dir ] && [ "$(cat $B/dropin-dir)" = new ] && rmdir $SD/nsx-troubleshooter.service.d 2>/dev/null || true
[ -f $B/runtime.journal ] && tac $B/runtime.journal | while read -r k v; do case $k in dir) rmdir "$v" 2>/dev/null && echo "removed $v";; user) userdel "$v" 2>/dev/null && echo "removed user $v";; esac; done
put $B
# 암호 키: 키 분리 전 판(데이터 폴더의 secret.key 만 읽는다)으로 되돌릴 때 키를 데이터 폴더에 다시 둔다. 없으면 옛 판이 새 키를 만들어 저장된 장비 암호를 풀지 못한다
KF=/etc/nsx-troubleshooter/secret.key; if [ -f $KF ] && [ ! -f $DATA/secret.key ] && ! grep -q NT_KEYFILE $B/app/store.py 2>/dev/null; then install -o nts -g nts -m 600 $KF $DATA/secret.key; echo "device password key copied back to $DATA for $OLD"; fi
if [ -f $D/app/integrity.py ]; then $D/venv/bin/python -I $D/app/integrity.py build $D >/dev/null 2>&1 || rm -f $D/INTEGRITY.json; else rm -f $D/INTEGRITY.json; fi      # 되돌린 판의 프로그램 파일 기준 목록
step start "Start Lynceus"
systemctl daemon-reload; systemctl restart nsx-troubleshooter
ok || undo "$OLD did not start"
trap - ERR INT TERM HUP PIPE
[ -f $B/installed.txt ] && cp $B/installed.txt $D/installed.txt
rm -rf $D/venv.cur $T $B
echo "Rollback completed: $OLD"
