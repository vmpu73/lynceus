#!/bin/bash
# 빌드용 Ubuntu 24.04 안에서 root로 실행(인터넷 필요). 만들어진 OVA는 인터넷 없이 동작한다.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive
umask 022      # 설치 파일은 서비스 사용자(nts · 실행기 사용자)가 읽어야 한다. 관리자 셸의 umask 027(deploy/os-hardening.sh)을 물려받지 않게
apt-get update -q; apt-get -y -q full-upgrade; apt-get -y -q purge needrestart udisks2 apport 2>/dev/null || true; apt-get install -y -q python3-venv tcpdump tshark open-vm-tools ufw polkitd libgomp1 cloud-guest-utils auditd libpam-pwquality cracklib-runtime      # cloud-guest-utils: growpart(nts-firstboot 가 부팅 때 디스크를 늘린다). auditd · libpam-pwquality · cracklib-runtime: OS 보안 설정(deploy/os-hardening.sh, docs/SECURITY-HARDENING-OS.md)
id nts >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /var/lib/nsx-troubleshooter nts
id ntsadmin >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo ntsadmin
install -d -o nts -g nts -m 700 /etc/nsx-troubleshooter      # 암호 키 폴더(데이터 폴더 밖, nsx-troubleshooter.service 의 NT_KEYFILE)
passwd -l ntsadmin
install -d /opt/nsx-troubleshooter; cp -r app static requirements.txt VERSION /opt/nsx-troubleshooter/; rm -rf /opt/nsx-troubleshooter/app/__pycache__
# 화면 파일 압축본(.gz): 묶음(pack.sh)과 같은 규칙. aiohttp가 브라우저에 압축본을 보낸다(첫 화면 1.7 MB → 약 0.7 MB)
for f in /opt/nsx-troubleshooter/static/*.js /opt/nsx-troubleshooter/static/*.css /opt/nsx-troubleshooter/static/*.json /opt/nsx-troubleshooter/static/vendor/xterm/*.js /opt/nsx-troubleshooter/static/vendor/xterm/*.css; do
  case "$(basename "$f")" in licenses*.json) continue;; esac; if [ -f "$f" ]; then gzip -9 -n -k -f "$f"; fi; done
python3 -m venv /opt/nsx-troubleshooter/venv; /opt/nsx-troubleshooter/venv/bin/pip install -q -r requirements.txt
/opt/nsx-troubleshooter/venv/bin/pip freeze > /opt/nsx-troubleshooter/installed.txt
chown -R root:root /opt/nsx-troubleshooter; chmod -R go-w,a+rX /opt/nsx-troubleshooter; install -d -o nts -g nts -m 700 /var/lib/nsx-troubleshooter
install -m 755 deploy/nts-firstboot deploy/lynceus-recover /usr/local/sbin/; install -m 644 deploy/nsx-troubleshooter.service deploy/nts-firstboot.service /etc/systemd/system/
install -D -m 644 deploy/60-lynceus-hardening.conf /etc/systemd/system/nsx-troubleshooter.service.d/60-lynceus-hardening.conf      # 추가 커널 보호(새 OVA, 업그레이드는 deploy/upgrade.sh 가 넣는다. 파일 안 설명 참고)
# 내장 AI 실행기(llama.cpp llama-server, MIT) · 음성 입력 실행기(whisper.cpp whisper-server, MIT): 전용 사용자 · 모델 폴더 · drop-in · unit · polkit 규칙 · 라이선스 사본.
# deploy/llm-stage.sh · deploy/voice-stage.sh 가 deploy/llm · deploy/voice 에 둔 것을 넣는다(없으면 건너뛴다). 모델은 넣지 않는다(관리자가 화면에서 팩을 올린다).
# 업그레이드(deploy/upgrade.sh)와 같은 스크립트다. Lynceus 서비스는 아래에서 enable 만 하므로 여기서 다시 시작하지 않는다
RS_NO_RESTART=1 bash deploy/runtime-setup.sh
/opt/nsx-troubleshooter/venv/bin/python -I /opt/nsx-troubleshooter/app/integrity.py build /opt/nsx-troubleshooter      # 프로그램 파일 기준 목록(SHA-256). root 소유라 서비스 계정은 바꾸지 못한다. runtime-setup.sh 가 static/vendor 에 쓴 뒤에 만든다
ufw default deny incoming; ufw allow 443/tcp; ufw allow 22/tcp; ufw --force enable
systemctl disable apt-daily.timer apt-daily-upgrade.timer unattended-upgrades 2>/dev/null || true
systemctl enable nts-firstboot nsx-troubleshooter
