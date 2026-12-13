#!/bin/bash
# GPU 드라이버 팩 재료 받기(릴리스 빌드용). 인터넷이 되는 Ubuntu 24.04 빌드 VM 에서 root 로 실행한다. 설치는 하지 않는다(apt-get download 만).
# 빌드 VM 은 Lynceus OVA 와 같은 기반(같은 Ubuntu 24.04, 같은 커널, 같은 설치 패키지)이어야 한다: 의존성 묶음은 이 VM 에 이미 있는 패키지를
# 빼고 계산하므로, OVA 에 없는 패키지가 이 VM 에 있으면 팩에서 빠진다. OVA 를 배포한 VM(초기 상태)을 쓰는 것이 가장 정확하다.
#   sudo bash tools/fetch_nvidia_debs.sh [계열, 기본 580-server] [커널, 기본 uname -r] [출력 폴더, 기본 ./nvidia-debs]
#   예) sudo bash tools/fetch_nvidia_debs.sh 580-server 6.8.0-147-generic /root/nvidia-debs
# 받는 것(Ubuntu 저장소 noble-updates/restricted · main, Canonical 이 서명한 커널 모듈):
#   linux-modules-nvidia-<계열>-<커널>   미리 빌드된 커널 모듈(+ linux-objects-nvidia · linux-signatures-nvidia · nvidia-kernel-common · nvidia-firmware)
#   nvidia-utils-<계열>                  nvidia-smi
#   nvidia-compute-utils-<계열>          nvidia-persistenced(부팅 때 장치 노드 /dev/nvidia* 를 만든다)
#   libnvidia-gl-<계열>                  NVIDIA Vulkan ICD(llama.cpp Vulkan 빌드가 쓴다)
#   libvulkan1                           Vulkan loader
#   그리고 위가 필요로 하지만 이 VM 에 아직 없는 의존 패키지 전부(apt-get -s 로 계산).
# 넣지 않는 것: nvidia-driver-<계열> 메타 패키지(X 서버 · DKMS · 커널 소스를 끌어온다), DKMS, 32비트 라이브러리.
# 오픈 커널 모듈(Blackwell 세대 GPU 는 필수): FLAVOR=open 으로 linux-modules-nvidia-<계열>-open-<커널> 을 받는다
#   (그 커널용 오픈 모듈의 버전이 사용자 공간 패키지와 맞아야 한다. 맞지 않으면 apt 가 거부하고 이 스크립트가 멈춘다).
# 결과: <출력 폴더>/*.deb, SHA256SUMS, KERNEL, PACKAGES(이름=버전), LICENSE-NVIDIA.txt, BUILD-HOST.txt. 다음 단계(맥 · 릴리스 빌드 머신):
#   python3 tools/sign_update.py driver --src <출력 폴더>       → dist/lynceus-gpu-driver-<버전>-<커널>.lup (서명된 드라이버 팩)
set -euo pipefail
SER=${1:-580-server}; K=${2:-$(uname -r)}; OUT=${3:-./nvidia-debs}; FLAVOR=${FLAVOR:-}
[ "$(id -u)" = 0 ] || { echo "Run with sudo (apt-get download needs the _apt user to write the folder)"; exit 1; }
. /etc/os-release; [ "${VERSION_ID:-}" = 24.04 ] || { echo "This must run on Ubuntu 24.04 (found ${PRETTY_NAME:-?})"; exit 1; }
[ "$K" = "$(uname -r)" ] || echo "NOTE: kernel $K is not the running kernel $(uname -r); dependencies are computed against this VM anyway"
MOD=linux-modules-nvidia-$SER${FLAVOR:+-$FLAVOR}-$K
[ ! -e "$OUT" ] || { echo "$OUT already exists; use an empty folder"; exit 1; }
apt-get update -q
for p in "$MOD" nvidia-utils-$SER nvidia-compute-utils-$SER libnvidia-gl-$SER libvulkan1; do
  apt-cache policy "$p" | grep -q 'Candidate: [0-9]' || { echo "$p is not available in the configured archive (enable noble-updates restricted)"; exit 1; }; done
SIM=$(apt-get install -s -y --no-install-recommends "$MOD" nvidia-utils-$SER nvidia-compute-utils-$SER libnvidia-gl-$SER libvulkan1) || { echo "$SIM" | tail -8; exit 1; }
P=$(echo "$SIM" | sed -nE 's/^Inst ([^ ]+) \(([^ ]+) .*/\1=\2/p')
[ -n "$P" ] || { echo "Nothing to download: everything is installed on this VM already. Use a clean VM deployed from the OVA"; exit 1; }
install -d -m 755 "$OUT"; chown _apt "$OUT" 2>/dev/null || true
(cd "$OUT" && apt-get download $P)
cd "$OUT"
echo "$P" > PACKAGES
echo "$K" > KERNEL
sha256sum *.deb > SHA256SUMS
# NVIDIA Software License 1.1(d): 고치지 않은 바이너리를 OSI 오픈소스 커널용으로 배포할 때 받는 사람마다 이 계약서를 준다 → 팩과 반입 묶음에 원문을 넣는다
U=$(ls nvidia-utils-"$SER"_*.deb | head -1); T=$(mktemp -d)
V_=$(dpkg-deb -f "$U" Version); dpkg --compare-versions "${V_%%-*}" ge 580.196.11 || { echo "nvidia-utils $V_ is older than 580.196.11 (NVIDIA security bulletin 5950). Update the apt index (apt-get update) and run again"; exit 1; }
dpkg-deb -x "$U" "$T"; L=$(grep -rl "NVIDIA Software License\|LICENSE AGREEMENT FOR NVIDIA SOFTWARE" "$T"/usr/share/doc 2>/dev/null | head -1)
[ -n "$L" ] || { echo "NVIDIA license text not found in $U"; rm -rf "$T"; exit 1; }
cp "$L" LICENSE-NVIDIA.txt; rm -rf "$T"
{ echo "built on $(hostname) $(date -Is)"; echo "$PRETTY_NAME, kernel $(uname -r)"; echo "series $SER${FLAVOR:+ ($FLAVOR modules)}"; } > BUILD-HOST.txt
chown -R root:root .; chmod 644 *
echo "downloaded $(ls *.deb | wc -l) packages, $(du -sh . | cut -f1), into $OUT"
echo "next: copy $OUT to the release build machine and run: python3 tools/sign_update.py driver --src $OUT"
