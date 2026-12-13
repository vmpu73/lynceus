#!/bin/bash
# OpenMP 실행 라이브러리 준비(오프라인 업그레이드용): Ubuntu 24.04 의 libgomp1 패키지(.deb)에서 libgomp.so.1 과 저작권 파일만 deploy/libgomp/ 에 꺼낸다.
# llama-server · whisper-server 의 CPU 백엔드(libggml-cpu-*.so)는 libgomp.so.1 을 필요로 한다. 새 OVA는 install.sh 가 apt 로 libgomp1 을 넣지만
# 1.x 에서 올리는 어플라이언스에는 없고 인터넷도 없다. deploy/runtime-setup.sh 는 시스템에 libgomp.so.1 이 없을 때만 이 사본을
# 실행기 폴더(/opt/lynceus-llm · /opt/lynceus-voice)에 넣는다(두 실행기의 RUNPATH=$ORIGIN 이 같은 폴더에서 찾는다). 시스템에 있으면 시스템 것을 쓴다.
#   bash deploy/libgomp-stage.sh <libgomp1_<버전>_amd64.deb> <SHA-256> <gcc-14-base 의 /usr/share/doc/gcc-14-base/copyright>
# SHA-256 은 Ubuntu 저장소 Packages 목록(서명된 InRelease 로 확인되는 목록)의 그 .deb 값이다. 다르면 아무것도 꺼내지 않는다.
# libgomp1 의 /usr/share/doc/libgomp1 은 gcc-14-base 문서 폴더를 가리키므로 저작권 파일은 같은 버전의 gcc-14-base 에서 가져온다.
# 라이선스: GPL-3.0-or-later WITH GCC-exception-3.1. 바이너리를 함께 배포하므로 대응 소스 위치(Ubuntu gcc-14 소스 패키지)를 SOURCE 에 적는다.
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 3 ] || { echo "Usage: bash deploy/libgomp-stage.sh <libgomp1_VERSION_amd64.deb> <SHA-256> <gcc-14-base copyright file>"; exit 2; }
DEB=$1; SHA=$2; CR=$3
GOT=$( (sha256sum "$DEB" 2>/dev/null || shasum -a 256 "$DEB") | cut -d' ' -f1)
[ "$GOT" = "$SHA" ] || { echo "SHA-256 mismatch: expected $SHA, got $GOT"; exit 1; }
VER=$(basename "$DEB" | sed -nE 's/^libgomp1_([^_]+)_amd64\.deb$/\1/p'); [ -n "$VER" ] || { echo "file name is not libgomp1_<version>_amd64.deb"; exit 1; }
grep -q 'GCC RUNTIME LIBRARY EXCEPTION' "$CR" && grep -q 'Version 3.1' "$CR" || { echo "$CR is not the GCC copyright file with the Runtime Library Exception 3.1; check it"; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
if command -v dpkg-deb >/dev/null; then dpkg-deb -x "$DEB" "$T/x"; else mkdir "$T/x"; (cd "$T" && tar -xf "$DEB" && tar -xf data.tar.* -C x); fi      # macOS: bsdtar 가 ar · zstd 를 읽는다
L=$T/x/usr/lib/x86_64-linux-gnu/libgomp.so.1.0.0
[ -f "$L" ] && head -c 4 "$L" | grep -q 'ELF' || { echo "libgomp.so.1.0.0 not found in $DEB"; exit 1; }
[ ! -e deploy/libgomp ] || { echo "deploy/libgomp already exists; move it away first"; exit 1; }
install -d deploy/libgomp
install -m 644 "$L" deploy/libgomp/libgomp.so.1      # SONAME 이름으로 둔다(실행기가 찾는 이름)
install -m 644 "$CR" deploy/libgomp/copyright
echo "libgomp1 $VER (Ubuntu 24.04)" > deploy/libgomp/VERSION
cat > deploy/libgomp/SOURCE <<EOT
libgomp.so.1 in this folder is the unmodified file /usr/lib/x86_64-linux-gnu/libgomp.so.1.0.0 from the Ubuntu 24.04 (noble)
binary package libgomp1 version $VER (amd64), SHA-256 of the .deb: $SHA.
Licence: GNU General Public License version 3 or later with the GCC Runtime Library Exception version 3.1
(full notice: the file "copyright" next to this file; GPL-3 text on the appliance: /usr/share/common-licenses/GPL-3).
Corresponding source: Ubuntu source package gcc-14 version $VER,
  https://launchpad.net/ubuntu/+source/gcc-14/$VER
  (apt-get source gcc-14=$VER on an Ubuntu 24.04 system with deb-src enabled).
It is installed into /opt/lynceus-llm and /opt/lynceus-voice only when the appliance has no libgomp.so.1 of its own.
EOT
echo "staged: deploy/libgomp (libgomp1 $VER)"
