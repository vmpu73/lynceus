#!/bin/bash
# 음성 입력 실행기 준비: whisper.cpp 공식 릴리스의 Linux x64 CPU 빌드(whisper-bin-ubuntu-x64.tar.gz)에서
# whisper-server · 필요한 공유 라이브러리 · LICENSE만 deploy/voice/ 에 꺼낸다. deploy/runtime-setup.sh 가 이 폴더를 /opt/lynceus-voice 로 넣는다
# (deploy/lynceus-voice.service 는 /opt/lynceus-voice/whisper-server 만 실행한다. 라이브러리는 실행 파일의 RUNPATH=$ORIGIN 으로 같은 폴더에서 찾는다).
#   bash deploy/voice-stage.sh <whisper-bin-ubuntu-x64.tar.gz> <릴리스 이름, 예: b5907> <SHA-256>
# SHA-256은 GitHub 릴리스 자산의 digest(sha256:…) 값이다. 다르면 아무것도 꺼내지 않는다. 모델은 넣지 않는다(관리자가 음성 팩을 올린다).
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 3 ] || { echo "Usage: bash deploy/voice-stage.sh <whisper-bin-ubuntu-x64.tar.gz> <release, e.g. b5907> <SHA-256>"; exit 2; }
TGZ=$1; REL=$2; SHA=$3
GOT=$( (sha256sum "$TGZ" 2>/dev/null || shasum -a 256 "$TGZ") | cut -d' ' -f1)
[ "$GOT" = "$SHA" ] || { echo "SHA-256 mismatch: expected $SHA, got $GOT"; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
tar xzf "$TGZ" -C "$T"
W=$(find "$T" -name whisper-server -type f | head -1)
[ -n "$W" ] && [ -x "$W" ] || { echo "whisper-server not found in $TGZ"; exit 1; }
S=$(dirname "$W")
[ -f "$S/LICENSE" ] && grep -q 'Permission is hereby granted, free of charge' "$S/LICENSE" || { echo "LICENSE in the package is missing or not the MIT licence; check it"; exit 1; }
# whisper-server가 불러오는 것: libwhisper · libggml · libggml-base. CPU 종류별 백엔드 libggml-cpu-*.so 는 실행할 때 고른다. 모두 없으면 실행기가 돌지 않는다
for p in 'libwhisper.so*' 'libggml.so*' 'libggml-base.so*' 'libggml-cpu-*.so'; do
  compgen -G "$S/$p" >/dev/null || { echo "$p not found in $TGZ"; exit 1; }; done
# 전에 꺼낸 다른 릴리스의 파일이 섞이지 않도록 빈 폴더에만 꺼낸다. 이미 있으면 치운 뒤 다시 실행한다
[ ! -e deploy/voice ] || { echo "deploy/voice already exists; move it away first so files of two releases do not mix"; exit 1; }
N=deploy/voice; install -d "$N"
cp -a "$S/whisper-server" "$S/LICENSE" "$N/"
cp -a "$S"/libwhisper.so* "$S"/libggml.so* "$S"/libggml-base.so* "$S"/libggml-cpu-*.so "$N/"
echo "whisper.cpp $REL" > "$N/VERSION"
echo "staged: $(ls deploy/voice | wc -l | tr -d ' ') files in deploy/voice ($REL, $(du -sk deploy/voice | cut -f1) KB)"
