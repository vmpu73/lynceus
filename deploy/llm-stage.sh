#!/bin/bash
# 내장 AI 실행기 준비: llama.cpp 공식 릴리스의 Linux x64 CPU 빌드(llama-<릴리스>-bin-ubuntu-x64.tar.gz)에서
# llama-server · 실행에 필요한 공유 라이브러리 · LICENSE만 deploy/llm/ 에 꺼낸다. deploy/runtime-setup.sh 가 이 폴더를 /opt/lynceus-llm 으로 넣는다
# (deploy/lynceus-llm.service 는 /opt/lynceus-llm/llama-server 만 실행한다. 라이브러리는 실행 파일의 RUNPATH=$ORIGIN 으로 같은 폴더에서 찾는다).
#   bash deploy/llm-stage.sh <llama-bXXXX-bin-ubuntu-x64.tar.gz> <릴리스 이름, 예: b12977> <SHA-256>
# SHA-256은 GitHub 릴리스 자산의 digest(sha256:…) 값이다. 다르면 아무것도 꺼내지 않는다. 모델은 넣지 않는다(관리자가 모델 팩을 올린다).
# 넣지 않는 것: 다른 도구(llama-cli · llama-bench …)와 그 *-impl 라이브러리, libggml-rpc.so(네트워크 백엔드 — 실행기는 127.0.0.1 전용이다).
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 3 ] || { echo "Usage: bash deploy/llm-stage.sh <llama-bXXXX-bin-ubuntu-x64.tar.gz> <release, e.g. b12977> <SHA-256>"; exit 2; }
TGZ=$1; REL=$2; SHA=$3
GOT=$( (sha256sum "$TGZ" 2>/dev/null || shasum -a 256 "$TGZ") | cut -d' ' -f1)
[ "$GOT" = "$SHA" ] || { echo "SHA-256 mismatch: expected $SHA, got $GOT"; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
tar xzf "$TGZ" -C "$T"
S=$(dirname "$(find "$T" -name llama-server -type f | head -1)")
[ -x "$S/llama-server" ] || { echo "llama-server not found in $TGZ"; exit 1; }
[ -f "$S/LICENSE" ] && grep -q 'Permission is hereby granted, free of charge' "$S/LICENSE" || { echo "LICENSE in the package is missing or not the MIT licence; check it"; exit 1; }
# llama-server가 불러오는 것(ldd로 확인): libllama-server-impl · libllama-common · libmtmd · libllama · libggml · libggml-base.
# CPU 종류별 백엔드 libggml-cpu-*.so 는 실행할 때 고른다. 모두 없으면 실행기가 돌지 않는다
for p in libllama-server-impl.so 'libllama-common.so*' 'libmtmd.so*' 'libllama.so*' 'libggml.so*' 'libggml-base.so*' 'libggml-cpu-*.so'; do
  compgen -G "$S/$p" >/dev/null || { echo "$p not found in $TGZ"; exit 1; }; done
# 전에 꺼낸 다른 릴리스의 파일이 섞이지 않도록 빈 폴더에만 꺼낸다. 이미 있으면 치운 뒤 다시 실행한다
[ ! -e deploy/llm ] || { echo "deploy/llm already exists; move it away first so files of two releases do not mix"; exit 1; }
N=deploy/llm; install -d "$N"
cp -a "$S/llama-server" "$S/LICENSE" "$N/"
cp -a "$S"/libllama-server-impl.so "$S"/libllama-common.so* "$S"/libmtmd.so* "$S"/libllama.so* "$S"/libggml.so* "$S"/libggml-base.so* "$S"/libggml-cpu-*.so "$N/"
echo "llama.cpp $REL" > "$N/VERSION"
echo "staged: $(ls deploy/llm | wc -l | tr -d ' ') files in deploy/llm ($REL, $(du -sk deploy/llm | cut -f1) KB)"
