#!/bin/bash
# 내장 AI 실행기의 GPU 판 준비: llama.cpp 공식 릴리스의 Linux x64 Vulkan 빌드(llama-<릴리스>-bin-ubuntu-vulkan-x64.tar.gz)에서
# llama-server · 실행에 필요한 공유 라이브러리(Vulkan 백엔드 libggml-vulkan.so 와 CPU 백엔드 포함) · LICENSE만 deploy/llm-gpu/ 에 꺼낸다.
# deploy/runtime-setup.sh 가 이 폴더를 /opt/lynceus-llm-gpu 로 넣는다(CPU 판 /opt/lynceus-llm 과 나란히 둔다. CPU 판은 그대로 쓴다).
#   bash deploy/llm-gpu-stage.sh <llama-bXXXX-bin-ubuntu-vulkan-x64.tar.gz> <릴리스 이름, 예: b12977> <SHA-256>
# SHA-256 은 GitHub 릴리스 자산의 digest(sha256:…) 값이다. 다르면 아무것도 꺼내지 않는다.
# libggml-vulkan.so 는 libvulkan.so.1(Ubuntu libvulkan1)을 필요로 한다. 이것은 OVA 에 없고 GPU 드라이버 팩이 함께 넣는다.
# 넣지 않는 것: 다른 도구(llama-cli · llama-bench …)와 그 *-impl 라이브러리, libggml-rpc.so · ggml-rpc-server(네트워크 백엔드 — 실행기는 127.0.0.1 전용이다).
set -euo pipefail
cd "$(dirname "$0")/.."
[ $# -eq 3 ] || { echo "Usage: bash deploy/llm-gpu-stage.sh <llama-bXXXX-bin-ubuntu-vulkan-x64.tar.gz> <release, e.g. b12977> <SHA-256>"; exit 2; }
TGZ=$1; REL=$2; SHA=$3
case "$(basename "$TGZ")" in llama-*-bin-ubuntu-vulkan-x64.tar.gz) ;; *) echo "$(basename "$TGZ") is not the Linux x64 Vulkan build (llama-<release>-bin-ubuntu-vulkan-x64.tar.gz)"; exit 1;; esac
GOT=$( (sha256sum "$TGZ" 2>/dev/null || shasum -a 256 "$TGZ") | cut -d' ' -f1)
[ "$GOT" = "$SHA" ] || { echo "SHA-256 mismatch: expected $SHA, got $GOT"; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
tar xzf "$TGZ" -C "$T"
S=$(dirname "$(find "$T" -name llama-server -type f | head -1)")
[ -x "$S/llama-server" ] || { echo "llama-server not found in $TGZ"; exit 1; }
[ -f "$S/LICENSE" ] && grep -q 'Permission is hereby granted, free of charge' "$S/LICENSE" || { echo "LICENSE in the package is missing or not the MIT licence; check it"; exit 1; }
# llama-server 가 불러오는 것은 CPU 판과 같고, 여기에 Vulkan 백엔드(libggml-vulkan.so, 실행할 때 dlopen)가 더해진다
for p in libllama-server-impl.so 'libllama-common.so*' 'libmtmd.so*' 'libllama.so*' 'libggml.so*' 'libggml-base.so*' 'libggml-cpu-*.so' libggml-vulkan.so; do
  compgen -G "$S/$p" >/dev/null || { echo "$p not found in $TGZ (is this the Vulkan build?)"; exit 1; }; done
[ ! -e deploy/llm-gpu ] || { echo "deploy/llm-gpu already exists; move it away first so files of two releases do not mix"; exit 1; }
N=deploy/llm-gpu; install -d "$N"
cp -a "$S/llama-server" "$S/LICENSE" "$N/"
cp -a "$S"/libllama-server-impl.so "$S"/libllama-common.so* "$S"/libmtmd.so* "$S"/libllama.so* "$S"/libggml.so* "$S"/libggml-base.so* "$S"/libggml-cpu-*.so "$S"/libggml-vulkan.so "$N/"
echo "llama.cpp $REL (Vulkan)" > "$N/VERSION"
echo "staged: $(ls deploy/llm-gpu | wc -l | tr -d ' ') files in deploy/llm-gpu ($REL Vulkan, $(du -sk deploy/llm-gpu | cut -f1) KB)"
