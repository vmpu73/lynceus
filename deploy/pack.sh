#!/bin/bash
# 업그레이드 묶음 생성: dist/nsx-troubleshooter-<버전>-upgrade.tgz
# deploy/ 를 통째로 넣으므로 준비해 둔 실행기도 함께 들어간다: deploy/llm(llm-stage.sh) · deploy/voice(voice-stage.sh) · deploy/libgomp(libgomp-stage.sh).
# GPU 판 실행기 deploy/llm-gpu(llm-gpu-stage.sh, llama.cpp Vulkan 빌드)는 선택이다: 있으면 넣고, 없으면 그 묶음으로 올린 어플라이언스는 CPU 만 쓴다.
# 세 실행기 중 하나라도 준비되지 않았으면 묶음을 만들지 않는다(1.x 에서 올리면 AI · 음성이 조용히 꺼진다). 일부러 빼려면 PACK_ALLOW_PARTIAL=1.
# 모델 파일(.gguf · Whisper .bin · 모델 팩)은 절대 넣지 않는다. 관리자가 화면에서 올린다. 들어가 있거나 200 MB 넘는 파일이 있으면 묶음을 만들지 않는다.
# 정적 파일 압축본(static/*.js · *.css · *.json 의 .gz, gzip -9)은 임시 사본에만 만든다(저장소 작업 트리는 그대로). 서버가 Accept-Encoding: gzip 이면 .gz 를 보낸다.
# 서명된 화면 업데이트 패키지(dist/lynceus-<버전>-update.lup)도 같은 내용으로 만든다: Administration › Software Update 에서 올린다(tgz 는 SSH 대체 경로).
#   서명 키는 저장소 밖(~/.lynceus-signing/ed25519.key, tools/sign_update.py). 이 스크립트를 돌리는 Python 에 cryptography 가 있어야 한다(LYNCEUS_PY).
#   Python 패키지가 바뀌는 판은 tools/fetch_wheels.sh 로 deploy/wheels/*.whl 을 먼저 준비한다(묶음 · 패키지에 함께 들어간다).
#   판 정보(종류 patch|upgrade, 적용 가능한 이전 판, 릴리스 노트 en/ko)는 deploy/release.json.
# licenses.json 은 설치할 때 runtime-setup.sh 가 다시 쓰므로 압축본을 만들지 않는다(낡은 .gz 가 나가지 않도록).
set -euo pipefail; cd "$(dirname "$0")/.."; V=$(cat VERSION); N=nsx-troubleshooter-$V
# 버전은 네 자리 Major.Minor.Maintenance.Patch(app/verscheme.py, RELEASING.md 0절). 결과 파일 이름: nsx-troubleshooter-<버전>-upgrade.tgz(최상위 폴더 nsx-troubleshooter-<버전>) · lynceus-<버전>-update.lup
python3 -I app/verscheme.py parse "$V" >/dev/null && python3 -I -c 'import sys; sys.exit(0 if sys.argv[1].count(".") == 3 else 1)' "$V" || { echo "VERSION $V must have four parts: Major.Minor.Maintenance.Patch (for example 1.0.0.0)"; exit 1; }
# 같은 번호 빌드(version = min_from = max_from, RELEASING.md 3-3): 같은 번호의 이전 빌드 위에 올리는 OVA 빌드 경로다. 저장소의 같은 번호 커밋과
# 비교하면 바뀐 Python 패키지가 없어 보여 빠진 wheel 을 놓치므로, 이전 빌드의 requirements(PACK_BASE_REQ)가 없으면 만들지 않는다
SAME=$(python3 -I -c 'import json,sys; r=json.load(open("deploy/release.json")); v=sys.argv[1]; print(1 if r.get("version")==v==r.get("min_from")==r.get("max_from") else 0)' "$V" 2>/dev/null || echo 0)
if [ "$SAME" = 1 ] && [ -z "${PACK_BASE_REQ:-}" ]; then
  echo "deploy/release.json has version = min_from = max_from = $V: this is the same-version build that goes over the previous build of $V (RELEASING.md 3-3)."
  echo "Set PACK_BASE_REQ to the requirements.txt of that previous build (for example: git show <commit of the previous build>:requirements.txt > /tmp/req-base.txt; PACK_BASE_REQ=/tmp/req-base.txt bash deploy/pack.sh). Not building."
  exit 1
fi
MISS=; for r in llm voice libgomp; do [ -d deploy/$r ] || MISS="$MISS deploy/$r"; done
if [ -n "$MISS" ] && [ "${PACK_ALLOW_PARTIAL:-0}" != 1 ]; then
  echo "Not staged:$MISS. Run deploy/llm-stage.sh, deploy/voice-stage.sh and deploy/libgomp-stage.sh first,"
  echo "or set PACK_ALLOW_PARTIAL=1 to build a package without them (1.x appliances upgraded with it get no AI assistant / voice input)."
  exit 1
fi
O=${PACK_OUT:-dist}      # 결과 폴더(시험 빌드는 PACK_OUT=<다른 폴더> 로 출고본을 덮지 않는다)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; mkdir -p "$T/$N" "$O"
cp -R app static deploy VERSION requirements.txt README.md CHANGELOG.md "$T/$N/"      # -R: 실행기 라이브러리의 심볼릭 링크를 링크 그대로 복사
find "$T/$N" \( -name __pycache__ -o -name .DS_Store -o -name kbmap.json -o -name chart-demo.html -o -path "$T/$N/deploy/*.new" \) -prune -exec rm -rf {} +      # 예전 tar --exclude 목록
M=$(find "$T/$N" \( -type f -o -type l \) \( -iname '*.gguf' -o -iname 'ggml-*.bin' -o -iname 'current.bin' -o -iname 'current.gguf' -o -iname 'pack.json' -o -iname '*.safetensors' \) | sed "s#$T/##")
[ -z "$M" ] || { echo "Model files must not be packaged; remove them first:"; echo "$M"; exit 1; }
BIG=$(find "$T/$N" -type f -size +200M | sed "s#$T/##")
[ -z "$BIG" ] || { echo "Files larger than 200 MB must not be packaged (a model?); remove them first:"; echo "$BIG"; exit 1; }
for f in "$T/$N"/static/*.js "$T/$N"/static/*.css "$T/$N"/static/*.json "$T/$N"/static/vendor/xterm/*.js "$T/$N"/static/vendor/xterm/*.css; do
  case "$(basename "$f")" in licenses*.json) continue;; esac
  if [ -f "$f" ]; then gzip -9 -n -k -f "$f"; fi
done
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$O/$N-upgrade.tgz" -C "$T" $N
(cd "$O"; shasum -a 256 $N-upgrade.tgz > $N-upgrade.tgz.sha256)
[ -d deploy/llm-gpu ] && echo "included: deploy/llm-gpu ($(cat deploy/llm-gpu/VERSION 2>/dev/null || echo '?'), $(du -sk deploy/llm-gpu | cut -f1) KB)" || echo "not staged: deploy/llm-gpu (optional GPU runtime, deploy/llm-gpu-stage.sh; without it the AI assistant uses the CPU only)"
for r in llm voice libgomp; do [ -d deploy/$r ] && echo "included: deploy/$r ($(cat deploy/$r/VERSION 2>/dev/null || echo '?'), $(du -sk deploy/$r | cut -f1) KB)" || echo "NOT staged: deploy/$r (PACK_ALLOW_PARTIAL=1; that runtime is not installed or updated by this package)"; done
echo "gzip: $(ls "$T/$N"/static/*.gz "$T/$N"/static/vendor/xterm/*.gz 2>/dev/null | wc -l | tr -d ' ') static files compressed in the package"
ls -la "$O/$N-upgrade.tgz"
PY=${LYNCEUS_PY:-python3}
if ! "$PY" -c 'import cryptography' 2>/dev/null; then echo "The signed update package needs a Python with the cryptography package: set LYNCEUS_PY (for example LYNCEUS_PY=~/work/.venv/bin/python)"; exit 1; fi
REL=$("$PY" -c 'import json,sys; print(json.load(open("deploy/release.json")).get("version",""))' 2>/dev/null || true)
[ -z "$REL" ] || [ "$REL" = "$V" ] || { echo "deploy/release.json is for $REL, not $V. Update it (kind, min_from, release notes) first"; exit 1; }
# PACK_BASE_REQ: 기준판 requirements.txt 를 직접 준다(없으면 sign_update.py 가 git 의 min_from 판에서 찾는다). 1.0.0.0 빌드 패키지는 같은 번호의
# 이전 빌드(git 6356e44) 위에 올리므로 그 requirements 를 준다: 저장소의 1.0.0.0 커밋과 비교하면 빠진 wheel 을 놓친다(RELEASING.md 3-3)
"$PY" tools/sign_update.py build --src "$T/$N" --out "$O/lynceus-$V-update.lup" --release deploy/release.json ${PACK_BASE_REQ:+--base-req "$PACK_BASE_REQ"}
ls -la "$O/lynceus-$V-update.lup"
# 출고 검사(tests/qa/test_payload_scan.py): 만든 .lup(바깥 tar · 안의 payload)과 tgz 안의 Lynceus 파일에 시험 환경의 주소 · 도메인 · 장비 이름 ·
# 개인 계정 · 이메일 · 겹화살괄호(U+00AB · U+00BB)가 하나라도 있으면 두 파일을 <이름>.rejected 로 바꾸고(.sha256 은 지운다) 멈춘다. 그 파일은 출고하지 않는다
if ! "$PY" -I tests/qa/test_payload_scan.py "$O/lynceus-$V-update.lup" "$O/$N-upgrade.tgz"; then
  for f in "$O/lynceus-$V-update.lup" "$O/$N-upgrade.tgz"; do mv -f "$f" "$f.rejected"; rm -f "$f.sha256"; done
  echo "Payload scan found lab-specific text (see FAIL lines above). The package was renamed to *.rejected and must not be shipped; fix the source and run deploy/pack.sh again"
  exit 1
fi
rm -f "$O/lynceus-$V-update.lup.rejected" "$O/$N-upgrade.tgz.rejected"      # 앞선 실행이 남긴 거부본은 이번 결과와 헷갈리므로 지운다
echo "payload scan: clean (lynceus-$V-update.lup, $N-upgrade.tgz)"
