#!/bin/bash
# Offline Python wheels for an update package (release build machine, needs internet; the appliance never downloads anything).
# Downloads wheels for the appliance target (CPython 3.12, Linux x86_64, manylinux) into deploy/wheels/, which deploy/pack.sh
# puts into the upgrade tgz and the signed .lup. deploy/upgrade.sh installs them with pip --no-index into a copy of the venv.
#
#   tools/fetch_wheels.sh --base <requirements.txt of the installed release> [--dry-run]
#       wheels for the packages that changed or were added compared with --base (with their dependencies)
#   tools/fetch_wheels.sh --all [--dry-run]
#       wheels for every requirement (with dependencies)
#   --dry-run  only list what would be downloaded (pip download --dry-run is not available, so this prints the requirement
#              lines and, when pip's cache already holds a matching wheel, its file name)
# Example for 1.0.0.1 when 1.0.0.0 shipped requirements.txt from git tag v1.0.0.0:
#   git show v1.0.0.0:requirements.txt > /tmp/req-1.0.0.0.txt; tools/fetch_wheels.sh --base /tmp/req-1.0.0.0.txt
set -euo pipefail; cd "$(dirname "$0")/.."
BASE=; ALL=0; DRY=0; OUT=deploy/wheels; PY=${LYNCEUS_PY:-python3}
while [ $# -gt 0 ]; do case $1 in --base) BASE=$2; shift;; --all) ALL=1;; --dry-run) DRY=1;; --out) OUT=$2; shift;; *) echo "unknown option $1"; exit 2;; esac; shift; done
[ "$ALL" = 1 ] || [ -n "$BASE" ] || { sed -n '2,14p' "$0"; exit 2; }
T=$(mktemp); trap 'rm -f "$T"' EXIT
if [ "$ALL" = 1 ]; then grep -vE '^\s*(#|$)' requirements.txt > "$T"
else "$PY" - "$BASE" requirements.txt > "$T" <<'EOF'
import re, sys
def m(p):
    o = {}
    for l in open(p):
        l = l.split('#')[0].strip()
        if l: o[re.sub(r'[-_.]+', '-', re.split(r'[=<>!~ ]', l)[0]).lower()] = l
    return o
b, n = m(sys.argv[1]), m(sys.argv[2])
for k, l in sorted(n.items()):
    if b.get(k) != l: print(l)
EOF
fi
if [ ! -s "$T" ]; then echo "No Python package changed: no wheels needed (the package keeps the installed environment)"; exit 0; fi
echo "Requirements to fetch for cp312 / manylinux x86_64:"; sed 's/^/  /' "$T"
if [ "$DRY" = 1 ]; then
  C=$("$PY" -m pip cache dir 2>/dev/null || true)
  [ -n "$C" ] && while read -r l; do n=$(echo "$l" | sed -E 's/[=<>!~ ].*//; s/[-_.]+/_/g'); f=$(find "$C" -iname "${n}-*.whl" 2>/dev/null | head -3 | xargs -n1 basename 2>/dev/null | tr '\n' ' '); echo "  cache: ${f:-none} ($l)"; done < "$T"
  echo "(dry run: nothing downloaded)"; exit 0
fi
mkdir -p "$OUT"
"$PY" -m pip download --dest "$OUT" --only-binary=:all: --implementation cp --python-version 3.12 --abi cp312 --abi abi3 --abi none \
  --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux_2_28_x86_64 --platform any -r "$T"
# 고정한 sha256(deploy/wheels.sha256)과 대조: 목록에 있는 휠이 다르면 멈춘다
if [ -f deploy/wheels.sha256 ]; then
  while read -r h f; do case $h in ''|\#*) continue;; esac
    [ -f "$OUT/$f" ] || continue
    g=$(shasum -a 256 "$OUT/$f" 2>/dev/null | cut -d' ' -f1 || sha256sum "$OUT/$f" | cut -d' ' -f1)
    [ "$g" = "$h" ] || { echo "SHA-256 mismatch: $f (expected $h, got $g)"; exit 3; }
    echo "  sha256 ok: $f"
  done < deploy/wheels.sha256
fi
echo "Wheels in $OUT:"; ls -1 "$OUT"
echo "Next: deploy/pack.sh (the wheels go into the tgz and the signed .lup)"
