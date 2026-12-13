#!/bin/bash
# OS hardening packages for offline updates: puts the Ubuntu 24.04 .deb files of auditd and libpam-pwquality (with the dependencies a
# minimal Ubuntu 24.04 server lacks, and the cracklib dictionary) into deploy/os-debs/ with SHA256SUMS. deploy/os-hardening.sh installs
# them with apt (no download) on appliances that do not have the packages yet (appliances from an OVA built before the OS hardening).
# A new OVA built with deploy/install.sh gets them from apt directly.
# Run on an Ubuntu 24.04 (noble, amd64) machine with access to the Ubuntu archive that does NOT have the packages installed
# (for example a fresh ubuntu:24.04 container or VM), from the repository root:
#   bash deploy/os-debs-stage.sh
# apt verifies the archive signatures (InRelease) and the .deb checksums while downloading. The package (.lup) signs every file again.
# deploy/os-debs/ is build input like deploy/llm or deploy/libgomp: do not commit it (it is not in .gitignore yet: add "deploy/os-debs/").
set -euo pipefail
cd "$(dirname "$0")/.."
PKGS=(auditd libpam-pwquality cracklib-runtime)
. /etc/os-release; [ "${VERSION_ID:-}" = 24.04 ] && [ "$(dpkg --print-architecture)" = amd64 ] || { echo "Run on Ubuntu 24.04 amd64 (the appliance OS)"; exit 1; }
for p in "${PKGS[@]}"; do if dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q ' installed$'; then echo "$p is installed on this machine: the dependency list would be incomplete. Use a machine without it"; exit 1; fi; done
[ ! -e deploy/os-debs ] || { echo "deploy/os-debs already exists; move it away first"; exit 1; }
apt-get update -q >/dev/null
# what this machine (a minimal 24.04) would install = what an appliance without the packages needs
LIST=$(apt-get install -s --no-install-recommends "${PKGS[@]}" | awk '/^Inst /{print $2}')
[ -n "$LIST" ] || { echo "apt did not list any package to install"; exit 1; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
(cd "$T" && apt-get download $LIST)
install -d deploy/os-debs; cp "$T"/*.deb deploy/os-debs/
(cd deploy/os-debs && sha256sum *.deb > SHA256SUMS)
{ echo "Ubuntu 24.04 packages for deploy/os-hardening.sh, staged $(date -u +%Y-%m-%d)"; for f in deploy/os-debs/*.deb; do dpkg-deb -f "$f" Package Version | paste -sd' '; done; } > deploy/os-debs/VERSION
cat deploy/os-debs/VERSION
echo "staged: deploy/os-debs ($(ls deploy/os-debs/*.deb | wc -l) packages)"
