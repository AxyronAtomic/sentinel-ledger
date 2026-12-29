#!/usr/bin/env bash
# Construye artefactos distribuibles del agente (Linux/macOS/Windows) y SHA256SUMS.
# No firma: la firma se hace con scripts/sign-agent-artifacts.sh o con los
# scripts de firma de plataforma (requieren certificados/claves externos).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist/agents}"
VERSION="${AGENT_VERSION:-$("$ROOT_DIR/scripts/sentinel-agent.sh" --version | awk '{print $2}')}"

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"
STAGE="$DIST_DIR/.stage/agent"
mkdir -p "$STAGE"

FILES=(
  scripts/sentinel-agent.sh
  scripts/sentinel-agent.ps1
  scripts/install-sentinel-agent.sh
  scripts/install-sentinel-agent-macos.sh
  scripts/install-sentinel-agent.ps1
  scripts/install-agent-tools.sh
  scripts/install-agent-tools.ps1
  scripts/sentinel-agent.service
  scripts/com.sentinel.agent.plist
  scripts/verify-agent-artifact.sh
  scripts/build-agent-artifacts.sh
  scripts/sign-agent-artifacts.sh
  scripts/sign-macos-agent.sh
  scripts/sign-windows.ps1
  scripts/test-agent-scripts.sh
  docs/AGENT_INSTALL.md
)
for file in "${FILES[@]}"; do
  if [ -f "$ROOT_DIR/$file" ]; then
    install -D -m 0644 "$ROOT_DIR/$file" "$STAGE/$file"
  fi
done
chmod 0755 \
  "$STAGE/scripts/sentinel-agent.sh" \
  "$STAGE/scripts/install-sentinel-agent.sh" \
  "$STAGE/scripts/install-sentinel-agent-macos.sh" \
  "$STAGE/scripts/install-agent-tools.sh" \
  "$STAGE/scripts/verify-agent-artifact.sh" \
  "$STAGE/scripts/build-agent-artifacts.sh" \
  "$STAGE/scripts/sign-agent-artifacts.sh" \
  "$STAGE/scripts/sign-macos-agent.sh" \
  "$STAGE/scripts/test-agent-scripts.sh" 2>/dev/null || true

TARBALL="$DIST_DIR/sentinel-agent-${VERSION}-unix.tar.gz"
ZIPFILE="$DIST_DIR/sentinel-agent-${VERSION}-windows.zip"
tar -czf "$TARBALL" -C "$DIST_DIR/.stage" agent
python3 - "$STAGE" "$ZIPFILE" <<'PY'
import os, sys, zipfile
root, dest = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dest, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
    for base, _, files in os.walk(root):
        for name in sorted(files):
            full = os.path.join(base, name)
            zf.write(full, os.path.relpath(full, root))
PY

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
(
  cd "$DIST_DIR"
  : > SHA256SUMS
  for artifact in "$(basename "$TARBALL")" "$(basename "$ZIPFILE")"; do
    printf '%s  %s\n' "$(sha256_file "$DIST_DIR/$artifact")" "$artifact" >> SHA256SUMS
  done
)
rm -rf "$DIST_DIR/.stage"
echo "Artefactos generados en $DIST_DIR (sin firmar; ver SHA256SUMS)"
cat "$DIST_DIR/SHA256SUMS"
