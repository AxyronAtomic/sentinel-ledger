#!/usr/bin/env bash
# Pruebas locales de scripts del agente: sintaxis, Python embebido, version/help,
# verificación de checksum/firma, build de artefactos y rechazo honesto de firma.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "== bash -n =="
for file in scripts/*.sh; do
  bash -n "$file"
done

echo "== shellcheck (errores) =="
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S error scripts/*.sh
fi

echo "== Python embebido en sentinel-agent.sh =="
python3 - "$ROOT_DIR/scripts/sentinel-agent.sh" <<'PY'
import re, sys
from pathlib import Path
source = Path(sys.argv[1]).read_text()
blocks = re.findall(r"python3 - <<'PY'\n(.*?)\nPY", source, re.S)
assert len(blocks) >= 2, f"se esperaban bloques Python embebidos, encontrados {len(blocks)}"
for index, block in enumerate(blocks):
    compile(block, f"sentinel-agent.sh:block{index}", "exec")
print(f"PYTHON_BLOCKS_OK {len(blocks)}")
PY

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "== version y ayuda =="
"$ROOT_DIR/scripts/sentinel-agent.sh" --version | grep -Eq '^sentinel-agent [0-9]+\.[0-9]+\.[0-9]+$'
"$ROOT_DIR/scripts/sentinel-agent.sh" --help >/dev/null
"$ROOT_DIR/scripts/install-sentinel-agent.sh" --help >/dev/null
"$ROOT_DIR/scripts/install-sentinel-agent-macos.sh" --help >/dev/null
"$ROOT_DIR/scripts/install-agent-tools.sh" --help >/dev/null
"$ROOT_DIR/scripts/install-agent-tools.sh" --dry-run --profile standard > "$TMP_DIR/tools-dry-run.txt" 2>&1
grep -q 'DRY-RUN' "$TMP_DIR/tools-dry-run.txt"
grep -q 'DRY-RUN completado' "$TMP_DIR/tools-dry-run.txt"

echo "== verify-agent-artifact.sh checksum =="
printf 'sentinel-agent-test-artifact\n' > "$TMP_DIR/artifact.bin"
if command -v sha256sum >/dev/null 2>&1; then
  GOOD_SHA="$(sha256sum "$TMP_DIR/artifact.bin" | awk '{print $1}')"
else
  GOOD_SHA="$(shasum -a 256 "$TMP_DIR/artifact.bin" | awk '{print $1}')"
fi
"$ROOT_DIR/scripts/verify-agent-artifact.sh" "$TMP_DIR/artifact.bin" --sha256 "$GOOD_SHA" >/dev/null
if "$ROOT_DIR/scripts/verify-agent-artifact.sh" "$TMP_DIR/artifact.bin" --sha256 "0000000000000000000000000000000000000000000000000000000000000000" >/dev/null 2>&1; then
  echo "ERROR: checksum incorrecto aceptado" >&2
  exit 1
fi
if "$ROOT_DIR/scripts/verify-agent-artifact.sh" "$TMP_DIR/artifact.bin" --require-signature >/dev/null 2>&1; then
  echo "ERROR: --require-signature aceptado sin firma" >&2
  exit 1
fi

if command -v gpg >/dev/null 2>&1; then
  echo "== verify-agent-artifact.sh firma GPG =="
  export GNUPGHOME="$TMP_DIR/gnupg"
  mkdir -m 0700 "$GNUPGHOME"
  if timeout 30 gpg --batch --pinentry-mode loopback --passphrase '' \
      --quick-generate-key 'Sentinel Test <agent-test@example.invalid>' ed25519 sign 0 >/dev/null 2>&1; then
    gpg --batch --yes --armor --detach-sign -o "$TMP_DIR/artifact.bin.asc" "$TMP_DIR/artifact.bin"
    gpg --batch --armor --export 'agent-test@example.invalid' > "$TMP_DIR/pubkey.asc"
    "$ROOT_DIR/scripts/verify-agent-artifact.sh" "$TMP_DIR/artifact.bin" \
      --sha256 "$GOOD_SHA" --signature "$TMP_DIR/artifact.bin.asc" --key "$TMP_DIR/pubkey.asc" --require-signature >/dev/null
    printf 'tampered\n' >> "$TMP_DIR/artifact.bin"
    if "$ROOT_DIR/scripts/verify-agent-artifact.sh" "$TMP_DIR/artifact.bin" \
        --sha256 "$GOOD_SHA" --signature "$TMP_DIR/artifact.bin.asc" --key "$TMP_DIR/pubkey.asc" >/dev/null 2>&1; then
      echo "ERROR: artefacto manipulado aceptado" >&2
      exit 1
    fi
  else
    echo "gpg no pudo generar clave efímera; se omite prueba de firma GPG"
  fi
  unset GNUPGHOME
fi

echo "== build-agent-artifacts.sh y verificación de manifiesto =="
(
  cd "$ROOT_DIR"
  DIST_DIR="$TMP_DIR/dist" ./scripts/build-agent-artifacts.sh >/dev/null
)
TARBALL="$(ls "$TMP_DIR"/dist/sentinel-agent-*-unix.tar.gz)"
ZIPFILE="$(ls "$TMP_DIR"/dist/sentinel-agent-*-windows.zip)"
"$ROOT_DIR/scripts/verify-agent-artifact.sh" "$TARBALL" >/dev/null
"$ROOT_DIR/scripts/verify-agent-artifact.sh" "$ZIPFILE" >/dev/null
tar -tzf "$TARBALL" > "$TMP_DIR/tar-contents.txt"
grep -q 'scripts/sentinel-agent.sh' "$TMP_DIR/tar-contents.txt"
grep -q 'scripts/sentinel-agent.ps1' "$TMP_DIR/tar-contents.txt"
grep -q 'scripts/install-sentinel-agent-macos.sh' "$TMP_DIR/tar-contents.txt"
grep -q 'scripts/install-agent-tools.sh' "$TMP_DIR/tar-contents.txt"
grep -q 'scripts/install-agent-tools.ps1' "$TMP_DIR/tar-contents.txt"
python3 - "$ZIPFILE" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    names = set(zf.namelist())
    assert 'scripts/sentinel-agent.ps1' in names, sorted(names)
    assert 'scripts/install-sentinel-agent.ps1' in names
    assert 'scripts/install-agent-tools.ps1' in names
    assert 'scripts/install-agent-tools.sh' in names
    assert 'docs/AGENT_INSTALL.md' in names
print('ZIP_CONTENTS_OK')
PY

echo "== firma: rechazo honesto sin claves y allow-unsigned explícito =="
if env -u GPG_PRIVATE_KEY -u MINISIGN_SECRET_KEY_FILE -u MINISIGN_SECRET_KEY_FILE \
    DIST_DIR="$TMP_DIR/dist" "$ROOT_DIR/scripts/sign-agent-artifacts.sh" >/dev/null 2>&1; then
  echo "ERROR: sign-agent-artifacts.sh aceptó firmar sin clave" >&2
  exit 1
fi
env -u GPG_PRIVATE_KEY -u MINISIGN_SECRET_KEY_FILE DIST_DIR="$TMP_DIR/dist" \
  "$ROOT_DIR/scripts/sign-agent-artifacts.sh" --allow-unsigned >/dev/null 2>&1
if [ -f "$TMP_DIR/dist/SHA256SUMS.asc" ]; then
  echo "ERROR: --allow-unsigned generó una firma" >&2
  exit 1
fi

echo "== PowerShell parser (si pwsh está disponible) =="
if command -v pwsh >/dev/null 2>&1; then
  for file in scripts/sentinel-agent.ps1 scripts/install-sentinel-agent.ps1 scripts/install-agent-tools.ps1 scripts/sign-windows.ps1; do
    pwsh -NoProfile -Command "\$errors = \$null; [System.Management.Automation.Language.Parser]::ParseFile('$file', [ref]\$null, [ref]\$errors) | Out-Null; if (\$errors -and \$errors.Count -gt 0) { \$errors | ForEach-Object { Write-Error \$_.Message }; exit 1 }"
  done
else
  echo "pwsh no instalado; se omite parser de PowerShell"
fi

echo "AGENT_SCRIPTS_OK"
