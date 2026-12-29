#!/usr/bin/env bash
# Firma SHA256SUMS y los artefactos de dist/agents con GPG/minisign si hay clave.
# Sin credenciales falla de forma explícita salvo --allow-unsigned, en cuyo caso
# informa que los artefactos NO están firmados (nunca simula una firma).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist/agents}"
ALLOW_UNSIGNED=0
SIGNING_KEY_ID="${SIGNING_KEY_ID:-${GPG_KEY_ID:-}}"
SIGNATURE_MODE="${SIGNATURE_MODE:-gpg}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dist-dir) DIST_DIR="${2:-}"; shift 2 ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --key-id) SIGNING_KEY_ID="${2:-}"; shift 2 ;;
    --help|-h)
      echo "Uso: sign-agent-artifacts.sh [--dist-dir DIR] [--key-id ID] [--allow-unsigned]"
      echo "Variables: GPG_PRIVATE_KEY (contenido ASCII armored) o MINISIGN_SECRET_KEY_FILE"
      exit 0
      ;;
    *) echo "Argumento desconocido: $1" >&2; exit 2 ;;
  esac
done

[ -d "$DIST_DIR" ] || { echo "Directorio no encontrado: $DIST_DIR" >&2; exit 1; }
[ -f "$DIST_DIR/SHA256SUMS" ] || { echo "Falta $DIST_DIR/SHA256SUMS; ejecuta build-agent-artifacts.sh" >&2; exit 1; }

signed=0
if [ "$SIGNATURE_MODE" = "minisign" ] && [ -n "${MINISIGN_SECRET_KEY_FILE:-}" ] && command -v minisign >/dev/null 2>&1; then
  for artifact in "$DIST_DIR"/*.tar.gz "$DIST_DIR"/*.zip; do
    [ -f "$artifact" ] || continue
    minisign -Sm "$artifact" -s "$MINISIGN_SECRET_KEY_FILE"
  done
  minisign -Sm "$DIST_DIR/SHA256SUMS" -s "$MINISIGN_SECRET_KEY_FILE"
  signed=1
elif [ -n "${GPG_PRIVATE_KEY:-}" ]; then
  command -v gpg >/dev/null 2>&1 || { echo "gpg no instalado" >&2; exit 1; }
  gpg --batch --yes --import <<<"$GPG_PRIVATE_KEY" >/dev/null 2>&1 || {
    echo "No se pudo importar GPG_PRIVATE_KEY" >&2
    exit 1
  }
  sign_args=(--batch --yes --armor --detach-sign)
  if [ -n "$SIGNING_KEY_ID" ]; then
    sign_args+=(-u "$SIGNING_KEY_ID")
  fi
  for artifact in "$DIST_DIR"/*.tar.gz "$DIST_DIR"/*.zip; do
    [ -f "$artifact" ] || continue
    gpg "${sign_args[@]}" -o "${artifact}.asc" "$artifact"
  done
  gpg "${sign_args[@]}" -o "$DIST_DIR/SHA256SUMS.asc" "$DIST_DIR/SHA256SUMS"
  signed=1
fi

if [ "$signed" = "1" ]; then
  echo "FIRMADO: artefactos y SHA256SUMS firmados en $DIST_DIR"
  exit 0
fi

if [ "$ALLOW_UNSIGNED" = "1" ]; then
  echo "AVISO: artefactos SIN FIRMA (solo checksums SHA256); no se configuró GPG_PRIVATE_KEY/MINISIGN_SECRET_KEY_FILE" >&2
  exit 0
fi
echo "ERROR: no hay clave de firma configurada (GPG_PRIVATE_KEY o MINISIGN_SECRET_KEY_FILE)." >&2
echo "Configura una clave o usa --allow-unsigned para publicar explícitamente artefactos sin firma." >&2
exit 1
