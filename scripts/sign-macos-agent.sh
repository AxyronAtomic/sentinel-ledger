#!/usr/bin/env bash
# Firma/empaqueta el agente para macOS con pkgbuild/codesign si existe identidad.
# Requiere macOS y certificado "Developer ID Installer" en el keychain (o
# APPLE_CERTIFICATE_P12_BASE64 + APPLE_CERTIFICATE_PASSWORD). Sin credenciales
# falla explícitamente salvo --allow-unsigned (que produce un .pkg SIN FIRMA).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist/agents}"
IDENTITY="${APPLE_SIGNING_IDENTITY:-}"
ALLOW_UNSIGNED=0
VERSION="$("$ROOT_DIR/scripts/sentinel-agent.sh" --version | awk '{print $2}')"

while [ $# -gt 0 ]; do
  case "$1" in
    --dist-dir) DIST_DIR="${2:-}"; shift 2 ;;
    --identity) IDENTITY="${2:-}"; shift 2 ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    -h|--help)
      echo "Uso: sign-macos-agent.sh [--dist-dir DIR] [--identity IDENTITY] [--allow-unsigned]"
      echo "Variables: APPLE_SIGNING_IDENTITY, APPLE_CERTIFICATE_P12_BASE64, APPLE_CERTIFICATE_PASSWORD,"
      echo "           APPLE_NOTARY_APPLE_ID, APPLE_NOTARY_TEAM_ID, APPLE_NOTARY_PASSWORD"
      exit 0
      ;;
    *) echo "Argumento desconocido: $1" >&2; exit 2 ;;
  esac
done

[ "$(uname -s)" = "Darwin" ] || { echo "La firma de paquetes macOS requiere macOS (pkgbuild/codesign)" >&2; exit 1; }
[ -d "$DIST_DIR" ] || { echo "Directorio no encontrado: $DIST_DIR" >&2; exit 1; }
TARBALL="$DIST_DIR/sentinel-agent-${VERSION}-unix.tar.gz"
[ -f "$TARBALL" ] || { echo "Falta $TARBALL; ejecuta build-agent-artifacts.sh" >&2; exit 1; }

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
tar -xzf "$TARBALL" -C "$STAGE"
PKG_ROOT="$STAGE/root"
mkdir -p "$PKG_ROOT/usr/local/bin" "$PKG_ROOT/Library/LaunchDaemons" "$PKG_ROOT/etc/sentinel-agent"
install -m 0755 "$STAGE/agent/scripts/sentinel-agent.sh" "$PKG_ROOT/usr/local/bin/sentinel-agent"
install -m 0644 "$STAGE/agent/scripts/com.sentinel.agent.plist" "$PKG_ROOT/Library/LaunchDaemons/com.sentinel.agent.plist"
install -m 0644 "$STAGE/agent/scripts/install-sentinel-agent-macos.sh" "$PKG_ROOT/usr/local/bin/install-sentinel-agent-macos.sh"
OUT_PKG="$DIST_DIR/sentinel-agent-${VERSION}.pkg"

if [ -z "$IDENTITY" ] && [ -n "${APPLE_CERTIFICATE_P12_BASE64:-}" ]; then
  KEYCHAIN="$STAGE/build.keychain-db"
  KEYCHAIN_PASS="$(openssl rand -hex 16)"
  echo "$APPLE_CERTIFICATE_P12_BASE64" | base64 --decode > "$STAGE/cert.p12"
  security create-keychain -p "$KEYCHAIN_PASS" "$KEYCHAIN"
  security unlock-keychain -p "$KEYCHAIN_PASS" "$KEYCHAIN"
  security import "$STAGE/cert.p12" -k "$KEYCHAIN" -P "${APPLE_CERTIFICATE_PASSWORD:-}" -T /usr/bin/pkgbuild -T /usr/bin/productbuild -T /usr/bin/codesign >/dev/null
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASS" "$KEYCHAIN" >/dev/null
  security list-keychains -d user -s "$KEYCHAIN" $(security list-keychains -d user | tr -d '"')
  IDENTITY="$(security find-identity -v -p basic "$KEYCHAIN" | awk '/Developer ID Installer/{print $2; exit}')"
fi

if [ -z "$IDENTITY" ] || ! security find-identity -v -p basic 2>/dev/null | grep -q "$IDENTITY"; then
  if [ "$ALLOW_UNSIGNED" = "1" ]; then
    pkgbuild --root "$PKG_ROOT" --identifier com.sentinel.ledger.agent --version "$VERSION" --install-location / "$OUT_PKG" >/dev/null
    echo "AVISO: $OUT_PKG generado SIN FIRMA ni notarización (sin identidad Developer ID)" >&2
    exit 0
  fi
  echo "ERROR: no hay identidad Developer ID Installer configurada (APPLE_SIGNING_IDENTITY/APPLE_CERTIFICATE_P12_BASE64)." >&2
  echo "Usa --allow-unsigned para empaquetar explícitamente sin firma." >&2
  exit 1
fi

pkgbuild --root "$PKG_ROOT" --identifier com.sentinel.ledger.agent --version "$VERSION" --install-location / --sign "$IDENTITY" "$OUT_PKG"
pkgutil --check-signature "$OUT_PKG"

if [ -n "${APPLE_NOTARY_APPLE_ID:-}" ] && [ -n "${APPLE_NOTARY_TEAM_ID:-}" ] && [ -n "${APPLE_NOTARY_PASSWORD:-}" ]; then
  xcrun notarytool submit "$OUT_PKG" --apple-id "$APPLE_NOTARY_APPLE_ID" --team-id "$APPLE_NOTARY_TEAM_ID" --password "$APPLE_NOTARY_PASSWORD" --wait
  xcrun stapler staple "$OUT_PKG"
  echo "FIRMADO_Y_NOTARIZADO: $OUT_PKG"
else
  echo "FIRMADO: $OUT_PKG (sin notarización: faltan APPLE_NOTARY_*)"
fi
