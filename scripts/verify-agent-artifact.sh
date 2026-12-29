#!/usr/bin/env bash
# Verifica integridad SHA-256 y, opcionalmente, firma de un artefacto del agente.
# Uso:
#   verify-agent-artifact.sh ARCHIVO [--sha256 HEX] [--signature FIRMA] [--key PUBKEY]
#                            [--require-signature]
# Formatos de firma soportados:
#   - GPG detached (.asc/.sig) con gpg (+ --key archivo de clave pública)
#   - minisign (.minisig) con minisign (-Vm)
#   - OpenSSL detached (.sig) con --key clave pública PEM/PUB
set -euo pipefail

usage() {
  cat <<'USAGE'
Uso: verify-agent-artifact.sh ARCHIVO [opciones]
  --sha256 HEX           Hash SHA-256 esperado (si se omite, usa ARCHIVO.sha256 o SHA256SUMS hermano)
  --signature FILE       Firma detached del artefacto
  --key FILE             Clave pública (GPG/OpenSSL) para verificar la firma
  --require-signature    Falla si no hay una firma válida
  -h, --help             Mostrar ayuda
USAGE
}

ARTIFACT="${1:-}"
[ -n "$ARTIFACT" ] || { usage >&2; exit 2; }
case "$ARTIFACT" in
  -h|--help) usage; exit 0 ;;
esac
shift || true

EXPECTED_SHA=""
SIGNATURE=""
KEY_FILE=""
REQUIRE_SIGNATURE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --sha256) EXPECTED_SHA="${2:-}"; shift 2 ;;
    --signature) SIGNATURE="${2:-}"; shift 2 ;;
    --key) KEY_FILE="${2:-}"; shift 2 ;;
    --require-signature) REQUIRE_SIGNATURE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Argumento desconocido: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -f "$ARTIFACT" ] || { echo "Artefacto no encontrado: $ARTIFACT" >&2; exit 1; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    python3 - "$1" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], 'rb') as fh:
    for chunk in iter(lambda: fh.read(1024 * 1024), b''):
        h.update(chunk)
print(h.hexdigest())
PY
  fi
}

ACTUAL_SHA="$(sha256_file "$ARTIFACT" | tr 'A-F' 'a-f')"
if [ -z "$EXPECTED_SHA" ]; then
  base="$(basename "$ARTIFACT")"
  if [ -f "${ARTIFACT}.sha256" ]; then
    EXPECTED_SHA="$(awk 'NR==1{print $1}' "${ARTIFACT}.sha256")"
  elif [ -f "$(dirname "$ARTIFACT")/SHA256SUMS" ]; then
    EXPECTED_SHA="$(awk -v f="$base" '$2==f || $2=="*"f {print $1}' "$(dirname "$ARTIFACT")/SHA256SUMS" | head -n1)"
  fi
fi
if [ -n "$EXPECTED_SHA" ]; then
  EXPECTED_SHA="$(printf '%s' "$EXPECTED_SHA" | tr 'A-F' 'a-f')"
  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "ERROR: checksum SHA-256 no coincide para $ARTIFACT" >&2
    echo "  esperado: $EXPECTED_SHA" >&2
    echo "  actual:   $ACTUAL_SHA" >&2
    exit 1
  fi
  echo "SHA256_OK $ACTUAL_SHA $ARTIFACT"
else
  echo "SHA256_CALCULADO $ACTUAL_SHA $ARTIFACT (sin hash esperado)"
fi

SIGNED=0
if [ -z "$SIGNATURE" ]; then
  for candidate in "${ARTIFACT}.asc" "${ARTIFACT}.sig" "${ARTIFACT}.minisig"; do
    if [ -f "$candidate" ]; then
      SIGNATURE="$candidate"
      break
    fi
  done
fi

if [ -n "$SIGNATURE" ]; then
  [ -f "$SIGNATURE" ] || { echo "Firma no encontrada: $SIGNATURE" >&2; exit 1; }
  case "$SIGNATURE" in
    *.minisig)
      command -v minisign >/dev/null 2>&1 || { echo "minisign no instalado para verificar $SIGNATURE" >&2; exit 1; }
      if [ -n "$KEY_FILE" ]; then
        minisign -Vm "$ARTIFACT" -x "$SIGNATURE" -p "$KEY_FILE"
      else
        minisign -Vm "$ARTIFACT" -x "$SIGNATURE"
      fi
      ;;
    *)
      if command -v gpg >/dev/null 2>&1; then
        if [ -n "$KEY_FILE" ]; then
          tmpdir="$(mktemp -d)"
          trap 'rm -rf "$tmpdir"' EXIT
          chmod 0700 "$tmpdir"
          gpg --batch --no-default-keyring --keyring "$tmpdir/keyring.gpg" --import "$KEY_FILE" >/dev/null 2>&1
          gpg --batch --no-default-keyring --keyring "$tmpdir/keyring.gpg" --verify "$SIGNATURE" "$ARTIFACT"
        else
          gpg --batch --verify "$SIGNATURE" "$ARTIFACT"
        fi
        SIGNED=1
      elif [ -n "$KEY_FILE" ] && command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -verify "$KEY_FILE" -signature "$SIGNATURE" "$ARTIFACT"
        SIGNED=1
      else
        echo "No hay verificador disponible para $SIGNATURE (instala gpg/minisign o usa --key con openssl)" >&2
        exit 1
      fi
      ;;
  esac
  echo "SIGNATURE_OK $SIGNATURE"
fi

if [ "$REQUIRE_SIGNATURE" = "1" ] && [ "$SIGNED" != "1" ]; then
  echo "ERROR: se requiere una firma válida para $ARTIFACT y no se encontró/probó ninguna" >&2
  exit 1
fi
echo "ARTIFACT_VERIFIED $ARTIFACT"
