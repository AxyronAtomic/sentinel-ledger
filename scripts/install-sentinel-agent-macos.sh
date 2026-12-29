#!/usr/bin/env bash
# Instalador del agente Sentinel Ledger para macOS como LaunchDaemon.
# Uso: sudo ./install-sentinel-agent-macos.sh --server URL --token agt_... [opciones]
set -euo pipefail

SERVER_URL=""
TOKEN=""
LIVE=0
INTERVAL=30
SERVER_IP=""
ENV_FILE="/etc/sentinel-agent/agent.env"
BIN_PATH="/usr/local/bin/sentinel-agent"
PLIST_PATH="/Library/LaunchDaemons/com.sentinel.ledger.agent.plist"
LABEL="com.sentinel.ledger.agent"
EXPECTED_SHA=""
SIGNATURE=""
PUBKEY=""
REQUIRE_SIGNATURE=0
AGENT_FILE=""
TOOLS_PROFILE="${SENTINEL_AGENT_TOOLS_PROFILE:-forensics}"
SKIP_TOOLS=0

usage() {
  cat <<'USAGE'
Uso: install-sentinel-agent-macos.sh --server URL --token agt_... [opciones]
  --server URL          URL base de Sentinel Ledger (https://... en producción)
  --token TOKEN         Token de agente del activo (agt_...)
  --live                Ejecutar acciones reales (pfctl/aislamiento/kill); por defecto simulación
  --interval SECS       Intervalo de check-in en segundos (por defecto 30)
  --server-ip IP        IP del servidor que se conserva al aislar el host
  --env-file PATH       Ruta del archivo de entorno (por defecto /etc/sentinel-agent/agent.env)
  --agent-file PATH     Script sentinel-agent.sh a instalar (por defecto junto al instalador)
  --sha256 HEX          Hash SHA-256 esperado del agente
  --signature FILE      Firma detached (GPG/OpenSSL) del agente
  --key FILE            Clave pública para verificar la firma
  --require-signature   Exigir firma válida antes de instalar
  --tools-profile minimal|standard|forensics
                        Herramientas a instalar automáticamente (por defecto forensics)
  --skip-tools          No instalar dependencias/herramientas del host
  -h, --help            Mostrar ayuda
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER_URL="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --live) LIVE=1; shift ;;
    --interval) INTERVAL="${2:-}"; shift 2 ;;
    --server-ip) SERVER_IP="${2:-}"; shift 2 ;;
    --env-file) ENV_FILE="${2:-}"; shift 2 ;;
    --agent-file) AGENT_FILE="${2:-}"; shift 2 ;;
    --sha256) EXPECTED_SHA="${2:-}"; shift 2 ;;
    --signature) SIGNATURE="${2:-}"; shift 2 ;;
    --key) PUBKEY="${2:-}"; shift 2 ;;
    --require-signature) REQUIRE_SIGNATURE=1; shift ;;
    --tools-profile) TOOLS_PROFILE="${2:-}"; shift 2 ;;
    --skip-tools) SKIP_TOOLS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Argumento desconocido: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  echo "Este instalador es solo para macOS (Darwin)" >&2
  exit 1
fi
if [ -z "$SERVER_URL" ] || [ -z "$TOKEN" ]; then
  echo "--server y --token son obligatorios" >&2
  usage >&2
  exit 2
fi
case "$SERVER_URL" in
  http://*|https://*) ;;
  *) echo "--server debe empezar por http:// o https://" >&2; exit 2 ;;
esac
if ! [[ "$INTERVAL" =~ ^[0-9]+$ ]] || [ "$INTERVAL" -lt 5 ]; then
  echo "--interval debe ser un entero >= 5" >&2
  exit 2
fi
case "$TOOLS_PROFILE" in
  minimal|standard|forensics) ;;
  *) echo "--tools-profile inválido; usa minimal, standard o forensics" >&2; exit 2 ;;
esac
if [ "$(id -u)" -ne 0 ]; then
  echo "Ejecuta este instalador como root (sudo)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_AGENT="${AGENT_FILE:-$SCRIPT_DIR/sentinel-agent.sh}"
SRC_PLIST="$SCRIPT_DIR/com.sentinel.agent.plist"
[ -f "$SRC_AGENT" ] || { echo "No se encontró $SRC_AGENT" >&2; exit 1; }
[ -f "$SRC_PLIST" ] || { echo "No se encontró $SRC_PLIST" >&2; exit 1; }

VERIFY_ARGS=()
[ -n "$EXPECTED_SHA" ] && VERIFY_ARGS+=(--sha256 "$EXPECTED_SHA")
[ -n "$SIGNATURE" ] && VERIFY_ARGS+=(--signature "$SIGNATURE")
[ -n "$PUBKEY" ] && VERIFY_ARGS+=(--key "$PUBKEY")
[ "$REQUIRE_SIGNATURE" = "1" ] && VERIFY_ARGS+=(--require-signature)
if [ "${#VERIFY_ARGS[@]}" -gt 0 ]; then
  bash "$SCRIPT_DIR/verify-agent-artifact.sh" "$SRC_AGENT" "${VERIFY_ARGS[@]}"
else
  echo "ADVERTENCIA: instalando agente sin verificar --sha256 ni firma" >&2
fi

TOOLS_SCRIPT="$SCRIPT_DIR/install-agent-tools.sh"
if [ "$SKIP_TOOLS" != "1" ]; then
  if [ -f "$TOOLS_SCRIPT" ]; then
    bash "$TOOLS_SCRIPT" --profile "$TOOLS_PROFILE"
  else
    echo "ADVERTENCIA: no se encontró $TOOLS_SCRIPT; instala manualmente las herramientas del agente" >&2
  fi
else
  echo "Instalación automática de herramientas omitida (--skip-tools)"
fi

install -d -m 0755 /usr/local/bin
install -d -m 0755 "$(dirname "$ENV_FILE")"
install -d -m 0750 -o root -g wheel /var/lib/sentinel-agent
umask 077
{
  printf 'SENTINEL_URL=%s\n' "$SERVER_URL"
  printf 'AGENT_TOKEN=%s\n' "$TOKEN"
  printf 'SENTINEL_AGENT_INTERVAL=%s\n' "$INTERVAL"
  printf 'SENTINEL_AGENT_LIVE=%s\n' "$LIVE"
  printf 'SENTINEL_AGENT_STATE_DIR=/var/lib/sentinel-agent\n'
  if [ -n "$SERVER_IP" ]; then
    printf 'SENTINEL_SERVER_IP=%s\n' "$SERVER_IP"
  fi
} > "$ENV_FILE"
chown root:wheel "$ENV_FILE"
chmod 0600 "$ENV_FILE"

install -m 0755 "$SRC_AGENT" "$BIN_PATH"
install -m 0644 -o root -g wheel "$SRC_PLIST" "$PLIST_PATH"

launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST_PATH"
launchctl enable "system/$LABEL" >/dev/null 2>&1 || true
launchctl kickstart -k "system/$LABEL" >/dev/null 2>&1 || true
echo "Agente instalado como LaunchDaemon ($LABEL). Modo: $([ "$LIVE" = "1" ] && echo LIVE || echo simulación)"
echo "Configuración: $ENV_FILE (0600)"
