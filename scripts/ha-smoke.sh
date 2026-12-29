#!/usr/bin/env bash
# Smoke de dos instancias del backend contra el mismo PostgreSQL/Redis.
# Valida /readyz, sesión stateless entre réplicas, escritura A -> lectura B y
# apagado ordenado con SIGTERM mientras B sigue atendiendo.
# Uso: BIN=./target/release/backend DATABASE_URL=postgresql://... ./scripts/ha-smoke.sh
set -euo pipefail

BIN="${BIN:-./target/release/backend}"
DATABASE_URL="${DATABASE_URL:-postgresql://sentinel:sentinel@127.0.0.1:5432/sentinel_test}"
PORT_A="${HA_PORT_A:-3101}"
PORT_B="${HA_PORT_B:-3102}"
export DATABASE_URL
export ENVIRONMENT="${HA_ENVIRONMENT:-development}"
export LEGACY_TENANT_HEADERS=true
export SEED_DEMO_DATA=true
export JWT_SECRET="${JWT_SECRET:-ha_smoke_secret_sentinel_ledger_0123456789abcdef}"
export BASE_URL="http://127.0.0.1:${PORT_A}"
if [ -z "${REDIS_URL:-}" ] && command -v redis-cli >/dev/null 2>&1 && redis-cli ping >/dev/null 2>&1; then
  export REDIS_URL="redis://127.0.0.1:6379"
fi

[ -x "$BIN" ] || { echo "No se encontró el binario ejecutable: $BIN (compila con cargo build --release)" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl es obligatorio" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 es obligatorio" >&2; exit 1; }

LOG_DIR="$(mktemp -d)"
STORAGE_DIR_CREATED=0
if [ -z "${STORAGE_DIR:-}" ]; then
  export STORAGE_DIR="$(mktemp -d)"
  STORAGE_DIR_CREATED=1
fi
PIDS=()
CURL_PIDS=()

cleanup() {
  for pid in "${PIDS[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$LOG_DIR"
  if [ "$STORAGE_DIR_CREATED" = "1" ]; then
    rm -rf "$STORAGE_DIR"
  fi
}
trap cleanup EXIT

LAST_PID=""
start_instance() {
  local port="$1"
  local log_file="$LOG_DIR/instance-${port}.log"
  SENTINEL_LEDGER_ADDR="127.0.0.1:${port}" "$BIN" >"$log_file" 2>&1 &
  LAST_PID=$!
  PIDS+=("$LAST_PID")
}

wait_ready() {
  local port="$1"
  local attempt
  for attempt in $(seq 1 80); do
    if curl -sf "http://127.0.0.1:${port}/readyz" \
        | python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["status"]=="ready"' 2>/dev/null; then
      return 0
    fi
    sleep 0.25
  done
  echo "La instancia en el puerto ${port} no llegó a ready" >&2
  sed -n '1,120p' "$LOG_DIR/instance-${port}.log" >&2 || true
  return 1
}

start_instance "$PORT_A"
PID_A="$LAST_PID"
wait_ready "$PORT_A"
start_instance "$PORT_B"
PID_B="$LAST_PID"
wait_ready "$PORT_B"

curl -sf "http://127.0.0.1:${PORT_A}/livez" \
  | python3 -c 'import sys,json; assert json.load(sys.stdin)["status"]=="alive"'
for port in "$PORT_A" "$PORT_B"; do
  curl -sf "http://127.0.0.1:${port}/health" \
    | python3 -c 'import sys,json; assert json.load(sys.stdin)["status"]=="ok"'
  curl -sf "http://127.0.0.1:${port}/readyz" \
    | python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["status"]=="ready" and data["database"]=="ok"'
done

JAR="$LOG_DIR/cookies.txt"
LOGIN="$(curl -sf -c "$JAR" -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.test","password":"DemoPass123!"}' \
  "http://127.0.0.1:${PORT_A}/api/auth/login")"
python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["user"]["role"]=="administrador"' <<<"$LOGIN"
CSRF="$(awk '$6 == "sentinel_csrf" {print $7}' "$JAR")"
test -n "$CSRF" || { echo "No se obtuvo cookie CSRF" >&2; exit 1; }

# Sesión creada en A debe ser válida en B (JWT/cookie stateless).
curl -sf -b "$JAR" "http://127.0.0.1:${PORT_B}/api/users/me" \
  | python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["email"]=="admin@acme.test"'

# Escritura en A visible en B compartiendo PostgreSQL.
INCIDENT="$(curl -sf -b "$JAR" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"title":"HA smoke replica","severity":"baja","summary":"creado en instancia A"}' \
  "http://127.0.0.1:${PORT_A}/api/incidents")"
INCIDENT_ID="$(python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])' <<<"$INCIDENT")"
curl -sf -b "$JAR" "http://127.0.0.1:${PORT_B}/api/incidents/${INCIDENT_ID}" \
  | python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["incident"]["id"]==sys.argv[1]' "$INCIDENT_ID"

# Concurrencia contra ambas réplicas.
for _ in $(seq 1 20); do
  curl -sf "http://127.0.0.1:${PORT_A}/readyz" >/dev/null &
  CURL_PIDS+=("$!")
  curl -sf "http://127.0.0.1:${PORT_B}/readyz" >/dev/null &
  CURL_PIDS+=("$!")
done
for curl_pid in "${CURL_PIDS[@]}"; do
  wait "$curl_pid"
done

# Apagado ordenado con SIGTERM de A; B debe seguir sirviendo y los datos persisten.
kill -TERM "$PID_A"
for _ in $(seq 1 40); do
  if ! kill -0 "$PID_A" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if kill -0 "$PID_A" 2>/dev/null; then
  echo "La instancia A no terminó ordenadamente con SIGTERM" >&2
  exit 1
fi
wait "$PID_A" 2>/dev/null || true
curl -sf "http://127.0.0.1:${PORT_B}/readyz" \
  | python3 -c 'import sys,json; assert json.load(sys.stdin)["status"]=="ready"'
curl -sf -b "$JAR" "http://127.0.0.1:${PORT_B}/api/incidents/${INCIDENT_ID}" \
  | python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["incident"]["title"]=="HA smoke replica"'

echo "HA_SMOKE_OK (réplicas ${PORT_A}/${PORT_B}, sesión compartida, escritura A->B, SIGTERM ordenado)"
