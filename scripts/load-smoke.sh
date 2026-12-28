#!/bin/bash
# Prueba de carga ligera sin dependencias externas: N peticiones concurrentes a /health.
set -euo pipefail
BASE_URL="${BASE_URL:-http://127.0.0.1:3000}"
REQUESTS="${REQUESTS:-200}"
CONCURRENCY="${CONCURRENCY:-20}"
if command -v hey >/dev/null 2>&1; then
  hey -n "$REQUESTS" -c "$CONCURRENCY" "$BASE_URL/health"
elif command -v ab >/dev/null 2>&1; then
  ab -n "$REQUESTS" -c "$CONCURRENCY" "$BASE_URL/health"
else
  seq "$REQUESTS" | xargs -P "$CONCURRENCY" -I{} curl -sf -o /dev/null "$BASE_URL/health"
  echo "LOAD_SMOKE_OK ($REQUESTS requests, concurrencia $CONCURRENCY)"
fi
