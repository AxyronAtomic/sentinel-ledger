#!/bin/bash
# Levanta stripe-mock en Docker y ejecuta la prueba de integración de checkout.
# Requiere PostgreSQL accesible (TEST_DATABASE_URL o DATABASE_URL).
set -euo pipefail

PORT="${STRIPE_MOCK_PORT:-12111}"
CONTAINER="sentinel-stripe-mock-$$"

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: docker es necesario para levantar stripe-mock." >&2
  exit 1
fi

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Levantando stripe-mock en http://127.0.0.1:${PORT} ..."
docker run -d --rm --name "$CONTAINER" -p "${PORT}:12111" stripe/stripe-mock:latest >/dev/null

ready=0
for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:${PORT}/v1/customers" \
      -H 'Authorization: Bearer sk_test_probe' >/dev/null; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  echo "Error: stripe-mock no respondió a tiempo." >&2
  exit 1
fi

STRIPE_MOCK_URL="http://127.0.0.1:${PORT}" \
  cargo test -p backend --test api stripe_checkout_works_against_stripe_mock_service -- --nocapture
