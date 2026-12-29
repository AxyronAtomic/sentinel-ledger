#!/bin/bash
# Smoke E2E contra una instancia local con SEED_DEMO_DATA=true.
set -euo pipefail
BASE_URL="${BASE_URL:-http://127.0.0.1:3000}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

curl -sf "$BASE_URL/health" | python3 -c 'import sys,json; assert json.load(sys.stdin)["status"]=="ok"'
curl -sf "$BASE_URL/login" | grep -q 'id="login-form"'
curl -sf "$BASE_URL/comercial" | grep -q 'Sentinel'
curl -sf "$BASE_URL/static/styles.css" | grep -q 'body'

LOGIN="$(curl -sf -c "$JAR" -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.test","password":"DemoPass123!"}' "$BASE_URL/api/auth/login")"
ROLE="$(python3 -c 'import sys,json; print(json.load(sys.stdin)["user"]["role"])' <<<"$LOGIN")"
test "$ROLE" = "administrador"

curl -sf -b "$JAR" "$BASE_URL/api/users/me" | python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["email"]=="admin@acme.test"; assert "incidents.write" in data["permissions"]'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-scan-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-snmp-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-playbook-builder'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-ueba-settings-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-syslog-form'
curl -sf -b "$JAR" "$BASE_URL/api/incidents" | python3 -c 'import sys,json; assert len(json.load(sys.stdin))>=1'
curl -sf -b "$JAR" "$BASE_URL/openapi.json" | python3 -c 'import sys,json; assert json.load(sys.stdin)["openapi"].startswith("3.")'
curl -sf -b "$JAR" "$BASE_URL/api/incidents/INC-001/report.pdf" | head -c 8 | grep -q '%PDF-1.4'
echo "E2E_SMOKE_OK"
