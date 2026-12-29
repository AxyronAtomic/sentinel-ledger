#!/bin/bash
# Smoke E2E contra una instancia local con SEED_DEMO_DATA=true.
set -euo pipefail
BASE_URL="${BASE_URL:-http://127.0.0.1:3000}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

curl -sf "$BASE_URL/health" | python3 -c 'import sys,json; assert json.load(sys.stdin)["status"]=="ok"'
curl -sf "$BASE_URL/login" | grep -q 'id="login-form"'
curl -sf "$BASE_URL/comercial" | grep -q 'Sentinel'
curl -sf "$BASE_URL/comercial" | grep -q 'commercial.js'
curl -sf "$BASE_URL/api/public/catalog" | python3 -c 'import sys,json; data=json.load(sys.stdin); assert len(data)==3; assert data[0]["monthly_price_usd"]==99.0; assert all(item["publication_status"]=="vigente" for item in data)'
curl -sf "$BASE_URL/static/styles.css" | grep -q 'body'

LOGIN="$(curl -sf -c "$JAR" -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.test","password":"DemoPass123!"}' "$BASE_URL/api/auth/login")"
ROLE="$(python3 -c 'import sys,json; print(json.load(sys.stdin)["user"]["role"])' <<<"$LOGIN")"
test "$ROLE" = "administrador"
CSRF="$(awk '$6 == "sentinel_csrf" {print $7}' "$JAR")"
test -n "$CSRF"

curl -sf -b "$JAR" "$BASE_URL/api/users/me" | python3 -c 'import sys,json; data=json.load(sys.stdin); assert data["email"]=="admin@acme.test"; assert "incidents.write" in data["permissions"]'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-scan-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-snmp-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-playbook-builder'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-ueba-settings-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-syslog-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-sigma-backtest-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-playbook-incident'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'soc-playbook-dryrun-result'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'jobs-section'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'audit-export-csv'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'scim-token-form'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'api-keys-section'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'id="main-content"'
curl -sf -b "$JAR" "$BASE_URL/portal" | grep -q 'class="skip-link"'
curl -sf -b "$JAR" "$BASE_URL/api/audit-logs/export.csv" | head -n1 | grep -q 'id,actor_id,action'
curl -sf -b "$JAR" "$BASE_URL/api/jobs/summary" | python3 -c 'import sys,json; data=json.load(sys.stdin); assert "due_pending" in data; assert "recent_failures" in data'
curl -sf -b "$JAR" "$BASE_URL/api/jobs" | python3 -c 'import sys,json; assert isinstance(json.load(sys.stdin), list)'
curl -sf -b "$JAR" -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"sigma_yaml":"title: Smoke\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains: smoke\n  condition: selection\nlevel: low"}' \
  "$BASE_URL/api/detection-rules/backtest" | python3 -c 'import sys,json; data=json.load(sys.stdin); assert "total_events" in data; assert "rules" in data'
curl -sf -b "$JAR" "$BASE_URL/api/incidents" | python3 -c 'import sys,json; assert len(json.load(sys.stdin))>=1'
curl -sf -b "$JAR" "$BASE_URL/openapi.json" | python3 -c 'import sys,json; assert json.load(sys.stdin)["openapi"].startswith("3.")'
curl -sf -b "$JAR" "$BASE_URL/api/incidents/INC-001/report.pdf" | head -c 8 | grep -q '%PDF-1.4'
echo "E2E_SMOKE_OK"
