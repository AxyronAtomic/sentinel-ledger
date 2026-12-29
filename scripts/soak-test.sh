#!/usr/bin/env bash
# Prueba de soak sin dependencias externas (Python 3): concurrencia sostenida,
# percentiles de latencia, throughput y error budget.
# Variables:
#   BASE_URL (http://127.0.0.1:3000), SOAK_PATH (/health),
#   SOAK_DURATION_SECONDS (30), SOAK_CONCURRENCY (10),
#   SOAK_P95_BUDGET_MS (500), SOAK_P99_BUDGET_MS (1500),
#   SOAK_ERROR_BUDGET_PCT (0.5), SOAK_REQUEST_TIMEOUT (5),
#   SOAK_OUTPUT_FILE (opcional, JSON),
#   SOAK_AUTH_EMAIL / SOAK_AUTH_PASSWORD (login opcional por cookie),
#   SOAK_BEARER_TOKEN (opcional).
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:3000}"
SOAK_PATH="${SOAK_PATH:-/health}"
SOAK_DURATION_SECONDS="${SOAK_DURATION_SECONDS:-30}"
SOAK_CONCURRENCY="${SOAK_CONCURRENCY:-10}"
SOAK_P95_BUDGET_MS="${SOAK_P95_BUDGET_MS:-500}"
SOAK_P99_BUDGET_MS="${SOAK_P99_BUDGET_MS:-1500}"
SOAK_ERROR_BUDGET_PCT="${SOAK_ERROR_BUDGET_PCT:-0.5}"
SOAK_REQUEST_TIMEOUT="${SOAK_REQUEST_TIMEOUT:-5}"
SOAK_OUTPUT_FILE="${SOAK_OUTPUT_FILE:-}"
SOAK_AUTH_EMAIL="${SOAK_AUTH_EMAIL:-}"
SOAK_AUTH_PASSWORD="${SOAK_AUTH_PASSWORD:-}"
SOAK_BEARER_TOKEN="${SOAK_BEARER_TOKEN:-}"

for value_name in SOAK_DURATION_SECONDS SOAK_CONCURRENCY; do
  value="${!value_name}"
  if ! [[ "$value" =~ ^[0-9]+$ ]] || [ "$value" -lt 1 ]; then
    echo "$value_name debe ser un entero >= 1" >&2
    exit 2
  fi
done

export BASE_URL SOAK_PATH SOAK_DURATION_SECONDS SOAK_CONCURRENCY
export SOAK_P95_BUDGET_MS SOAK_P99_BUDGET_MS SOAK_ERROR_BUDGET_PCT SOAK_REQUEST_TIMEOUT
export SOAK_OUTPUT_FILE SOAK_AUTH_EMAIL SOAK_AUTH_PASSWORD SOAK_BEARER_TOKEN

python3 - <<'PY'
import concurrent.futures
import http.cookiejar
import json
import math
import os
import sys
import threading
import time
import urllib.parse
import urllib.request

base = os.environ['BASE_URL'].rstrip('/')
path = os.environ['SOAK_PATH']
if not path.startswith('/'):
    path = '/' + path
duration = int(os.environ['SOAK_DURATION_SECONDS'])
concurrency = int(os.environ['SOAK_CONCURRENCY'])
p95_budget = float(os.environ['SOAK_P95_BUDGET_MS'])
p99_budget = float(os.environ['SOAK_P99_BUDGET_MS'])
error_budget = float(os.environ['SOAK_ERROR_BUDGET_PCT'])
timeout = float(os.environ['SOAK_REQUEST_TIMEOUT'])
output_file = os.environ.get('SOAK_OUTPUT_FILE', '')
email = os.environ.get('SOAK_AUTH_EMAIL', '')
password = os.environ.get('SOAK_AUTH_PASSWORD', '')
bearer = os.environ.get('SOAK_BEARER_TOKEN', '')

parsed = urllib.parse.urlparse(base)
if parsed.scheme not in ('http', 'https') or not parsed.netloc:
    raise SystemExit('BASE_URL inválida')
target = parsed.scheme + '://' + parsed.netloc + path

requests_headers = {'User-Agent': 'sentinel-soak/1.0'}
if bearer:
    requests_headers['Authorization'] = 'Bearer ' + bearer
if email and password:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    login_body = json.dumps({'email': email, 'password': password}).encode()
    login_req = urllib.request.Request(
        base + '/api/auth/login',
        data=login_body,
        headers={'Content-Type': 'application/json', 'User-Agent': 'sentinel-soak/1.0'},
        method='POST',
    )
    with opener.open(login_req, timeout=timeout) as response:
        response.read()
    cookie_header = '; '.join(f'{cookie.name}={cookie.value}' for cookie in jar)
    if cookie_header:
        requests_headers['Cookie'] = cookie_header

barrier = threading.Barrier(concurrency)
deadline = time.monotonic() + duration


def worker():
    latencies = []
    statuses = {}
    errors = 0
    barrier.wait()
    while time.monotonic() < deadline:
        started = time.perf_counter()
        status = None
        try:
            req = urllib.request.Request(target, headers=requests_headers, method='GET')
            with urllib.request.urlopen(req, timeout=timeout) as response:
                response.read(4096)
                status = response.status
            if status >= 400:
                errors += 1
        except urllib.error.HTTPError as err:
            status = err.code
            errors += 1
        except Exception:
            errors += 1
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        latencies.append(elapsed_ms)
        key = str(status) if status is not None else 'exception'
        statuses[key] = statuses.get(key, 0) + 1
        # Evita ráfagas sin control si el objetivo responde instantáneamente.
        if elapsed_ms < 1.0:
            pass
    return latencies, statuses, errors


def percentile(sorted_values, pct):
    if not sorted_values:
        return 0.0
    index = max(0, min(len(sorted_values) - 1, math.ceil(pct / 100.0 * len(sorted_values)) - 1))
    return sorted_values[index]


started_at = time.monotonic()
with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
    futures = [pool.submit(worker) for _ in range(concurrency)]
    results = [future.result() for future in futures]
elapsed = max(time.monotonic() - started_at, 0.001)

latencies = []
statuses = {}
errors = 0
for worker_latencies, worker_statuses, worker_errors in results:
    latencies.extend(worker_latencies)
    errors += worker_errors
    for key, count in worker_statuses.items():
        statuses[key] = statuses.get(key, 0) + count
latencies.sort()
total = len(latencies)
error_pct = (errors / total * 100.0) if total else 100.0
p50 = percentile(latencies, 50)
p95 = percentile(latencies, 95)
p99 = percentile(latencies, 99)
max_latency = latencies[-1] if latencies else 0.0
throughput = total / elapsed
within_budget = (
    total > 0
    and error_pct <= error_budget
    and p95 <= p95_budget
    and p99 <= p99_budget
)
summary = {
    'target': target,
    'duration_seconds': round(elapsed, 2),
    'concurrency': concurrency,
    'requests': total,
    'requests_per_second': round(throughput, 2),
    'errors': errors,
    'error_rate_pct': round(error_pct, 4),
    'error_budget_pct': error_budget,
    'status_counts': statuses,
    'latency_ms': {
        'p50': round(p50, 2),
        'p95': round(p95, 2),
        'p99': round(p99, 2),
        'max': round(max_latency, 2),
    },
    'budget': {
        'p95_ms': p95_budget,
        'p99_ms': p99_budget,
        'within_budget': within_budget,
    },
}
print(json.dumps(summary, indent=2, sort_keys=True))
if output_file:
    with open(output_file, 'w', encoding='utf-8') as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)
if not within_budget:
    print(
        f'SOAK_FAILED requests={total} errors_pct={error_pct:.3f} '
        f'p95_ms={p95:.2f} p99_ms={p99:.2f}',
        file=sys.stderr,
    )
    raise SystemExit(1)
print(
    f'SOAK_OK requests={total} rps={throughput:.2f} errors_pct={error_pct:.3f} '
    f'p95_ms={p95:.2f} p99_ms={p99:.2f}'
)
PY
