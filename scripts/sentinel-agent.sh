#!/usr/bin/env bash
# Sentinel Ledger Agent - contrato HTTP de agente ligero para Linux y macOS.
#
# Variables:
#   SENTINEL_URL              URL base del backend (por defecto http://127.0.0.1:3000)
#   AGENT_TOKEN               Token de agente (agt_...) entregado al crear el activo
#   SENTINEL_AGENT_INTERVAL   Segundos entre check-ins (por defecto 30)
#   SENTINEL_AGENT_LIVE=1     Ejecuta acciones reales (firewall, aislamiento, kill).
#                             Sin esto el agente funciona en modo simulación y reporta.
#   SENTINEL_AGENT_STATE_DIR  Directorio de estado (por defecto /tmp/sentinel-agent)
#   SENTINEL_SERVER_IP        IP del servidor Sentinel que se conserva al aislar
#
# Uso: AGENT_TOKEN=agt_... SENTINEL_URL=https://sentinel.example ./sentinel-agent.sh [--once]
# La configuración también puede residir en /etc/sentinel-agent/agent.env
# (SENTINEL_AGENT_ENV_FILE); el instalador systemd la crea con permisos 0600.
set -euo pipefail

SENTINEL_AGENT_VERSION="1.3.0"
ENV_FILE="${SENTINEL_AGENT_ENV_FILE:-/etc/sentinel-agent/agent.env}"
if [ -z "${AGENT_TOKEN:-}" ] && [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

SENTINEL_URL="${SENTINEL_URL:-http://127.0.0.1:3000}"
SENTINEL_URL="${SENTINEL_URL%/}"
SENTINEL_AGENT_INTERVAL="${SENTINEL_AGENT_INTERVAL:-30}"
SENTINEL_AGENT_LIVE="${SENTINEL_AGENT_LIVE:-0}"
SENTINEL_AGENT_STATE_DIR="${SENTINEL_AGENT_STATE_DIR:-/tmp/sentinel-agent}"
SENTINEL_SERVER_IP="${SENTINEL_SERVER_IP:-}"
CHAIN="SENTINEL_ISOLATE"
ONCE=0

for arg in "$@"; do
  case "$arg" in
    --once) ONCE=1 ;;
    --version)
      echo "sentinel-agent $SENTINEL_AGENT_VERSION"
      exit 0
      ;;
    -h|--help)
      awk 'NR == 1 { next } /^#/ { line = $0; if (line ~ /^# /) print substr(line, 3); else print substr(line, 2); next } { exit }' "$0"
      exit 0
      ;;
    *)
      echo "Argumento desconocido: $arg" >&2
      exit 2
      ;;
  esac
done

if [ -z "${AGENT_TOKEN:-}" ]; then
  echo "AGENT_TOKEN es obligatorio (token agt_... del activo)" >&2
  exit 2
fi
mkdir -p "$SENTINEL_AGENT_STATE_DIR"
LOG_FILE="$SENTINEL_AGENT_STATE_DIR/agent.log"

log() {
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG_FILE" >&2
}

if [ "$SENTINEL_AGENT_LIVE" = "1" ]; then
  log "agente $SENTINEL_AGENT_VERSION en modo LIVE (acciones reales sobre el host)"
else
  log "agente $SENTINEL_AGENT_VERSION en modo simulación (SENTINEL_AGENT_LIVE=0)"
fi

json_escape() {
  python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"
}

collect_state() {
  python3 - <<'PY'
import json, os, platform, shutil, socket, subprocess

def run(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=8).stdout.strip()
    except Exception:
        return ""

is_macos = platform.system() == "Darwin"

# Métricas básicas
if is_macos:
    try:
        load1 = float(run("sysctl -n vm.loadavg").strip("{} ").split()[0])
        cpus = os.cpu_count() or int(run("sysctl -n hw.ncpu") or "1")
        cpu = min(100.0, round(load1 / max(cpus, 1) * 100.0, 2))
    except Exception:
        cpu = 0.0
    mem_total = 0
    mem_free = 0
    try:
        mem_total = int(run("sysctl -n hw.memsize") or "0")
        page_size = int(run("sysctl -n hw.pagesize") or "4096")
        for line in run("vm_stat").splitlines():
            if line.startswith("Pages free:"):
                mem_free = int(line.split(":")[1].strip().rstrip(".")) * page_size
                break
    except Exception:
        pass
    memory = round((1.0 - (mem_free / mem_total)) * 100.0, 2) if mem_total else 0.0
else:
    try:
        load1 = float(open("/proc/loadavg").read().split()[0])
        cpus = os.cpu_count() or 1
        cpu = min(100.0, round(load1 / cpus * 100.0, 2))
    except Exception:
        cpu = 0.0

    mem_total = mem_available = 0
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_available = int(line.split()[1])
    except Exception:
        pass
    memory = round((1.0 - (mem_available / mem_total)) * 100.0, 2) if mem_total else 0.0

try:
    usage = shutil.disk_usage("/")
    disk = round(usage.used / usage.total * 100.0, 2) if usage.total else 0.0
except Exception:
    disk = 0.0

# IP de gestión (primera IPv4 no loopback)
ip = ""
if is_macos:
    try:
        iface = run("route -n get default 2>/dev/null | awk '/interface:/{print $2}'").strip()
        if iface:
            ip = run(f"ipconfig getifaddr {iface} 2>/dev/null").strip()
        if not ip:
            ip = run("ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null").strip()
    except Exception:
        pass
else:
    try:
        out = run("hostname -I")
        ip = next((part for part in out.split() if "." in part and not part.startswith("127.")), "")
    except Exception:
        pass
if not ip:
    try:
        ip = socket.gethostbyname(socket.gethostname())
    except Exception:
        ip = "127.0.0.1"
if not ip or ip.startswith("127."):
    ip = "127.0.0.1"

controls = []
hardening = []

firewall_status = "disabled"
firewall_name = "unknown"
if is_macos:
    socketfilter = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    if os.path.exists(socketfilter):
        firewall_name = "socketfilterfw"
        status_out = run(f"{socketfilter} --getglobalstate 2>/dev/null").lower()
        if "enabled" in status_out and "disabled" not in status_out:
            firewall_status = "enabled"
        version = run(f"{socketfilter} --version 2>/dev/null | head -n1")[:80]
    else:
        version = ""
elif shutil.which("ufw"):
    firewall_name = "ufw"
    status_out = run("ufw status 2>/dev/null").lower()
    if "status: active" in status_out:
        firewall_status = "enabled"
    version = run("ufw --version 2>/dev/null | head -n1")[:80]
elif shutil.which("firewall-cmd"):
    firewall_name = "firewalld"
    if "running" in run("firewall-cmd --state 2>/dev/null").lower():
        firewall_status = "enabled"
    version = run("firewall-cmd --version 2>/dev/null | head -n1")[:80]
elif shutil.which("nft"):
    firewall_name = "nftables"
    if run("nft list ruleset 2>/dev/null"):
        firewall_status = "enabled"
    version = run("nft --version 2>/dev/null | head -n1")[:80]
else:
    version = ""
controls.append({
    "control_type": "firewall", "name": firewall_name, "status": firewall_status,
    "version": version,
    "detail": "detectado por agente sentinel"
})
hardening.append({
    "check_name": "firewall_enabled",
    "status": "passed" if firewall_status == "enabled" else "failed",
    "severity": "alta",
    "detail": f"Firewall {firewall_name}: {firewall_status}",
    "recommendation": "Activar firewall del host (socketfilterfw/pfctl, ufw, firewalld o nftables)"
})

antivirus_status = "disabled"
antivirus_name = "none"
antivirus_version = ""
if is_macos:
    if shutil.which("mdatp"):
        antivirus_name = "microsoft-defender"
        if "healthy" in run("mdatp health 2>/dev/null").lower():
            antivirus_status = "active"
        antivirus_version = run("mdatp version 2>/dev/null | head -n1")[:80]
    elif os.path.isdir("/Library/Apple/System/Library/CoreServices/XProtect.bundle"):
        antivirus_name = "xprotect"
        antivirus_status = "active"
        antivirus_version = "Apple XProtect"
    elif shutil.which("clamscan") or shutil.which("clamdscan"):
        antivirus_name = "clamav"
        antivirus_status = "ok"
        antivirus_version = run("clamscan --version 2>/dev/null | head -n1")[:80]
elif shutil.which("clamdscan") or shutil.which("clamscan"):
    antivirus_name = "clamav"
    if "active" in run("systemctl is-active clamav-daemon 2>/dev/null || systemctl is-active clamd 2>/dev/null").lower():
        antivirus_status = "active"
    antivirus_version = run("clamscan --version 2>/dev/null | head -n1")[:80]
elif shutil.which("freshclam"):
    antivirus_name = "clamav"
    antivirus_status = "ok"
    antivirus_version = run("freshclam --version 2>/dev/null | head -n1")[:80]
controls.append({
    "control_type": "antivirus", "name": antivirus_name, "status": antivirus_status,
    "version": antivirus_version,
    "detail": "detectado por agente sentinel"
})
hardening.append({
    "check_name": "antivirus_active",
    "status": "passed" if antivirus_status in ("active", "ok") else "failed",
    "severity": "alta",
    "detail": f"Antivirus {antivirus_name}: {antivirus_status}",
    "recommendation": "Instalar y activar antivirus/EDR en el host"
})

edr_paths = [
    "/Applications/CrowdStrike Falcon.app",
    "/Library/CS/falconctl",
    "/opt/osquery/osqueryd",
    "/Library/Osquery/osqueryd",
    "/Library/Ossec/bin/wazuh-agentd",
]
edr_active = bool(
    shutil.which("wazuh-agent")
    or shutil.which("osqueryd")
    or shutil.which("falconctl")
    or any(os.path.exists(path) for path in edr_paths)
)
controls.append({
    "control_type": "edr", "name": "edr-agent", "status": "active" if edr_active else "disabled",
    "detail": "wazuh/osquery/crowdstrike" if edr_active else "sin EDR detectado"
})
hardening.append({
    "check_name": "edr_active",
    "status": "passed" if edr_active else "failed",
    "severity": "media",
    "detail": f"EDR: {'activo' if edr_active else 'no detectado'}",
    "recommendation": "Desplegar agente EDR compatible"
})

print(json.dumps({
    "ip": ip,
    "os": f"{platform.system()} {platform.release()}"[:120],
    "metrics": {"cpu_percent": cpu, "memory_percent": memory, "disk_percent": disk},
    "controls": controls,
    "hardening": hardening,
}))
PY
}

run_isolate() {
  if [ "$SENTINEL_AGENT_LIVE" != "1" ]; then
    echo '{"simulated":true,"isolated":true}'
    return 0
  fi
  if [ "$(uname -s)" = "Darwin" ]; then
    command -v pfctl >/dev/null 2>&1 || { echo '{"error":"pfctl no disponible"}'; return 1; }
    local rules_file="$SENTINEL_AGENT_STATE_DIR/pf-before.rules"
    if [ ! -f "$rules_file" ]; then
      pfctl -sr > "$rules_file" 2>/dev/null || true
    fi
    {
      echo "pass quick on lo0 all"
      if [ -n "$SENTINEL_SERVER_IP" ]; then
        echo "pass quick proto { tcp, udp } from any to $SENTINEL_SERVER_IP"
        echo "pass quick proto { tcp, udp } from $SENTINEL_SERVER_IP to any"
      fi
      echo "block drop all"
    } | pfctl -f - 2>/dev/null || { echo '{"error":"pfctl no pudo aplicar el aislamiento"}'; return 1; }
    pfctl -e 2>/dev/null || true
    echo '{"applied":true,"isolated":true,"tool":"pfctl"}'
    return 0
  fi
  command -v iptables >/dev/null 2>&1 || { echo '{"error":"iptables no disponible"}'; return 1; }
  iptables -N "$CHAIN" 2>/dev/null || true
  iptables -F "$CHAIN"
  iptables -A "$CHAIN" -i lo -j ACCEPT
  iptables -A "$CHAIN" -o lo -j ACCEPT
  if [ -n "$SENTINEL_SERVER_IP" ]; then
    iptables -A "$CHAIN" -d "$SENTINEL_SERVER_IP" -j ACCEPT
    iptables -A "$CHAIN" -s "$SENTINEL_SERVER_IP" -j ACCEPT
  fi
  iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A "$CHAIN" -j DROP
  iptables -C INPUT -j "$CHAIN" 2>/dev/null || iptables -I INPUT 1 -j "$CHAIN"
  iptables -C OUTPUT -j "$CHAIN" 2>/dev/null || iptables -I OUTPUT 1 -j "$CHAIN"
  echo '{"applied":true,"isolated":true,"chain":"'"$CHAIN"'"}'
}

run_restore() {
  if [ "$SENTINEL_AGENT_LIVE" != "1" ]; then
    echo '{"simulated":true,"isolated":false}'
    return 0
  fi
  if [ "$(uname -s)" = "Darwin" ]; then
    local rules_file="$SENTINEL_AGENT_STATE_DIR/pf-before.rules"
    if command -v pfctl >/dev/null 2>&1; then
      if [ -s "$rules_file" ]; then
        pfctl -f "$rules_file" 2>/dev/null || true
        rm -f "$rules_file"
      else
        pfctl -d 2>/dev/null || true
      fi
    fi
    echo '{"applied":true,"isolated":false,"tool":"pfctl"}'
    return 0
  fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -D INPUT -j "$CHAIN" 2>/dev/null || true
    iptables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
    iptables -F "$CHAIN" 2>/dev/null || true
    iptables -X "$CHAIN" 2>/dev/null || true
  fi
  echo '{"applied":true,"isolated":false}'
}

run_enable_firewall() {
  if [ "$SENTINEL_AGENT_LIVE" != "1" ]; then
    echo '{"simulated":true,"status":"enabled"}'
    return 0
  fi
  if [ "$(uname -s)" = "Darwin" ]; then
    if [ -x /usr/libexec/ApplicationFirewall/socketfilterfw ]; then
      /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on >/dev/null
      echo '{"applied":true,"status":"enabled","tool":"socketfilterfw"}'
      return 0
    fi
    echo '{"error":"socketfilterfw no disponible"}'
    return 1
  fi
  if command -v ufw >/dev/null 2>&1; then
    ufw --force enable
    ufw reload || true
    echo '{"applied":true,"status":"enabled","tool":"ufw"}'
    return 0
  fi
  if command -v firewall-cmd >/dev/null 2>&1; then
    systemctl enable --now firewalld
    echo '{"applied":true,"status":"enabled","tool":"firewalld"}'
    return 0
  fi
  echo '{"error":"no se encontró ufw ni firewalld"}'
  return 1
}

run_update_antivirus() {
  if [ "$SENTINEL_AGENT_LIVE" != "1" ]; then
    echo '{"simulated":true,"status":"active"}'
    return 0
  fi
  if [ "$(uname -s)" = "Darwin" ] && command -v mdatp >/dev/null 2>&1; then
    mdatp definitions update
    echo '{"applied":true,"status":"active","tool":"microsoft-defender"}'
    return 0
  fi
  if command -v freshclam >/dev/null 2>&1; then
    freshclam
    echo '{"applied":true,"status":"active","tool":"clamav"}'
    return 0
  fi
  echo '{"error":"no se encontró freshclam/clamav"}'
  return 1
}

run_scan_vulnerabilities() {
  local upgradable=0
  if [ "$(uname -s)" = "Darwin" ]; then
    upgradable=$(softwareupdate -l 2>/dev/null | grep -c '^[[:space:]]*\*' || true)
  elif command -v apt-get >/dev/null 2>&1; then
    upgradable=$(apt list --upgradable 2>/dev/null | grep -c 'upgradable from' || true)
  elif command -v dnf >/dev/null 2>&1; then
    upgradable=$(dnf check-update -q 2>/dev/null | grep -c '^[a-zA-Z0-9]' || true)
  fi
  printf '{"upgradable_packages":%s,"live":%s}\n' "$upgradable" "$([ "$SENTINEL_AGENT_LIVE" = "1" ] && echo true || echo false)"
}

run_collect_forensics() {
  python3 - <<'PY'
import json, platform, shutil, socket, subprocess, datetime

def run(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=20).stdout.splitlines()[:400]
    except Exception:
        return []

is_macos = platform.system() == "Darwin"
collected_at = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
if is_macos:
    artifacts = [
        {"type": "host_metadata", "collected_at": collected_at, "data": [
            f"hostname={socket.gethostname()}", f"platform={platform.platform()}", f"kernel={platform.release()}",
            f"hardware={run('sysctl -n hw.model 2>/dev/null')[:1]}"
        ]},
        {"type": "process_list", "collected_at": collected_at, "data": run("ps auxww")},
        {"type": "network_connections", "collected_at": collected_at, "data": run("lsof -nP -i 2>/dev/null | head -n 300; netstat -anv -p tcp 2>/dev/null | head -n 200; netstat -anv -p udp 2>/dev/null | head -n 100")},
        {"type": "logged_users", "collected_at": collected_at, "data": run("who; last -n 20")},
        {"type": "open_files", "collected_at": collected_at, "data": run("lsof -nP 2>/dev/null | head -n 200")},
        {"type": "tmp_entries", "collected_at": collected_at, "data": run("find /tmp /private/tmp -maxdepth 2 -type f -print 2>/dev/null | head -n 200")},
        {"type": "auth_logs", "collected_at": collected_at, "data": run("log show --last 30m --style compact --predicate 'process == \"sudo\" OR process == \"sshd\" OR process == \"login\"' 2>/dev/null | tail -n 200")},
        {"type": "launch_agents", "collected_at": collected_at, "data": run("ls -la /Library/LaunchAgents /Library/LaunchDaemons ~/Library/LaunchAgents 2>/dev/null; plutil -p /Library/LaunchDaemons/*.plist 2>/dev/null | head -n 200")},
        {"type": "accounts_and_keys", "collected_at": collected_at, "data": run("dscl . -list /Users 2>/dev/null | head -n 100; echo '--- sudoers ---'; grep -Rhv '^#' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -n 100; echo '--- authorized_keys ---'; find /Users /var/root -maxdepth 4 -name authorized_keys -type f -exec sh -c 'echo \"== $1 ==\"; cat \"$1\"' _ {} \\; 2>/dev/null | head -n 200")},
        {"type": "mounts", "collected_at": collected_at, "data": run("mount")},
        {"type": "kernel_extensions", "collected_at": collected_at, "data": run("kmutil showloaded 2>/dev/null | head -n 200 || kextstat 2>/dev/null | head -n 200")},
        {"type": "quarantine_events", "collected_at": collected_at, "data": run("log show --last 1h --style compact --predicate 'subsystem == \"com.apple.quarantine\"' 2>/dev/null | tail -n 100")},
        {"type": "disk_layout", "collected_at": collected_at, "data": run("diskutil list 2>/dev/null; df -h 2>/dev/null")},
        {"type": "memory_overview", "collected_at": collected_at, "data": run("vm_stat 2>/dev/null | head -n 80; sysctl vm.swapusage 2>/dev/null")},
    ]
    tool_names = ["python3", "curl", "ps", "pkill", "lsof", "netstat", "pfctl", "socketfilterfw", "diskutil", "log", "plutil", "kmutil", "mdatp", "clamscan", "freshclam", "dcfldd", "fls", "mmls", "icat", "avml", "volatility3"]
else:
    artifacts = [
        {"type": "host_metadata", "collected_at": collected_at, "data": [
            f"hostname={socket.gethostname()}", f"platform={platform.platform()}", f"kernel={platform.release()}"
        ]},
        {"type": "process_list", "collected_at": collected_at, "data": run("ps auxww")},
        {"type": "network_connections", "collected_at": collected_at, "data": run("ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null")},
        {"type": "logged_users", "collected_at": collected_at, "data": run("who; last -n 20")},
        {"type": "open_files", "collected_at": collected_at, "data": run("lsof -nP 2>/dev/null | head -n 200")},
        {"type": "tmp_entries", "collected_at": collected_at, "data": run("find /tmp -maxdepth 2 -type f -printf '%TY-%Tm-%TdT%TH:%TM %p\\n' 2>/dev/null | head -n 200")},
        {"type": "auth_logs", "collected_at": collected_at, "data": run("for f in /var/log/auth.log /var/log/secure /var/log/syslog; do [ -r \"$f\" ] && echo \"== $f ==\" && tail -n 200 \"$f\"; done")},
        {"type": "cron_jobs", "collected_at": collected_at, "data": run("crontab -l 2>/dev/null; cat /etc/crontab 2>/dev/null; ls -la /etc/cron.* 2>/dev/null")},
        {"type": "accounts_and_keys", "collected_at": collected_at, "data": run("cat /etc/passwd 2>/dev/null; echo '--- sudoers ---'; grep -Rhv '^#' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -n 100; echo '--- authorized_keys ---'; find /root /home -maxdepth 3 -name authorized_keys -type f -exec sh -c 'echo \"== $1 ==\"; cat \"$1\"' _ {} \\; 2>/dev/null | head -n 200")},
        {"type": "mounts", "collected_at": collected_at, "data": run("cat /proc/mounts 2>/dev/null | head -n 100")},
        {"type": "kernel_modules", "collected_at": collected_at, "data": run("lsmod 2>/dev/null | head -n 200")},
        {"type": "pid1_environment", "collected_at": collected_at, "data": run("tr '\\0' '\\n' < /proc/1/environ 2>/dev/null | head -n 100")},
        {"type": "disk_layout", "collected_at": collected_at, "data": run("lsblk -a -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS 2>/dev/null || df -hT 2>/dev/null; cat /proc/partitions 2>/dev/null | head -n 100")},
        {"type": "memory_overview", "collected_at": collected_at, "data": run("head -n 80 /proc/meminfo 2>/dev/null; echo '--- maps pid1 ---'; head -n 80 /proc/1/maps 2>/dev/null")},
    ]
    tool_names = ["python3", "curl", "ps", "pkill", "ss", "netstat", "lsof", "find", "lsblk", "iptables", "nft", "ufw", "firewall-cmd", "clamscan", "freshclam", "dcfldd", "dc3dd", "fls", "mmls", "icat", "avml", "volatility3", "vol"]
artifacts.append({
    "type": "tool_inventory",
    "collected_at": collected_at,
    "data": [f"{name}={shutil.which(name) or 'MISSING'}" for name in tool_names],
})
print(json.dumps({
    "metadata": {"hostname": socket.gethostname(), "collected_at": collected_at, "artifact_count": len(artifacts)},
    "artifacts": artifacts,
}))
PY
}

run_kill_process() {
  local args_json="$1"
  local target
  target=$(python3 -c 'import json,sys; a=json.loads(sys.argv[1] or "{}"); print(a.get("pid") or a.get("name") or "")' "$args_json")
  if [ -z "$target" ]; then
    echo '{"error":"args.pid o args.name requerido"}'
    return 1
  fi
  if [ "$SENTINEL_AGENT_LIVE" != "1" ]; then
    echo '{"simulated":true,"target":'"$(json_escape "$target")"'}'
    return 0
  fi
  if [[ "$target" =~ ^[0-9]+$ ]]; then
    kill -TERM "$target" 2>/dev/null || kill -KILL "$target" 2>/dev/null || true
  else
    pkill -f -- "$target" || true
  fi
  echo '{"applied":true,"target":'"$(json_escape "$target")"'}'
}

merge_state_into_result() {
  local state_json="$1"
  printf '%s\n%s\n' "${2:-{\}}" "$state_json" | python3 -c '
import json, sys
result = json.loads(sys.stdin.readline())
state = json.loads(sys.stdin.readline())
result["controls"] = state.get("controls", [])
result["hardening"] = state.get("hardening", [])
print(json.dumps(result))
'
}

execute_and_ack() {
  local command_json="$1"
  local command_id command_type command_args output status result_payload
  command_id=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "$command_json")
  command_type=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["command_type"])' "$command_json")
  command_args=$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1]).get("args", {})))' "$command_json")
  status="completed"
  output="{}"
  case "$command_type" in
    isolate_network) output=$(run_isolate) || status="failed" ;;
    restore_network) output=$(run_restore) || status="failed" ;;
    enable_firewall) output=$(run_enable_firewall) || status="failed" ;;
    update_antivirus) output=$(run_update_antivirus) || status="failed" ;;
    scan_vulnerabilities) output=$(run_scan_vulnerabilities) || status="failed" ;;
    collect_forensics) output=$(run_collect_forensics) || status="failed" ;;
    kill_process) output=$(run_kill_process "$command_args") || status="failed" ;;
    run_hardening)
      local state_json
      state_json=$(collect_state)
      output=$(printf '%s' "$state_json" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(json.dumps({"controls":s["controls"],"hardening":s["hardening"]}))')
      ;;
    *)
      output='{"error":"comando no soportado por el agente"}'
      status="failed"
      ;;
  esac
  # Si el comando modificó firewall/antivirus, refrescamos controles y hardening.
  case "$command_type" in
    enable_firewall|update_antivirus)
      if [ "$status" = "completed" ]; then
        local state_json
        state_json=$(collect_state)
        output=$(printf '%s\n%s\n' "$output" "$state_json" | python3 -c '
import json, sys
result = json.loads(sys.stdin.readline())
state = json.loads(sys.stdin.readline())
result["controls"] = state.get("controls", [])
result["hardening"] = state.get("hardening", [])
print(json.dumps(result))
')
      fi
      ;;
  esac
  if ! printf '%s' "$output" | python3 -c 'import json,sys; json.load(sys.stdin)' >/dev/null 2>&1; then
    output=$(printf '%s' "$output" | python3 -c 'import json,sys; print(json.dumps({"output": sys.stdin.read(), "controls": [], "hardening": []}))')
  fi
  result_payload=$(printf '%s' "$output" | python3 -c 'import json,sys; print(json.dumps({"status": sys.argv[1], "result": json.loads(sys.stdin.read())}))' "$status")
  log "comando $command_type ($command_id) -> $status"
  printf '%s' "$result_payload" | curl -fsS -X POST "$SENTINEL_URL/api/agents/commands/$command_id/ack" \
    -H "Authorization: Bearer $AGENT_TOKEN" \
    -H "Content-Type: application/json" \
    --data-binary @- >/dev/null
}

checkin_once() {
  local state_json payload response
  state_json=$(collect_state)
  payload=$(printf '%s' "$state_json" | python3 -c '
import json, sys
state = json.load(sys.stdin)
payload = {
  "ip": state.get("ip", ""),
  "os": state.get("os", ""),
  "metrics": state.get("metrics", {}),
  "controls": state.get("controls", []),
  "hardening": state.get("hardening", []),
}
print(json.dumps(payload))
')
  response=$(curl -fsS -X POST "$SENTINEL_URL/api/agents/checkin" \
    -H "Authorization: Bearer $AGENT_TOKEN" \
    -H "Content-Type: application/json" \
    --data "$payload")
  local isolated
  isolated=$(python3 -c 'import json,sys; print("true" if json.loads(sys.stdin.read()).get("isolated") else "false")' <<<"$response")
  log "check-in ok (isolated=$isolated)"
  local commands
  commands=$(python3 -c '
import json, sys
data = json.loads(sys.stdin.read())
for command in data.get("commands", []):
    print(json.dumps(command))
' <<<"$response")
  local command_json
  while IFS= read -r command_json; do
    [ -z "$command_json" ] && continue
    execute_and_ack "$command_json"
  done <<<"$commands"
}

if [ "$ONCE" = "1" ]; then
  checkin_once
else
  while true; do
    if ! checkin_once; then
      log "check-in falló; reintentando en ${SENTINEL_AGENT_INTERVAL}s"
    fi
    sleep "$SENTINEL_AGENT_INTERVAL"
  done
fi
