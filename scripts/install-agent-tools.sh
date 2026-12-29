#!/usr/bin/env bash
# Instalación automática de dependencias del agente Sentinel Ledger (Linux/macOS).
# Perfiles:
#   minimal   -> runtime básico (python3, curl, ca-certificates)
#   standard  -> runtime + firewall, red, forense volátil, antivirus (ClamAV) y utilidades
#   forensics -> standard + herramientas de adquisición/análisis de disco (dcfldd/dc3dd/sleuthkit)
# No instala binarios de memoria (AVML) sin verificación: si defines AVML_URL y
# AVML_SHA256 en Linux x86_64, descarga y verifica el SHA-256 antes de instalar.
set -euo pipefail

PROFILE="${SENTINEL_AGENT_TOOLS_PROFILE:-forensics}"
DRY_RUN=0
SKIP_UPDATE=0
ALLOW_MISSING_REQUIRED=0
AVML_URL="${AVML_URL:-}"
AVML_SHA256="${AVML_SHA256:-}"
MANIFEST_FILE="${SENTINEL_AGENT_TOOLS_MANIFEST:-/var/lib/sentinel-agent/tools-installed.txt}"

usage() {
  cat <<'USAGE'
Uso: install-agent-tools.sh [opciones]
  --profile minimal|standard|forensics   Perfil de herramientas (por defecto forensics)
  --dry-run                              Muestra qué instalaría sin modificar el sistema
  --skip-package-update                  No ejecutar apt-get update/dnf makecache
  --allow-missing-required               No fallar si faltan python3/curl tras intentar instalar
  --manifest PATH                        Ruta del manifiesto (por defecto /var/lib/sentinel-agent/tools-installed.txt)
  -h, --help                             Mostrar ayuda
Variables opcionales:
  AVML_URL, AVML_SHA256  Descarga verificada de AVML para memoria Linux x86_64
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-package-update) SKIP_UPDATE=1; shift ;;
    --allow-missing-required) ALLOW_MISSING_REQUIRED=1; shift ;;
    --manifest) MANIFEST_FILE="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Argumento desconocido: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$PROFILE" in
  minimal|standard|forensics) ;;
  *) echo "--profile inválido; usa minimal, standard o forensics" >&2; exit 2 ;;
esac

OS="$(uname -s)"
if [ "$DRY_RUN" != "1" ] && [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO=(sudo)
  else
    echo "Se requieren permisos root (o sudo) para instalar herramientas" >&2
    exit 1
  fi
else
  SUDO=()
fi

log() {
  printf '[sentinel-tools] %s\n' "$*"
}

warn() {
  printf '[sentinel-tools] AVISO: %s\n' "$*" >&2
}

run_cmd() {
  if [ "$DRY_RUN" = "1" ]; then
    printf '[sentinel-tools] DRY-RUN:'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "${SUDO[@]}" "$@"
}

command_exists() {
  command -v "$1" >/dev/null 2>&1
}

install_apt() {
  local packages=("$@")
  [ "${#packages[@]}" -gt 0 ] || return 0
  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=a
  if [ "$SKIP_UPDATE" != "1" ] && command_exists apt-get; then
    run_cmd apt-get update -qq || warn "apt-get update falló; se continúa con los índices locales"
  fi
  if ! run_cmd apt-get install -y --no-install-recommends "${packages[@]}"; then
    warn "instalación en lote falló; reintentando paquete por paquete (los no disponibles se omiten)"
    local pkg
    for pkg in "${packages[@]}"; do
      run_cmd apt-get install -y --no-install-recommends "$pkg" || warn "no se pudo instalar paquete apt: $pkg"
    done
  fi
}

install_dnf_like() {
  local manager="$1"
  shift
  local packages=("$@")
  [ "${#packages[@]}" -gt 0 ] || return 0
  if [ "$SKIP_UPDATE" != "1" ]; then
    run_cmd "$manager" makecache -q || true
  fi
  if ! run_cmd "$manager" install -y "${packages[@]}"; then
    warn "instalación en lote con $manager falló; reintentando paquete por paquete"
    local pkg
    for pkg in "${packages[@]}"; do
      run_cmd "$manager" install -y "$pkg" || warn "no se pudo instalar paquete $manager: $pkg"
    done
  fi
}

install_pacman() {
  local packages=("$@")
  [ "${#packages[@]}" -gt 0 ] || return 0
  run_cmd pacman -Sy --noconfirm --needed "${packages[@]}" \
    || warn "instalación con pacman falló parcialmente"
}

install_zypper() {
  local packages=("$@")
  [ "${#packages[@]}" -gt 0 ] || return 0
  run_cmd zypper --non-interactive --no-gpg-checks install -y "${packages[@]}" \
    || warn "instalación con zypper falló parcialmente"
}

install_apk() {
  local packages=("$@")
  [ "${#packages[@]}" -gt 0 ] || return 0
  if [ "$SKIP_UPDATE" != "1" ]; then
    run_cmd apk update || true
  fi
  run_cmd apk add --no-cache "${packages[@]}" || warn "instalación con apk falló parcialmente"
}

install_brew() {
  local packages=("$@")
  [ "${#packages[@]}" -gt 0 ] || return 0
  if [ "$DRY_RUN" = "1" ]; then
    printf '[sentinel-tools] DRY-RUN: brew install'
    printf ' %q' "${packages[@]}"
    printf '\n'
    return 0
  fi
  local brew_bin
  brew_bin="$(command -v brew || true)"
  [ -n "$brew_bin" ] || { [ -x /opt/homebrew/bin/brew ] && brew_bin=/opt/homebrew/bin/brew; }
  [ -n "$brew_bin" ] || { [ -x /usr/local/bin/brew ] && brew_bin=/usr/local/bin/brew; }
  [ -n "$brew_bin" ] || { warn "brew no encontrado"; return 0; }
  if [ "$(id -u)" -eq 0 ]; then
    # Homebrew se niega a ejecutarse como root; ejecutar como el usuario que invocó sudo.
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
      sudo -u "$SUDO_USER" -H "$brew_bin" install "${packages[@]}" \
        || warn "brew install falló parcialmente: ${packages[*]}"
      return 0
    fi
    warn "Homebrew no se ejecuta como root; instala manualmente con un usuario: brew install ${packages[*]}"
    return 0
  fi
  "$brew_bin" install "${packages[@]}" || warn "brew install falló parcialmente: ${packages[*]}"
}

if [ "$OS" = "Darwin" ]; then
  log "macOS detectado; verificando herramientas base"
  BASE_PKGS=()
  if command_exists brew; then
    if [ "$PROFILE" != "minimal" ]; then
      command_exists python3 || BASE_PKGS+=("python")
      command_exists lsof || BASE_PKGS+=("lsof")
      command_exists nc || BASE_PKGS+=("netcat")
      if [ "$PROFILE" = "forensics" ]; then
        command_exists dcfldd || BASE_PKGS+=("dcfldd")
        command_exists fls || BASE_PKGS+=("sleuthkit")
        command_exists xxd || BASE_PKGS+=("xxd")
      fi
    fi
    if [ "${#BASE_PKGS[@]}" -gt 0 ]; then
      install_brew "${BASE_PKGS[@]}"
    fi
  else
    warn "Homebrew no está instalado; se usan las herramientas nativas de macOS (python3/curl/lsof/pfctl/socketfilterfw/diskutil). Para dcfldd/sleuthkit instala Homebrew o esos binarios manualmente."
  fi
else
  if command_exists apt-get; then
    PKGS=(python3 curl ca-certificates)
    if [ "$PROFILE" != "minimal" ]; then
      PKGS+=(procps psmisc iproute2 net-tools lsof findutils util-linux iptables file xxd binutils clamav ufw)
    fi
    if [ "$PROFILE" = "forensics" ]; then
      PKGS+=(dcfldd dc3dd sleuthkit)
    fi
    log "Instalando herramientas con apt-get (perfil $PROFILE): ${PKGS[*]}"
    install_apt "${PKGS[@]}"
  elif command_exists dnf; then
    PKGS=(python3 curl ca-certificates)
    if [ "$PROFILE" != "minimal" ]; then
      PKGS+=(procps-ng psmisc iproute net-tools lsof findutils util-linux iptables file xxd binutils clamav firewalld)
    fi
    if [ "$PROFILE" = "forensics" ]; then
      PKGS+=(dcfldd dc3dd sleuthkit)
    fi
    log "Instalando herramientas con dnf (perfil $PROFILE): ${PKGS[*]}"
    install_dnf_like dnf "${PKGS[@]}"
  elif command_exists yum; then
    PKGS=(python3 curl ca-certificates)
    if [ "$PROFILE" != "minimal" ]; then
      PKGS+=(procps-ng psmisc iproute net-tools lsof findutils util-linux iptables file xxd binutils clamav firewalld)
    fi
    if [ "$PROFILE" = "forensics" ]; then
      PKGS+=(dcfldd dc3dd sleuthkit)
    fi
    log "Instalando herramientas con yum (perfil $PROFILE): ${PKGS[*]}"
    install_dnf_like yum "${PKGS[@]}"
  elif command_exists pacman; then
    PKGS=(python3 curl ca-certificates)
    if [ "$PROFILE" != "minimal" ]; then
      PKGS+=(procps-ng psmisc iproute2 net-tools lsof findutils util-linux iptables file xxd binutils clamav)
    fi
    if [ "$PROFILE" = "forensics" ]; then
      PKGS+=(dcfldd sleuthkit)
    fi
    log "Instalando herramientas con pacman (perfil $PROFILE): ${PKGS[*]}"
    install_pacman "${PKGS[@]}"
  elif command_exists zypper; then
    PKGS=(python3 curl ca-certificates)
    if [ "$PROFILE" != "minimal" ]; then
      PKGS+=(procps psmisc iproute2 net-tools lsof findutils util-linux iptables file xxd binutils clamav firewalld)
    fi
    if [ "$PROFILE" = "forensics" ]; then
      PKGS+=(dcfldd dc3dd sleuthkit)
    fi
    log "Instalando herramientas con zypper (perfil $PROFILE): ${PKGS[*]}"
    install_zypper "${PKGS[@]}"
  elif command_exists apk; then
    PKGS=(python3 curl ca-certificates)
    if [ "$PROFILE" != "minimal" ]; then
      PKGS+=(procps psmisc iproute2 net-tools lsof findutils util-linux iptables file xxd binutils clamav)
    fi
    if [ "$PROFILE" = "forensics" ]; then
      PKGS+=(dcfldd sleuthkit)
    fi
    log "Instalando herramientas con apk (perfil $PROFILE): ${PKGS[*]}"
    install_apk "${PKGS[@]}"
  else
    warn "No se detectó gestor de paquetes compatible; se verificarán las herramientas existentes"
  fi
fi

# AVML opcional (memoria Linux x86_64) solo con URL + SHA-256 explícitos.
if [ "$PROFILE" = "forensics" ] && [ "$(uname -s)" = "Linux" ] && [ "$(uname -m)" = "x86_64" ] && ! command_exists avml; then
  if [ -n "$AVML_URL" ] && [ -n "$AVML_SHA256" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      log "DRY-RUN: descargaría AVML desde $AVML_URL y verificaría SHA-256 $AVML_SHA256"
    else
      AVML_TMP="$(mktemp)"
      if curl -fsSL --max-time 120 "$AVML_URL" -o "$AVML_TMP"; then
        ACTUAL_SHA="$(sha256sum "$AVML_TMP" | awk '{print $1}')"
        if [ "$ACTUAL_SHA" = "$(printf '%s' "$AVML_SHA256" | tr 'A-F' 'a-f')" ]; then
          install -D -m 0755 "$AVML_TMP" /usr/local/bin/avml
          log "AVML instalado y verificado en /usr/local/bin/avml"
        else
          warn "SHA-256 de AVML no coincide (esperado $AVML_SHA256, actual $ACTUAL_SHA); no se instala"
        fi
      else
        warn "No se pudo descargar AVML desde $AVML_URL"
      fi
      rm -f "$AVML_TMP"
    fi
  else
    log "AVML no configurado; define AVML_URL y AVML_SHA256 para descarga verificada (el agente reportará avml como ausente)"
  fi
fi

if [ "$DRY_RUN" = "1" ]; then
  log "DRY-RUN completado; no se modificó el sistema"
  exit 0
fi

REQUIRED=(python3 curl)
MISSING_REQUIRED=()
for tool in "${REQUIRED[@]}"; do
  command_exists "$tool" || MISSING_REQUIRED+=("$tool")
done
if [ "${#MISSING_REQUIRED[@]}" -gt 0 ] && [ "$ALLOW_MISSING_REQUIRED" != "1" ]; then
  echo "ERROR: faltan dependencias obligatorias del agente: ${MISSING_REQUIRED[*]}" >&2
  exit 1
fi

TOOLS=(python3 curl ps pkill ss netstat lsof find lsblk iptables nft ufw firewall-cmd clamscan freshclam dcfldd dc3dd fls mmls icat avml volatility3 volctl pfctl socketfilterfw diskutil)
if [ "$PROFILE" = "minimal" ]; then
  TOOLS=(python3 curl)
fi
MANIFEST_LINES=()
PRESENT=()
MISSING=()
for tool in "${TOOLS[@]}"; do
  if command_exists "$tool"; then
    path="$(command -v "$tool")"
    PRESENT+=("$tool=$path")
    MANIFEST_LINES+=("$tool=$path")
    log "OK $tool -> $path"
  else
    MISSING+=("$tool")
    MANIFEST_LINES+=("$tool=MISSING")
  fi
done
log "Herramientas presentes: ${#PRESENT[@]}; ausentes/opcionales: ${#MISSING[@]}"
if [ "${#MISSING[@]}" -gt 0 ]; then
  log "Ausentes (pueden no estar disponibles en este SO/repositorio): ${MISSING[*]}"
fi
if [ -n "$MANIFEST_FILE" ]; then
  if mkdir -p "$(dirname "$MANIFEST_FILE")" 2>/dev/null && {
    printf 'profile=%s\n' "$PROFILE"
    printf '%s\n' "${MANIFEST_LINES[@]}"
  } > "$MANIFEST_FILE" 2>/dev/null; then
    log "Manifiesto de herramientas escrito en $MANIFEST_FILE"
  else
    warn "No se pudo escribir el manifiesto en $MANIFEST_FILE"
  fi
fi
log "TOOLS_INSTALL_OK profile=$PROFILE present=${#PRESENT[@]} missing=${#MISSING[@]}"
