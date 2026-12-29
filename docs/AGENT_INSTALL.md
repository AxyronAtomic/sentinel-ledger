# Instalación y firma del agente Sentinel Ledger

El agente es un contrato HTTP ligero (`POST /api/agents/checkin`,
`POST /api/agents/commands/:id/ack`) implementado como scripts para Linux,
macOS y Windows. Funciona en **modo simulación** por defecto; las acciones
reales sobre el host requieren `SENTINEL_AGENT_LIVE=1` y privilegios de
administrador/root.

## Linux (systemd)

```bash
sudo ./scripts/install-sentinel-agent.sh \
  --server https://sentinel.example --token agt_... \
  --server-ip 203.0.113.10 \
  --sha256 "$(awk '{print $1}' SHA256SUMS | head -n1)"
```

- Instala `/usr/local/bin/sentinel-agent` y `sentinel-agent.service`.
- **Instala automáticamente las dependencias del host** con
  `scripts/install-agent-tools.sh` (perfil `forensics` por defecto; usa
  `--tools-profile minimal|standard|forensics` o `--skip-tools` para cambiar).
- Guarda `/etc/sentinel-agent/agent.env` con permisos `0600`.
- Aislamiento LIVE con `iptables` (cadena `SENTINEL_ISOLATE`).
- Firma/checksum: `--sha256`, `--signature FIRMA`, `--key PUBKEY`,
  `--require-signature` usan `scripts/verify-agent-artifact.sh`.

## macOS (LaunchDaemon)

```bash
sudo ./scripts/install-sentinel-agent-macos.sh \
  --server https://sentinel.example --token agt_... \
  --server-ip 203.0.113.10 --sha256 "<sha256>"
```

- Instala `/usr/local/bin/sentinel-agent` y
  `/Library/LaunchDaemons/com.sentinel.ledger.agent.plist`.
- Ejecuta la instalación automática de herramientas (`--tools-profile`,
  `--skip-tools`); en macOS usa herramientas nativas y Homebrew si está
  instalado (si no hay Homebrew, verifica python3/curl y avisa de `dcfldd`/`sleuthkit`).
- Guarda `/etc/sentinel-agent/agent.env` con permisos `0600` (root:wheel).
- Métricas vía `sysctl`/`vm_stat`; firewall vía `socketfilterfw`.
- Aislamiento LIVE con `pfctl` (guarda el ruleset previo en
  `/var/lib/sentinel-agent/pf-before.rules` y lo restaura con `restore_network`).
- Antivirus: Microsoft Defender (`mdatp`) o ClamAV; XProtect se reporta si está
  presente. La recolección forense usa `ps`, `lsof`, `netstat`, `log show`,
  LaunchAgents/Daemons, cuentas/llaves y extensiones del kernel de macOS.

## Windows (PowerShell 5.1+)

```powershell
.\install-sentinel-agent.ps1 -ServerUrl https://sentinel.example -Token agt_... `
  -ServerIp 203.0.113.10 -ExpectedSha256 "<sha256>" -RequireSignature
```

- Copia `sentinel-agent.ps1` a `%ProgramData%\SentinelAgent`.
- Ejecuta `install-agent-tools.ps1` (perfil `-ToolsProfile forensics` por
  defecto; `-SkipTools` lo omite), verifica los módulos de Windows
  (Firewall/NetTCP/Disco/Eventos/Defender), actualiza firmas de Defender si es
  posible e instala Sysinternals vía winget/choco en perfil forense si existe
  gestor de paquetes.
- Escribe `agent.env` con ACL restringida a SYSTEM/Administradores (sin herencia).
- Registra la tarea programada `SentinelAgent` al inicio como `SYSTEM`
  (PowerShell/scheduled task; no es un servicio binario nativo).
- Aislamiento LIVE: guarda el estado de perfiles de Windows Firewall en
  `firewall-before.json`, activa bloqueo por defecto entrante/saliente y añade
  reglas de allow para loopback, DHCP y la IP del servidor Sentinel.
  `restore_network` elimina las reglas y restaura los perfiles previos.
- Comandos soportados: `isolate_network`, `restore_network`, `enable_firewall`,
  `update_antivirus`, `scan_vulnerabilities`, `collect_forensics`,
  `kill_process`, `run_hardening`.
- `collect_forensics` en Windows recopila procesos, conexiones TCP/UDP,
  usuarios, servicios, tareas programadas, eventos de seguridad recientes
  (4624/4625/4672/4688), usuarios locales, autoruns de registro, estado de
  Defender y volúmenes.

## Instalación automática de herramientas del agente

Los instaladores llaman automáticamente a `scripts/install-agent-tools.sh`
(Linux/macOS) o `scripts/install-agent-tools.ps1` (Windows). También pueden
ejecutarse solos (los instaladores Unix requieren root):

```bash
sudo ./scripts/install-agent-tools.sh --profile forensics
./scripts/install-agent-tools.sh --dry-run --profile standard
```

Perfiles:

| Perfil | Linux/macOS | Windows |
|---|---|---|
| `minimal` | `python3`, `curl`, `ca-certificates` | Verifica PowerShell/JSON/CIM básicos |
| `standard` | runtime + `procps`, `psmisc`, `iproute2`, `net-tools`, `lsof`, `findutils`, `util-linux`, `iptables`, `file`, `xxd`, `binutils`, `clamav`, `ufw`/`firewalld` (según distro) | Módulos de Firewall/NetTCP/Disco/Eventos/Defender y firmas Defender |
| `forensics` (por defecto) | Todo `standard` + `dcfldd`, `dc3dd`, `sleuthkit` (`fls`/`mmls`/`icat`) y, en macOS con Homebrew, `dcfldd`/`sleuthkit`/`xxd` | Todo lo anterior + Sysinternals Suite vía `winget`/`choco` si está disponible |

- La instalación es **best-effort y verificable**: si un paquete opcional no
  existe en el repositorio de la distro se registra como ausente y continúa; solo
  falla si faltan `python3` o `curl` (runtime obligatorio del agente) o
  componentes requeridos de Windows.
- El manifiesto de herramientas queda en
  `/var/lib/sentinel-agent/tools-installed.txt` (Linux/macOS) o
  `%ProgramData%\SentinelAgent\tools-installed.txt` (Windows), y el comando
  `collect_forensics` incluye un artefacto `tool_inventory` con las herramientas
  detectadas (incluye `dcfldd`, `dc3dd`, `sleuthkit`, `avml`, `clamav`, etc.).
- **AVML (memoria Linux x86_64)**: no se descarga de internet sin verificación.
  Si configuras `AVML_URL` y `AVML_SHA256` (hash SHA-256 esperado), el perfil
  `forensics` descarga el binario, verifica el hash y lo instala en
  `/usr/local/bin/avml`; si falta el hash no se instala y se reporta ausente.
- **Vulnerabilidades/cifrado**: `volatility3` no está en todos los repositorios;
  si no está disponible queda como ausente en el manifiesto/inventario. Las
  herramientas de adquisición de disco (`dcfldd`/`dc3dd`) y `sleuthkit` se
  instalan automáticamente cuando la distro las ofrece.

## Artefactos, checksums y firma

```bash
./scripts/build-agent-artifacts.sh      # dist/agents/*.tar.gz, *.zip, SHA256SUMS
./scripts/sign-agent-artifacts.sh       # requiere GPG_PRIVATE_KEY (o --allow-unsigned)
./scripts/verify-agent-artifact.sh dist/agents/sentinel-agent-1.3.0-unix.tar.gz
```

- `build-agent-artifacts.sh` empaqueta agentes, instaladores, `install-agent-tools.*` y checksums SHA-256 deterministas; **no firma**.
- `sign-agent-artifacts.sh` firma con GPG (`GPG_PRIVATE_KEY`) o minisign
  (`MINISIGN_SECRET_KEY_FILE`). Sin clave falla de forma explícita salvo
  `--allow-unsigned`, que indica claramente que el artefacto no está firmado.
- Windows Authenticode: `scripts/sign-windows.ps1` usa
  `WINDOWS_CERTIFICATE_PFX_BASE64`/`WINDOWS_CERTIFICATE_PASSWORD` y valida
  `Set-AuthenticodeSignature`; sin certificado falla salvo `-AllowUnsigned`.
- macOS: `scripts/sign-macos-agent.sh` crea un `.pkg` con `pkgbuild --sign`
  usando una identidad `Developer ID Installer` (`APPLE_SIGNING_IDENTITY` o
  `APPLE_CERTIFICATE_P12_BASE64`/`APPLE_CERTIFICATE_PASSWORD`) y, si se
  configuran `APPLE_NOTARY_*`, lo notariza con `notarytool`/`stapler`. Sin
  identidad falla salvo `--allow-unsigned` (`.pkg` sin firma ni notarización).
- `.github/workflows/release-agents.yml` construye artefactos y ejecuta los
  pasos de firma solo cuando los secretos correspondientes están configurados;
  si faltan, publica artefactos **sin firma** y lo indica en el resumen del run.
- En este repositorio no hay certificados ni claves de firma configurados: los
  pasos de firma están implementados y probados localmente en su lógica de
  rechazo/verificación, pero los binarios/paquetes firmados reales requieren
  aportar esos secretos en CI o en el entorno de release.
