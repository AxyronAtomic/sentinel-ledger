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

## Artefactos, checksums y firma

```bash
./scripts/build-agent-artifacts.sh      # dist/agents/*.tar.gz, *.zip, SHA256SUMS
./scripts/sign-agent-artifacts.sh       # requiere GPG_PRIVATE_KEY (o --allow-unsigned)
./scripts/verify-agent-artifact.sh dist/agents/sentinel-agent-1.2.0-unix.tar.gz
```

- `build-agent-artifacts.sh` genera checksums SHA-256 deterministas; **no firma**.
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
