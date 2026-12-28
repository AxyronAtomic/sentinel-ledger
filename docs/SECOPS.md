# Sentinel Ledger SecOps — Monitorización, detección, respuesta, hunting, forense, protección, threat intel, hardening y SOAR

## 1. Monitorización
- Inventario de activos (`POST /api/assets`, `GET /api/assets/:id`) con hostname, IP, SO, criticidad, etiquetas y token de agente (`agt_...`).
- Agente: `POST /api/agents/checkin` con `Authorization: Bearer agt_...`; reporta heartbeat, métricas CPU/memoria/disco, telemetría, controles, hardening, muestras de métricas (`metric_samples`) y pares descubiertos (`discovered_assets`).
- `POST /api/monitor-targets` crea sondas HTTP con intervalo configurable; el job `monitoring.run` las comprueba, marca `online/offline` y crea incidentes `[MONITOREO]` al caer.
- Activos sin heartbeat > 5 min pasan a `offline` y generan incidente.
- Resumen: `GET /api/monitoring/overview`; ejecución manual `POST /api/monitoring/run`.

### Agente oficial Linux
- Script de referencia: `scripts/sentinel-agent.sh`.
- Recoge métricas básicas, controles y hardening del host, ejecuta comandos en check-in y confirma con `POST /api/agents/commands/:id/ack`.
- **Modo seguro por defecto**: sin `SENTINEL_AGENT_LIVE=1` solo simula acciones destructivas y reporta estado.
- Uso:
  ```bash
  AGENT_TOKEN=agt_... SENTINEL_URL=https://sentinel.example ./scripts/sentinel-agent.sh --once
  # producción (requiere privilegios para iptables/ufw):
  AGENT_TOKEN=agt_... SENTINEL_URL=https://sentinel.example \
    SENTINEL_AGENT_LIVE=1 SENTINEL_SERVER_IP=203.0.113.10 ./scripts/sentinel-agent.sh
  ```
- Variables: `SENTINEL_URL`, `AGENT_TOKEN`, `SENTINEL_AGENT_INTERVAL`, `SENTINEL_AGENT_LIVE`, `SENTINEL_AGENT_STATE_DIR`, `SENTINEL_SERVER_IP`, `SENTINEL_AGENT_ENV_FILE`.
- **Servicio systemd**: `scripts/sentinel-agent.service` y `scripts/install-sentinel-agent.sh` instalan el agente en `/usr/local/bin/sentinel-agent`, guardan la configuración en `/etc/sentinel-agent/agent.env` (permisos `0600`), habilitan `sentinel-agent.service` con `Restart=always` y estado en `/var/lib/sentinel-agent`. Ejemplo:
  ```bash
  sudo ./scripts/install-sentinel-agent.sh --server https://sentinel.example \
    --token agt_... --server-ip 203.0.113.10 --interval 30
  # añade --live para ejecución real de firewall/aislamiento
  ```
- `./scripts/sentinel-agent.sh --version` informa la versión del agente; `--help` muestra variables y uso.

## 2. Detección
- Reglas propias (`GET/POST/DELETE /api/detection-rules`) con `event_type`, campo (columnas de telemetría o `raw.*`), operador (`contains`, `equals`, `prefix`, `suffix`, `regex`, `gt`, `lt`), severidad y técnica MITRE.
- Importación Sigma: `POST /api/detection-rules/import-sigma` acepta YAML (`text/yaml`/`text/plain`) o JSON `{"sigma_yaml": "..."}`. Mapea campos/operadores/logsource y técnicas ATT&CK, y expande selecciones/listas en reglas de detección.
- Telemetría directa `POST /api/telemetry/events` o vía agente.
- Al coincidir una regla se crea incidente `[DETECCIÓN]`, veredicto `ataque_confirmado`, evidencia y contención según política.

## 3. Respuesta a incidentes
- Contención automática (`enforce`): cuarentena del incidente, bloqueo de IP pública, aislamiento del activo (`isolated=true`, comando `isolate_network` al agente), desactivación opcional de usuario y eventos `security.verdict`/`security.containment`.
- Comandos al agente: `isolate_network`, `restore_network`, `enable_firewall`, `update_antivirus`, `scan_vulnerabilities`, `collect_forensics`, `kill_process`, `run_hardening` vía `POST /api/assets/:id/commands`; el agente los recibe en su check-in y confirma en `POST /api/agents/commands/:id/ack`.
- Historial de acciones: `GET /api/incidents/:id/containment`.

## 4. Threat Hunting
- `POST /api/hunts/run` consulta la telemetría por activo, tipo de evento, proceso, línea de comandos, IP origen/destino, hash, usuario y ventana temporal.
- Hipótesis guardadas: `GET/POST /api/hunts/saved`, `DELETE/PATCH /api/hunts/saved/:id`.
- Programación: `schedule_frequency` (`daily`, `weekly`, `monthly`), `enabled`, `next_run_at`, `last_run_at`, `alert_on_results`. El job `hunts.run` ejecuta las hipótesis vencidas, crea incidentes `[HUNT]` si hay resultados y emite `hunt.completed`.
- Ejecución manual: `POST /api/hunts/saved/:id/run`.

## 5. Análisis forense y cadena de custodia
- `POST /api/incidents/:id/forensics` solicita recolección al agente (comando `collect_forensics`).
- Al confirmar el comando, los artefactos se guardan y sellan con SHA-256 (`artifacts_hash`) y firma HMAC-SHA256 (`signature`, `hmac-sha256=...`).
- Consulta: `GET /api/incidents/:id/forensics`, `GET /api/forensics`, `GET /api/forensics/:id`.
- Cadena de custodia: `GET/POST /api/forensics/:id/custody` (`accessed`, `exported`, `verified`, `transferred`, `note`).
- Verificación de integridad: `GET /api/forensics/:id/verify` recalcula hash y firma, detecta manipulación y registra evento `verified`.
- Manifiesto exportable firmado: `GET /api/forensics/:id/manifest`.

## 6. Protección
- El agente reporta controles (firewall, antivirus, EDR, etc.) en su check-in; se almacenan en `security_controls`.
- Los comandos `enable_firewall`/`update_antivirus` permiten empujar cambios al agente; al confirmar con `result.controls` se actualiza el estado.
- Estado consolidado: `GET /api/protection/overview`.

## 7. Inteligencia de amenazas
- Indicadores IoC (`ip`, `domain`, `hash_sha256`, `url`) con confianza, fuente y vigencia: `GET/POST/DELETE /api/threat-intel/indicators`.
- Feeds programados: `GET/POST /api/threat-intel/feeds`, `DELETE /api/threat-intel/feeds/:id`, `POST /api/threat-intel/feeds/:id/run`. Tipos `stix` (JSON), `misp` (JSON con `Attribute`) y `csv`. El job `threat_intel.feeds` actualiza los feeds vencidos y hace upsert en `threat_indicators`.
- Validación de URL: HTTPS (HTTP solo fuera de producción), tamaño máximo 2 MB, sin redirecciones y en producción se rechaza hosts privados/loopback y resoluciones DNS privadas.
- La telemetría se cruza contra IoCs activos y genera incidentes `[IOC]` con contención automática.

## 8. Descubrimiento de activos y métricas
- Activos descubiertos por agente, manual, escaneo, SNMP o NetFlow: `GET/POST /api/discovery/assets`; promoción a activo inventariado con token de agente: `POST /api/discovery/assets/:id/promote`.
- **Escaneo activo controlado**: `POST /api/discovery/scans` con `cidr` (IPv4 privado/loopback/link-local/CGNAT, prefijo `/24` a `/32`, máximo 256 hosts) y `ports` (hasta 16; por defecto 22,80,443,445,3389,161). Se rechazan rangos públicos, se limita la concurrencia (64 conexiones TCP con timeout de 350 ms) y el worker `discovery.scan` ejecuta el escaneo en segundo plano. Resultados y estado en `GET /api/discovery/scans` y `GET /api/discovery/scans/:id`; los hosts con puertos abiertos se registran como activos descubiertos (`source=scan`) y generan la métrica `open_ports`.
- **Poller SNMP v2c**: `GET/POST /api/collectors/snmp`, `DELETE /api/collectors/snmp/:id` (administración) y `POST /api/collectors/snmp/:id/poll` (consulta inmediata). La community se guarda cifrada con `ENCRYPTION_KEY`/`JWT_SECRET` y nunca se devuelve en las respuestas (solo `community_set=true`). El poller hace SNMP GET UDP de `sysDescr`, `sysName` y `sysUpTime` (puerto 161 por defecto), inserta métricas `snmp_up` y `sysUpTime_seconds` (`source=snmp`) y registra el activo descubierto con el `sysName`. El job `snmp.poll` consulta cada minuto los objetivos vencidos según `interval_seconds` (mínimo 30 s). Soporta únicamente SNMP v2c y el grupo `system` (no SNMPv3, traps ni recorrido de tablas/interfaces).
- **Colector NetFlow UDP**: se activa con `NETFLOW_LISTEN` (por ejemplo `0.0.0.0:2055`). Acepta NetFlow v5 y v9 (plantillas básicas y campos estándar IPv4/puertos/protocolo/bytes/paquetes/TCP flags; no IPFIX, sFlow ni campos de longitud variable). Cada paquete se asocia a una empresa mediante `collector_bindings` (`GET/POST /api/collectors/netflow/bindings`, `DELETE /api/collectors/netflow/bindings/:id`) usando la IP exportadora, o mediante `NETFLOW_DEFAULT_COMPANY_ID` como respaldo. Inserta muestras `netflow_bytes` y `netflow_packets` (`source=netflow`) con etiquetas de flujo y registra IPs privadas descubiertas (`source=netflow`). Estado resumido: `GET /api/collectors/status`.
- Muestras de métricas batch (`snmp`, `netflow`, `agent`, `scan`, etc.): `POST /api/metrics/samples` (máx. 500); consulta con filtros: `GET /api/metrics/samples`.

## 8.1 Interfaz SOC por roles
- `/api/users/me` incluye `permissions` para que la UI adapte los controles disponibles.
- El panel SOC es visible para todos los usuarios autenticados en modo lectura; los formularios y acciones de escritura (remediación, descubrimiento, hunting, feeds, Sigma, playbooks, UEBA, custodia forense, escaneo) requieren `incidents.write`.
- Las aprobaciones/rechazos de ejecuciones de playbook requieren `proposals.approve`; los botones aparecen solo con ese permiso y el backend mantiene la validación atómica.
- La configuración de colectores SNMP y bindings NetFlow requiere `company.manage`.

## 9. Hardening y remediación
- Hallazgos por activo (`hardening_findings`) reportados por el agente o derivados de controles deshabilitados (firewall, antivirus, EDR).
- Score global y recomendaciones: `GET /api/hardening/overview`.
- Remediación: `POST /api/hardening/remediate` con `finding_id`, `asset_id` o sin argumentos (todos los activos con hallazgos no superados) encola `enable_firewall`, `update_antivirus` o `run_hardening`; el agente ejecuta y reporta controles/hardening actualizados en el ack.

## 10. UEBA
- Anomalías heurísticas sobre telemetría: `GET /api/ueba/anomalies`.
- Tipos: `user_spike` (picos de eventos por usuario), `source_ip_spike` (picos por IP origen), `off_hours_admin` (actividad privilegiada 00:00–05:59 UTC), `new_high_severity_process` (proceso de severidad alta/crítica no visto en 30 días en el activo).
- `POST /api/ueba/analyze` crea incidentes `[UEBA]` con veredicto `sospechoso` (con deduplicación de 6 h para incidentes abiertos). El job `ueba.analyze` lo ejecuta periódicamente.

## 11. Playbooks SOAR con aprobaciones
- CRUD: `GET/POST /api/playbooks`, `PATCH/DELETE /api/playbooks/:id`; ejecución manual `POST /api/playbooks/:id/run` con `incident_id` opcional.
- Condiciones JSON: `severity`, `verdict`, `status`, `title_contains`, `tags` (valores exactos/listas, sin distinción de mayúsculas).
- Disparadores: al crear incidentes SOC se evalúan playbooks habilitados con `trigger_event` igual al veredicto, `any` o `incident.created`.
- Pasos ordenados: `webhook`, `notify`, `tag_incident`, `block_ip`, `isolate_asset`, `restore_network`, `command`, `kill_process`.
- Acciones destructivas (`block_ip`, `isolate_asset`, `restore_network`, `command`, `kill_process`) requieren aprobación humana: la ejecución queda `awaiting_approval` y se aprueba/rechaza con `POST /api/playbooks/runs/:id/approve` o `/reject` (permiso de aprobación). La aprobación es atómica para evitar doble ejecución.
- Historial: `GET /api/playbooks/runs` (filtros `incident_id`, `playbook_id`).

## Límites honestos y seguridad
- El agente es un contrato HTTP; Sentinel Ledger no instala ni modifica por sí solo el firewall del sistema operativo ni aísla hardware: ejecuta el comando en el agente/EDR conectado. `scripts/sentinel-agent.sh` simula por defecto y requiere `SENTINEL_AGENT_LIVE=1` para acciones reales.
- El bloqueo de IP es a nivel de API; las IPs privadas/loopback nunca se bloquean automáticamente (tampoco en playbooks).
- La importación Sigma es una aproximación: expande selecciones/listas en reglas individuales y no representa condiciones booleanas AND/OR compuestas ni correlación de eventos; revisa las reglas importadas antes de confiar en ellas.
- La verificación forense detecta cambios en artefactos almacenados; la firma HMAC depende de `JWT_SECRET` y no sustituye sellado criptográfico externo/WORM.
- UEBA es heurística estadística, no un modelo de ML entrenado; puede requerir ajuste según el volumen del tenant.
- Los feeds aplican validación SSRF (HTTPS, bloqueo de hosts/resoluciones privadas en producción, sin redirecciones) pero dependen de la resolución DNS del entorno.
- Las sondas de monitorización bloquean hosts privados en producción para evitar SSRF.
- El escaneo activo solo admite rangos privados/loopback/link-local/CGNAT de hasta 256 hosts; no debe exponerse a usuarios no confiables y no descubre servicios UDP ni hace fingerprinting de versiones.
- El colector NetFlow escucha UDP sin autenticación de transporte: en producción debe restringirse por firewall/red al segmento de exportadores y, preferiblemente, usar bindings explícitos por IP exportadora. El SNMP v2c usa community en claro en la red; para entornos que exijan SNMPv3 o cifrado de traps se requiere un colector externo.
- La UI limita controles por permisos, pero la autorización efectiva siempre se aplica en el backend.
