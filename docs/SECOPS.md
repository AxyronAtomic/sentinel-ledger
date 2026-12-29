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
- Importación Sigma: `POST /api/detection-rules/import-sigma` acepta YAML (`text/yaml`/`text/plain`) o JSON `{"sigma_yaml": "..."}`. Mapea campos/operadores/logsource y técnicas ATT&CK.
  - **Condiciones booleanas**: `and`, `or`, `not`, paréntesis, `1 of seleccion*`, `all of them`, `any of them` y cuantificadores numéricos. Cada documento crea una regla compuesta (`sigma` JSON en `detection_rules`) que se evalúa por evento; se soportan `contains`, `startswith`, `endswith`, `re`, `gt`, `lt`, `equals`, `cidr` (IPv4/IPv6) y los modificadores `base64`, `base64offset`, `wide` y `all` para valores múltiples.
  - **Backtest histórico**: `POST /api/detection-rules/backtest` con `{"sigma_yaml": "...", "since": "...", "until": "...", "limit": 1000}` evalúa una o varias reglas de detección (no correlaciones) contra la telemetría del tenant en la ventana indicada (por defecto 30 días, máximo 5000 eventos) sin crear reglas ni incidentes; devuelve coincidencias, tasa y hasta 20 muestras por regla.
  - **Correlación multi-evento**: secciones `correlation` con tipos `event_count`, `value_count`, `temporal` y `temporal_ordered`, `rules` (títulos o `id` de reglas del mismo YAML), `group-by`, `timespan` (`30s`–`7d`), `value_field` y `condition` (`gte`, `gt`, `lte`, `lt`, `eq`). Al cumplirse el umbral se crea un incidente `[CORRELACIÓN]` con evidencia de la correlación. Las referencias desconocidas se rechazan sin insertar reglas parciales.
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
- El agente oficial recopila artefactos volátiles del host: metadatos, procesos, conexiones de red, usuarios conectados, archivos abiertos, `/tmp`, logs de autenticación recientes, cron, cuentas/sudoers/authorized_keys, montajes, módulos del kernel y entorno de PID 1 (sin volcado completo de memoria ni imagen de disco).
- Al confirmar el comando, los artefactos se guardan y sellan con SHA-256 (`artifacts_hash`) y firma HMAC-SHA256 (`signature`, `hmac-sha256=...`).
- Consulta: `GET /api/incidents/:id/forensics`, `GET /api/forensics`, `GET /api/forensics/:id`.
- Cadena de custodia encadenada: `GET/POST /api/forensics/:id/custody` (`requested`, `collected`, `verified`, `accessed`, `exported`, `transferred`, `note`, `sealed`). Cada evento guarda `prev_hash` y `entry_hash` (SHA-256 encadenado sobre campos canónicos y `seq`).
- Verificación de integridad: `GET /api/forensics/:id/verify` recalcula hash y firma de artefactos; `GET /api/forensics/:id/custody/verify` valida la cadena completa y devuelve `valid`, `broken_index`, entradas y `root_hash`.
- Manifiesto exportable firmado: `GET /api/forensics/:id/manifest` incluye `custody_root` y hashes de cadena.
- Sellado externo/WORM: `POST /api/forensics/:id/seal` genera un manifiesto `sentinel-forensic-seal-v1` y lo firma con `FORENSIC_SEAL_KEY` (respaldo `JWT_SECRET`). Si S3 está configurado se sube como objeto con `x-amz-object-lock-mode` (`GOVERNANCE`/`COMPLIANCE`) y retención (`FORENSIC_WORM_RETENTION_DAYS`, por defecto 30 días), requiriendo Object Lock en el bucket; sin S3 se guarda en almacenamiento local en solo lectura (`provider=local`, no es WORM real). Sellos: `GET /api/forensics/:id/seals`.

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
- **Escaneo activo controlado con fingerprinting básico**: `POST /api/discovery/scans` con `cidr` (IPv4 privado/loopback/link-local/CGNAT, prefijo `/24` a `/32`, máximo 256 hosts) y `ports` (hasta 16; por defecto 22,80,443,445,3389,161). Se rechazan rangos públicos, se limita la concurrencia (64 conexiones TCP con timeout de 350 ms) y el worker `discovery.scan` ejecuta el escaneo en segundo plano. Sobre puertos abiertos se obtiene un banner corto (para HTTP se envía `HEAD` y se lee la cabecera `Server`; SSH/SMTP/FTP/etc. leen el banner; TLS no se descifra) y se infiere un `os_hint` conservador solo ante firmas claras (Ubuntu, Debian, FreeBSD, OpenBSD, Windows/IIS). Resultados con `ports`, `services` (`port`, `service`, `product`, `banner`, `os_hint`) y `os_hint` por host en `GET /api/discovery/scans` y `GET /api/discovery/scans/:id`; los hosts con puertos abiertos se registran como activos descubiertos (`source=scan`) y generan la métrica `open_ports` con las huellas en `labels`.
- **Poller SNMP v2c con recorrido de interfaces**: `GET/POST /api/collectors/snmp`, `DELETE /api/collectors/snmp/:id` (administración) y `POST /api/collectors/snmp/:id/poll` (consulta inmediata). La community se guarda cifrada con `ENCRYPTION_KEY`/`JWT_SECRET` y nunca se devuelve en las respuestas (solo `community_set=true`). El poller hace SNMP GET UDP de `sysDescr`, `sysName` y `sysUpTime` (puerto 161 por defecto) y, si hay respuesta, recorre con GETBULK (máximo 64 interfaces) la tabla `IF-MIB::ifTable`/`ifXTable`: `ifDescr`, `ifType`, `ifSpeed`, `ifPhysAddress`, `ifOperStatus`, `ifInOctets`/`ifHCInOctets`, `ifOutOctets`/`ifHCOutOctets`, `ifInErrors` e `ifOutDiscards`. Inserta métricas `snmp_up`, `sysUpTime_seconds` y por interfaz `if_oper_status`, `if_in_octets`, `if_out_octets`, `if_in_errors`, `if_out_discards` (`source=snmp`, etiquetas `host`, `if_index`, `if_name`, `if_type`, `if_speed_bps`, `if_phys_address`), devuelve `interfaces` en el poll y registra el activo descubierto con el `sysName`. El job `snmp.poll` consulta cada minuto los objetivos vencidos según `interval_seconds` (mínimo 30 s). Soporta únicamente SNMP v2c (no SNMPv3, traps ni otras MIB).
- **Colector Syslog UDP/TCP**: se activa con `SYSLOG_UDP_LISTEN` (o `SYSLOG_LISTEN`) y/o `SYSLOG_TCP_LISTEN` (por ejemplo `0.0.0.0:5140`). Parsea RFC3164 y RFC5424 sin dependencias externas, guarda `telemetry_events` con `event_type=syslog` (hostname, app, proc_id, msg_id, facility, severidad y mensaje en `raw`), aplica reglas de detección y asocia cada mensaje a una empresa mediante `collector_bindings` (`GET/POST /api/collectors/syslog/bindings`, `DELETE /api/collectors/syslog/bindings/:id`) según la IP del exportador o `SYSLOG_DEFAULT_COMPANY_ID`. Si la misma IP está vinculada a más de una empresa el mensaje se descarta (fail-closed) para evitar fuga entre tenants. Estado en `GET /api/collectors/status`.
- **Colector NetFlow/IPFIX UDP**: se activa con `NETFLOW_LISTEN` (por ejemplo `0.0.0.0:2055`). Acepta NetFlow v5, NetFlow v9 e IPFIX (versión 10) con plantillas por exportador/dominio y campos estándar IPv4/puertos/protocolo/bytes/paquetes/TCP flags (incluye enterprise bit; las plantillas expiran a los 30 minutos y se omiten campos de longitud variable, sFlow e IPv6). Cada paquete se asocia a una empresa mediante `collector_bindings` (`GET/POST /api/collectors/netflow/bindings`, `DELETE /api/collectors/netflow/bindings/:id`) usando la IP exportadora, o mediante `NETFLOW_DEFAULT_COMPANY_ID` como respaldo. Inserta muestras `netflow_bytes` y `netflow_packets` (`source=netflow`) con etiquetas de flujo y registra IPs privadas descubiertas (`source=netflow`). Estado resumido: `GET /api/collectors/status`.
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
- Anomalías sobre telemetría con línea base por tenant: `GET /api/ueba/anomalies` devuelve `anomalies`, `suppressed_count` y `settings`.
- Tipos: `user_spike` (picos de eventos por usuario), `source_ip_spike` (picos por IP origen), `off_hours_admin` (actividad privilegiada 00:00–05:59 UTC), `new_high_severity_process` (proceso de severidad alta/crítica no visto en 30 días en el activo).
- Línea base configurable: `GET/PUT /api/ueba/settings` con `sensitivity` (0.5–5.0; mayor = más sensible) y `min_baseline_days` (1–30). La línea base horaria se calcula por tenant sobre los días configurados excluyendo la última hora; los picos incluyen `ratio`, `baseline_hourly` y `threshold`.
- Supresión de falsos positivos: `GET/POST /api/ueba/suppressions` y `DELETE /api/ueba/suppressions/:id` (`kind`, `entity`, `reason`, `expires_hours` o `expires_at`; `entity="*"` suprime todo el tipo). Las supresiones activas se excluyen del análisis y de la creación de incidentes.
- `POST /api/ueba/analyze` crea incidentes `[UEBA]` con veredicto `sospechoso` (con deduplicación de 6 h para incidentes abiertos). El job `ueba.analyze` lo ejecuta periódicamente.

## 11. Playbooks SOAR con aprobaciones
- CRUD: `GET/POST /api/playbooks`, `PATCH/DELETE /api/playbooks/:id`; ejecución manual `POST /api/playbooks/:id/run` con `incident_id` opcional y `dry_run=true` para simular sin ejecutar acciones ni persistir la ejecución. El dry-run devuelve `would_run`, `would_require_approval` y `skipped` por paso.
- Condiciones JSON: `severity`, `verdict`, `status`, `title_contains`, `tags` (valores exactos/listas, sin distinción de mayúsculas).
- Ramificación por paso: cada paso admite `when` con las mismas condiciones de incidente más `previous_status` y `step_status` (`{"index": 0, "status": "completed"}`); si no se cumple, el paso queda `skipped` con `reason=when_not_met`.
- Disparadores: al crear incidentes SOC se evalúan playbooks habilitados con `trigger_event` igual al veredicto, `any` o `incident.created`.
- Pasos ordenados: `webhook`, `notify`, `tag_incident`, `block_ip`, `isolate_asset`, `restore_network`, `command`, `kill_process`. Cada paso admite `retries` (0–5) para reintentar fallos; el resultado registra `attempts`.
- Acciones destructivas (`block_ip`, `isolate_asset`, `restore_network`, `command`, `kill_process`) requieren aprobación humana: la ejecución queda `awaiting_approval` y se aprueba/rechaza con `POST /api/playbooks/runs/:id/approve` o `/reject` (permiso de aprobación). La aprobación es atómica para evitar doble ejecución.
- Rollback: `POST /api/playbooks/runs/:id/rollback` (permiso `proposals.approve`) revierte acciones completadas de ejecuciones `completed`, `failed` o `rejected`: `isolate_asset`↔`restore_network`, `block_ip`→desbloqueo de entidad, `command` `isolate_network`↔`restore_network` y `tag_incident`→retirada de etiquetas; el resto se marca `skipped`/no reversible. El estado pasa a `rolled_back` y se guarda `rollback_results`/`rolled_back_at`.
- Cancelación: `POST /api/playbooks/runs/:id/cancel` cancela atómicamente una ejecución `awaiting_approval` (pasos pendientes pasan a `cancelled`, estado `cancelled`) sin ejecutar la acción pendiente.
- Historial: `GET /api/playbooks/runs` (filtros `incident_id`, `playbook_id`).
- La UI del portal incluye editor visual de pasos (acción, argumentos y reintentos, con JSON avanzado como alternativa) y botón de rollback en ejecuciones.

## 11.1 Observabilidad de jobs en segundo plano
- `GET /api/jobs/summary` (solo administradores) devuelve totales por estado y tipo, `due_pending`, `stalled_running` (running sin actualizar >15 min), `failures_24h`, `oldest_pending_at` y los 10 fallos recientes con `last_error`.
- `POST /api/jobs/:id/retry` (solo administradores) reencola un job en estado `failed` con `attempts=0`, `run_at=NOW()` y limpia `last_error`; los jobs no fallidos se rechazan. El worker reintenta automáticamente hasta 3 intentos antes de pasar a `failed`.

## Límites honestos y seguridad
- El agente es un contrato HTTP; Sentinel Ledger no instala ni modifica por sí solo el firewall del sistema operativo ni aísla hardware: ejecuta el comando en el agente/EDR conectado. `scripts/sentinel-agent.sh` simula por defecto y requiere `SENTINEL_AGENT_LIVE=1` para acciones reales.
- El bloqueo de IP es a nivel de API; las IPs privadas/loopback nunca se bloquean automáticamente (tampoco en playbooks).
- La importación Sigma soporta condiciones booleanas, correlación básica y modificadores `base64`, `base64offset`, `wide` y `cidr`, pero no implementa todos los modificadores de Sigma (`exists`, `expand`, `windash`, `utf16le` como alias, etc.), alias de campos, `generate` de reglas de correlación ni conversión perfecta de todos los backends; revisa las reglas importadas antes de confiar en ellas.
- La verificación forense detecta cambios en artefactos y en la cadena de custodia; el sellado WORM real requiere S3 con Object Lock y credenciales válidas. La firma HMAC usa `FORENSIC_SEAL_KEY`/`JWT_SECRET` (clave local, no KMS cloud) y la recolección del agente es de artefactos volátiles, no volcado completo de memoria/disco.
- UEBA es un modelo estadístico heurístico con línea base y supresiones por tenant, no un modelo de ML entrenado; puede requerir ajuste según el volumen del tenant.
- El rollback de playbooks revierte acciones soportadas y reencola comandos al agente; no es una transacción distribuida ni garantiza deshacer acciones no reversibles como `kill_process` o `update_antivirus`. La cancelación solo aplica a ejecuciones detenidas en `awaiting_approval`; una ejecución síncrona `running` no se interrumpe a mitad de un paso.
- Los feeds aplican validación SSRF (HTTPS, bloqueo de hosts/resoluciones privadas en producción, sin redirecciones) pero dependen de la resolución DNS del entorno.
- Las sondas de monitorización bloquean hosts privados en producción para evitar SSRF.
- El escaneo activo solo admite rangos privados/loopback/link-local/CGNAT de hasta 256 hosts; no debe exponerse a usuarios no confiables. El fingerprinting es básico (banner/HTTP Server/SSH) y no identifica versiones exactas de paquetes, no descubre servicios UDP ni realiza inspección TLS; el `os_hint` es una pista, no una afirmación de inventario.
- Los colectores Syslog y NetFlow escuchan UDP/TCP sin autenticación de transporte: las IPs de exportadores son declaradas por el cliente y pueden falsificarse si la red no está aislada; en producción deben restringirse por firewall/red a los exportadores conocidos y usar bindings explícitos por IP. El parser Syslog no aplica TLS (RFC5425) ni tramas octet-counting; TCP usa líneas delimitadas por salto de línea.
- El colector NetFlow escucha UDP sin autenticación de transporte: en producción debe restringirse por firewall/red al segmento de exportadores y, preferiblemente, usar bindings explícitos por IP exportadora. El SNMP v2c usa community en claro en la red, no recibe traps y no soporta SNMPv3; para entornos que exijan SNMPv3, traps o cifrado se requiere un colector externo.
- La UI limita controles por permisos, pero la autorización efectiva siempre se aplica en el backend.
