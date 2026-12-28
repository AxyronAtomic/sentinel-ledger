# Sentinel Ledger SecOps — Monitorización, detección, respuesta, hunting, forense, protección, threat intel y hardening

## 1. Monitorización
- Inventario de activos (`POST /api/assets`, `GET /api/assets/:id`) con hostname, IP, SO, criticidad, etiquetas y token de agente (`agt_...`).
- Agente: `POST /api/agents/checkin` con `Authorization: Bearer agt_...`; reporta heartbeat, métricas CPU/memoria/disco, telemetría, controles y hardening.
- `POST /api/monitor-targets` crea sondas HTTP con intervalo configurable; el job `monitoring.run` las comprueba, marca `online/offline` y crea incidentes `[MONITOREO]` al caer.
- Activos sin heartbeat > 5 min pasan a `offline` y generan incidente.
- Resumen: `GET /api/monitoring/overview`; ejecución manual `POST /api/monitoring/run`.

## 2. Detección
- Reglas propias (`GET/POST/DELETE /api/detection-rules`) con `event_type`, campo (columnas de telemetría o `raw.*`), operador (`contains`, `equals`, `prefix`, `suffix`, `regex`, `gt`, `lt`), severidad y técnica MITRE.
- Telemetría directa `POST /api/telemetry/events` o vía agente.
- Al coincidir una regla se crea incidente `[DETECCIÓN]`, veredicto `ataque_confirmado`, evidencia y contención según política.

## 3. Respuesta a incidentes
- Contención automática (`enforce`): cuarentena del incidente, bloqueo de IP pública, aislamiento del activo (`isolated=true`, comando `isolate_network` al agente), desactivación opcional de usuario y eventos `security.verdict`/`security.containment`.
- Comandos al agente: `isolate_network`, `restore_network`, `enable_firewall`, `update_antivirus`, `scan_vulnerabilities`, `collect_forensics`, `kill_process`, `run_hardening` vía `POST /api/assets/:id/commands`; el agente los recibe en su check-in y confirma en `POST /api/agents/commands/:id/ack`.
- Historial de acciones: `GET /api/incidents/:id/containment`.

## 4. Threat Hunting
- `POST /api/hunts/run` consulta la telemetría por activo, tipo de evento, proceso, línea de comandos, IP origen/destino, hash, usuario y ventana temporal.
- Hipótesis guardadas: `POST/GET/DELETE /api/hunts/saved`.

## 5. Análisis forense
- `POST /api/incidents/:id/forensics` solicita recolección al agente (comando `collect_forensics`).
- El agente devuelve artefactos (procesos, conexiones, archivos, etc.) al confirmar el comando; se guardan en `forensic_collections`.
- Consulta: `GET /api/incidents/:id/forensics`, `GET /api/forensics/:id`.

## 6. Protección
- El agente reporta controles (firewall, antivirus, EDR, etc.) en su check-in; se almacenan en `security_controls`.
- Los comandos `enable_firewall`/`update_antivirus` permiten empujar cambios al agente; al confirmar con `result.controls` se actualiza el estado.
- Estado consolidado: `GET /api/protection/overview`.

## 7. Inteligencia de amenazas
- Indicadores IoC (`ip`, `domain`, `hash_sha256`, `url`) con confianza, fuente y vigencia: `GET/POST/DELETE /api/threat-intel/indicators`.
- La telemetría se cruza contra IoCs activos y genera incidentes `[IOC]` con contención automática.

## 8. Hardening
- Hallazgos por activo (`hardening_findings`) reportados por el agente o derivados de controles deshabilitados (firewall, antivirus, EDR).
- Score global y recomendaciones: `GET /api/hardening/overview`.

## Límites honestos y seguridad
- El agente es un contrato HTTP; Sentinel Ledger no instala ni modifica por sí solo el firewall del sistema operativo ni aísla hardware: ejecuta el comando en el agente/EDR conectado.
- El bloqueo de IP es a nivel de API; las IPs privadas/loopback nunca se bloquean automáticamente.
- Para aislamiento de red real, firewall o erradicación de malware, el agente/EDR conectado debe ejecutar los comandos y reportar el resultado; los webhooks firmados permiten integrar SOAR/EDR.
- Las sondas de monitorización bloquean hosts privados en producción para evitar SSRF.
