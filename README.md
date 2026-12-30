# Sentinel Ledger

Plataforma SecOps multiempresa para monitorización, detección, respuesta y
contención, hunting, forense, protección, threat intelligence, descubrimiento de
activos, hardening, UEBA y SOAR. El backend está escrito en Rust/Axum sobre
PostgreSQL y Redis, con autenticación real, separación por empresa, auditoría y
observabilidad.

## Capacidades actuales

### Monitorización, agentes y activos
- Inventario de activos (`/api/assets`), check-in (`/api/agents/checkin`),
  comandos (`/api/assets/:id/commands`) y confirmación
  (`/api/agents/commands/:id/ack`).
- Agentes Linux/macOS (`scripts/sentinel-agent.sh`) y Windows
  (`scripts/sentinel-agent.ps1`) con modo simulación por defecto y acciones
  reales con `SENTINEL_AGENT_LIVE=1`.
- Instaladores systemd, LaunchDaemon y tarea programada SYSTEM que instalan
  automáticamente las dependencias/herramientas del host
  (`scripts/install-agent-tools.sh` / `.ps1`, perfil `forensics` por defecto),
  escriben manifiesto e incluyen `tool_inventory` en la recolección forense.
- Sondas HTTP (`/api/monitor-targets`, `/api/monitoring/overview`, job
  `monitoring.run`).

### Detección y respuesta
- Señales de seguridad (login fallido, rate limit, CSRF, API keys inválidas,
  patrones de inyección) y motor de veredicto explicable
  (`ataque_confirmado`, `sospechoso`, `falso_positivo`, `indeterminado`).
- Reglas propias (`/api/detection-rules`), importación Sigma con condiciones
  booleanas, modificadores y correlación multi-evento, backtest histórico y
  telemetría directa (`/api/telemetry/events`).
- Política por tenant (`/api/security/policy`): modo `enforce`/`monitor`,
  bloqueo de IPs públicas y bloqueo opt-in de IPs privadas/ULA/link-local
  (`auto_block_private_ips`); loopback siempre protegido y las omisiones se
  registran como `skipped`.
- Contención: cuarentena, bloqueo en API, aislamiento de activos mediante
  comando `isolate_network` al agente conectado y acciones en
  `/api/incidents/:id/containment`.
- Threat hunting (`/api/hunts/run`, `/api/hunts/saved`) con programación y job
  `hunts.run`; threat intelligence (`/api/threat-intel/indicators`,
  `/api/threat-intel/feeds`) con feeds STIX/MISP/CSV.

### Forense, protección y hardening
- Recolección de artefactos y metadatos del host
  (`POST /api/incidents/:id/forensics`): procesos, conexiones, usuarios, logs
  recientes, cron/LaunchAgents/tareas programadas, cuentas/claves, montajes,
  módulos/extensiones, layout de discos y resumen de memoria.
- Cadena de custodia encadenada (`/api/forensics/:id/custody` y
  `/custody/verify`), firma SHA-256/HMAC, verificación de integridad
  (`/verify`), manifiesto (`/manifest`) y sellado con
  `POST /api/forensics/:id/seal`.
- En producción `FORENSIC_SEAL_KEY` es obligatoria (mínimo 32 caracteres) y el
  sellado falla cerrado si falta. Con S3 configurado se envían cabeceras de
  Object Lock (`GOVERNANCE`/`COMPLIANCE`); sin S3 el almacenamiento local es de
  solo lectura y no se presenta como WORM real.
- Controles y hardening por activo (`/api/protection/overview`,
  `/api/hardening/overview`, `/api/hardening/remediate`).

### Descubrimiento, colectores y métricas
- Activos descubiertos (`/api/discovery/assets`, promoción a activo) y escaneo
  controlado de rangos privados con fingerprinting de banners/HTTP/SSH
  (`/api/discovery/scans`).
- SNMP v2c y SNMPv3 `authNoPriv` SHA1/MD5 con `engineID`, autenticación HMAC y
  recorrido de interfaces (`/api/collectors/snmp`).
- SNMP traps v1/v2c (`SNMP_TRAP_LISTEN`), NetFlow/IPFIX v5/v9/v10 con IPv4/IPv6
  y campos variables IPFIX (`NETFLOW_LISTEN`), sFlow v5 (`SFLOW_LISTEN`) y
  Syslog RFC3164/RFC5424 UDP/TCP (`SYSLOG_*_LISTEN`).
- Bindings por IP exportadora para NetFlow, Syslog, sFlow y traps; los paquetes
  sin binding o con binding ambiguo entre tenants se descartan (fail-closed).
- Métricas (`/api/metrics/samples`) y estado de colectores
  (`/api/collectors/status`).

### UEBA, SOAR y analítica
- UEBA con línea base por tenant, sensibilidad configurable y supresiones
  (`/api/ueba/settings`, `/api/ueba/suppressions`, `/api/ueba/anomalies`,
  `/api/ueba/analyze`).
- Playbooks SOAR (`/api/playbooks`, `/api/playbooks/runs`) con pasos
  `webhook`, `notify`, `tag_incident`, `block_ip`, `isolate_asset`,
  `restore_network`, `command`, `kill_process`, `disable_user`, `enable_user`,
  `force_logout`; reintentos, condiciones `when`, dry-run, aprobación humana,
  `approve`/`reject`, rollback de acciones reversibles y cancelación cooperativa
  en ejecuciones en curso o pendientes.
- Analítica (`/api/analytics/overview`), reportes ejecutivos y programados,
  casos, SLA, evaluación, búsqueda full-text/semántica y RAG.

### Identidad, multi-tenant y cumplimiento
- Registro/login con bcrypt, JWT y cookies `HttpOnly`, CSRF, renovación de
  refresh tokens, rate limiting local o compartido con Redis.
- Roles (`lector`, `analista`, `aprobador`, `administrador`), roles
  personalizados, invitaciones, recuperación de contraseña, 2FA TOTP, SSO OIDC y
  SCIM 2.0 (Users/Groups).
- API keys con scopes y expiración, webhooks salientes firmados, notificaciones
  Slack/Teams/correo, auditoría (`/api/audit-logs`, exportación CSV), exportación
  y borrado de empresa.
- Suscripciones, planes y plazas con Stripe Checkout/Webhooks/portal, cambio de
  plan y facturación multi-moneda cuando Stripe está configurado.

### IA
- Tres modos: `local` (analista determinista), `byo` (proveedor compatible
  OpenAI del cliente con clave cifrada) y `platform` (modelo gestionado con
  addon y presupuesto mensual). Configuración en `/api/ai/settings`, precios en
  `/api/ai/pricing`, consumo en `/api/ai/usage`.

### Interfaz web
- Páginas `/login`, `/`, `/incident/:id`, `/portal` y `/comercial`; el panel
  SOC consume datos reales de la API y adapta acciones por permisos.
- Portal con gestión de usuarios (activar/desactivar), roles personalizados,
  invitaciones, tokens SCIM, claves API personales, exportación CSV de
  auditoría, seguridad 2FA, IA, facturación, jobs y módulos SOC.
- CSP estricta sin `unsafe-inline`, JS/CSS en `/static/*`, foco visible,
  landmarks, etiquetas/ARIA y auditoría automática básica de accesibilidad.

## Tecnología

- Rust estable + Axum 0.7 + Tokio.
- PostgreSQL 16 + sqlx 0.8 con migraciones reversibles `.up.sql`/`.down.sql`.
- Redis 7 para rate limiting compartido entre réplicas.
- Stripe vía API REST compatible con `stripe-mock`.
- Prometheus (`/metrics`), `/livez`, `/health`, `/readyz` y tracing JSON/texto.
- OpenAPI en `/openapi.json`.

## Inicio local

Requisitos: Rust, PostgreSQL 16 y, opcionalmente, Redis 7 y Docker Compose.

```bash
cp .env.example .env.local
set -a; source .env.local; set +a   # .env.example usa ENVIRONMENT=development
cargo run -p backend -- --migrate
cargo build --release -p backend
./target/release/backend
```

El binario aplica migraciones pendientes al arrancar. `.env`, `.env.local` y
`.env.production` están ignorados por git; usa `.env.example` como plantilla y
mantén los secretos fuera del repositorio.

Para pruebas locales con datos de desarrollo, `.env.example` incluye
`SEED_DEMO_DATA=true` (solo inserta datos si la base está vacía) y
`LEGACY_TENANT_HEADERS=true` (cabeceras `X-Sentinel-Company`/`X-Sentinel-User`).
En producción ambas están prohibidas; con `ENVIRONMENT=production` (valor por
defecto si no se define `ENVIRONMENT`) el arranque exige `JWT_SECRET` y
`FORENSIC_SEAL_KEY` de al menos 32 caracteres y rechaza `EXPOSE_RESET_LINKS=true`.

### Variables principales

Todas están documentadas en `.env.example`. Las más relevantes:

```bash
DATABASE_URL=postgresql://sentinel:sentinel@localhost:5432/sentinel
REDIS_URL=redis://127.0.0.1:6379
JWT_SECRET=<aleatorio de al menos 32 caracteres>
FORENSIC_SEAL_KEY=<clave HMAC dedicada, obligatoria en producción>
ENVIRONMENT=production
SENTINEL_LEDGER_ADDR=127.0.0.1:3000
BASE_URL=https://sentinel.example.com
SEED_DEMO_DATA=false
LEGACY_TENANT_HEADERS=false
STORAGE_DIR=/data/uploads
```

Opcionales por integración: `STRIPE_SECRET_KEY`/`STRIPE_WEBHOOK_SECRET`,
`RESEND_API_KEY`/`EMAIL_FROM`, `OIDC_ISSUER`/`OIDC_CLIENT_ID`/
`OIDC_CLIENT_SECRET`, `S3_ENDPOINT`/`S3_BUCKET`/`S3_ACCESS_KEY`/
`S3_SECRET_KEY` (Object Lock para WORM), `LLM_API_KEY`/`LLM_BASE_URL`/
`LLM_MODEL`, `ENCRYPTION_KEY`, `FORENSIC_WORM_MODE`,
`FORENSIC_WORM_RETENTION_DAYS`, y los listeners `NETFLOW_LISTEN`,
`SFLOW_LISTEN`, `SNMP_TRAP_LISTEN`, `SYSLOG_UDP_LISTEN`, `SYSLOG_TCP_LISTEN`
con sus `*_DEFAULT_COMPANY_ID`.

## Seguridad y sesiones

- El middleware acepta `Authorization: Bearer <jwt>` o API key `Bearer sl_...`;
  el panel usa cookies `HttpOnly` (`sentinel_access`, `sentinel_refresh`,
  `sentinel_csrf`) con doble-submit CSRF en mutaciones.
- Las rutas de login/registro tienen rate limit por cliente; con `REDIS_URL`
  el contador es atómico y compartido entre réplicas.
- Cabeceras de seguridad en todas las respuestas (`CSP`, `X-Frame-Options`,
  `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `no-store` y HSTS en
  producción). El JavaScript/CSS se sirve desde `/static/*`.
- **IP de cliente y proxies confiables**: `X-Forwarded-For` solo se acepta
  desde redes incluidas en `TRUSTED_PROXIES` (IP/CIDR separadas por coma); el
  middleware resuelve la IP real desde la derecha y la usa en rate limiting,
  bloqueo y auditoría. Sin `TRUSTED_PROXIES`, la cabecera se ignora.
- **Aislamiento de bloqueos**: `blocked_entities` y `security_events` se
  consultan por `company_id`; un incidente de una empresa no puede bloquear a
  otra. Las IPs privadas solo se bloquean con opt-in del tenant y loopback nunca.
- **SSRF saliente**: webhooks, notificaciones Slack/Teams, feeds de threat intel,
  sondas de monitorización y proveedores IA BYO se validan contra destinos
  internos en producción y usan un cliente HTTP sin proxy ni redirecciones con
  resolución DNS filtrada a IPs públicas.
- **Registro**: crear una empresa nueva es libre; unirse a una empresa existente
  requiere invitación (`company_id` en `/api/auth/register` se rechaza con 403).
- **Producción estricta**: `ENVIRONMENT` es `production` por defecto; el arranque
  exige `JWT_SECRET` y `FORENSIC_SEAL_KEY` (>=32, no placeholders) y rechaza
  `LEGACY_TENANT_HEADERS=true`, `EXPOSE_RESET_LINKS=true` o
  `SEED_DEMO_DATA=true`.
- **Borrado de adjuntos**: un trigger encola `storage_deletions`; el worker
  (`maintenance.cleanup`) y el borrado de empresa purgan los archivos locales o
  S3 y reintentan los fallos.
- El acceso comercial y los permisos operativos son independientes: una
  suscripción inactiva bloquea rutas operativas, pero el rol y los permisos se
  mantienen en la empresa.

## Endpoints principales

La referencia completa está en `/openapi.json`.

- Salud y operación: `/livez`, `/health`, `/readyz`, `/metrics`, `/openapi.json`.
- Autenticación y cuenta: `/api/auth/*`, `/api/users/me`, `/api/users`,
  `/api/users/:id/role`, `/api/users/:id/active`, `/api/users/invitations`,
  `/api/custom-roles`, `/api/keys`, `/api/scim/tokens`, `/api/audit-logs`,
  `/api/audit-logs/export.csv`.
- Incidentes y casos: `/api/incidents`, `/api/incidents/:id` y subrutas de
  evidencias, revisiones, decisiones, propuestas, comentarios, adjuntos,
  análisis, timeline, reporte PDF, búsqueda, clasificación, contención y
  forense.
- SIEM/EDR, reglas y salidas: `/api/integrations/events`,
  `/api/integrations/:provider/events`, `/api/ingest-rules`, `/api/webhooks`,
  `/api/notification-channels`, `/api/exports/schedules`.
- SecOps: `/api/assets`, `/api/agents/*`, `/api/monitor-targets`,
  `/api/detection-rules`, `/api/detection-rules/import-sigma`,
  `/api/detection-rules/backtest`, `/api/telemetry/events`,
  `/api/security/policy`, `/api/security/blocked`, `/api/security/detect`,
  `/api/hunts/*`, `/api/threat-intel/*`, `/api/forensics/*`,
  `/api/hardening/*`, `/api/protection/overview`, `/api/discovery/*`,
  `/api/collectors/*`, `/api/metrics/samples`, `/api/ueba/*`,
  `/api/playbooks/*`, `/api/jobs*`.
- Facturación y planes: `/api/catalog` y `/api/public/catalog`,
  `/api/subscriptions`, `/api/billing/*`, `/api/invoices`, `/api/stripe/webhooks`.
- IA: `/api/ai/settings`, `/api/ai/pricing`, `/api/ai/usage`,
  `/api/billing/ai-addon`.

## Pruebas y CI

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --test-threads=4
./scripts/test-stripe-mock.sh
./scripts/test-agent-scripts.sh
```

Los tests de integración usan PostgreSQL real con un schema aislado por test y
Redis/`stripe-mock` cuando están disponibles:

```bash
export TEST_DATABASE_URL=postgresql://sentinel:sentinel@localhost:5432/sentinel_test
export REDIS_URL=redis://127.0.0.1:6379
export STRIPE_MOCK_URL=http://127.0.0.1:12111
cargo test --workspace -- --test-threads=4
```

CI (`.github/workflows/ci.yml`) ejecuta formato, Clippy, comprobaciones de
JavaScript/shell, pruebas de scripts del agente, parser PowerShell en Windows,
tests contra PostgreSQL/Redis/`stripe-mock`, build release, E2E de navegador,
smoke HTTP, carga, soak y HA local.

Scripts de verificación local con el backend en ejecución:

```bash
./scripts/e2e-smoke.sh
REQUESTS=100 CONCURRENCY=10 ./scripts/load-smoke.sh
SOAK_DURATION_SECONDS=30 SOAK_CONCURRENCY=10 ./scripts/soak-test.sh
BIN=./target/release/backend ./scripts/ha-smoke.sh
```

## Despliegue y operación

- `scripts/deploy-prod.sh` valida `JWT_SECRET`, `FORENSIC_SEAL_KEY`,
  `DATABASE_URL`, ejecuta migraciones y compila release.
- `docker compose up --build` levanta PostgreSQL, Redis y la aplicación.
- Migraciones reversibles en `backend/migrations/*.up.sql` y `*.down.sql`.
- `/readyz` devuelve `503` si la base de datos no está disponible o el proceso
  está en apagado ordenado; `SIGTERM` deja de aceptar tráfico, avisa al worker
  de jobs y espera a las peticiones activas.
- Logs con `LOG_FORMAT=json` y métricas Prometheus en `/metrics`.
- Copias de seguridad de PostgreSQL, almacenamiento persistente (S3 o volumen) y
  TLS/reverse proxy son responsabilidad de la infraestructura de despliegue.

## Documentación

- [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md): diagrama de arquitectura y flujo de datos.
- [docs/SECOPS.md](docs/SECOPS.md): módulos SecOps, API y límites operativos.
- [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md): instalación de agentes,
  autoinstalación de herramientas, artefactos y firma condicional.
- [docs/IA-Y-CONTENCION.md](docs/IA-Y-CONTENCION.md): modos de IA, detección
  autónoma, política y contención.
- [docs/DECISIONES-PRODUCTO.md](docs/DECISIONES-PRODUCTO.md): arquitectura,
  planes, roles, ingestión y decisiones vigentes.
- [docs/CATALOGO.md](docs/CATALOGO.md) y [docs/FACTURACION.md](docs/FACTURACION.md):
  catálogo y facturación.
- [docs/CUMPLIMIENTO.md](docs/CUMPLIMIENTO.md) y [docs/DPA.md](docs/DPA.md):
  auditoría, retención, residencia y plantilla DPA.

## Límites conocidos

- Los binarios/paquetes firmados y notarizados requieren certificados y claves
  externas; el flujo de firma es condicional y marca los artefactos sin firma.
- El WORM real requiere S3 con Object Lock y credenciales; el almacenamiento
  local en solo lectura no es WORM.
- La captura completa de RAM o imagen de disco requiere herramientas externas y
  almacenamiento binario; los agentes recogen artefactos volátiles y metadatos y
  pueden instalar utilidades disponibles (`dcfldd`, `dc3dd`, `sleuthkit`, y AVML
  con URL y SHA-256 explícitos).
- SNMPv3 implementa `authNoPriv` SHA1/MD5; no `authPriv`. Los colectores UDP/TCP
  no tienen autenticación de transporte y deben restringirse por red/firewall.
- Las integraciones con Stripe, correo, OIDC, S3 y LLM requieren credenciales y
  configuración fuera del repositorio.
- Las pruebas de soak y HA local validan procesos y réplicas en una misma
  máquina; no sustituyen validación multi-host, caos ni recuperación ante
  desastres en infraestructura real.
