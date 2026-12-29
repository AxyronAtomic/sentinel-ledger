# Sentinel Ledger

Aplicación B2B para revisar incidentes, consultar evidencias y registrar
decisiones con trazabilidad multi-tenant. El backend usa Rust/Axum,
PostgreSQL (sqlx), autenticación JWT con bcrypt, refresh tokens, claves de API,
Stripe Checkout/Webhooks, logging estructurado con tracing y métricas
Prometheus.

La demo local anterior sigue disponible como datos semilla opcionales
(`SEED_DEMO_DATA=true`) y cabeceras heredadas (`X-Sentinel-Company` /
`X-Sentinel-User`) controladas por `LEGACY_TENANT_HEADERS`; en producción ambas
deben permanecer desactivadas.

## Tecnología

- Rust 1.90+ (probado con 1.100)
- Axum 0.7 + Tokio
- PostgreSQL 16 + sqlx 0.8 (migraciones reversibles `.up.sql` / `.down.sql`)
- JWT (`jsonwebtoken`) + bcrypt + refresh tokens revocables/rotativos
- Stripe (Checkout Sessions, clientes con `metadata.company_id`, webhooks
  firmados) mediante API REST oficial configurable con `STRIPE_API_BASE`
- Prometheus (`/metrics`) + tracing JSON/texto

> Nota sobre dependencias: el crate `stripe` no publica la versión 0.70
> indicada (solo existe 0.0.5, obsoleto), por lo que la integración usa un
> cliente HTTP compatible con stripe-mock. `sqlx` se fijó en 0.8 porque 0.7.4
> no compila con Rust 1.100.

## Instalación local

```bash
# 1. Crear la base de datos (o usar docker compose up db)
createdb sentinel

# 2. Exportar entorno
cp .env.example .env.local
# Edita .env.local y carga las variables en tu shell:
set -a; source .env.local; set +a

# 3. Aplicar migraciones
cargo run -p backend -- --migrate

# 4. Compilar y ejecutar
cargo build --release -p backend
SEED_DEMO_DATA=true LEGACY_TENANT_HEADERS=true cargo run --release -p backend
```

Al arrancar, el binario aplica las migraciones pendientes automáticamente. El
seed sintético solo se inserta si la base está vacía y `SEED_DEMO_DATA=true`.

`.env.example` es la plantilla versionada. Los archivos `.env`, `.env.local` y
`.env.production` están ignorados por git para evitar subir secretos; cópialos
desde la plantilla y completa los valores reales fuera del repositorio.

Con `SEED_DEMO_DATA=true` se crean usuarios de demo con contraseña
`DemoPass123!`: `admin@acme.test`, `analista@acme.test` y `lector@global.test`.

## Variables de entorno

```bash
DATABASE_URL=postgresql://user:pass@localhost/sentinel
JWT_SECRET=una_clave_secreta_muy_larga_aqui
JWT_EXPIRES_IN=24h
JWT_REFRESH_EXPIRES_IN=30d
STRIPE_SECRET_KEY=sk_live_...
STRIPE_WEBHOOK_SECRET=whsec_...
STRIPE_PRODUCT_ID=prod_...
STRIPE_PRICE_ID=price_...
STRIPE_API_BASE=https://api.stripe.com
BASE_URL=https://sentinel.example.com
REDIS_URL=redis://127.0.0.1:6379
LEGACY_TENANT_HEADERS=false
SEED_DEMO_DATA=false
RUST_LOG=sentinel_backend=info,tower_http=info
LOG_FORMAT=json
```

En `ENVIRONMENT=production` el arranque falla si `JWT_SECRET` falta o tiene
menos de 32 caracteres.

## Autenticación

- `POST /api/auth/register` — registro con email/contraseña (bcrypt). Crea una
  empresa nueva con rol `administrador`; con `company_id` existente se une como
  `lector` (el flujo de invitaciones queda como mejora futura).
- `POST /api/auth/login` — devuelve `access_token`, `refresh_token`, `user` y
  establece cookies de sesión `HttpOnly` (`sentinel_access`, `sentinel_refresh`
  y `sentinel_csrf`).
- `POST /api/auth/refresh` — rota el refresh token (el anterior queda revocado).
  Acepta la cookie `sentinel_refresh` + cabecera `X-CSRF-Token`, o
  `refresh_token` en el cuerpo para clientes API.
- `POST /api/auth/logout` — revoca el refresh token y limpia las cookies.
- `GET /api/users/me` — perfil del usuario autenticado (requiere cookie o
  Bearer JWT).
- `GET/POST /api/keys`, `DELETE /api/keys/:id` — claves de API (`sl_...`), solo
  se muestra la clave una vez; se guarda el hash SHA-256.

El middleware valida `Authorization: Bearer <jwt>`, añade `current_user` al
request y, si el token está por expirar o expiró y llega `X-Refresh-Token`,
rota el refresh y devuelve `X-Access-Token`, `X-Refresh-Token` y `X-Expires-In`.
También acepta API keys `Bearer sl_...`.

El panel web usa `/login` para iniciar sesión o registrar una empresa. El
navegador no guarda tokens en `localStorage`: el servidor emite cookies
`HttpOnly` (`SameSite=Lax`/`Strict`), la mutación exige doble-submit CSRF
(`sentinel_csrf` + `X-CSRF-Token`) y el middleware renueva la sesión con la
cookie de refresh. El JavaScript y CSS se sirven como archivos estáticos
(`/static/*`), por lo que la CSP no necesita `'unsafe-inline'`. Las páginas `/`,
`/incident/:id` y `/portal` ya no resuelven el tenant por query params ni
incrustan datos; el servidor tampoco las usa como fuente de autorización.

Las rutas de login y registro tienen límite de intentos por cliente (30/minuto).
Con `REDIS_URL` configurado el contador es atómico y compartido entre réplicas;
si Redis no está disponible se usa un respaldo local en memoria. Todas las
respuestas incluyen cabeceras de seguridad (`CSP`, `X-Frame-Options`,
`nosniff`, `Referrer-Policy`, `Permissions-Policy`, `no-store` y HSTS en
producción).

Los clientes API pueden seguir usando `Authorization: Bearer` y recibir los
tokens en el JSON; el panel del navegador solo utiliza cookies `HttpOnly`.

## Endpoints principales

- `GET /health`, `GET /metrics` — salud y métricas Prometheus.
- Panel HTML: `/login`, `/`, `/incident/:id`, `/portal` (requieren sesión en
  el navegador) y `/comercial` (público). Activos en `/static/*`.
- `GET/POST /api/incidents`, `GET /api/incidents/:id`,
  `GET /api/incidents/:id/analysis`,
  `POST /api/incidents/:id/evidences`, `POST /api/incidents/:id/reviews`,
  `POST /api/incidents/:id/decisions`.
- `GET /api/evidences`, `GET /api/reviews`, `GET /api/reviews/pending`,
  `GET /api/context`.
- `GET /api/decisions`, `GET /api/decisions/export.csv`.
- `GET /api/proposals`, `POST /api/proposals/:id/decisions`, `GET /api/approvals`.
- `GET /api/evaluation`, `GET /api/catalog`.
- `GET /api/subscriptions`, `POST /api/subscriptions/:company_id/action`,
  `GET /api/access`.
- `GET /api/invoices`, `POST /api/invoices/:id/payments`,
  `GET /api/payment-events`, `GET /api/payment-intents`.
- `POST /api/billing/checkout` — crea cliente Stripe (con
  `metadata[company_id]`) y Checkout Session usando `STRIPE_PRICE_ID`.
- `POST /api/stripe/webhooks` — verifica la firma `Stripe-Signature` y procesa
  `checkout.session.completed`, `customer.subscription.*`, `invoice.paid`,
  `invoice.payment_succeeded`, `invoice.payment_failed` y
  `payment_intent.succeeded` / `payment_intent.payment_failed` con
  idempotencia por `event.id`.

## Stripe y desarrollo local

1. Crea producto y precio recurrente en Stripe Dashboard.
2. Configura `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`,
   `STRIPE_PRODUCT_ID`, `STRIPE_PRICE_ID`.
3. Para webhooks usa ngrok/Stripe CLI:
   `stripe listen --forward-to localhost:3000/api/stripe/webhooks`.
4. Para pruebas sin red apunta `STRIPE_API_BASE` a stripe-mock o a un mock local.

## Pruebas

Los tests de integración usan PostgreSQL real con un schema aislado por test:

```bash
export TEST_DATABASE_URL=postgresql://sentinel:sentinel@localhost:5432/sentinel_test
cargo test --workspace
```

Si `REDIS_URL` está definido, se prueba además el rate limiting compartido entre
dos instancias. Si `STRIPE_MOCK_URL` está definido, se ejecuta el checkout real
contra `stripe-mock`; sin esas variables los tests correspondientes se omiten.

Si `TEST_DATABASE_URL` no existe se intenta `DATABASE_URL` y por defecto
`postgresql://sentinel:sentinel@127.0.0.1:5432/sentinel_test`. Cubren auth,
JWT/refresh, claves API, persistencia multi-tenant, propuestas, suscripciones,
pagos idempotentes, webhooks Stripe firmados, checkout contra mock HTTP,
métricas, páginas HTML, cookies `HttpOnly`, CSRF, origen, rate limiting con
Redis y checkout contra `stripe-mock`.

Para ejecutar solo la prueba con `stripe-mock` en local:

```bash
./scripts/test-stripe-mock.sh
```

El workflow `.github/workflows/ci.yml` ejecuta formato, Clippy, comprobación de
JavaScript, tests contra PostgreSQL/Redis/`stripe-mock` y build release.

## Docker

```bash
export JWT_SECRET=una_clave_aleatoria_de_al_menos_32_caracteres
docker compose up --build
```

`docker-compose.yml` levanta PostgreSQL 16, Redis 7 y la app en `:3000`. El
contenedor aplica migraciones al iniciar. Redis comparte el rate limiting entre
réplicas; si no se define `REDIS_URL` la app usa el limitador local.

## Despliegue y operación

- `./scripts/deploy-prod.sh` valida variables, ejecuta migraciones y compila
  release sin guardar secretos.
- Migraciones reversibles en `backend/migrations/*.up.sql` y `*.down.sql`.
- Logs estructurados vía `tracing` (`LOG_FORMAT=json` en producción).
- Métricas Prometheus: `sentinel_http_requests_total`,
  `sentinel_http_request_duration_seconds`, `sentinel_auth_events_total`,
  `sentinel_decisions_total`, `sentinel_stripe_webhooks_total`,
  `sentinel_db_up`.

## Decisiones de producto

- **Escala**: decenas de empresas y hasta 200 usuarios por empresa; PostgreSQL
  con pool configurable y Redis para rate limiting compartido.
- **Precios**: Equipo USD 99/mes (10 usuarios), Empresa USD 299/mes (50),
  Corporativo USD 799/mes (200); anual = 10 meses; 30 días de prueba; sin cobro
  automático por exceso (aviso y 30 días de gracia); sin cargos por incidente;
  precio congelado 12 meses para los primeros 10 pilotos.
- **Roles**: `lector`, `analista`, `aprobador` y `administrador`; aprobación de
  propuestas separada de facturación/usuarios; gestión vía `GET /api/users` y
  `PATCH /api/users/:id/role`.
- **Checkout multi-plan**: `POST /api/billing/checkout` acepta
  `{"plan":"equipo|empresa|corporativo","billing_cycle":"monthly|annual"}` y
  crea la sesión Stripe con el precio del catálogo. Sin plan conserva el
  comportamiento legado con `STRIPE_PRICE_ID`.
- **Invitaciones y recuperación**: `POST /api/users/invitations`,
  `GET/DELETE /api/users/invitations`, `POST /api/auth/accept-invitation`,
  `POST /api/auth/forgot-password` y `POST /api/auth/reset-password`.
  En desarrollo `EXPOSE_RESET_LINKS=true` devuelve el enlace; en producción
  requiere un proveedor de correo.
- **Exportaciones programadas**: `GET/POST /api/exports/schedules`,
  `DELETE /api/exports/schedules/:id`, `POST /api/exports/schedules/:id/run`,
  `GET /api/exports/schedules/:id/runs` y
  `GET /api/exports/runs/:id/download`. Requieren plan Empresa o Corporativo
  activo y un worker en segundo plano que genera los archivos al vencer.
- **SIEM/EDR**: ingesta normalizada e idempotente mediante
  `POST /api/integrations/events` con API key (`sl_...`); sin conectores
  empaquetados ni ejecución de contención.
- **Exportación**: decisiones en CSV (BOM UTF-8 y neutralización de fórmulas)
  y Excel (`GET /api/decisions/export.xlsx`).

Detalle completo en [docs/DECISIONES-PRODUCTO.md](docs/DECISIONES-PRODUCTO.md).

## Estado del producto

La base técnica real (auth, PostgreSQL, Stripe, métricas, Docker) está
implementada. El lanzamiento comercial sigue requiriendo decisión humana sobre
precio, soporte, privacidad, retención y aprobación operativa; ver
[docs/LANZAMIENTO.md](docs/LANZAMIENTO.md).


## Prioridades 1-5 implementadas

- **Plan y plazas**: registro crea prueba real de 30 días (plan Equipo, 10 plazas);
  las rutas operativas exigen suscripción activa (`402` si venció/canceló); las
  invitaciones, altas por empresa y SCIM respetan el límite de plazas.
- **Stripe completo**: checkout multi-plan con `trial_period_days=30`, cambio de
  plan sobre suscripción existente (`POST /api/billing/change-plan`) y portal de
  cliente (`POST /api/billing/portal-session`).
- **Correo**: invitaciones y recuperación se envían por API compatible con Resend
  (`RESEND_API_KEY`, `EMAIL_FROM`, `EMAIL_API_BASE`).
- **Auditoría**: tabla `audit_logs`, consulta admin `GET /api/audit-logs`.
- **SIEM/EDR**: adaptadores por proveedor en `POST /api/integrations/:provider/events`
  para `wazuh`, `elastic`, `splunk`, `crowdstrike` y `sentinelone`.
- **Webhooks salientes**: CRUD `GET/POST/DELETE /api/webhooks`, prueba
  `POST /api/webhooks/:id/test`, entregas `GET /api/webhooks/:id/deliveries`,
  firma HMAC `X-Sentinel-Signature`, reintentos hasta 5 intentos en el worker.
- **Gestión de casos**: edición/asignación/etiquetas/cierre (`PATCH /api/incidents/:id`),
  comentarios, adjuntos hasta 10 MB (`STORAGE_DIR`), búsqueda paginada
  (`GET /api/incidents/search`), línea de tiempo y reporte PDF.
- **IA real**: proveedor compatible OpenAI (`LLM_API_KEY`, `LLM_BASE_URL`,
  `LLM_MODEL`), presupuesto mensual de tokens, registro de consumo/costo
  (`GET /api/ai/usage`), validación de citas de evidencia, defensa de prompt
  injection y fallback determinista.
- **Búsqueda**: `GET /api/search` con full-text en español y ranking sobre
  incidentes, decisiones y evidencias.
- **Evaluación continua**: `POST /api/evaluation/run` y `GET /api/evaluation/history`.
- **Seguridad empresarial**: 2FA TOTP con códigos de recuperación
  (`/api/auth/2fa/*`), SSO OIDC (`/api/auth/sso/*`), SCIM 2.0
  (`/scim/v2/Users`, `/api/scim/tokens`), roles personalizados
  (`/api/custom-roles`), API keys con scopes y expiración.
- **Privacidad y operación**: exportación total `GET /api/company/export`,
  borrado `DELETE /api/company`, limpieza periódica de tokens/estados vencidos,
  retención opcional (`INCIDENT_RETENTION_DAYS`).
- **Documentación y monitoreo**: `GET /openapi.json`, dashboard
  `monitoring/grafana-dashboard.json`, alertas `monitoring/alerts.yml`,
  `scripts/e2e-smoke.sh`, `scripts/load-smoke.sh`, `scripts/soak-test.sh` y `scripts/ha-smoke.sh`.

Variables nuevas documentadas en `.env.example` y `docker-compose.yml`.


## Brechas funcionales cerradas

- **Ingesta inteligente**: reglas por fuente/título/severidad/etiquetas (`/api/ingest-rules`) y correlación de alertas en el mismo incidente durante 24 h.
- **Notificaciones**: canales Slack, Teams y correo (`/api/notification-channels`) con prueba y entregas registradas.
- **SSO/SCIM completos**: mapeo de grupos a roles, JIT (`OIDC_AUTO_PROVISION`) y SCIM Groups (`/scim/v2/Groups`).
- **Almacenamiento**: adjuntos locales o S3/MinIO con firma AWS SigV4.
- **Cola de trabajos**: tabla `jobs`, worker dedicado y procesamiento desacoplado de exportaciones, webhooks, limpieza, reportes, escaneos, feeds y polls; resumen de salud en `GET /api/jobs/summary` y reintento manual de fallidos en `POST /api/jobs/:id/retry`.
- **Búsqueda vectorial/RAG**: `LLM_EMBEDDING_MODEL`, `POST /api/search/reindex`, `/api/search?mode=semantic`, `/api/incidents/:id/related` y `/api/incidents/:id/analysis/rag`.
- **Facturación avanzada**: `BILLING_CURRENCY`, `STRIPE_AUTOMATIC_TAX`, `POST /api/billing/seats`, PDF en `GET /api/invoices/:id/pdf`.
- **Caso y aprobaciones**: `POST /api/incidents/:id/proposals` con `required_approvals`, plantillas `/api/case-templates`, SLA `GET /api/sla/overdue`.
- **Reportes y analítica**: `/api/reports/executive`, `/api/reports/schedules`, `/api/analytics/overview`, `/api/audit-logs/export.csv`.
- **PWA y UX**: manifest, service worker offline, modo oscuro, i18n ES/EN y onboarding.
- **Cumplimiento**: ver [docs/DPA.md](docs/DPA.md) y [docs/CUMPLIMIENTO.md](docs/CUMPLIMIENTO.md).


## IA BYO vs gestionada y seguridad autónoma

- **Modos de IA**: `local` (gratis), `byo` (tu propio modelo/API key cifrada, incluido en Empresa/Corporativo) y `platform` (addon USD 49/mes). Configuración: `/api/ai/settings`, precios: `/api/ai/pricing`, addon: `/api/billing/ai-addon`.
- **Detección y veredicto**: el motor analiza señales de seguridad, crea incidentes con veredicto (`ataque_confirmado`, `sospechoso`, `falso_positivo`, `indeterminado`), confianza y evidencia; clasifica incidentes automáticamente y permite reevaluarlos en `/api/incidents/:id/classify`.
- **Contención**: políticas `/api/security/policy` (`enforce`/`monitor`), bloqueo de IPs en la API, cuarentena, acciones `/api/incidents/:id/containment`, eventos salientes `security.verdict` y `security.containment`.
- Documento completo: [docs/IA-Y-CONTENCION.md](docs/IA-Y-CONTENCION.md).


## SecOps completo (monitorización, detección, respuesta, hunting, forense, protección, threat intel, hardening, SOAR y UEBA)

- **Agentes y activos**: inventario `/api/assets`, check-in `/api/agents/checkin`, comandos `/api/assets/:id/commands` y confirmación `/api/agents/commands/:id/ack`. Agentes Linux/macOS (`scripts/sentinel-agent.sh`) y Windows PowerShell (`scripts/sentinel-agent.ps1`), instaladores systemd/LaunchDaemon/tarea programada que instalan automáticamente dependencias/herramientas del host (`forensics` por defecto con `dcfldd`/`dc3dd`/`sleuthkit`, ClamAV, firewall y utilidades; manifiesto e inventario `tool_inventory`), verificación de checksum/firma y workflow de release con firma condicional; ver [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md) (modo simulación por defecto; `SENTINEL_AGENT_LIVE=1` para acciones reales; los binarios/paquetes firmados requieren certificados/claves externos).
- **Monitorización**: sondas HTTP `/api/monitor-targets`, resumen `/api/monitoring/overview`, job `monitoring.run`.
- **Detección**: reglas `/api/detection-rules`, importación Sigma `/api/detection-rules/import-sigma` (condiciones booleanas y correlación multi-evento), telemetría `/api/telemetry/events`, IoCs `/api/threat-intel/indicators`.
- **Respuesta**: aislamiento de activo, bloqueo de IP pública (y bloqueo opt-in de IPs privadas/ULA/link-local con `auto_block_private_ips`; loopback siempre protegido y omisiones registradas como `skipped`), cuarentena, comandos y acciones `/api/incidents/:id/containment`.
- **Threat hunting**: `/api/hunts/run`, hipótesis guardadas `/api/hunts/saved`, programación `daily/weekly/monthly` y job `hunts.run`.
- **Forense**: recolección ampliada `/api/incidents/:id/forensics` (artefactos volátiles y metadatos de disco/memoria), sellado SHA-256 + HMAC, cadena de custodia encadenada `/api/forensics/:id/custody` con verificación `/api/forensics/:id/custody/verify`, sellado WORM/HMAC `/api/forensics/:id/seal` (con `FORENSIC_SEAL_KEY` obligatoria en producción y fallo cerrado), verificación de artefactos y objetos sellados `/api/forensics/:id/verify` y manifiesto firmado `/api/forensics/:id/manifest`. La captura completa de RAM/imagen de disco requiere herramientas externas (ver límites en docs/SECOPS.md).
- **Inteligencia**: feeds STIX/MISP/CSV `/api/threat-intel/feeds` con job `threat_intel.feeds`.
- **Descubrimiento y métricas**: activos descubiertos `/api/discovery/assets` (promoción a activo), escaneo controlado con fingerprinting `/api/discovery/scans`, poller SNMP v2c/SNMPv3 authNoPriv `/api/collectors/snmp`, colectores NetFlow/IPFIX (IPv4/IPv6 y campos variables), sFlow v5, SNMP traps v1/v2c y Syslog con bindings por IP exportadora (fail-closed entre tenants) y métricas `/api/metrics/samples`.
- **Protección y hardening**: `/api/protection/overview`, `/api/hardening/overview`, remediación `/api/hardening/remediate`.
- **UEBA**: anomalías `/api/ueba/anomalies` con línea base por tenant, sensibilidad y supresiones (`/api/ueba/settings`, `/api/ueba/suppressions`), creación de incidentes `/api/ueba/analyze`, job `ueba.analyze`.
- **SOAR**: playbooks `/api/playbooks` con editor visual, reintentos por paso, ejecuciones `/api/playbooks/runs` con aprobación humana para acciones destructivas (`block_ip`, aislamiento, comandos, `disable_user`/`enable_user`, `force_logout`), rollback de acciones reversibles (`/api/playbooks/runs/:id/rollback`) y cancelación cooperativa de ejecuciones en curso o pendientes (`/api/playbooks/runs/:id/cancel`).
- **Interfaz**: panel SOC en `/portal` visible por roles (lectura para todos, escritura con `incidents.write`, aprobaciones con `proposals.approve`, colectores con `company.manage`) con activos, hardening/remediación, descubrimiento/escaneo, colectores, métricas, hunting programado, feeds, playbooks/aprobaciones, Sigma/UEBA y cadena de custodia forense; incluye exportación CSV de auditoría, activación/desactivación de usuarios, gestión y revocación de tokens SCIM y claves API personales, y mejoras de accesibilidad (landmarks, foco visible, etiquetas/ARIA, tablas con `scope`).
- **Readiness, soak y HA**: `/livez`, `/health`, `/readyz`, apagado ordenado con SIGTERM, `scripts/soak-test.sh` (percentiles p95/p99 y error budget) y `scripts/ha-smoke.sh` (dos réplicas locales compartiendo PostgreSQL/Redis, sesión stateless, escritura A→B y failover básico con SIGTERM).
- Documentación y límites: [docs/SECOPS.md](docs/SECOPS.md).
