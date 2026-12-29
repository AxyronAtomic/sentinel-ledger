# Decisiones de producto — Sentinel Ledger

Decisiones vigentes reflejadas en la API, la interfaz, la base de datos y la
documentación operativa.

## 1. Arquitectura y escala

- Backend Rust/Axum con PostgreSQL (migraciones reversibles y `sqlx`) y Redis
  para rate limiting compartido entre réplicas.
- Operación multiempresa con `company_id` en todas las entidades y consultas.
- Cola de jobs en PostgreSQL con `FOR UPDATE SKIP LOCKED` y worker dedicado.
- Hasta 200 usuarios por empresa en el plan máximo; el límite práctico de
  volumen se vigila por métricas y capacidad del servidor.
- Almacenamiento de adjuntos y artefactos con `STORAGE_DIR` local o S3/MinIO
  compatible con SigV4.
- Retención configurable con `INCIDENT_RETENTION_DAYS`; por defecto 12 meses en
  plan Equipo y 24 meses en Empresa/Corporativo.
- La residencia depende de la región donde se despliegue cada componente; ver
  [CUMPLIMIENTO.md](CUMPLIMIENTO.md).

## 2. Planes y catálogo

| SKU | Plan | Mensual | Anual | Usuarios |
|-----|------|---------|-------|----------|
| `SENTINEL-LEDGER-EQUIPO` | Equipo | USD 99 | USD 990 | Hasta 10 |
| `SENTINEL-LEDGER-EMPRESA` | Empresa | USD 299 | USD 2.988 | Hasta 50 |
| `SENTINEL-LEDGER-CORPORATIVO` | Corporativo | USD 799 | USD 7.990 | Hasta 200 |

Reglas vigentes:

- 30 días de prueba en todos los planes.
- Equipo y Corporativo: anual equivalente a 10 meses; Empresa mantiene tarifa anual publicada de USD 2.988.
- Sin cargos por incidente ni por evidencia en uso razonable.
- Soporte por correo: 48 h hábil en Equipo y prioritario 24 h hábil en Empresa/Corporativo.
- Sin recargos ocultos por varias unidades; precio congelado 12 meses para los primeros 10 clientes.
- Sin cobro automático por exceso de usuarios: aviso y 30 días de gracia para
  elegir el plan; no se corta el acceso de forma retroactiva.
- Los cobros reales solo se activan con Stripe configurado
  (`STRIPE_SECRET_KEY` y `STRIPE_WEBHOOK_SECRET`); sin configuración los
  endpoints de cobro devuelven `503` y no se realiza ningún cargo.
- `GET /api/catalog` (autenticado) y `GET /api/public/catalog` (público para la
  página `/comercial`) exponen los planes con `publication_status: "vigente"`.

Detalle en [CATALOGO.md](CATALOGO.md) y [FACTURACION.md](FACTURACION.md).

## 3. Roles y permisos

| Rol | Opera incidentes/evidencias/revisiones/decisiones | Aprueba propuestas | Gestiona usuarios, plan y pagos | Exporta |
|-----|:---:|:---:|:---:|:---:|
| `lector` | No | No | No | Sí |
| `analista` | Sí | No | No | Sí |
| `aprobador` | No | Sí | No | Sí |
| `administrador` | Sí | Sí | Sí | Sí |

- Roles personalizados con permisos (`incidents.write`,
  `proposals.approve`, `company.manage`, `data.export`, `audit.read`).
- `GET /api/users`, `PATCH /api/users/:id/role` y
  `PATCH /api/users/:id/active` requieren administración; un administrador no
  puede degradar ni desactivar al último administrador activo ni desactivarse a
  sí mismo.
- El acceso comercial (`access_enabled`) controla la entrada a rutas operativas
  pero no modifica el rol ni los permisos almacenados.

## 4. Autenticación e identidad

- Contraseñas con bcrypt; sesiones con JWT/cookies `HttpOnly` (`sentinel_access`,
  `sentinel_refresh`, `sentinel_csrf`), doble-submit CSRF, refresh tokens
  rotativos y revocación.
- 2FA TOTP con códigos de recuperación de un solo uso.
- SSO OIDC con mapeo de grupos a roles y aprovisionamiento JIT controlado.
- SCIM 2.0 Users/Groups con tokens por empresa; los tokens se muestran una sola
  vez y se guardan como hash.
- API keys personales (`sl_...`) con scopes, expiración, último uso y
  revocación; se guarda solo el hash.
- En desarrollo pueden habilitarse cabeceras legacy
  (`LEGACY_TENANT_HEADERS=true`, `X-Sentinel-Company`/`X-Sentinel-User`); en
  producción están desactivadas.

## 5. Ingesta e integraciones

- Contrato normalizado por API: `POST /api/integrations/events` con API key
  `Bearer sl_...`, idempotencia por `(empresa, source, external_id)` y creación
  de incidente/evidencia; nunca ejecuta contención por sí solo.
- Adaptadores por proveedor: `POST /api/integrations/:provider/events` para
  `wazuh`, `elastic`, `splunk`, `crowdstrike` y `sentinelone`.
- Reglas de ingesta (`/api/ingest-rules`) con correlación por huella en ventana
  de 24 h.
- Webhooks salientes firmados con HMAC-SHA256 (`X-Sentinel-Signature`) y
  reintentos; canales de notificación Slack/Teams/correo.
- Feeds de threat intelligence STIX/MISP/CSV con validación SSRF y
  `threat_intel.feeds` como job programado.

## 6. Exportaciones y casos

- Decisiones en CSV (BOM UTF-8 y neutralización de fórmulas) y Excel
  (`/api/decisions/export.csv`, `/api/decisions/export.xlsx`).
- Exportaciones programadas diaria/semanal/mensual en CSV/Excel para planes
  Empresa/Corporativo.
- Auditoría exportable en CSV (`/api/audit-logs/export.csv`).
- Casos con comentarios, adjuntos (hasta 10 MB), etiquetas, asignación,
  búsqueda paginada, línea de tiempo, plantillas, SLA y reporte PDF.
- Aprobaciones multinivel en propuestas y auditoría de cada decisión.

## 7. IA y contención autónoma

- Modos de IA: `local` (determinista, incluido), `byo` (API compatible OpenAI
  del cliente con clave cifrada ChaCha20-Poly1305, incluido en
  Empresa/Corporativo) y `platform` (addon de USD 49/mes con presupuesto
  mensual).
- Presupuesto y consumo de tokens registrados por empresa; al agotarse el
  presupuesto se usa el analista local determinista.
- Detección y veredicto explicables sobre señales de seguridad, reglas propias,
  Sigma, correlación y umbrales; la política por tenant decide el modo
  `monitor`/`enforce` y la contención.
- Contención en API (cuarentena, bloqueo de IPs, desactivación de usuario,
  revocación de tokens) y contención de host mediante comandos al agente
  conectado (`isolate_network`, `restore_network`, hardening, etc.).
- Detalle en [IA-Y-CONTENCION.md](IA-Y-CONTENCION.md) y
  [SECOPS.md](SECOPS.md).

## 8. Operación y calidad

- CI ejecuta formato, Clippy, tests de integración con PostgreSQL/Redis reales
  y `stripe-mock`, build release, Playwright, smoke HTTP, carga, soak y HA local.
- Migraciones reversibles y verificación de roundtrip up/down/up.
- Readiness (`/readyz`), liveness (`/livez`), apagado ordenado con `SIGTERM` y
  worker de jobs que se detiene de forma ordenada.
- Artefactos de agente con checksums SHA-256; la firma GPG/Authenticode/Developer
  ID es condicional y requiere credenciales externas.
- Los límites honestos de cada módulo están en [SECOPS.md](SECOPS.md) y
  [AGENT_INSTALL.md](AGENT_INSTALL.md).
