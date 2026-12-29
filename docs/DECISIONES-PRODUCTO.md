# Decisiones de producto — Sentinel Ledger

Decisiones tomadas para destrabar el lanzamiento sin exponer al cliente a
sorpresas comerciales ni a costos desproporcionados. Son revisables con datos
de uso reales, pero ya están reflejadas en la API, la interfaz y la
documentación operativa.

## 1. Escala inicial

- Objetivo: decenas de empresas y hasta 200 usuarios por empresa en el plan
  máximo; operación normal de 10 a 50 usuarios.
- PostgreSQL con pool configurable y migraciones reversibles; Redis comparte
  rate limiting entre réplicas.
- La arquitectura evita cargos por volumen de incidentes o evidencias en el
  rango de uso esperado. El límite práctico se vigila por métricas y capacidad
  del servidor, no con bloqueos sorpresivos al cliente.
- Retención: 24 meses en plan Empresa y Corporativo; el plan Equipo conserva el
  historial operativo mientras la suscripción esté activa. Cualquier cambio de
  retención se comunicará antes de aplicarse.

## 2. Precios y trato al cliente

| Plan | Mensual | Anual | Usuarios | Incluye |
|------|---------|-------|----------|---------|
| Equipo | USD 99 | USD 990 | Hasta 10 | Incidentes, evidencias, decisiones, CSV/Excel, API REST, soporte por correo (48 h hábil). |
| Empresa | USD 299 | USD 2.988 | Hasta 50 | Todo lo de Equipo, ingesta SIEM/EDR por API, exportaciones programadas, soporte prioritario (24 h hábil), retención 24 meses. |
| Corporativo | USD 799 | USD 7.990 | Hasta 200 | Todo lo de Empresa, varias unidades y acompañamiento de incorporación. |

Reglas para no presionar al cliente:

- **30 días de prueba** en todos los planes.
- **Sin cobro automático por exceso**: si se superan los usuarios contratados,
  se avisa y se otorgan 30 días de gracia para elegir el plan; no se corta el
  acceso ni se factura retroactivamente sin acuerdo.
- **Sin cargos por incidente ni por evidencia** en uso razonable.
- **Anual = 10 meses** (dos meses de ahorro).
- **Precio congelado 12 meses** para los primeros 10 clientes de piloto.
- Cancelación en cualquier momento; los datos pueden exportarse en CSV o Excel.
- Los cobros reales solo se activan cuando el operador configura Stripe con
  claves, precio y webhook; sin esa configuración la API devuelve 503 y no cobra.

Los SKU del catálogo (`GET /api/catalog`) son `SENTINEL-LEDGER-EQUIPO`,
`SENTINEL-LEDGER-EMPRESA` y `SENTINEL-LEDGER-CORPORATIVO`.

## 3. Roles granulares

| Rol | Opera incidentes/evidencias/revisiones/decisiones | Aprueba propuestas | Gestiona usuarios, plan y pagos | Exporta |
|-----|:---:|:---:|:---:|:---:|
| `lector` | No | No | No | Sí |
| `analista` | Sí | No | No | Sí |
| `aprobador` | No | Sí | No | Sí |
| `administrador` | Sí | Sí | Sí | Sí |

- Un administrador puede cambiar el rol de otro usuario de su empresa mediante
  `PATCH /api/users/:id/role`; nunca puede degradar al último administrador.
- `GET /api/users` es solo para administradores.
- La separación evita que quien factura o administra sea obligatoriamente quien
  aprueba propuestas sensibles.

## 4. Integración SIEM/EDR

Se adopta un contrato de **ingesta normalizada por API** en lugar de conectores
propietarios uno a uno. Cualquier SIEM/EDR con capacidad de webhook o script
puede integrarse.

- Endpoint: `POST /api/integrations/events` con `Authorization: Bearer sl_...`
  (API key creada en `POST /api/keys` por un usuario analista o administrador).
- Cuerpo JSON:

```json
{
  "source": "crowdstrike-edr",
  "external_id": "alert-2026-001",
  "title": "Detección de proceso sospechoso",
  "severity": "high",
  "summary": "El EDR bloqueó un binario no firmado en SRV-01.",
  "evidence": {
    "kind": "edr",
    "description": "Alerta original del EDR",
    "content": "Host SRV-01; proceso powershell.exe; acción bloqueada."
  }
}
```

- `severity` acepta `critical/high/medium/low/info` o `alta/media/baja`; se
  normaliza a `alta`, `media` o `baja`.
- **Idempotencia**: la combinación `(empresa, source, external_id)` crea un solo
  incidente. Un reenvío devuelve `200` con `duplicate: true` y el mismo
  `incident_id`; el alta original devuelve `201`.
- Límites: `source` hasta 40 caracteres alfanuméricos/`-_.`, `external_id` 128,
  `title` 200, `summary` 4000, evidencia hasta 10 000 caracteres.
- `GET /api/integrations/events` lista las últimas 100 ingestas de la empresa.
- El endpoint solo crea incidentes y evidencias; nunca ejecuta contención.
- Los conectores directos y las exportaciones programadas quedan como trabajo
  de integración posterior sobre este contrato; el plan Empresa los menciona
  como capacidad contratable, no como conector ya empaquetado.

## 5. Exportación CSV/Excel

- `GET /api/decisions/export.csv` y `GET /api/decisions/export.xlsx` están
  disponibles para todos los roles válidos de la empresa.
- El CSV incluye BOM UTF-8 y neutraliza celdas que empiezan con `=`, `+`, `-`,
  `@`, tabulador o retorno para evitar inyección de fórmulas en Excel.
- El XLSX tiene encabezados en negrita, anchos de columna, panel congelado y
  autofiltro; usa la librería `rust_xlsxwriter`.
- Ambas exportaciones respetan el aislamiento por empresa.

## Decisiones abiertas para una revisión posterior con clientes reales

- Validar disposición a pagar de los tres planes con los primeros pilotos.
- Medir consumo real de IA antes de incluir un límite o add-on de IA.
- Evaluar conectores empaquetados para los SIEM/EDR más pedidos.


## 6. Checkout multi-plan, invitaciones y exportaciones programadas

Implementado como continuación del bloque de decisiones:

- **Checkout multi-plan**: el administrador elige plan y ciclo; el servidor
  toma el monto del catálogo vigente (USD 99/299/799 mensual; 990/2.988/7.990
  anual) y crea la sesión Stripe con `price_data` recurrente. Los metadatos
  `plan`, `billing_cycle` y `seats` viajan a la sesión y a la suscripción; los
  webhooks actualizan plan, plazas y ciclo en PostgreSQL. El campo
  `STRIPE_PRICE_ID` queda como compatibilidad legada.
- **Invitaciones**: el administrador invita por email y rol (vigencia 7 días,
  token de un solo uso, hash en base de datos). Si la cuenta no existe, quien
  acepta crea su contraseña y recibe sesión con cookies HttpOnly/CSRF.
- **Recuperación de contraseña**: token de un solo uso con vigencia 1 hora,
  respuesta uniforme para no revelar emails registrados y revocación de todos
  los refresh tokens al cambiar la contraseña. En desarrollo
  `EXPOSE_RESET_LINKS=true` permite mostrar el enlace; para producción falta
  integrar un proveedor de correo.
- **Exportaciones programadas**: programaciones diaria/semanal/mensual en CSV o
  Excel, ejecución manual y worker que genera archivos (tabla `export_runs`)
  descargables por la empresa. Incluidas en plan Empresa y Corporativo;
  requieren suscripción activa de ese plan.


## 7. Prioridades 1-5 ejecutadas

1. **Comercial y acceso**: prueba real de 30 días, bloqueo operativo por plan
   vencido/cancelado, límite de plazas en invitaciones/altas/SCIM, cambio de
   plan Stripe, portal de cliente, correo transaccional y auditoría.
2. **Vigilancia**: adaptadores de ingesta Wazuh, Elastic, Splunk, CrowdStrike y
   SentinelOne; webhooks salientes firmados con HMAC y reintentos.
3. **Casos**: adjuntos (10 MB, almacenamiento local configurable), edición,
   asignación, etiquetas, cierre, comentarios, búsqueda paginada, línea de
   tiempo y reporte PDF.
4. **IA**: LLM compatible OpenAI con presupuesto mensual, medición de tokens y
   costo, validación de evidencia citada, defensa de prompt injection y
   fallback local; búsqueda full-text en español y evaluación continua guardada.
5. **Empresa**: 2FA TOTP, SSO OIDC, SCIM 2.0, roles personalizados, API keys con
   scopes/expiración, exportación y borrado de empresa, limpieza/retención,
   OpenAPI, dashboard de Grafana, alertas Prometheus y scripts de smoke/carga.

Siguen dependiendo de infraestructura/credenciales externas: dominio+TLS,
Stripe de producción, backups automatizados, proveedor de correo verificado,
facturación fiscal y soporte humano.


## 8. Brechas funcionales cerradas

- Conectores directos por adaptadores y reglas de ingesta/correlación por huella de título en ventana de 24 h.
- Notificaciones Slack/Teams/correo por evento con historial de entregas.
- SSO OIDC con mapeo de grupos a roles y aprovisionamiento JIT controlado; SCIM Users y Groups.
- Adjuntos con almacenamiento local o S3/MinIO (firma SigV4).
- Cola de trabajos en PostgreSQL con worker dedicado y CLI de worker.
- Búsqueda vectorial con embeddings (`document_embeddings`), reindexación y RAG con decisiones históricas citadas.
- Facturación multi-moneda (USD/EUR/MXN), impuesto automático Stripe, cambio de plazas con prorrateo y PDF de factura.
- Aprobaciones multinivel, plantillas de caso, SLA y alertas de vencimiento.
- Reportes ejecutivos programados por correo, panel de analítica y exportación CSV de auditoría.
- PWA instalable, modo oscuro, i18n base ES/EN, onboarding guiado y CI con E2E de navegador y carga.
- Retención por plan, DPA y guía de cumplimiento/residencia.


## 9. IA BYO/gestionada y contención autónoma

- Tres modos de IA: local (incluido), BYO (cliente paga su proveedor, incluido en Empresa/Corporativo) y plataforma (addon USD 49/mes con factura pendiente). Claves BYO cifradas con ChaCha20-Poly1305.
- Motor de seguridad: registra señales (login fallido, rate limit, CSRF, API keys inválidas, inyección), detecta fuerza bruta/abuso/inyección, crea incidentes con veredicto (`ataque_confirmado`, `sospechoso`, `falso_positivo`, `indeterminado`), confianza y razón.
- Contención automática configurable (`enforce`/`monitor`): cuarentena, bloqueo de IP pública en la API, desactivación opcional de usuarios, acciones registradas y webhooks `security.verdict`/`security.containment`.
- Detalle en [IA-Y-CONTENCION.md](IA-Y-CONTENCION.md).
