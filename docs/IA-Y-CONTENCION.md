# IA BYO / gestionada y contención autónoma

## Modelos de IA y precios

| Modo | Precio | Planes | Quién paga tokens |
|------|--------|--------|-------------------|
| `local` | USD 0 | Todos | Nadie: analista determinista local |
| `byo` | USD 0 | Empresa / Corporativo activo | El cliente paga directamente a su proveedor |
| `platform` | USD 49/mes addon | Empresa / Corporativo activo | La plataforma provee el modelo con presupuesto mensual |

- `GET /api/ai/pricing` expone los tres modos y el precio del addon.
- El administrador configura el modo en `PUT /api/ai/settings`.
- En modo `byo` la API key del cliente se cifra con ChaCha20-Poly1305
  (`ENCRYPTION_KEY` o derivada de `JWT_SECRET`) y nunca se devuelve por la API.
- En modo `platform` se requiere activar el addon (`POST /api/billing/ai-addon`),
  que genera una factura pendiente de USD 49 y habilita el modelo global de la
  plataforma.
- Si el presupuesto mensual se agota, la evaluación cae al analista local
  determinista sin cortar el servicio.
- El registro de consumo (`ai_usage`) guarda `billing_mode` (`local`, `byo`,
  `platform`), tokens y costo estimado.

## Motor autónomo de detección y veredicto

El producto observa señales de seguridad y decide si un evento es un ataque:

- **Señales registradas**: logins fallidos, rate limiting, CSRF/origen denegado,
  API keys inválidas y patrones de inyección SQL/XSS/traversal en la URL.
- **Detección por reglas** (`security_events` procesados por el job
  `security.detect` cada minuto):
  - fuerza bruta: 5+ logins fallidos en 15 min desde una IP;
  - abuso de rate limit: 8+ denegaciones;
  - CSRF/origen: 5+ denegaciones;
  - escaneo de API keys: 10+ claves inválidas;
  - inyección: 1 intento.
- **Veredicto automático** (`verdict` en el incidente):
  - `ataque_confirmado` con confianza, motivo y evidencia;
  - `sospechoso`;
  - `falso_positivo`;
  - `indeterminado`.
- **Clasificación de incidentes** (`POST /api/incidents/:id/classify` y
  automática al crear/ingerir): analiza título, resumen y evidencias con
  indicadores de ataque y benignos; guarda confianza y razón.
- **Reglas y correlación**: además de las señales anteriores, las reglas
  (`/api/detection-rules`), Sigma (`/api/detection-rules/import-sigma`) y
  correlación multi-evento crean incidentes con evidencia y contención según
  política.

## Política y contención

- `GET/PUT /api/security/policy` configura por tenant:
  - `mode`: `enforce` (por defecto) o `monitor`;
  - `auto_block_ips`: bloqueo de IPs públicas atacantes durante 60 minutos;
  - `auto_block_private_ips`: opt-in para bloquear IPs privadas/ULA/link-local;
  - `auto_disable_users`: desactivación automática de usuarios identificados;
  - `auto_revoke_keys`: revocación de claves/refresh tokens;
  - `auto_isolate_assets`: aislamiento del activo que coincide con la IP del
    incidente y encolado de `isolate_network` al agente conectado.
- Loopback nunca se bloquea. Cuando una IP loopback/privada no se bloquea se
  registra una acción `block_ip` con `status=skipped` y motivo
  (`loopback_protected` o `private_ip_policy_disabled`).
- El bloqueo de IPs se aplica en el middleware de la API: las peticiones desde
  una IP bloqueada reciben `403`.
- `POST /api/security/detect` ejecuta la detección manualmente; el worker la
  ejecuta cada minuto.
- `GET /api/security/blocked` y `DELETE /api/security/blocked/:id` permiten
  revisar y desbloquear.
- `GET /api/incidents/:id/containment` muestra las acciones registradas
  (`block_ip`, `isolate_asset`, `disable_user`, `force_logout`, etc.).
- Los eventos salientes `security.verdict` y `security.containment` permiten
  integrar webhooks/SOAR/EDR.
- Playbooks SOAR: pasos destructivos requieren aprobación humana; `block_ip`,
  `isolate_asset`, `restore_network`, `command`, `kill_process`,
  `disable_user`, `enable_user` y `force_logout` están soportados con rollback
  cuando es reversible y cancelación cooperativa entre pasos.

## Límites honestos

- El bloqueo automático de IP y la cuarentena son controles de la aplicación.
  El aislamiento real del host requiere el agente en modo `SENTINEL_AGENT_LIVE=1`
  con privilegios de root/administrador, o un EDR/SOAR conectado; el agente y los
  instaladores instalan automáticamente las herramientas disponibles del host.
- Los controles live de firewall (`iptables`/`pfctl`/Windows Firewall) pueden
  afectar la conectividad si se configuran mal; se recomienda validar en un
  entorno controlado y conservar `SENTINEL_SERVER_IP`.
- Las decisiones son deterministas y explicables; no garantizan detección ni
  atribución perfectas y no sustituyen la revisión humana en incidentes críticos.
- Los proveedores externos de IA, Stripe, correo, OIDC y S3 requieren
  credenciales y configuración; sin ellas se usan los modos locales o los
  endpoints devuelven error/`503` sin simular operaciones reales.
