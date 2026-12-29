# IA BYO / gestionada y contención autónoma

## Modelos de IA y precios

| Modo | Precio | Planes | Quién paga tokens |
|------|--------|--------|-------------------|
| `local` | USD 0 | Todos | Nadie: analista determinista local |
| `byo` | USD 0 | Empresa / Corporativo activo | El cliente paga directamente a su proveedor |
| `platform` | USD 49/mes addon | Empresa / Corporativo activo | La plataforma provee el modelo con presupuesto mensual |

- `GET /api/ai/pricing` expone los tres modos y el precio del addon.
- El administrador configura el modo en `PUT /api/ai/settings`.
- En modo `byo` la API key del cliente se cifra con ChaCha20-Poly1305 (`ENCRYPTION_KEY` o derivada de `JWT_SECRET`) y nunca se devuelve por la API.
- En modo `platform` se requiere activar el addon (`POST /api/billing/ai-addon`), que genera una factura pendiente de USD 49 y habilita el modelo global de la plataforma.
- Si el presupuesto mensual se agota, la evaluación cae al analista local determinista sin cortar el servicio.
- El registro de consumo (`ai_usage`) guarda `billing_mode` (`local`, `byo`, `platform`), tokens y costo estimado.

## Motor autónomo de detección y veredicto

El producto observa señales de seguridad y decide si un evento es un hackeo:

- **Señales registradas**: logins fallidos, rate limiting, CSRF/origen denegado, API keys inválidas y patrones de inyección SQL/XSS/traversal en la URL.
- **Detección por reglas** (`security_events` procesados por el job `security.detect` cada minuto):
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
- **Clasificación de incidentes** (`POST /api/incidents/:id/classify` y automática al crear/ingerir): analiza título, resumen y evidencias con indicadores de ataque y benignos; guarda confianza y razón.
- **Contención** según política (`GET/PUT /api/security/policy`):
  - modo `enforce` (por defecto): crea incidente en cuarentena, bloquea la IP pública atacante 60 minutos y registra acciones en `containment_actions`;
  - modo `monitor`: solo registra y deja acciones pendientes de aprobación;
  - las IPs loopback/privadas nunca se bloquean automáticamente;
  - `POST /api/security/detect` ejecuta la detección manualmente; el worker la ejecuta cada minuto;
  - `GET /api/security/blocked` y `DELETE /api/security/blocked/:id` permiten revisar y desbloquear;
  - la API rechaza con `403` las peticiones de IPs bloqueadas;
  - `GET /api/incidents/:id/containment` muestra las acciones ejecutadas.
- Eventos salientes `security.verdict` y `security.containment` permiten integrar EDR/SOAR para aislar hosts reales.

### Límites honestos

El bloqueo automático es dentro de la aplicación (API, sesiones, IPs a nivel de aplicación) y no modifica firewalls del sistema operativo ni aísla hosts por sí solo: para aislamiento de endpoint se envía el evento firmado al EDR/SOAR configurado. Las decisiones son deterministas y explicables; no se ejecutan acciones destructivas sobre equipos.
