# Inventario de integración — carrera 10

## Alcance de la revisión

La revisión se realizó sobre Sentinel Ledger local. No se encontró código, datos ni
configuración de cuentas, catálogo, pagos o facturas de AXYRON Atomic Platform.

No se modificó ni consultó Atomic Platform. El lanzamiento de la primera versión
será independiente; su integración se considera para versiones posteriores.

## Inventario local existente

| Dominio | Estado actual | Responsable previsto |
|---|---|---|
| Empresa | Datos sintéticos `ACME-001` y `GLOBAL-002` | Sentinel Ledger |
| Usuario operativo | Usuarios sintéticos y roles | Sentinel Ledger |
| Incidentes | Memoria local sintética | Sentinel Ledger |
| Evidencias | Memoria local sintética | Sentinel Ledger |
| Decisiones operativas | Memoria local sintética | Sentinel Ledger |
| Precio piloto | No definido hasta medir el costo de operación y el uso de IA | Sentinel Ledger |
| Plan comercial | No implementado para el lanzamiento independiente | Sentinel Ledger; integración comercial de Atomic Platform en versión futura |
| Equipos contratados | Sin precio ni control de producción | Sentinel Ledger |
| Suscripción | No implementada | Pendiente definir |
| Pago | Stripe Checkout y webhooks configurables | Configurar claves y precio |
| Factura | No implementada | Pendiente definir |
| Activación comercial | No implementada | Pendiente definir |

## Interfaces disponibles

- HTTP/JSON local para incidentes, evidencias, análisis y decisiones.
- HTML local para consultar la demo.
- Cabeceras sintéticas `X-Sentinel-Company` y `X-Sentinel-User`.
- Exportación CSV de decisiones.
- Reporte de evaluación JSON.

## Interfaces faltantes

- Identidad real y autenticación robusta.
- Persistencia y migraciones.
- API de sincronización comercial.
- Identificadores comunes de empresa, usuario, plan y suscripción.
- Catálogo y precios publicados.
- Alta, renovación y cancelación.
- Confirmación de pagos.
- Emisión e identificación de facturas.
- Control de plazas contratadas.
- Activación y revocación del acceso.
- Webhooks o reintentos idempotentes.
- Separación formal entre acceso comercial y autorización operativa.

## Responsabilidad por dato

| Dato | Propietario |
|---|---|
| Incidente, evidencia, análisis y decisión operativa | Sentinel Ledger |
| Rol operativo del usuario | Sentinel Ledger |
| Cuenta comercial, plan y equipos | Sentinel Ledger para la primera versión independiente |
| Pago confirmado y factura | Sin implementación real en la primera versión |
| Estado de acceso derivado del plan | Sentinel Ledger para la primera versión independiente |
| Permisos operativos dentro de Sentinel Ledger | Sentinel Ledger |

## Bloqueos externos

- La API local FreeLLMAPI fue identificada en `http://127.0.0.1:3001`; el
  endpoint de evaluación está implementado, pero falta elegir el modelo,
  configurar una clave nueva de forma segura y ejecutar la medición real.
- El precio queda pendiente hasta medir infraestructura, tokens, latencia,
  retención y soporte.
- Atomic Platform no es requisito para el lanzamiento independiente. Su
  integración comercial se planifica para versiones posteriores.
- No se autorizan servicios de pago ni uso de cuota pagada para esta medición.
