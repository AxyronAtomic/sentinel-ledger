# Inventario de integración — carrera 10

## Alcance de la revisión

La revisión se realizó sobre Sentinel Ledger local. No se encontró código, datos ni
configuración de cuentas, catálogo, pagos o facturas de AXYRON Atomic Platform.

No se modificó ni consultó Atomic Platform. Las conclusiones comerciales pendientes
requieren acceso autorizado al repositorio o entorno correspondiente.

## Inventario local existente

| Dominio | Estado actual | Responsable previsto |
|---|---|---|
| Empresa | Datos sintéticos `ACME-001` y `GLOBAL-002` | Sentinel Ledger |
| Usuario operativo | Usuarios sintéticos y roles | Sentinel Ledger |
| Incidentes | Memoria local sintética | Sentinel Ledger |
| Evidencias | Memoria local sintética | Sentinel Ledger |
| Decisiones operativas | Memoria local sintética | Sentinel Ledger |
| Precio piloto | Hipótesis de $500 USD por empresa y mes | Atomic Platform, si se aprueba |
| Plan comercial | No implementado | Atomic Platform |
| Plazas | Hipótesis de hasta 10, sin persistencia | Atomic Platform |
| Suscripción | No implementada | Atomic Platform |
| Pago | No implementado; sin proveedor | Atomic Platform |
| Factura | No implementada | Atomic Platform |
| Activación comercial | No implementada | Atomic Platform |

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
| Cuenta comercial, plan y plazas | Atomic Platform |
| Pago confirmado y factura | Atomic Platform |
| Estado de acceso derivado del plan | Atomic Platform |
| Permisos operativos dentro de Sentinel Ledger | Sentinel Ledger |

## Bloqueos externos

- Falta acceso autorizado a cuentas, catálogo, pagos y facturas existentes.
- Falta una decisión aprobada sobre el precio piloto.
- Faltan contratos o rutas técnicas de Atomic Platform.
- No usar credenciales ni servicios de pago en esta etapa.
