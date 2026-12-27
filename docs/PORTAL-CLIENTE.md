# Portal del cliente

## Contenido

- Empresa y usuario.
- Plan sintético y plazas contratadas.
- Estado de la suscripción.
- Facturas sintéticas.
- Estado derivado de acceso.
- Enlace a Sentinel Ledger.

## Separación de permisos

El acceso comercial indica si el cliente puede entrar. La autorización operativa
sigue definida por la empresa y el rol `lector`, `analista`, `aprobador` o `administrador`.
Una suscripción cancelada no cambia directamente el rol almacenado.

## Rutas

- `GET /portal` — página HTML; requiere sesión en el navegador y carga los datos
  desde la API con JWT.
- `GET /api/portal` — requiere `Authorization: Bearer <token>` o API key.

La ruta HTML ya no acepta `company`/`user` por query params. Los datos de demo
se muestran si `SEED_DEMO_DATA=true`; en producción el portal lee la empresa y
las suscripciones/facturas reales de PostgreSQL.
La factura de ejemplo usa el precio del plan Equipo (USD 99); no
es una tarifa ni una factura comercial.
