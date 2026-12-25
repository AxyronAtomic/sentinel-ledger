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
sigue definida por la empresa y el rol `lector`, `analista` o `administrador`.
Una suscripción cancelada no cambia directamente el rol almacenado.

## Rutas

- `GET /portal?company=ACME-001&user=USR-ACME-ANALYST`
- `GET /api/portal`

Las rutas son locales y usan datos sintéticos. No realizan autenticación real ni
conectan con un proveedor externo.
