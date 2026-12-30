# Suscripciones sintéticas

## Estados

- `activa`: comercialmente activa y con acceso habilitado si existen plazas.
- `cancelada`: comercialmente inactiva y sin acceso.
- `vencida`: vencimiento detectado y sin acceso.

## Operaciones locales

- `activar`: crea o reactiva una suscripción sintética.
- `renovar`: restaura el estado activo y el acceso.
- `cancelar`: desactiva el acceso.
- `vencer`: simula vencimiento y desactiva el acceso.
- `plazas`: modifica entre 1 y 10 plazas.

## Acceso

El estado comercial controla `access_enabled`, pero los permisos operativos siguen
dependiendo de empresa, usuario y rol. La cancelación no elimina decisiones,
evidencias ni historial existentes.

## API

- `GET /api/subscriptions`
- `GET /api/access`
- `POST /api/subscriptions/ACME-001/action`

Las operaciones requieren un administrador sintético. No generan cobros,
contratos, facturas ni activaciones reales.
