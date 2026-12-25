# Facturación sintética

## Estados

- Factura: `pendiente`, `pagada`, `fallido` o `pendiente`.
- Pago: `confirmado`, `pendiente` o `fallido`.

Los estados son simulados y no representan cargos ni confirmaciones bancarias.

## Idempotencia

Cada evento de pago utiliza `idempotency_key`. Repetir la misma clave para la
misma empresa y factura devuelve el evento original y no crea otra activación.

## Reglas

- Solo un administrador sintético puede registrar eventos.
- Un pago confirmado marca la factura como pagada.
- Los pagos pendientes o fallidos no confirman la factura.
- Un pago confirmado activa el acceso si quedan plazas.
- No se usa ningún proveedor de pagos ni se ejecutan cargos reales.

## API

- `GET /api/invoices`
- `POST /api/invoices/:id/payments`
- `GET /api/payment-events`
