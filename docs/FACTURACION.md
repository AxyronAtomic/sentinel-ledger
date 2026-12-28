# Facturación

## Estados

- Factura: `pendiente`, `pagada` o `fallido`.
- Pago: `confirmado`, `pendiente` o `fallido`.

Existe integración real con Stripe (`POST /api/billing/checkout` y
`POST /api/stripe/webhooks`) que actualiza suscripciones, facturas y
`payment_intents`; requiere configurar claves y secreto de webhook. Sin
configuración los endpoints reales devuelven 503 y no cobran.

El checkout acepta `{"plan":"equipo|empresa|corporativo","billing_cycle":"monthly|annual"}`
y usa el precio vigente del catálogo con `price_data` recurrente; guarda
`billing_cycle` y las plazas del plan en la suscripción. Si se omite el cuerpo,
mantiene el comportamiento legado con `STRIPE_PRICE_ID`.

## Precios de referencia

Los planes vigentes son Equipo (USD 99/mes o 990/año), Empresa (USD 299/mes o
2.988/año) y Corporativo (USD 799/mes o 7.990/año). Ver
[DECISIONES-PRODUCTO.md](DECISIONES-PRODUCTO.md).

## Reglas para no presionar al cliente

- 30 días de prueba.
- Si se supera el número de usuarios contratados no hay cobro automático ni
  corte inmediato: aviso y 30 días de gracia para elegir el plan.
- Sin cargos por incidente o evidencia en uso razonable.
- El administrador puede activar, renovar, cambiar plazas (1 a 200) o cancelar
  la suscripción desde la API; la cancelación no borra los datos exportables.

## Idempotencia

Cada evento de pago utiliza `idempotency_key`. Repetir la misma clave para la
misma empresa y factura devuelve el evento original y no crea otra activación.

## Reglas

- Solo un administrador puede registrar eventos de pago o gestionar el plan.
- Un pago confirmado marca la factura como pagada.
- Los pagos pendientes o fallidos no confirman la factura.
- Un pago confirmado activa el acceso si quedan plazas.
- Los webhooks de Stripe se validan por firma, tolerancia de 300 segundos e
  idempotencia por `event.id`.

## API

- `GET /api/invoices`
- `POST /api/invoices/:id/payments`
- `GET /api/payment-events`
- `POST /api/billing/checkout`
- `POST /api/stripe/webhooks`

## Exportaciones programadas

- `GET/POST /api/exports/schedules`
- `DELETE /api/exports/schedules/:id`
- `POST /api/exports/schedules/:id/run`
- `GET /api/exports/schedules/:id/runs`
- `GET /api/exports/runs/:id/download`

Requieren plan Empresa o Corporativo activo para crear programaciones. El
worker del backend revisa vencimientos cada 60 segundos y genera archivos CSV o
Excel almacenados por empresa.
