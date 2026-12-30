# Prueba integral sintética

## Flujo principal

1. Confirmar acceso inicial activo.
2. Cancelar la suscripción y verificar acceso deshabilitado.
3. Activar con 5 plazas.
4. Registrar un pago confirmado con clave `INTEGRAL-PAY-001`.
5. Repetir la clave con estado fallido y verificar que prevalece el confirmado.
6. Renovar la suscripción.
7. Cancelar al final y verificar acceso deshabilitado.
8. Verificar factura pagada y un único evento de pago.

## Fallos de comunicación

- Factura desconocida: HTTP 404.
- Estado de pago desconocido: HTTP 400.
- Empresa de suscripción distinta al tenant: HTTP 404.
- Identidad ausente o inconsistente: 401/403 según el caso.

## Alcance

Todo ocurre en memoria local con datos sintéticos. No hay proveedor de pagos,
webhooks reales, mensajería externa ni Atomic Platform.
