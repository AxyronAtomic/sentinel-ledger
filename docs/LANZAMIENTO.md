# Revisión de lanzamiento

## Costos

- Analista actual: determinista, con datos persistidos en PostgreSQL, costo externo USD 0.00.
- La ruta de medición con FreeLLMAPI está implementada, pero falta elegir un
  modelo, configurar una clave nueva y ejecutar los casos sintéticos.
- Precio: planes publicados Equipo USD 99/mes, Empresa USD 299/mes y
  Corporativo USD 799/mes (anual = 10 meses), con 30 días de prueba, sin cobro
  automático por exceso y precio congelado 12 meses para los primeros 10
  clientes de piloto. Ver [DECISIONES-PRODUCTO.md](DECISIONES-PRODUCTO.md).
- No contratar ni usar servicios de pago sin autorización.

## Soporte

- Canal: definir antes del piloto real.
- Horario: horario laboral, por acordar.
- Alcance: reproducibilidad de incidentes sintéticos y fallos de interfaz.
- Exclusión: soporte a equipos reales o contención.

## Privacidad

- Persistencia en PostgreSQL con migraciones reversibles y retención a definir.
- Datos de demo sintéticos únicamente si `SEED_DEMO_DATA=true`.
- No cargar datos reales sin autorización, minimización y retención aprobadas.
- No enviar evidencia ni decisiones reales a servicios externos. La evaluación
  externa autorizada queda limitada a los datos sintéticos del proyecto.
- Copias de seguridad y retención aún deben definirse antes de producción.

## Límites

- Página `/comercial` muestra los planes, condiciones y límites; no procesa
  pagos directamente.
- Autenticación JWT + bcrypt + refresh tokens, PostgreSQL, Redis y Stripe
  Checkout/Webhooks implementados y cubiertos por tests con `stripe-mock`.
- Roles granulares: lector, analista, aprobador y administrador; gestión de
  usuarios por administradores.
- Ingesta SIEM/EDR normalizada e idempotente por API key.
- Exportación de decisiones en CSV (con neutralización de fórmulas) y Excel.
- Medición externa apagada por defecto; solo loopback, administrador sintético
  y activación explícita.
- Integración Stripe Checkout/Webhooks implementada; falta configurar claves,
  producto/precio y webhook público antes de cobrar en producción.
- Sin copia de seguridad automatizada ni facturación fiscal.
- Atomic Platform no es requisito para la primera versión; su integración queda
  para versiones futuras.
- Sin ejecución sobre equipos reales.
- Sin garantía de detección o atribución.

## Procedimiento ante fallos

1. Detener la instancia si el estado es incierto.
2. Conservar el identificador de solicitud y el estado reproducible.
3. Confirmar que no haya afectado equipos reales.
4. Registrar el bloqueo y restaurar desde un arranque limpio.
5. Repetir `cargo test --workspace`.
6. No intentar recuperación mediante acciones externas o proveedores no autorizados.

## Estado de aprobación

La integración con Atomic Platform no bloquea el lanzamiento independiente y
queda para versiones futuras. El lanzamiento permanece bloqueado; no está
aprobado. El lanzamiento permanece bloqueado por requisitos operativos sin cumplir.

## Bloqueos pendientes

- falta configurar Stripe de producción, copias de seguridad y facturación fiscal;
- falta definir canal y horario de soporte real y completar revisión de privacidad;
- falta integrar proveedor de correo para invitaciones y recuperación de contraseña
  (hoy el enlace se comparte manualmente; `EXPOSE_RESET_LINKS` solo en desarrollo);
- falta ejecutar la medición de costos de IA para decidir si se ofrece como add-on;
- las decisiones de precio, roles, integración y exportación ya están tomadas en
  [DECISIONES-PRODUCTO.md](DECISIONES-PRODUCTO.md).