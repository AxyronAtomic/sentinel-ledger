# Revisión de lanzamiento

## Costos

- Demostración local: sin costo de IA externa ni proveedor de pago.
- Analista: determinista y en memoria.
- Hipótesis comercial: USD 500 por empresa y mes, hasta 10 plazas.
- No contratar ni usar servicios de pago sin autorización.

## Soporte

- Canal: definir antes del piloto real.
- Horario: horario laboral, por acordar.
- Alcance: reproducibilidad de incidentes sintéticos y fallos de interfaz.
- Exclusión: soporte a equipos reales o contención.

## Privacidad

- Datos de demo sintéticos únicamente.
- No cargar datos reales sin autorización, minimización y retención aprobadas.
- No enviar evidencias ni decisiones a servicios externos.
- Conservación actual: memoria del proceso; se pierde al reiniciar.

## Límites

- Sin autenticación de producción.
- Sin persistencia externa ni copia de seguridad.
- Sin integración real con Atomic Platform.
- Sin facturación fiscal ni cobros reales.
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

El lanzamiento permanece bloqueado hasta que exista una decisión humana expresa
sobre precio, soporte, privacidad, límites y autorización operativa.
