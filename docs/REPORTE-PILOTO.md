# Reporte del piloto independiente

## Estado

La demo local puede recorrer incidentes, evidencias, análisis, decisiones,
propuestas y evaluación sin servicios externos ni AXYRON Atomic Platform.

## Resultados verificados

- 21 pruebas automatizadas pasan.
- La separación ACME-001 / GLOBAL-002 impide consultas cruzadas.
- El analista distingue hechos, hipótesis y datos faltantes.
- El estado no disponible no genera conclusiones.
- Las decisiones conservan autor, motivo, fecha y evidencia.
- El CSV exporta el historial de decisiones.
- Solo el administrador puede aprobar propuestas.
- La ejecución sobre equipos reales permanece deshabilitada.
- `/api/evaluation` reporta 0 falsos positivos y 0 casos omitidos.
- El costo de IA local registrado es USD 0.00.

## Limitaciones

- Los datos son sintéticos.
- No existe autenticación de producción ni persistencia externa.
- Las decisiones se pierden al reiniciar el proceso.
- El analista no utiliza un modelo externo ni aprendizaje.
- Los tiempos locales no constituyen un SLA.
- La evaluación no representa precisión sobre incidentes reales.
- La aprobación comercial sigue pendiente.
- El piloto no integra pagos, facturación ni Atomic Platform.

## Condiciones de exclusión

No se debe incorporar contenido real al demo hasta definir privacidad,
responsabilidades, retención, autorización operativa y soporte.
