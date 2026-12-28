# Alcance de Sentinel Ledger — primera versión

## Cliente objetivo

Equipos de seguridad y operaciones de organizaciones B2B con responsabilidad
de revisar incidentes, recopilar evidencias y documentar decisiones. Es adecuado
especialmente para equipos pequeños o medianos que necesitan trazabilidad sin
desplegar una plataforma de contención.

## Problema

Los equipos pierden tiempo reuniendo información dispersa y no siempre pueden
demostrar qué evidencia sostuvo una decisión. Sentinel Ledger propone centralizar
una revisión de casos sintéticos o importados, conservar el vínculo entre evidencia
y decisión y distinguir hechos de hipótesis.

## Incluido en la primera versión

- Listado y detalle de incidentes.
- Consulta de evidencias asociadas.
- Separación de datos por empresa.
- Usuarios con roles de lector, analista, aprobador y administrador.
- Gestión de roles por administradores de la empresa.
- Revisiones pendientes y historial de decisiones.
- Exportación y registro de decisiones en CSV y Excel.
- Ingesta idempotente de alertas SIEM/EDR mediante API key y contrato JSON
  normalizado.
- Checkout Stripe multi-plan (mensual/anual), invitaciones de usuarios y
  recuperación de contraseña.
- Exportaciones programadas diarias, semanales o mensuales en CSV/Excel para
  plan Empresa y Corporativo.
- Resúmenes de IA con hechos, hipótesis y datos faltantes.
- Estado visible cuando el servicio de IA no responde.
- Tres planes publicados: Equipo (USD 99/mes), Empresa (USD 299/mes) y
  Corporativo (USD 799/mes), con 30 días de prueba y sin cobro automático por
  exceso de usuarios.
- Datos sintéticos y ejecución local, independiente de AXYRON Atomic Platform.

## Excluido

- Conectores empaquetados para cada SIEM/EDR; la integración inicial es por
  API normalizada (`POST /api/integrations/events`).
- Conexión directa a correo o infraestructura real sin pasar por la API.
- Envío automático de correos de invitación o recuperación (hoy el enlace se
  comparte manualmente; en producción falta proveedor de correo).
- Ejecución de acciones de contención.
- Contención automática o remediación.
- Integración comercial con AXYRON Atomic Platform en la primera versión.
  Se evaluará para versiones futuras.
- Garantía de detección, atribución o reducción de riesgo.
- Envío de datos reales a proveedores de IA durante la medición.

## Soporte previsto

El canal, horario y tiempos de respuesta se definirán antes de ofrecer un piloto.
No se promete atención humana 24/7; el soporte fuera de horario se cotizaría
aparte.

## Precio y condiciones

Los precios y reglas comerciales ya están decididos y publicados en
[DECISIONES-PRODUCTO.md](DECISIONES-PRODUCTO.md): Equipo USD 99/mes, Empresa
USD 299/mes y Corporativo USD 799/mes; anual equivale a 10 meses; 30 días de
prueba; sin cobro automático por exceso de usuarios (aviso y 30 días de gracia);
precio congelado 12 meses para los primeros 10 pilotos.

La medición con FreeLLMAPI sigue como herramienta interna de costos, no como
bloqueo para publicar planes. La ejecución externa permanece desactivada por
defecto y solo usa casos sintéticos.

La primera versión se desarrollará y lanzará sin depender de Atomic Platform.
La integración se considera una posibilidad para versiones posteriores, no un
bloqueo para el producto independiente.

## Criterio de aprobación

La propuesta puede considerarse aprobada solo después de una decisión humana
expresa. Hasta entonces, el alcance es una hipótesis técnica y comercial.

## Resultado de la revisión técnica

Los límites anteriores permiten entregar una primera versión independiente,
sin acción sobre equipos reales y sin dependencia de Cyber Core o AXYRON
Atomic Platform.
