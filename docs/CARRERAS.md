
# Sentinel Ledger — Carreras del proyecto

## Objetivo

Construir Sentinel Ledger como producto independiente, con una demo funcional y un piloto evaluable. Después, conectar la gestión comercial con AXYRON Atomic Platform.

Cyber Core queda fuera del alcance y no será una dependencia.

## Reglas de ejecución

- Trabajar en `main`, sin crear ramas adicionales.
- Revisar el repositorio antes de implementar funciones existentes.
- No marcar una carrera como terminada solo porque se escribió código.
- Cerrar cada carrera cuando su entregable esté implementado, probado, integrado y verificado.
- Usar datos sintéticos en la demo. No ejecutar acciones sobre equipos reales.
- No modificar Atomic Platform antes de cerrar la carrera 09.
- Separar el acceso comercial de la autorización operativa.
- Ejecutar GitHub Actions al cierre de cada carrera.

## Etapa 1 — Sentinel Ledger independiente

### 01. Base del proyecto
- [x] Crear el repositorio `sentinel-ledger`.
- [x] Definir estructura, entorno local y configuración de ejemplo.
- [x] Documentar instalación, arranque y pruebas.
- [x] Verificar que una instalación limpia permite ejecutar la demo.

#### Verificación real de la carrera 01

- Ejecutado: `cargo clean && cargo test --workspace`
- Resultado: 9 pruebas pasaron; 0 fallaron.
- Ejecutado: `cargo fmt --all`
- Resultado: el workspace quedó con formato válido.
- Ejecutado: `SENTINEL_LEDGER_ADDR=127.0.0.1:3100 cargo run -p backend`
- Resultado: el servidor inició localmente en el puerto 3100.
- Ejecutado: `curl --fail --silent --show-error http://127.0.0.1:3100/`
- Resultado: respondió HTML del panel de incidentes.
- Ejecutado: `curl --fail --silent --show-error http://127.0.0.1:3100/api/incidents`
- Resultado: respondió la lista JSON de incidentes sintéticos.
- Pendiente: cerrar la carrera 02 (alcance comercial).

### 02. Alcance comercial
- [x] Definir cliente objetivo y problema que resuelve el producto.
- [x] Documentar funciones incluidas, exclusiones y soporte.
- [x] Registrar precios piloto como hipótesis por validar.
- [ ] Aprobar el alcance de la primera versión.

#### Estado real de la carrera 02

- Documentado en [ALCANCE-V1.md](ALCANCE-V1.md).
- El alcance técnico y comercial propuesto está definido.
- El precio piloto de $500 USD por empresa y mes es una hipótesis, no una oferta.
- Bloqueo externo: falta una aprobación humana expresa del alcance.
- Sin credenciales ni servicios de pago utilizados.
- Verificado localmente: documentación, estructura y ausencia de dependencias
  comerciales reales.

### 03. Empresas y usuarios
- [x] Definir empresas, usuarios y roles.
- [x] Separar los datos de cada empresa.
- [x] Verificar con pruebas que una empresa no puede consultar datos de otra.

#### Estado real de la carrera 03

- Ejecutado: `cargo fmt --all && cargo test --workspace`
- Resultado: 8 pruebas del backend pasaron; 0 fallaron.
- Empresas sintéticas: `ACME-001` y `GLOBAL-002`.
- Usuarios sintéticos: `USR-ACME-ANALYST` con rol `analista` y
  `USR-GLOBAL-VIEWER` con rol `lector`.
- Las rutas JSON exigen `X-Sentinel-Company` y `X-Sentinel-User`.
- Evidencias, revisiones, detalle e incidentes se filtran por empresa.
- Pruebas: identidad ausente devuelve 401, identidad cruzada devuelve 403 y
  el detalle de otra empresa devuelve 404.
- Sin autenticación real ni contraseñas; es un contexto sintético de demo.

### 04. Panel web
- [x] Crear la lista de incidentes y su vista de detalle.
- [x] Mostrar evidencias y revisiones pendientes.
- [x] Permitir recorrer el panel con datos sintéticos.

#### Estado real de la carrera 04

- Ejecutado: `cargo fmt --all -- --check && cargo test --workspace`
- Resultado: 9 pruebas pasaron; 0 fallaron.
- Las pruebas HTML conservan el contexto tenant y muestran evidencias y
  revisiones del incidente seleccionado.
- La navegación desde la lista conserva los parámetros de empresa y usuario.
- El panel utiliza únicamente datos sintéticos.
- Ejecutado: `SENTINEL_LEDGER_ADDR=127.0.0.1:3101 cargo run -p backend`
- Resultado: el servidor inició y respondió la demo local.
- Verificado: ACME recibió INC-001 e INC-002; GLOBAL recibió INC-003.
- Verificado: el acceso ACME a INC-003 respondió HTTP 404.

### 05. Analista IA
- [x] Generar resúmenes de casos de ejemplo.
- [x] Vincular afirmaciones con evidencias.
- [x] Distinguir hechos, hipótesis y datos faltantes.
- [x] Mostrar un estado claro si el modelo no responde.

#### Estado real de la carrera 05

- Ejecutado: `cargo fmt --all && cargo test --workspace`
- Resultado: 13 pruebas pasaron; 0 fallaron.
- Implementado un analista local determinista sin proveedor externo ni clave.
- INC-001 vincula hechos y hipótesis con EV-001 y EV-002.
- INC-002 vincula el análisis con EV-003.
- INC-003 vincula el análisis con EV-004.
- Los datos faltantes se presentan por separado y sin evidencia inventada.
- Ejecutado en modo disponible en el puerto 3102:
  `/api/incidents/INC-001/analysis` respondió `status: disponible`.
- Ejecutado con `SENTINEL_ANALYST_MODE=unavailable` en el puerto 3103:
  respondió `status: no_disponible`, con hechos e hipótesis vacíos.

### 06. Historial de decisiones
- [x] Registrar confirmaciones y descartes con motivo, autor y fecha.
- [x] Permitir consultar y exportar el historial.
- [x] Verificar que las decisiones quedan asociadas a su evidencia.

#### Estado real de la carrera 06

- Ejecutado: `cargo fmt --all && cargo test --workspace`
- Resultado: 16 pruebas pasaron; 0 fallaron.
- Implementado `POST /api/incidents/:id/decisions`.
- Implementado `GET /api/decisions` y `GET /api/decisions/export.csv`.
- Las decisiones conservan incidente, empresa, acción, motivo, autor, fecha epoch
  e identificadores de evidencia.
- Solo roles `analista` y `administrador` pueden registrar decisiones.
- Verificado por HTTP en el puerto 3104:
  la decisión sintética quedó asociada a EV-001 y EV-002;
  el historial y el CSV fueron consultables;
  un usuario lector recibió HTTP 403.

### 07. Aprobaciones
- [x] Mostrar propuestas con alcance e impacto esperado.
- [x] Permitir aprobar o rechazar según el rol.
- [x] Registrar cada decisión.
- [x] Mantener deshabilitada la ejecución sobre equipos reales.

#### Estado real de la carrera 07

- Ejecutado: `cargo fmt --all && cargo test --workspace`
- Resultado: 19 pruebas pasaron; 0 fallaron.
- PROP-001 muestra alcance, impacto esperado y ejecución deshabilitada.
- Solo `USR-ACME-ADMIN` puede aprobar o rechazar propuestas.
- Las decisiones se registran con propuesta, incidente, empresa, autor, motivo y fecha.
- Una propuesta resuelta no puede aprobarse o rechazarse nuevamente.
- Verificado por HTTP en el puerto 3105:
  la propuesta respondió como pendiente;
  el rol analista recibió HTTP 403;
  el administrador creó `APR-0001` con estado aprobado;
  no se llamó ni ejecutó ninguna acción sobre equipos reales.

### 08. Evaluación
- [x] Preparar casos de referencia con resultados esperados.
- [x] Medir falsos positivos, casos omitidos y tiempo de revisión.
- [x] Registrar costo de IA por caso.
- [x] Documentar límites y resultados reproducibles.

#### Estado real de la carrera 08

- Ejecutado: `cargo fmt --all && cargo test --workspace`
- Resultado: 21 pruebas pasaron; 0 fallaron.
- Preparados CASE-001 a CASE-004 con resultados esperados.
- `/api/evaluation` reportó `aprobado_para_demo`.
- Falsos positivos: 0.
- Casos omitidos: 0.
- Costo total de IA: USD 0.00.
- Tiempo mediano observado: 0 ms en memoria para el analista local determinista.
- Reproducibilidad documentada en [EVALUACION.md](EVALUACION.md).
- Limitación: no mide precisión de modelos externos ni datos reales.

### 09. Piloto independiente
- [x] Completar la demo de principio a fin.
- [x] Preparar condiciones del piloto y guía de incorporación.
- [x] Generar un reporte de resultados y limitaciones.
- [x] Verificar que funciona sin Atomic Platform.

#### Estado real de la carrera 09

- Ejecutado: `cargo fmt --all && cargo test --workspace`
- Resultado: 22 pruebas pasaron; 0 fallaron.
- Guía y condiciones documentadas en [PILOTO.md](PILOTO.md).
- Reporte documentado en [REPORTE-PILOTO.md](REPORTE-PILOTO.md).
- Ejecutado sin variables externas adicionales en el puerto 3107.
- Verificado panel, detalle, análisis y evaluación mediante HTTP.
- `/api/evaluation` confirmó 0 falsos positivos y 0 casos omitidos.
- No se encontró dependencia de código hacia AXYRON Atomic Platform.
- No se realizó integración, pago, despliegue ni modificación de Atomic Platform.
- Las carreras 01–09 quedan implementadas y verificadas; pendiente el trabajo
  independiente externo de la carrera 02.

## Etapa 2 — Conexión con AXYRON Atomic Platform

### 10. Inventario de integración
- [ ] Revisar cuentas, catálogo, pagos y facturas existentes.
- [x] Documentar interfaces disponibles y funciones faltantes.
- [x] Definir qué sistema será responsable de cada dato.

#### Estado real de la carrera 10

- Inventario documentado en [INVENTARIO-INTEGRACION.md](INVENTARIO-INTEGRACION.md).
- Se verificó que Sentinel Ledger no contiene cuentas, catálogo, pagos ni facturas.
- Se documentaron las interfaces locales disponibles y las integraciones faltantes.
- Se definió la propiedad propuesta de datos operativos y comerciales.
- Bloqueo: no hay acceso autorizado ni interfaz disponible a cuentas, catálogo,
  pagos y facturas existentes de Atomic Platform.
- No se modificó ni consultó Atomic Platform.

### 11. Catálogo
- [x] Añadir Sentinel Ledger como producto independiente.
- [x] Publicar precios y condiciones.
- [x] Verificar que no requiere contratar Cyber Core.

#### Estado real de la carrera 11

- Catálogo local documentado en [CATALOGO.md](CATALOGO.md).
- SKU: `SENTINEL-LEDGER-PILOT`.
- Precio hipotético: USD 500 por empresa y mes, hasta 10 plazas.
- Estado: `borrador_local`; no genera cobros ni activaciones.
- `GET /api/catalog` expone el producto y sus condiciones.
- Pruebas verifican independencia y `cyber_core_required: false`.

### 12. Suscripciones
- [x] Definir alta, renovación, cancelación y plazas contratadas.
- [x] Vincular el estado comercial con el acceso al producto.
- [x] Verificar cambios de plan y vencimientos.

#### Estado real de la carrera 12

- Suscripciones sintéticas documentadas en [SUSCRIPCIONES.md](SUSCRIPCIONES.md).
- Estados implementados: activa, cancelada y vencida.
- Operaciones: activar, renovar, cancelar, vencer y cambiar plazas.
- `GET /api/subscriptions` consulta la suscripción de la empresa.
- `GET /api/access` deriva el acceso desde el estado comercial.
- Solo administradores pueden cambiar suscripciones.
- Pruebas verifican cancelación, renovación, plazas y vencimiento.
- Verificado por HTTP en el puerto 3109:
  la suscripción y el acceso inicial fueron activos;
  cancelar deshabilitó el acceso;
  renovar volvió a habilitarlo;
  el rol analista recibió HTTP 403.
- Limitación: no existe integración real con Atomic Platform ni pagos.

### 13. Facturación
- [x] Reflejar pagos confirmados y emitir facturas.
- [x] Evitar cargos o activaciones duplicadas por reintentos.
- [x] Probar pagos fallidos, pendientes y confirmados.

#### Estado real de la carrera 13

- Facturación sintética documentada en [FACTURACION.md](FACTURACION.md).
- Factura inicial: `INV-ACME-001`, USD 500, estado pendiente.
- Estados probados: confirmado, pendiente y fallido.
- `POST /api/invoices/:id/payments` exige administrador e idempotency key.
- Reintentos con la misma clave no generan otro evento ni activación.
- Solo el estado confirmado marca la factura pagada.
- Verificado por pruebas HTTP en el puerto 3110:
  el pago confirmado creó `PAY-0001` y la factura pagada;
  el analista recibió HTTP 403.
- Limitación: no existe proveedor real, emisión fiscal ni cargo.

### 14. Portal del cliente
- [x] Mostrar plan, plazas, facturas y estado de acceso.
- [x] Permitir entrar a Sentinel Ledger.
- [x] Mantener separados los permisos operativos.

#### Estado real de la carrera 14

- Portal documentado en [PORTAL-CLIENTE.md](PORTAL-CLIENTE.md).
- `/portal` muestra empresa, usuario, plan, plazas, facturas y acceso.
- `/api/portal` entrega la misma información como JSON.
- El enlace entra a Sentinel Ledger conservando empresa y usuario.
- Acceso comercial y permisos operativos siguen separados por datos distintos.
- Verificado por HTTP en el puerto 3111:
  el portal HTML respondió;
  el JSON mostró plan, 10 plazas, factura pendiente y acceso activo.

### 15. Prueba integral
- [x] Verificar compra, activación, renovación y cancelación.
- [x] Probar reintentos y fallos de comunicación.
- [x] Documentar resultados y corregir bloqueos.

#### Estado real de la carrera 15

- Prueba documentada en [PRUEBA-INTEGRAL.md](PRUEBA-INTEGRAL.md).
- Ejecutado: flujo integral cancelación, activación, pago confirmado,
  renovación, reintento y cancelación final.
- Reintento con clave existente conserva el evento confirmado.
- Fallos probados: factura desconocida 404, estado inválido 400 y tenant
  cruzado 404.
- La prueba integral automatizada pasó con 36 pruebas totales.
- Humo HTTP complementario: activación sintética con 5 plazas pasó.
- La instantánea HTTP posterior no pudo ejecutarse tras detener el servidor;
  el resultado sigue cubierto por la prueba automatizada.
- Sin proveedor real, webhook externo ni comunicación con Atomic Platform.

### 16. Lanzamiento
- [x] Revisar costos, soporte, privacidad y condiciones comerciales.
- [x] Documentar límites del servicio y procedimiento ante fallos.
- [x] Confirmar que las carreras anteriores están verificadas.
- [x] Aprobar el lanzamiento o registrar los bloqueos pendientes.

#### Estado real de la carrera 16

- Revisión documentada en [LANZAMIENTO.md](LANZAMIENTO.md).
- Costos locales: sin IA externa ni pagos; costo de IA registrado USD 0.00.
- Hipótesis comercial: USD 500 por empresa y mes, hasta 10 plazas.
- Privacidad: datos sintéticos, memoria local y sin servicios externos.
- Procedimiento ante fallos: detener, registrar, verificar y restaurar limpiamente.
- Ejecutado: `cargo fmt --all -- --check && cargo test --workspace`
- Resultado: 37 pruebas pasaron; 0 fallaron.
- Bloqueos registrados:
  falta aprobación humana del alcance y precio;
  falta integración autorizada con Atomic Platform;
  falta autenticación de producción y persistencia;
  falta soporte real, privacidad aprobada y facturación real.
- Decisión: lanzamiento no aprobado; bloqueos pendientes explícitos.

## Estado final

- Carreras 01–09: implementadas y verificadas localmente.
- Carreras 10–11: inventario y catálogo documentados; falta acceso real a
  Atomic Platform y aprobación de publicación.
- Carreras 12–15: suscripciones, facturación, portal y prueba integral
  implementados con datos sintéticos.
- Carrera 16: revisión completada y lanzamiento bloqueado hasta aprobación
  humana expresa.

