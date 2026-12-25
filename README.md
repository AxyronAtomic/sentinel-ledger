# Sentinel Ledger

Sentinel Ledger es una demo B2B local para revisar incidentes, consultar evidencias
y registrar decisiones. Los datos incluidos son sintéticos y el proyecto no ejecuta
acciones de contención ni se conecta con sistemas reales.

## Tecnología

- Rust 1.100 o compatible
- Axum 0.7
- Tokio
- Workspace Cargo sin una base de datos externa

La decisión prioriza una instalación local pequeña y reproducible.

## Requisitos

- Rust y Cargo disponibles en `PATH`
- Puerto local `3000` libre

## Instalación limpia

```bash
cargo fetch
cargo build --workspace
```

## Arranque

Desde la raíz del repositorio:

```bash
cargo run -p backend
```

Abre `http://127.0.0.1:3000/`.

Para cambiar la dirección de escucha sin modificar el código:

```bash
cp .env.example .env
export SENTINEL_LEDGER_ADDR=127.0.0.1:3000
cargo run -p backend
```

El archivo `.env` es opcional; esta demo no carga archivos `.env`
automáticamente. Exporta la variable en tu terminal o úsala directamente:

```bash
SENTINEL_LEDGER_ADDR=127.0.0.1:3100 cargo run -p backend
```

## Pruebas

```bash
cargo test --workspace
```

## Endpoints principales

- `/?company=ACME-001&user=USR-ACME-ANALYST` — panel HTML de incidentes sintéticos
- `/incident/INC-001?company=ACME-001&user=USR-ACME-ANALYST` — detalle de ejemplo
- `/api/incidents` — lista JSON
- `/api/incidents/INC-001` — detalle JSON
- `/api/evidences` — evidencias
- `/api/reviews/pending` — revisiones pendientes
- `/api/context` — empresa y usuario autenticado
- `/api/incidents/INC-001/analysis` — resumen determinista clasificado
- `POST /api/incidents/INC-001/decisions` — registra confirmación o descarte
- `GET /api/decisions` — consulta el historial sintético
- `GET /api/decisions/export.csv` — exporta el historial en CSV
- `GET /api/proposals` — muestra propuestas sintéticas
- `POST /api/proposals/PROP-001/decisions` — aprueba o rechaza según rol
- `GET /api/approvals` — consulta decisiones de aprobación
- `GET /api/evaluation` — ejecuta casos sintéticos de referencia

La propuesta sintética `PROP-001` solo puede aprobarse o rechazarse con
`USR-ACME-ADMIN`. La aprobación no ejecuta ninguna acción ni modifica equipos.

Las rutas JSON exigen dos cabeceras sintéticas:

- `X-Sentinel-Company: ACME-001` o `GLOBAL-002`
- `X-Sentinel-User: USR-ACME-ANALYST` o `USR-GLOBAL-VIEWER`

La identidad debe pertenecer a la empresa indicada. Los usuarios son datos de demo,
no representan autenticación real ni contraseñas.

## Estado del analista IA local

El resumen es determinista y se genera a partir de las evidencias sintéticas.
No usa proveedores externos ni claves.

Para demostrar el estado de no disponibilidad:

```bash
SENTINEL_ANALYST_MODE=unavailable cargo run -p backend
```

El resultado mantiene hechos e hipótesis vacíos y explica que no se generaron
conclusiones.

## Piloto independiente

Consulta [la guía de incorporación](docs/PILOTO.md) y el
[reporte de resultados y limitaciones](docs/REPORTE-PILOTO.md).

## Integración

El inventario y la responsabilidad por datos se documentan en
[docs/INVENTARIO-INTEGRACION.md](docs/INVENTARIO-INTEGRACION.md).

## Catálogo

El catálogo sintético local se documenta en [docs/CATALOGO.md](docs/CATALOGO.md)
y se consulta mediante `GET /api/catalog`. No activa pagos ni suscripciones.

## Suscripciones

Los estados y operaciones sintéticas se documentan en
[docs/SUSCRIPCIONES.md](docs/SUSCRIPCIONES.md). El acceso se deriva del estado
comercial, pero los roles operativos siguen separados.

## Facturación sintética

La facturación local y los reintentos idempotentes se documentan en
[docs/FACTURACION.md](docs/FACTURACION.md). No utiliza proveedores ni cobra dinero.

## Portal del cliente

El portal local muestra plan, plazas, facturas y acceso en
[docs/PORTAL-CLIENTE.md](docs/PORTAL-CLIENTE.md). Puede abrirse mediante
`/portal?company=ACME-001&user=USR-ACME-ANALYST`.

## Prueba integral

La secuencia comercial y los fallos simulados se documentan en
[docs/PRUEBA-INTEGRAL.md](docs/PRUEBA-INTEGRAL.md).

## Lanzamiento

La revisión final y los bloqueos pendientes se documentan en
[docs/LANZAMIENTO.md](docs/LANZAMIENTO.md). El lanzamiento no está aprobado.
