# Catálogo — Sentinel Ledger

## Productos independientes

| SKU | Plan | Mensual | Anual | Usuarios |
|-----|------|---------|-------|----------|
| `SENTINEL-LEDGER-EQUIPO` | Equipo | USD 99 | USD 990 | Hasta 10 |
| `SENTINEL-LEDGER-EMPRESA` | Empresa | USD 299 | USD 2.988 | Hasta 50 |
| `SENTINEL-LEDGER-CORPORATIVO` | Corporativo | USD 799 | USD 7.990 | Hasta 200 |

Los tres incluyen 30 días de prueba, exportación CSV/Excel, API REST y soporte
por correo. El plan Empresa añade ingesta SIEM/EDR por API, exportaciones
programadas, soporte prioritario y retención de 24 meses. Corporativo añade
acompañamiento de incorporación y cobertura para varias unidades.

## Condiciones comerciales

- Sin cobro automático por exceso de usuarios: aviso y 30 días de gracia.
- Sin cargos por incidente o evidencia en uso razonable.
- Anual equivale a 10 meses.
- Precio congelado 12 meses para los primeros 10 clientes de piloto.
- No requiere contratar Cyber Core ni AXYRON Atomic Platform.
- Los cobros reales solo se activan con Stripe configurado.

## Estado

`GET /api/catalog` expone los tres planes con `publication_status: "vigente"`.
La página `/comercial` publica los mismos precios y condiciones. El detalle de
las decisiones está en [DECISIONES-PRODUCTO.md](DECISIONES-PRODUCTO.md).
No se requiere Atomic Platform para lanzar la primera versión.
