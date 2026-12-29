# Catálogo — Sentinel Ledger

## Planes vigentes

| SKU | Plan | Mensual | Anual | Usuarios |
|-----|------|---------|-------|----------|
| `SENTINEL-LEDGER-EQUIPO` | Equipo | USD 99 | USD 990 | Hasta 10 |
| `SENTINEL-LEDGER-EMPRESA` | Empresa | USD 299 | USD 2.988 | Hasta 50 |
| `SENTINEL-LEDGER-CORPORATIVO` | Corporativo | USD 799 | USD 7.990 | Hasta 200 |

Los tres incluyen 30 días de prueba, exportación CSV/Excel, API REST y acceso a
los módulos SecOps de la plataforma. El plan Empresa añade exportaciones programadas, soporte prioritario (24 h hábil) y retención de 24 meses; Corporativo añade acompañamiento de incorporación, cobertura para varias unidades sin recargo oculto y precio congelado 12 meses para los primeros 10 clientes.

## Condiciones comerciales

- Sin cobro automático por exceso de usuarios: aviso y 30 días de gracia.
- Sin cargos por incidente o evidencia en uso razonable.
- Equipo y Corporativo: anual equivalente a 10 meses; Empresa: tarifa anual publicada de USD 2.988.
- Los cobros reales solo se activan con Stripe configurado; sin claves, los
  endpoints de cobro no realizan cargos.

## API

- `GET /api/catalog` — catálogo autenticado por tenant.
- `GET /api/public/catalog` — catálogo público consumido por `/comercial`.
- Ambos exponen los planes con `publication_status: "vigente"`.

Ver también [DECISIONES-PRODUCTO.md](DECISIONES-PRODUCTO.md) y
[FACTURACION.md](FACTURACION.md).
