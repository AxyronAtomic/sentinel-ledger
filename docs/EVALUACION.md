# Evaluación reproducible

## Casos de referencia

| Caso | Resultado esperado | Evidencia esperada |
|---|---|---|
| CASE-001 | Disponible | EV-001 y EV-002 |
| CASE-002 | Disponible | EV-003 |
| CASE-003 | Disponible | EV-004 |
| CASE-004 | Sin evidencia | Ninguna |

Los casos son sintéticos y el analista es determinista.

## Métricas

- Falsos positivos: afirmaciones con identificadores fuera del resultado esperado.
- Casos omitidos: resultados disponibles esperados que faltan o no están disponibles.
- Tiempo de revisión: tiempo medido en memoria por caso.
- Costo de IA: USD 0.00 porque no se usan proveedores ni claves.

## Ejecución

```bash
cargo test --workspace
curl -H 'X-Sentinel-Company: ACME-001' \
  -H 'X-Sentinel-User: USR-ACME-ANALYST' \
  http://127.0.0.1:3000/api/evaluation
```

## Límites

- No mide la precisión de un modelo externo.
- No representa detecciones reales.
- No mide costos de proveedores externos.
- No demuestra calidad ante incidentes privados o reales.
- Los tiempos pueden variar según la máquina y no representan SLA.
- La aprobación de demo no constituye aprobación comercial.
