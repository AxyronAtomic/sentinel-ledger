# Evaluación reproducible

## Casos de referencia

| Caso | Resultado esperado | Evidencia esperada |
|---|---|---|
| CASE-001 | Disponible | EV-001 y EV-002 |
| CASE-002 | Disponible | EV-003 |
| CASE-003 | Disponible | EV-004 |
| CASE-004 | Sin evidencia | Ninguna |

Los casos son sintéticos y el analista actual es determinista. Se mantendrá como
referencia local para comparar el futuro análisis mediante FreeLLMAPI.

## Métricas

- Falsos positivos: afirmaciones con identificadores fuera del resultado esperado.
- Casos omitidos: resultados disponibles esperados que faltan o no están disponibles.
- Tiempo de revisión: tiempo medido en memoria por caso.
- Consumo del proveedor: endpoint de medición implementado para registrar
  modelo, tokens de entrada/salida, latencia, fallos y costo solo si la API lo
  reporta.
- Costo de IA de la referencia determinista actual: USD 0.00; no representa el
  costo de un modelo externo.

## Ejecución

```bash
cargo test --workspace
curl -H 'X-Sentinel-Company: ACME-001' \
  -H 'X-Sentinel-User: USR-ACME-ANALYST' \
  http://127.0.0.1:3000/api/evaluation
```

La evaluación determinista anterior no realiza llamadas externas. Para medir
FreeLLMAPI se configura `FREELLMAPI_BASE_URL` (por defecto
`http://127.0.0.1:3001`), `FREELLMAPI_MODEL` y una clave nueva en
`FREELLMAPI_API_KEY`, suministrada solo al proceso y nunca guardada en Git.
También se debe establecer `SENTINEL_ENABLE_EXTERNAL_LLM_EVALUATION=true`.
La API requiere el rol sintético de administrador y se invoca explícitamente
con `POST /api/evaluation/freellmapi`; para ACME envía tres casos sintéticos,
secuencialmente, con un máximo de 700 tokens de salida por caso. No se manda
evidencia real.

El reporte separa falsos positivos, evidencias omitidas, identificadores no
disponibles en el caso, latencia y tokens reportados. El costo en dólares solo
se informa si FreeLLMAPI devuelve `usage.cost_usd`; no se calcula con precios
supuestos. Una ejecución exitosa no valida por sí sola la calidad del modelo.

## Límites

- No mide la precisión de un modelo externo.
- No representa detecciones reales.
- La implementación está probada contra un servidor de prueba local; todavía no
  se ha medido consumo del modelo real.
- No usar una tarifa de modelo estimada como costo real facturado si la API no
  proporciona datos de cobro.
- No demuestra calidad ante incidentes privados o reales.
- Los tiempos pueden variar según la máquina y no representan SLA.
- La aprobación de demo no constituye aprobación comercial.
