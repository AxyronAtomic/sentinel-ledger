# Guía de incorporación al piloto

## Condiciones

- Participantes: una empresa piloto y un conjunto limitado de usuarios sintéticos.
- Entorno: localhost o una red interna controlada.
- Datos: únicamente casos sintéticos; no cargar datos reales sin autorización.
- Acceso: cabeceras sintéticas de empresa y usuario en la demo.
- Ejecución: deshabilitada sobre equipos reales.
- IA: analista local determinista; sin proveedores externos ni claves.
- Comercial: el piloto no implica cargo ni aprobación de alcance hasta decidirlo.

## Usuarios y roles

- Lector: consulta incidentes y evidencias.
- Analista: registra decisiones con motivo y evidencia.
- Administrador: aprueba o rechaza propuestas.

## Preparación

```bash
cargo fetch
cargo build --workspace
cargo test --workspace
```

## Inicio

```bash
cargo run -p backend
```

Abre `http://127.0.0.1:3000/?company=ACME-001&user=USR-ACME-ANALYST`.

## Recorrido de demostración

1. Abrir el listado ACME-001.
2. Abrir INC-001.
3. Revisar EV-001 y EV-002.
4. Revisar hechos, hipótesis y datos faltantes.
5. Registrar una decisión sintética con motivo y evidencias.
6. Consultar el historial y exportar CSV.
7. Entrar como `USR-ACME-ADMIN`.
8. Revisar PROP-001 y registrar una aprobación.
9. Ejecutar `/api/evaluation`.
10. Confirmar que no existe ninguna acción contra equipos reales.
