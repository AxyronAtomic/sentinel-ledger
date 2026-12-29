# Cumplimiento, auditoría y residencia

## Auditoría

- Todas las acciones sensibles se registran en `audit_logs`: registro, login, 2FA, SSO, invitaciones, cambios de rol/estado de usuarios, reglas de ingesta, webhooks, exportaciones, pagos, cambios de plan, SCIM, API keys, acciones de contención/SOAR, sellado forense, borrado y exportación.
- Consulta: `GET /api/audit-logs?action=...&limit=...` (administrador o permiso `audit.read`).
- Exportación: `GET /api/audit-logs/export.csv` con BOM UTF-8; el portal incluye botón de descarga para roles con `company.manage` o `audit.read`.

## Retención

- Tokens de refresco/recuperación/invitaciones vencidos y estados OIDC se limpian periódicamente.
- Entregas de webhooks con más de 90 días se eliminan.
- Incidentes: 12 meses en plan Equipo y 24 meses en Empresa/Corporativo por defecto. Se puede fijar `INCIDENT_RETENTION_DAYS` para sobrescribir.
- La limpieza corre como job encolado y procesado por el worker.
- Evidencia forense: cadena de custodia en `forensic_custody_events` y sellos en
  `forensic_seals`; el sellado en producción exige `FORENSIC_SEAL_KEY` y el WORM
  real requiere S3 con Object Lock configurado.

## Privacidad y derechos

- Exportación completa por empresa: `GET /api/company/export` (JSON, sin hashes de contraseña ni secretos).
- Borrado total: `DELETE /api/company` con contraseña de administrador y confirmación `ELIMINAR`; elimina datos y adjuntos.
- Plantilla DPA: [DPA.md](DPA.md).

## Residencia

La residencia de datos la define el despliegue:

| Componente | Ubicación |
|------------|-----------|
| PostgreSQL | Región del proveedor de base de datos o servidor propio |
| Redis | Región del clúster de rate limiting |
| Adjuntos | Disco local (`STORAGE_DIR`) o bucket S3/MinIO (`S3_ENDPOINT`) |
| Correo | Proveedor configurado (`EMAIL_API_BASE`, por defecto Resend) |
| Pagos | Stripe (`STRIPE_API_BASE`) |
| IA | Proveedor configurado (`LLM_BASE_URL`); sin clave se usa analista local determinista |

Para requisitos de residencia estricta, despliegue todos los componentes en la región requerida y no configure proveedores externos fuera de ella.

## Seguridad operativa recomendada

- HTTPS obligatorio, secretos en gestor de secretos, rotación periódica de `JWT_SECRET`, claves Stripe, Resend y LLM.
- Copias de seguridad automáticas de PostgreSQL con prueba de restauración.
- Backups o versionado del bucket S3/volumen de adjuntos.
- Alertas Prometheus (`monitoring/alerts.yml`) y dashboard Grafana (`monitoring/grafana-dashboard.json`).
- Revisión de logs y auditoría; bloqueo de `LEGACY_TENANT_HEADERS` en producción.
