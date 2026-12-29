# Acuerdo de Procesamiento de Datos (DPA) — plantilla operativa

> Plantilla base para revisión legal antes de firmar con clientes. No es asesoría jurídica.

## Partes

- **Responsable (Cliente)**: la empresa que contrata Sentinel Ledger.
- **Encargado (Proveedor)**: el operador de la instancia de Sentinel Ledger contratada.

## Objeto y datos tratados

El proveedor procesa datos de cuenta (nombre, email, rol), datos de incidentes, evidencias, decisiones, comentarios, adjuntos, telemetría de agentes/colectores, artefactos forenses y registros de auditoría por cuenta del cliente, con la única finalidad de prestar el servicio.

## Finalidad y base

- Ejecución del contrato de suscripción.
- Seguridad y trazabilidad del servicio.
- Soporte solicitado por el cliente.
- No se usan datos del cliente para entrenamiento de modelos de IA sin autorización expresa.

## Subencargados

El cliente autoriza el uso de proveedores de infraestructura, base de datos, correo transaccional, pagos (Stripe) y, si está configurado, un proveedor de IA compatible con OpenAI. El operador mantiene la lista actualizada en la documentación de despliegue.

## Medidas de seguridad

- Cifrado en tránsito (HTTPS) y credenciales fuera del repositorio.
- Contraseñas con bcrypt, sesiones JWT/cookies HttpOnly, CSRF y rate limiting.
- 2FA TOTP, SSO OIDC, SCIM 2.0, API keys con scopes/expiración y roles granulares.
- Registro de auditoría exportable en CSV.
- Copias de seguridad y restauración según política operativa del despliegue.
- Aislamiento multiempresa por `company_id` en todas las consultas.
- Agentes en modo simulación por defecto; las acciones reales requieren activación explícita (`SENTINEL_AGENT_LIVE=1`).
- Sellado forense con clave HMAC dedicada en producción (`FORENSIC_SEAL_KEY`) y verificación de objetos sellados.

## Retención y eliminación

- Tokens y estados vencidos se limpian automáticamente.
- Incidentes: retención orientativa de 12 meses en plan Equipo y 24 meses en Empresa/Corporativo, configurable mediante `INCIDENT_RETENTION_DAYS`.
- El administrador puede exportar todos los datos de la empresa (`GET /api/company/export`) y solicitar el borrado (`DELETE /api/company`), que elimina usuarios, incidentes, evidencias, decisiones, facturas y configuraciones asociadas.
- Los adjuntos se eliminan del almacenamiento local/S3 al borrar la empresa.

## Derechos del interesado

El cliente puede atender solicitudes de acceso, rectificación, supresión y portabilidad usando la exportación y borrado de empresa, o solicitando apoyo al soporte del proveedor.

## Incidentes de seguridad

El proveedor notificará al cliente los incidentes que afecten datos personales dentro del plazo acordado contractualmente y conservará evidencia suficiente para el análisis.

## Residencia y transferencias

La residencia depende de la región donde se despliegue PostgreSQL, Redis, almacenamiento de adjuntos y proveedores externos configurados. Debe documentarse en el contrato y en `docs/CUMPLIMIENTO.md`.
