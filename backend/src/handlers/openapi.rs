use axum::Json;
use serde_json::{json, Map, Value};

fn operation(summary: &str, secured: bool) -> Value {
    let mut value = json!({
        "summary": summary,
        "responses": {
            "200": {"description": "OK"},
            "400": {"description": "Solicitud inválida"},
            "401": {"description": "No autenticado"},
            "403": {"description": "Sin permiso"}
        }
    });
    if secured {
        value["security"] = json!([{"bearerAuth": []}, {"cookieAuth": []}]);
    } else {
        value["security"] = json!([]);
    }
    value
}

pub async fn openapi_json() -> Json<Value> {
    let mut paths = Map::new();
    let mut add = |path: &str, method: &str, summary: &str, secured: bool| {
        let entry = paths
            .entry(path.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(map) = entry.as_object_mut() {
            map.insert(method.to_string(), operation(summary, secured));
        }
    };
    add("/health", "get", "Estado del servicio", false);
    add(
        "/readyz",
        "get",
        "Readiness (base de datos y apagado ordenado)",
        false,
    );
    add("/livez", "get", "Liveness del proceso", false);
    add("/metrics", "get", "Métricas Prometheus", false);
    add("/openapi.json", "get", "Especificación OpenAPI", false);
    add(
        "/api/auth/register",
        "post",
        "Registrar empresa y administrador",
        false,
    );
    add(
        "/api/auth/login",
        "post",
        "Iniciar sesión (incluye 2FA opcional)",
        false,
    );
    add("/api/auth/refresh", "post", "Rotar refresh token", false);
    add("/api/auth/logout", "post", "Cerrar sesión", false);
    add(
        "/api/auth/forgot-password",
        "post",
        "Solicitar recuperación",
        false,
    );
    add(
        "/api/auth/reset-password",
        "post",
        "Restablecer contraseña",
        false,
    );
    add(
        "/api/auth/accept-invitation",
        "post",
        "Aceptar invitación",
        false,
    );
    add("/api/auth/2fa/setup", "post", "Configurar 2FA TOTP", true);
    add("/api/auth/2fa/enable", "post", "Activar 2FA", true);
    add("/api/auth/2fa/disable", "post", "Desactivar 2FA", true);
    add("/api/auth/sso/status", "get", "Estado SSO OIDC", false);
    add("/api/auth/sso/start", "get", "Iniciar SSO OIDC", false);
    add("/api/auth/sso/callback", "get", "Callback SSO OIDC", false);
    add("/api/users/me", "get", "Perfil actual", true);
    add("/api/users", "get", "Listar usuarios", true);
    add(
        "/api/users/:id/role",
        "patch",
        "Cambiar rol o rol personalizado",
        true,
    );
    add(
        "/api/users/:id/active",
        "patch",
        "Activar o desactivar usuario",
        true,
    );
    add("/api/users/invitations", "get", "Listar invitaciones", true);
    add("/api/users/invitations", "post", "Crear invitación", true);
    add(
        "/api/custom-roles",
        "get",
        "Listar roles personalizados",
        true,
    );
    add("/api/custom-roles", "post", "Crear rol personalizado", true);
    add("/api/audit-logs", "get", "Consultar auditoría", true);
    add("/api/incidents", "get", "Listar incidentes", true);
    add("/api/incidents", "post", "Crear incidente", true);
    add(
        "/api/incidents/search",
        "get",
        "Buscar y paginar incidentes",
        true,
    );
    add("/api/incidents/:id", "get", "Detalle de incidente", true);
    add(
        "/api/incidents/:id",
        "patch",
        "Editar, asignar, etiquetas y estado",
        true,
    );
    add(
        "/api/incidents/:id/analysis",
        "get",
        "Análisis IA con fallback local",
        true,
    );
    add(
        "/api/incidents/:id/evidences",
        "post",
        "Agregar evidencia",
        true,
    );
    add(
        "/api/incidents/:id/reviews",
        "post",
        "Agregar revisión",
        true,
    );
    add(
        "/api/incidents/:id/decisions",
        "post",
        "Registrar decisión",
        true,
    );
    add(
        "/api/incidents/:id/comments",
        "get",
        "Listar comentarios",
        true,
    );
    add(
        "/api/incidents/:id/comments",
        "post",
        "Agregar comentario",
        true,
    );
    add(
        "/api/incidents/:id/timeline",
        "get",
        "Línea de tiempo",
        true,
    );
    add(
        "/api/incidents/:id/attachments",
        "post",
        "Subir adjunto (máx. 10 MB)",
        true,
    );
    add(
        "/api/incidents/:id/report.pdf",
        "get",
        "Reporte PDF del incidente",
        true,
    );
    add("/api/attachments/:id", "get", "Descargar adjunto", true);
    add(
        "/api/decisions/export.csv",
        "get",
        "Exportar decisiones CSV",
        true,
    );
    add(
        "/api/decisions/export.xlsx",
        "get",
        "Exportar decisiones Excel",
        true,
    );
    add(
        "/api/proposals/:id/decisions",
        "post",
        "Aprobar o rechazar propuesta",
        true,
    );
    add(
        "/api/evaluation",
        "get",
        "Evaluación sintética actual",
        true,
    );
    add(
        "/api/evaluation/run",
        "post",
        "Ejecutar evaluación y guardar",
        true,
    );
    add(
        "/api/evaluation/history",
        "get",
        "Historial de evaluaciones",
        true,
    );
    add("/api/search", "get", "Búsqueda rankeada en español", true);
    add("/api/ai/usage", "get", "Consumo y presupuesto de IA", true);
    add("/api/ai/pricing", "get", "Precios de modos de IA", true);
    add(
        "/api/ai/settings",
        "get",
        "Configuración IA de la empresa",
        true,
    );
    add(
        "/api/ai/settings",
        "put",
        "Configurar IA local/BYO/plataforma",
        true,
    );
    add(
        "/api/billing/ai-addon",
        "post",
        "Activar/desactivar addon IA gestionada",
        true,
    );
    add(
        "/api/security/policy",
        "get",
        "Política de contención",
        true,
    );
    add(
        "/api/security/policy",
        "put",
        "Actualizar política de contención",
        true,
    );
    add("/api/security/events", "get", "Eventos de seguridad", true);
    add("/api/security/blocked", "get", "Entidades bloqueadas", true);
    add(
        "/api/security/detect",
        "post",
        "Ejecutar detección de amenazas",
        true,
    );
    add(
        "/api/incidents/:id/classify",
        "post",
        "Clasificar veredicto de incidente",
        true,
    );
    add(
        "/api/incidents/:id/containment",
        "get",
        "Acciones de contención del incidente",
        true,
    );
    add(
        "/api/integrations/events",
        "post",
        "Ingesta SIEM/EDR normalizada",
        true,
    );
    add(
        "/api/integrations/:provider/events",
        "post",
        "Adaptador Wazuh/Elastic/Splunk/CrowdStrike/SentinelOne",
        true,
    );
    add("/api/webhooks", "get", "Listar webhooks salientes", true);
    add("/api/webhooks", "post", "Crear webhook saliente", true);
    add(
        "/api/exports/schedules",
        "get",
        "Listar exportaciones programadas",
        true,
    );
    add(
        "/api/exports/schedules",
        "post",
        "Programar exportación",
        true,
    );
    add(
        "/api/exports/runs/:id/download",
        "get",
        "Descargar exportación programada",
        true,
    );
    add(
        "/api/billing/checkout",
        "post",
        "Crear sesión Stripe Checkout multi-plan",
        true,
    );
    add(
        "/api/billing/change-plan",
        "post",
        "Cambiar plan de suscripción Stripe",
        true,
    );
    add(
        "/api/billing/portal-session",
        "post",
        "Abrir portal de cliente Stripe",
        true,
    );
    add(
        "/api/stripe/webhooks",
        "post",
        "Webhook firmado de Stripe",
        false,
    );
    add("/api/keys", "get", "Listar API keys", true);
    add(
        "/api/keys",
        "post",
        "Crear API key con scopes/expiración",
        true,
    );
    add("/api/scim/tokens", "post", "Crear token SCIM", true);
    add("/scim/v2/Users", "get", "SCIM listar usuarios", true);
    add("/scim/v2/Users", "post", "SCIM provisionar usuario", true);
    add(
        "/api/company/export",
        "get",
        "Exportación de datos de la empresa",
        true,
    );
    add(
        "/api/company",
        "delete",
        "Eliminar empresa y sus datos",
        true,
    );
    add("/api/portal", "get", "Portal del cliente", true);
    add("/api/assets", "get", "Listar activos", true);
    add(
        "/api/assets",
        "post",
        "Registrar activo y token de agente",
        true,
    );
    add("/api/assets/:id", "get", "Detalle de activo", true);
    add("/api/assets/:id", "delete", "Eliminar activo", true);
    add(
        "/api/assets/:id/commands",
        "post",
        "Enviar comando al agente",
        true,
    );
    add("/api/agents/checkin", "post", "Check-in de agente", false);
    add(
        "/api/agents/commands/:id/ack",
        "post",
        "Confirmar comando de agente",
        false,
    );
    add(
        "/api/detection-rules",
        "get",
        "Listar reglas de detección",
        true,
    );
    add(
        "/api/detection-rules",
        "post",
        "Crear regla de detección",
        true,
    );
    add(
        "/api/detection-rules/import-sigma",
        "post",
        "Importar reglas Sigma",
        true,
    );
    add(
        "/api/detection-rules/backtest",
        "post",
        "Probar reglas Sigma contra telemetría histórica",
        true,
    );
    add("/api/telemetry/events", "post", "Ingestar telemetría", true);
    add("/api/monitor-targets", "get", "Listar sondas", true);
    add(
        "/api/monitor-targets",
        "post",
        "Crear sonda de monitorización",
        true,
    );
    add(
        "/api/monitoring/overview",
        "get",
        "Resumen de monitorización",
        true,
    );
    add(
        "/api/monitoring/run",
        "post",
        "Ejecutar monitorización",
        true,
    );
    add(
        "/api/protection/overview",
        "get",
        "Estado de controles",
        true,
    );
    add("/api/hardening/overview", "get", "Score de hardening", true);
    add(
        "/api/hardening/remediate",
        "post",
        "Solicitar remediación de hardening",
        true,
    );
    add("/api/hunts/run", "post", "Ejecutar threat hunting", true);
    add(
        "/api/hunts/saved",
        "get",
        "Listar hipótesis guardadas",
        true,
    );
    add(
        "/api/hunts/saved",
        "post",
        "Guardar hipótesis de hunting",
        true,
    );
    add(
        "/api/hunts/saved/:id",
        "patch",
        "Programar o activar hunting",
        true,
    );
    add(
        "/api/hunts/saved/:id/run",
        "post",
        "Ejecutar hipótesis ahora",
        true,
    );
    add("/api/threat-intel/indicators", "get", "Listar IoCs", true);
    add("/api/threat-intel/indicators", "post", "Agregar IoC", true);
    add(
        "/api/threat-intel/feeds",
        "get",
        "Listar feeds de inteligencia",
        true,
    );
    add(
        "/api/threat-intel/feeds",
        "post",
        "Crear feed STIX/MISP/CSV",
        true,
    );
    add(
        "/api/threat-intel/feeds/:id/run",
        "post",
        "Ejecutar feed ahora",
        true,
    );
    add(
        "/api/discovery/assets",
        "get",
        "Listar activos descubiertos",
        true,
    );
    add(
        "/api/discovery/assets",
        "post",
        "Reportar activo descubierto",
        true,
    );
    add(
        "/api/discovery/assets/:id/promote",
        "post",
        "Promover activo descubierto",
        true,
    );
    add("/api/metrics/samples", "get", "Consultar métricas", true);
    add(
        "/api/metrics/samples",
        "post",
        "Ingestar métricas SNMP/NetFlow",
        true,
    );
    add(
        "/api/discovery/scans",
        "get",
        "Listar escaneos de descubrimiento",
        true,
    );
    add(
        "/api/discovery/scans",
        "post",
        "Lanzar escaneo controlado de rango privado",
        true,
    );
    add(
        "/api/discovery/scans/:id",
        "get",
        "Consultar escaneo de descubrimiento",
        true,
    );
    add(
        "/api/collectors/status",
        "get",
        "Estado de colectores SNMP/NetFlow",
        true,
    );
    add("/api/collectors/snmp", "get", "Listar objetivos SNMP", true);
    add("/api/collectors/snmp", "post", "Crear objetivo SNMP", true);
    add(
        "/api/collectors/snmp/:id",
        "delete",
        "Eliminar objetivo SNMP",
        true,
    );
    add(
        "/api/collectors/snmp/:id/poll",
        "post",
        "Consultar objetivo SNMP ahora",
        true,
    );
    add(
        "/api/collectors/netflow/bindings",
        "get",
        "Listar bindings NetFlow",
        true,
    );
    add(
        "/api/collectors/netflow/bindings",
        "post",
        "Crear binding NetFlow por IP exportadora",
        true,
    );
    add(
        "/api/collectors/netflow/bindings/:id",
        "delete",
        "Eliminar binding NetFlow",
        true,
    );
    add(
        "/api/collectors/syslog/bindings",
        "get",
        "Listar bindings syslog",
        true,
    );
    add(
        "/api/collectors/syslog/bindings",
        "post",
        "Crear binding syslog",
        true,
    );
    add(
        "/api/collectors/syslog/bindings/:id",
        "delete",
        "Eliminar binding syslog",
        true,
    );
    add(
        "/api/collectors/sflow/bindings",
        "get",
        "Listar bindings sFlow",
        true,
    );
    add(
        "/api/collectors/sflow/bindings",
        "post",
        "Crear binding sFlow por IP exportadora",
        true,
    );
    add(
        "/api/collectors/sflow/bindings/:id",
        "delete",
        "Eliminar binding sFlow",
        true,
    );
    add(
        "/api/collectors/snmp-traps/bindings",
        "get",
        "Listar bindings de SNMP traps",
        true,
    );
    add(
        "/api/collectors/snmp-traps/bindings",
        "post",
        "Crear binding de SNMP traps por IP exportadora",
        true,
    );
    add(
        "/api/collectors/snmp-traps/bindings/:id",
        "delete",
        "Eliminar binding de SNMP traps",
        true,
    );
    add(
        "/api/forensics/:id/custody/verify",
        "get",
        "Verificar cadena de custodia forense",
        true,
    );
    add(
        "/api/forensics/:id/seal",
        "post",
        "Sellar manifiesto forense (WORM/HMAC)",
        true,
    );
    add(
        "/api/forensics/:id/seals",
        "get",
        "Listar sellos forenses",
        true,
    );
    add("/api/ueba/anomalies", "get", "Anomalías UEBA", true);
    add(
        "/api/ueba/settings",
        "get",
        "Configuración UEBA por tenant",
        true,
    );
    add(
        "/api/ueba/settings",
        "put",
        "Actualizar sensibilidad UEBA",
        true,
    );
    add(
        "/api/ueba/suppressions",
        "get",
        "Listar supresiones UEBA",
        true,
    );
    add(
        "/api/ueba/suppressions",
        "post",
        "Crear supresión UEBA",
        true,
    );
    add(
        "/api/ueba/suppressions/:id",
        "delete",
        "Eliminar supresión UEBA",
        true,
    );
    add("/api/ueba/analyze", "post", "Generar incidentes UEBA", true);
    add("/api/jobs", "get", "Listar jobs en segundo plano", true);
    add("/api/jobs/summary", "get", "Resumen y salud de jobs", true);
    add(
        "/api/jobs/:id/retry",
        "post",
        "Reintentar job fallido",
        true,
    );
    add("/api/playbooks", "get", "Listar playbooks SOAR", true);
    add("/api/playbooks", "post", "Crear playbook SOAR", true);
    add("/api/playbooks/:id", "patch", "Actualizar playbook", true);
    add("/api/playbooks/:id", "delete", "Eliminar playbook", true);
    add("/api/playbooks/:id/run", "post", "Ejecutar playbook", true);
    add(
        "/api/playbooks/runs",
        "get",
        "Listar ejecuciones de playbooks",
        true,
    );
    add(
        "/api/playbooks/runs/:id/rollback",
        "post",
        "Revertir acciones de una ejecución de playbook",
        true,
    );
    add(
        "/api/playbooks/runs/:id/approve",
        "post",
        "Aprobar paso de playbook",
        true,
    );
    add(
        "/api/playbooks/runs/:id/reject",
        "post",
        "Rechazar paso de playbook",
        true,
    );
    add(
        "/api/playbooks/runs/:id/cancel",
        "post",
        "Cancelar ejecución pendiente de playbook",
        true,
    );
    add(
        "/api/incidents/:id/forensics",
        "get",
        "Listar evidencia forense",
        true,
    );
    add(
        "/api/incidents/:id/forensics",
        "post",
        "Solicitar recolección forense",
        true,
    );
    add(
        "/api/forensics",
        "get",
        "Listar recolecciones forenses",
        true,
    );
    add(
        "/api/forensics/:id",
        "get",
        "Consultar evidencia forense",
        true,
    );
    add(
        "/api/forensics/:id/custody",
        "get",
        "Cadena de custodia forense",
        true,
    );
    add(
        "/api/forensics/:id/custody",
        "post",
        "Registrar evento de custodia",
        true,
    );
    add(
        "/api/forensics/:id/verify",
        "get",
        "Verificar integridad forense",
        true,
    );
    add(
        "/api/forensics/:id/manifest",
        "get",
        "Exportar manifiesto forense firmado",
        true,
    );
    add("/api/catalog", "get", "Catálogo de planes", true);
    add(
        "/api/public/catalog",
        "get",
        "Catálogo público de planes",
        false,
    );
    Json(json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Sentinel Ledger API",
            "version": "1.0.0",
            "description": "API REST multi-tenant para revisión de incidentes, evidencias y decisiones."
        },
        "servers": [{"url": "/"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
                "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "sentinel_access"}
            }
        },
        "paths": Value::Object(paths)
    }))
}
