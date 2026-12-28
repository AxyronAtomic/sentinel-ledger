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
    add("/api/catalog", "get", "Catálogo de planes", true);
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
