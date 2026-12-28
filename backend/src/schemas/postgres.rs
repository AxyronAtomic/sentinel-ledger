/// Nombres de tablas del esquema PostgreSQL, usados por health checks y
/// documentación en runtime sin duplicar cadenas en los handlers.
pub const TABLES: &[&str] = &[
    "companies",
    "users",
    "refresh_tokens",
    "incidents",
    "evidences",
    "reviews",
    "decisions",
    "proposals",
    "approval_decisions",
    "subscriptions",
    "invoices",
    "payment_intents",
    "payment_events",
    "api_keys",
    "stripe_events",
    "user_invitations",
    "password_reset_tokens",
    "export_schedules",
    "export_runs",
    "custom_roles",
    "incident_comments",
    "attachments",
    "audit_logs",
    "webhook_endpoints",
    "webhook_deliveries",
    "ai_usage",
    "two_factor_recovery_codes",
    "scim_tokens",
    "evaluation_runs",
    "oidc_states",
    "ingest_rules",
    "notification_channels",
    "notification_deliveries",
    "scim_groups",
    "scim_group_members",
    "jobs",
    "document_embeddings",
    "case_templates",
    "report_schedules",
    "security_events",
    "blocked_entities",
    "security_policies",
    "containment_actions",
    "company_ai_settings",
];

pub const VALID_ROLES: &[&str] = &["lector", "analista", "aprobador", "administrador"];

pub fn is_valid_role(role: &str) -> bool {
    VALID_ROLES.contains(&role)
}
