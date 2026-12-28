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
];

pub const VALID_ROLES: &[&str] = &["lector", "analista", "aprobador", "administrador"];

pub fn is_valid_role(role: &str) -> bool {
    VALID_ROLES.contains(&role)
}
