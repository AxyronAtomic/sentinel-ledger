use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Registra una acción en la auditoría sin romper la operación principal si falla.
pub async fn record(
    pool: &PgPool,
    company_id: &str,
    actor_id: Option<&str>,
    action: &str,
    target_type: &str,
    target_id: &str,
    metadata: Value,
) {
    let result = sqlx::query(
        "INSERT INTO audit_logs (id, company_id, actor_id, action, target_type, target_id, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(company_id)
    .bind(actor_id)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(metadata)
    .execute(pool)
    .await;
    if let Err(err) = result {
        tracing::error!(error = %err, action, "no se pudo registrar auditoría");
    }
}
