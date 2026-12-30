use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    security::password::verify_password,
    AppState,
};
use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;

pub async fn run_cleanup(pool: &PgPool) -> AppResult<u64> {
    let mut total = 0u64;
    total += sqlx::query(
        "DELETE FROM refresh_tokens
         WHERE expires_at < NOW() - INTERVAL '30 days'
            OR revoked_at < NOW() - INTERVAL '30 days'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    total += sqlx::query(
        "DELETE FROM password_reset_tokens
         WHERE expires_at < NOW() - INTERVAL '7 days'
            OR used_at < NOW() - INTERVAL '7 days'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    total += sqlx::query(
        "DELETE FROM user_invitations
         WHERE expires_at < NOW() - INTERVAL '30 days'
            OR revoked_at < NOW() - INTERVAL '30 days'
            OR accepted_at < NOW() - INTERVAL '30 days'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    total +=
        sqlx::query("DELETE FROM webhook_deliveries WHERE created_at < NOW() - INTERVAL '90 days'")
            .execute(pool)
            .await?
            .rows_affected();
    total += sqlx::query("DELETE FROM oidc_states WHERE expires_at < NOW()")
        .execute(pool)
        .await?
        .rows_affected();
    let retention_days = match std::env::var("INCIDENT_RETENTION_DAYS") {
        Ok(value) => match value.parse::<i64>() {
            Ok(days) if days > 0 => Some(days),
            _ => {
                tracing::warn!(value = %value, "INCIDENT_RETENTION_DAYS inválido; se usa la retención por plan");
                None
            }
        },
        Err(_) => None,
    };
    if let Some(days) = retention_days {
        total +=
            sqlx::query("DELETE FROM incidents WHERE updated_at < NOW() - ($1 * INTERVAL '1 day')")
                .bind(days)
                .execute(pool)
                .await?
                .rows_affected();
    } else {
        // Retención por plan: Equipo 12 meses; Empresa y Corporativo 24 meses.
        total += sqlx::query(
            "DELETE FROM incidents i
             WHERE i.updated_at < NOW() - CASE
               WHEN COALESCE((
                   SELECT s.plan FROM subscriptions s
                   WHERE s.company_id = i.company_id
                   ORDER BY s.created_at DESC LIMIT 1
               ), 'SENTINEL-LEDGER-EQUIPO')
               IN ('SENTINEL-LEDGER-EMPRESA', 'SENTINEL-LEDGER-CORPORATIVO')
               THEN INTERVAL '730 days'
               ELSE INTERVAL '365 days'
             END",
        )
        .execute(pool)
        .await?
        .rows_affected();
    }
    Ok(total)
}

async fn json_collection(pool: &PgPool, sql: &str, company_id: &str) -> AppResult<Value> {
    let value: Value = sqlx::query_scalar(sql)
        .bind(company_id)
        .fetch_one(pool)
        .await?;
    Ok(value)
}

pub async fn export_company(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let company_id = &tenant.company_id;
    let company: Value = sqlx::query_scalar(
        "SELECT COALESCE((SELECT row_to_json(t) FROM (
            SELECT id, name, created_at FROM companies WHERE id = $1
         ) t), '{}'::json)",
    )
    .bind(company_id)
    .fetch_one(&state.pool)
    .await?;
    let collections = [
        (
            "users",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, email, name, role, custom_role_id, is_active, created_at
                FROM users WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "incidents",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, title, severity, status, summary, assignee_id, tags, closed_at,
                       created_at, updated_at
                FROM incidents WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "evidences",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT e.id, e.incident_id, e.kind, e.description, e.content, e.created_at
                FROM evidences e JOIN incidents i ON i.id = e.incident_id
                WHERE i.company_id = $1 ORDER BY e.created_at
             ) t",
        ),
        (
            "reviews",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT r.id, r.incident_id, r.reviewer_id, r.status, r.notes, r.created_at
                FROM reviews r JOIN incidents i ON i.id = r.incident_id
                WHERE i.company_id = $1 ORDER BY r.created_at
             ) t",
        ),
        (
            "decisions",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, incident_id, action, reason, author_id, evidence_ids, created_at
                FROM decisions WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "proposals",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, incident_id, title, scope, expected_impact, status, execution_disabled
                FROM proposals WHERE company_id = $1
             ) t",
        ),
        (
            "approval_decisions",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, proposal_id, incident_id, action, reason, author_id, created_at
                FROM approval_decisions WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "comments",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, incident_id, author_id, body, created_at
                FROM incident_comments WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "attachments",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, incident_id, filename, content_type, size_bytes, created_at
                FROM attachments WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "subscriptions",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, plan, status, seats, billing_cycle, is_trial,
                       period_start, period_end, cancel_at_period_end, created_at
                FROM subscriptions WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "invoices",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, amount_usd, status, issued_at, due_date, created_at
                FROM invoices WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "custom_roles",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, name, base_role, permissions, created_at
                FROM custom_roles WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "integration_events",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, source, external_id, incident_id, created_at
                FROM integration_events WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
        (
            "audit_logs",
            "SELECT COALESCE(json_agg(t), '[]'::json) FROM (
                SELECT id, actor_id, action, target_type, target_id, metadata, created_at
                FROM audit_logs WHERE company_id = $1 ORDER BY created_at
             ) t",
        ),
    ];
    let mut data = serde_json::Map::new();
    data.insert("company".to_string(), company);
    for (name, sql) in collections {
        let value = json_collection(&state.pool, sql, company_id).await?;
        data.insert(name.to_string(), value);
    }
    let payload = Value::Object(data);
    crate::audit::record(
        &state.pool,
        company_id,
        Some(&tenant.user_id),
        "company.exported",
        "company",
        company_id,
        json!({"tables": payload.as_object().map(|m| m.len()).unwrap_or(0)}),
    )
    .await;
    Ok(Json(payload))
}

#[derive(Debug, Deserialize)]
pub struct DeleteCompanyRequest {
    pub password: String,
    pub confirm: String,
}

pub async fn delete_company(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<DeleteCompanyRequest>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    if payload.confirm.trim() != "ELIMINAR" {
        return Err(AppError::bad_request(
            "confirm debe ser exactamente ELIMINAR",
        ));
    }
    let row: Option<(String,)> =
        sqlx::query_as("SELECT password_hash FROM users WHERE id = $1 AND company_id = $2")
            .bind(&tenant.user_id)
            .bind(&tenant.company_id)
            .fetch_optional(&state.pool)
            .await?;
    let (hash,) = row.ok_or_else(|| AppError::not_found("usuario no encontrado"))?;
    if !verify_password(payload.password, hash).await? {
        return Err(AppError::unauthorized("contraseña incorrecta"));
    }
    let company_id = tenant.company_id.clone();
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM approval_decisions WHERE company_id = $1")
        .bind(&company_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM proposals WHERE company_id = $1")
        .bind(&company_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM decisions WHERE company_id = $1")
        .bind(&company_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM incidents WHERE company_id = $1")
        .bind(&company_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM payment_intents
         WHERE invoice_id IN (SELECT id FROM invoices WHERE company_id = $1)",
    )
    .bind(&company_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM invoices WHERE company_id = $1")
        .bind(&company_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM companies WHERE id = $1")
        .bind(&company_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let upload_dir =
        std::path::Path::new(&state.config.storage_dir).join(company_id.replace(['/', '\\'], "_"));
    if let Err(err) = tokio::fs::remove_dir_all(&upload_dir).await {
        if err.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(error = %err, path = %upload_dir.display(), company_id, "no se pudo eliminar directorio de adjuntos");
        }
    }
    if let Err(err) = crate::services::storage::purge_deleted_objects(&state).await {
        tracing::warn!(error = %err.message, "quedan archivos pendientes de borrado");
    }
    tracing::info!(company_id, "empresa eliminada con todos sus datos");
    Ok(Json(json!({"deleted": true})))
}
