use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::AuditLog,
    AppState,
};
use axum::{
    extract::{Query, State},
    response::IntoResponse,
    Extension, Json,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub action: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list_audit_logs(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(query): Query<AuditQuery>,
) -> AppResult<Json<Vec<AuditLog>>> {
    if !tenant.can_manage_company() && !tenant.has_permission("audit.read") {
        return Err(AppError::forbidden("se requiere permiso de auditoría"));
    }
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let action = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let logs = sqlx::query_as::<_, AuditLog>(
        "SELECT id, actor_id, action, target_type, target_id, metadata, created_at
         FROM audit_logs
         WHERE company_id = $1 AND ($2::text IS NULL OR action = $2)
         ORDER BY created_at DESC LIMIT $3",
    )
    .bind(&tenant.company_id)
    .bind(action)
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(logs))
}

pub async fn export_audit_csv(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<axum::response::Response> {
    if !tenant.can_manage_company() && !tenant.has_permission("audit.read") {
        return Err(AppError::forbidden("se requiere permiso de auditoría"));
    }
    let logs = sqlx::query_as::<_, AuditLog>(
        "SELECT id, actor_id, action, target_type, target_id, metadata, created_at
         FROM audit_logs WHERE company_id = $1 ORDER BY created_at DESC LIMIT 10000",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let escape = |value: &str| format!("\"{}\"", value.replace('"', "\"\""));
    let mut csv =
        String::from("\u{FEFF}id,actor_id,action,target_type,target_id,metadata,created_at\n");
    for log in logs {
        csv.push_str(
            &[
                escape(&log.id),
                escape(log.actor_id.as_deref().unwrap_or("")),
                escape(&log.action),
                escape(&log.target_type),
                escape(&log.target_id),
                escape(&log.metadata.to_string()),
                escape(&log.created_at.to_rfc3339()),
            ]
            .join(","),
        );
        csv.push('\n');
    }
    Ok((
        axum::http::StatusCode::OK,
        [
            ("content-type", "text/csv; charset=utf-8"),
            (
                "content-disposition",
                "attachment; filename=\"sentinel-ledger-audit.csv\"",
            ),
        ],
        csv,
    )
        .into_response())
}
