use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::AuditLog,
    AppState,
};
use axum::{
    extract::{Query, State},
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
