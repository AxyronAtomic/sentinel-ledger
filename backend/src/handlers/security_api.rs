use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    security::detection::{classify_incident, run_detection},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

pub async fn list_events(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        Option<String>,
        String,
        String,
        String,
        Value,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, company_id, ip, event_type, path, details, processed_at, created_at
             FROM security_events WHERE company_id = $1 OR company_id IS NULL
             ORDER BY created_at DESC LIMIT 200",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, company_id, ip, event_type, path, details, processed_at, created_at)| {
                json!({"id": id, "company_id": company_id, "ip": ip, "event_type": event_type,
                       "path": path, "details": details, "processed_at": processed_at, "created_at": created_at})
            })
            .collect(),
    ))
}

pub async fn list_blocked(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        String,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        bool,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, kind, value, reason, incident_id, expires_at, active, created_at
             FROM blocked_entities
             WHERE company_id = $1 OR company_id IS NULL
             ORDER BY created_at DESC LIMIT 200",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, kind, value, reason, incident_id, expires_at, active, created_at)| {
                    json!({"id": id, "kind": kind, "value": value, "reason": reason,
                       "incident_id": incident_id, "expires_at": expires_at,
                       "active": active, "created_at": created_at})
                },
            )
            .collect(),
    ))
}

pub async fn unblock_entity(
    Path(block_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query(
        "UPDATE blocked_entities SET active = FALSE
         WHERE id = $1 AND (company_id = $2 OR company_id IS NULL)",
    )
    .bind(&block_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("bloqueo no encontrado"));
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "security.unblocked",
        "blocked_entity",
        &block_id,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct PolicyPayload {
    pub mode: String,
    #[serde(default = "default_true")]
    pub auto_block_ips: bool,
    #[serde(default)]
    pub auto_disable_users: bool,
    #[serde(default = "default_true")]
    pub auto_revoke_keys: bool,
    #[serde(default = "default_true")]
    pub auto_isolate_assets: bool,
    #[serde(default)]
    pub auto_block_private_ips: bool,
}

fn default_true() -> bool {
    true
}

pub async fn get_policy(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let row: Option<(String, bool, bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT mode, auto_block_ips, auto_disable_users, auto_revoke_keys, auto_isolate_assets,
                auto_block_private_ips
         FROM security_policies WHERE company_id = $1",
    )
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let (mode, block, disable, revoke, isolate, block_private) =
        row.unwrap_or(("enforce".to_string(), true, false, true, true, false));
    Ok(Json(json!({
        "mode": mode,
        "auto_block_ips": block,
        "auto_disable_users": disable,
        "auto_revoke_keys": revoke,
        "auto_isolate_assets": isolate,
        "auto_block_private_ips": block_private
    })))
}

pub async fn update_policy(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<PolicyPayload>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let mode = payload.mode.trim().to_lowercase();
    if !matches!(mode.as_str(), "monitor" | "enforce") {
        return Err(AppError::bad_request(
            "mode inválido; usa monitor o enforce",
        ));
    }
    sqlx::query(
        "INSERT INTO security_policies
            (company_id, mode, auto_block_ips, auto_disable_users, auto_revoke_keys,
             auto_isolate_assets, auto_block_private_ips)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (company_id) DO UPDATE
         SET mode = EXCLUDED.mode,
             auto_block_ips = EXCLUDED.auto_block_ips,
             auto_disable_users = EXCLUDED.auto_disable_users,
             auto_revoke_keys = EXCLUDED.auto_revoke_keys,
             auto_isolate_assets = EXCLUDED.auto_isolate_assets,
             auto_block_private_ips = EXCLUDED.auto_block_private_ips,
             updated_at = NOW()",
    )
    .bind(&tenant.company_id)
    .bind(&mode)
    .bind(payload.auto_block_ips)
    .bind(payload.auto_disable_users)
    .bind(payload.auto_revoke_keys)
    .bind(payload.auto_isolate_assets)
    .bind(payload.auto_block_private_ips)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "security.policy_updated",
        "security_policy",
        &tenant.company_id,
        json!({"mode": mode, "auto_block_private_ips": payload.auto_block_private_ips}),
    )
    .await;
    Ok(Json(json!({
        "mode": mode,
        "auto_block_ips": payload.auto_block_ips,
        "auto_disable_users": payload.auto_disable_users,
        "auto_revoke_keys": payload.auto_revoke_keys,
        "auto_isolate_assets": payload.auto_isolate_assets,
        "auto_block_private_ips": payload.auto_block_private_ips
    })))
}

pub async fn detect_now(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let report = run_detection(&state).await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "security.detection_run",
        "company",
        &tenant.company_id,
        report.clone(),
    )
    .await;
    Ok(Json(report))
}

pub async fn list_containment(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let belongs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM incidents WHERE id = $1 AND company_id = $2)",
    )
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !belongs {
        return Err(AppError::not_found("incidente no encontrado"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        String,
        Value,
        String,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, action_type, target, status, details, executed_by, created_at
             FROM containment_actions WHERE incident_id = $1 ORDER BY created_at DESC",
    )
    .bind(&incident_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, action_type, target, status, details, executed_by, created_at)| {
                json!({"id": id, "action_type": action_type, "target": target,
                       "status": status, "details": details, "executed_by": executed_by, "created_at": created_at})
            })
            .collect(),
    ))
}

pub async fn classify_now(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let result = classify_incident(&state, &tenant.company_id, &incident_id).await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "incident.classified",
        "incident",
        &incident_id,
        json!({"verdict": result["verdict"]}),
    )
    .await;
    Ok(Json(result))
}

#[allow(dead_code)]
pub async fn classify_status() -> StatusCode {
    StatusCode::OK
}
