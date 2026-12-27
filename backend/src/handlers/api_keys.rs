use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{ApiKey, CreateApiKey, CreatedApiKey},
    security::api_key::{generate_api_key, hash_secret},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use uuid::Uuid;

pub async fn create_api_key(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateApiKey>,
) -> AppResult<(StatusCode, Json<CreatedApiKey>)> {
    let name = payload.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("el nombre es obligatorio"));
    }
    let (raw, prefix, hash) = generate_api_key();
    let id = Uuid::new_v4().to_string();
    let api_key = sqlx::query_as::<_, ApiKey>(
        "INSERT INTO api_keys (id, user_id, key_prefix, key_hash, name)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, user_id, key_prefix, name, created_at, last_used_at",
    )
    .bind(&id)
    .bind(&tenant.user_id)
    .bind(&prefix)
    .bind(&hash)
    .bind(name)
    .fetch_one(&state.pool)
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedApiKey { api_key, key: raw }),
    ))
}

pub async fn list_api_keys(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<ApiKey>>> {
    let keys = sqlx::query_as::<_, ApiKey>(
        "SELECT id, user_id, key_prefix, name, created_at, last_used_at
         FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(keys))
}

pub async fn revoke_api_key(
    Path(key_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    let affected = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND user_id = $2")
        .bind(&key_id)
        .bind(&tenant.user_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("clave no encontrada"));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn authenticate_api_key(
    state: &AppState,
    raw_key: &str,
) -> AppResult<Option<TenantContext>> {
    let hash = hash_secret(raw_key);
    let row: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT k.id, u.id, u.company_id, u.role, u.email
         FROM api_keys k JOIN users u ON u.id = k.user_id
         WHERE k.key_hash = $1",
    )
    .bind(&hash)
    .fetch_optional(&state.pool)
    .await?;
    let Some((key_id, user_id, company_id, role, email)) = row else {
        return Ok(None);
    };
    sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
        .bind(&key_id)
        .execute(&state.pool)
        .await?;
    Ok(Some(TenantContext {
        company_id,
        user_id,
        role,
        email,
    }))
}
