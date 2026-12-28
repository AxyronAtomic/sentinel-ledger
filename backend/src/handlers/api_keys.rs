use crate::{
    auth::{TenantContext, ALL_PERMISSIONS},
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
use chrono::{Duration, Utc};
use uuid::Uuid;

fn validate_scopes(scopes: &[String]) -> AppResult<Vec<String>> {
    let mut normalized = Vec::new();
    for scope in scopes {
        let value = scope.trim();
        if !ALL_PERMISSIONS.contains(&value) {
            return Err(AppError::bad_request(format!(
                "scope inválido: {value}; usa {ALL_PERMISSIONS:?}"
            )));
        }
        if !normalized.iter().any(|existing| existing == value) {
            normalized.push(value.to_string());
        }
    }
    Ok(normalized)
}

pub async fn create_api_key(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateApiKey>,
) -> AppResult<(StatusCode, Json<CreatedApiKey>)> {
    let name = payload.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("el nombre es obligatorio"));
    }
    let scopes = validate_scopes(&payload.scopes)?;
    if scopes.iter().any(|scope| !tenant.has_permission(scope)) {
        return Err(AppError::forbidden(
            "no puedes otorgar scopes que tu usuario no tiene",
        ));
    }
    let expires_at = match payload.expires_in_days {
        Some(days) if !(1..=3650).contains(&days) => {
            return Err(AppError::bad_request(
                "expires_in_days debe estar entre 1 y 3650",
            ));
        }
        Some(days) => Some(Utc::now() + Duration::days(days)),
        None => None,
    };
    let (raw, prefix, hash) = generate_api_key();
    let id = Uuid::new_v4().to_string();
    let api_key = sqlx::query_as::<_, ApiKey>(
        "INSERT INTO api_keys (id, user_id, key_prefix, key_hash, name, scopes, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, user_id, key_prefix, name, scopes, expires_at, revoked_at, created_at, last_used_at",
    )
    .bind(&id)
    .bind(&tenant.user_id)
    .bind(&prefix)
    .bind(&hash)
    .bind(name)
    .bind(&scopes)
    .bind(expires_at)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "api_key.created",
        "api_key",
        &api_key.id,
        serde_json::json!({"name": api_key.name, "scopes": api_key.scopes, "expires_at": api_key.expires_at}),
    )
    .await;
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
        "SELECT id, user_id, key_prefix, name, scopes, expires_at, revoked_at,
                created_at, last_used_at
         FROM api_keys WHERE user_id = $1 AND revoked_at IS NULL
         ORDER BY created_at DESC",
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
    let affected = sqlx::query(
        "UPDATE api_keys SET revoked_at = NOW()
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(&key_id)
    .bind(&tenant.user_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("clave no encontrada"));
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "api_key.revoked",
        "api_key",
        &key_id,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn authenticate_api_key(
    state: &AppState,
    raw_key: &str,
) -> AppResult<Option<TenantContext>> {
    let hash = hash_secret(raw_key);
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        bool,
        Vec<String>,
        Vec<String>,
    )> = sqlx::query_as(
        "SELECT k.id, u.id, u.company_id, u.role, u.email, u.is_active,
                    COALESCE(c.permissions, ARRAY[]::TEXT[]), k.scopes
             FROM api_keys k
             JOIN users u ON u.id = k.user_id
             LEFT JOIN custom_roles c ON c.id = u.custom_role_id
             WHERE k.key_hash = $1
               AND k.revoked_at IS NULL
               AND (k.expires_at IS NULL OR k.expires_at > NOW())",
    )
    .bind(&hash)
    .fetch_optional(&state.pool)
    .await?;
    let Some((key_id, user_id, company_id, role, email, active, custom_permissions, scopes)) = row
    else {
        return Ok(None);
    };
    if !active {
        return Ok(None);
    }
    sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
        .bind(&key_id)
        .execute(&state.pool)
        .await?;
    let user_permissions = if custom_permissions.is_empty() {
        TenantContext::default_permissions(&role)
    } else {
        custom_permissions
    };
    let effective = if scopes.is_empty() {
        user_permissions
    } else {
        user_permissions
            .into_iter()
            .filter(|permission| scopes.iter().any(|scope| scope == permission))
            .collect()
    };
    Ok(Some(TenantContext::with_permissions(
        company_id,
        user_id,
        role,
        email,
        Some(effective),
    )))
}
