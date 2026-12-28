use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    security::{
        api_key::hash_secret,
        two_factor::{generate_recovery_codes, generate_secret, otpauth_url, verify_totp},
    },
    AppState,
};
use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct TwoFactorCode {
    pub code: String,
}

pub async fn setup(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    let secret = generate_secret();
    sqlx::query(
        "UPDATE users SET two_factor_secret = $1, two_factor_enabled = FALSE WHERE id = $2",
    )
    .bind(&secret)
    .bind(&tenant.user_id)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "auth.2fa_setup",
        "user",
        &tenant.user_id,
        json!({}),
    )
    .await;
    Ok(Json(json!({
        "secret": secret,
        "otpauth_url": otpauth_url(&tenant.email, &secret)
    })))
}

pub async fn enable(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<TwoFactorCode>,
) -> AppResult<Json<serde_json::Value>> {
    let secret: Option<String> =
        sqlx::query_scalar("SELECT two_factor_secret FROM users WHERE id = $1")
            .bind(&tenant.user_id)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
    let secret =
        secret.ok_or_else(|| AppError::bad_request("inicia la configuración 2FA primero"))?;
    if !verify_totp(&secret, &payload.code, chrono::Utc::now().timestamp()) {
        return Err(AppError::bad_request("código 2FA inválido"));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE users SET two_factor_enabled = TRUE WHERE id = $1")
        .bind(&tenant.user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM two_factor_recovery_codes WHERE user_id = $1")
        .bind(&tenant.user_id)
        .execute(&mut *tx)
        .await?;
    let codes = generate_recovery_codes();
    for code in &codes {
        sqlx::query(
            "INSERT INTO two_factor_recovery_codes (id, user_id, code_hash)
             VALUES ($1, $2, $3)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&tenant.user_id)
        .bind(hash_secret(&code.to_uppercase()))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "auth.2fa_enabled",
        "user",
        &tenant.user_id,
        json!({}),
    )
    .await;
    Ok(Json(json!({
        "enabled": true,
        "recovery_codes": codes
    })))
}

pub async fn disable(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<TwoFactorCode>,
) -> AppResult<Json<serde_json::Value>> {
    let row: Option<(bool, Option<String>)> =
        sqlx::query_as("SELECT two_factor_enabled, two_factor_secret FROM users WHERE id = $1")
            .bind(&tenant.user_id)
            .fetch_optional(&state.pool)
            .await?;
    let (enabled, secret) = row.ok_or_else(|| AppError::not_found("usuario no encontrado"))?;
    if !enabled {
        return Err(AppError::bad_request("2FA no está activado"));
    }
    let secret = secret.ok_or_else(|| AppError::internal("secreto 2FA ausente"))?;
    if !verify_totp(&secret, &payload.code, chrono::Utc::now().timestamp()) {
        return Err(AppError::bad_request("código 2FA inválido"));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE users SET two_factor_enabled = FALSE, two_factor_secret = NULL WHERE id = $1",
    )
    .bind(&tenant.user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM two_factor_recovery_codes WHERE user_id = $1")
        .bind(&tenant.user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "auth.2fa_disabled",
        "user",
        &tenant.user_id,
        json!({}),
    )
    .await;
    Ok(Json(json!({ "enabled": false })))
}
