use crate::{
    config::Config,
    error::{AppError, AppResult},
    models::{TokenPair, User},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use super::api_key::hash_secret;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub company_id: String,
    pub role: String,
    pub email: String,
    pub exp: usize,
    pub iat: usize,
    pub typ: String,
}

pub fn create_access_token(config: &Config, user: &User) -> AppResult<(String, i64)> {
    let now = Utc::now();
    let expires_at = now + Duration::seconds(config.jwt_expires_secs);
    let claims = Claims {
        sub: user.id.clone(),
        company_id: user.company_id.clone(),
        role: user.role.clone(),
        email: user.email.clone(),
        exp: expires_at.timestamp() as usize,
        iat: now.timestamp() as usize,
        typ: "access".to_string(),
    };
    let token = jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
    )
    .map_err(|err| {
        tracing::error!(error = %err, "jwt encode error");
        AppError::internal("no se pudo emitir el token")
    })?;
    Ok((token, config.jwt_expires_secs))
}

pub fn decode_access_token(config: &Config, token: &str) -> AppResult<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 5;
    let data = jsonwebtoken::decode::<Claims>(
        token,
        &DecodingKey::from_secret(config.jwt_secret.as_bytes()),
        &validation,
    )
    .map_err(|_| AppError::unauthorized("token inválido o expirado"))?;
    if data.claims.typ != "access" {
        return Err(AppError::unauthorized("tipo de token inválido"));
    }
    Ok(data.claims)
}

pub fn generate_refresh_token() -> String {
    format!("rt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub async fn issue_token_pair(pool: &PgPool, config: &Config, user: &User) -> AppResult<TokenPair> {
    let (access_token, expires_in) = create_access_token(config, user)?;
    let refresh_token = generate_refresh_token();
    let token_hash = hash_secret(&refresh_token);
    let expires_at = Utc::now() + Duration::seconds(config.jwt_refresh_expires_secs);
    sqlx::query(
        "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&user.id)
    .bind(token_hash)
    .bind(expires_at)
    .execute(pool)
    .await?;

    Ok(TokenPair {
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in,
    })
}

pub async fn revoke_refresh_token(pool: &PgPool, token: &str) -> AppResult<()> {
    let token_hash = hash_secret(token);
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(token_hash)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn rotate_refresh_token(
    pool: &PgPool,
    config: &Config,
    token: &str,
) -> AppResult<(User, TokenPair)> {
    let token_hash = hash_secret(token);
    let mut tx = pool.begin().await?;
    let user_id: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM refresh_tokens
         WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()
         FOR UPDATE",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let user_id =
        user_id.ok_or_else(|| AppError::unauthorized("refresh token inválido o expirado"))?;
    sqlx::query("UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = $1")
        .bind(&token_hash)
        .execute(&mut *tx)
        .await?;
    let user = sqlx::query_as::<_, User>(
        "SELECT id, company_id, name, role, email, is_active, created_at FROM users WHERE id = $1",
    )
    .bind(&user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::unauthorized("usuario no encontrado"))?;
    tx.commit().await?;

    let pair = issue_token_pair(pool, config, &user).await?;
    Ok((user, pair))
}
