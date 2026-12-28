use crate::{
    error::{AppError, AppResult},
    models::{AuthResponse, User},
    security::{
        cookies::{append_cookies, generate_csrf_token, session_cookies},
        jwt::issue_token_pair,
        password::validate_email,
    },
    AppState,
};
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

async fn discover(state: &AppState, issuer: &str) -> AppResult<(String, String, String)> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let response = state.http.get(url).send().await.map_err(|err| {
        tracing::error!(error = %err, "no se pudo consultar discovery OIDC");
        AppError::service_unavailable("no se pudo contactar con el proveedor SSO")
    })?;
    if !response.status().is_success() {
        return Err(AppError::service_unavailable(
            "el proveedor SSO rechazó el discovery",
        ));
    }
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    let field = |name: &str| {
        body.get(name)
            .and_then(|value| value.as_str())
            .map(str::to_string)
            .ok_or_else(|| AppError::service_unavailable(format!("discovery OIDC sin {name}")))
    };
    Ok((
        field("authorization_endpoint")?,
        field("token_endpoint")?,
        field("userinfo_endpoint")?,
    ))
}

pub async fn status(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "enabled": state.config.oidc.is_some(),
        "issuer": state.config.oidc.as_ref().map(|config| config.issuer.clone())
    }))
}

pub async fn start(State(state): State<AppState>) -> AppResult<Redirect> {
    let config = state
        .config
        .oidc
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable("SSO OIDC no está configurado"))?;
    let (authorization_endpoint, _, _) = discover(&state, &config.issuer).await?;
    let oidc_state = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    sqlx::query("INSERT INTO oidc_states (state, expires_at) VALUES ($1, $2)")
        .bind(&oidc_state)
        .bind(Utc::now() + Duration::minutes(10))
        .execute(&state.pool)
        .await?;
    let mut url = reqwest::Url::parse(&authorization_endpoint)
        .map_err(|_| AppError::internal("authorization_endpoint inválido"))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", &config.redirect_url)
        .append_pair("scope", "openid email profile")
        .append_pair("state", &oidc_state);
    Ok(Redirect::temporary(url.as_str()))
}

#[derive(Debug, Deserialize)]
pub struct SsoCallback {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

pub async fn callback(
    State(state): State<AppState>,
    Query(params): Query<SsoCallback>,
) -> AppResult<Response> {
    if let Some(error) = params.error {
        return Err(AppError::bad_request(format!(
            "proveedor SSO devolvió error: {error}"
        )));
    }
    let code = params
        .code
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| AppError::bad_request("código SSO requerido"))?;
    let oidc_state = params
        .state
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| AppError::bad_request("state SSO requerido"))?;
    let valid_state: Option<String> = sqlx::query_scalar(
        "DELETE FROM oidc_states WHERE state = $1 AND expires_at > NOW() RETURNING state",
    )
    .bind(&oidc_state)
    .fetch_optional(&state.pool)
    .await?;
    if valid_state.is_none() {
        return Err(AppError::bad_request("state SSO inválido o expirado"));
    }
    let config = state
        .config
        .oidc
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable("SSO OIDC no está configurado"))?;
    let (_, token_endpoint, userinfo_endpoint) = discover(&state, &config.issuer).await?;
    let token_response = state
        .http
        .post(&token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", config.redirect_url.as_str()),
            ("client_id", config.client_id.as_str()),
            ("client_secret", config.client_secret.as_str()),
        ])
        .send()
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "falló intercambio OIDC");
            AppError::service_unavailable("no se pudo canjear el código SSO")
        })?;
    if !token_response.status().is_success() {
        return Err(AppError::unauthorized("el proveedor SSO rechazó el código"));
    }
    let token_body: serde_json::Value = token_response.json().await.unwrap_or_default();
    let access_token = token_body
        .get("access_token")
        .and_then(|value| value.as_str())
        .ok_or_else(|| AppError::unauthorized("respuesta SSO sin access_token"))?;
    let userinfo = state
        .http
        .get(&userinfo_endpoint)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "falló consulta userinfo OIDC");
            AppError::service_unavailable("no se pudo obtener el perfil SSO")
        })?;
    if !userinfo.status().is_success() {
        return Err(AppError::unauthorized("el proveedor SSO rechazó userinfo"));
    }
    let profile: serde_json::Value = userinfo.json().await.unwrap_or_default();
    let raw_email = profile
        .get("email")
        .and_then(|value| value.as_str())
        .ok_or_else(|| AppError::bad_request("perfil SSO sin email"))?;
    let email = validate_email(raw_email)?;
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        chrono::DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, company_id, name, role, email, custom_role_id, created_at
             FROM users WHERE email = $1 AND is_active = TRUE",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let Some((id, company_id, name, role, email, custom_role_id, created_at)) = row else {
        return Err(AppError::forbidden(
            "usuario no provisionado para SSO; pide una invitación al administrador",
        ));
    };
    let user = User {
        id: id.clone(),
        company_id: company_id.clone(),
        name,
        role,
        email: email.clone(),
        custom_role_id,
        created_at,
    };
    let pair = issue_token_pair(&state.pool, &state.config, &user).await?;
    let csrf_token = generate_csrf_token();
    let cookies = session_cookies(&state.config, &pair, &csrf_token);
    crate::audit::record(
        &state.pool,
        &company_id,
        Some(&id),
        "auth.sso_login",
        "user",
        &id,
        json!({"email": email}),
    )
    .await;
    state
        .metrics
        .auth_events
        .with_label_values(&["sso", "ok"])
        .inc();
    let mut response = Redirect::to("/").into_response();
    append_cookies(response.headers_mut(), &cookies);
    Ok(response)
}

#[allow(dead_code)]
pub fn sso_auth_response(user: User, pair: crate::models::TokenPair) -> AuthResponse {
    AuthResponse {
        access_token: pair.access_token,
        refresh_token: pair.refresh_token,
        token_type: pair.token_type,
        expires_in: pair.expires_in,
        user,
    }
}
