use crate::{
    error::{AppError, AppResult},
    models::{AuthResponse, User},
    schemas::postgres::is_valid_role,
    security::{
        cookies::{append_cookies, generate_csrf_token, session_cookies},
        jwt::issue_token_pair,
        password::{hash_password, validate_email},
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
    let body: serde_json::Value = response.json().await.map_err(|err| {
        tracing::error!(error = %err, "respuesta discovery OIDC no es JSON válido");
        AppError::service_unavailable("respuesta discovery OIDC inválida")
    })?;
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
    let token_body: serde_json::Value = token_response.json().await.map_err(|err| {
        tracing::error!(error = %err, "respuesta de token OIDC no es JSON válido");
        AppError::service_unavailable("respuesta de token OIDC inválida")
    })?;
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
    let profile: serde_json::Value = userinfo.json().await.map_err(|err| {
        tracing::error!(error = %err, "respuesta userinfo OIDC no es JSON válido");
        AppError::service_unavailable("respuesta userinfo OIDC inválida")
    })?;
    let raw_email = profile
        .get("email")
        .and_then(|value| value.as_str())
        .ok_or_else(|| AppError::bad_request("perfil SSO sin email"))?;
    let email = validate_email(raw_email)?;
    let groups: Vec<String> = profile
        .get("groups")
        .map(|value| {
            value
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect()
                })
                .or_else(|| {
                    value.as_str().map(|text| {
                        text.split(',')
                            .map(|part| part.trim().to_string())
                            .collect()
                    })
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let mapped_role: Option<String> = config
        .group_role_map
        .iter()
        .find(|(group, role)| groups.iter().any(|value| value == *group) && is_valid_role(role))
        .map(|(_, role)| role.clone());

    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        bool,
        chrono::DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, company_id, name, role, email, custom_role_id, is_active, created_at
             FROM users WHERE email = $1 AND is_active = TRUE",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;

    let (id, company_id, name, role, email, custom_role_id, is_active, created_at) = match row {
        Some(row) => {
            let (id, company_id, name, current_role, email, custom_role_id, is_active, created_at) =
                row;
            let mut effective_role = current_role.clone();
            if let Some(new_role) = mapped_role.as_ref() {
                if new_role != &current_role {
                    if current_role == "administrador" {
                        let admins: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*) FROM users WHERE company_id = $1 AND role = 'administrador' AND is_active = TRUE",
                        )
                        .bind(&company_id)
                        .fetch_one(&state.pool)
                        .await?;
                        if admins <= 1 {
                            return Err(AppError::conflict(
                                "SSO intentaría degradar al último administrador",
                            ));
                        }
                    }
                    sqlx::query("UPDATE users SET role = $1, custom_role_id = NULL WHERE id = $2")
                        .bind(new_role)
                        .bind(&id)
                        .execute(&state.pool)
                        .await?;
                    effective_role = new_role.clone();
                    crate::audit::record(
                        &state.pool,
                        &company_id,
                        Some(&id),
                        "auth.sso_role_mapped",
                        "user",
                        &id,
                        json!({"role": effective_role, "groups": groups}),
                    )
                    .await;
                }
            }
            (
                id,
                company_id,
                name,
                effective_role,
                email,
                custom_role_id,
                is_active,
                created_at,
            )
        }
        None => {
            let role = mapped_role
                .clone()
                .unwrap_or_else(|| config.default_role.clone());
            let Some(company_id) = config.jit_company_id.clone() else {
                return Err(AppError::forbidden(
                    "usuario no provisionado para SSO; pide una invitación al administrador",
                ));
            };
            if !config.auto_provision {
                return Err(AppError::forbidden(
                    "usuario no provisionado para SSO; pide una invitación al administrador",
                ));
            }
            if !is_valid_role(&role) {
                return Err(AppError::internal("OIDC_DEFAULT_ROLE inválido"));
            }
            let seat_row: Option<(i32, i32)> = sqlx::query_as(
                "SELECT s.seats, (SELECT COUNT(*)::int FROM users u WHERE u.company_id = $1 AND u.is_active = TRUE)
                 FROM subscriptions s
                 WHERE s.company_id = $1 AND s.status = 'activa' AND s.period_end > NOW()
                 ORDER BY s.created_at DESC LIMIT 1",
            )
            .bind(&company_id)
            .fetch_optional(&state.pool)
            .await?;
            let Some((seats, used)) = seat_row else {
                return Err(AppError::new(
                    axum::http::StatusCode::PAYMENT_REQUIRED,
                    "la empresa de SSO no tiene una suscripción activa",
                ));
            };
            if used >= seats {
                return Err(AppError::conflict(
                    "la empresa alcanzó el límite de plazas de su plan",
                ));
            }
            let display_name = profile
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or_else(|| email.split('@').next().unwrap_or("usuario"));
            let user_id = Uuid::new_v4().to_string();
            let password_hash = hash_password(format!("Sso-{}!", Uuid::new_v4().simple())).await?;
            let created_at: chrono::DateTime<Utc> = sqlx::query_scalar(
                "INSERT INTO users (id, email, password_hash, role, company_id, name)
                 VALUES ($1, $2, $3, $4, $5, $6) RETURNING created_at",
            )
            .bind(&user_id)
            .bind(&email)
            .bind(&password_hash)
            .bind(&role)
            .bind(&company_id)
            .bind(display_name)
            .fetch_one(&state.pool)
            .await?;
            crate::audit::record(
                &state.pool,
                &company_id,
                None,
                "auth.sso_provisioned",
                "user",
                &user_id,
                json!({"email": email, "role": role, "groups": groups}),
            )
            .await;
            (
                user_id,
                company_id,
                display_name.to_string(),
                role,
                email,
                None,
                true,
                created_at,
            )
        }
    };
    let user = User {
        id: id.clone(),
        company_id: company_id.clone(),
        name,
        role,
        email: email.clone(),
        custom_role_id,
        is_active,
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
