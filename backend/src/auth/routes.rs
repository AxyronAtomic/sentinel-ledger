use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{
        AcceptInvitationRequest, AuthResponse, Company, ForgotPasswordRequest, LoginRequest,
        MeResponse, RefreshRequest, RegisterRequest, ResetPasswordRequest, User, UserWithPassword,
    },
    security::{
        api_key::hash_secret,
        cookies::{
            append_cookies, check_origin, clear_session_cookies, csrf_header_matches,
            generate_csrf_token, get_cookie, session_cookies, CSRF_COOKIE, REFRESH_COOKIE,
        },
        jwt::{issue_token_pair, revoke_refresh_token, rotate_refresh_token},
        password::{hash_password, validate_email, verify_password},
    },
    AppState,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RegisterRequest>,
) -> AppResult<Response> {
    check_origin(&headers, &state.config)?;
    let email = validate_email(&payload.email)?;
    let password_hash = hash_password(payload.password).await?;
    let name = payload
        .name
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("usuario").to_string());

    let mut tx = state.pool.begin().await?;
    let existing: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
        .bind(&email)
        .fetch_one(&mut *tx)
        .await?;
    if existing {
        return Err(AppError::conflict("el email ya está registrado"));
    }

    let (company_id, role) = if let Some(company_id) = payload.company_id {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
                .bind(&company_id)
                .fetch_one(&mut *tx)
                .await?;
        if !exists {
            return Err(AppError::not_found("empresa no encontrada"));
        }
        (company_id, "lector".to_string())
    } else {
        let company_id = Uuid::new_v4().to_string();
        let company_name = payload
            .company_name
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| format!("Empresa de {name}"));
        sqlx::query("INSERT INTO companies (id, name) VALUES ($1, $2)")
            .bind(&company_id)
            .bind(company_name)
            .execute(&mut *tx)
            .await?;
        (company_id, "administrador".to_string())
    };

    let user_id = Uuid::new_v4().to_string();
    let user = sqlx::query_as::<_, User>(
        "INSERT INTO users (id, email, password_hash, role, company_id, name)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, company_id, name, role, email, created_at",
    )
    .bind(&user_id)
    .bind(&email)
    .bind(&password_hash)
    .bind(&role)
    .bind(&company_id)
    .bind(&name)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let pair = issue_token_pair(&state.pool, &state.config, &user).await?;
    state
        .metrics
        .auth_events
        .with_label_values(&["register", "ok"])
        .inc();
    let csrf_token = generate_csrf_token();
    let cookie_headers = session_cookies(&state.config, &pair, &csrf_token);
    let body = AuthResponse {
        access_token: pair.access_token.clone(),
        refresh_token: pair.refresh_token.clone(),
        token_type: pair.token_type.clone(),
        expires_in: pair.expires_in,
        user,
    };
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    append_cookies(response.headers_mut(), &cookie_headers);
    Ok(response)
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> AppResult<Response> {
    check_origin(&headers, &state.config)?;
    let email = validate_email(&payload.email)?;
    let row = sqlx::query_as::<_, UserWithPassword>(
        "SELECT id, email, password_hash, role, company_id, name, created_at
         FROM users WHERE email = $1",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let row = match row {
        Some(row) => row,
        None => {
            state
                .metrics
                .auth_events
                .with_label_values(&["login", "unauthorized"])
                .inc();
            return Err(AppError::unauthorized("credenciales inválidas"));
        }
    };
    let valid = verify_password(payload.password, row.password_hash.clone()).await?;
    if !valid {
        state
            .metrics
            .auth_events
            .with_label_values(&["login", "unauthorized"])
            .inc();
        return Err(AppError::unauthorized("credenciales inválidas"));
    }
    let user = User {
        id: row.id,
        company_id: row.company_id,
        name: row.name,
        role: row.role,
        email: row.email,
        created_at: row.created_at,
    };
    let pair = issue_token_pair(&state.pool, &state.config, &user).await?;
    state
        .metrics
        .auth_events
        .with_label_values(&["login", "ok"])
        .inc();
    let csrf_token = generate_csrf_token();
    let cookie_headers = session_cookies(&state.config, &pair, &csrf_token);
    let body = AuthResponse {
        access_token: pair.access_token.clone(),
        refresh_token: pair.refresh_token.clone(),
        token_type: pair.token_type.clone(),
        expires_in: pair.expires_in,
        user,
    };
    let mut response = Json(body).into_response();
    append_cookies(response.headers_mut(), &cookie_headers);
    Ok(response)
}

fn refresh_token_source(
    headers: &HeaderMap,
    payload: &RefreshRequest,
) -> AppResult<(String, bool)> {
    if let Some(cookie_token) = get_cookie(headers, REFRESH_COOKIE) {
        if !csrf_header_matches(headers) {
            return Err(AppError::forbidden("token CSRF inválido o ausente"));
        }
        return Ok((cookie_token, true));
    }
    payload
        .refresh_token
        .clone()
        .filter(|token| !token.trim().is_empty())
        .map(|token| (token, false))
        .ok_or_else(|| AppError::bad_request("refresh_token requerido"))
}

pub async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RefreshRequest>,
) -> AppResult<Response> {
    check_origin(&headers, &state.config)?;
    let (refresh_token, from_cookie) = refresh_token_source(&headers, &payload)?;
    let (_user, pair) = rotate_refresh_token(&state.pool, &state.config, &refresh_token).await?;
    state
        .metrics
        .auth_events
        .with_label_values(&["refresh", "ok"])
        .inc();
    let csrf_token = if from_cookie {
        get_cookie(&headers, CSRF_COOKIE).unwrap_or_else(generate_csrf_token)
    } else {
        generate_csrf_token()
    };
    let cookie_headers = session_cookies(&state.config, &pair, &csrf_token);
    let mut response = Json(pair).into_response();
    append_cookies(response.headers_mut(), &cookie_headers);
    Ok(response)
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RefreshRequest>,
) -> AppResult<Response> {
    check_origin(&headers, &state.config)?;
    if get_cookie(&headers, REFRESH_COOKIE).is_some() && !csrf_header_matches(&headers) {
        return Err(AppError::forbidden("token CSRF inválido o ausente"));
    }
    let token = get_cookie(&headers, REFRESH_COOKIE).or_else(|| {
        payload
            .refresh_token
            .clone()
            .filter(|value| !value.trim().is_empty())
    });
    if let Some(token) = token {
        revoke_refresh_token(&state.pool, &token).await?;
    }
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
    append_cookies(
        response.headers_mut(),
        &clear_session_cookies(&state.config),
    );
    Ok(response)
}

pub async fn me(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<MeResponse>> {
    let user = fetch_user(&state.pool, &tenant.user_id).await?;
    let company =
        sqlx::query_as::<_, Company>("SELECT id, name, created_at FROM companies WHERE id = $1")
            .bind(&tenant.company_id)
            .fetch_one(&state.pool)
            .await?;
    Ok(Json(MeResponse {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        company_id: user.company_id,
        company,
        created_at: user.created_at,
    }))
}

async fn fetch_user(pool: &PgPool, user_id: &str) -> AppResult<User> {
    sqlx::query_as::<_, User>(
        "SELECT id, company_id, name, role, email, created_at FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::not_found("usuario no encontrado"))
}

pub async fn accept_invitation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<AcceptInvitationRequest>,
) -> AppResult<Response> {
    check_origin(&headers, &state.config)?;
    let token = payload.token.trim();
    if token.is_empty() {
        return Err(AppError::bad_request("token de invitación requerido"));
    }
    let password_hash = hash_password(payload.password).await?;
    let token_hash = hash_secret(token);

    let mut tx = state.pool.begin().await?;
    let invitation: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, company_id, email, role FROM user_invitations
         WHERE token_hash = $1
           AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()
         FOR UPDATE",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let (invitation_id, company_id, email, role) = invitation.ok_or_else(|| {
        state
            .metrics
            .auth_events
            .with_label_values(&["invitation", "invalid"])
            .inc();
        AppError::bad_request("invitación inválida, expirada o ya utilizada")
    })?;
    let user_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
            .bind(&email)
            .fetch_one(&mut *tx)
            .await?;
    if user_exists {
        return Err(AppError::conflict("el email ya está registrado"));
    }
    let name = payload
        .name
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("usuario").to_string());
    let user_id = Uuid::new_v4().to_string();
    let user = sqlx::query_as::<_, User>(
        "INSERT INTO users (id, email, password_hash, role, company_id, name)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, company_id, name, role, email, created_at",
    )
    .bind(&user_id)
    .bind(&email)
    .bind(&password_hash)
    .bind(&role)
    .bind(&company_id)
    .bind(&name)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("UPDATE user_invitations SET accepted_at = NOW() WHERE id = $1")
        .bind(&invitation_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE user_invitations SET revoked_at = NOW()
         WHERE company_id = $1 AND email = $2
           AND accepted_at IS NULL AND revoked_at IS NULL AND id <> $3",
    )
    .bind(&company_id)
    .bind(&email)
    .bind(&invitation_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let pair = issue_token_pair(&state.pool, &state.config, &user).await?;
    let csrf_token = generate_csrf_token();
    let cookie_headers = session_cookies(&state.config, &pair, &csrf_token);
    state
        .metrics
        .auth_events
        .with_label_values(&["invitation", "ok"])
        .inc();
    let body = AuthResponse {
        access_token: pair.access_token.clone(),
        refresh_token: pair.refresh_token.clone(),
        token_type: pair.token_type.clone(),
        expires_in: pair.expires_in,
        user,
    };
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    append_cookies(response.headers_mut(), &cookie_headers);
    Ok(response)
}

pub async fn forgot_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ForgotPasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    check_origin(&headers, &state.config)?;
    let email = validate_email(&payload.email)?;
    let user_id: Option<String> = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.pool)
        .await?;
    let Some(user_id) = user_id else {
        // Respuesta uniforme para no revelar si el email está registrado.
        return Ok(Json(serde_json::json!({ "ok": true })));
    };
    let token = format!("pr_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = hash_secret(&token);
    let expires_at = Utc::now() + Duration::hours(1);
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE password_reset_tokens SET used_at = NOW()
         WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(&user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&user_id)
    .bind(&token_hash)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .metrics
        .auth_events
        .with_label_values(&["password_reset", "requested"])
        .inc();
    let mut response = serde_json::json!({ "ok": true });
    if state.config.expose_reset_links {
        response["reset_token"] = serde_json::json!(token);
        response["reset_url"] = serde_json::json!(format!(
            "{}/login?reset_token={token}",
            state.config.base_url.trim_end_matches('/')
        ));
        response["expires_in"] = serde_json::json!(3600);
    }
    Ok(Json(response))
}

pub async fn reset_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ResetPasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    check_origin(&headers, &state.config)?;
    let token = payload.token.trim();
    if token.is_empty() {
        return Err(AppError::bad_request("token de recuperación requerido"));
    }
    let password_hash = hash_password(payload.password).await?;
    let token_hash = hash_secret(token);
    let mut tx = state.pool.begin().await?;
    let user_id: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM password_reset_tokens
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW()
         FOR UPDATE",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let user_id = user_id.ok_or_else(|| {
        state
            .metrics
            .auth_events
            .with_label_values(&["password_reset", "invalid"])
            .inc();
        AppError::bad_request("token de recuperación inválido o expirado")
    })?;
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&password_hash)
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE password_reset_tokens SET used_at = NOW() WHERE token_hash = $1")
        .bind(&token_hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW()
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(&user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .metrics
        .auth_events
        .with_label_values(&["password_reset", "ok"])
        .inc();
    Ok(Json(serde_json::json!({ "ok": true })))
}
