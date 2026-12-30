use crate::{
    auth::TenantContext,
    error::AppError,
    security::{
        cookies::{
            append_cookies, csrf_header_matches, generate_csrf_token, get_cookie, session_cookies,
            ACCESS_COOKIE, CSRF_COOKIE, REFRESH_COOKIE,
        },
        jwt::{decode_access_token, rotate_refresh_token, Claims},
    },
    AppState,
};
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;

struct AuthOutcome {
    tenant: TenantContext,
    new_tokens: Option<crate::models::TokenPair>,
    cookie_auth: bool,
}

pub async fn require_auth(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    match authenticate(&state, &mut req).await {
        Ok(outcome) => {
            let ip = crate::security::client_ip::client_ip(req.headers());
            if let Err(err) = crate::security::firewall::ensure_ip_allowed(
                &state,
                Some(&outcome.tenant.company_id),
                &ip,
            )
            .await
            {
                return err.into_response();
            }
            let existing_csrf = get_cookie(req.headers(), CSRF_COOKIE);
            req.extensions_mut().insert(outcome.tenant);
            let mut response = next.run(req).await;
            if let Some(pair) = outcome.new_tokens {
                if outcome.cookie_auth {
                    let csrf = existing_csrf.unwrap_or_else(generate_csrf_token);
                    let cookies = session_cookies(&state.config, &pair, &csrf);
                    append_cookies(response.headers_mut(), &cookies);
                } else {
                    if let Ok(value) = HeaderValue::from_str(&pair.access_token) {
                        response.headers_mut().insert("x-access-token", value);
                    }
                    if let Ok(value) = HeaderValue::from_str(&pair.refresh_token) {
                        response.headers_mut().insert("x-refresh-token", value);
                    }
                    if let Ok(value) = HeaderValue::from_str(&pair.expires_in.to_string()) {
                        response.headers_mut().insert("x-expires-in", value);
                    }
                }
            }
            response
        }
        Err(err) => err.into_response(),
    }
}

async fn authenticate(state: &AppState, req: &mut Request) -> Result<AuthOutcome, AppError> {
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(|value| value.trim().to_string());

    if let Some(token) = bearer {
        if token.starts_with("sl_") {
            if let Some(tenant) =
                crate::handlers::api_keys::authenticate_api_key(state, &token).await?
            {
                return Ok(AuthOutcome {
                    tenant,
                    new_tokens: None,
                    cookie_auth: false,
                });
            }
            crate::security::detection::record_event(
                &state.pool,
                None,
                &crate::security::client_ip::client_ip(req.headers()),
                "invalid_api_key",
                req.uri().path(),
                serde_json::json!({}),
            )
            .await;
            return Err(AppError::unauthorized("API key inválida"));
        }
        let claims = decode_access_token(&state.config, &token);
        let refresh_header = req
            .headers()
            .get("x-refresh-token")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().to_string());

        match claims {
            Ok(claims) => {
                let tenant = tenant_from_claims(state, &claims).await?;
                let now = Utc::now().timestamp();
                let remaining = claims.exp as i64 - now;
                let mut rotated = None;
                if remaining < 900 {
                    if let Some(refresh) = refresh_header {
                        if let Ok((_, pair)) =
                            rotate_refresh_token(&state.pool, &state.config, &refresh).await
                        {
                            rotated = Some(pair);
                        }
                    }
                }
                Ok(AuthOutcome {
                    tenant,
                    new_tokens: rotated,
                    cookie_auth: false,
                })
            }
            Err(err) => {
                if let Some(refresh) = refresh_header {
                    let (user, pair) =
                        rotate_refresh_token(&state.pool, &state.config, &refresh).await?;
                    state
                        .metrics
                        .auth_events
                        .with_label_values(&["refresh", "ok"])
                        .inc();
                    let tenant = crate::db::load_tenant_by_user(&state.pool, &user.id).await?;
                    let _ = err;
                    Ok(AuthOutcome {
                        tenant,
                        new_tokens: Some(pair),
                        cookie_auth: false,
                    })
                } else {
                    state
                        .metrics
                        .auth_events
                        .with_label_values(&["access", "unauthorized"])
                        .inc();
                    Err(err)
                }
            }
        }
    } else if let Some(cookie_token) = get_cookie(req.headers(), ACCESS_COOKIE) {
        match decode_access_token(&state.config, &cookie_token) {
            Ok(claims) => {
                if !is_safe_method(req.method()) && !csrf_header_matches(req.headers()) {
                    deny_csrf(state, req.headers(), req.uri().path()).await;
                    return Err(AppError::forbidden("token CSRF inválido o ausente"));
                }
                let tenant = tenant_from_claims(state, &claims).await?;
                Ok(AuthOutcome {
                    tenant,
                    new_tokens: None,
                    cookie_auth: true,
                })
            }
            Err(err) => {
                if let Some(refresh) = get_cookie(req.headers(), REFRESH_COOKIE) {
                    if !is_safe_method(req.method()) && !csrf_header_matches(req.headers()) {
                        deny_csrf(state, req.headers(), req.uri().path()).await;
                        return Err(AppError::forbidden("token CSRF inválido o ausente"));
                    }
                    let (user, pair) =
                        rotate_refresh_token(&state.pool, &state.config, &refresh).await?;
                    state
                        .metrics
                        .auth_events
                        .with_label_values(&["refresh", "ok"])
                        .inc();
                    let tenant = crate::db::load_tenant_by_user(&state.pool, &user.id).await?;
                    Ok(AuthOutcome {
                        tenant,
                        new_tokens: Some(pair),
                        cookie_auth: true,
                    })
                } else {
                    state
                        .metrics
                        .auth_events
                        .with_label_values(&["access", "unauthorized"])
                        .inc();
                    Err(err)
                }
            }
        }
    } else if let Some(refresh) = get_cookie(req.headers(), REFRESH_COOKIE) {
        if !is_safe_method(req.method()) && !csrf_header_matches(req.headers()) {
            deny_csrf(state, req.headers(), req.uri().path()).await;
            return Err(AppError::forbidden("token CSRF inválido o ausente"));
        }
        let (user, pair) = rotate_refresh_token(&state.pool, &state.config, &refresh).await?;
        state
            .metrics
            .auth_events
            .with_label_values(&["refresh", "ok"])
            .inc();
        let tenant = crate::db::load_tenant_by_user(&state.pool, &user.id).await?;
        Ok(AuthOutcome {
            tenant,
            new_tokens: Some(pair),
            cookie_auth: true,
        })
    } else if state.config.legacy_tenant_headers {
        let company_id = header_value(req, "x-sentinel-company");
        let user_id = header_value(req, "x-sentinel-user");
        match (company_id, user_id) {
            (Some(company_id), Some(user_id)) => {
                let tenant =
                    crate::db::resolve_legacy_tenant(&state.pool, &company_id, &user_id).await?;
                Ok(AuthOutcome {
                    tenant,
                    new_tokens: None,
                    cookie_auth: false,
                })
            }
            (None, None) => Err(AppError::unauthorized("autenticación requerida")),
            _ => Err(AppError::unauthorized("cabeceras de identidad incompletas")),
        }
    } else {
        Err(AppError::unauthorized("autenticación requerida"))
    }
}

async fn deny_csrf(state: &AppState, headers: &HeaderMap, path: &str) {
    state
        .metrics
        .auth_events
        .with_label_values(&["csrf", "denied"])
        .inc();
    crate::security::detection::record_event(
        &state.pool,
        None,
        &crate::security::client_ip::client_ip(headers),
        "csrf_denied",
        path,
        serde_json::json!({}),
    )
    .await;
}

fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn header_value(req: &Request, name: &str) -> Option<String> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

async fn tenant_from_claims(state: &AppState, claims: &Claims) -> Result<TenantContext, AppError> {
    let tenant = crate::db::load_tenant_by_user(&state.pool, &claims.sub).await?;
    if tenant.company_id != claims.company_id {
        return Err(AppError::unauthorized("empresa del token no coincide"));
    }
    Ok(tenant)
}
