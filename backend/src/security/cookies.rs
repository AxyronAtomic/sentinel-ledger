use crate::{
    config::Config,
    error::{AppError, AppResult},
    models::TokenPair,
};
use axum::http::{header, HeaderMap, HeaderValue};
use uuid::Uuid;

pub const ACCESS_COOKIE: &str = "sentinel_access";
pub const REFRESH_COOKIE: &str = "sentinel_refresh";
pub const CSRF_COOKIE: &str = "sentinel_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";
const REFRESH_COOKIE_PATH: &str = "/api";

pub fn generate_csrf_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|part| {
            let (cookie_name, cookie_value) = part.trim().split_once('=')?;
            if cookie_name.trim() == name {
                Some(cookie_value.to_string())
            } else {
                None
            }
        })
        .filter(|value| !value.is_empty())
}

fn secure_attribute(config: &Config) -> &'static str {
    if config.production {
        "; Secure"
    } else {
        ""
    }
}

fn build_cookie(
    name: &str,
    value: &str,
    max_age: i64,
    path: &str,
    http_only: bool,
    same_site: &str,
    config: &Config,
) -> String {
    format!(
        "{name}={value}; Path={path}; Max-Age={max_age}; SameSite={same_site}{}{}",
        if http_only { "; HttpOnly" } else { "" },
        secure_attribute(config)
    )
}

pub fn session_cookies(config: &Config, pair: &TokenPair, csrf_token: &str) -> Vec<String> {
    vec![
        build_cookie(
            ACCESS_COOKIE,
            &pair.access_token,
            config.jwt_expires_secs,
            "/",
            true,
            "Lax",
            config,
        ),
        build_cookie(
            REFRESH_COOKIE,
            &pair.refresh_token,
            config.jwt_refresh_expires_secs,
            REFRESH_COOKIE_PATH,
            true,
            "Strict",
            config,
        ),
        build_cookie(
            CSRF_COOKIE,
            csrf_token,
            config.jwt_refresh_expires_secs,
            "/",
            false,
            "Lax",
            config,
        ),
    ]
}

pub fn clear_session_cookies(config: &Config) -> Vec<String> {
    vec![
        build_cookie(ACCESS_COOKIE, "", 0, "/", true, "Lax", config),
        build_cookie(
            REFRESH_COOKIE,
            "",
            0,
            REFRESH_COOKIE_PATH,
            true,
            "Strict",
            config,
        ),
        build_cookie(CSRF_COOKIE, "", 0, "/", false, "Lax", config),
    ]
}

pub fn append_cookies(headers: &mut HeaderMap, cookies: &[String]) {
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            headers.append(header::SET_COOKIE, value);
        }
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Comprueba la protección CSRF de doble submit: la cabecera debe coincidir con
/// la cookie `sentinel_csrf` en peticiones mutantes autenticadas por cookie.
pub fn csrf_header_matches(headers: &HeaderMap) -> bool {
    let Some(cookie) = get_cookie(headers, CSRF_COOKIE) else {
        return false;
    };
    let Some(header_value) = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let header_value = header_value.trim();
    if cookie.is_empty() || header_value.is_empty() {
        return false;
    }
    constant_time_eq(cookie.as_bytes(), header_value.as_bytes())
}

/// Si el navegador envía `Origin`, debe coincidir con `BASE_URL`. Mitiga
/// login/refresh CSRF y peticiones cross-site.
pub fn check_origin(headers: &HeaderMap, config: &Config) -> AppResult<()> {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    else {
        return Ok(());
    };
    let expected = config.base_url.trim_end_matches('/');
    if origin.trim_end_matches('/') == expected {
        Ok(())
    } else {
        Err(AppError::forbidden("origen no permitido"))
    }
}
