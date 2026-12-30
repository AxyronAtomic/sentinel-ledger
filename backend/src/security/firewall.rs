use crate::{
    error::{AppError, AppResult},
    security::{client_ip::client_ip, detection::record_event},
    AppState,
};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};

fn normalize_ip(ip: &str) -> String {
    let trimmed = ip.trim().trim_start_matches('[').trim_end_matches(']');
    // Strip an IPv6 zone identifier such as fe80::1%eth0 before parsing.
    trimmed
        .split('%')
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

pub fn is_loopback(ip: &str) -> bool {
    let normalized = normalize_ip(ip);
    if normalized.is_empty() || normalized == "unknown" || normalized == "localhost" {
        return true;
    }
    match normalized.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => normalized.starts_with("127."),
    }
}

pub fn is_private(ip: &str) -> bool {
    let normalized = normalize_ip(ip);
    match normalized.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_private() || v4.is_link_local() || is_cgnat(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_private() || v4.is_link_local() || is_cgnat(v4);
            }
            let first = v6.segments()[0];
            // fc00::/7 Unique Local Addresses, fe80::/10 link-local.
            (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
        Err(_) => {
            if normalized.starts_with("10.")
                || normalized.starts_with("192.168.")
                || normalized.starts_with("169.254.")
            {
                return true;
            }
            if let Some(rest) = normalized.strip_prefix("172.") {
                if let Some(second) = rest
                    .split('.')
                    .next()
                    .and_then(|part| part.parse::<u8>().ok())
                {
                    if (16..=31).contains(&second) {
                        return true;
                    }
                }
            }
            false
        }
    }
}

fn is_cgnat(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

pub fn is_loopback_or_private(ip: &str) -> bool {
    let normalized = normalize_ip(ip);
    if normalized.is_empty() || normalized == "unknown" || normalized == "localhost" {
        return true;
    }
    is_loopback(&normalized) || is_private(&normalized)
}

fn suspicious_pattern(uri: &str) -> Option<&'static str> {
    let lower = uri
        .to_lowercase()
        .replace("%20", " ")
        .replace("+", " ")
        .replace("%27", "'")
        .replace("%3d", "=")
        .replace("%2e", ".")
        .replace("%2f", "/");
    if lower.contains("union select") || lower.contains("' or 1=1") || lower.contains("or 1=1 --") {
        return Some("sql_injection");
    }
    if lower.contains("<script") || lower.contains("javascript:alert") || lower.contains("onerror=")
    {
        return Some("xss");
    }
    if lower.contains("../") || lower.contains("/etc/passwd") || lower.contains("%2e%2e%2f") {
        return Some("path_traversal");
    }
    if lower.contains("${jndi:") || lower.contains(";cat /etc") {
        return Some("command_injection");
    }
    None
}

pub async fn enforce_security(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let ip = client_ip(req.headers());
    let path = req.uri().path();
    let uri = match req.uri().query() {
        Some(query) if !is_search_path(path) => format!("{path}?{query}"),
        _ => path.to_string(),
    };
    if let Some(pattern) = suspicious_pattern(&uri) {
        record_event(
            &state.pool,
            None,
            &ip,
            "injection_attempt",
            &uri,
            serde_json::json!({"pattern": pattern}),
        )
        .await;
        return AppError::bad_request("solicitud bloqueada por patrón de ataque").into_response();
    }
    if let Err(err) = ensure_ip_allowed(&state, None, &ip).await {
        return err.into_response();
    }
    next.run(req).await
}

fn is_search_path(path: &str) -> bool {
    matches!(path, "/api/search" | "/api/incidents/search")
}

/// Comprueba si la IP está bloqueada para el tenant indicado (o para bloqueos
/// globales cuando `company_id` es `None`). Loopback nunca se añade a
/// `blocked_entities`; las IPs privadas solo se bloquean si el tenant activa
/// `auto_block_private_ips`, y aquí se respeta ese bloqueo opt-in.
pub async fn ensure_ip_allowed(
    state: &AppState,
    company_id: Option<&str>,
    ip: &str,
) -> AppResult<()> {
    if ip.trim().is_empty() || ip == "unknown" {
        return Ok(());
    }
    let blocked: Option<String> = sqlx::query_scalar(
        "SELECT id FROM blocked_entities
         WHERE kind = 'ip' AND value = $1 AND active = TRUE
           AND company_id IS NOT DISTINCT FROM $2
           AND (expires_at IS NULL OR expires_at > NOW())
         LIMIT 1",
    )
    .bind(ip)
    .bind(company_id)
    .fetch_optional(&state.pool)
    .await?;
    if blocked.is_none() {
        return Ok(());
    }
    state
        .metrics
        .auth_events
        .with_label_values(&["security", "blocked_ip"])
        .inc();
    Err(AppError::new(
        StatusCode::FORBIDDEN,
        "acceso bloqueado por política de seguridad",
    ))
}

pub async fn block_entity(
    pool: &sqlx::PgPool,
    company_id: Option<&str>,
    kind: &str,
    value: &str,
    reason: &str,
    incident_id: Option<&str>,
    minutes: i64,
) -> Result<String, sqlx::Error> {
    let id = format!("BLK-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO blocked_entities (id, company_id, kind, value, reason, incident_id, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW() + ($7 * INTERVAL '1 minute'))",
    )
    .bind(&id)
    .bind(company_id)
    .bind(kind)
    .bind(value)
    .bind(reason)
    .bind(incident_id)
    .bind(minutes)
    .execute(pool)
    .await?;
    Ok(id)
}
