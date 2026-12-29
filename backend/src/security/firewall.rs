use crate::{error::AppError, security::detection::record_event, AppState};
use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

pub fn client_ip(headers: &HeaderMap) -> String {
    if let Some(forwarded) = headers.get("x-forwarded-for") {
        if let Ok(value) = forwarded.to_str() {
            if let Some(first) = value
                .split(',')
                .next()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                return first.to_string();
            }
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip") {
        if let Ok(value) = real_ip.to_str() {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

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
    let uri = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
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
    // Check all address classes: loopback is never added to blocked_entities,
    // while private/ULA blocks are only created when a tenant explicitly opts
    // in via auto_block_private_ips. This makes that opt-in actually enforce.
    let blocked: Option<String> = sqlx::query_scalar(
        "SELECT id FROM blocked_entities
         WHERE kind = 'ip' AND value = $1 AND active = TRUE
           AND (expires_at IS NULL OR expires_at > NOW())
         LIMIT 1",
    )
    .bind(&ip)
    .fetch_optional(&state.pool)
    .await
    .unwrap_or(None);
    if blocked.is_some() {
        state
            .metrics
            .auth_events
            .with_label_values(&["security", "blocked_ip"])
            .inc();
        return (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({
                "error": "acceso bloqueado por política de seguridad",
                "status": 403
            })),
        )
            .into_response();
    }
    next.run(req).await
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
