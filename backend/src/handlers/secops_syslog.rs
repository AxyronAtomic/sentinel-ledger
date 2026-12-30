#![allow(clippy::type_complexity)]

use super::secops::{ingest_telemetry, short_id, TelemetryInput};
use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use tokio::io::AsyncReadExt;

#[derive(Debug, Clone)]
pub struct ParsedSyslog {
    pub facility: u32,
    pub syslog_severity: u32,
    pub severity: String,
    pub hostname: String,
    pub app: String,
    pub proc_id: String,
    pub msg_id: String,
    pub message: String,
}

fn syslog_severity(severity: u32) -> &'static str {
    match severity {
        0..=2 => "critica",
        3 => "alta",
        4 => "media",
        _ => "baja",
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn take_tokens(input: &str, count: usize) -> (Vec<String>, &str) {
    let mut tokens = Vec::new();
    let mut rest = input;
    while tokens.len() < count {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        tokens.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    (tokens, rest)
}

fn parse_tag(remainder: &str) -> (String, String, String) {
    let trimmed = remainder.trim_start();
    if let Some(colon) = trimmed.find(':') {
        let left = &trimmed[..colon];
        if !left.is_empty() && left.len() <= 128 && !left.contains(char::is_whitespace) {
            let (app, pid) = if let Some(bracket) = left.find('[') {
                (&left[..bracket], left[bracket + 1..].trim_end_matches(']'))
            } else {
                (left, "")
            };
            if !app.is_empty() {
                return (
                    app.to_string(),
                    pid.to_string(),
                    trimmed[colon + 1..].trim_start().to_string(),
                );
            }
        }
    }
    ("syslog".to_string(), String::new(), trimmed.to_string())
}

/// Parsea una línea syslog RFC5424 o RFC3164 (con PRI opcional). No depende de
/// crate externo; los campos no estándar se conservan en `raw`.
pub fn parse_syslog_line(line: &str) -> Option<ParsedSyslog> {
    let line = line.trim_matches(|ch| ch == '\r' || ch == '\n' || ch == ' ' || ch == '\0');
    if line.is_empty() {
        return None;
    }
    let (priority, rest) = if let Some(stripped) = line.strip_prefix('<') {
        let end = stripped.find('>')?;
        let priority: u32 = stripped[..end].parse().ok()?;
        (priority.min(191), &stripped[end + 1..])
    } else {
        (13, line)
    };
    let facility = priority / 8;
    let syslog_sev = priority % 8;
    let severity = syslog_severity(syslog_sev).to_string();
    let rest = rest.trim_start();

    if rest.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
        // RFC5424: VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
        let (tokens, mut remainder) = take_tokens(rest, 6);
        if tokens.len() < 6 {
            return None;
        }
        remainder = remainder.trim_start();
        if let Some(rest_after) = remainder.strip_prefix('-') {
            remainder = rest_after.trim_start();
        } else if remainder.starts_with('[') {
            while remainder.starts_with('[') {
                if let Some(end) = remainder.find(']') {
                    remainder = remainder[end + 1..].trim_start();
                } else {
                    break;
                }
            }
        }
        let message = remainder.trim_start_matches('\u{feff}').trim_start();
        return Some(ParsedSyslog {
            facility,
            syslog_severity: syslog_sev,
            severity,
            hostname: truncate_chars(&tokens[2], 255),
            app: truncate_chars(&tokens[3], 120),
            proc_id: truncate_chars(&tokens[4], 80),
            msg_id: truncate_chars(&tokens[5], 80),
            message: truncate_chars(message, 8000),
        });
    }

    // RFC3164: TIMESTAMP HOSTNAME TAG: MSG (timestamp de 3 tokens: Mmm dd hh:mm:ss)
    let (tokens, remainder) = take_tokens(rest, 4);
    let hostname = tokens.get(3).cloned().unwrap_or_default();
    let (app, proc_id, message) = parse_tag(remainder);
    Some(ParsedSyslog {
        facility,
        syslog_severity: syslog_sev,
        severity,
        hostname: truncate_chars(&hostname, 255),
        app: truncate_chars(&app, 120),
        proc_id: truncate_chars(&proc_id, 80),
        msg_id: String::new(),
        message: truncate_chars(&message, 8000),
    })
}

fn syslog_to_telemetry(
    exporter_ip: IpAddr,
    parsed: &ParsedSyslog,
    raw_line: &str,
) -> TelemetryInput {
    TelemetryInput {
        asset_id: None,
        event_type: "syslog".to_string(),
        process_name: parsed.app.clone(),
        command_line: String::new(),
        source_ip: exporter_ip.to_string(),
        dest_ip: String::new(),
        file_hash: String::new(),
        file_path: String::new(),
        user_name: String::new(),
        severity: parsed.severity.clone(),
        raw: json!({
            "collector": "syslog",
            "facility": parsed.facility,
            "syslog_severity": parsed.syslog_severity,
            "hostname": parsed.hostname,
            "app": parsed.app,
            "proc_id": parsed.proc_id,
            "msg_id": parsed.msg_id,
            "message": parsed.message,
            "raw": truncate_chars(raw_line, 8000)
        }),
    }
}

async fn resolve_company(state: &AppState, exporter_ip: IpAddr) -> AppResult<Option<String>> {
    let bound: Vec<String> = sqlx::query_scalar(
        "SELECT company_id FROM collector_bindings
         WHERE kind = 'syslog' AND exporter_ip = $1 AND enabled = TRUE LIMIT 2",
    )
    .bind(exporter_ip.to_string())
    .fetch_all(&state.pool)
    .await?;
    if bound.len() > 1 {
        tracing::error!(
            exporter = %exporter_ip,
            "IP exportadora syslog vinculada a varias empresas; mensaje descartado para evitar fuga entre tenants"
        );
        return Ok(None);
    }
    let Some(company_id) = bound
        .into_iter()
        .next()
        .or_else(|| state.config.syslog_default_company.clone())
    else {
        tracing::warn!(exporter = %exporter_ip, "syslog sin binding de empresa; mensaje descartado");
        return Ok(None);
    };
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
        .bind(&company_id)
        .fetch_one(&state.pool)
        .await?;
    if !exists {
        tracing::warn!(company_id = %company_id, "empresa de syslog inexistente; mensaje descartado");
        return Ok(None);
    }
    Ok(Some(company_id))
}

pub async fn process_syslog_text(
    state: &AppState,
    exporter_ip: IpAddr,
    text: &str,
) -> AppResult<usize> {
    let Some(company_id) = resolve_company(state, exporter_ip).await? else {
        return Ok(0);
    };
    let mut processed = 0usize;
    for line in text.lines().take(200) {
        let Some(parsed) = parse_syslog_line(line) else {
            continue;
        };
        let input = syslog_to_telemetry(exporter_ip, &parsed, line);
        ingest_telemetry(state, &company_id, None, input).await?;
        processed += 1;
    }
    Ok(processed)
}

pub async fn process_syslog_datagram(
    state: &AppState,
    exporter_ip: IpAddr,
    bytes: &[u8],
) -> AppResult<usize> {
    if bytes.is_empty() || bytes.len() > 65_535 {
        return Ok(0);
    }
    let text = String::from_utf8_lossy(bytes);
    process_syslog_text(state, exporter_ip, &text).await
}

pub fn spawn_syslog_udp_listener(state: AppState, listen: String) {
    tokio::spawn(async move {
        let socket = match tokio::net::UdpSocket::bind(&listen).await {
            Ok(socket) => socket,
            Err(err) => {
                tracing::error!(error = %err, %listen, "no se pudo abrir el colector syslog UDP");
                return;
            }
        };
        tracing::info!(%listen, "colector syslog UDP escuchando");
        let mut buffer = vec![0u8; 65_535];
        loop {
            match socket.recv_from(&mut buffer).await {
                Ok((len, peer)) => {
                    if let Err(err) =
                        process_syslog_datagram(&state, peer.ip(), &buffer[..len]).await
                    {
                        tracing::warn!(error = %err, "syslog UDP descartado");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "error recibiendo syslog UDP");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });
}

pub fn spawn_syslog_tcp_listener(state: AppState, listen: String) {
    tokio::spawn(async move {
        let listener = match tokio::net::TcpListener::bind(&listen).await {
            Ok(listener) => listener,
            Err(err) => {
                tracing::error!(error = %err, %listen, "no se pudo abrir el colector syslog TCP");
                return;
            }
        };
        tracing::info!(%listen, "colector syslog TCP escuchando");
        loop {
            match listener.accept().await {
                Ok((socket, peer)) => {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let mut socket = socket;
                        let mut buffer = vec![0u8; 16_384];
                        let mut pending = String::new();
                        loop {
                            match socket.read(&mut buffer).await {
                                Ok(0) => {
                                    if !pending.trim().is_empty() {
                                        if let Err(err) =
                                            process_syslog_text(&state, peer.ip(), &pending).await
                                        {
                                            tracing::warn!(error = %err.message, peer = %peer.ip(), "no se pudo procesar syslog TCP pendiente");
                                        }
                                    }
                                    break;
                                }
                                Ok(read) => {
                                    pending.push_str(&String::from_utf8_lossy(&buffer[..read]));
                                    let mut lines = Vec::new();
                                    while let Some(index) = pending.find('\n') {
                                        lines.push(pending[..index].to_string());
                                        pending.drain(..=index);
                                        if lines.len() >= 200 {
                                            break;
                                        }
                                    }
                                    if pending.len() > 65_536 {
                                        pending.clear();
                                    }
                                    if !lines.is_empty() {
                                        if let Err(err) = process_syslog_text(
                                            &state,
                                            peer.ip(),
                                            &lines.join("\n"),
                                        )
                                        .await
                                        {
                                            tracing::warn!(error = %err, "syslog TCP descartado");
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }
                Err(err) => {
                    tracing::warn!(error = %err, "error aceptando syslog TCP");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });
}

#[derive(Debug, Deserialize)]
pub struct SyslogBindingInput {
    pub name: String,
    pub exporter_ip: String,
}

pub async fn list_syslog_bindings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(String, String, String, bool, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, name, exporter_ip, enabled, created_at
         FROM collector_bindings WHERE company_id = $1 AND kind = 'syslog'
         ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, exporter_ip, enabled, created_at)| {
                json!({"id": id, "name": name, "exporter_ip": exporter_ip,
                       "enabled": enabled, "created_at": created_at})
            })
            .collect(),
    ))
}

pub async fn create_syslog_binding(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<SyslogBindingInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let name = payload.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(AppError::bad_request("name obligatorio (máx. 120)"));
    }
    let exporter: IpAddr = payload
        .exporter_ip
        .trim()
        .parse()
        .map_err(|_| AppError::bad_request("exporter_ip inválida"))?;
    let exporter_ip = exporter.to_string();
    let id = short_id("BDG");
    let created = sqlx::query(
        "INSERT INTO collector_bindings (id, company_id, kind, name, exporter_ip)
         VALUES ($1, $2, 'syslog', $3, $4)",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(&exporter_ip)
    .execute(&state.pool)
    .await;
    if let Err(err) = created {
        if err.to_string().contains("duplicate key") {
            return Err(AppError::conflict(
                "ya existe un binding syslog para esa IP exportadora",
            ));
        }
        return Err(err.into());
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": name, "exporter_ip": exporter_ip, "enabled": true})),
    ))
}

pub async fn delete_syslog_binding(
    Path(binding_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query(
        "DELETE FROM collector_bindings WHERE id = $1 AND company_id = $2 AND kind = 'syslog'",
    )
    .bind(&binding_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("binding syslog no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc3164_and_rfc5424_lines() {
        let old = parse_syslog_line(
            "<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed for lonvick on /dev/pts/8",
        )
        .unwrap();
        assert_eq!(old.facility, 4);
        assert_eq!(old.syslog_severity, 2);
        assert_eq!(old.severity, "critica");
        assert_eq!(old.hostname, "mymachine");
        assert_eq!(old.app, "su");
        assert_eq!(old.proc_id, "123");
        assert!(old.message.contains("failed for lonvick"));

        let new = parse_syslog_line(
            "<165>1 2026-12-28T10:00:00Z firewall app 8710 ID47 [exampleSDID@32473 iut=\"3\"] BOMAn application event log entry",
        )
        .unwrap();
        assert_eq!(new.facility, 20);
        assert_eq!(new.syslog_severity, 5);
        assert_eq!(new.severity, "baja");
        assert_eq!(new.hostname, "firewall");
        assert_eq!(new.app, "app");
        assert_eq!(new.msg_id, "ID47");
        assert_eq!(new.message, "BOMAn application event log entry");
    }

    #[test]
    fn rejects_empty_or_invalid_lines() {
        assert!(parse_syslog_line("").is_none());
        assert!(parse_syslog_line("   ").is_none());
        assert!(parse_syslog_line("<not-a-pri>hello").is_none());
    }
}
