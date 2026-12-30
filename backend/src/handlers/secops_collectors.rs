#![allow(clippy::type_complexity)]

use super::secops::{ingest_telemetry, short_id, TelemetryInput};
use super::secops_advanced::{
    insert_metric_sample, record_discovered_asset, DiscoveryInput, MetricInput,
};
use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    security::secrets::{decrypt_secret, encrypt_secret},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use md5::Md5;
use serde::Deserialize;
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::Digest;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

// ---------------------------------------------------------------------------
// Escaneo controlado de descubrimiento de activos
// ---------------------------------------------------------------------------

fn is_allowed_scan_target(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
}

/// Solo se permiten rangos IPv4 privados/loopback/link-local/CGNAT y como
/// máximo 256 hosts (/24). Nunca se escanean direcciones públicas.
fn parse_ipv4_cidr(cidr: &str) -> AppResult<Vec<Ipv4Addr>> {
    let cidr = cidr.trim();
    let (addr_part, prefix_part) = cidr.split_once('/').ok_or_else(|| {
        AppError::bad_request("CIDR inválido; usa formato IP/prefijo, por ejemplo 192.168.1.0/24")
    })?;
    let addr: Ipv4Addr = addr_part
        .parse()
        .map_err(|_| AppError::bad_request("dirección IPv4 del CIDR inválida"))?;
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| AppError::bad_request("prefijo CIDR inválido"))?;
    if !(24..=32).contains(&prefix) {
        return Err(AppError::bad_request(
            "el escaneo acepta como máximo 256 hosts (prefijo /24 a /32)",
        ));
    }
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(addr) & mask;
    let count: u32 = 1u32 << (32 - prefix);
    let mut hosts = Vec::with_capacity(count as usize);
    for offset in 0..count {
        let ip = Ipv4Addr::from(network + offset);
        if !is_allowed_scan_target(ip) {
            return Err(AppError::bad_request(
                "solo se permiten rangos privados, loopback, link-local o CGNAT",
            ));
        }
        hosts.push(ip);
    }
    Ok(hosts)
}

fn normalize_scan_ports(ports: Option<Vec<u16>>) -> AppResult<Vec<u16>> {
    let raw = ports.unwrap_or_else(|| vec![22, 80, 443, 445, 3389, 161]);
    if raw.is_empty() {
        return Err(AppError::bad_request("ports no puede estar vacío"));
    }
    let mut ports: Vec<u16> = raw.into_iter().filter(|port| *port > 0).collect();
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err(AppError::bad_request("ports inválido"));
    }
    if ports.len() > 16 {
        return Err(AppError::bad_request("máximo 16 puertos por escaneo"));
    }
    Ok(ports)
}

#[derive(Debug, Deserialize)]
pub struct DiscoveryScanInput {
    pub cidr: String,
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
}

pub async fn create_discovery_scan(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<DiscoveryScanInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let cidr = payload.cidr.trim().to_string();
    parse_ipv4_cidr(&cidr)?;
    let ports = normalize_scan_ports(payload.ports)?;
    let ports_i32: Vec<i32> = ports.iter().map(|port| i32::from(*port)).collect();
    let id = short_id("SCN");
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO discovery_scans (id, company_id, cidr, ports, created_by)
         VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&cidr)
    .bind(&ports_i32)
    .bind(&tenant.user_id)
    .fetch_one(&state.pool)
    .await?;
    crate::handlers::jobs::enqueue(&state.pool, "discovery.scan", json!({"scan_id": id})).await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "discovery.scan_queued",
        "discovery_scan",
        &id,
        json!({"cidr": cidr, "ports": ports_i32}),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "id": id, "cidr": cidr, "ports": ports_i32, "status": "queued",
            "hosts_scanned": 0, "hosts_found": 0, "open_services": [],
            "created_at": created_at
        })),
    ))
}

pub async fn list_discovery_scans(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        Vec<i32>,
        String,
        i32,
        i32,
        Value,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, cidr, ports, status, hosts_scanned, hosts_found, open_services,
                error, started_at, completed_at, created_at
         FROM discovery_scans WHERE company_id = $1 ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    cidr,
                    ports,
                    status,
                    hosts_scanned,
                    hosts_found,
                    open_services,
                    error,
                    started_at,
                    completed_at,
                    created_at,
                )| {
                    json!({
                        "id": id, "cidr": cidr, "ports": ports, "status": status,
                        "hosts_scanned": hosts_scanned, "hosts_found": hosts_found,
                        "open_services": open_services, "error": error,
                        "started_at": started_at, "completed_at": completed_at,
                        "created_at": created_at
                    })
                },
            )
            .collect(),
    ))
}

pub async fn get_discovery_scan(
    Path(scan_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let row: Option<(
        String,
        String,
        Vec<i32>,
        String,
        i32,
        i32,
        Value,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, cidr, ports, status, hosts_scanned, hosts_found, open_services,
                error, started_at, completed_at, created_at
         FROM discovery_scans WHERE id = $1 AND company_id = $2",
    )
    .bind(&scan_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((
        id,
        cidr,
        ports,
        status,
        hosts_scanned,
        hosts_found,
        open_services,
        error,
        started_at,
        completed_at,
        created_at,
    )) = row
    else {
        return Err(AppError::not_found("escaneo no encontrado"));
    };
    Ok(Json(json!({
        "id": id, "cidr": cidr, "ports": ports, "status": status,
        "hosts_scanned": hosts_scanned, "hosts_found": hosts_found,
        "open_services": open_services, "error": error,
        "started_at": started_at, "completed_at": completed_at,
        "created_at": created_at
    })))
}

fn service_name_for_port(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        143 => "imap",
        161 => "snmp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        1433 => "mssql",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8000 | 8080 | 8081 | 8888 => "http-alt",
        8443 => "https-alt",
        27017 => "mongodb",
        _ => "tcp",
    }
}

fn is_http_probe_port(port: u16) -> bool {
    matches!(port, 80 | 8000 | 8080 | 8081 | 8888)
}

fn is_tls_port(port: u16) -> bool {
    matches!(port, 443 | 8443 | 9443)
}

fn sanitize_banner(bytes: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(bytes)
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect()
}

fn parse_http_server(banner: &str) -> Option<String> {
    for line in banner.split(['\n', '|']) {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("server:") {
            let offset = trimmed.len() - rest.len();
            let value = trimmed[offset..].trim();
            if !value.is_empty() {
                return Some(value.chars().take(100).collect());
            }
        }
    }
    None
}

fn fingerprint_os_hint(service: &str, banner: &str, product: &str) -> Option<String> {
    let haystack = format!(
        "{} {} {}",
        service.to_ascii_lowercase(),
        banner.to_ascii_lowercase(),
        product.to_ascii_lowercase()
    );
    if haystack.contains("microsoft-iis") {
        return Some("Windows (IIS)".to_string());
    }
    if haystack.contains("ubuntu") {
        return Some("Ubuntu Linux".to_string());
    }
    if haystack.contains("debian") {
        return Some("Debian Linux".to_string());
    }
    if haystack.contains("freebsd") {
        return Some("FreeBSD".to_string());
    }
    if haystack.contains("openbsd") {
        return Some("OpenBSD".to_string());
    }
    if haystack.contains("windows") || haystack.contains("win32") || haystack.contains("win64") {
        return Some("Windows".to_string());
    }
    None
}

async fn probe_service(ip: Ipv4Addr, port: u16, mut stream: tokio::net::TcpStream) -> Value {
    let service = service_name_for_port(port);
    let mut banner = String::new();
    let mut product = String::new();
    if is_http_probe_port(port) {
        let request = format!("HEAD / HTTP/1.0\r\nHost: {ip}\r\nConnection: close\r\n\r\n");
        match tokio::time::timeout(
            Duration::from_millis(250),
            tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes()),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(%ip, port, error = %err, "no se pudo enviar sonda HTTP");
            }
            Err(_) => {
                tracing::warn!(%ip, port, "timeout al enviar sonda HTTP");
            }
        }
    }
    if !is_tls_port(port) {
        let mut buffer = vec![0u8; 1024];
        if let Ok(Ok(len)) = tokio::time::timeout(
            Duration::from_millis(300),
            tokio::io::AsyncReadExt::read(&mut stream, &mut buffer),
        )
        .await
        {
            if len > 0 {
                let raw = String::from_utf8_lossy(&buffer[..len]).into_owned();
                banner = sanitize_banner(&buffer[..len]);
                if is_http_probe_port(port) {
                    if let Some(server) = parse_http_server(&raw) {
                        product = server;
                    } else if let Some(first_line) = raw.lines().next() {
                        product = first_line.trim().chars().take(100).collect();
                    }
                } else if let Some(ssh_banner) = raw.lines().find(|line| line.starts_with("SSH-")) {
                    product = ssh_banner
                        .trim_start_matches("SSH-2.0-")
                        .trim_start_matches("SSH-1.99-")
                        .trim_start_matches("SSH-1.5-")
                        .chars()
                        .take(100)
                        .collect();
                } else if let Some(first_line) = raw.lines().next() {
                    product = first_line.trim().chars().take(100).collect();
                }
            }
        }
    }
    let os_hint = fingerprint_os_hint(service, &banner, &product);
    json!({
        "port": port,
        "service": service,
        "product": product,
        "banner": banner,
        "os_hint": os_hint
    })
}

async fn perform_discovery_scan(cidr: &str, ports: &[u16]) -> AppResult<(usize, Vec<Value>)> {
    let hosts = parse_ipv4_cidr(cidr)?;
    let hosts_scanned = hosts.len();
    let ports = ports.to_vec();
    let semaphore = std::sync::Arc::new(Semaphore::new(64));
    let mut set = JoinSet::new();
    for ip in &hosts {
        for port in &ports {
            let permit = semaphore.clone();
            let ip = *ip;
            let port = *port;
            set.spawn(async move {
                let _guard = permit.acquire_owned().await.ok()?;
                let addr = std::net::SocketAddr::new(IpAddr::V4(ip), port);
                match tokio::time::timeout(
                    Duration::from_millis(350),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                {
                    Ok(Ok(stream)) => Some((ip, port, probe_service(ip, port, stream).await)),
                    _ => None,
                }
            });
        }
    }
    let mut found: BTreeMap<Ipv4Addr, Vec<(u16, Value)>> = BTreeMap::new();
    while let Some(result) = set.join_next().await {
        if let Ok(Some((ip, port, service))) = result {
            found.entry(ip).or_default().push((port, service));
        }
    }
    let services: Vec<Value> = found
        .into_iter()
        .map(|(ip, mut entries)| {
            entries.sort_by_key(|(port, _)| *port);
            entries.dedup_by_key(|(port, _)| *port);
            let ports: Vec<u16> = entries.iter().map(|(port, _)| *port).collect();
            let service_list: Vec<Value> = entries.into_iter().map(|(_, value)| value).collect();
            let mut os_hints: Vec<String> = service_list
                .iter()
                .filter_map(|service| service["os_hint"].as_str().map(str::to_string))
                .collect();
            os_hints.sort();
            os_hints.dedup();
            let mut host = json!({
                "ip": ip.to_string(),
                "ports": ports,
                "services": service_list
            });
            if !os_hints.is_empty() {
                host["os_hint"] = json!(os_hints.join(", "));
            }
            host
        })
        .collect();
    Ok((hosts_scanned, services))
}

pub async fn run_discovery_scan_job(state: &AppState, payload: &Value) -> AppResult<Value> {
    let Some(scan_id) = payload.get("scan_id").and_then(Value::as_str) else {
        return Err(AppError::bad_request("payload de escaneo sin scan_id"));
    };
    let row: Option<(String, String, Vec<i32>, String)> =
        sqlx::query_as("SELECT company_id, cidr, ports, status FROM discovery_scans WHERE id = $1")
            .bind(scan_id)
            .fetch_optional(&state.pool)
            .await?;
    let Some((company_id, cidr, ports, status)) = row else {
        return Ok(json!({"skipped": "escaneo no encontrado"}));
    };
    if status != "queued" {
        return Ok(json!({"skipped": "el escaneo no está en cola"}));
    }
    let claimed = sqlx::query(
        "UPDATE discovery_scans SET status = 'running', started_at = NOW()
         WHERE id = $1 AND status = 'queued'",
    )
    .bind(scan_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if claimed == 0 {
        return Ok(json!({"skipped": "el escaneo ya fue tomado"}));
    }
    let ports_u16: Vec<u16> = ports
        .into_iter()
        .filter_map(|port| u16::try_from(port).ok())
        .collect();
    match perform_discovery_scan(&cidr, &ports_u16).await {
        Ok((hosts_scanned, services)) => {
            let hosts_found = services.len() as i32;
            for service in &services {
                let Some(ip) = service["ip"].as_str() else {
                    continue;
                };
                let open_ports = service["ports"].clone();
                if let Err(err) = record_discovered_asset(
                    &state.pool,
                    &company_id,
                    DiscoveryInput {
                        ip: ip.to_string(),
                        hostname: String::new(),
                        source: "scan".to_string(),
                    },
                )
                .await
                {
                    tracing::warn!(error = %err, ip, "no se pudo registrar activo del escaneo");
                }
                let port_count = open_ports.as_array().map(Vec::len).unwrap_or(0) as f64;
                let service_fingerprints = service
                    .get("services")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                if let Err(err) = insert_metric_sample(
                    &state.pool,
                    &company_id,
                    None,
                    "scan",
                    MetricInput {
                        asset_id: None,
                        source: "scan".to_string(),
                        metric_name: "open_ports".to_string(),
                        value: port_count,
                        labels: json!({
                            "ip": ip,
                            "ports": open_ports,
                            "services": service_fingerprints,
                            "os_hint": service.get("os_hint").cloned().unwrap_or(Value::Null)
                        }),
                    },
                )
                .await
                {
                    tracing::warn!(error = %err.message, company_id, ip, "no se pudo guardar métrica de escaneo");
                }
            }
            sqlx::query(
                "UPDATE discovery_scans
                 SET status = 'completed', hosts_scanned = $2, hosts_found = $3,
                     open_services = $4, completed_at = NOW()
                 WHERE id = $1",
            )
            .bind(scan_id)
            .bind(hosts_scanned as i32)
            .bind(hosts_found)
            .bind(json!(services))
            .execute(&state.pool)
            .await?;
            crate::audit::record(
                &state.pool,
                &company_id,
                None,
                "discovery.scan_completed",
                "discovery_scan",
                scan_id,
                json!({"cidr": cidr, "hosts_scanned": hosts_scanned, "hosts_found": hosts_found}),
            )
            .await;
            Ok(json!({
                "scan_id": scan_id, "hosts_scanned": hosts_scanned,
                "hosts_found": hosts_found, "open_services": services
            }))
        }
        Err(err) => {
            let message = err.to_string();
            sqlx::query(
                "UPDATE discovery_scans
                 SET status = 'failed', error = $2, completed_at = NOW()
                 WHERE id = $1",
            )
            .bind(scan_id)
            .bind(&message)
            .execute(&state.pool)
            .await?;
            Ok(json!({"scan_id": scan_id, "failed": message}))
        }
    }
}

// ---------------------------------------------------------------------------
// Poller SNMP v2c (GET mínimo sobre UDP con BER propio)
// ---------------------------------------------------------------------------

fn ber_length(len: usize) -> Vec<u8> {
    if len < 128 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut value = len;
    while value > 0 {
        bytes.insert(0, (value & 0xff) as u8);
        value >>= 8;
    }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
}

fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    out.extend(ber_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn ber_integer(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0usize;
    while start < bytes.len() - 1 {
        let current = bytes[start];
        let next = bytes[start + 1];
        if (current == 0x00 && next & 0x80 == 0) || (current == 0xff && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    ber_tlv(0x02, &bytes[start..])
}

fn ber_oid(oid: &[u64]) -> Vec<u8> {
    let mut content = Vec::new();
    if oid.len() >= 2 {
        content.push((oid[0] * 40 + oid[1]) as u8);
    }
    for &component in oid.iter().skip(2) {
        let mut chunks = vec![(component & 0x7f) as u8];
        let mut value = component >> 7;
        while value > 0 {
            chunks.push(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
        chunks.reverse();
        content.extend(chunks);
    }
    ber_tlv(0x06, &content)
}

fn build_snmp_pdu(
    pdu_tag: u8,
    request_id: i64,
    field1: i64,
    field2: i64,
    oids: &[&[u64]],
) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut entry = ber_oid(oid);
        entry.extend(ber_tlv(0x05, &[]));
        varbinds.extend(ber_tlv(0x30, &entry));
    }
    let var_list = ber_tlv(0x30, &varbinds);
    let mut pdu_content = ber_integer(request_id);
    pdu_content.extend(ber_integer(field1));
    pdu_content.extend(ber_integer(field2));
    pdu_content.extend(var_list);
    ber_tlv(pdu_tag, &pdu_content)
}

fn encode_snmp_request(
    community: &str,
    request_id: i64,
    pdu_tag: u8,
    field1: i64,
    field2: i64,
    oids: &[&[u64]],
) -> Vec<u8> {
    let pdu = build_snmp_pdu(pdu_tag, request_id, field1, field2, oids);
    let mut message = ber_integer(1);
    message.extend(ber_tlv(0x04, community.as_bytes()));
    message.extend(pdu);
    ber_tlv(0x30, &message)
}

#[cfg(test)]
#[allow(dead_code)]
fn encode_snmp_get(community: &str, request_id: i64, oids: &[&[u64]]) -> Vec<u8> {
    encode_snmp_request(community, request_id, 0xA0, 0, 0, oids)
}

struct BerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_tlv(&mut self) -> AppResult<(u8, &'a [u8])> {
        if self.pos >= self.data.len() {
            return Err(AppError::bad_request("respuesta SNMP truncada"));
        }
        let tag = self.data[self.pos];
        self.pos += 1;
        if self.pos >= self.data.len() {
            return Err(AppError::bad_request("respuesta SNMP truncada"));
        }
        let first = self.data[self.pos];
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || self.pos + count > self.data.len() {
                return Err(AppError::bad_request("longitud BER inválida"));
            }
            let mut value = 0usize;
            for _ in 0..count {
                value = (value << 8) | usize::from(self.data[self.pos]);
                self.pos += 1;
            }
            value
        };
        if self.pos + len > self.data.len() {
            return Err(AppError::bad_request("respuesta SNMP truncada"));
        }
        let content = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, content))
    }

    fn read_expected(&mut self, tag: u8) -> AppResult<&'a [u8]> {
        let (actual, content) = self.read_tlv()?;
        if actual != tag {
            return Err(AppError::bad_request(
                "respuesta SNMP con estructura inválida",
            ));
        }
        Ok(content)
    }
}

fn decode_ber_int(content: &[u8]) -> AppResult<i64> {
    if content.is_empty() || content.len() > 8 {
        return Err(AppError::bad_request("entero BER inválido"));
    }
    let mut value: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for &byte in content {
        value = (value << 8) | i64::from(byte);
    }
    Ok(value)
}

fn decode_oid(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let first = content[0];
    let mut parts = vec![u64::from(first / 40), u64::from(first % 40)];
    let mut value: u64 = 0;
    for &byte in content.iter().skip(1) {
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            parts.push(value);
            value = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

#[derive(Debug, Clone)]
struct SnmpValue {
    tag: u8,
    content: Vec<u8>,
}

impl SnmpValue {
    fn as_text(&self) -> Option<String> {
        if self.tag == 0x04 {
            Some(String::from_utf8_lossy(&self.content).into_owned())
        } else {
            None
        }
    }

    fn as_u64(&self) -> Option<u64> {
        if matches!(self.tag, 0x02 | 0x41 | 0x42 | 0x43 | 0x46) && !self.content.is_empty() {
            let mut value: u64 = 0;
            for &byte in &self.content {
                value = (value << 8) | u64::from(byte);
            }
            Some(value)
        } else {
            None
        }
    }
}

fn parse_snmp_response(bytes: &[u8]) -> AppResult<Vec<(String, SnmpValue)>> {
    let mut outer = BerReader::new(bytes);
    let message = outer.read_expected(0x30)?;
    let mut reader = BerReader::new(message);
    let version = decode_ber_int(reader.read_expected(0x02)?)?;
    if version != 1 {
        return Err(AppError::bad_request(
            "versión SNMP no soportada; el colector usa SNMP v2c",
        ));
    }
    reader.read_expected(0x04)?;
    let (pdu_tag, pdu) = reader.read_tlv()?;
    if pdu_tag != 0xA2 {
        return Err(AppError::bad_request(
            "respuesta SNMP inesperada (no es GetResponse)",
        ));
    }
    let mut pdu_reader = BerReader::new(pdu);
    pdu_reader.read_expected(0x02)?;
    let error_status = decode_ber_int(pdu_reader.read_expected(0x02)?)?;
    pdu_reader.read_expected(0x02)?;
    if error_status != 0 {
        return Err(AppError::bad_request(format!(
            "SNMP devolvió error-status {error_status}"
        )));
    }
    let var_list = pdu_reader.read_expected(0x30)?;
    let mut vars = BerReader::new(var_list);
    let mut values = Vec::new();
    while vars.pos < vars.data.len() {
        let varbind = vars.read_expected(0x30)?;
        let mut entry = BerReader::new(varbind);
        let oid = decode_oid(entry.read_expected(0x06)?);
        let (tag, content) = entry.read_tlv()?;
        values.push((
            oid,
            SnmpValue {
                tag,
                content: content.to_vec(),
            },
        ));
    }
    Ok(values)
}

const OID_SYS_DESCR: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const OID_SYS_UPTIME: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const OID_SYS_NAME: &[u64] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const OID_IF_DESCR: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
const OID_IF_TYPE: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 3];
const OID_IF_SPEED: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 5];
const OID_IF_PHYS_ADDRESS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 6];
const OID_IF_OPER_STATUS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
const OID_IF_IN_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 10];
const OID_IF_IN_ERRORS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 14];
const OID_IF_OUT_DISCARDS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 19];
const OID_IF_OUT_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 16];
const OID_IF_HC_IN_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6];
const OID_IF_HC_OUT_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10];

struct SnmpInfo {
    sys_descr: String,
    sys_name: String,
    uptime_ticks: u64,
}

#[derive(Debug, Clone, Default)]
struct SnmpInterface {
    index: u32,
    name: String,
    if_type: Option<u64>,
    speed_bps: Option<u64>,
    phys_address: String,
    oper_status: Option<u64>,
    in_octets: Option<u64>,
    out_octets: Option<u64>,
    in_errors: Option<u64>,
    out_discards: Option<u64>,
}

async fn open_snmp_socket(host: &str, port: u16) -> AppResult<tokio::net::UdpSocket> {
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| AppError::bad_request("no se pudo resolver el host SNMP"))?
        .collect();
    let addr = *addrs
        .first()
        .ok_or_else(|| AppError::bad_request("el host SNMP no resolvió direcciones"))?;
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|err| AppError::internal(format!("no se pudo abrir socket SNMP: {err}")))?;
    socket
        .connect(addr)
        .await
        .map_err(|err| AppError::internal(format!("no se pudo conectar socket SNMP: {err}")))?;
    Ok(socket)
}

async fn snmp_exchange_raw(
    socket: &tokio::net::UdpSocket,
    packet: &[u8],
    timeout: Duration,
) -> AppResult<Vec<u8>> {
    socket
        .send(packet)
        .await
        .map_err(|err| AppError::service_unavailable(format!("error enviando SNMP: {err}")))?;
    let mut buffer = vec![0u8; 8192];
    let len = tokio::time::timeout(timeout, socket.recv(&mut buffer))
        .await
        .map_err(|_| AppError::service_unavailable("timeout esperando respuesta SNMP"))?
        .map_err(|err| AppError::service_unavailable(format!("error recibiendo SNMP: {err}")))?;
    Ok(buffer[..len].to_vec())
}

async fn snmp_exchange(
    socket: &tokio::net::UdpSocket,
    packet: &[u8],
    timeout: Duration,
) -> AppResult<Vec<(String, SnmpValue)>> {
    let raw = snmp_exchange_raw(socket, packet, timeout).await?;
    parse_snmp_response(&raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnmpV3AuthProtocol {
    Sha1,
    Md5,
}

impl SnmpV3AuthProtocol {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA" => Some(Self::Sha1),
            "MD5" => Some(Self::Md5),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Md5 => "MD5",
        }
    }
}

fn snmp_hash(protocol: SnmpV3AuthProtocol, data: &[u8]) -> Vec<u8> {
    match protocol {
        SnmpV3AuthProtocol::Sha1 => Sha1::digest(data).to_vec(),
        SnmpV3AuthProtocol::Md5 => Md5::digest(data).to_vec(),
    }
}

/// RFC 3414 password-to-key localization: hash 1 MiB of repeated password,
/// then hash Ku || engineID || Ku.
fn localize_snmp_v3_key(protocol: SnmpV3AuthProtocol, password: &str, engine_id: &[u8]) -> Vec<u8> {
    let password = password.as_bytes();
    let mut stream = Vec::with_capacity(1_048_576);
    if !password.is_empty() {
        while stream.len() < 1_048_576 {
            let remaining = 1_048_576 - stream.len();
            let take = remaining.min(password.len());
            stream.extend_from_slice(&password[..take]);
        }
    }
    let ku = snmp_hash(protocol, &stream);
    let mut combined = Vec::with_capacity(ku.len() * 2 + engine_id.len());
    combined.extend_from_slice(&ku);
    combined.extend_from_slice(engine_id);
    combined.extend_from_slice(&ku);
    snmp_hash(protocol, &combined)
}

fn snmp_hmac(protocol: SnmpV3AuthProtocol, key: &[u8], data: &[u8]) -> Vec<u8> {
    match protocol {
        SnmpV3AuthProtocol::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC acepta cualquier clave");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        SnmpV3AuthProtocol::Md5 => {
            let mut mac = Hmac::<Md5>::new_from_slice(key).expect("HMAC acepta cualquier clave");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

const SNMP_V3_AUTH_MARKER: &[u8; 12] = b"SNMPV3AUTH12";

#[allow(clippy::too_many_arguments)]
fn encode_snmp_v3_message(
    engine_id: &[u8],
    engine_boots: i64,
    engine_time: i64,
    username: &str,
    auth: Option<(SnmpV3AuthProtocol, &[u8])>,
    reportable: bool,
    msg_id: i64,
    pdu_tag: u8,
    request_id: i64,
    field1: i64,
    field2: i64,
    oids: &[&[u64]],
) -> Vec<u8> {
    let pdu = build_snmp_pdu(pdu_tag, request_id, field1, field2, oids);
    let mut scoped_content = ber_tlv(0x04, engine_id);
    scoped_content.extend(ber_tlv(0x04, &[]));
    scoped_content.extend(pdu);
    let scoped_pdu = ber_tlv(0x30, &scoped_content);

    let mut flags = 0u8;
    if auth.is_some() {
        flags |= 0x01;
    }
    if reportable {
        flags |= 0x04;
    }
    let mut global = ber_integer(msg_id);
    global.extend(ber_integer(65507));
    global.extend(ber_tlv(0x04, &[flags]));
    global.extend(ber_integer(3));
    let global_seq = ber_tlv(0x30, &global);

    let auth_placeholder: &[u8] = if auth.is_some() {
        SNMP_V3_AUTH_MARKER
    } else {
        &[]
    };
    let mut usm = ber_tlv(0x04, engine_id);
    usm.extend(ber_integer(engine_boots));
    usm.extend(ber_integer(engine_time));
    usm.extend(ber_tlv(0x04, username.as_bytes()));
    usm.extend(ber_tlv(0x04, auth_placeholder));
    usm.extend(ber_tlv(0x04, &[]));
    let usm_seq = ber_tlv(0x30, &usm);

    let mut message_content = ber_integer(3);
    message_content.extend(global_seq);
    message_content.extend(ber_tlv(0x04, &usm_seq));
    message_content.extend(scoped_pdu);
    let mut message = ber_tlv(0x30, &message_content);
    if let Some((protocol, key)) = auth {
        if let Some(pos) = message
            .windows(SNMP_V3_AUTH_MARKER.len())
            .position(|window| window == SNMP_V3_AUTH_MARKER)
        {
            for byte in &mut message[pos..pos + SNMP_V3_AUTH_MARKER.len()] {
                *byte = 0;
            }
            let digest = snmp_hmac(protocol, key, &message);
            message[pos..pos + 12].copy_from_slice(&digest[..12]);
        }
    }
    message
}

struct ParsedSnmpV3Message {
    engine_id: Vec<u8>,
    engine_boots: i64,
    engine_time: i64,
    #[allow(dead_code)]
    username: String,
    pdu_tag: u8,
    varbinds: Vec<(String, SnmpValue)>,
}

fn parse_snmp_v3_response(
    bytes: &[u8],
    verify: Option<(SnmpV3AuthProtocol, &[u8])>,
) -> AppResult<ParsedSnmpV3Message> {
    let mut outer = BerReader::new(bytes);
    let message = outer.read_expected(0x30)?;
    let mut reader = BerReader::new(message);
    let version = decode_ber_int(reader.read_expected(0x02)?)?;
    if version != 3 {
        return Err(AppError::bad_request("respuesta SNMP no es SNMPv3"));
    }
    let global = reader.read_expected(0x30)?;
    let mut global_reader = BerReader::new(global);
    global_reader.read_expected(0x02)?;
    global_reader.read_expected(0x02)?;
    let flags_content = global_reader.read_expected(0x04)?;
    let flags = flags_content.first().copied().unwrap_or(0);
    let security_model = decode_ber_int(global_reader.read_expected(0x02)?)?;
    if security_model != 3 {
        return Err(AppError::bad_request(
            "SNMPv3 con modelo de seguridad distinto de USM no soportado",
        ));
    }
    let security_octets = reader.read_expected(0x04)?;
    let mut sec_reader = BerReader::new(security_octets);
    let usm_seq = sec_reader.read_expected(0x30)?;
    let mut usm = BerReader::new(usm_seq);
    let engine_id = usm.read_expected(0x04)?.to_vec();
    let engine_boots = decode_ber_int(usm.read_expected(0x02)?)?;
    let engine_time = decode_ber_int(usm.read_expected(0x02)?)?;
    let username = String::from_utf8_lossy(usm.read_expected(0x04)?).into_owned();
    let auth_params = usm.read_expected(0x04)?;
    let _privacy_params = usm.read_expected(0x04)?;
    if flags & 0x02 != 0 {
        return Err(AppError::bad_request(
            "SNMPv3 authPriv (privacidad) no está soportado; usa authNoPriv",
        ));
    }
    if flags & 0x01 != 0 {
        if let Some((protocol, key)) = verify {
            if auth_params.len() != 12 {
                return Err(AppError::bad_request(
                    "parámetros de autenticación SNMPv3 inválidos",
                ));
            }
            let Some(pos) = bytes
                .windows(auth_params.len())
                .position(|window| window == auth_params)
            else {
                return Err(AppError::bad_request(
                    "no se pudieron localizar los parámetros de autenticación SNMPv3",
                ));
            };
            let mut zeroed = bytes.to_vec();
            for byte in &mut zeroed[pos..pos + auth_params.len()] {
                *byte = 0;
            }
            let digest = snmp_hmac(protocol, key, &zeroed);
            if !constant_time_eq(&digest[..12], auth_params) {
                return Err(AppError::bad_request("HMAC SNMPv3 inválido"));
            }
        }
    } else if verify.is_some() {
        return Err(AppError::bad_request(
            "respuesta SNMPv3 sin autenticación cuando se esperaba authNoPriv",
        ));
    }

    let (scoped_tag, scoped_content) = reader.read_tlv()?;
    if scoped_tag != 0x30 {
        return Err(AppError::bad_request(
            "SNMPv3 con scoped PDU cifrado no soportado (authPriv)",
        ));
    }
    let mut scoped = BerReader::new(scoped_content);
    scoped.read_expected(0x04)?; // contextEngineID
    scoped.read_expected(0x04)?; // contextName
    let (pdu_tag, pdu) = scoped.read_tlv()?;
    let mut pdu_reader = BerReader::new(pdu);
    pdu_reader.read_expected(0x02)?; // request-id
    let error_status = decode_ber_int(pdu_reader.read_expected(0x02)?)?;
    pdu_reader.read_expected(0x02)?;
    if pdu_tag == 0xA2 && error_status != 0 {
        return Err(AppError::bad_request(format!(
            "SNMPv3 devolvió error-status {error_status}"
        )));
    }
    let var_list = pdu_reader.read_expected(0x30)?;
    let mut vars = BerReader::new(var_list);
    let mut varbinds = Vec::new();
    while vars.pos < vars.data.len() {
        let varbind = vars.read_expected(0x30)?;
        let mut entry = BerReader::new(varbind);
        let oid = decode_oid(entry.read_expected(0x06)?);
        let (tag, content) = entry.read_tlv()?;
        varbinds.push((
            oid,
            SnmpValue {
                tag,
                content: content.to_vec(),
            },
        ));
    }
    Ok(ParsedSnmpV3Message {
        engine_id,
        engine_boots,
        engine_time,
        username,
        pdu_tag,
        varbinds,
    })
}

async fn snmp_v3_discover(
    socket: &tokio::net::UdpSocket,
    timeout: Duration,
) -> AppResult<(Vec<u8>, i64, i64)> {
    let msg_id = Utc::now().timestamp_micros() & 0x7fff_ffff;
    let packet = encode_snmp_v3_message(
        &[],
        0,
        0,
        "",
        None,
        true,
        msg_id,
        0xA0,
        msg_id,
        0,
        0,
        &[OID_SYS_DESCR],
    );
    let raw = snmp_exchange_raw(socket, &packet, timeout).await?;
    let parsed = parse_snmp_v3_response(&raw, None)?;
    if parsed.engine_id.is_empty() {
        return Err(AppError::bad_request(
            "respuesta SNMPv3 de descubrimiento sin engineID",
        ));
    }
    Ok((parsed.engine_id, parsed.engine_boots, parsed.engine_time))
}

struct SnmpV3Session {
    username: String,
    protocol: SnmpV3AuthProtocol,
    key: Vec<u8>,
    authenticated: bool,
    engine_id: Vec<u8>,
    engine_boots: i64,
    engine_time: i64,
}

async fn snmp_v3_exchange(
    socket: &tokio::net::UdpSocket,
    session: &mut SnmpV3Session,
    pdu_tag: u8,
    field1: i64,
    field2: i64,
    oids: &[&[u64]],
) -> AppResult<Vec<(String, SnmpValue)>> {
    let msg_id = Utc::now().timestamp_micros() & 0x7fff_ffff;
    let auth = if session.authenticated {
        Some((session.protocol, session.key.as_slice()))
    } else {
        None
    };
    let packet = encode_snmp_v3_message(
        &session.engine_id,
        session.engine_boots,
        session.engine_time,
        &session.username,
        auth,
        true,
        msg_id,
        pdu_tag,
        msg_id,
        field1,
        field2,
        oids,
    );
    let raw = snmp_exchange_raw(socket, &packet, Duration::from_secs(2)).await?;
    let parsed = parse_snmp_v3_response(&raw, auth)?;
    if !parsed.engine_id.is_empty() {
        session.engine_id = parsed.engine_id;
        session.engine_boots = parsed.engine_boots;
        session.engine_time = parsed.engine_time;
    }
    if parsed.pdu_tag == 0xA8 {
        let report = parsed
            .varbinds
            .first()
            .map(|(oid, _)| oid.clone())
            .unwrap_or_default();
        return Err(AppError::bad_request(format!(
            "SNMPv3 report recibido: {report}"
        )));
    }
    if parsed.pdu_tag != 0xA2 {
        return Err(AppError::bad_request(format!(
            "respuesta SNMPv3 inesperada (tag 0x{:02x})",
            parsed.pdu_tag
        )));
    }
    Ok(parsed.varbinds)
}

enum SnmpSession<'a> {
    V2c {
        socket: &'a tokio::net::UdpSocket,
        community: &'a str,
        request_id: i64,
    },
    V3 {
        socket: &'a tokio::net::UdpSocket,
        v3: &'a mut SnmpV3Session,
    },
}

impl SnmpSession<'_> {
    async fn request(
        &mut self,
        pdu_tag: u8,
        field1: i64,
        field2: i64,
        oids: &[&[u64]],
    ) -> AppResult<Vec<(String, SnmpValue)>> {
        match self {
            SnmpSession::V2c {
                socket,
                community,
                request_id,
            } => {
                *request_id = request_id.wrapping_add(1) & 0x7fff_ffff;
                let packet =
                    encode_snmp_request(community, *request_id, pdu_tag, field1, field2, oids);
                snmp_exchange(socket, &packet, Duration::from_secs(2)).await
            }
            SnmpSession::V3 { socket, v3 } => {
                snmp_v3_exchange(socket, v3, pdu_tag, field1, field2, oids).await
            }
        }
    }

    async fn get_system(&mut self) -> AppResult<SnmpInfo> {
        let values = self
            .request(0xA0, 0, 0, &[OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_UPTIME])
            .await?;
        let mut info = SnmpInfo {
            sys_descr: String::new(),
            sys_name: String::new(),
            uptime_ticks: 0,
        };
        for (oid, value) in values {
            match oid.as_str() {
                "1.3.6.1.2.1.1.1.0" => info.sys_descr = value.as_text().unwrap_or_default(),
                "1.3.6.1.2.1.1.5.0" => info.sys_name = value.as_text().unwrap_or_default(),
                "1.3.6.1.2.1.1.3.0" => info.uptime_ticks = value.as_u64().unwrap_or(0),
                _ => {}
            }
        }
        Ok(info)
    }

    async fn walk_column(
        &mut self,
        base_oid: &[u64],
        max_results: usize,
    ) -> AppResult<Vec<(u32, SnmpValue)>> {
        let mut cursor = base_oid.to_vec();
        let mut out = Vec::new();
        for _ in 0..16 {
            let packet_oids: [&[u64]; 1] = [&cursor];
            let values = self.request(0xA5, 0, 24, &packet_oids).await?;
            if values.is_empty() {
                break;
            }
            let mut advanced = false;
            for (oid, value) in values {
                let Some(parts) = parse_oid_parts(&oid) else {
                    continue;
                };
                if !parts.starts_with(base_oid) {
                    return Ok(out);
                }
                if parts <= cursor {
                    return Ok(out);
                }
                if parts.len() == base_oid.len() + 1 {
                    let index = u32::try_from(parts[base_oid.len()]).unwrap_or(u32::MAX);
                    out.push((index, value));
                    if out.len() >= max_results {
                        return Ok(out);
                    }
                }
                cursor = parts;
                advanced = true;
            }
            if !advanced {
                break;
            }
        }
        Ok(out)
    }

    async fn walk_interfaces(&mut self) -> Vec<SnmpInterface> {
        type Apply = fn(&mut SnmpInterface, &SnmpValue);
        let columns: [(&[u64], Apply); 11] = [
            (OID_IF_DESCR, set_if_name),
            (OID_IF_TYPE, set_if_type),
            (OID_IF_SPEED, set_if_speed),
            (OID_IF_PHYS_ADDRESS, set_if_phys_address),
            (OID_IF_OPER_STATUS, set_if_oper_status),
            (OID_IF_IN_OCTETS, set_if_in_octets),
            (OID_IF_OUT_OCTETS, set_if_out_octets),
            (OID_IF_IN_ERRORS, set_if_in_errors),
            (OID_IF_OUT_DISCARDS, set_if_out_discards),
            (OID_IF_HC_IN_OCTETS, set_if_in_octets),
            (OID_IF_HC_OUT_OCTETS, set_if_out_octets),
        ];
        let mut interfaces: BTreeMap<u32, SnmpInterface> = BTreeMap::new();
        for (column_index, (oid, apply)) in columns.iter().enumerate() {
            match self.walk_column(oid, 64).await {
                Ok(items) => {
                    for (index, value) in items {
                        let entry = interfaces.entry(index).or_insert_with(|| SnmpInterface {
                            index,
                            ..SnmpInterface::default()
                        });
                        apply(entry, &value);
                    }
                }
                Err(err) => {
                    if column_index == 0 {
                        tracing::debug!(error = %err, "SNMP walk de interfaces no disponible");
                        return Vec::new();
                    }
                }
            }
        }
        interfaces
            .into_values()
            .map(|mut iface| {
                if iface.name.is_empty() {
                    iface.name = format!("if{}", iface.index);
                }
                iface
            })
            .take(64)
            .collect()
    }
}

fn parse_oid_parts(oid: &str) -> Option<Vec<u64>> {
    if oid.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for raw in oid.split('.') {
        parts.push(raw.parse::<u64>().ok()?);
    }
    Some(parts)
}

fn set_if_name(iface: &mut SnmpInterface, value: &SnmpValue) {
    if let Some(text) = value.as_text() {
        iface.name = text.chars().take(80).collect();
    }
}

fn set_if_type(iface: &mut SnmpInterface, value: &SnmpValue) {
    iface.if_type = value.as_u64();
}

fn set_if_speed(iface: &mut SnmpInterface, value: &SnmpValue) {
    iface.speed_bps = value.as_u64();
}

fn set_if_phys_address(iface: &mut SnmpInterface, value: &SnmpValue) {
    if value.tag == 0x04 && !value.content.is_empty() {
        iface.phys_address = value
            .content
            .iter()
            .take(8)
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":");
    }
}

fn set_if_oper_status(iface: &mut SnmpInterface, value: &SnmpValue) {
    iface.oper_status = value.as_u64();
}

fn set_if_in_octets(iface: &mut SnmpInterface, value: &SnmpValue) {
    iface.in_octets = value.as_u64();
}

fn set_if_out_octets(iface: &mut SnmpInterface, value: &SnmpValue) {
    iface.out_octets = value.as_u64();
}

fn set_if_in_errors(iface: &mut SnmpInterface, value: &SnmpValue) {
    iface.in_errors = value.as_u64();
}

fn set_if_out_discards(iface: &mut SnmpInterface, value: &SnmpValue) {
    iface.out_discards = value.as_u64();
}

#[cfg(test)]
async fn snmp_get_system_with_socket(
    socket: &tokio::net::UdpSocket,
    community: &str,
    request_id: i64,
) -> AppResult<SnmpInfo> {
    let mut session = SnmpSession::V2c {
        socket,
        community,
        request_id,
    };
    session.get_system().await
}

#[cfg(test)]
async fn snmp_walk_interfaces(
    socket: &tokio::net::UdpSocket,
    community: &str,
    request_id: &mut i64,
) -> Vec<SnmpInterface> {
    let mut session = SnmpSession::V2c {
        socket,
        community,
        request_id: *request_id,
    };
    let interfaces = session.walk_interfaces().await;
    if let SnmpSession::V2c {
        request_id: updated,
        ..
    } = &session
    {
        *request_id = *updated;
    }
    interfaces
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct SnmpTargetRow {
    id: String,
    company_id: String,
    host: String,
    port: i32,
    version: String,
    community_enc: Option<String>,
    asset_id: Option<String>,
    security_username: Option<String>,
    security_level: String,
    auth_protocol: String,
    auth_password_enc: Option<String>,
}

async fn snmp_credentials_error(
    state: &AppState,
    target_id: &str,
    message: String,
) -> AppResult<Value> {
    sqlx::query(
        "UPDATE snmp_targets SET last_polled_at = NOW(), last_status = 'error', last_error = $2
         WHERE id = $1",
    )
    .bind(target_id)
    .bind(&message)
    .execute(&state.pool)
    .await?;
    Ok(json!({"ok": false, "target_id": target_id, "error": message}))
}

async fn poll_snmp_row(state: &AppState, target: &SnmpTargetRow) -> AppResult<Value> {
    let target_id = target.id.as_str();
    let company_id = target.company_id.as_str();
    let host = target.host.as_str();
    let asset_id = target.asset_id.as_deref();
    let port = target.port.clamp(1, 65535) as u16;

    let (community, auth_password) = if target.version == "3" {
        if target.security_level == "authNoPriv" {
            let Some(encrypted) = target.auth_password_enc.as_deref() else {
                return snmp_credentials_error(
                    state,
                    target_id,
                    "objetivo SNMPv3 authNoPriv sin contraseña de autenticación".to_string(),
                )
                .await;
            };
            match decrypt_secret(encrypted) {
                Ok(value) => (None, Some(value)),
                Err(err) => {
                    return snmp_credentials_error(
                        state,
                        target_id,
                        format!("no se pudo descifrar contraseña SNMPv3: {err}"),
                    )
                    .await;
                }
            }
        } else {
            (None, None)
        }
    } else {
        let Some(encrypted) = target.community_enc.as_deref() else {
            return snmp_credentials_error(
                state,
                target_id,
                "objetivo SNMPv2c sin community".to_string(),
            )
            .await;
        };
        match decrypt_secret(encrypted) {
            Ok(value) => (Some(value), None),
            Err(err) => {
                return snmp_credentials_error(
                    state,
                    target_id,
                    format!("no se pudo descifrar comunidad SNMP: {err}"),
                )
                .await;
            }
        }
    };

    let result = async {
        let socket = open_snmp_socket(host, port).await?;
        let (info, interfaces) = if target.version == "3" {
            let protocol = SnmpV3AuthProtocol::parse(&target.auth_protocol).ok_or_else(|| {
                AppError::bad_request("protocolo de autenticación SNMPv3 inválido")
            })?;
            let username = target.security_username.clone().unwrap_or_default();
            let authenticated = target.security_level == "authNoPriv";
            let (engine_id, engine_boots, engine_time) =
                snmp_v3_discover(&socket, Duration::from_secs(2)).await?;
            let key = if authenticated {
                localize_snmp_v3_key(protocol, auth_password.as_deref().unwrap_or(""), &engine_id)
            } else {
                Vec::new()
            };
            let mut v3 = SnmpV3Session {
                username,
                protocol,
                key,
                authenticated,
                engine_id,
                engine_boots,
                engine_time,
            };
            let mut session = SnmpSession::V3 {
                socket: &socket,
                v3: &mut v3,
            };
            let info = session.get_system().await?;
            let interfaces = session.walk_interfaces().await;
            (info, interfaces)
        } else {
            let community = community.as_deref().unwrap_or("");
            let request_id = Utc::now().timestamp_micros() & 0x7fff_ffff;
            let mut session = SnmpSession::V2c {
                socket: &socket,
                community,
                request_id,
            };
            let info = session.get_system().await?;
            let interfaces = session.walk_interfaces().await;
            (info, interfaces)
        };
        Ok::<_, AppError>((info, interfaces))
    }
    .await;
    match result {
        Ok((info, interfaces)) => {
            let labels = json!({
                "host": host,
                "version": target.version,
                "sys_name": info.sys_name,
                "sys_descr": info.sys_descr.chars().take(300).collect::<String>()
            });
            insert_metric_sample(
                &state.pool,
                company_id,
                asset_id,
                "snmp",
                MetricInput {
                    asset_id: asset_id.map(str::to_string),
                    source: "snmp".to_string(),
                    metric_name: "snmp_up".to_string(),
                    value: 1.0,
                    labels: labels.clone(),
                },
            )
            .await?;
            insert_metric_sample(
                &state.pool,
                company_id,
                asset_id,
                "snmp",
                MetricInput {
                    asset_id: asset_id.map(str::to_string),
                    source: "snmp".to_string(),
                    metric_name: "sysUpTime_seconds".to_string(),
                    value: (info.uptime_ticks as f64) / 100.0,
                    labels,
                },
            )
            .await?;
            for iface in interfaces.iter().take(64) {
                let if_labels = json!({
                    "host": host,
                    "if_index": iface.index,
                    "if_name": iface.name,
                    "if_type": iface.if_type,
                    "if_speed_bps": iface.speed_bps,
                    "if_phys_address": iface.phys_address
                });
                let mut samples: Vec<(&str, u64)> = Vec::new();
                if let Some(value) = iface.oper_status {
                    samples.push(("if_oper_status", value));
                }
                if let Some(value) = iface.in_octets {
                    samples.push(("if_in_octets", value));
                }
                if let Some(value) = iface.out_octets {
                    samples.push(("if_out_octets", value));
                }
                if let Some(value) = iface.in_errors {
                    samples.push(("if_in_errors", value));
                }
                if let Some(value) = iface.out_discards {
                    samples.push(("if_out_discards", value));
                }
                for (metric_name, value) in samples {
                    insert_metric_sample(
                        &state.pool,
                        company_id,
                        asset_id,
                        "snmp",
                        MetricInput {
                            asset_id: asset_id.map(str::to_string),
                            source: "snmp".to_string(),
                            metric_name: metric_name.to_string(),
                            value: value as f64,
                            labels: if_labels.clone(),
                        },
                    )
                    .await?;
                }
            }
            let interfaces_json: Vec<Value> = interfaces
                .iter()
                .map(|iface| {
                    json!({
                        "index": iface.index,
                        "name": iface.name,
                        "type": iface.if_type,
                        "speed_bps": iface.speed_bps,
                        "phys_address": iface.phys_address,
                        "oper_status": iface.oper_status,
                        "in_octets": iface.in_octets,
                        "out_octets": iface.out_octets,
                        "in_errors": iface.in_errors,
                        "out_discards": iface.out_discards
                    })
                })
                .collect();
            if let Ok(ip) = host.parse::<IpAddr>() {
                if let Err(err) = record_discovered_asset(
                    &state.pool,
                    company_id,
                    DiscoveryInput {
                        ip: ip.to_string(),
                        hostname: info.sys_name.clone(),
                        source: "snmp".to_string(),
                    },
                )
                .await
                {
                    tracing::warn!(error = %err.message, company_id, %ip, "no se pudo registrar activo SNMP");
                }
            }
            if let Some(asset_id) = asset_id {
                sqlx::query(
                    "UPDATE assets SET status = 'online', last_seen = NOW()
                     WHERE id = $1 AND company_id = $2",
                )
                .bind(asset_id)
                .bind(company_id)
                .execute(&state.pool)
                .await?;
            }
            sqlx::query(
                "UPDATE snmp_targets SET last_polled_at = NOW(), last_status = 'ok', last_error = NULL
                 WHERE id = $1",
            )
            .bind(target_id)
            .execute(&state.pool)
            .await?;
            Ok(json!({
                "ok": true, "target_id": target_id, "host": host,
                "version": target.version,
                "sys_name": info.sys_name, "sys_descr": info.sys_descr,
                "uptime_ticks": info.uptime_ticks,
                "interfaces_count": interfaces_json.len(),
                "interfaces": interfaces_json
            }))
        }
        Err(err) => {
            let message = err.to_string();
            if let Err(metric_err) = insert_metric_sample(
                &state.pool,
                company_id,
                asset_id,
                "snmp",
                MetricInput {
                    asset_id: asset_id.map(str::to_string),
                    source: "snmp".to_string(),
                    metric_name: "snmp_up".to_string(),
                    value: 0.0,
                    labels: json!({"host": host, "error": message}),
                },
            )
            .await
            {
                tracing::warn!(error = %metric_err.message, company_id, host, "no se pudo guardar métrica SNMP");
            }
            sqlx::query(
                "UPDATE snmp_targets SET last_polled_at = NOW(), last_status = 'error', last_error = $2
                 WHERE id = $1",
            )
            .bind(target_id)
            .bind(&message)
            .execute(&state.pool)
            .await?;
            Ok(json!({"ok": false, "target_id": target_id, "host": host, "error": message}))
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SnmpTargetInput {
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub port: Option<i32>,
    #[serde(default)]
    pub community: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub security_username: Option<String>,
    #[serde(default)]
    pub security_level: Option<String>,
    #[serde(default)]
    pub auth_protocol: Option<String>,
    #[serde(default)]
    pub auth_password: Option<String>,
    #[serde(default)]
    pub interval_seconds: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub asset_id: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct SnmpTargetListRow {
    id: String,
    name: String,
    host: String,
    port: i32,
    version: String,
    security_username: Option<String>,
    security_level: String,
    auth_protocol: String,
    interval_seconds: i32,
    enabled: bool,
    asset_id: Option<String>,
    community_set: bool,
    credentials_set: bool,
    last_polled_at: Option<DateTime<Utc>>,
    last_status: Option<String>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
}

pub async fn list_snmp_targets(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<SnmpTargetListRow> = sqlx::query_as(
        "SELECT id, name, host, port, version, security_username, security_level,
                auth_protocol, interval_seconds, enabled, asset_id,
                community_enc IS NOT NULL AS community_set,
                auth_password_enc IS NOT NULL AS credentials_set,
                last_polled_at, last_status, last_error, created_at
         FROM snmp_targets WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|row| {
                json!({
                    "id": row.id, "name": row.name, "host": row.host, "port": row.port,
                    "version": row.version,
                    "security_username": row.security_username,
                    "security_level": row.security_level,
                    "auth_protocol": row.auth_protocol,
                    "interval_seconds": row.interval_seconds,
                    "enabled": row.enabled, "asset_id": row.asset_id,
                    "community_set": row.community_set,
                    "credentials_set": row.credentials_set || row.community_set,
                    "last_polled_at": row.last_polled_at, "last_status": row.last_status,
                    "last_error": row.last_error, "created_at": row.created_at
                })
            })
            .collect(),
    ))
}

pub async fn create_snmp_target(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<SnmpTargetInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let name = payload.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(AppError::bad_request("name obligatorio (máx. 120)"));
    }
    let host = payload.host.trim();
    if host.is_empty() || host.chars().count() > 255 || host.chars().any(char::is_whitespace) {
        return Err(AppError::bad_request("host SNMP inválido"));
    }
    let port = payload.port.unwrap_or(161);
    if !(1..=65535).contains(&port) {
        return Err(AppError::bad_request("puerto SNMP inválido"));
    }
    let version = match payload
        .version
        .as_deref()
        .unwrap_or("2c")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "2c" | "v2c" => "2c",
        "3" | "v3" => "3",
        _ => return Err(AppError::bad_request("version SNMP inválida; usa 2c o 3")),
    };
    let interval = payload.interval_seconds.unwrap_or(300).clamp(30, 86_400);
    let enabled = payload.enabled.unwrap_or(true);
    if let Some(asset_id) = payload
        .asset_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let belongs: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM assets WHERE id = $1 AND company_id = $2)",
        )
        .bind(asset_id)
        .bind(&tenant.company_id)
        .fetch_one(&state.pool)
        .await?;
        if !belongs {
            return Err(AppError::not_found("activo no encontrado"));
        }
    }
    let (community_enc, security_username, security_level, auth_protocol, auth_password_enc) =
        if version == "2c" {
            let community = payload.community.as_deref().unwrap_or("").trim();
            if community.is_empty() || community.chars().count() > 200 {
                return Err(AppError::bad_request("community SNMP obligatoria"));
            }
            let encrypted = encrypt_secret(community)
                .map_err(|err| AppError::internal(format!("cifrado: {err}")))?;
            (
                Some(encrypted),
                None,
                "authNoPriv".to_string(),
                "SHA1".to_string(),
                None,
            )
        } else {
            if payload
                .community
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty())
            {
                return Err(AppError::bad_request(
                    "community no aplica a SNMPv3; usa security_username/auth_password",
                ));
            }
            let username = payload.security_username.as_deref().unwrap_or("").trim();
            if username.is_empty() || username.chars().count() > 32 {
                return Err(AppError::bad_request(
                    "security_username obligatorio para SNMPv3 (máx. 32)",
                ));
            }
            let level = payload
                .security_level
                .as_deref()
                .unwrap_or("authNoPriv")
                .trim();
            if level == "authPriv" {
                return Err(AppError::bad_request(
                    "SNMPv3 authPriv no está soportado (solo noAuthNoPriv y authNoPriv)",
                ));
            }
            if !matches!(level, "noAuthNoPriv" | "authNoPriv") {
                return Err(AppError::bad_request(
                    "security_level inválido; usa noAuthNoPriv o authNoPriv",
                ));
            }
            let protocol = if level == "authNoPriv" {
                let requested = payload.auth_protocol.as_deref().unwrap_or("SHA1");
                SnmpV3AuthProtocol::parse(requested)
                    .ok_or_else(|| AppError::bad_request("auth_protocol inválido; usa SHA1 o MD5"))?
                    .label()
                    .to_string()
            } else {
                "SHA1".to_string()
            };
            let password_enc = if level == "authNoPriv" {
                let password = payload.auth_password.as_deref().unwrap_or("");
                if password.chars().count() < 8 || password.chars().count() > 200 {
                    return Err(AppError::bad_request(
                        "auth_password obligatoria para authNoPriv (8-200 caracteres)",
                    ));
                }
                Some(
                    encrypt_secret(password)
                        .map_err(|err| AppError::internal(format!("cifrado: {err}")))?,
                )
            } else {
                None
            };
            (
                None,
                Some(username.to_string()),
                level.to_string(),
                protocol,
                password_enc,
            )
        };
    let asset_id = payload
        .asset_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let id = short_id("SNM");
    let inserted = sqlx::query(
        "INSERT INTO snmp_targets
            (id, company_id, name, host, port, version, community_enc,
             security_username, security_level, auth_protocol, auth_password_enc,
             interval_seconds, enabled, asset_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(host)
    .bind(port)
    .bind(version)
    .bind(&community_enc)
    .bind(&security_username)
    .bind(&security_level)
    .bind(&auth_protocol)
    .bind(&auth_password_enc)
    .bind(interval)
    .bind(enabled)
    .bind(&asset_id)
    .execute(&state.pool)
    .await;
    if let Err(err) = inserted {
        if err.to_string().contains("duplicate key") {
            return Err(AppError::conflict(
                "ya existe un objetivo SNMP con ese host y puerto",
            ));
        }
        return Err(err.into());
    }
    let community_set = community_enc.is_some();
    let credentials_set = community_set || auth_password_enc.is_some();
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "snmp.target_created",
        "snmp_target",
        &id,
        json!({"host": host, "port": port, "version": version}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id, "name": name, "host": host, "port": port, "version": version,
            "security_username": security_username,
            "security_level": security_level,
            "auth_protocol": auth_protocol,
            "interval_seconds": interval, "enabled": enabled, "asset_id": asset_id,
            "community_set": community_set,
            "credentials_set": credentials_set
        })),
    ))
}

pub async fn delete_snmp_target(
    Path(target_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM snmp_targets WHERE id = $1 AND company_id = $2")
        .bind(&target_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("objetivo SNMP no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn poll_snmp_target_now(
    Path(target_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let row: Option<SnmpTargetRow> = sqlx::query_as(
        "SELECT id, company_id, host, port, version, community_enc, asset_id,
                security_username, security_level, auth_protocol, auth_password_enc
         FROM snmp_targets WHERE id = $1 AND company_id = $2",
    )
    .bind(&target_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some(target) = row else {
        return Err(AppError::not_found("objetivo SNMP no encontrado"));
    };
    Ok(Json(poll_snmp_row(&state, &target).await?))
}

pub async fn run_snmp_polls(state: &AppState) -> AppResult<Value> {
    let rows: Vec<SnmpTargetRow> = sqlx::query_as(
        "SELECT id, company_id, host, port, version, community_enc, asset_id,
                security_username, security_level, auth_protocol, auth_password_enc
         FROM snmp_targets
         WHERE enabled = TRUE
           AND (last_polled_at IS NULL
                OR last_polled_at + (interval_seconds * INTERVAL '1 second') <= NOW())
         ORDER BY last_polled_at NULLS FIRST LIMIT 20",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut polled = 0usize;
    let mut ok = 0usize;
    for target in rows {
        polled += 1;
        match poll_snmp_row(state, &target).await {
            Ok(value) if value["ok"] == true => ok += 1,
            Ok(_) => {}
            Err(err) => tracing::warn!(target_id = %target.id, error = %err, "falló poll SNMP"),
        }
    }
    Ok(json!({"polled": polled, "ok": ok}))
}

// ---------------------------------------------------------------------------
// Colector NetFlow v5/v9 por UDP
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct FlowRecord {
    pub version: u16,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub packets: u64,
    pub bytes: u64,
    pub tcp_flags: Option<u8>,
}

const NETFLOW_TEMPLATE_TTL: Duration = Duration::from_secs(1800);

#[derive(Debug, Clone)]
struct NetflowTemplateEntry {
    fields: Vec<(u16, u16)>,
    refreshed_at: Instant,
}

#[derive(Default)]
pub struct NetflowTemplates {
    entries: HashMap<(IpAddr, u32, u16), NetflowTemplateEntry>,
}

impl NetflowTemplates {
    fn prune_expired(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, entry| now.duration_since(entry.refreshed_at) < NETFLOW_TEMPLATE_TTL);
    }
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn parse_netflow_v5(bytes: &[u8]) -> AppResult<Vec<FlowRecord>> {
    if bytes.len() < 24 {
        return Err(AppError::bad_request("paquete NetFlow v5 truncado"));
    }
    let record_count = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    let available = (bytes.len() - 24) / 48;
    let count = record_count.min(available).min(1000);
    let mut flows = Vec::with_capacity(count);
    for index in 0..count {
        let base = 24 + index * 48;
        let record = &bytes[base..base + 48];
        let src_ip = Ipv4Addr::new(record[0], record[1], record[2], record[3]).to_string();
        let dst_ip = Ipv4Addr::new(record[4], record[5], record[6], record[7]).to_string();
        flows.push(FlowRecord {
            version: 5,
            src_ip,
            dst_ip,
            src_port: u16::from_be_bytes([record[32], record[33]]),
            dst_port: u16::from_be_bytes([record[34], record[35]]),
            protocol: record[38],
            packets: u64::from(read_u32(&record[16..20])),
            bytes: u64::from(read_u32(&record[20..24])),
            tcp_flags: Some(record[37]),
        });
    }
    Ok(flows)
}

fn parse_netflow_sets(
    exporter: IpAddr,
    source_id: u32,
    version: u16,
    payload: &[u8],
    templates: &mut NetflowTemplates,
) -> AppResult<Vec<FlowRecord>> {
    templates.prune_expired();
    let mut offset = 0usize;
    let mut flows = Vec::new();
    let mut seen_sets = 0usize;
    while offset + 4 <= payload.len() && seen_sets < 4096 {
        let set_id = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let set_len = usize::from(u16::from_be_bytes([
            payload[offset + 2],
            payload[offset + 3],
        ]));
        if set_len < 4 || offset + set_len > payload.len() {
            break;
        }
        let set = &payload[offset + 4..offset + set_len];
        offset += set_len;
        seen_sets += 1;
        if set_id == 0 || set_id == 2 || set_id == 3 {
            // v9 template (0) o IPFIX template (2) / options template (3).
            if set_id == 3 {
                // Options templates no aportan flujos; se omiten de forma segura.
                continue;
            }
            let mut pos = 0usize;
            while pos + 4 <= set.len() {
                let template_id = u16::from_be_bytes([set[pos], set[pos + 1]]);
                let field_count = usize::from(u16::from_be_bytes([set[pos + 2], set[pos + 3]]));
                pos += 4;
                if template_id == 0 || template_id < 256 {
                    break;
                }
                if field_count > 128 {
                    break;
                }
                let mut fields = Vec::with_capacity(field_count);
                let mut valid = true;
                for _ in 0..field_count {
                    if pos + 4 > set.len() {
                        valid = false;
                        break;
                    }
                    let raw_type = u16::from_be_bytes([set[pos], set[pos + 1]]);
                    let field_len = u16::from_be_bytes([set[pos + 2], set[pos + 3]]);
                    pos += 4;
                    let field_type = raw_type & 0x7fff;
                    if raw_type & 0x8000 != 0 {
                        if pos + 4 > set.len() {
                            valid = false;
                            break;
                        }
                        pos += 4;
                    }
                    fields.push((field_type, field_len));
                }
                if !valid {
                    break;
                }
                if templates.entries.len() >= 4096 {
                    templates.prune_expired();
                    if templates.entries.len() >= 4096 {
                        templates.entries.clear();
                    }
                }
                templates.entries.insert(
                    (exporter, source_id, template_id),
                    NetflowTemplateEntry {
                        fields,
                        refreshed_at: Instant::now(),
                    },
                );
            }
        } else if set_id >= 256 {
            let Some(fields) = templates
                .entries
                .get(&(exporter, source_id, set_id))
                .filter(|entry| entry.refreshed_at.elapsed() < NETFLOW_TEMPLATE_TTL)
                .map(|entry| entry.fields.clone())
            else {
                continue;
            };
            if fields.is_empty() {
                continue;
            }
            let mut pos = 0usize;
            while pos < set.len() && flows.len() < 500 {
                let record_start = pos;
                let mut src_ip = String::new();
                let mut dst_ip = String::new();
                let mut src_port = 0u16;
                let mut dst_port = 0u16;
                let mut protocol = 0u8;
                let mut tcp_flags = None;
                let mut packets = 0u64;
                let mut bytes_count = 0u64;
                let mut cursor = pos;
                let mut complete = true;
                for (field_type, field_len) in &fields {
                    let len = if *field_len == 65535 {
                        // IPFIX variable-length information element.
                        if cursor >= set.len() {
                            complete = false;
                            break;
                        }
                        let first = set[cursor];
                        cursor += 1;
                        if first < 255 {
                            usize::from(first)
                        } else {
                            if cursor + 2 > set.len() {
                                complete = false;
                                break;
                            }
                            let len =
                                usize::from(u16::from_be_bytes([set[cursor], set[cursor + 1]]));
                            cursor += 2;
                            len
                        }
                    } else {
                        usize::from(*field_len)
                    };
                    if cursor + len > set.len() {
                        complete = false;
                        break;
                    }
                    let value = &set[cursor..cursor + len];
                    match *field_type {
                        1 if len >= 4 => {
                            bytes_count = if len >= 8 {
                                u64::from_be_bytes([
                                    value[0], value[1], value[2], value[3], value[4], value[5],
                                    value[6], value[7],
                                ])
                            } else {
                                u64::from(read_u32(value))
                            };
                        }
                        2 if len >= 4 => {
                            packets = if len >= 8 {
                                u64::from_be_bytes([
                                    value[0], value[1], value[2], value[3], value[4], value[5],
                                    value[6], value[7],
                                ])
                            } else {
                                u64::from(read_u32(value))
                            };
                        }
                        4 if len >= 1 => protocol = value[0],
                        6 if len >= 1 => tcp_flags = Some(value[0]),
                        7 if len >= 2 => src_port = u16::from_be_bytes([value[0], value[1]]),
                        8 if len >= 4 => {
                            src_ip =
                                Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string();
                        }
                        11 if len >= 2 => dst_port = u16::from_be_bytes([value[0], value[1]]),
                        12 if len >= 4 => {
                            dst_ip =
                                Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string();
                        }
                        27 if len >= 16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(&value[..16]);
                            src_ip = Ipv6Addr::from(octets).to_string();
                        }
                        28 if len >= 16 => {
                            let mut octets = [0u8; 16];
                            octets.copy_from_slice(&value[..16]);
                            dst_ip = Ipv6Addr::from(octets).to_string();
                        }
                        _ => {}
                    }
                    cursor += len;
                }
                if !complete || cursor <= record_start {
                    break;
                }
                pos = cursor;
                if !src_ip.is_empty() && !dst_ip.is_empty() {
                    flows.push(FlowRecord {
                        version,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        protocol,
                        packets,
                        bytes: bytes_count,
                        tcp_flags,
                    });
                }
            }
        }
    }
    Ok(flows)
}

fn parse_netflow_v9(
    exporter: IpAddr,
    bytes: &[u8],
    templates: &mut NetflowTemplates,
) -> AppResult<Vec<FlowRecord>> {
    if bytes.len() < 20 {
        return Err(AppError::bad_request("paquete NetFlow v9 truncado"));
    }
    let source_id = read_u32(&bytes[16..20]);
    parse_netflow_sets(exporter, source_id, 9, &bytes[20..], templates)
}

fn parse_ipfix(
    exporter: IpAddr,
    bytes: &[u8],
    templates: &mut NetflowTemplates,
) -> AppResult<Vec<FlowRecord>> {
    if bytes.len() < 16 {
        return Err(AppError::bad_request("paquete IPFIX truncado"));
    }
    let message_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    let end = if message_len >= 16 && message_len <= bytes.len() {
        message_len
    } else {
        bytes.len()
    };
    let observation_domain = read_u32(&bytes[12..16]);
    parse_netflow_sets(exporter, observation_domain, 10, &bytes[16..end], templates)
}

fn parse_netflow_packet(
    exporter: IpAddr,
    bytes: &[u8],
    templates: &mut NetflowTemplates,
) -> AppResult<Vec<FlowRecord>> {
    if bytes.len() < 2 {
        return Ok(Vec::new());
    }
    match u16::from_be_bytes([bytes[0], bytes[1]]) {
        5 => parse_netflow_v5(bytes),
        9 => parse_netflow_v9(exporter, bytes, templates),
        10 => parse_ipfix(exporter, bytes, templates),
        _ => Ok(Vec::new()),
    }
}

fn is_discoverable_flow_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            (octets[0] == 0xfc || octets[0] == 0xfd)
                || (octets[0] == 0xfe && octets[1] & 0xc0 == 0x80)
        }
    }
}

pub async fn process_netflow_datagram(
    state: &AppState,
    exporter: IpAddr,
    bytes: &[u8],
    templates: &mut NetflowTemplates,
) -> AppResult<usize> {
    let flows = parse_netflow_packet(exporter, bytes, templates)?;
    if flows.is_empty() {
        return Ok(0);
    }
    let bound: Vec<String> = sqlx::query_scalar(
        "SELECT company_id FROM collector_bindings
         WHERE kind = 'netflow' AND exporter_ip = $1 AND enabled = TRUE LIMIT 2",
    )
    .bind(exporter.to_string())
    .fetch_all(&state.pool)
    .await?;
    if bound.len() > 1 {
        tracing::error!(
            exporter = %exporter,
            "IP exportadora NetFlow vinculada a varias empresas; paquete descartado para evitar fuga entre tenants"
        );
        return Ok(0);
    }
    let Some(company_id) = bound
        .into_iter()
        .next()
        .or_else(|| state.config.netflow_default_company.clone())
    else {
        tracing::warn!(exporter = %exporter, "NetFlow sin binding de empresa; paquete descartado");
        return Ok(0);
    };
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
        .bind(&company_id)
        .fetch_one(&state.pool)
        .await?;
    if !exists {
        tracing::warn!(company_id = %company_id, "empresa de NetFlow inexistente; paquete descartado");
        return Ok(0);
    }
    let flows = &flows[..flows.len().min(500)];
    let mut discovered: HashSet<String> = HashSet::new();
    for flow in flows {
        for ip in [&flow.src_ip, &flow.dst_ip] {
            if let Ok(parsed) = ip.parse::<IpAddr>() {
                if is_discoverable_flow_ip(parsed) {
                    discovered.insert(parsed.to_string());
                }
            }
        }
        let labels = json!({
            "exporter": exporter.to_string(),
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "tcp_flags": flow.tcp_flags,
            "version": flow.version
        });
        insert_metric_sample(
            &state.pool,
            &company_id,
            None,
            "netflow",
            MetricInput {
                asset_id: None,
                source: "netflow".to_string(),
                metric_name: "netflow_bytes".to_string(),
                value: flow.bytes as f64,
                labels: labels.clone(),
            },
        )
        .await?;
        insert_metric_sample(
            &state.pool,
            &company_id,
            None,
            "netflow",
            MetricInput {
                asset_id: None,
                source: "netflow".to_string(),
                metric_name: "netflow_packets".to_string(),
                value: flow.packets as f64,
                labels,
            },
        )
        .await?;
    }
    for ip in discovered {
        if let Err(err) = record_discovered_asset(
            &state.pool,
            &company_id,
            DiscoveryInput {
                ip: ip.clone(),
                hostname: String::new(),
                source: "netflow".to_string(),
            },
        )
        .await
        {
            tracing::warn!(error = %err.message, company_id, %ip, "no se pudo registrar activo NetFlow");
        }
    }
    Ok(flows.len())
}

pub fn spawn_netflow_listener(state: AppState, listen: String) {
    tokio::spawn(async move {
        let socket = match tokio::net::UdpSocket::bind(&listen).await {
            Ok(socket) => socket,
            Err(err) => {
                tracing::error!(error = %err, %listen, "no se pudo abrir el colector NetFlow UDP");
                return;
            }
        };
        tracing::info!(%listen, "colector NetFlow UDP escuchando");
        let mut templates = NetflowTemplates::default();
        let mut buffer = vec![0u8; 65_535];
        loop {
            match socket.recv_from(&mut buffer).await {
                Ok((len, peer)) => {
                    if let Err(err) =
                        process_netflow_datagram(&state, peer.ip(), &buffer[..len], &mut templates)
                            .await
                    {
                        tracing::warn!(error = %err, "paquete NetFlow descartado");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "error recibiendo NetFlow");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });
}

#[derive(Debug, Deserialize)]
pub struct NetflowBindingInput {
    pub name: String,
    pub exporter_ip: String,
}

pub async fn list_netflow_bindings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(String, String, String, bool, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, name, exporter_ip, enabled, created_at
         FROM collector_bindings WHERE company_id = $1 AND kind = 'netflow'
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

pub async fn create_netflow_binding(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<NetflowBindingInput>,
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
         VALUES ($1, $2, 'netflow', $3, $4)",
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
                "ya existe un binding NetFlow para esa IP exportadora",
            ));
        }
        return Err(err.into());
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": name, "exporter_ip": exporter_ip, "enabled": true})),
    ))
}

pub async fn delete_netflow_binding(
    Path(binding_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query(
        "DELETE FROM collector_bindings WHERE id = $1 AND company_id = $2 AND kind = 'netflow'",
    )
    .bind(&binding_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("binding NetFlow no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

// ---------------------------------------------------------------------------
// Colector sFlow v5 (raw packet header samples)
// ---------------------------------------------------------------------------

fn sflow_read_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    if *pos + 4 > bytes.len() {
        return None;
    }
    let value = read_u32(&bytes[*pos..*pos + 4]);
    *pos += 4;
    Some(value)
}

fn parse_sflow_raw_header(protocol: u32, frame_length: u32, header: &[u8]) -> Option<FlowRecord> {
    let (l3_offset, l3_protocol) = match protocol {
        1 => {
            if header.len() < 14 {
                return None;
            }
            let mut ether_type = u16::from_be_bytes([header[12], header[13]]);
            let mut offset = 14usize;
            if ether_type == 0x8100 && header.len() >= 18 {
                ether_type = u16::from_be_bytes([header[16], header[17]]);
                offset = 18;
            }
            let proto = match ether_type {
                0x0800 => 4u8,
                0x86dd => 6u8,
                _ => return None,
            };
            (offset, proto)
        }
        11 => (0usize, 4u8),
        12 => (0usize, 6u8),
        _ => return None,
    };
    let (src_ip, dst_ip, protocol_num, l4_offset) = if l3_protocol == 4 {
        if l3_offset + 20 > header.len() {
            return None;
        }
        let ihl = usize::from(header[l3_offset] & 0x0f) * 4;
        if ihl < 20 || l3_offset + ihl > header.len() {
            return None;
        }
        let src = Ipv4Addr::new(
            header[l3_offset + 12],
            header[l3_offset + 13],
            header[l3_offset + 14],
            header[l3_offset + 15],
        )
        .to_string();
        let dst = Ipv4Addr::new(
            header[l3_offset + 16],
            header[l3_offset + 17],
            header[l3_offset + 18],
            header[l3_offset + 19],
        )
        .to_string();
        (src, dst, header[l3_offset + 9], l3_offset + ihl)
    } else {
        if l3_offset + 40 > header.len() {
            return None;
        }
        let mut next_header = header[l3_offset + 6];
        let mut src_octets = [0u8; 16];
        let mut dst_octets = [0u8; 16];
        src_octets.copy_from_slice(&header[l3_offset + 8..l3_offset + 24]);
        dst_octets.copy_from_slice(&header[l3_offset + 24..l3_offset + 40]);
        let src = Ipv6Addr::from(src_octets).to_string();
        let dst = Ipv6Addr::from(dst_octets).to_string();
        let mut cursor = l3_offset + 40;
        for _ in 0..4 {
            match next_header {
                0 | 43 | 60 => {
                    if cursor + 2 > header.len() {
                        return None;
                    }
                    let new_next = header[cursor];
                    let ext_len = (usize::from(header[cursor + 1]) + 1) * 8;
                    if cursor + ext_len > header.len() {
                        return None;
                    }
                    cursor += ext_len;
                    next_header = new_next;
                }
                44 => {
                    if cursor + 8 > header.len() {
                        return None;
                    }
                    let new_next = header[cursor];
                    cursor += 8;
                    next_header = new_next;
                }
                51 => {
                    if cursor + 2 > header.len() {
                        return None;
                    }
                    let new_next = header[cursor];
                    let ext_len = (usize::from(header[cursor + 1]) + 2) * 4;
                    if cursor + ext_len > header.len() {
                        return None;
                    }
                    cursor += ext_len;
                    next_header = new_next;
                }
                _ => break,
            }
        }
        (src, dst, next_header, cursor)
    };
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut tcp_flags = None;
    if matches!(protocol_num, 6 | 17) && l4_offset + 4 <= header.len() {
        src_port = u16::from_be_bytes([header[l4_offset], header[l4_offset + 1]]);
        dst_port = u16::from_be_bytes([header[l4_offset + 2], header[l4_offset + 3]]);
        if protocol_num == 6 && l4_offset + 14 <= header.len() {
            tcp_flags = Some(header[l4_offset + 13]);
        }
    }
    Some(FlowRecord {
        version: 5,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol: protocol_num,
        packets: 1,
        bytes: u64::from(frame_length),
        tcp_flags,
    })
}

fn parse_sflow_flow_sample(sample: &[u8], flows: &mut Vec<FlowRecord>) {
    let mut pos = 0usize;
    // seq, source_id, sampling_rate, sample_pool, drops, input, output, num_records
    for _ in 0..7 {
        if sflow_read_u32(sample, &mut pos).is_none() {
            return;
        }
    }
    let Some(num_records) = sflow_read_u32(sample, &mut pos) else {
        return;
    };
    for _ in 0..num_records.min(256) {
        let Some(record_type) = sflow_read_u32(sample, &mut pos) else {
            break;
        };
        let Some(record_len) = sflow_read_u32(sample, &mut pos) else {
            break;
        };
        let record_end = match pos.checked_add(record_len as usize) {
            Some(end) if end <= sample.len() => end,
            _ => break,
        };
        let enterprise = record_type >> 12;
        let format = record_type & 0x0fff;
        if enterprise == 0 && format == 1 {
            let mut cursor = pos;
            let Some(protocol) = sflow_read_u32(sample, &mut cursor) else {
                pos = record_end;
                continue;
            };
            let Some(frame_length) = sflow_read_u32(sample, &mut cursor) else {
                pos = record_end;
                continue;
            };
            let Some(_stripped) = sflow_read_u32(sample, &mut cursor) else {
                pos = record_end;
                continue;
            };
            let Some(header_length) = sflow_read_u32(sample, &mut cursor) else {
                pos = record_end;
                continue;
            };
            let header_end = cursor
                .saturating_add(header_length as usize)
                .min(record_end);
            if header_end > cursor {
                if let Some(flow) =
                    parse_sflow_raw_header(protocol, frame_length, &sample[cursor..header_end])
                {
                    flows.push(flow);
                    if flows.len() >= 500 {
                        return;
                    }
                }
            }
        }
        pos = record_end;
    }
}

pub fn parse_sflow_datagram(bytes: &[u8]) -> AppResult<Vec<FlowRecord>> {
    if bytes.len() < 28 {
        return Err(AppError::bad_request("datagrama sFlow truncado"));
    }
    let mut pos = 0usize;
    let version = sflow_read_u32(bytes, &mut pos)
        .ok_or_else(|| AppError::bad_request("datagrama sFlow truncado"))?;
    if version != 5 {
        return Err(AppError::bad_request(
            "versión sFlow no soportada; solo sFlow v5",
        ));
    }
    let address_type = sflow_read_u32(bytes, &mut pos)
        .ok_or_else(|| AppError::bad_request("datagrama sFlow truncado"))?;
    let address_len = match address_type {
        1 => 4usize,
        2 => 16usize,
        _ => return Err(AppError::bad_request("dirección de agente sFlow inválida")),
    };
    if pos + address_len + 20 > bytes.len() {
        return Err(AppError::bad_request("datagrama sFlow truncado"));
    }
    pos += address_len;
    // sub_agent_id, sequence_number, uptime, num_samples
    let _sub_agent = sflow_read_u32(bytes, &mut pos);
    let _sequence = sflow_read_u32(bytes, &mut pos);
    let _uptime = sflow_read_u32(bytes, &mut pos);
    let num_samples = sflow_read_u32(bytes, &mut pos)
        .ok_or_else(|| AppError::bad_request("datagrama sFlow truncado"))?;
    let mut flows = Vec::new();
    for _ in 0..num_samples.min(1000) {
        let Some(sample_type) = sflow_read_u32(bytes, &mut pos) else {
            break;
        };
        let Some(sample_len) = sflow_read_u32(bytes, &mut pos) else {
            break;
        };
        let sample_end = match pos.checked_add(sample_len as usize) {
            Some(end) if end <= bytes.len() => end,
            _ => break,
        };
        let enterprise = sample_type >> 12;
        let format = sample_type & 0x0fff;
        if enterprise == 0 && format == 1 {
            parse_sflow_flow_sample(&bytes[pos..sample_end], &mut flows);
        }
        pos = sample_end;
        if flows.len() >= 500 {
            break;
        }
    }
    Ok(flows)
}

async fn resolve_collector_company(
    state: &AppState,
    kind: &str,
    exporter: IpAddr,
    default_company: Option<&str>,
) -> AppResult<Option<String>> {
    let bound: Vec<String> = sqlx::query_scalar(
        "SELECT company_id FROM collector_bindings
         WHERE kind = $1 AND exporter_ip = $2 AND enabled = TRUE LIMIT 2",
    )
    .bind(kind)
    .bind(exporter.to_string())
    .fetch_all(&state.pool)
    .await?;
    if bound.len() > 1 {
        tracing::error!(
            exporter = %exporter,
            kind,
            "IP exportadora vinculada a varias empresas; datagrama descartado para evitar fuga entre tenants"
        );
        return Ok(None);
    }
    let Some(company_id) = bound
        .into_iter()
        .next()
        .or_else(|| default_company.map(str::to_string))
    else {
        tracing::warn!(exporter = %exporter, kind, "colector sin binding de empresa; datagrama descartado");
        return Ok(None);
    };
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
        .bind(&company_id)
        .fetch_one(&state.pool)
        .await?;
    if !exists {
        tracing::warn!(company_id = %company_id, kind, "empresa de colector inexistente; datagrama descartado");
        return Ok(None);
    }
    Ok(Some(company_id))
}

pub async fn process_sflow_datagram(
    state: &AppState,
    exporter: IpAddr,
    bytes: &[u8],
) -> AppResult<usize> {
    if bytes.is_empty() || bytes.len() > 65_535 {
        return Ok(0);
    }
    let flows = parse_sflow_datagram(bytes)?;
    if flows.is_empty() {
        return Ok(0);
    }
    let Some(company_id) = resolve_collector_company(
        state,
        "sflow",
        exporter,
        state.config.sflow_default_company.as_deref(),
    )
    .await?
    else {
        return Ok(0);
    };
    let flows = &flows[..flows.len().min(500)];
    let mut discovered: HashSet<String> = HashSet::new();
    for flow in flows {
        for ip in [&flow.src_ip, &flow.dst_ip] {
            if let Ok(parsed) = ip.parse::<IpAddr>() {
                if is_discoverable_flow_ip(parsed) {
                    discovered.insert(parsed.to_string());
                }
            }
        }
        let labels = json!({
            "collector": "sflow",
            "exporter": exporter.to_string(),
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "tcp_flags": flow.tcp_flags,
            "version": flow.version
        });
        insert_metric_sample(
            &state.pool,
            &company_id,
            None,
            "sflow",
            MetricInput {
                asset_id: None,
                source: "sflow".to_string(),
                metric_name: "sflow_bytes".to_string(),
                value: flow.bytes as f64,
                labels: labels.clone(),
            },
        )
        .await?;
        insert_metric_sample(
            &state.pool,
            &company_id,
            None,
            "sflow",
            MetricInput {
                asset_id: None,
                source: "sflow".to_string(),
                metric_name: "sflow_packets".to_string(),
                value: flow.packets as f64,
                labels,
            },
        )
        .await?;
    }
    for ip in discovered {
        if let Err(err) = record_discovered_asset(
            &state.pool,
            &company_id,
            DiscoveryInput {
                ip: ip.clone(),
                hostname: String::new(),
                source: "sflow".to_string(),
            },
        )
        .await
        {
            tracing::warn!(error = %err.message, company_id, %ip, "no se pudo registrar activo sFlow");
        }
    }
    Ok(flows.len())
}

pub fn spawn_sflow_listener(state: AppState, listen: String) {
    tokio::spawn(async move {
        let socket = match tokio::net::UdpSocket::bind(&listen).await {
            Ok(socket) => socket,
            Err(err) => {
                tracing::error!(error = %err, %listen, "no se pudo abrir el colector sFlow UDP");
                return;
            }
        };
        tracing::info!(%listen, "colector sFlow UDP escuchando");
        let mut buffer = vec![0u8; 65_535];
        loop {
            match socket.recv_from(&mut buffer).await {
                Ok((len, peer)) => {
                    if let Err(err) =
                        process_sflow_datagram(&state, peer.ip(), &buffer[..len]).await
                    {
                        tracing::warn!(error = %err, "datagrama sFlow descartado");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "error recibiendo sFlow");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Colector de SNMP traps v1/v2c por UDP
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ParsedSnmpTrap {
    pub version: &'static str,
    pub generic_trap: Option<i64>,
    pub specific_trap: Option<i64>,
    pub agent_addr: Option<String>,
    pub varbinds: Vec<(String, String)>,
}

fn snmp_value_to_string(value: &SnmpValue) -> String {
    if let Some(text) = value.as_text() {
        return text.chars().take(512).collect();
    }
    if let Some(number) = value.as_u64() {
        return number.to_string();
    }
    match value.tag {
        0x06 => decode_oid(&value.content),
        0x40 if value.content.len() == 4 => Ipv4Addr::new(
            value.content[0],
            value.content[1],
            value.content[2],
            value.content[3],
        )
        .to_string(),
        0x05 => "null".to_string(),
        _ => hex::encode(&value.content[..value.content.len().min(64)]),
    }
}

fn parse_snmp_varbind_list(list: &[u8]) -> AppResult<Vec<(String, String)>> {
    let mut vars = BerReader::new(list);
    let mut varbinds = Vec::new();
    while vars.pos < vars.data.len() {
        let varbind = vars.read_expected(0x30)?;
        let mut entry = BerReader::new(varbind);
        let oid = decode_oid(entry.read_expected(0x06)?);
        let (tag, content) = entry.read_tlv()?;
        let value = SnmpValue {
            tag,
            content: content.to_vec(),
        };
        varbinds.push((oid, snmp_value_to_string(&value)));
        if varbinds.len() >= 256 {
            break;
        }
    }
    Ok(varbinds)
}

pub fn parse_snmp_trap(bytes: &[u8]) -> AppResult<ParsedSnmpTrap> {
    let mut outer = BerReader::new(bytes);
    let message = outer.read_expected(0x30)?;
    let mut reader = BerReader::new(message);
    let version = decode_ber_int(reader.read_expected(0x02)?)?;
    let _community = reader.read_expected(0x04)?;
    let (pdu_tag, pdu) = reader.read_tlv()?;
    let mut pdu_reader = BerReader::new(pdu);
    match version {
        1 => {
            if pdu_tag != 0xA7 {
                return Err(AppError::bad_request("PDU de SNMPv2c trap inválida"));
            }
            pdu_reader.read_expected(0x02)?; // request-id
            pdu_reader.read_expected(0x02)?; // error-status
            pdu_reader.read_expected(0x02)?; // error-index
            let varlist = pdu_reader.read_expected(0x30)?;
            Ok(ParsedSnmpTrap {
                version: "v2c",
                generic_trap: None,
                specific_trap: None,
                agent_addr: None,
                varbinds: parse_snmp_varbind_list(varlist)?,
            })
        }
        0 => {
            if pdu_tag != 0xA4 {
                return Err(AppError::bad_request("PDU de SNMPv1 trap inválida"));
            }
            pdu_reader.read_expected(0x06)?; // enterprise OID
            let (agent_tag, agent_content) = pdu_reader.read_tlv()?;
            let agent_addr = if agent_tag == 0x40 && agent_content.len() == 4 {
                Some(
                    Ipv4Addr::new(
                        agent_content[0],
                        agent_content[1],
                        agent_content[2],
                        agent_content[3],
                    )
                    .to_string(),
                )
            } else {
                None
            };
            let generic_trap = decode_ber_int(pdu_reader.read_expected(0x02)?)?;
            let specific_trap = decode_ber_int(pdu_reader.read_expected(0x02)?)?;
            pdu_reader.read_expected(0x43)?; // timestamp
            let varlist = pdu_reader.read_expected(0x30)?;
            Ok(ParsedSnmpTrap {
                version: "v1",
                generic_trap: Some(generic_trap),
                specific_trap: Some(specific_trap),
                agent_addr,
                varbinds: parse_snmp_varbind_list(varlist)?,
            })
        }
        _ => Err(AppError::bad_request("versión de SNMP trap no soportada")),
    }
}

pub async fn process_snmp_trap_datagram(
    state: &AppState,
    exporter: IpAddr,
    bytes: &[u8],
) -> AppResult<usize> {
    if bytes.is_empty() || bytes.len() > 65_535 {
        return Ok(0);
    }
    let trap = parse_snmp_trap(bytes)?;
    let Some(company_id) = resolve_collector_company(
        state,
        "snmp_trap",
        exporter,
        state.config.snmp_trap_default_company.as_deref(),
    )
    .await?
    else {
        return Ok(0);
    };
    let joined = trap
        .varbinds
        .iter()
        .map(|(oid, value)| format!("{oid}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    let lower = joined.to_ascii_lowercase();
    let severity = if lower.contains("authenticationfailure")
        || lower.contains("linkdown")
        || lower.contains("coldstart")
        || lower.contains("warmstart")
    {
        "alta"
    } else if lower.contains("linkup") {
        "baja"
    } else {
        "media"
    };
    let input = TelemetryInput {
        asset_id: None,
        event_type: "snmp_trap".to_string(),
        process_name: format!("snmp_trap_{}", trap.version),
        command_line: String::new(),
        source_ip: exporter.to_string(),
        dest_ip: trap.agent_addr.clone().unwrap_or_default(),
        file_hash: String::new(),
        file_path: String::new(),
        user_name: String::new(),
        severity: severity.to_string(),
        raw: json!({
            "collector": "snmp_trap",
            "version": trap.version,
            "generic_trap": trap.generic_trap,
            "specific_trap": trap.specific_trap,
            "agent_addr": trap.agent_addr,
            "varbinds": trap.varbinds,
            "summary": joined.chars().take(4000).collect::<String>(),
            "raw_hex": hex::encode(&bytes[..bytes.len().min(1024)])
        }),
    };
    ingest_telemetry(state, &company_id, None, input).await?;
    Ok(1)
}

pub fn spawn_snmp_trap_listener(state: AppState, listen: String) {
    tokio::spawn(async move {
        let socket = match tokio::net::UdpSocket::bind(&listen).await {
            Ok(socket) => socket,
            Err(err) => {
                tracing::error!(error = %err, %listen, "no se pudo abrir el colector SNMP traps UDP");
                return;
            }
        };
        tracing::info!(%listen, "colector SNMP traps UDP escuchando");
        let mut buffer = vec![0u8; 65_535];
        loop {
            match socket.recv_from(&mut buffer).await {
                Ok((len, peer)) => {
                    if let Err(err) =
                        process_snmp_trap_datagram(&state, peer.ip(), &buffer[..len]).await
                    {
                        tracing::warn!(error = %err, "SNMP trap descartado");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "error recibiendo SNMP traps");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Bindings genéricos por IP exportadora para sFlow y SNMP traps
// ---------------------------------------------------------------------------

async fn list_bindings_for_kind(
    state: &AppState,
    company_id: &str,
    kind: &str,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(String, String, String, bool, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, name, exporter_ip, enabled, created_at
         FROM collector_bindings WHERE company_id = $1 AND kind = $2
         ORDER BY created_at DESC",
    )
    .bind(company_id)
    .bind(kind)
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

async fn create_binding_for_kind(
    state: &AppState,
    company_id: &str,
    kind: &str,
    payload: NetflowBindingInput,
) -> AppResult<(StatusCode, Json<Value>)> {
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
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(company_id)
    .bind(kind)
    .bind(name)
    .bind(&exporter_ip)
    .execute(&state.pool)
    .await;
    if let Err(err) = created {
        if err.to_string().contains("duplicate key") {
            return Err(AppError::conflict(format!(
                "ya existe un binding {kind} para esa IP exportadora"
            )));
        }
        return Err(err.into());
    }
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "exporter_ip": exporter_ip, "kind": kind, "enabled": true}),
        ),
    ))
}

async fn delete_binding_for_kind(
    state: &AppState,
    company_id: &str,
    kind: &str,
    binding_id: &str,
) -> AppResult<Json<Value>> {
    let affected = sqlx::query(
        "DELETE FROM collector_bindings WHERE id = $1 AND company_id = $2 AND kind = $3",
    )
    .bind(binding_id)
    .bind(company_id)
    .bind(kind)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found(format!("binding {kind} no encontrado")));
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn list_sflow_bindings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    list_bindings_for_kind(&state, &tenant.company_id, "sflow").await
}

pub async fn create_sflow_binding(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<NetflowBindingInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    create_binding_for_kind(&state, &tenant.company_id, "sflow", payload).await
}

pub async fn delete_sflow_binding(
    Path(binding_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    delete_binding_for_kind(&state, &tenant.company_id, "sflow", &binding_id).await
}

pub async fn list_snmp_trap_bindings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    list_bindings_for_kind(&state, &tenant.company_id, "snmp_trap").await
}

pub async fn create_snmp_trap_binding(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<NetflowBindingInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    create_binding_for_kind(&state, &tenant.company_id, "snmp_trap", payload).await
}

pub async fn delete_snmp_trap_binding(
    Path(binding_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    delete_binding_for_kind(&state, &tenant.company_id, "snmp_trap", &binding_id).await
}

// ---------------------------------------------------------------------------

pub async fn list_collector_status(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let snmp_targets: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM snmp_targets WHERE company_id = $1 AND enabled = TRUE",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let netflow_bindings: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM collector_bindings
         WHERE company_id = $1 AND kind = 'netflow' AND enabled = TRUE",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let recent_netflow: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM metric_samples
         WHERE company_id = $1 AND source = 'netflow' AND created_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let recent_snmp: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM metric_samples
         WHERE company_id = $1 AND source = 'snmp' AND created_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let syslog_bindings: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM collector_bindings
         WHERE company_id = $1 AND kind = 'syslog' AND enabled = TRUE",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let recent_syslog: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM telemetry_events
         WHERE company_id = $1 AND event_type = 'syslog' AND created_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let sflow_bindings: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM collector_bindings
         WHERE company_id = $1 AND kind = 'sflow' AND enabled = TRUE",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let recent_sflow: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM metric_samples
         WHERE company_id = $1 AND source = 'sflow' AND created_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let snmp_trap_bindings: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM collector_bindings
         WHERE company_id = $1 AND kind = 'snmp_trap' AND enabled = TRUE",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let recent_traps: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM telemetry_events
         WHERE company_id = $1 AND event_type = 'snmp_trap' AND created_at >= NOW() - INTERVAL '24 hours'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    Ok(Json(json!({
        "netflow_listener": state.config.netflow_listen.is_some(),
        "netflow_bindings": netflow_bindings,
        "snmp_targets": snmp_targets,
        "netflow_samples_24h": recent_netflow,
        "snmp_samples_24h": recent_snmp,
        "syslog_listener_udp": state.config.syslog_udp_listen.is_some(),
        "syslog_listener_tcp": state.config.syslog_tcp_listen.is_some(),
        "syslog_bindings": syslog_bindings,
        "syslog_events_24h": recent_syslog,
        "sflow_listener": state.config.sflow_listen.is_some(),
        "sflow_bindings": sflow_bindings,
        "sflow_samples_24h": recent_sflow,
        "snmp_trap_listener": state.config.snmp_trap_listen.is_some(),
        "snmp_trap_bindings": snmp_trap_bindings,
        "snmp_traps_24h": recent_traps
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_validation_limits_private_ranges() {
        assert_eq!(parse_ipv4_cidr("192.168.1.0/24").unwrap().len(), 256);
        assert_eq!(parse_ipv4_cidr("127.0.0.1/32").unwrap().len(), 1);
        assert!(parse_ipv4_cidr("8.8.8.0/24").is_err());
        assert!(parse_ipv4_cidr("10.0.0.0/16").is_err());
        assert!(parse_ipv4_cidr("192.168.1.0/33").is_err());
    }

    #[test]
    fn netflow_v5_parser_reads_flows() {
        let mut packet = vec![0u8; 24 + 48];
        packet[0..2].copy_from_slice(&5u16.to_be_bytes());
        packet[2..4].copy_from_slice(&1u16.to_be_bytes());
        let record = &mut packet[24..72];
        record[0..4].copy_from_slice(&[10, 0, 0, 5]);
        record[4..8].copy_from_slice(&[10, 0, 0, 9]);
        record[16..20].copy_from_slice(&7u32.to_be_bytes());
        record[20..24].copy_from_slice(&1234u32.to_be_bytes());
        record[32..34].copy_from_slice(&50000u16.to_be_bytes());
        record[34..36].copy_from_slice(&443u16.to_be_bytes());
        record[37] = 0x18;
        record[38] = 6;
        let flows = parse_netflow_packet(
            "127.0.0.1".parse().unwrap(),
            &packet,
            &mut NetflowTemplates::default(),
        )
        .unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].src_ip, "10.0.0.5");
        assert_eq!(flows[0].dst_ip, "10.0.0.9");
        assert_eq!(flows[0].dst_port, 443);
        assert_eq!(flows[0].packets, 7);
        assert_eq!(flows[0].bytes, 1234);
    }

    #[test]
    fn netflow_v9_template_and_data_records_are_parsed() {
        let exporter: IpAddr = "127.0.0.1".parse().unwrap();
        let fields: [(u16, u16); 8] = [
            (8, 4),
            (12, 4),
            (7, 2),
            (11, 2),
            (4, 1),
            (6, 1),
            (2, 4),
            (1, 4),
        ];
        let mut header = Vec::new();
        header.extend(9u16.to_be_bytes());
        header.extend(1u16.to_be_bytes());
        header.extend(0u32.to_be_bytes());
        header.extend(0u32.to_be_bytes());
        header.extend(0u32.to_be_bytes());
        header.extend(1u32.to_be_bytes());

        let template_len = 4 + 4 + fields.len() * 4;
        let mut template_set = Vec::new();
        template_set.extend(0u16.to_be_bytes());
        template_set.extend((template_len as u16).to_be_bytes());
        template_set.extend(256u16.to_be_bytes());
        template_set.extend((fields.len() as u16).to_be_bytes());
        for (field_type, field_len) in fields {
            template_set.extend(field_type.to_be_bytes());
            template_set.extend(field_len.to_be_bytes());
        }

        let record_len = 22usize;
        let mut data_set = Vec::new();
        data_set.extend(256u16.to_be_bytes());
        data_set.extend(((4 + record_len) as u16).to_be_bytes());
        data_set.extend([10, 0, 0, 1]);
        data_set.extend([10, 0, 0, 2]);
        data_set.extend(12345u16.to_be_bytes());
        data_set.extend(443u16.to_be_bytes());
        data_set.push(6);
        data_set.push(0x18);
        data_set.extend(9u32.to_be_bytes());
        data_set.extend(4096u32.to_be_bytes());

        let mut packet = header;
        packet.extend(template_set);
        packet.extend(data_set.clone());
        let mut templates = NetflowTemplates::default();
        let flows = parse_netflow_packet(exporter, &packet, &mut templates).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].version, 9);
        assert_eq!(flows[0].src_ip, "10.0.0.1");
        assert_eq!(flows[0].dst_ip, "10.0.0.2");
        assert_eq!(flows[0].src_port, 12345);
        assert_eq!(flows[0].dst_port, 443);
        assert_eq!(flows[0].packets, 9);
        assert_eq!(flows[0].bytes, 4096);
        assert_eq!(flows[0].tcp_flags, Some(0x18));

        // Reutiliza la plantilla cacheada sin volver a enviar el template flowset.
        let mut data_only = Vec::new();
        data_only.extend(9u16.to_be_bytes());
        data_only.extend(1u16.to_be_bytes());
        data_only.extend(0u32.to_be_bytes());
        data_only.extend(0u32.to_be_bytes());
        data_only.extend(1u32.to_be_bytes());
        data_only.extend(1u32.to_be_bytes());
        data_only.extend(data_set);
        let flows = parse_netflow_packet(exporter, &data_only, &mut templates).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].bytes, 4096);
    }

    #[test]
    fn ipfix_template_and_data_records_are_parsed() {
        let exporter: IpAddr = "127.0.0.1".parse().unwrap();
        let fields: [(u16, u16); 8] = [
            (8, 4),
            (12, 4),
            (7, 2),
            (11, 2),
            (4, 1),
            (6, 1),
            (2, 4),
            (1, 4),
        ];
        let template_len = 4 + 4 + fields.len() * 4;
        let mut template_set = Vec::new();
        template_set.extend(2u16.to_be_bytes());
        template_set.extend((template_len as u16).to_be_bytes());
        template_set.extend(256u16.to_be_bytes());
        template_set.extend((fields.len() as u16).to_be_bytes());
        for (field_type, field_len) in fields {
            template_set.extend(field_type.to_be_bytes());
            template_set.extend(field_len.to_be_bytes());
        }
        let record_len = 22usize;
        let mut data_set = Vec::new();
        data_set.extend(256u16.to_be_bytes());
        data_set.extend(((4 + record_len) as u16).to_be_bytes());
        data_set.extend([192, 168, 1, 10]);
        data_set.extend([192, 168, 1, 20]);
        data_set.extend(40000u16.to_be_bytes());
        data_set.extend(53u16.to_be_bytes());
        data_set.push(17);
        data_set.push(0);
        data_set.extend(3u32.to_be_bytes());
        data_set.extend(777u32.to_be_bytes());
        let total_len = 16 + template_set.len() + data_set.len();
        let mut packet = Vec::new();
        packet.extend(10u16.to_be_bytes());
        packet.extend((total_len as u16).to_be_bytes());
        packet.extend(0u32.to_be_bytes());
        packet.extend(1u32.to_be_bytes());
        packet.extend(42u32.to_be_bytes());
        packet.extend(template_set);
        packet.extend(data_set.clone());
        let mut templates = NetflowTemplates::default();
        let flows = parse_netflow_packet(exporter, &packet, &mut templates).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].version, 10);
        assert_eq!(flows[0].src_ip, "192.168.1.10");
        assert_eq!(flows[0].dst_ip, "192.168.1.20");
        assert_eq!(flows[0].src_port, 40000);
        assert_eq!(flows[0].dst_port, 53);
        assert_eq!(flows[0].protocol, 17);
        assert_eq!(flows[0].packets, 3);
        assert_eq!(flows[0].bytes, 777);

        // Plantilla expirada: el registro sin plantilla nueva se ignora.
        for entry in templates.entries.values_mut() {
            entry.refreshed_at = Instant::now() - NETFLOW_TEMPLATE_TTL - Duration::from_secs(1);
        }
        let mut expired_packet = Vec::new();
        expired_packet.extend(10u16.to_be_bytes());
        expired_packet.extend(((16 + data_set.len()) as u16).to_be_bytes());
        expired_packet.extend(0u32.to_be_bytes());
        expired_packet.extend(2u32.to_be_bytes());
        expired_packet.extend(42u32.to_be_bytes());
        expired_packet.extend(data_set);
        let flows = parse_netflow_packet(exporter, &expired_packet, &mut templates).unwrap();
        assert!(flows.is_empty());
    }

    #[test]
    fn discovery_fingerprints_service_banners_and_os_hints() {
        assert_eq!(service_name_for_port(22), "ssh");
        assert_eq!(service_name_for_port(443), "https");
        assert_eq!(service_name_for_port(5432), "postgresql");
        assert_eq!(service_name_for_port(9999), "tcp");
        let http = "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n";
        assert_eq!(
            parse_http_server(http).as_deref(),
            Some("Microsoft-IIS/10.0")
        );
        assert_eq!(sanitize_banner(b"  hola\r\nmundo\x07  "), "hola mundo");
        assert_eq!(
            fingerprint_os_hint(
                "ssh",
                "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
                "OpenSSH_9.6p1"
            ),
            Some("Ubuntu Linux".to_string())
        );
        assert_eq!(
            fingerprint_os_hint("http-alt", "", "Microsoft-IIS/10.0"),
            Some("Windows (IIS)".to_string())
        );
        assert_eq!(fingerprint_os_hint("http", "", "nginx"), None);
    }

    fn snmp_test_response(
        community: &str,
        request_id: i64,
        varbinds: &[(&[u64], u8, &[u8])],
    ) -> Vec<u8> {
        let mut list = Vec::new();
        for (oid, tag, value) in varbinds {
            let mut entry = ber_oid(oid);
            entry.extend(ber_tlv(*tag, value));
            list.extend(ber_tlv(0x30, &entry));
        }
        let var_list = ber_tlv(0x30, &list);
        let mut pdu_content = ber_integer(request_id);
        pdu_content.extend(ber_integer(0));
        pdu_content.extend(ber_integer(0));
        pdu_content.extend(var_list);
        let pdu = ber_tlv(0xA2, &pdu_content);
        let mut message = ber_integer(1);
        message.extend(ber_tlv(0x04, community.as_bytes()));
        message.extend(pdu);
        ber_tlv(0x30, &message)
    }

    #[tokio::test]
    async fn snmp_walk_reads_interface_table() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            for count in 1..=40 {
                let Ok((_, peer)) = server.recv_from(&mut buffer).await else {
                    break;
                };
                let response = match count {
                    1 => snmp_test_response(
                        "public",
                        1,
                        &[
                            (OID_SYS_NAME, 0x04, b"edge-switch"),
                            (OID_SYS_UPTIME, 0x43, &[0, 0, 0x10, 0]),
                        ],
                    ),
                    2 => snmp_test_response(
                        "public",
                        2,
                        &[
                            (
                                &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1],
                                0x04,
                                b"GigabitEthernet0/1",
                            ),
                            (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2], 0x04, b"Gi0/2"),
                        ],
                    ),
                    3 => snmp_test_response("public", 3, &[(OID_SYS_DESCR, 0x04, b"end-of-mib")]),
                    7 => snmp_test_response(
                        "public",
                        7,
                        &[
                            (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1], 0x02, &[1]),
                            (&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 2], 0x02, &[2]),
                        ],
                    ),
                    8 => snmp_test_response("public", 8, &[(OID_SYS_DESCR, 0x04, b"end-of-mib")]),
                    _ => snmp_test_response("public", count as i64, &[]),
                };
                if server.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        });
        let socket = open_snmp_socket("127.0.0.1", addr.port()).await.unwrap();
        let mut request_id = 10;
        let info = snmp_get_system_with_socket(&socket, "public", request_id)
            .await
            .unwrap();
        assert_eq!(info.sys_name, "edge-switch");
        assert_eq!(info.uptime_ticks, 4096);
        let interfaces = snmp_walk_interfaces(&socket, "public", &mut request_id).await;
        assert_eq!(interfaces.len(), 2);
        assert_eq!(interfaces[0].index, 1);
        assert_eq!(interfaces[0].name, "GigabitEthernet0/1");
        assert_eq!(interfaces[0].oper_status, Some(1));
        assert_eq!(interfaces[1].name, "Gi0/2");
        assert_eq!(interfaces[1].oper_status, Some(2));
        responder.abort();
    }

    #[test]
    fn snmp_response_decoder_reads_varbinds() {
        let mut varbinds = Vec::new();
        for (oid, value) in [
            (OID_SYS_DESCR, b"Linux switch".as_slice()),
            (OID_SYS_NAME, b"core-sw01".as_slice()),
        ] {
            let mut entry = ber_oid(oid);
            entry.extend(ber_tlv(0x04, value));
            varbinds.extend(ber_tlv(0x30, &entry));
        }
        let mut uptime_entry = ber_oid(OID_SYS_UPTIME);
        let mut ticks_content = vec![0u8];
        ticks_content.extend(12345u32.to_be_bytes().iter().skip(1));
        uptime_entry.extend(ber_tlv(0x43, &ticks_content));
        varbinds.extend(ber_tlv(0x30, &uptime_entry));
        let var_list = ber_tlv(0x30, &varbinds);
        let mut pdu = ber_integer(42);
        pdu.extend(ber_integer(0));
        pdu.extend(ber_integer(0));
        pdu.extend(var_list);
        let mut message = ber_integer(1);
        message.extend(ber_tlv(0x04, b"public"));
        message.extend(ber_tlv(0xA2, &pdu));
        let response = ber_tlv(0x30, &message);
        let values = parse_snmp_response(&response).unwrap();
        assert_eq!(values.len(), 3);
        assert_eq!(values[0].1.as_text().unwrap(), "Linux switch");
        assert_eq!(values[1].1.as_text().unwrap(), "core-sw01");
        assert_eq!(values[2].1.as_u64().unwrap(), 12345);
    }
    #[test]
    fn ipfix_ipv6_and_variable_length_fields_are_parsed() {
        let exporter: IpAddr = "127.0.0.1".parse().unwrap();
        let fields: [(u16, u16); 9] = [
            (27, 16),
            (28, 16),
            (7, 2),
            (11, 2),
            (4, 1),
            (6, 1),
            (2, 4),
            (1, 4),
            (82, 65535),
        ];
        let template_len = 4 + 4 + fields.len() * 4;
        let mut template_set = Vec::new();
        template_set.extend(2u16.to_be_bytes());
        template_set.extend((template_len as u16).to_be_bytes());
        template_set.extend(300u16.to_be_bytes());
        template_set.extend((fields.len() as u16).to_be_bytes());
        for (field_type, field_len) in fields {
            template_set.extend(field_type.to_be_bytes());
            template_set.extend(field_len.to_be_bytes());
        }
        let src: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
        let dst: std::net::Ipv6Addr = "fd00::2".parse().unwrap();
        let mut record = Vec::new();
        record.extend(src.octets());
        record.extend(dst.octets());
        record.extend(12345u16.to_be_bytes());
        record.extend(443u16.to_be_bytes());
        record.push(6);
        record.push(0x18);
        record.extend(5u32.to_be_bytes());
        record.extend(900u32.to_be_bytes());
        record.push(3); // variable-length prefix (< 255)
        record.extend(b"eth");
        let mut data_set = Vec::new();
        data_set.extend(300u16.to_be_bytes());
        data_set.extend(((4 + record.len()) as u16).to_be_bytes());
        data_set.extend(&record);
        let total_len = 16 + template_set.len() + data_set.len();
        let mut packet = Vec::new();
        packet.extend(10u16.to_be_bytes());
        packet.extend((total_len as u16).to_be_bytes());
        packet.extend(0u32.to_be_bytes());
        packet.extend(1u32.to_be_bytes());
        packet.extend(77u32.to_be_bytes());
        packet.extend(template_set);
        packet.extend(data_set);
        let mut templates = NetflowTemplates::default();
        let flows = parse_netflow_packet(exporter, &packet, &mut templates).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].src_ip, "fd00::1");
        assert_eq!(flows[0].dst_ip, "fd00::2");
        assert_eq!(flows[0].src_port, 12345);
        assert_eq!(flows[0].dst_port, 443);
        assert_eq!(flows[0].protocol, 6);
        assert_eq!(flows[0].tcp_flags, Some(0x18));
        assert_eq!(flows[0].packets, 5);
        assert_eq!(flows[0].bytes, 900);

        // Variable-length field encoded with the 0xFF + u16 long form.
        let mut long_record = Vec::new();
        long_record.extend(src.octets());
        long_record.extend(dst.octets());
        long_record.extend(1000u16.to_be_bytes());
        long_record.extend(53u16.to_be_bytes());
        long_record.push(17);
        long_record.push(0);
        long_record.extend(2u32.to_be_bytes());
        long_record.extend(120u32.to_be_bytes());
        long_record.extend([0xff, 0x00, 0x04]);
        long_record.extend(b"eth0");
        let mut long_data_set = Vec::new();
        long_data_set.extend(300u16.to_be_bytes());
        long_data_set.extend(((4 + long_record.len()) as u16).to_be_bytes());
        long_data_set.extend(&long_record);
        let total_len = 16 + long_data_set.len();
        let mut packet = Vec::new();
        packet.extend(10u16.to_be_bytes());
        packet.extend((total_len as u16).to_be_bytes());
        packet.extend(0u32.to_be_bytes());
        packet.extend(2u32.to_be_bytes());
        packet.extend(77u32.to_be_bytes());
        packet.extend(long_data_set);
        let flows = parse_netflow_packet(exporter, &packet, &mut templates).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].src_port, 1000);
        assert_eq!(flows[0].dst_port, 53);
        assert_eq!(flows[0].bytes, 120);
    }

    fn sflow_test_packet(protocol: u32, frame_length: u32, header: &[u8]) -> Vec<u8> {
        let mut record = Vec::new();
        record.extend(protocol.to_be_bytes());
        record.extend(frame_length.to_be_bytes());
        record.extend(4u32.to_be_bytes()); // stripped
        record.extend((header.len() as u32).to_be_bytes());
        record.extend(header);
        let mut sample = Vec::new();
        sample.extend(1u32.to_be_bytes()); // seq
        sample.extend(0u32.to_be_bytes()); // source_id
        sample.extend(1000u32.to_be_bytes()); // sampling_rate
        sample.extend(10u32.to_be_bytes()); // sample_pool
        sample.extend(0u32.to_be_bytes()); // drops
        sample.extend(1u32.to_be_bytes()); // input
        sample.extend(2u32.to_be_bytes()); // output
        sample.extend(1u32.to_be_bytes()); // num_records
        sample.extend(1u32.to_be_bytes()); // record type raw header
        sample.extend(((16 + header.len()) as u32).to_be_bytes());
        sample.extend(record);
        let mut packet = Vec::new();
        packet.extend(5u32.to_be_bytes());
        packet.extend(1u32.to_be_bytes());
        packet.extend([127, 0, 0, 1]);
        packet.extend(0u32.to_be_bytes());
        packet.extend(1u32.to_be_bytes());
        packet.extend(100u32.to_be_bytes());
        packet.extend(1u32.to_be_bytes());
        packet.extend(1u32.to_be_bytes()); // flow sample
        packet.extend((sample.len() as u32).to_be_bytes());
        packet.extend(sample);
        packet
    }

    #[test]
    fn sflow_v5_parses_ipv4_and_ipv6_raw_headers() {
        let mut eth_ipv4_tcp = vec![0u8; 14 + 20 + 20];
        eth_ipv4_tcp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut eth_ipv4_tcp[14..34];
        ip[0] = 0x45;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 0, 5]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 9]);
        let tcp = &mut eth_ipv4_tcp[34..54];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[13] = 0x18;
        let packet = sflow_test_packet(1, 74, &eth_ipv4_tcp);
        let flows = parse_sflow_datagram(&packet).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].src_ip, "10.0.0.5");
        assert_eq!(flows[0].dst_ip, "10.0.0.9");
        assert_eq!(flows[0].src_port, 50000);
        assert_eq!(flows[0].dst_port, 443);
        assert_eq!(flows[0].protocol, 6);
        assert_eq!(flows[0].tcp_flags, Some(0x18));
        assert_eq!(flows[0].bytes, 74);
        assert_eq!(flows[0].packets, 1);

        let mut ipv6_udp = vec![0u8; 40 + 8];
        ipv6_udp[0] = 0x60;
        ipv6_udp[6] = 17;
        let src: std::net::Ipv6Addr = "fd00::5".parse().unwrap();
        let dst: std::net::Ipv6Addr = "fd00::9".parse().unwrap();
        ipv6_udp[8..24].copy_from_slice(&src.octets());
        ipv6_udp[24..40].copy_from_slice(&dst.octets());
        ipv6_udp[40..42].copy_from_slice(&5353u16.to_be_bytes());
        ipv6_udp[42..44].copy_from_slice(&53u16.to_be_bytes());
        let packet = sflow_test_packet(12, 60, &ipv6_udp);
        let flows = parse_sflow_datagram(&packet).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].src_ip, "fd00::5");
        assert_eq!(flows[0].dst_ip, "fd00::9");
        assert_eq!(flows[0].src_port, 5353);
        assert_eq!(flows[0].dst_port, 53);
        assert_eq!(flows[0].protocol, 17);
    }

    fn trap_test_varbinds() -> Vec<u8> {
        let mut list = Vec::new();
        let mut oid_entry = ber_oid(&[1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0]);
        oid_entry.extend(ber_oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 3]));
        list.extend(ber_tlv(0x30, &oid_entry));
        let mut name_entry = ber_oid(OID_SYS_NAME);
        name_entry.extend(ber_tlv(0x04, b"edge-trap"));
        list.extend(ber_tlv(0x30, &name_entry));
        ber_tlv(0x30, &list)
    }

    #[test]
    fn snmp_traps_v1_and_v2c_are_parsed() {
        let mut v2_pdu = ber_integer(1);
        v2_pdu.extend(ber_integer(0));
        v2_pdu.extend(ber_integer(0));
        v2_pdu.extend(trap_test_varbinds());
        let mut v2_msg = ber_integer(1);
        v2_msg.extend(ber_tlv(0x04, b"public"));
        v2_msg.extend(ber_tlv(0xA7, &v2_pdu));
        let v2 = parse_snmp_trap(&ber_tlv(0x30, &v2_msg)).unwrap();
        assert_eq!(v2.version, "v2c");
        assert_eq!(v2.varbinds.len(), 2);
        assert_eq!(v2.varbinds[0].1, "1.3.6.1.6.3.1.1.5.3");
        assert_eq!(v2.varbinds[1].1, "edge-trap");

        let mut v1_pdu = ber_oid(&[1, 3, 6, 1, 4, 1, 8072]);
        v1_pdu.extend(ber_tlv(0x40, &[192, 168, 1, 1]));
        v1_pdu.extend(ber_integer(2));
        v1_pdu.extend(ber_integer(0));
        v1_pdu.extend(ber_tlv(0x43, &[0, 0, 0, 42]));
        v1_pdu.extend(trap_test_varbinds());
        let mut v1_msg = ber_integer(0);
        v1_msg.extend(ber_tlv(0x04, b"public"));
        v1_msg.extend(ber_tlv(0xA4, &v1_pdu));
        let v1 = parse_snmp_trap(&ber_tlv(0x30, &v1_msg)).unwrap();
        assert_eq!(v1.version, "v1");
        assert_eq!(v1.generic_trap, Some(2));
        assert_eq!(v1.agent_addr.as_deref(), Some("192.168.1.1"));
        assert_eq!(v1.varbinds.len(), 2);
    }

    #[test]
    fn snmpv3_auth_messages_sign_and_verify() {
        let engine_id = b"\x80\x00\x1f\x88\x04test";
        let protocol = SnmpV3AuthProtocol::Sha1;
        let key = localize_snmp_v3_key(protocol, "authpass123", engine_id);
        assert_eq!(key.len(), 20);
        assert_eq!(
            localize_snmp_v3_key(SnmpV3AuthProtocol::Md5, "authpass123", engine_id).len(),
            16
        );
        let message = encode_snmp_v3_message(
            engine_id,
            7,
            123,
            "monitor",
            Some((protocol, &key)),
            true,
            55,
            0xA0,
            55,
            0,
            0,
            &[OID_SYS_NAME],
        );
        let parsed = parse_snmp_v3_response(&message, Some((protocol, &key))).unwrap();
        assert_eq!(parsed.engine_id, engine_id);
        assert_eq!(parsed.engine_boots, 7);
        assert_eq!(parsed.engine_time, 123);
        assert_eq!(parsed.pdu_tag, 0xA0);
        let mut tampered = message.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(parse_snmp_v3_response(&tampered, Some((protocol, &key))).is_err());
    }

    #[tokio::test]
    async fn snmpv3_discovery_and_auth_request_work_against_udp_mock() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let engine_id = b"\x80\x00\x1f\x88\x04mock".to_vec();
        let protocol = SnmpV3AuthProtocol::Sha1;
        let password = "authpass123".to_string();
        let key = localize_snmp_v3_key(protocol, &password, &engine_id);
        let server_engine = engine_id.clone();
        let server_key = key.clone();
        let responder = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            // Discovery request -> Report with engineID.
            let (_, peer) = server.recv_from(&mut buffer).await.unwrap();
            let report = encode_snmp_v3_message(
                &server_engine,
                3,
                500,
                "",
                None,
                false,
                1,
                0xA8,
                1,
                0,
                0,
                &[&[1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0]],
            );
            server.send_to(&report, peer).await.unwrap();
            // Authenticated GetRequest -> verify HMAC and answer with GetResponse.
            let (len, peer) = server.recv_from(&mut buffer).await.unwrap();
            let request =
                parse_snmp_v3_response(&buffer[..len], Some((protocol, &server_key))).unwrap();
            assert_eq!(request.pdu_tag, 0xA0);
            let mut varbinds = Vec::new();
            let mut entry = ber_oid(OID_SYS_NAME);
            entry.extend(ber_tlv(0x04, b"v3-switch"));
            varbinds.extend(ber_tlv(0x30, &entry));
            let mut pdu = ber_integer(2);
            pdu.extend(ber_integer(0));
            pdu.extend(ber_integer(0));
            pdu.extend(ber_tlv(0x30, &varbinds));
            let mut scoped = ber_tlv(0x04, &server_engine);
            scoped.extend(ber_tlv(0x04, &[]));
            scoped.extend(ber_tlv(0xA2, &pdu));
            let mut global = ber_integer(2);
            global.extend(ber_integer(65507));
            global.extend(ber_tlv(0x04, &[0x05]));
            global.extend(ber_integer(3));
            let mut usm = ber_tlv(0x04, &server_engine);
            usm.extend(ber_integer(3));
            usm.extend(ber_integer(500));
            usm.extend(ber_tlv(0x04, b"monitor"));
            usm.extend(ber_tlv(0x04, SNMP_V3_AUTH_MARKER));
            usm.extend(ber_tlv(0x04, &[]));
            let mut msg = ber_integer(3);
            msg.extend(ber_tlv(0x30, &global));
            msg.extend(ber_tlv(0x04, &ber_tlv(0x30, &usm)));
            msg.extend(ber_tlv(0x30, &scoped));
            let mut response = ber_tlv(0x30, &msg);
            let pos = response
                .windows(SNMP_V3_AUTH_MARKER.len())
                .position(|window| window == SNMP_V3_AUTH_MARKER)
                .unwrap();
            for byte in &mut response[pos..pos + 12] {
                *byte = 0;
            }
            let digest = snmp_hmac(protocol, &server_key, &response);
            response[pos..pos + 12].copy_from_slice(&digest[..12]);
            server.send_to(&response, peer).await.unwrap();
        });
        let socket = open_snmp_socket("127.0.0.1", addr.port()).await.unwrap();
        let (discovered_engine, boots, time) = snmp_v3_discover(&socket, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(discovered_engine, engine_id);
        assert_eq!(boots, 3);
        assert_eq!(time, 500);
        let key = localize_snmp_v3_key(protocol, &password, &discovered_engine);
        let mut session = SnmpV3Session {
            username: "monitor".to_string(),
            protocol,
            key,
            authenticated: true,
            engine_id: discovered_engine,
            engine_boots: boots,
            engine_time: time,
        };
        let values = snmp_v3_exchange(&socket, &mut session, 0xA0, 0, 0, &[OID_SYS_NAME])
            .await
            .unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0, "1.3.6.1.2.1.1.5.0");
        assert_eq!(values[0].1.as_text().unwrap(), "v3-switch");
        responder.await.unwrap();
    }
}
