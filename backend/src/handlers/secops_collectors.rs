#![allow(clippy::type_complexity)]

use super::secops::short_id;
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
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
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
                    Ok(Ok(_stream)) => Some((ip, port)),
                    _ => None,
                }
            });
        }
    }
    let mut found: BTreeMap<Ipv4Addr, Vec<u16>> = BTreeMap::new();
    while let Some(result) = set.join_next().await {
        if let Ok(Some((ip, port))) = result {
            found.entry(ip).or_default().push(port);
        }
    }
    let services: Vec<Value> = found
        .into_iter()
        .map(|(ip, mut ports)| {
            ports.sort_unstable();
            ports.dedup();
            json!({"ip": ip.to_string(), "ports": ports})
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
                let _ = insert_metric_sample(
                    &state.pool,
                    &company_id,
                    None,
                    "scan",
                    MetricInput {
                        asset_id: None,
                        source: "scan".to_string(),
                        metric_name: "open_ports".to_string(),
                        value: port_count,
                        labels: json!({"ip": ip, "ports": open_ports}),
                    },
                )
                .await;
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

fn encode_snmp_get(community: &str, request_id: i64, oids: &[&[u64]]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut entry = ber_oid(oid);
        entry.extend(ber_tlv(0x05, &[]));
        varbinds.extend(ber_tlv(0x30, &entry));
    }
    let var_list = ber_tlv(0x30, &varbinds);
    let mut pdu_content = ber_integer(request_id);
    pdu_content.extend(ber_integer(0));
    pdu_content.extend(ber_integer(0));
    pdu_content.extend(var_list);
    let pdu = ber_tlv(0xA0, &pdu_content);
    let mut message = ber_integer(1);
    message.extend(ber_tlv(0x04, community.as_bytes()));
    message.extend(pdu);
    ber_tlv(0x30, &message)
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

struct SnmpInfo {
    sys_descr: String,
    sys_name: String,
    uptime_ticks: u64,
}

async fn snmp_get_system(host: &str, port: u16, community: &str) -> AppResult<SnmpInfo> {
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
    let request_id = Utc::now().timestamp_micros() & 0x7fff_ffff;
    let packet = encode_snmp_get(
        community,
        request_id,
        &[OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_UPTIME],
    );
    socket
        .send(&packet)
        .await
        .map_err(|err| AppError::service_unavailable(format!("error enviando SNMP: {err}")))?;
    let mut buffer = vec![0u8; 4096];
    let len = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buffer))
        .await
        .map_err(|_| AppError::service_unavailable("timeout esperando respuesta SNMP"))?
        .map_err(|err| AppError::service_unavailable(format!("error recibiendo SNMP: {err}")))?;
    let values = parse_snmp_response(&buffer[..len])?;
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

async fn poll_snmp_row(
    state: &AppState,
    target_id: &str,
    company_id: &str,
    host: &str,
    port: i32,
    community_enc: &str,
    asset_id: Option<&str>,
) -> AppResult<Value> {
    let community = match decrypt_secret(community_enc) {
        Ok(value) => value,
        Err(err) => {
            let message = format!("no se pudo descifrar comunidad SNMP: {err}");
            sqlx::query(
                "UPDATE snmp_targets SET last_polled_at = NOW(), last_status = 'error', last_error = $2
                 WHERE id = $1",
            )
            .bind(target_id)
            .bind(&message)
            .execute(&state.pool)
            .await?;
            return Ok(json!({"ok": false, "error": message}));
        }
    };
    let result = snmp_get_system(host, port.clamp(1, 65535) as u16, &community).await;
    match result {
        Ok(info) => {
            let labels = json!({
                "host": host,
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
            if let Ok(ip) = host.parse::<IpAddr>() {
                let _ = record_discovered_asset(
                    &state.pool,
                    company_id,
                    DiscoveryInput {
                        ip: ip.to_string(),
                        hostname: info.sys_name.clone(),
                        source: "snmp".to_string(),
                    },
                )
                .await;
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
                "sys_name": info.sys_name, "sys_descr": info.sys_descr,
                "uptime_ticks": info.uptime_ticks
            }))
        }
        Err(err) => {
            let message = err.to_string();
            let _ = insert_metric_sample(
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
            .await;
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
    pub community: String,
    #[serde(default)]
    pub interval_seconds: Option<i32>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub asset_id: Option<String>,
}

pub async fn list_snmp_targets(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        String,
        i32,
        String,
        i32,
        bool,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<String>,
        Option<String>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, name, host, port, version, interval_seconds, enabled, asset_id,
                last_polled_at, last_status, last_error, created_at
         FROM snmp_targets WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    name,
                    host,
                    port,
                    version,
                    interval_seconds,
                    enabled,
                    asset_id,
                    last_polled_at,
                    last_status,
                    last_error,
                    created_at,
                )| {
                    json!({
                        "id": id, "name": name, "host": host, "port": port,
                        "version": version, "interval_seconds": interval_seconds,
                        "enabled": enabled, "asset_id": asset_id, "community_set": true,
                        "last_polled_at": last_polled_at, "last_status": last_status,
                        "last_error": last_error, "created_at": created_at
                    })
                },
            )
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
    let community = payload.community.trim();
    if community.is_empty() || community.chars().count() > 200 {
        return Err(AppError::bad_request("community SNMP obligatoria"));
    }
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
    let community_enc =
        encrypt_secret(community).map_err(|err| AppError::internal(format!("cifrado: {err}")))?;
    let asset_id = payload
        .asset_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let id = short_id("SNM");
    let inserted = sqlx::query(
        "INSERT INTO snmp_targets
            (id, company_id, name, host, port, community_enc, interval_seconds, enabled, asset_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(host)
    .bind(port)
    .bind(&community_enc)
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
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "snmp.target_created",
        "snmp_target",
        &id,
        json!({"host": host, "port": port}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id, "name": name, "host": host, "port": port, "version": "2c",
            "interval_seconds": interval, "enabled": enabled, "asset_id": asset_id,
            "community_set": true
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
    let row: Option<(String, String, i32, String, Option<String>)> = sqlx::query_as(
        "SELECT company_id, host, port, community_enc, asset_id
         FROM snmp_targets WHERE id = $1 AND company_id = $2",
    )
    .bind(&target_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((company_id, host, port, community_enc, asset_id)) = row else {
        return Err(AppError::not_found("objetivo SNMP no encontrado"));
    };
    Ok(Json(
        poll_snmp_row(
            &state,
            &target_id,
            &company_id,
            &host,
            port,
            &community_enc,
            asset_id.as_deref(),
        )
        .await?,
    ))
}

pub async fn run_snmp_polls(state: &AppState) -> AppResult<Value> {
    let rows: Vec<(String, String, String, i32, String, Option<String>)> = sqlx::query_as(
        "SELECT id, company_id, host, port, community_enc, asset_id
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
    for (id, company_id, host, port, community_enc, asset_id) in rows {
        polled += 1;
        match poll_snmp_row(
            state,
            &id,
            &company_id,
            &host,
            port,
            &community_enc,
            asset_id.as_deref(),
        )
        .await
        {
            Ok(value) if value["ok"] == true => ok += 1,
            Ok(_) => {}
            Err(err) => tracing::warn!(target_id = %id, error = %err, "falló poll SNMP"),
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
            let min_len: usize = fields.iter().map(|(_, len)| usize::from(*len)).sum();
            if min_len == 0 || fields.iter().any(|(_, len)| *len == 65535) {
                continue;
            }
            let mut pos = 0usize;
            while pos + min_len <= set.len() {
                let mut src_ip = String::new();
                let mut dst_ip = String::new();
                let mut src_port = 0u16;
                let mut dst_port = 0u16;
                let mut protocol = 0u8;
                let mut tcp_flags = None;
                let mut packets = 0u64;
                let mut bytes_count = 0u64;
                let mut cursor = pos;
                for (field_type, field_len) in &fields {
                    let len = usize::from(*field_len);
                    if cursor + len > set.len() {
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
                        _ => {}
                    }
                    cursor += len;
                }
                if cursor <= pos {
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
                    if flows.len() >= 500 {
                        break;
                    }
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
        let _ = record_discovered_asset(
            &state.pool,
            &company_id,
            DiscoveryInput {
                ip,
                hostname: String::new(),
                source: "netflow".to_string(),
            },
        )
        .await;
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
    Ok(Json(json!({
        "netflow_listener": state.config.netflow_listen.is_some(),
        "netflow_bindings": netflow_bindings,
        "snmp_targets": snmp_targets,
        "netflow_samples_24h": recent_netflow,
        "snmp_samples_24h": recent_snmp,
        "syslog_listener_udp": state.config.syslog_udp_listen.is_some(),
        "syslog_listener_tcp": state.config.syslog_tcp_listen.is_some(),
        "syslog_bindings": syslog_bindings,
        "syslog_events_24h": recent_syslog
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
}
