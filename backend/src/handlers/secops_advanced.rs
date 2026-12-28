#![allow(clippy::type_complexity)]

use super::secops::{
    block_ip_public, create_soc_incident, execute_hunt, record_action, short_id, HardeningInput,
    HuntQuery,
};
use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::Duration;

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn sign_evidence(secret: &str, bytes: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(bytes);
    format!("hmac-sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub(crate) async fn record_custody_event(
    pool: &PgPool,
    collection_id: &str,
    company_id: &str,
    action: &str,
    actor_id: Option<&str>,
    details: Value,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO forensic_custody_events
            (id, collection_id, company_id, action, actor_id, details)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(short_id("CUS"))
    .bind(collection_id)
    .bind(company_id)
    .bind(action)
    .bind(actor_id)
    .bind(details)
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn upsert_hardening(
    pool: &PgPool,
    company_id: &str,
    asset_id: &str,
    findings: &[HardeningInput],
) -> AppResult<()> {
    for finding in findings {
        if finding.check_name.trim().is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO hardening_findings
                (id, company_id, asset_id, check_name, status, severity, detail, recommendation)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (asset_id, check_name) DO UPDATE
             SET status = EXCLUDED.status, severity = EXCLUDED.severity,
                 detail = EXCLUDED.detail, recommendation = EXCLUDED.recommendation,
                 created_at = NOW()",
        )
        .bind(short_id("HRD"))
        .bind(company_id)
        .bind(asset_id)
        .bind(finding.check_name.trim())
        .bind(finding.status.trim())
        .bind(finding.severity.trim())
        .bind(finding.detail.trim())
        .bind(finding.recommendation.trim())
        .execute(pool)
        .await?;
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MetricInput {
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub source: String,
    pub metric_name: String,
    pub value: f64,
    #[serde(default)]
    pub labels: Value,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DiscoveryInput {
    pub ip: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub source: String,
}

pub(crate) fn with_discovery_source(input: &DiscoveryInput, source: &str) -> DiscoveryInput {
    let mut out = input.clone();
    if out.source.trim().is_empty() {
        out.source = source.to_string();
    }
    out
}

pub(crate) async fn record_discovered_asset(
    pool: &PgPool,
    company_id: &str,
    input: DiscoveryInput,
) -> AppResult<String> {
    let ip = input.ip.trim();
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(AppError::bad_request("ip de activo descubierto inválida"));
    }
    let hostname = input.hostname.trim().to_lowercase();
    if hostname.chars().count() > 255 {
        return Err(AppError::bad_request("hostname inválido"));
    }
    let source = if input.source.trim().is_empty() {
        "manual".to_string()
    } else {
        input.source.trim().to_lowercase()
    };
    let id = short_id("DSC");
    let returned_id: String = sqlx::query_scalar(
        "INSERT INTO discovered_assets (id, company_id, ip, hostname, source)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (company_id, ip) DO UPDATE
         SET hostname = CASE WHEN EXCLUDED.hostname <> '' THEN EXCLUDED.hostname
                             ELSE discovered_assets.hostname END,
             source = EXCLUDED.source,
             last_seen = NOW()
         RETURNING id",
    )
    .bind(&id)
    .bind(company_id)
    .bind(ip)
    .bind(&hostname)
    .bind(&source)
    .fetch_one(pool)
    .await?;
    Ok(returned_id)
}

pub(crate) async fn insert_metric_sample(
    pool: &PgPool,
    company_id: &str,
    default_asset: Option<&str>,
    default_source: &str,
    input: MetricInput,
) -> AppResult<()> {
    let metric_name = input.metric_name.trim();
    if metric_name.is_empty() || metric_name.chars().count() > 120 {
        return Err(AppError::bad_request("metric_name obligatorio (máx. 120)"));
    }
    if !input.value.is_finite() {
        return Err(AppError::bad_request("value debe ser un número finito"));
    }
    let source = if input.source.trim().is_empty() {
        default_source.to_string()
    } else {
        input.source.trim().to_lowercase()
    };
    if source.chars().count() > 40 {
        return Err(AppError::bad_request("source inválido"));
    }
    let asset_id = match input
        .asset_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(requested) => {
            let belongs: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id = $1 AND company_id = $2)",
            )
            .bind(requested)
            .bind(company_id)
            .fetch_one(pool)
            .await?;
            if !belongs {
                return Err(AppError::not_found("activo no encontrado"));
            }
            Some(requested.to_string())
        }
        None => default_asset.map(str::to_string),
    };
    let labels = if input.labels.is_object() {
        input.labels
    } else {
        json!({})
    };
    sqlx::query(
        "INSERT INTO metric_samples
            (id, company_id, asset_id, source, metric_name, value, labels)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(short_id("MSM"))
    .bind(company_id)
    .bind(asset_id)
    .bind(source)
    .bind(metric_name)
    .bind(input.value)
    .bind(labels)
    .execute(pool)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Cadena de custodia forense
// ---------------------------------------------------------------------------

pub async fn list_forensics(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        "SELECT id, incident_id, asset_id, status, artifacts_hash, signature, created_at, completed_at
         FROM forensic_collections
         WHERE company_id = $1
         ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    incident_id,
                    asset_id,
                    status,
                    artifacts_hash,
                    signature,
                    created_at,
                    completed_at,
                )| {
                    json!({
                        "id": id, "incident_id": incident_id, "asset_id": asset_id,
                        "status": status, "artifacts_hash": artifacts_hash,
                        "signature": signature, "created_at": created_at,
                        "completed_at": completed_at
                    })
                },
            )
            .collect(),
    ))
}

pub async fn list_forensic_custody(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM forensic_collections WHERE id = $1 AND company_id = $2)",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !exists {
        return Err(AppError::not_found("recolección forense no encontrada"));
    }
    let rows: Vec<(String, String, Option<String>, Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, action, actor_id, details, created_at
         FROM forensic_custody_events
         WHERE collection_id = $1 AND company_id = $2
         ORDER BY created_at",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "collection_id": collection_id,
        "events": rows.into_iter().map(|(id, action, actor_id, details, created_at)| {
            json!({"id": id, "action": action, "actor_id": actor_id, "details": details, "created_at": created_at})
        }).collect::<Vec<_>>()
    })))
}

#[derive(Debug, Deserialize)]
pub struct CustodyAction {
    pub action: String,
    #[serde(default)]
    pub details: Value,
}

pub async fn append_forensic_custody(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CustodyAction>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM forensic_collections WHERE id = $1 AND company_id = $2)",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !exists {
        return Err(AppError::not_found("recolección forense no encontrada"));
    }
    let action = payload.action.trim().to_lowercase();
    if !matches!(
        action.as_str(),
        "accessed" | "exported" | "verified" | "transferred" | "note"
    ) {
        return Err(AppError::bad_request(
            "action inválida; usa accessed, exported, verified, transferred o note",
        ));
    }
    record_custody_event(
        &state.pool,
        &collection_id,
        &tenant.company_id,
        &action,
        Some(&tenant.user_id),
        payload.details,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"ok": true, "collection_id": collection_id, "action": action})),
    ))
}

pub async fn verify_forensics(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let row: Option<(
        String,
        Value,
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        "SELECT status, artifacts, artifacts_hash, signature, completed_at
         FROM forensic_collections WHERE id = $1 AND company_id = $2",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((status, artifacts, stored_hash, stored_signature, completed_at)) = row else {
        return Err(AppError::not_found("recolección forense no encontrada"));
    };
    let bytes = serde_json::to_vec(&artifacts).unwrap_or_default();
    let computed_hash = sha256_hex(&bytes);
    let computed_signature = sign_evidence(&state.config.jwt_secret, &bytes);
    let hash_matches = stored_hash.as_deref() == Some(computed_hash.as_str());
    let signature_valid = stored_signature.as_deref() == Some(computed_signature.as_str());
    let intact = status == "completed" && hash_matches && signature_valid;
    let _ = record_custody_event(
        &state.pool,
        &collection_id,
        &tenant.company_id,
        "verified",
        Some(&tenant.user_id),
        json!({"intact": intact, "hash_matches": hash_matches, "signature_valid": signature_valid}),
    )
    .await;
    Ok(Json(json!({
        "collection_id": collection_id,
        "status": status,
        "intact": intact,
        "hash_matches": hash_matches,
        "signature_valid": signature_valid,
        "stored_hash": stored_hash,
        "computed_hash": computed_hash,
        "stored_signature": stored_signature,
        "completed_at": completed_at
    })))
}

pub async fn forensic_manifest(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let row: Option<(
        String,
        Option<String>,
        Option<String>,
        String,
        Value,
        Option<String>,
        Option<String>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        "SELECT id, incident_id, asset_id, status, artifacts, artifacts_hash, signature,
                    created_at, completed_at
         FROM forensic_collections WHERE id = $1 AND company_id = $2",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((
        id,
        incident_id,
        asset_id,
        status,
        artifacts,
        hash,
        signature,
        created_at,
        completed_at,
    )) = row
    else {
        return Err(AppError::not_found("recolección forense no encontrada"));
    };
    let events: Vec<(String, String, Option<String>, Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, action, actor_id, details, created_at
         FROM forensic_custody_events WHERE collection_id = $1 AND company_id = $2
         ORDER BY created_at",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    record_custody_event(
        &state.pool,
        &collection_id,
        &tenant.company_id,
        "exported",
        Some(&tenant.user_id),
        json!({"format": "manifest"}),
    )
    .await?;
    Ok(Json(json!({
        "collection": {
            "id": id, "incident_id": incident_id, "asset_id": asset_id, "status": status,
            "artifacts": artifacts, "artifacts_hash": hash, "signature": signature,
            "created_at": created_at, "completed_at": completed_at
        },
        "custody": events.into_iter().map(|(id, action, actor_id, details, created_at)| {
            json!({"id": id, "action": action, "actor_id": actor_id, "details": details, "created_at": created_at})
        }).collect::<Vec<_>>(),
        "exported_at": Utc::now(),
        "exported_by": tenant.user_id
    })))
}

// ---------------------------------------------------------------------------
// Hunting programado
// ---------------------------------------------------------------------------

pub(crate) fn normalize_hunt_frequency(value: Option<&str>) -> AppResult<Option<String>> {
    match value.map(|v| v.trim().to_lowercase()) {
        None => Ok(None),
        Some(v) if v.is_empty() || v == "none" => Ok(None),
        Some(v) if matches!(v.as_str(), "daily" | "weekly" | "monthly") => Ok(Some(v)),
        Some(_) => Err(AppError::bad_request(
            "schedule_frequency inválida; usa daily, weekly o monthly",
        )),
    }
}

pub(crate) fn frequency_seconds(frequency: Option<&str>) -> i64 {
    match frequency {
        Some("daily") => 86_400,
        Some("weekly") => 604_800,
        Some("monthly") => 2_592_000,
        _ => 0,
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateHunt {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub schedule_frequency: Option<String>,
    #[serde(default)]
    pub alert_on_results: Option<bool>,
}

pub async fn update_saved_hunt(
    Path(hunt_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UpdateHunt>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let row: Option<(Option<String>, bool, bool)> = sqlx::query_as(
        "SELECT schedule_frequency, enabled, alert_on_results
         FROM saved_hunts WHERE id = $1 AND company_id = $2",
    )
    .bind(&hunt_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((current_frequency, current_enabled, current_alert)) = row else {
        return Err(AppError::not_found("búsqueda guardada no encontrada"));
    };
    let frequency = match payload.schedule_frequency {
        Some(value) => normalize_hunt_frequency(Some(&value))?,
        None => current_frequency,
    };
    let enabled = payload.enabled.unwrap_or(current_enabled);
    let alert_on_results = payload.alert_on_results.unwrap_or(current_alert);
    sqlx::query(
        "UPDATE saved_hunts
         SET schedule_frequency = $1, enabled = $2, alert_on_results = $3,
             next_run_at = CASE WHEN $1::text IS NULL THEN NULL
                                ELSE COALESCE(next_run_at, NOW()) + $4 * INTERVAL '1 second' END
         WHERE id = $5 AND company_id = $6",
    )
    .bind(&frequency)
    .bind(enabled)
    .bind(alert_on_results)
    .bind(frequency_seconds(frequency.as_deref()))
    .bind(&hunt_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?;
    Ok(Json(json!({
        "id": hunt_id, "schedule_frequency": frequency, "enabled": enabled,
        "alert_on_results": alert_on_results
    })))
}

async fn create_hunt_alert(
    state: &AppState,
    company_id: &str,
    hunt_name: &str,
    events: &[Value],
) -> AppResult<Option<String>> {
    if events.is_empty() {
        return Ok(None);
    }
    let content: String = serde_json::to_string(events)
        .unwrap_or_else(|_| "[]".to_string())
        .chars()
        .take(8000)
        .collect();
    let incident_id = create_soc_incident(
        state,
        company_id,
        &format!("[HUNT] Resultados para hipótesis: {hunt_name}"),
        &format!(
            "La búsqueda guardada '{hunt_name}' encontró {} eventos.",
            events.len()
        ),
        "media",
        vec!["hunt".to_string(), "threat_hunting".to_string()],
        "hunt_result",
        &format!("Eventos coincidentes para la hipótesis '{hunt_name}'"),
        &content,
        "sospechoso",
        0.6,
        "coincidencia con hipótesis programada de threat hunting",
        None,
        None,
        false,
    )
    .await?;
    Ok(Some(incident_id))
}

pub async fn run_saved_hunt_now(
    Path(hunt_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let row: Option<(String, Value, bool)> = sqlx::query_as(
        "SELECT name, query, alert_on_results FROM saved_hunts
         WHERE id = $1 AND company_id = $2",
    )
    .bind(&hunt_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((name, query_value, alert_on_results)) = row else {
        return Err(AppError::not_found("búsqueda guardada no encontrada"));
    };
    let query: HuntQuery = serde_json::from_value(query_value)
        .map_err(|_| AppError::bad_request("query guardada inválida"))?;
    let events = execute_hunt(&state, &tenant.company_id, &query).await?;
    sqlx::query("UPDATE saved_hunts SET last_run_at = NOW() WHERE id = $1 AND company_id = $2")
        .bind(&hunt_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?;
    let incident_id = if alert_on_results {
        create_hunt_alert(&state, &tenant.company_id, &name, &events).await?
    } else {
        None
    };
    crate::services::outbound::dispatch_event(
        &state,
        &tenant.company_id,
        "hunt.completed",
        json!({"hunt_id": hunt_id, "name": name, "count": events.len(), "incident_id": incident_id}),
    )
    .await;
    Ok(Json(
        json!({"count": events.len(), "events": events, "incident_id": incident_id}),
    ))
}

pub async fn run_due_hunts(state: &AppState) -> AppResult<Value> {
    let due: Vec<(String, String, String, Value, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, company_id, name, query, schedule_frequency, alert_on_results
         FROM saved_hunts
         WHERE enabled = TRUE AND schedule_frequency IS NOT NULL
           AND (next_run_at IS NULL OR next_run_at <= NOW())
         ORDER BY next_run_at NULLS FIRST LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut processed = 0usize;
    let mut matches = 0usize;
    for (id, company_id, name, query_value, frequency, alert_on_results) in due {
        let Ok(query) = serde_json::from_value::<HuntQuery>(query_value) else {
            continue;
        };
        let events = execute_hunt(state, &company_id, &query)
            .await
            .unwrap_or_default();
        if !events.is_empty() {
            matches += 1;
            if alert_on_results {
                let _ = create_hunt_alert(state, &company_id, &name, &events).await;
            }
        }
        let _ = sqlx::query(
            "UPDATE saved_hunts
             SET last_run_at = NOW(), next_run_at = NOW() + $1 * INTERVAL '1 second'
             WHERE id = $2 AND company_id = $3",
        )
        .bind(frequency_seconds(frequency.as_deref()))
        .bind(&id)
        .bind(&company_id)
        .execute(&state.pool)
        .await;
        processed += 1;
    }
    Ok(json!({"processed": processed, "with_results": matches}))
}

// ---------------------------------------------------------------------------
// Feeds de inteligencia de amenazas (STIX/TAXII JSON, MISP y CSV)
// ---------------------------------------------------------------------------

struct ParsedIndicator {
    kind: String,
    value: String,
    threat_type: String,
    confidence: i32,
    valid_until: Option<DateTime<Utc>>,
}

fn valid_indicator_kind(kind: &str) -> bool {
    matches!(kind, "ip" | "domain" | "hash_sha256" | "url")
}

fn parse_rfc3339(value: Option<&Value>) -> Option<DateTime<Utc>> {
    value
        .and_then(Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|parsed| parsed.with_timezone(&Utc))
}

fn parse_stix_feed(text: &str) -> AppResult<Vec<ParsedIndicator>> {
    let root: Value =
        serde_json::from_str(text).map_err(|_| AppError::bad_request("STIX JSON inválido"))?;
    let objects = root
        .get("objects")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| root.as_array().cloned().unwrap_or_default());
    let pattern_regex = regex::Regex::new(r"([a-zA-Z0-9-]+):([a-zA-Z0-9._-]+)\s*=\s*'([^']+)'")
        .expect("regex STIX");
    let mut out = Vec::new();
    for object in objects {
        if object.get("type").and_then(Value::as_str) != Some("indicator") {
            continue;
        }
        let Some(pattern) = object.get("pattern").and_then(Value::as_str) else {
            continue;
        };
        let labels = object
            .get("labels")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "stix".to_string());
        let confidence = object
            .get("confidence")
            .and_then(Value::as_i64)
            .unwrap_or(60)
            .clamp(0, 100) as i32;
        let valid_until = parse_rfc3339(object.get("valid_until"));
        for capture in pattern_regex.captures_iter(pattern) {
            let object_path = capture.get(1).map(|m| m.as_str()).unwrap_or_default();
            let property = capture.get(2).map(|m| m.as_str()).unwrap_or_default();
            let value = capture
                .get(3)
                .map(|m| m.as_str())
                .unwrap_or_default()
                .trim();
            if value.is_empty() {
                continue;
            }
            let kind =
                if object_path.starts_with("ipv4-addr") || object_path.starts_with("ipv6-addr") {
                    "ip"
                } else if object_path.starts_with("domain-name") {
                    "domain"
                } else if object_path == "file" && property.to_lowercase().contains("sha256") {
                    "hash_sha256"
                } else if object_path == "url" {
                    "url"
                } else {
                    continue;
                };
            out.push(ParsedIndicator {
                kind: kind.to_string(),
                value: truncate_chars(value, 500),
                threat_type: truncate_chars(&labels, 120),
                confidence,
                valid_until,
            });
        }
    }
    Ok(out)
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn misp_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "ip-src" | "ip-dst" | "ip" | "ip-src|port" | "ip-dst|port" => Some("ip"),
        "domain" | "hostname" | "domain|ip" => Some("domain"),
        "sha256" | "hash_sha256" => Some("hash_sha256"),
        "url" | "link" => Some("url"),
        _ => None,
    }
}

fn collect_misp_attributes(value: &Value, out: &mut Vec<ParsedIndicator>, depth: usize) {
    if depth > 5 || out.len() >= 2000 {
        return;
    }
    if let Some(attributes) = value.get("Attribute").and_then(Value::as_array) {
        for attribute in attributes {
            let Some(kind) = attribute
                .get("type")
                .and_then(Value::as_str)
                .and_then(misp_kind)
            else {
                continue;
            };
            let Some(raw_value) = attribute.get("value").and_then(Value::as_str) else {
                continue;
            };
            let value = raw_value.split('|').next().unwrap_or(raw_value).trim();
            if value.is_empty() {
                continue;
            }
            let threat_type = attribute
                .get("category")
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty())
                .or_else(|| attribute.get("comment").and_then(Value::as_str))
                .unwrap_or("misp");
            out.push(ParsedIndicator {
                kind: kind.to_string(),
                value: truncate_chars(value, 500),
                threat_type: truncate_chars(threat_type.trim(), 120),
                confidence: 70,
                valid_until: None,
            });
        }
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "Attribute" {
                    continue;
                }
                if child.is_object() || child.is_array() {
                    collect_misp_attributes(child, out, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_misp_attributes(child, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn parse_misp_feed(text: &str) -> AppResult<Vec<ParsedIndicator>> {
    let root: Value =
        serde_json::from_str(text).map_err(|_| AppError::bad_request("MISP JSON inválido"))?;
    let mut out = Vec::new();
    collect_misp_attributes(&root, &mut out, 0);
    Ok(out)
}

fn infer_indicator_kind(value: &str) -> Option<&'static str> {
    if value.parse::<std::net::IpAddr>().is_ok() {
        Some("ip")
    } else if value.starts_with("http://") || value.starts_with("https://") {
        Some("url")
    } else if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
        Some("hash_sha256")
    } else if value.contains('.') && !value.contains(' ') && !value.contains('/') {
        Some("domain")
    } else {
        None
    }
}

fn parse_csv_feed(text: &str) -> AppResult<Vec<ParsedIndicator>> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let columns: Vec<String> = line
            .split(',')
            .map(|column| column.trim().trim_matches('"').to_string())
            .collect();
        let (kind, value, threat_type, confidence) =
            if columns.len() >= 2 && valid_indicator_kind(&columns[0].to_lowercase()) {
                let kind = columns[0].to_lowercase();
                let value = columns[1].clone();
                let threat = columns
                    .get(2)
                    .filter(|v| !v.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "csv".to_string());
                let confidence = columns
                    .get(3)
                    .and_then(|v| v.parse::<i32>().ok())
                    .unwrap_or(60)
                    .clamp(0, 100);
                (kind, value, threat, confidence)
            } else {
                if index == 0
                    && matches!(
                        columns[0].to_lowercase().as_str(),
                        "indicator_type" | "type" | "kind"
                    )
                {
                    continue;
                }
                let Some(inferred) = infer_indicator_kind(&columns[0]) else {
                    continue;
                };
                (
                    inferred.to_string(),
                    columns[0].clone(),
                    columns
                        .get(1)
                        .filter(|v| !v.is_empty())
                        .cloned()
                        .unwrap_or_else(|| "csv".to_string()),
                    columns
                        .get(2)
                        .and_then(|v| v.parse::<i32>().ok())
                        .unwrap_or(60)
                        .clamp(0, 100),
                )
            };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        out.push(ParsedIndicator {
            kind,
            value: truncate_chars(value, 500),
            threat_type: truncate_chars(threat_type.trim(), 120),
            confidence,
            valid_until: None,
        });
        if out.len() >= 2000 {
            break;
        }
    }
    Ok(out)
}

async fn upsert_feed_indicators(
    pool: &PgPool,
    company_id: &str,
    source: &str,
    items: Vec<ParsedIndicator>,
) -> AppResult<usize> {
    let mut imported = 0usize;
    for item in items.into_iter().take(2000) {
        if !valid_indicator_kind(&item.kind) || item.value.trim().is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO threat_indicators
                (id, company_id, indicator_type, value, threat_type, confidence, source, valid_until)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (company_id, indicator_type, value) DO UPDATE
             SET threat_type = EXCLUDED.threat_type, confidence = EXCLUDED.confidence,
                 source = EXCLUDED.source, valid_until = EXCLUDED.valid_until",
        )
        .bind(short_id("IOC"))
        .bind(company_id)
        .bind(&item.kind)
        .bind(item.value.trim())
        .bind(item.threat_type.trim())
        .bind(item.confidence)
        .bind(source)
        .bind(item.valid_until)
        .execute(pool)
        .await?;
        imported += 1;
    }
    Ok(imported)
}

fn validate_feed_url(url: &str, production: bool) -> AppResult<String> {
    let trimmed = url.trim();
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|_| AppError::bad_request("URL de feed inválida"))?;
    if parsed.scheme() != "https" && !(!production && parsed.scheme() == "http") {
        return Err(AppError::bad_request(
            "la URL del feed debe usar https (http solo fuera de producción)",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::bad_request("URL sin host"))?;
    if production && crate::security::firewall::is_loopback_or_private(host) {
        return Err(AppError::bad_request(
            "no se permiten feeds en hosts privados en producción",
        ));
    }
    Ok(trimmed.to_string())
}

fn blocked_feed_addr(addr: std::net::IpAddr) -> bool {
    match addr {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || crate::security::firewall::is_loopback_or_private(&v4.to_string())
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || crate::security::firewall::is_loopback_or_private(&v6.to_string())
        }
    }
}

async fn ensure_feed_target_allowed(url: &str, production: bool) -> AppResult<()> {
    if !production {
        return Ok(());
    }
    let parsed =
        reqwest::Url::parse(url).map_err(|_| AppError::bad_request("URL de feed inválida"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::bad_request("URL sin host"))?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| AppError::bad_request("no se pudo resolver el host del feed"))?;
    let mut resolved = false;
    for addr in addrs {
        resolved = true;
        if blocked_feed_addr(addr.ip()) {
            return Err(AppError::bad_request(
                "el feed resuelve a una IP privada o loopback",
            ));
        }
    }
    if !resolved {
        return Err(AppError::bad_request(
            "el host del feed no resolvió direcciones",
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct FeedInput {
    pub name: String,
    pub feed_type: String,
    pub url: String,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

fn default_true_bool() -> bool {
    true
}

pub async fn list_feeds(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        String,
        String,
        bool,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        Option<String>,
        Option<String>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, name, feed_type, url, enabled, next_run_at, last_run_at,
                    last_status, last_error, created_at
         FROM threat_intel_feeds WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, name, feed_type, url, enabled, next_run_at, last_run_at, last_status, last_error, created_at)| {
                    json!({"id": id, "name": name, "feed_type": feed_type, "url": url,
                           "enabled": enabled, "next_run_at": next_run_at, "last_run_at": last_run_at,
                           "last_status": last_status, "last_error": last_error, "created_at": created_at})
                },
            )
            .collect(),
    ))
}

pub async fn create_feed(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<FeedInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let name = payload.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(AppError::bad_request("name obligatorio (máx. 120)"));
    }
    let feed_type = payload.feed_type.trim().to_lowercase();
    if !matches!(feed_type.as_str(), "stix" | "misp" | "csv") {
        return Err(AppError::bad_request(
            "feed_type inválido; usa stix, misp o csv",
        ));
    }
    let url = validate_feed_url(&payload.url, state.config.production)?;
    let id = short_id("FEED");
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO threat_intel_feeds (id, company_id, name, feed_type, url, enabled)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(&feed_type)
    .bind(&url)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "threat_intel.feed_created",
        "feed",
        &id,
        json!({"name": name, "feed_type": feed_type, "url": url}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "feed_type": feed_type, "url": url,
                   "enabled": payload.enabled, "created_at": created_at}),
        ),
    ))
}

pub async fn delete_feed(
    Path(feed_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let affected = sqlx::query("DELETE FROM threat_intel_feeds WHERE id = $1 AND company_id = $2")
        .bind(&feed_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("feed no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

async fn ingest_feed(state: &AppState, company_id: &str, feed_id: &str) -> AppResult<Value> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT name, feed_type, url FROM threat_intel_feeds
         WHERE id = $1 AND company_id = $2",
    )
    .bind(feed_id)
    .bind(company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((name, feed_type, url)) = row else {
        return Err(AppError::not_found("feed no encontrado"));
    };
    let result: AppResult<Vec<ParsedIndicator>> = async {
        ensure_feed_target_allowed(&url, state.config.production).await?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| AppError::bad_request(format!("cliente HTTP inválido: {err}")))?;
        let response =
            client.get(&url).send().await.map_err(|err| {
                AppError::bad_request(format!("no se pudo descargar feed: {err}"))
            })?;
        if !response.status().is_success() {
            return Err(AppError::bad_request(format!(
                "feed respondió con estado {}",
                response.status()
            )));
        }
        if response.content_length().is_some_and(|len| len > 2_000_000) {
            return Err(AppError::bad_request("feed demasiado grande (máx. 2 MB)"));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|err| AppError::bad_request(format!("error leyendo feed: {err}")))?;
        if bytes.len() > 2_000_000 {
            return Err(AppError::bad_request("feed demasiado grande (máx. 2 MB)"));
        }
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| AppError::bad_request("feed no es UTF-8 válido"))?;
        match feed_type.as_str() {
            "stix" => parse_stix_feed(&text),
            "misp" => parse_misp_feed(&text),
            "csv" => parse_csv_feed(&text),
            _ => Err(AppError::bad_request("feed_type desconocido")),
        }
    }
    .await;
    match result {
        Ok(items) => {
            let imported = upsert_feed_indicators(&state.pool, company_id, &name, items).await?;
            sqlx::query(
                "UPDATE threat_intel_feeds
                 SET last_run_at = NOW(), last_status = 'ok', last_error = NULL,
                     next_run_at = NOW() + INTERVAL '1 hour'
                 WHERE id = $1 AND company_id = $2",
            )
            .bind(feed_id)
            .bind(company_id)
            .execute(&state.pool)
            .await?;
            Ok(json!({"feed_id": feed_id, "imported": imported, "status": "ok"}))
        }
        Err(err) => {
            let message = truncate_chars(&err.to_string(), 500);
            sqlx::query(
                "UPDATE threat_intel_feeds
                 SET last_run_at = NOW(), last_status = 'error', last_error = $3,
                     next_run_at = NOW() + INTERVAL '15 minutes'
                 WHERE id = $1 AND company_id = $2",
            )
            .bind(feed_id)
            .bind(company_id)
            .bind(&message)
            .execute(&state.pool)
            .await?;
            Err(err)
        }
    }
}

pub async fn run_feed_now(
    Path(feed_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    Ok(Json(
        ingest_feed(&state, &tenant.company_id, &feed_id).await?,
    ))
}

pub async fn run_intel_feeds(state: &AppState) -> AppResult<Value> {
    let due: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, company_id FROM threat_intel_feeds
         WHERE enabled = TRUE AND next_run_at <= NOW()
         ORDER BY next_run_at LIMIT 25",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut ok = 0usize;
    let mut failed = 0usize;
    for (id, company_id) in due {
        match ingest_feed(state, &company_id, &id).await {
            Ok(_) => ok += 1,
            Err(_) => failed += 1,
        }
    }
    Ok(json!({"processed": ok + failed, "ok": ok, "failed": failed}))
}

// ---------------------------------------------------------------------------
// Descubrimiento de activos y métricas SNMP/NetFlow/syslog
// ---------------------------------------------------------------------------

pub async fn create_discovered_asset(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<DiscoveryInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let id = record_discovered_asset(&state.pool, &tenant.company_id, payload).await?;
    let row: (
        String,
        String,
        String,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT id, ip, hostname, source, first_seen, last_seen, promoted_asset_id
         FROM discovered_assets WHERE id = $1 AND company_id = $2",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": row.0, "ip": row.1, "hostname": row.2, "source": row.3,
            "first_seen": row.4, "last_seen": row.5, "promoted_asset_id": row.6
        })),
    ))
}

pub async fn list_discovered_assets(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        String,
        String,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT id, ip, hostname, source, first_seen, last_seen, promoted_asset_id
         FROM discovered_assets WHERE company_id = $1 ORDER BY last_seen DESC LIMIT 500",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, ip, hostname, source, first_seen, last_seen, promoted_asset_id)| {
                    json!({"id": id, "ip": ip, "hostname": hostname, "source": source,
                       "first_seen": first_seen, "last_seen": last_seen,
                       "promoted_asset_id": promoted_asset_id})
                },
            )
            .collect(),
    ))
}

pub async fn promote_discovered_asset(
    Path(discovery_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT ip, hostname, promoted_asset_id FROM discovered_assets
         WHERE id = $1 AND company_id = $2",
    )
    .bind(&discovery_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((ip, reported_hostname, promoted)) = row else {
        return Err(AppError::not_found("activo descubierto no encontrado"));
    };
    if promoted.is_some() {
        return Err(AppError::conflict("el activo descubierto ya fue promovido"));
    }
    let mut hostname = reported_hostname.trim().to_lowercase();
    if hostname.is_empty() {
        hostname = format!("host-{}", ip.replace(['.', ':'], "-"));
    }
    if hostname.chars().count() > 120 {
        hostname = hostname.chars().take(120).collect();
    }
    let asset_id = short_id("AST");
    let raw_token = format!(
        "agt_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let hash = crate::security::api_key::hash_secret(&raw_token);
    let inserted: Result<(String, String, String, String, String, String, Vec<String>, bool, DateTime<Utc>), sqlx::Error> =
        sqlx::query_as(
            "INSERT INTO assets
                (id, company_id, name, hostname, ip, os, criticality, tags, status, agent_token_hash)
             VALUES ($1, $2, $3, $4, $5, '', 'media', ARRAY['descubierto']::text[], 'online', $6)
             RETURNING id, name, hostname, ip, os, criticality, tags, isolated, created_at",
        )
        .bind(&asset_id)
        .bind(&tenant.company_id)
        .bind(&hostname)
        .bind(&hostname)
        .bind(&ip)
        .bind(&hash)
        .fetch_one(&state.pool)
        .await;
    let (id, name, host, ip, os, criticality, tags, isolated, created_at) = match inserted {
        Ok(row) => row,
        Err(err) if err.to_string().contains("duplicate key") => {
            return Err(AppError::conflict("ya existe un activo con ese hostname"));
        }
        Err(err) => return Err(err.into()),
    };
    sqlx::query(
        "UPDATE discovered_assets SET promoted_asset_id = $1, last_seen = NOW()
         WHERE id = $2 AND company_id = $3",
    )
    .bind(&asset_id)
    .bind(&discovery_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "asset.promoted_from_discovery",
        "asset",
        &asset_id,
        json!({"discovery_id": discovery_id, "ip": ip}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id, "name": name, "hostname": host, "ip": ip, "os": os,
            "criticality": criticality, "tags": tags, "isolated": isolated,
            "created_at": created_at, "agent_token": raw_token
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct MetricBatch {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub samples: Vec<MetricInput>,
}

pub async fn ingest_metrics(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<MetricBatch>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    if payload.samples.is_empty() {
        return Err(AppError::bad_request("samples no puede estar vacío"));
    }
    if payload.samples.len() > 500 {
        return Err(AppError::bad_request("máximo 500 muestras por solicitud"));
    }
    let default_source = payload
        .source
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("manual");
    let mut inserted = 0usize;
    for sample in payload.samples {
        insert_metric_sample(
            &state.pool,
            &tenant.company_id,
            None,
            default_source,
            sample,
        )
        .await?;
        inserted += 1;
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({"inserted": inserted, "source": default_source})),
    ))
}

#[derive(Debug, Deserialize)]
pub struct MetricQuery {
    pub source: Option<String>,
    pub metric_name: Option<String>,
    pub asset_id: Option<String>,
    pub since_minutes: Option<i64>,
    pub limit: Option<i64>,
}

pub async fn list_metrics(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(query): Query<MetricQuery>,
) -> AppResult<Json<Vec<Value>>> {
    let since = query.since_minutes.unwrap_or(1440).clamp(1, 43_200);
    let limit = query.limit.unwrap_or(500).clamp(1, 1000);
    let clean = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let source = clean(&query.source);
    let metric_name = clean(&query.metric_name);
    let asset_id = clean(&query.asset_id);
    let rows: Vec<(
        String,
        Option<String>,
        String,
        String,
        f64,
        Value,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, asset_id, source, metric_name, value, labels, created_at
             FROM metric_samples
             WHERE company_id = $1
               AND ($2::text IS NULL OR source = $2)
               AND ($3::text IS NULL OR metric_name = $3)
               AND ($4::text IS NULL OR asset_id = $4)
               AND created_at >= NOW() - ($5 * INTERVAL '1 minute')
             ORDER BY created_at DESC LIMIT $6",
    )
    .bind(&tenant.company_id)
    .bind(&source)
    .bind(&metric_name)
    .bind(&asset_id)
    .bind(since)
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, asset_id, source, metric_name, value, labels, created_at)| {
                    json!({"id": id, "asset_id": asset_id, "source": source,
                       "metric_name": metric_name, "value": value, "labels": labels,
                       "created_at": created_at})
                },
            )
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// Remediación de hardening
// ---------------------------------------------------------------------------

fn valid_command(command_type: &str) -> bool {
    matches!(
        command_type,
        "isolate_network"
            | "restore_network"
            | "collect_forensics"
            | "enable_firewall"
            | "update_antivirus"
            | "scan_vulnerabilities"
            | "kill_process"
            | "run_hardening"
    )
}

async fn enqueue_asset_command(
    pool: &PgPool,
    company_id: &str,
    asset_id: &str,
    command_type: &str,
    args: Value,
    requested_by: Option<&str>,
) -> AppResult<String> {
    let id = short_id("CMD");
    sqlx::query(
        "INSERT INTO asset_commands (id, company_id, asset_id, command_type, args, requested_by)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(company_id)
    .bind(asset_id)
    .bind(command_type)
    .bind(args)
    .bind(requested_by)
    .execute(pool)
    .await?;
    Ok(id)
}

#[derive(Debug, Deserialize)]
pub struct RemediateRequest {
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub finding_id: Option<String>,
}

pub async fn remediate_hardening(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<RemediateRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let mut commands = Vec::new();
    if let Some(finding_id) = payload
        .finding_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT asset_id, check_name FROM hardening_findings
             WHERE id = $1 AND company_id = $2",
        )
        .bind(finding_id)
        .bind(&tenant.company_id)
        .fetch_optional(&state.pool)
        .await?;
        let Some((asset_id, check_name)) = row else {
            return Err(AppError::not_found("hallazgo no encontrado"));
        };
        let lowered = check_name.to_lowercase();
        let command_type = if lowered.contains("firewall") {
            "enable_firewall"
        } else if lowered.contains("antivirus") {
            "update_antivirus"
        } else {
            "run_hardening"
        };
        let command_id = enqueue_asset_command(
            &state.pool,
            &tenant.company_id,
            &asset_id,
            command_type,
            json!({"finding_id": finding_id, "check_name": check_name}),
            Some(&tenant.user_id),
        )
        .await?;
        commands
            .push(json!({"id": command_id, "asset_id": asset_id, "command_type": command_type}));
    } else if let Some(asset_id) = payload
        .asset_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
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
        let command_id = enqueue_asset_command(
            &state.pool,
            &tenant.company_id,
            asset_id,
            "run_hardening",
            json!({}),
            Some(&tenant.user_id),
        )
        .await?;
        commands
            .push(json!({"id": command_id, "asset_id": asset_id, "command_type": "run_hardening"}));
    } else {
        let assets: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT asset_id FROM hardening_findings
             WHERE company_id = $1 AND status <> 'passed' ORDER BY asset_id LIMIT 200",
        )
        .bind(&tenant.company_id)
        .fetch_all(&state.pool)
        .await?;
        for asset_id in assets {
            let command_id = enqueue_asset_command(
                &state.pool,
                &tenant.company_id,
                &asset_id,
                "run_hardening",
                json!({}),
                Some(&tenant.user_id),
            )
            .await?;
            commands.push(
                json!({"id": command_id, "asset_id": asset_id, "command_type": "run_hardening"}),
            );
        }
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "hardening.remediation_requested",
        "hardening",
        &tenant.company_id,
        json!({"commands": commands.len()}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({"commands": commands}))))
}

// ---------------------------------------------------------------------------
// Importación de reglas Sigma
// ---------------------------------------------------------------------------

fn yaml_str(mapping: &serde_yaml::Mapping, key: &str) -> Option<String> {
    let key = serde_yaml::Value::String(key.to_string());
    match mapping.get(&key)? {
        serde_yaml::Value::String(value) => Some(value.trim().to_string()),
        serde_yaml::Value::Number(value) => Some(value.to_string()),
        serde_yaml::Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn map_sigma_severity(level: Option<&str>) -> &'static str {
    match level.unwrap_or("high").trim().to_lowercase().as_str() {
        "critical" => "critica",
        "high" => "alta",
        "medium" => "media",
        "low" | "informational" => "baja",
        _ => "alta",
    }
}

fn map_sigma_field(field: &str) -> String {
    match field {
        "Image" | "NewProcessName" | "ProcessName" => "process_name".to_string(),
        "CommandLine" | "ProcessCommandLine" => "command_line".to_string(),
        "User" | "UserName" | "TargetUserName" | "SubjectUserName" => "user_name".to_string(),
        "SourceIp" | "SourceIP" | "SrcIp" | "RemoteIp" | "SourceAddress" => "source_ip".to_string(),
        "DestinationIp" | "DestinationIP" | "DestIp" | "DestinationAddress" => {
            "dest_ip".to_string()
        }
        "TargetFilename" | "ImageLoaded" | "FilePath" => "file_path".to_string(),
        "Hashes" | "Hash" | "SHA256" => "file_hash".to_string(),
        other => format!("raw.{}", other.to_lowercase()),
    }
}

fn sigma_operator(modifiers: &[&str]) -> &'static str {
    let lower: Vec<String> = modifiers.iter().map(|m| m.to_lowercase()).collect();
    if lower.iter().any(|m| m == "contains") {
        "contains"
    } else if lower.iter().any(|m| m == "endswith") {
        "suffix"
    } else if lower.iter().any(|m| m == "startswith") {
        "prefix"
    } else if lower.iter().any(|m| m == "re") {
        "regex"
    } else if lower.iter().any(|m| m == "gt") {
        "gt"
    } else if lower.iter().any(|m| m == "lt") {
        "lt"
    } else {
        "equals"
    }
}

fn sigma_event_type(mapping: &serde_yaml::Mapping) -> String {
    let Some(logsource) = mapping
        .get(serde_yaml::Value::String("logsource".to_string()))
        .and_then(serde_yaml::Value::as_mapping)
    else {
        return String::new();
    };
    let category = yaml_str(logsource, "category")
        .unwrap_or_default()
        .to_lowercase();
    match category.as_str() {
        "process_creation" | "process_creation_linux" | "process_creation_windows" => {
            "process_start".to_string()
        }
        "network_connection" => "network_connection".to_string(),
        "file_event" | "file_creation" | "file_delete" => "file_event".to_string(),
        "dns_query" | "dns" => "dns_query".to_string(),
        "registry_event" | "registry_set" | "registry_add" => "registry_event".to_string(),
        other => other.to_string(),
    }
}

fn sigma_mitre(mapping: &serde_yaml::Mapping) -> String {
    let Some(tags) = mapping
        .get(serde_yaml::Value::String("tags".to_string()))
        .and_then(serde_yaml::Value::as_sequence)
    else {
        return String::new();
    };
    let mut techniques: Vec<String> = tags
        .iter()
        .filter_map(serde_yaml::Value::as_str)
        .filter_map(|tag| {
            let lowered = tag.trim().to_lowercase();
            lowered
                .strip_prefix("attack.t")
                .map(|rest| format!("T{}", rest.to_uppercase()))
                .or_else(|| {
                    lowered
                        .strip_prefix("attack.")
                        .filter(|rest| rest.starts_with('t'))
                        .map(|rest| rest.to_uppercase())
                })
        })
        .collect();
    techniques.sort();
    techniques.dedup();
    techniques.join(", ")
}

fn sigma_included_selections(keys: &[String], condition: &str) -> Vec<String> {
    if condition.trim().is_empty() {
        return keys.to_vec();
    }
    let lower = condition.to_lowercase();
    let not_regex = regex::Regex::new(r"not\s+([a-z0-9_*]+)").expect("regex not");
    let wildcard_regex =
        regex::Regex::new(r"(?:all|any|\d+)\s+of\s+([a-z0-9_]+)\*").expect("regex wildcard");
    let excluded: Vec<String> = not_regex
        .captures_iter(&lower)
        .filter_map(|capture| capture.get(1))
        .map(|m| m.as_str().to_string())
        .collect();
    let wildcard_prefixes: Vec<String> = wildcard_regex
        .captures_iter(&lower)
        .filter_map(|capture| capture.get(1))
        .map(|m| m.as_str().to_string())
        .collect();
    let mut included = Vec::new();
    for key in keys {
        let lowered = key.to_lowercase();
        let is_excluded = excluded.iter().any(|pattern| {
            pattern == &lowered
                || pattern
                    .strip_suffix('*')
                    .is_some_and(|prefix| lowered.starts_with(prefix))
        });
        if is_excluded {
            continue;
        }
        let directly_referenced = lower.contains(&lowered);
        let wildcard_referenced = wildcard_prefixes
            .iter()
            .any(|prefix| lowered.starts_with(prefix));
        if directly_referenced || wildcard_referenced {
            included.push(key.clone());
        }
    }
    if included.is_empty() {
        keys.iter()
            .find(|key| !key.to_lowercase().starts_with("filter"))
            .cloned()
            .into_iter()
            .collect()
    } else {
        included
    }
}

#[derive(Deserialize)]
struct SigmaImportBody {
    #[serde(default)]
    pub sigma_yaml: Option<String>,
    #[serde(default)]
    pub yaml: Option<String>,
}

struct SigmaDraft {
    name: String,
    field: String,
    operator: String,
    value: String,
    event_type: String,
    severity: String,
    mitre: String,
}

fn parse_sigma_documents(raw_yaml: &str) -> AppResult<(usize, Vec<SigmaDraft>)> {
    let mut drafts = Vec::new();
    let mut docs = 0usize;
    for document in serde_yaml::Deserializer::from_str(raw_yaml) {
        let value = serde_yaml::Value::deserialize(document)
            .map_err(|_| AppError::bad_request("YAML Sigma inválido"))?;
        let Some(mapping) = value.as_mapping() else {
            continue;
        };
        let title = yaml_str(mapping, "title")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "Regla Sigma importada".to_string());
        if title.chars().count() > 120 {
            return Err(AppError::bad_request("title Sigma demasiado largo"));
        }
        let level = yaml_str(mapping, "level");
        let severity = map_sigma_severity(level.as_deref()).to_string();
        let mitre = sigma_mitre(mapping);
        let event_type = sigma_event_type(mapping);
        let Some(detection) = mapping
            .get(serde_yaml::Value::String("detection".to_string()))
            .and_then(serde_yaml::Value::as_mapping)
        else {
            continue;
        };
        let condition = yaml_str(detection, "condition").unwrap_or_else(|| "selection".to_string());
        let selection_keys: Vec<String> = detection
            .keys()
            .filter_map(serde_yaml::Value::as_str)
            .filter(|key| *key != "condition")
            .map(str::to_string)
            .collect();
        let included = sigma_included_selections(&selection_keys, &condition);
        let mut candidates: Vec<(String, String, String, String)> = Vec::new();
        for selection_key in included {
            let Some(selection) = detection.get(serde_yaml::Value::String(selection_key)) else {
                continue;
            };
            let maps: Vec<&serde_yaml::Mapping> = match selection {
                serde_yaml::Value::Mapping(map) => vec![map],
                serde_yaml::Value::Sequence(items) => items
                    .iter()
                    .filter_map(serde_yaml::Value::as_mapping)
                    .collect(),
                _ => Vec::new(),
            };
            for map in maps {
                for (field_key, field_value) in map {
                    let Some(field_key) = field_key.as_str() else {
                        continue;
                    };
                    let parts: Vec<&str> = field_key.split('|').collect();
                    let field = map_sigma_field(parts[0]);
                    let operator = sigma_operator(&parts[1..]);
                    let values: Vec<String> = match field_value {
                        serde_yaml::Value::Sequence(items) => items
                            .iter()
                            .filter_map(|item| match item {
                                serde_yaml::Value::String(s) => Some(s.trim().to_string()),
                                serde_yaml::Value::Number(n) => Some(n.to_string()),
                                serde_yaml::Value::Bool(b) => Some(b.to_string()),
                                _ => None,
                            })
                            .filter(|value| !value.is_empty())
                            .collect(),
                        serde_yaml::Value::String(value) => vec![value.trim().to_string()]
                            .into_iter()
                            .filter(|v| !v.is_empty())
                            .collect(),
                        serde_yaml::Value::Number(value) => vec![value.to_string()],
                        serde_yaml::Value::Bool(value) => vec![value.to_string()],
                        _ => Vec::new(),
                    };
                    for value in values {
                        if operator == "regex" && regex::Regex::new(&value).is_err() {
                            continue;
                        }
                        candidates.push((
                            field.clone(),
                            operator.to_string(),
                            truncate_chars(&value, 500),
                            event_type.clone(),
                        ));
                    }
                }
            }
        }
        if candidates.is_empty() {
            continue;
        }
        docs += 1;
        let total = candidates.len();
        for (index, (field, operator, value, event_type)) in candidates.into_iter().enumerate() {
            let name = if total > 1 {
                truncate_chars(&format!("{} (#{})", title, index + 1), 120)
            } else {
                title.clone()
            };
            drafts.push(SigmaDraft {
                name,
                field,
                operator,
                value,
                event_type,
                severity: severity.clone(),
                mitre: mitre.clone(),
            });
        }
    }
    Ok((docs, drafts))
}

pub async fn import_sigma_rules(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let body = String::from_utf8(body.to_vec())
        .map_err(|_| AppError::bad_request("el cuerpo debe ser UTF-8"))?;
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    let raw_yaml = if content_type.contains("yaml")
        || content_type.contains("text/plain")
        || (!body.trim_start().starts_with('{') && !body.trim_start().starts_with('['))
    {
        body
    } else {
        let parsed: SigmaImportBody = serde_json::from_str(&body)
            .map_err(|_| AppError::bad_request("JSON inválido; envía sigma_yaml"))?;
        parsed
            .sigma_yaml
            .or(parsed.yaml)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| AppError::bad_request("sigma_yaml obligatorio"))?
    };
    if raw_yaml.chars().count() > 200_000 {
        return Err(AppError::bad_request(
            "YAML Sigma demasiado grande (máx. 200 KB)",
        ));
    }
    let (docs, drafts) = parse_sigma_documents(&raw_yaml)?;
    if drafts.is_empty() {
        return Err(AppError::bad_request(
            "no se encontraron selecciones Sigma válidas en el YAML",
        ));
    }
    let mut created = Vec::new();
    for draft in drafts {
        let id = short_id("DR");
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO detection_rules
                (id, company_id, name, event_type, field, operator, value, severity, mitre, enabled)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE)
             RETURNING created_at",
        )
        .bind(&id)
        .bind(&tenant.company_id)
        .bind(&draft.name)
        .bind(&draft.event_type)
        .bind(&draft.field)
        .bind(&draft.operator)
        .bind(&draft.value)
        .bind(&draft.severity)
        .bind(&draft.mitre)
        .fetch_one(&state.pool)
        .await?;
        created.push(json!({
            "id": id, "name": draft.name, "event_type": draft.event_type,
            "field": draft.field, "operator": draft.operator, "value": draft.value,
            "severity": draft.severity, "mitre": draft.mitre, "created_at": created_at
        }));
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "detection_rules.sigma_imported",
        "detection_rule",
        &tenant.company_id,
        json!({"documents": docs, "rules": created.len()}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"imported": created.len(), "documents": docs, "rules": created})),
    ))
}

// ---------------------------------------------------------------------------
// UEBA: anomalías de comportamiento sobre telemetría
// ---------------------------------------------------------------------------

async fn compute_ueba_anomalies(state: &AppState, company_id: &str) -> AppResult<Vec<Value>> {
    let mut anomalies = Vec::new();
    let user_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT user_name,
                COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour')::bigint,
                COUNT(*) FILTER (WHERE created_at <= NOW() - INTERVAL '1 hour')::bigint
         FROM telemetry_events
         WHERE company_id = $1 AND user_name <> '' AND created_at > NOW() - INTERVAL '7 days'
         GROUP BY user_name",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    for (user_name, recent, baseline) in user_rows {
        let hourly = (baseline as f64 / 167.0).max(0.5);
        if recent >= 5 && (recent as f64) > 3.0 * hourly {
            anomalies.push(json!({
                "kind": "user_spike",
                "entity": user_name,
                "severity": "alta",
                "recent_events": recent,
                "baseline_events_7d": baseline,
                "detail": format!(
                    "El usuario '{}' generó {} eventos en la última hora (línea base ~{:.1}/hora).",
                    user_name, recent, hourly
                )
            }));
        }
    }
    let source_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT source_ip,
                COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour')::bigint,
                COUNT(*) FILTER (WHERE created_at <= NOW() - INTERVAL '1 hour')::bigint
         FROM telemetry_events
         WHERE company_id = $1 AND source_ip <> '' AND created_at > NOW() - INTERVAL '7 days'
         GROUP BY source_ip",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    for (source_ip, recent, baseline) in source_rows {
        let hourly = (baseline as f64 / 167.0).max(1.0);
        if recent >= 10 && (recent as f64) > 4.0 * hourly {
            anomalies.push(json!({
                "kind": "source_ip_spike",
                "entity": source_ip,
                "severity": "alta",
                "recent_events": recent,
                "baseline_events_7d": baseline,
                "detail": format!(
                    "La IP '{}' originó {} eventos en la última hora (línea base ~{:.1}/hora).",
                    source_ip, recent, hourly
                )
            }));
        }
    }
    let off_hours: Vec<(String, i64)> = sqlx::query_as(
        "SELECT user_name, COUNT(*)::bigint
         FROM telemetry_events
         WHERE company_id = $1 AND user_name <> ''
           AND LOWER(user_name) IN ('root', 'admin', 'administrator')
           AND created_at > NOW() - INTERVAL '24 hours'
           AND EXTRACT(HOUR FROM created_at AT TIME ZONE 'UTC') BETWEEN 0 AND 5
         GROUP BY user_name
         ORDER BY COUNT(*) DESC LIMIT 10",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    for (user_name, count) in off_hours {
        anomalies.push(json!({
            "kind": "off_hours_admin",
            "entity": user_name,
            "severity": "media",
            "recent_events": count,
            "detail": format!(
                "Actividad privilegiada fuera de horario (00:00-05:59 UTC) del usuario '{}': {} eventos en 24h.",
                user_name, count
            )
        }));
    }
    let new_processes: Vec<(Option<String>, Option<String>, String, i64)> = sqlx::query_as(
        "SELECT t.asset_id, a.hostname, t.process_name, COUNT(*)::bigint
         FROM telemetry_events t
         LEFT JOIN assets a ON a.id = t.asset_id
         WHERE t.company_id = $1 AND t.process_name <> ''
           AND t.severity IN ('alta', 'critica')
           AND t.created_at > NOW() - INTERVAL '24 hours'
           AND NOT EXISTS (
               SELECT 1 FROM telemetry_events prev
               WHERE prev.company_id = t.company_id
                 AND prev.process_name = t.process_name
                 AND prev.created_at <= NOW() - INTERVAL '24 hours'
                 AND prev.created_at > NOW() - INTERVAL '30 days'
           )
         GROUP BY t.asset_id, a.hostname, t.process_name
         ORDER BY COUNT(*) DESC LIMIT 20",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    for (asset_id, hostname, process_name, count) in new_processes {
        let host = hostname
            .clone()
            .unwrap_or_else(|| "activo desconocido".to_string());
        anomalies.push(json!({
            "kind": "new_high_severity_process",
            "entity": process_name,
            "asset_id": asset_id,
            "hostname": hostname,
            "severity": "media",
            "recent_events": count,
            "detail": format!(
                "Proceso '{}' con severidad alta/crítica observado por primera vez en 30 días en {} ({} eventos).",
                process_name, host, count
            )
        }));
    }
    Ok(anomalies)
}

pub async fn ueba_anomalies(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let anomalies = compute_ueba_anomalies(&state, &tenant.company_id).await?;
    Ok(Json(
        json!({"count": anomalies.len(), "anomalies": anomalies}),
    ))
}

async fn analyze_ueba_for_company(state: &AppState, company_id: &str) -> AppResult<Vec<String>> {
    let anomalies = compute_ueba_anomalies(state, company_id).await?;
    let mut incidents: Vec<String> = Vec::new();
    for anomaly in &anomalies {
        let kind = anomaly["kind"].as_str().unwrap_or("anomaly");
        let entity = anomaly["entity"].as_str().unwrap_or("desconocido");
        let detail = anomaly["detail"].as_str().unwrap_or("");
        let severity = anomaly["severity"].as_str().unwrap_or("media");
        let content = truncate_chars(&anomaly.to_string(), 4000);
        let title = format!("[UEBA] {kind}: {entity}");
        let duplicate: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM incidents
                WHERE company_id = $1 AND title = $2 AND status <> 'cerrado'
                  AND created_at > NOW() - INTERVAL '6 hours'
            )",
        )
        .bind(company_id)
        .bind(&title)
        .fetch_one(&state.pool)
        .await?;
        if duplicate {
            continue;
        }
        let incident_id = create_soc_incident(
            state,
            company_id,
            &title,
            detail,
            severity,
            vec!["ueba".to_string(), kind.to_string()],
            "ueba_anomaly",
            "Anomalía estadística de comportamiento detectada por UEBA",
            &content,
            "sospechoso",
            0.6,
            "desviación significativa respecto a la línea base de comportamiento",
            None,
            anomaly.get("asset_id").and_then(Value::as_str),
            false,
        )
        .await?;
        incidents.push(incident_id);
    }
    Ok(incidents)
}

pub async fn analyze_ueba(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let anomalies = compute_ueba_anomalies(&state, &tenant.company_id).await?;
    let incident_ids = analyze_ueba_for_company(&state, &tenant.company_id).await?;
    Ok(Json(json!({
        "anomalies_count": anomalies.len(),
        "anomalies": anomalies,
        "incident_ids": incident_ids
    })))
}

pub async fn run_ueba_analysis(state: &AppState) -> AppResult<Value> {
    let companies: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT company_id FROM telemetry_events
         WHERE created_at > NOW() - INTERVAL '1 day' LIMIT 100",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut analyzed = 0usize;
    let mut incidents = 0usize;
    for company_id in companies {
        if let Ok(ids) = analyze_ueba_for_company(state, &company_id).await {
            analyzed += 1;
            incidents += ids.len();
        }
    }
    Ok(json!({"companies": analyzed, "incidents": incidents}))
}

// ---------------------------------------------------------------------------
// Playbooks SOAR con aprobaciones humanas
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct IncidentCtx {
    id: String,
    severity: String,
    verdict: String,
    status: String,
    title: String,
    tags: Vec<String>,
}

async fn load_incident_ctx(
    pool: &PgPool,
    company_id: &str,
    incident_id: &str,
) -> AppResult<Option<IncidentCtx>> {
    let row: Option<(String, String, String, String, String, Vec<String>)> = sqlx::query_as(
        "SELECT id, severity, COALESCE(verdict, ''), status, title, tags
         FROM incidents WHERE id = $1 AND company_id = $2",
    )
    .bind(incident_id)
    .bind(company_id)
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map(|(id, severity, verdict, status, title, tags)| IncidentCtx {
            id,
            severity,
            verdict,
            status,
            title,
            tags,
        }),
    )
}

fn validate_playbook_steps(steps: &[Value]) -> AppResult<()> {
    if steps.is_empty() {
        return Err(AppError::bad_request("steps debe tener al menos un paso"));
    }
    if steps.len() > 20 {
        return Err(AppError::bad_request("máximo 20 pasos por playbook"));
    }
    let allowed = [
        "block_ip",
        "isolate_asset",
        "restore_network",
        "command",
        "kill_process",
        "tag_incident",
        "webhook",
        "notify",
    ];
    for step in steps {
        let Some(action) = step.get("action").and_then(Value::as_str) else {
            return Err(AppError::bad_request("cada paso requiere action"));
        };
        if !allowed.contains(&action) {
            return Err(AppError::bad_request(format!(
                "acción de playbook inválida: {action}"
            )));
        }
        if let Some(args) = step.get("args") {
            if !args.is_null() && !args.is_object() {
                return Err(AppError::bad_request("args del paso debe ser un objeto"));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct CreatePlaybook {
    pub name: String,
    #[serde(default = "default_trigger_event")]
    pub trigger_event: String,
    #[serde(default)]
    pub conditions: Value,
    pub steps: Vec<Value>,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

fn default_trigger_event() -> String {
    "ataque_confirmado".to_string()
}

pub async fn create_playbook(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreatePlaybook>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let name = payload.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(AppError::bad_request("name obligatorio (máx. 120)"));
    }
    let trigger_event = if payload.trigger_event.trim().is_empty() {
        "ataque_confirmado".to_string()
    } else {
        payload.trigger_event.trim().to_lowercase()
    };
    let conditions = if payload.conditions.is_null() {
        json!({})
    } else if payload.conditions.is_object() {
        payload.conditions
    } else {
        return Err(AppError::bad_request("conditions debe ser un objeto"));
    };
    validate_playbook_steps(&payload.steps)?;
    let id = short_id("PB");
    let steps_value = Value::Array(payload.steps);
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO playbooks
            (id, company_id, name, trigger_event, conditions, steps, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(&trigger_event)
    .bind(&conditions)
    .bind(&steps_value)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "playbook.created",
        "playbook",
        &id,
        json!({"name": name, "trigger_event": trigger_event, "steps": steps_value}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "trigger_event": trigger_event,
                   "conditions": conditions, "steps": steps_value,
                   "enabled": payload.enabled, "created_at": created_at}),
        ),
    ))
}

pub async fn list_playbooks(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(String, String, String, Value, Value, bool, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, name, trigger_event, conditions, steps, enabled, created_at
         FROM playbooks WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, name, trigger_event, conditions, steps, enabled, created_at)| {
                    json!({"id": id, "name": name, "trigger_event": trigger_event,
                       "conditions": conditions, "steps": steps, "enabled": enabled,
                       "created_at": created_at})
                },
            )
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct UpdatePlaybook {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub trigger_event: Option<String>,
    #[serde(default)]
    pub conditions: Option<Value>,
    #[serde(default)]
    pub steps: Option<Vec<Value>>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

pub async fn update_playbook(
    Path(playbook_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UpdatePlaybook>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let row: Option<(String, String, Value, Value, bool)> = sqlx::query_as(
        "SELECT name, trigger_event, conditions, steps, enabled
         FROM playbooks WHERE id = $1 AND company_id = $2",
    )
    .bind(&playbook_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((current_name, current_trigger, current_conditions, current_steps, current_enabled)) =
        row
    else {
        return Err(AppError::not_found("playbook no encontrado"));
    };
    let name = match payload.name {
        Some(value) if !value.trim().is_empty() && value.trim().chars().count() <= 120 => {
            value.trim().to_string()
        }
        Some(_) => return Err(AppError::bad_request("name inválido")),
        None => current_name,
    };
    let trigger_event = match payload.trigger_event {
        Some(value) if !value.trim().is_empty() => value.trim().to_lowercase(),
        _ => current_trigger,
    };
    let conditions = match payload.conditions {
        Some(value) if value.is_object() => value,
        Some(Value::Null) => json!({}),
        Some(_) => return Err(AppError::bad_request("conditions debe ser un objeto")),
        None => current_conditions,
    };
    let steps_value = match payload.steps {
        Some(steps) => {
            validate_playbook_steps(&steps)?;
            Value::Array(steps)
        }
        None => current_steps,
    };
    let enabled = payload.enabled.unwrap_or(current_enabled);
    sqlx::query(
        "UPDATE playbooks
         SET name = $1, trigger_event = $2, conditions = $3, steps = $4, enabled = $5
         WHERE id = $6 AND company_id = $7",
    )
    .bind(&name)
    .bind(&trigger_event)
    .bind(&conditions)
    .bind(&steps_value)
    .bind(enabled)
    .bind(&playbook_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?;
    Ok(Json(json!({
        "id": playbook_id, "name": name, "trigger_event": trigger_event,
        "conditions": conditions, "steps": steps_value, "enabled": enabled
    })))
}

pub async fn delete_playbook(
    Path(playbook_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let affected = sqlx::query("DELETE FROM playbooks WHERE id = $1 AND company_id = $2")
        .bind(&playbook_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("playbook no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

fn condition_matches_value(rule: &Value, actual: &str) -> bool {
    match rule {
        Value::String(expected) => expected.eq_ignore_ascii_case(actual),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .any(|expected| expected.eq_ignore_ascii_case(actual)),
        _ => false,
    }
}

fn playbook_conditions_match(conditions: &Value, incident: Option<&IncidentCtx>) -> bool {
    let Some(map) = conditions.as_object() else {
        return true;
    };
    if map.is_empty() {
        return true;
    }
    let Some(incident) = incident else {
        return false;
    };
    for (key, value) in map {
        match key.as_str() {
            "severity" => {
                if !condition_matches_value(value, &incident.severity) {
                    return false;
                }
            }
            "verdict" => {
                if !condition_matches_value(value, &incident.verdict) {
                    return false;
                }
            }
            "status" => {
                if !condition_matches_value(value, &incident.status) {
                    return false;
                }
            }
            "title_contains" => {
                let needle = value.as_str().unwrap_or("").to_lowercase();
                if !needle.is_empty() && !incident.title.to_lowercase().contains(&needle) {
                    return false;
                }
            }
            "tags" => {
                let wanted: Vec<String> = match value {
                    Value::String(tag) => vec![tag.clone()],
                    Value::Array(items) => items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    _ => Vec::new(),
                };
                if !wanted.is_empty()
                    && !wanted.iter().any(|wanted_tag| {
                        incident
                            .tags
                            .iter()
                            .any(|tag| tag.eq_ignore_ascii_case(wanted_tag))
                    })
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn step_action(step: &Value) -> &str {
    step.get("action").and_then(Value::as_str).unwrap_or("")
}

fn step_requires_approval(step: &Value) -> bool {
    if let Some(explicit) = step.get("requires_approval").and_then(Value::as_bool) {
        return explicit;
    }
    matches!(
        step_action(step),
        "block_ip" | "isolate_asset" | "restore_network" | "command" | "kill_process"
    )
}

fn step_result_value(index: usize, action: &str, result: AppResult<Value>) -> Value {
    match result {
        Ok(detail) => json!({
            "index": index, "action": action, "status": "completed", "result": detail
        }),
        Err(err) => json!({
            "index": index, "action": action, "status": "failed", "error": err.to_string()
        }),
    }
}

async fn execute_playbook_step(
    state: &AppState,
    company_id: &str,
    incident_id: Option<&str>,
    step: &Value,
) -> AppResult<Value> {
    let action = step_action(step);
    let args = step.get("args").cloned().unwrap_or_else(|| json!({}));
    match action {
        "webhook" | "notify" => {
            let event_type = args
                .get("event_type")
                .and_then(Value::as_str)
                .unwrap_or("playbook.action");
            crate::services::outbound::dispatch_event(
                state,
                company_id,
                event_type,
                json!({"incident_id": incident_id, "action": action, "args": args}),
            )
            .await;
            Ok(json!({"dispatched": true, "event_type": event_type}))
        }
        "block_ip" => {
            let ip = args
                .get("ip")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| AppError::bad_request("block_ip requiere args.ip"))?;
            if crate::security::firewall::is_loopback_or_private(ip) {
                return Err(AppError::bad_request(
                    "no se puede bloquear una IP privada o loopback",
                ));
            }
            block_ip_public(state, Some(company_id), ip, "playbook", incident_id).await;
            if let Some(incident_id) = incident_id {
                record_action(
                    &state.pool,
                    company_id,
                    incident_id,
                    "block_ip",
                    ip,
                    "executed",
                    json!({"via": "playbook"}),
                )
                .await;
            }
            Ok(json!({"ip": ip, "blocked": true}))
        }
        "isolate_asset" | "restore_network" => {
            let asset_id = args
                .get("asset_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| AppError::bad_request("el paso requiere args.asset_id"))?;
            let belongs: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id = $1 AND company_id = $2)",
            )
            .bind(asset_id)
            .bind(company_id)
            .fetch_one(&state.pool)
            .await?;
            if !belongs {
                return Err(AppError::not_found("activo no encontrado"));
            }
            let isolate = action == "isolate_asset";
            if isolate {
                sqlx::query("UPDATE assets SET isolated = TRUE, status = 'isolated' WHERE id = $1")
                    .bind(asset_id)
                    .execute(&state.pool)
                    .await?;
            } else {
                sqlx::query("UPDATE assets SET isolated = FALSE, status = 'online' WHERE id = $1")
                    .bind(asset_id)
                    .execute(&state.pool)
                    .await?;
            }
            let command_type = if isolate {
                "isolate_network"
            } else {
                "restore_network"
            };
            let command_id = enqueue_asset_command(
                &state.pool,
                company_id,
                asset_id,
                command_type,
                json!({}),
                None,
            )
            .await?;
            if let Some(incident_id) = incident_id {
                record_action(
                    &state.pool,
                    company_id,
                    incident_id,
                    action,
                    asset_id,
                    "executed",
                    json!({"via": "playbook", "command_id": command_id}),
                )
                .await;
            }
            Ok(json!({"asset_id": asset_id, "isolated": isolate, "command_id": command_id}))
        }
        "command" | "kill_process" => {
            let asset_id = args
                .get("asset_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .ok_or_else(|| AppError::bad_request("el paso requiere args.asset_id"))?;
            let command_type = if action == "kill_process" {
                "kill_process".to_string()
            } else {
                args.get("command_type")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| AppError::bad_request("command requiere args.command_type"))?
                    .to_lowercase()
            };
            if !valid_command(&command_type) {
                return Err(AppError::bad_request("command_type inválido"));
            }
            let belongs: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM assets WHERE id = $1 AND company_id = $2)",
            )
            .bind(&asset_id)
            .bind(company_id)
            .fetch_one(&state.pool)
            .await?;
            if !belongs {
                return Err(AppError::not_found("activo no encontrado"));
            }
            let command_id = enqueue_asset_command(
                &state.pool,
                company_id,
                &asset_id,
                &command_type,
                args,
                None,
            )
            .await?;
            if let Some(incident_id) = incident_id {
                record_action(
                    &state.pool,
                    company_id,
                    incident_id,
                    "agent_command",
                    &asset_id,
                    "queued",
                    json!({"via": "playbook", "command_id": command_id, "command_type": command_type}),
                )
                .await;
            }
            Ok(
                json!({"asset_id": asset_id, "command_id": command_id, "command_type": command_type}),
            )
        }
        "tag_incident" => {
            let incident_id = incident_id
                .ok_or_else(|| AppError::bad_request("tag_incident requiere incidente"))?;
            let tags: Vec<String> = match args.get("tags") {
                Some(Value::String(tag)) => vec![tag.trim().to_lowercase()],
                Some(Value::Array(items)) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|tag| tag.trim().to_lowercase())
                    .filter(|tag| !tag.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
            if tags.is_empty() {
                return Err(AppError::bad_request("tag_incident requiere args.tags"));
            }
            sqlx::query(
                "UPDATE incidents
                 SET tags = COALESCE((SELECT array_agg(DISTINCT tag)
                                      FROM unnest(tags || $2::text[]) AS tag), '{}'),
                     updated_at = NOW()
                 WHERE id = $1 AND company_id = $3",
            )
            .bind(incident_id)
            .bind(&tags)
            .bind(company_id)
            .execute(&state.pool)
            .await?;
            Ok(json!({"incident_id": incident_id, "tags_added": tags}))
        }
        other => Err(AppError::bad_request(format!(
            "acción de playbook inválida: {other}"
        ))),
    }
}

async fn run_playbook_instance(
    state: &AppState,
    company_id: &str,
    playbook: &PlaybookRow,
    incident_id: Option<&str>,
) -> AppResult<Value> {
    let steps: Vec<Value> = playbook.steps.as_array().cloned().unwrap_or_default();
    let run_id = short_id("PRUN");
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO playbook_runs (id, company_id, playbook_id, incident_id, status, results)
         VALUES ($1, $2, $3, $4, 'running', '[]'::jsonb) RETURNING created_at",
    )
    .bind(&run_id)
    .bind(company_id)
    .bind(&playbook.id)
    .bind(incident_id)
    .fetch_one(&state.pool)
    .await?;
    let mut results: Vec<Value> = Vec::new();
    let mut awaiting = false;
    for (index, step) in steps.iter().enumerate() {
        let action = step_action(step);
        if step_requires_approval(step) {
            results.push(json!({
                "index": index, "action": action, "status": "pending_approval",
                "args": step.get("args").cloned().unwrap_or_else(|| json!({}))
            }));
            awaiting = true;
            break;
        }
        let outcome = execute_playbook_step(state, company_id, incident_id, step).await;
        results.push(step_result_value(index, action, outcome));
    }
    let has_failed = results
        .iter()
        .any(|result| result.get("status").and_then(Value::as_str) == Some("failed"));
    let status = if awaiting {
        "awaiting_approval"
    } else if has_failed {
        "failed"
    } else {
        "completed"
    };
    let results_value = Value::Array(results);
    sqlx::query(
        "UPDATE playbook_runs
         SET status = $1, results = $2,
             completed_at = CASE WHEN $1 = 'awaiting_approval' THEN NULL ELSE NOW() END
         WHERE id = $3 AND company_id = $4",
    )
    .bind(status)
    .bind(&results_value)
    .bind(&run_id)
    .bind(company_id)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        company_id,
        None,
        "playbook.run",
        "playbook",
        &playbook.id,
        json!({"run_id": run_id, "incident_id": incident_id, "status": status}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        state,
        company_id,
        "playbook.run",
        json!({"run_id": run_id, "playbook_id": playbook.id, "playbook_name": playbook.name,
               "incident_id": incident_id, "status": status, "results": results_value}),
    )
    .await;
    Ok(json!({
        "id": run_id, "playbook_id": playbook.id, "playbook_name": playbook.name,
        "incident_id": incident_id,
        "status": status, "results": results_value, "created_at": created_at,
        "completed_at": if status == "awaiting_approval" { None } else { Some(Utc::now()) }
    }))
}

struct PlaybookRow {
    id: String,
    name: String,
    conditions: Value,
    steps: Value,
}

async fn load_playbook_row(
    pool: &PgPool,
    company_id: &str,
    playbook_id: &str,
) -> AppResult<Option<PlaybookRow>> {
    let row: Option<(String, String, Value, Value)> = sqlx::query_as(
        "SELECT id, name, conditions, steps
         FROM playbooks WHERE id = $1 AND company_id = $2",
    )
    .bind(playbook_id)
    .bind(company_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(id, name, conditions, steps)| PlaybookRow {
        id,
        name,
        conditions,
        steps,
    }))
}

pub(crate) async fn run_matching_playbooks(
    state: &AppState,
    company_id: &str,
    incident_id: Option<&str>,
    verdict: &str,
    _severity: &str,
) -> AppResult<()> {
    let Some(incident_id) = incident_id else {
        return Ok(());
    };
    let Some(incident) = load_incident_ctx(&state.pool, company_id, incident_id).await? else {
        return Ok(());
    };
    let rows: Vec<(String, String, Value, Value)> = sqlx::query_as(
        "SELECT id, name, conditions, steps
         FROM playbooks
         WHERE company_id = $1 AND enabled = TRUE
           AND trigger_event IN ($2, 'any', 'incident.created')
         ORDER BY created_at LIMIT 20",
    )
    .bind(company_id)
    .bind(verdict.to_lowercase())
    .fetch_all(&state.pool)
    .await?;
    for (id, name, conditions, steps) in rows {
        let playbook = PlaybookRow {
            id,
            name,
            conditions,
            steps,
        };
        if !playbook_conditions_match(&playbook.conditions, Some(&incident)) {
            continue;
        }
        let _ = run_playbook_instance(state, company_id, &playbook, Some(&incident.id)).await;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct RunPlaybookRequest {
    #[serde(default)]
    pub incident_id: Option<String>,
}

pub async fn run_playbook(
    Path(playbook_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<RunPlaybookRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let Some(playbook) = load_playbook_row(&state.pool, &tenant.company_id, &playbook_id).await?
    else {
        return Err(AppError::not_found("playbook no encontrado"));
    };
    let incident = match payload
        .incident_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(incident_id) => {
            let incident = load_incident_ctx(&state.pool, &tenant.company_id, incident_id)
                .await?
                .ok_or_else(|| AppError::not_found("incidente no encontrado"))?;
            Some(incident)
        }
        None => None,
    };
    if !playbook_conditions_match(&playbook.conditions, incident.as_ref()) {
        return Err(AppError::bad_request(
            "las condiciones del playbook no coinciden con el incidente",
        ));
    }
    let run = run_playbook_instance(
        &state,
        &tenant.company_id,
        &playbook,
        incident.as_ref().map(|item| item.id.as_str()),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(run)))
}

#[derive(Debug, Deserialize)]
pub struct PlaybookRunQuery {
    pub incident_id: Option<String>,
    pub playbook_id: Option<String>,
}

pub async fn list_playbook_runs(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(query): Query<PlaybookRunQuery>,
) -> AppResult<Json<Vec<Value>>> {
    let clean = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let incident_id = clean(&query.incident_id);
    let playbook_id = clean(&query.playbook_id);
    let rows: Vec<(
        String,
        Option<String>,
        Option<String>,
        String,
        Value,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        "SELECT id, playbook_id, incident_id, status, results, created_at, completed_at
         FROM playbook_runs
         WHERE company_id = $1
           AND ($2::text IS NULL OR incident_id = $2)
           AND ($3::text IS NULL OR playbook_id = $3)
         ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&tenant.company_id)
    .bind(&incident_id)
    .bind(&playbook_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, playbook_id, incident_id, status, results, created_at, completed_at)| {
                    json!({"id": id, "playbook_id": playbook_id, "incident_id": incident_id,
                       "status": status, "results": results, "created_at": created_at,
                       "completed_at": completed_at})
                },
            )
            .collect(),
    ))
}

fn pending_position(results: &[Value]) -> Option<usize> {
    results
        .iter()
        .position(|item| item.get("status").and_then(Value::as_str) == Some("pending_approval"))
}

pub async fn approve_playbook_run(
    Path(run_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_approve_proposals() {
        return Err(AppError::forbidden("se requiere permiso proposals.approve"));
    }
    let claimed: Option<(Option<String>, Option<String>, Value)> = sqlx::query_as(
        "UPDATE playbook_runs
         SET status = 'approving'
         WHERE id = $1 AND company_id = $2 AND status = 'awaiting_approval'
         RETURNING playbook_id, incident_id, results",
    )
    .bind(&run_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((playbook_id, incident_id, results_value)) = claimed else {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM playbook_runs WHERE id = $1 AND company_id = $2)",
        )
        .bind(&run_id)
        .bind(&tenant.company_id)
        .fetch_one(&state.pool)
        .await?;
        if !exists {
            return Err(AppError::not_found("ejecución de playbook no encontrada"));
        }
        return Err(AppError::bad_request(
            "la ejecución no está esperando aprobación",
        ));
    };
    let mut results = results_value.as_array().cloned().unwrap_or_default();
    let position = pending_position(&results)
        .ok_or_else(|| AppError::bad_request("no hay paso pendiente de aprobación"))?;
    let pending = results[position].clone();
    let index = pending
        .get("index")
        .and_then(Value::as_u64)
        .unwrap_or(position as u64) as usize;
    let action = pending
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let args = pending.get("args").cloned().unwrap_or_else(|| json!({}));
    let pending_step = json!({"action": action, "args": args});
    let outcome = execute_playbook_step(
        &state,
        &tenant.company_id,
        incident_id.as_deref(),
        &pending_step,
    )
    .await;
    results[position] = step_result_value(index, &action, outcome);
    let mut awaiting = false;
    if let Some(playbook_id) = playbook_id.as_deref() {
        let steps: Vec<Value> = sqlx::query_scalar::<_, Value>(
            "SELECT steps FROM playbooks WHERE id = $1 AND company_id = $2",
        )
        .bind(playbook_id)
        .bind(&tenant.company_id)
        .fetch_optional(&state.pool)
        .await?
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
        for (step_index, step) in steps.iter().enumerate().skip(index + 1) {
            let step_action_name = step_action(step);
            if step_requires_approval(step) {
                results.push(json!({
                    "index": step_index, "action": step_action_name,
                    "status": "pending_approval",
                    "args": step.get("args").cloned().unwrap_or_else(|| json!({}))
                }));
                awaiting = true;
                break;
            }
            let outcome =
                execute_playbook_step(&state, &tenant.company_id, incident_id.as_deref(), step)
                    .await;
            results.push(step_result_value(step_index, step_action_name, outcome));
        }
    }
    let has_failed = results
        .iter()
        .any(|result| result.get("status").and_then(Value::as_str) == Some("failed"));
    let new_status = if awaiting {
        "awaiting_approval"
    } else if has_failed {
        "failed"
    } else {
        "completed"
    };
    let results_value = Value::Array(results);
    sqlx::query(
        "UPDATE playbook_runs
         SET status = $1, results = $2,
             completed_at = CASE WHEN $1 = 'awaiting_approval' THEN NULL ELSE NOW() END
         WHERE id = $3 AND company_id = $4",
    )
    .bind(new_status)
    .bind(&results_value)
    .bind(&run_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "playbook.run_approved",
        "playbook_run",
        &run_id,
        json!({"status": new_status, "step_index": index, "action": action}),
    )
    .await;
    Ok(Json(json!({
        "id": run_id, "playbook_id": playbook_id, "incident_id": incident_id,
        "status": new_status, "results": results_value
    })))
}

pub async fn reject_playbook_run(
    Path(run_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_approve_proposals() {
        return Err(AppError::forbidden("se requiere permiso proposals.approve"));
    }
    let mut tx = state.pool.begin().await?;
    let row: Option<(Option<String>, Option<String>, String, Value)> = sqlx::query_as(
        "SELECT playbook_id, incident_id, status, results
         FROM playbook_runs WHERE id = $1 AND company_id = $2 FOR UPDATE",
    )
    .bind(&run_id)
    .bind(&tenant.company_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((playbook_id, incident_id, status, results_value)) = row else {
        tx.rollback().await?;
        return Err(AppError::not_found("ejecución de playbook no encontrada"));
    };
    if status != "awaiting_approval" {
        tx.rollback().await?;
        return Err(AppError::bad_request(
            "la ejecución no está esperando aprobación",
        ));
    }
    let mut results = results_value.as_array().cloned().unwrap_or_default();
    let position = pending_position(&results)
        .ok_or_else(|| AppError::bad_request("no hay paso pendiente de aprobación"))?;
    results[position]["status"] = json!("rejected");
    let rejected_step = results[position].clone();
    let results_value = Value::Array(results);
    sqlx::query(
        "UPDATE playbook_runs
         SET status = 'rejected', results = $1, completed_at = NOW()
         WHERE id = $2 AND company_id = $3",
    )
    .bind(&results_value)
    .bind(&run_id)
    .bind(&tenant.company_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "playbook.run_rejected",
        "playbook_run",
        &run_id,
        json!({"step": rejected_step}),
    )
    .await;
    Ok(Json(json!({
        "id": run_id, "playbook_id": playbook_id, "incident_id": incident_id,
        "status": "rejected", "results": results_value
    })))
}
