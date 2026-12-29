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
use std::collections::HashMap;
use std::time::Duration;

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn sign_evidence(secret: &str, bytes: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(bytes);
    format!("hmac-sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub(crate) fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).unwrap_or_default(),
                        canonical_json(&map[key])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn forensic_seal_key(config: &crate::config::Config) -> AppResult<(&str, &'static str)> {
    if let Some(key) = config
        .forensic_seal_key
        .as_deref()
        .filter(|key| !key.trim().is_empty())
    {
        if config.production && key.len() < 32 {
            return Err(AppError::service_unavailable(
                "FORENSIC_SEAL_KEY debe tener al menos 32 caracteres en producción",
            ));
        }
        return Ok((key, "FORENSIC_SEAL_KEY"));
    }
    if config.production {
        return Err(AppError::service_unavailable(
            "FORENSIC_SEAL_KEY es obligatorio en producción para sellar evidencia forense",
        ));
    }
    Ok((config.jwt_secret.as_str(), "JWT_SECRET"))
}

fn custody_entry_hash(
    prev_hash: &str,
    id: &str,
    collection_id: &str,
    company_id: &str,
    action: &str,
    actor_id: Option<&str>,
    details: &Value,
) -> String {
    let payload = format!(
        "{prev_hash}|{id}|{collection_id}|{company_id}|{action}|{}|{}",
        actor_id.unwrap_or(""),
        canonical_json(details)
    );
    sha256_hex(payload.as_bytes())
}

pub(crate) async fn record_custody_event(
    pool: &PgPool,
    collection_id: &str,
    company_id: &str,
    action: &str,
    actor_id: Option<&str>,
    details: Value,
) -> AppResult<()> {
    let mut tx = pool.begin().await?;
    let _: Option<String> = sqlx::query_scalar(
        "SELECT id FROM forensic_collections
         WHERE id = $1 AND company_id = $2 FOR UPDATE",
    )
    .bind(collection_id)
    .bind(company_id)
    .fetch_optional(&mut *tx)
    .await?;
    let prev_hash: Option<String> = sqlx::query_scalar(
        "SELECT entry_hash FROM forensic_custody_events
         WHERE collection_id = $1 AND company_id = $2 AND entry_hash IS NOT NULL
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(collection_id)
    .bind(company_id)
    .fetch_optional(&mut *tx)
    .await?;
    let prev = prev_hash.unwrap_or_default();
    let id = short_id("CUS");
    let entry_hash = custody_entry_hash(
        &prev,
        &id,
        collection_id,
        company_id,
        action,
        actor_id,
        &details,
    );
    sqlx::query(
        "INSERT INTO forensic_custody_events
            (id, collection_id, company_id, action, actor_id, details, prev_hash, entry_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&id)
    .bind(collection_id)
    .bind(company_id)
    .bind(action)
    .bind(actor_id)
    .bind(&details)
    .bind(&prev)
    .bind(&entry_hash)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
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
    let rows: Vec<(
        String,
        String,
        Option<String>,
        Value,
        Option<String>,
        Option<String>,
        i64,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, action, actor_id, details, prev_hash, entry_hash, seq, created_at
         FROM forensic_custody_events
         WHERE collection_id = $1 AND company_id = $2
         ORDER BY seq ASC",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "collection_id": collection_id,
        "events": rows.into_iter().map(|(id, action, actor_id, details, prev_hash, entry_hash, seq, created_at)| {
            json!({"id": id, "action": action, "actor_id": actor_id, "details": details,
                   "prev_hash": prev_hash, "entry_hash": entry_hash, "seq": seq,
                   "created_at": created_at})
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

pub async fn verify_forensic_custody(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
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
    let rows: Vec<(
        String,
        String,
        Option<String>,
        Value,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT id, action, actor_id, details, prev_hash, entry_hash
         FROM forensic_custody_events
         WHERE collection_id = $1 AND company_id = $2
         ORDER BY seq ASC",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let mut expected_prev = String::new();
    let mut hashed_entries = 0usize;
    let mut legacy_entries = 0usize;
    let mut broken_index: Option<usize> = None;
    for (index, (id, action, actor_id, details, prev_hash, entry_hash)) in rows.iter().enumerate() {
        let Some(entry_hash) = entry_hash else {
            legacy_entries += 1;
            continue;
        };
        let actual_prev = prev_hash.clone().unwrap_or_default();
        let computed = custody_entry_hash(
            &expected_prev,
            id,
            &collection_id,
            &tenant.company_id,
            action,
            actor_id.as_deref(),
            details,
        );
        if actual_prev != expected_prev || entry_hash != &computed {
            broken_index = Some(index);
            break;
        }
        expected_prev = entry_hash.clone();
        hashed_entries += 1;
    }
    let valid = broken_index.is_none();
    Ok(Json(json!({
        "collection_id": collection_id,
        "valid": valid,
        "chain_valid": valid,
        "entries": rows.len(),
        "hashed_entries": hashed_entries,
        "legacy_entries": legacy_entries,
        "broken_index": broken_index,
        "root_hash": expected_prev
    })))
}

pub async fn seal_forensics(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<(StatusCode, Json<Value>)> {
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
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        "SELECT id, incident_id, asset_id, status, artifacts_hash, signature, completed_at
         FROM forensic_collections WHERE id = $1 AND company_id = $2",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((_id, incident_id, asset_id, status, hash, signature, completed_at)) = row else {
        return Err(AppError::not_found("recolección forense no encontrada"));
    };
    if status != "completed" {
        return Err(AppError::bad_request(
            "solo se puede sellar una recolección completada",
        ));
    }
    let Some(hash) = hash else {
        return Err(AppError::bad_request("la recolección no tiene hash"));
    };
    let rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, action, prev_hash, COALESCE(entry_hash, '')
         FROM forensic_custody_events
         WHERE collection_id = $1 AND company_id = $2
         ORDER BY seq ASC",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let custody_root = rows
        .iter()
        .rev()
        .map(|row| row.3.clone())
        .find(|hash| !hash.is_empty())
        .unwrap_or_default();
    let now = Utc::now();
    let (seal_key, key_source) = forensic_seal_key(&state.config)?;
    let provider = if state.config.s3.is_some() {
        "s3-worm"
    } else {
        "local"
    };
    let mode = state.config.forensic_worm_mode.clone();
    let retention_until = (now + chrono::Duration::days(state.config.forensic_worm_retention_days))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let seal_id = short_id("SEAL");
    let object_key = format!(
        "forensics/{}/{}/{}/manifest.json",
        tenant.company_id, collection_id, seal_id
    );
    let manifest_payload = json!({
        "kind": "sentinel-forensic-seal-v1",
        "collection_id": collection_id,
        "company_id": tenant.company_id,
        "incident_id": incident_id,
        "asset_id": asset_id,
        "artifacts_hash": hash,
        "signature": signature,
        "completed_at": completed_at,
        "custody_root": custody_root,
        "custody_entries": rows.len(),
        "provider": provider,
        "worm_mode": mode,
        "retention_until": retention_until,
        "sealed_at": now,
        "sealed_by": tenant.user_id
    });
    let payload_bytes = serde_json::to_vec_pretty(&manifest_payload)
        .map_err(|_| AppError::internal("no se pudo serializar el manifiesto forense"))?;
    let seal_hash = sha256_hex(&payload_bytes);
    let seal_hmac = sign_evidence(seal_key, &payload_bytes);
    let worm_uri = crate::services::storage::put_worm_object(
        &state,
        &object_key,
        &payload_bytes,
        &retention_until,
        &mode,
    )
    .await?;
    let object_uri = worm_uri.unwrap_or_else(|| format!("local:{object_key}"));
    let details = json!({
        "artifacts_hash": hash,
        "custody_root": custody_root,
        "worm_mode": mode,
        "retention_until": retention_until,
        "object_uri": object_uri,
        "key_source": key_source
    });
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO forensic_seals
            (id, collection_id, company_id, provider, object_key, seal_hash, hmac, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING created_at",
    )
    .bind(&seal_id)
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .bind(provider)
    .bind(&object_key)
    .bind(&seal_hash)
    .bind(&seal_hmac)
    .bind(&details)
    .fetch_one(&state.pool)
    .await?;
    record_custody_event(
        &state.pool,
        &collection_id,
        &tenant.company_id,
        "sealed",
        Some(&tenant.user_id),
        json!({"seal_id": seal_id, "seal_hash": seal_hash, "provider": provider,
               "object_uri": object_uri}),
    )
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "forensics.sealed",
        "forensic_collection",
        &collection_id,
        json!({"seal_id": seal_id, "provider": provider, "seal_hash": seal_hash}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": seal_id, "collection_id": collection_id, "provider": provider,
            "object_key": object_key, "object_uri": object_uri,
            "seal_hash": seal_hash, "hmac": seal_hmac, "details": details,
            "created_at": created_at
        })),
    ))
}

pub async fn list_forensic_seals(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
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
    let rows: Vec<(
        String,
        String,
        Option<String>,
        String,
        String,
        Value,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, provider, object_key, seal_hash, hmac, details, created_at
         FROM forensic_seals WHERE collection_id = $1 AND company_id = $2
         ORDER BY created_at DESC",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, provider, object_key, seal_hash, hmac, details, created_at)| {
                    json!({"id": id, "provider": provider, "object_key": object_key,
                       "seal_hash": seal_hash, "hmac": hmac, "details": details,
                       "created_at": created_at})
                },
            )
            .collect(),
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
    let seal_rows: Vec<(String, String, Option<String>, String, String, Value)> = sqlx::query_as(
        "SELECT id, provider, object_key, seal_hash, hmac, details
         FROM forensic_seals WHERE collection_id = $1 AND company_id = $2
         ORDER BY created_at ASC",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let mut seals_report = Vec::new();
    let mut seals_valid = true;
    for (seal_id, provider, object_key, seal_hash, stored_hmac, details) in seal_rows {
        let key_source = details
            .get("key_source")
            .and_then(Value::as_str)
            .unwrap_or("FORENSIC_SEAL_KEY");
        let key_result: Result<&str, String> = if key_source == "JWT_SECRET" {
            if state.config.production {
                Err("sello usa JWT_SECRET pero el entorno es producción".to_string())
            } else {
                Ok(state.config.jwt_secret.as_str())
            }
        } else {
            match state.config.forensic_seal_key.as_deref() {
                Some(key) if !key.trim().is_empty() => Ok(key),
                _ => Err("FORENSIC_SEAL_KEY no disponible para verificar el sello".to_string()),
            }
        };
        let object_result = match object_key.as_deref() {
            Some(key) if !key.is_empty() => crate::services::storage::get_object(&state, key)
                .await
                .map_err(|err| err.to_string()),
            _ => Err("sello sin object_key".to_string()),
        };
        let report = match object_result {
            Ok(object_bytes) => {
                let computed_seal_hash = sha256_hex(&object_bytes);
                let seal_hash_matches = computed_seal_hash == seal_hash;
                let hmac_valid = match key_result {
                    Ok(key) => stored_hmac == sign_evidence(key, &object_bytes),
                    Err(_) => false,
                };
                let manifest_matches = serde_json::from_slice::<Value>(&object_bytes)
                    .map(|manifest| {
                        manifest
                            .get("collection_id")
                            .and_then(Value::as_str)
                            .map(|v| v == collection_id)
                            .unwrap_or(false)
                            && manifest
                                .get("company_id")
                                .and_then(Value::as_str)
                                .map(|v| v == tenant.company_id)
                                .unwrap_or(false)
                            && manifest
                                .get("artifacts_hash")
                                .and_then(Value::as_str)
                                .map(|v| stored_hash.as_deref() == Some(v))
                                .unwrap_or(false)
                    })
                    .unwrap_or(false);
                let seal_intact = seal_hash_matches && hmac_valid && manifest_matches;
                if !seal_intact {
                    seals_valid = false;
                }
                json!({
                    "id": seal_id, "provider": provider, "object_present": true,
                    "intact": seal_intact, "hash_matches": seal_hash_matches,
                    "hmac_valid": hmac_valid, "manifest_matches": manifest_matches,
                    "seal_hash": seal_hash, "computed_hash": computed_seal_hash
                })
            }
            Err(error) => {
                seals_valid = false;
                json!({
                    "id": seal_id, "provider": provider, "object_present": false,
                    "intact": false, "error": error
                })
            }
        };
        seals_report.push(report);
    }
    let intact = status == "completed" && hash_matches && signature_valid && seals_valid;
    let _ = record_custody_event(
        &state.pool,
        &collection_id,
        &tenant.company_id,
        "verified",
        Some(&tenant.user_id),
        json!({
            "intact": intact, "hash_matches": hash_matches,
            "signature_valid": signature_valid, "seals_valid": seals_valid
        }),
    )
    .await;
    Ok(Json(json!({
        "collection_id": collection_id,
        "status": status,
        "intact": intact,
        "hash_matches": hash_matches,
        "signature_valid": signature_valid,
        "seals_valid": seals_valid,
        "seals_checked": seals_report.len(),
        "seals": seals_report,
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
    let events: Vec<(
        String,
        String,
        Option<String>,
        Value,
        Option<String>,
        Option<String>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, action, actor_id, details, prev_hash, entry_hash, created_at
         FROM forensic_custody_events WHERE collection_id = $1 AND company_id = $2
         ORDER BY seq ASC",
    )
    .bind(&collection_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let custody_root = events
        .last()
        .and_then(|event| event.5.clone())
        .unwrap_or_default();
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
        "custody_root": custody_root,
        "custody": events.into_iter().map(|(id, action, actor_id, details, prev_hash, entry_hash, created_at)| {
            json!({"id": id, "action": action, "actor_id": actor_id, "details": details,
                   "prev_hash": prev_hash, "entry_hash": entry_hash, "created_at": created_at})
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
// Importación de reglas Sigma (condiciones booleanas y correlación)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SigmaImportBody {
    #[serde(default)]
    pub sigma_yaml: Option<String>,
    #[serde(default)]
    pub yaml: Option<String>,
}

enum PreparedSigma {
    Detection(super::secops_sigma::SigmaRuleSpec),
    Correlation(super::secops_sigma::SigmaCorrelationSpec),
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
    let documents = super::secops_sigma::parse_sigma_documents(&raw_yaml)?;
    if documents.is_empty() {
        return Err(AppError::bad_request(
            "no se encontraron selecciones Sigma válidas en el YAML",
        ));
    }
    let ids: Vec<String> = documents.iter().map(|_| short_id("DR")).collect();
    let mut titles: HashMap<String, (String, bool)> = HashMap::new();
    for (document, id) in documents.iter().zip(ids.iter()) {
        let is_detection = document.detection.is_some();
        titles.insert(document.title.to_lowercase(), (id.clone(), is_detection));
        if let Some(yaml_id) = &document.yaml_id {
            titles.insert(yaml_id.to_lowercase(), (id.clone(), is_detection));
        }
    }
    let mut prepared: Vec<PreparedSigma> = Vec::with_capacity(documents.len());
    for document in &documents {
        if let Some(spec) = &document.detection {
            prepared.push(PreparedSigma::Detection(spec.clone()));
            continue;
        }
        let Some(correlation) = &document.correlation else {
            return Err(AppError::bad_request(
                "documento Sigma sin detection ni correlation",
            ));
        };
        let mut rule_ids = Vec::new();
        for reference in &correlation.rule_refs {
            let Some((rule_id, is_detection)) = titles.get(&reference.to_lowercase()) else {
                return Err(AppError::bad_request(format!(
                    "la correlación '{}' referencia una regla desconocida: {reference}",
                    document.title
                )));
            };
            if !is_detection {
                return Err(AppError::bad_request(format!(
                    "la correlación '{}' solo puede referenciar reglas de detección: {reference}",
                    document.title
                )));
            }
            rule_ids.push(rule_id.clone());
        }
        let spec = super::secops_sigma::SigmaCorrelationSpec {
            kind: super::secops_sigma::default_correlation_kind(),
            correlation_type: correlation.correlation_type.clone(),
            rule_ids,
            group_by: correlation.group_by.clone(),
            value_field: correlation.value_field.clone(),
            timespan_seconds: correlation.timespan_seconds,
            threshold: correlation.threshold,
            condition_op: correlation.condition_op.clone(),
        };
        prepared.push(PreparedSigma::Correlation(spec));
    }

    let mut created = Vec::new();
    for ((document, id), prepared) in documents.iter().zip(ids.iter()).zip(prepared.iter()) {
        let (kind, event_type, field, operator, value, sigma_value) = match prepared {
            PreparedSigma::Detection(spec) => {
                let (field, operator, value) = spec
                    .first_condition()
                    .unwrap_or_else(|| (String::new(), "contains".to_string(), String::new()));
                let sigma_value = serde_json::to_value(spec)
                    .map_err(|_| AppError::internal("no se pudo serializar la regla Sigma"))?;
                (
                    "detection",
                    document.event_type.clone(),
                    field,
                    operator,
                    value,
                    sigma_value,
                )
            }
            PreparedSigma::Correlation(spec) => {
                let sigma_value = serde_json::to_value(spec).map_err(|_| {
                    AppError::internal("no se pudo serializar la correlación Sigma")
                })?;
                (
                    "correlation",
                    String::new(),
                    String::new(),
                    "correlation".to_string(),
                    String::new(),
                    sigma_value,
                )
            }
        };
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO detection_rules
                (id, company_id, name, event_type, field, operator, value, severity, mitre, enabled, sigma)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, $10)
             RETURNING created_at",
        )
        .bind(id)
        .bind(&tenant.company_id)
        .bind(&document.title)
        .bind(&event_type)
        .bind(&field)
        .bind(&operator)
        .bind(&value)
        .bind(&document.severity)
        .bind(&document.mitre)
        .bind(&sigma_value)
        .fetch_one(&state.pool)
        .await?;
        created.push(json!({
            "id": id, "name": document.title, "kind": kind,
            "event_type": event_type, "field": field, "operator": operator,
            "value": value, "severity": document.severity, "mitre": document.mitre,
            "composite": true, "created_at": created_at
        }));
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "detection_rules.sigma_imported",
        "detection_rule",
        &tenant.company_id,
        json!({"documents": documents.len(), "rules": created.len()}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "imported": created.len(),
            "documents": documents.len(),
            "rules": created
        })),
    ))
}

// ---------------------------------------------------------------------------
// UEBA: anomalías de comportamiento sobre telemetría
// ---------------------------------------------------------------------------

async fn ueba_company_settings(pool: &PgPool, company_id: &str) -> AppResult<(f64, i32)> {
    let row: Option<(f64, i32)> = sqlx::query_as(
        "SELECT sensitivity, min_baseline_days FROM ueba_settings WHERE company_id = $1",
    )
    .bind(company_id)
    .fetch_optional(pool)
    .await?;
    let (sensitivity, days) = row.unwrap_or((1.0, 7));
    Ok((sensitivity.clamp(0.5, 5.0), days.clamp(1, 30)))
}

async fn compute_ueba_anomalies(
    state: &AppState,
    company_id: &str,
) -> AppResult<(Vec<Value>, usize)> {
    let (sensitivity, baseline_days) = ueba_company_settings(&state.pool, company_id).await?;
    // Mayor sensibilidad => umbral más bajo y por tanto más anomalías.
    let multiplier = 1.0 / sensitivity;
    let baseline_hours = ((baseline_days as f64) * 24.0 - 1.0).max(1.0);
    let suppressions: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, entity FROM ueba_suppressions
         WHERE company_id = $1 AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    let is_suppressed = |kind: &str, entity: &str| {
        suppressions
            .iter()
            .any(|(suppressed_kind, suppressed_entity)| {
                suppressed_kind.eq_ignore_ascii_case(kind)
                    && (suppressed_entity == "*" || suppressed_entity.eq_ignore_ascii_case(entity))
            })
    };
    let mut suppressed_count = 0usize;
    let mut anomalies = Vec::new();
    let user_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT user_name,
                COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour')::bigint,
                COUNT(*) FILTER (WHERE created_at <= NOW() - INTERVAL '1 hour')::bigint
         FROM telemetry_events
         WHERE company_id = $1 AND user_name <> ''
           AND created_at > NOW() - ($2 * INTERVAL '1 day')
         GROUP BY user_name",
    )
    .bind(company_id)
    .bind(baseline_days)
    .fetch_all(&state.pool)
    .await?;
    for (user_name, recent, baseline) in user_rows {
        let hourly = (baseline as f64 / baseline_hours).max(0.5);
        let threshold = 3.0 * multiplier * hourly;
        let recent_f = recent as f64;
        if recent >= 5 && recent_f > threshold {
            if is_suppressed("user_spike", &user_name) {
                suppressed_count += 1;
                continue;
            }
            anomalies.push(json!({
                "kind": "user_spike",
                "entity": user_name,
                "severity": "alta",
                "recent_events": recent,
                "baseline_events": baseline,
                "baseline_days": baseline_days,
                "baseline_hourly": (hourly * 100.0).round() / 100.0,
                "ratio": ((recent_f / hourly) * 10.0).round() / 10.0,
                "threshold": (threshold * 10.0).round() / 10.0,
                "detail": format!(
                    "El usuario '{}' generó {} eventos en la última hora (línea base del tenant ~{:.1}/hora en {} días).",
                    user_name, recent, hourly, baseline_days
                )
            }));
        }
    }
    let source_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT source_ip,
                COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour')::bigint,
                COUNT(*) FILTER (WHERE created_at <= NOW() - INTERVAL '1 hour')::bigint
         FROM telemetry_events
         WHERE company_id = $1 AND source_ip <> ''
           AND created_at > NOW() - ($2 * INTERVAL '1 day')
         GROUP BY source_ip",
    )
    .bind(company_id)
    .bind(baseline_days)
    .fetch_all(&state.pool)
    .await?;
    for (source_ip, recent, baseline) in source_rows {
        let hourly = (baseline as f64 / baseline_hours).max(1.0);
        let threshold = 4.0 * multiplier * hourly;
        let recent_f = recent as f64;
        if recent >= 10 && recent_f > threshold {
            if is_suppressed("source_ip_spike", &source_ip) {
                suppressed_count += 1;
                continue;
            }
            anomalies.push(json!({
                "kind": "source_ip_spike",
                "entity": source_ip,
                "severity": "alta",
                "recent_events": recent,
                "baseline_events": baseline,
                "baseline_days": baseline_days,
                "baseline_hourly": (hourly * 100.0).round() / 100.0,
                "ratio": ((recent_f / hourly) * 10.0).round() / 10.0,
                "threshold": (threshold * 10.0).round() / 10.0,
                "detail": format!(
                    "La IP '{}' originó {} eventos en la última hora (línea base del tenant ~{:.1}/hora en {} días).",
                    source_ip, recent, hourly, baseline_days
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
        if is_suppressed("off_hours_admin", &user_name) {
            suppressed_count += 1;
            continue;
        }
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
        if is_suppressed("new_high_severity_process", &process_name) {
            suppressed_count += 1;
            continue;
        }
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
    Ok((anomalies, suppressed_count))
}

pub async fn ueba_anomalies(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let (anomalies, suppressed_count) = compute_ueba_anomalies(&state, &tenant.company_id).await?;
    let (sensitivity, min_baseline_days) =
        ueba_company_settings(&state.pool, &tenant.company_id).await?;
    Ok(Json(json!({
        "count": anomalies.len(),
        "suppressed_count": suppressed_count,
        "settings": {
            "sensitivity": sensitivity,
            "min_baseline_days": min_baseline_days
        },
        "anomalies": anomalies
    })))
}

pub async fn get_ueba_settings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let (sensitivity, min_baseline_days) =
        ueba_company_settings(&state.pool, &tenant.company_id).await?;
    Ok(Json(json!({
        "sensitivity": sensitivity,
        "min_baseline_days": min_baseline_days
    })))
}

#[derive(Debug, Deserialize)]
pub struct UebaSettingsInput {
    #[serde(default)]
    pub sensitivity: Option<f64>,
    #[serde(default)]
    pub min_baseline_days: Option<i32>,
}

pub async fn update_ueba_settings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UebaSettingsInput>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let (current_sensitivity, current_days) =
        ueba_company_settings(&state.pool, &tenant.company_id).await?;
    let sensitivity = payload.sensitivity.unwrap_or(current_sensitivity);
    if !sensitivity.is_finite() || !(0.5..=5.0).contains(&sensitivity) {
        return Err(AppError::bad_request(
            "sensitivity debe estar entre 0.5 y 5.0",
        ));
    }
    let min_baseline_days = payload.min_baseline_days.unwrap_or(current_days);
    if !(1..=30).contains(&min_baseline_days) {
        return Err(AppError::bad_request(
            "min_baseline_days debe estar entre 1 y 30",
        ));
    }
    sqlx::query(
        "INSERT INTO ueba_settings (company_id, sensitivity, min_baseline_days, updated_at)
         VALUES ($1, $2, $3, NOW())
         ON CONFLICT (company_id) DO UPDATE
         SET sensitivity = EXCLUDED.sensitivity,
             min_baseline_days = EXCLUDED.min_baseline_days,
             updated_at = NOW()",
    )
    .bind(&tenant.company_id)
    .bind(sensitivity)
    .bind(min_baseline_days)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "ueba.settings_updated",
        "ueba_settings",
        &tenant.company_id,
        json!({"sensitivity": sensitivity, "min_baseline_days": min_baseline_days}),
    )
    .await;
    Ok(Json(json!({
        "sensitivity": sensitivity,
        "min_baseline_days": min_baseline_days
    })))
}

pub async fn list_ueba_suppressions(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        String,
        String,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, kind, entity, reason, expires_at, created_at
             FROM ueba_suppressions WHERE company_id = $1
             ORDER BY created_at DESC LIMIT 200",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, kind, entity, reason, expires_at, created_at)| {
                json!({"id": id, "kind": kind, "entity": entity, "reason": reason,
                       "expires_at": expires_at, "created_at": created_at})
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize)]
pub struct UebaSuppressionInput {
    pub kind: String,
    pub entity: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_hours: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

pub async fn create_ueba_suppression(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UebaSuppressionInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let kind = payload.kind.trim().to_lowercase();
    if !matches!(
        kind.as_str(),
        "user_spike" | "source_ip_spike" | "off_hours_admin" | "new_high_severity_process"
    ) {
        return Err(AppError::bad_request("kind de supresión UEBA inválido"));
    }
    let entity = payload.entity.trim();
    if entity.is_empty() || entity.chars().count() > 200 {
        return Err(AppError::bad_request("entity obligatorio (máx. 200)"));
    }
    if payload.reason.chars().count() > 500 {
        return Err(AppError::bad_request("reason demasiado largo (máx. 500)"));
    }
    let expires_at = payload.expires_at.or_else(|| {
        payload
            .expires_hours
            .map(|hours| Utc::now() + chrono::Duration::hours(hours.clamp(1, 24 * 365)))
    });
    let id = short_id("USP");
    let returned_id: String = sqlx::query_scalar(
        "INSERT INTO ueba_suppressions
            (id, company_id, kind, entity, reason, expires_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (company_id, kind, entity) DO UPDATE
         SET reason = EXCLUDED.reason, expires_at = EXCLUDED.expires_at,
             created_by = EXCLUDED.created_by, created_at = NOW()
         RETURNING id",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&kind)
    .bind(entity)
    .bind(payload.reason.trim())
    .bind(expires_at)
    .bind(&tenant.user_id)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "ueba.suppression_created",
        "ueba_suppression",
        &returned_id,
        json!({"kind": kind, "entity": entity, "expires_at": expires_at}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": returned_id, "kind": kind, "entity": entity,
                   "reason": payload.reason.trim(), "expires_at": expires_at})),
    ))
}

pub async fn delete_ueba_suppression(
    Path(suppression_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let affected = sqlx::query("DELETE FROM ueba_suppressions WHERE id = $1 AND company_id = $2")
        .bind(&suppression_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("supresión UEBA no encontrada"));
    }
    Ok(Json(json!({"ok": true})))
}

async fn analyze_ueba_for_company(state: &AppState, company_id: &str) -> AppResult<Vec<String>> {
    let (anomalies, _) = compute_ueba_anomalies(state, company_id).await?;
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
    let (anomalies, suppressed_count) = compute_ueba_anomalies(&state, &tenant.company_id).await?;
    let incident_ids = analyze_ueba_for_company(&state, &tenant.company_id).await?;
    Ok(Json(json!({
        "anomalies_count": anomalies.len(),
        "suppressed_count": suppressed_count,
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
        "disable_user",
        "enable_user",
        "force_logout",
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
        if let Some(retries) = step.get("retries") {
            if !retries.as_u64().is_some_and(|value| value <= 5) {
                return Err(AppError::bad_request(
                    "retries del paso debe ser un entero entre 0 y 5",
                ));
            }
        }
        if let Some(when) = step.get("when") {
            if !when.is_null() && !when.is_object() {
                return Err(AppError::bad_request("when del paso debe ser un objeto"));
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

fn status_condition_matches(rule: &Value, actual: &str) -> bool {
    let normalized = match actual {
        "would_run" => "completed",
        "would_require_approval" => "pending_approval",
        other => other,
    };
    let check = |expected: &str| {
        expected.eq_ignore_ascii_case(actual)
            || expected.eq_ignore_ascii_case(normalized)
            || (expected.eq_ignore_ascii_case("completed") && actual == "would_run")
            || (expected.eq_ignore_ascii_case("pending_approval")
                && actual == "would_require_approval")
    };
    match rule {
        Value::String(expected) => check(expected),
        Value::Array(items) => items.iter().filter_map(Value::as_str).any(check),
        _ => false,
    }
}

fn step_when_matches(
    when: Option<&Value>,
    incident: Option<&IncidentCtx>,
    results: &[Value],
) -> bool {
    let Some(when) = when else {
        return true;
    };
    let Some(map) = when.as_object() else {
        return true;
    };
    for (key, value) in map {
        match key.as_str() {
            "severity" | "verdict" | "status" | "title_contains" => {
                let mut single = serde_json::Map::new();
                single.insert(key.clone(), value.clone());
                if !playbook_conditions_match(&Value::Object(single), incident) {
                    return false;
                }
            }
            "tags" => {
                let mut single = serde_json::Map::new();
                single.insert(key.clone(), value.clone());
                if !playbook_conditions_match(&Value::Object(single), incident) {
                    return false;
                }
            }
            "previous_status" => {
                let actual = results
                    .last()
                    .and_then(|result| result.get("status"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !status_condition_matches(value, actual) {
                    return false;
                }
            }
            "step_status" => {
                let Some(spec) = value.as_object() else {
                    return false;
                };
                let index = spec
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|v| v as usize);
                let Some(expected) = spec.get("status") else {
                    return false;
                };
                let found = results.iter().find(|result| {
                    index.is_none_or(|wanted| {
                        result.get("index").and_then(Value::as_u64) == Some(wanted as u64)
                    })
                });
                let actual = found
                    .and_then(|result| result.get("status"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !status_condition_matches(expected, actual) {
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
        "block_ip"
            | "isolate_asset"
            | "restore_network"
            | "command"
            | "kill_process"
            | "disable_user"
            | "enable_user"
            | "force_logout"
    )
}

fn step_result_value(
    index: usize,
    action: &str,
    result: AppResult<Value>,
    attempts: usize,
) -> Value {
    match result {
        Ok(detail) => json!({
            "index": index, "action": action, "status": "completed",
            "attempts": attempts, "result": detail
        }),
        Err(err) => json!({
            "index": index, "action": action, "status": "failed",
            "attempts": attempts, "error": err.to_string()
        }),
    }
}

fn step_retries(step: &Value) -> usize {
    step.get("retries")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(5) as usize
}

async fn resolve_company_user(
    state: &AppState,
    company_id: &str,
    args: &Value,
) -> AppResult<(String, String, bool, String)> {
    let user_id = args
        .get("user_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let email = args
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if user_id.is_none() && email.is_none() {
        return Err(AppError::bad_request(
            "la acción requiere args.user_id o args.email",
        ));
    }
    let row: Option<(String, String, bool, String)> = if let Some(user_id) = user_id {
        sqlx::query_as(
            "SELECT id, email, is_active, role FROM users WHERE id = $1 AND company_id = $2",
        )
        .bind(user_id)
        .bind(company_id)
        .fetch_optional(&state.pool)
        .await?
    } else {
        sqlx::query_as(
            "SELECT id, email, is_active, role FROM users
             WHERE lower(email) = lower($1) AND company_id = $2",
        )
        .bind(email.unwrap_or(""))
        .bind(company_id)
        .fetch_optional(&state.pool)
        .await?
    };
    row.ok_or_else(|| AppError::not_found("usuario no encontrado"))
}

async fn execute_playbook_step_with_retries(
    state: &AppState,
    company_id: &str,
    incident_id: Option<&str>,
    step: &Value,
) -> (AppResult<Value>, usize) {
    let max_retries = step_retries(step);
    let mut attempts = 0usize;
    loop {
        attempts += 1;
        let outcome = execute_playbook_step(state, company_id, incident_id, step).await;
        if outcome.is_ok() || attempts > max_retries {
            return (outcome, attempts);
        }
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
        "disable_user" | "enable_user" => {
            let (user_id, email, is_active, role) =
                resolve_company_user(state, company_id, &args).await?;
            let enable = action == "enable_user";
            if enable {
                sqlx::query("UPDATE users SET is_active = TRUE WHERE id = $1 AND company_id = $2")
                    .bind(&user_id)
                    .bind(company_id)
                    .execute(&state.pool)
                    .await?;
                if let Some(incident_id) = incident_id {
                    record_action(
                        &state.pool,
                        company_id,
                        incident_id,
                        "enable_user",
                        &email,
                        "executed",
                        json!({"via": "playbook", "user_id": user_id}),
                    )
                    .await;
                }
                Ok(json!({"user_id": user_id, "email": email, "enabled": true}))
            } else {
                if !is_active {
                    return Ok(
                        json!({"user_id": user_id, "email": email, "disabled": true, "already_disabled": true}),
                    );
                }
                if role == "administrador" {
                    let active_admins: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM users
                         WHERE company_id = $1 AND role = 'administrador' AND is_active = TRUE",
                    )
                    .bind(company_id)
                    .fetch_one(&state.pool)
                    .await?;
                    if active_admins <= 1 {
                        return Err(AppError::conflict(
                            "no se puede desactivar al último administrador activo",
                        ));
                    }
                }
                sqlx::query("UPDATE users SET is_active = FALSE WHERE id = $1 AND company_id = $2")
                    .bind(&user_id)
                    .bind(company_id)
                    .execute(&state.pool)
                    .await?;
                let revoked = sqlx::query(
                    "UPDATE refresh_tokens SET revoked_at = NOW()
                     WHERE user_id = $1 AND revoked_at IS NULL",
                )
                .bind(&user_id)
                .execute(&state.pool)
                .await?
                .rows_affected();
                if let Some(incident_id) = incident_id {
                    record_action(
                        &state.pool,
                        company_id,
                        incident_id,
                        "disable_user",
                        &email,
                        "executed",
                        json!({"via": "playbook", "user_id": user_id, "sessions_revoked": revoked}),
                    )
                    .await;
                }
                Ok(
                    json!({"user_id": user_id, "email": email, "disabled": true, "sessions_revoked": revoked}),
                )
            }
        }
        "force_logout" => {
            let (user_id, email, _is_active, _role) =
                resolve_company_user(state, company_id, &args).await?;
            let revoked = sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = NOW()
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(&user_id)
            .execute(&state.pool)
            .await?
            .rows_affected();
            if let Some(incident_id) = incident_id {
                record_action(
                    &state.pool,
                    company_id,
                    incident_id,
                    "force_logout",
                    &email,
                    "executed",
                    json!({"via": "playbook", "user_id": user_id, "sessions_revoked": revoked}),
                )
                .await;
            }
            Ok(json!({"user_id": user_id, "email": email, "sessions_revoked": revoked}))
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

async fn playbook_cancel_requested(pool: &PgPool, run_id: &str) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT cancel_requested FROM playbook_runs WHERE id = $1")
        .bind(run_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn run_playbook_instance(
    state: &AppState,
    company_id: &str,
    playbook: &PlaybookRow,
    incident_id: Option<&str>,
) -> AppResult<Value> {
    let incident = match incident_id {
        Some(id) => load_incident_ctx(&state.pool, company_id, id).await?,
        None => None,
    };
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
    let mut cancelled = false;
    for (index, step) in steps.iter().enumerate() {
        let action = step_action(step);
        if playbook_cancel_requested(&state.pool, &run_id).await {
            results.push(json!({
                "index": index, "action": action, "status": "cancelled",
                "reason": "run_cancelled"
            }));
            cancelled = true;
            break;
        }
        if !step_when_matches(step.get("when"), incident.as_ref(), &results) {
            results.push(json!({
                "index": index, "action": action, "status": "skipped",
                "reason": "when_not_met"
            }));
            continue;
        }
        if step_requires_approval(step) {
            results.push(json!({
                "index": index, "action": action, "status": "pending_approval",
                "args": step.get("args").cloned().unwrap_or_else(|| json!({})),
                "retries": step_retries(step)
            }));
            awaiting = true;
            if playbook_cancel_requested(&state.pool, &run_id).await {
                results[index]["status"] = json!("cancelled");
                results[index]["reason"] = json!("run_cancelled");
                awaiting = false;
                cancelled = true;
            }
            break;
        }
        let (outcome, attempts) =
            execute_playbook_step_with_retries(state, company_id, incident_id, step).await;
        results.push(step_result_value(index, action, outcome, attempts));
        if playbook_cancel_requested(&state.pool, &run_id).await {
            cancelled = true;
            if let Some(next_step) = steps.get(index + 1) {
                results.push(json!({
                    "index": index + 1, "action": step_action(next_step),
                    "status": "cancelled", "reason": "run_cancelled"
                }));
            }
            break;
        }
    }
    if awaiting && playbook_cancel_requested(&state.pool, &run_id).await {
        for result in results.iter_mut() {
            if result.get("status").and_then(Value::as_str) == Some("pending_approval") {
                result["status"] = json!("cancelled");
                result["reason"] = json!("run_cancelled");
            }
        }
        awaiting = false;
        cancelled = true;
    }
    let has_failed = results
        .iter()
        .any(|result| result.get("status").and_then(Value::as_str) == Some("failed"));
    let status = if cancelled {
        "cancelled"
    } else if awaiting {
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
    #[serde(default)]
    pub dry_run: bool,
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
    if payload.dry_run {
        let steps: Vec<Value> = playbook.steps.as_array().cloned().unwrap_or_default();
        let mut results: Vec<Value> = Vec::new();
        for (index, step) in steps.iter().enumerate() {
            let action = step_action(step);
            if !step_when_matches(step.get("when"), incident.as_ref(), &results) {
                results.push(json!({
                    "index": index, "action": action, "status": "skipped",
                    "reason": "when_not_met"
                }));
                continue;
            }
            let requires_approval = step_requires_approval(step);
            results.push(json!({
                "index": index,
                "action": action,
                "status": if requires_approval { "would_require_approval" } else { "would_run" },
                "requires_approval": requires_approval,
                "args": step.get("args").cloned().unwrap_or_else(|| json!({})),
                "retries": step_retries(step)
            }));
        }
        let would_run = results
            .iter()
            .filter(|item| item["status"] == "would_run")
            .count();
        let would_require_approval = results
            .iter()
            .filter(|item| item["status"] == "would_require_approval")
            .count();
        let skipped = results
            .iter()
            .filter(|item| item["status"] == "skipped")
            .count();
        crate::audit::record(
            &state.pool,
            &tenant.company_id,
            Some(&tenant.user_id),
            "playbook.run_dry_run",
            "playbook",
            &playbook.id,
            json!({
                "incident_id": incident.as_ref().map(|item| item.id.as_str()),
                "would_run": would_run,
                "would_require_approval": would_require_approval,
                "skipped": skipped
            }),
        )
        .await;
        return Ok((
            StatusCode::OK,
            Json(json!({
                "dry_run": true,
                "status": "dry_run",
                "playbook_id": playbook.id,
                "playbook_name": playbook.name,
                "incident_id": incident.as_ref().map(|item| item.id.as_str()),
                "would_run": would_run,
                "would_require_approval": would_require_approval,
                "skipped": skipped,
                "results": results
            })),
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
        Value,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        "SELECT id, playbook_id, incident_id, status, results, created_at, completed_at,
                rollback_results, rolled_back_at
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
                |(
                    id,
                    playbook_id,
                    incident_id,
                    status,
                    results,
                    created_at,
                    completed_at,
                    rollback_results,
                    rolled_back_at,
                )| {
                    json!({"id": id, "playbook_id": playbook_id, "incident_id": incident_id,
                       "status": status, "results": results, "created_at": created_at,
                       "completed_at": completed_at, "rollback_results": rollback_results,
                       "rolled_back_at": rolled_back_at})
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
    let retries = pending.get("retries").and_then(Value::as_u64).unwrap_or(0);
    let pending_step = json!({"action": action, "args": args, "retries": retries});

    if playbook_cancel_requested(&state.pool, &run_id).await {
        results[position]["status"] = json!("cancelled");
        results[position]["reason"] = json!("run_cancelled");
        let results_value = Value::Array(results);
        sqlx::query(
            "UPDATE playbook_runs
             SET status = 'cancelled', results = $1, completed_at = NOW()
             WHERE id = $2 AND company_id = $3",
        )
        .bind(&results_value)
        .bind(&run_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?;
        crate::audit::record(
            &state.pool,
            &tenant.company_id,
            Some(&tenant.user_id),
            "playbook.run_cancelled",
            "playbook_run",
            &run_id,
            json!({"cancelled_steps": 1, "before_step": index}),
        )
        .await;
        return Ok(Json(json!({
            "id": run_id, "playbook_id": playbook_id, "incident_id": incident_id,
            "status": "cancelled", "results": results_value
        })));
    }

    let (outcome, attempts) = execute_playbook_step_with_retries(
        &state,
        &tenant.company_id,
        incident_id.as_deref(),
        &pending_step,
    )
    .await;
    results[position] = step_result_value(index, &action, outcome, attempts);
    let mut awaiting = false;
    let mut cancelled = playbook_cancel_requested(&state.pool, &run_id).await;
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
        if cancelled {
            if let Some(next_step) = steps.get(index + 1) {
                results.push(json!({
                    "index": index + 1, "action": step_action(next_step),
                    "status": "cancelled", "reason": "run_cancelled"
                }));
            }
        } else {
            let incident_ctx = match incident_id.as_deref() {
                Some(id) => load_incident_ctx(&state.pool, &tenant.company_id, id).await?,
                None => None,
            };
            for (step_index, step) in steps.iter().enumerate().skip(index + 1) {
                let step_action_name = step_action(step);
                if playbook_cancel_requested(&state.pool, &run_id).await {
                    results.push(json!({
                        "index": step_index, "action": step_action_name,
                        "status": "cancelled", "reason": "run_cancelled"
                    }));
                    cancelled = true;
                    break;
                }
                if !step_when_matches(step.get("when"), incident_ctx.as_ref(), &results) {
                    results.push(json!({
                        "index": step_index, "action": step_action_name,
                        "status": "skipped", "reason": "when_not_met"
                    }));
                    continue;
                }
                if step_requires_approval(step) {
                    results.push(json!({
                        "index": step_index, "action": step_action_name,
                        "status": "pending_approval",
                        "args": step.get("args").cloned().unwrap_or_else(|| json!({})),
                        "retries": step_retries(step)
                    }));
                    awaiting = true;
                    if playbook_cancel_requested(&state.pool, &run_id).await {
                        if let Some(last) = results.last_mut() {
                            last["status"] = json!("cancelled");
                            last["reason"] = json!("run_cancelled");
                        }
                        awaiting = false;
                        cancelled = true;
                    }
                    break;
                }
                let (outcome, attempts) = execute_playbook_step_with_retries(
                    &state,
                    &tenant.company_id,
                    incident_id.as_deref(),
                    step,
                )
                .await;
                results.push(step_result_value(
                    step_index,
                    step_action_name,
                    outcome,
                    attempts,
                ));
                if playbook_cancel_requested(&state.pool, &run_id).await {
                    cancelled = true;
                    if let Some(next_step) = steps.get(step_index + 1) {
                        results.push(json!({
                            "index": step_index + 1, "action": step_action(next_step),
                            "status": "cancelled", "reason": "run_cancelled"
                        }));
                    }
                    break;
                }
            }
        }
    }
    let has_failed = results
        .iter()
        .any(|result| result.get("status").and_then(Value::as_str) == Some("failed"));
    let new_status = if cancelled {
        "cancelled"
    } else if awaiting {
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
        if cancelled {
            "playbook.run_cancelled"
        } else {
            "playbook.run_approved"
        },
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

pub async fn cancel_playbook_run(
    Path(run_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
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
    if matches!(status.as_str(), "running" | "approving") {
        sqlx::query(
            "UPDATE playbook_runs
             SET cancel_requested = TRUE, cancel_requested_at = NOW(), cancel_requested_by = $3
             WHERE id = $1 AND company_id = $2",
        )
        .bind(&run_id)
        .bind(&tenant.company_id)
        .bind(&tenant.user_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        crate::audit::record(
            &state.pool,
            &tenant.company_id,
            Some(&tenant.user_id),
            "playbook.run_cancel_requested",
            "playbook_run",
            &run_id,
            json!({"previous_status": status}),
        )
        .await;
        return Ok(Json(json!({
            "id": run_id, "playbook_id": playbook_id, "incident_id": incident_id,
            "status": "cancelling", "previous_status": status,
            "cancel_requested": true, "results": results_value
        })));
    }
    if status != "awaiting_approval" {
        tx.rollback().await?;
        return Err(AppError::bad_request(
            "solo se pueden cancelar ejecuciones en curso o pendientes de aprobación",
        ));
    }
    let mut results = results_value.as_array().cloned().unwrap_or_default();
    let mut cancelled_steps = 0usize;
    for result in results.iter_mut() {
        if result.get("status").and_then(Value::as_str) == Some("pending_approval") {
            result["status"] = json!("cancelled");
            result["reason"] = json!("run_cancelled");
            cancelled_steps += 1;
        }
    }
    let results_value = Value::Array(results);
    sqlx::query(
        "UPDATE playbook_runs
         SET status = 'cancelled', results = $1, completed_at = NOW(),
             cancel_requested = TRUE, cancel_requested_at = NOW(), cancel_requested_by = $4
         WHERE id = $2 AND company_id = $3",
    )
    .bind(&results_value)
    .bind(&run_id)
    .bind(&tenant.company_id)
    .bind(&tenant.user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "playbook.run_cancelled",
        "playbook_run",
        &run_id,
        json!({"cancelled_steps": cancelled_steps}),
    )
    .await;
    Ok(Json(json!({
        "id": run_id, "playbook_id": playbook_id, "incident_id": incident_id,
        "status": "cancelled", "cancel_requested": true, "results": results_value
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

pub async fn rollback_playbook_run(
    Path(run_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_approve_proposals() {
        return Err(AppError::forbidden("se requiere permiso proposals.approve"));
    }
    let claimed: Option<(Option<String>, Option<String>, Value)> = sqlx::query_as(
        "UPDATE playbook_runs
         SET status = 'rolling_back'
         WHERE id = $1 AND company_id = $2
           AND status IN ('completed', 'failed', 'rejected', 'cancelled')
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
            "solo se puede revertir una ejecución completada, fallida, rechazada o ya revertida",
        ));
    };
    let results = results_value.as_array().cloned().unwrap_or_default();
    let mut rollback_results: Vec<Value> = Vec::new();
    for item in &results {
        if item.get("status").and_then(Value::as_str) != Some("completed") {
            continue;
        }
        let index = item.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
        let action = item.get("action").and_then(Value::as_str).unwrap_or("");
        let result = item.get("result").cloned().unwrap_or_else(|| json!({}));
        let args = item.get("args").cloned().unwrap_or_else(|| json!({}));
        match action {
            "isolate_asset" | "restore_network" => {
                let Some(asset_id) = result.get("asset_id").and_then(Value::as_str) else {
                    rollback_results.push(json!({
                        "index": index, "action": action, "status": "skipped",
                        "reason": "resultado sin asset_id"
                    }));
                    continue;
                };
                let inverse = if action == "isolate_asset" {
                    "restore_network"
                } else {
                    "isolate_asset"
                };
                let inverse_step = json!({"action": inverse, "args": {"asset_id": asset_id}});
                let outcome = execute_playbook_step(
                    &state,
                    &tenant.company_id,
                    incident_id.as_deref(),
                    &inverse_step,
                )
                .await;
                rollback_results.push(match outcome {
                    Ok(detail) => json!({
                        "index": index, "action": action, "rollback_action": inverse,
                        "status": "completed", "result": detail
                    }),
                    Err(err) => json!({
                        "index": index, "action": action, "rollback_action": inverse,
                        "status": "failed", "error": err.to_string()
                    }),
                });
            }
            "block_ip" => {
                let ip = result
                    .get("ip")
                    .and_then(Value::as_str)
                    .or_else(|| args.get("ip").and_then(Value::as_str))
                    .unwrap_or("");
                if ip.is_empty() {
                    rollback_results.push(json!({
                        "index": index, "action": action, "status": "skipped",
                        "reason": "sin IP en el resultado"
                    }));
                    continue;
                }
                let affected = sqlx::query(
                    "UPDATE blocked_entities SET active = FALSE
                     WHERE kind = 'ip' AND value = $1 AND active = TRUE
                       AND (company_id = $2 OR company_id IS NULL)",
                )
                .bind(ip)
                .bind(&tenant.company_id)
                .execute(&state.pool)
                .await?
                .rows_affected();
                rollback_results.push(json!({
                    "index": index, "action": action, "rollback_action": "unblock_ip",
                    "status": "completed", "result": {"ip": ip, "unblocked": affected > 0},
                    "affected": affected
                }));
            }
            "disable_user" | "enable_user" => {
                let inverse = if action == "disable_user" {
                    "enable_user"
                } else {
                    "disable_user"
                };
                let user_id = result
                    .get("user_id")
                    .and_then(Value::as_str)
                    .or_else(|| args.get("user_id").and_then(Value::as_str))
                    .map(str::to_string);
                let email = result
                    .get("email")
                    .and_then(Value::as_str)
                    .or_else(|| args.get("email").and_then(Value::as_str))
                    .map(str::to_string);
                let mut inverse_args = serde_json::Map::new();
                if let Some(user_id) = &user_id {
                    inverse_args.insert("user_id".to_string(), json!(user_id));
                } else if let Some(email) = &email {
                    inverse_args.insert("email".to_string(), json!(email));
                } else {
                    rollback_results.push(json!({
                        "index": index, "action": action, "status": "skipped",
                        "reason": "sin user_id/email"
                    }));
                    continue;
                }
                let inverse_step = json!({"action": inverse, "args": Value::Object(inverse_args)});
                let outcome = execute_playbook_step(
                    &state,
                    &tenant.company_id,
                    incident_id.as_deref(),
                    &inverse_step,
                )
                .await;
                rollback_results.push(match outcome {
                    Ok(detail) => json!({
                        "index": index, "action": action, "rollback_action": inverse,
                        "status": "completed", "result": detail
                    }),
                    Err(err) => json!({
                        "index": index, "action": action, "rollback_action": inverse,
                        "status": "failed", "error": err.to_string()
                    }),
                });
            }
            "force_logout" => {
                rollback_results.push(json!({
                    "index": index, "action": action, "status": "skipped",
                    "reason": "sesiones revocadas no son reversibles"
                }));
            }
            "command" => {
                let command_type = result
                    .get("command_type")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let asset_id = result
                    .get("asset_id")
                    .and_then(Value::as_str)
                    .or_else(|| args.get("asset_id").and_then(Value::as_str))
                    .unwrap_or("");
                let inverse = match command_type {
                    "isolate_network" => Some("restore_network"),
                    "restore_network" => Some("isolate_network"),
                    _ => None,
                };
                let Some(inverse) = inverse else {
                    rollback_results.push(json!({
                        "index": index, "action": action,
                        "status": "skipped", "reason": "comando no reversible"
                    }));
                    continue;
                };
                if asset_id.is_empty() {
                    rollback_results.push(json!({
                        "index": index, "action": action, "status": "skipped",
                        "reason": "sin asset_id"
                    }));
                    continue;
                }
                let inverse_step = json!({"action": "command", "args": {
                    "asset_id": asset_id, "command_type": inverse
                }});
                let outcome = execute_playbook_step(
                    &state,
                    &tenant.company_id,
                    incident_id.as_deref(),
                    &inverse_step,
                )
                .await;
                rollback_results.push(match outcome {
                    Ok(detail) => json!({
                        "index": index, "action": action, "rollback_action": inverse,
                        "status": "completed", "result": detail
                    }),
                    Err(err) => json!({
                        "index": index, "action": action, "rollback_action": inverse,
                        "status": "failed", "error": err.to_string()
                    }),
                });
            }
            "tag_incident" => {
                let tags_added: Vec<String> = result
                    .get("tags_added")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if incident_id.is_none() || tags_added.is_empty() {
                    rollback_results.push(json!({
                        "index": index, "action": action, "status": "skipped",
                        "reason": "sin etiquetas o incidente"
                    }));
                    continue;
                }
                sqlx::query(
                    "UPDATE incidents
                     SET tags = COALESCE((SELECT array_agg(DISTINCT tag)
                                          FROM unnest(tags) AS tag
                                          WHERE tag <> ALL($2::text[])), '{}'),
                         updated_at = NOW()
                     WHERE id = $1 AND company_id = $3",
                )
                .bind(incident_id.as_deref().unwrap_or(""))
                .bind(&tags_added)
                .bind(&tenant.company_id)
                .execute(&state.pool)
                .await?;
                rollback_results.push(json!({
                    "index": index, "action": action, "rollback_action": "remove_tags",
                    "status": "completed", "result": {"removed_tags": tags_added}
                }));
            }
            _ => {
                rollback_results.push(json!({
                    "index": index, "action": action, "status": "skipped",
                    "reason": "acción no reversible"
                }));
            }
        }
    }
    let rollback_value = Value::Array(rollback_results);
    let rolled_back_at = Utc::now();
    sqlx::query(
        "UPDATE playbook_runs
         SET status = 'rolled_back', rollback_results = $1, rolled_back_at = NOW()
         WHERE id = $2 AND company_id = $3",
    )
    .bind(&rollback_value)
    .bind(&run_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "playbook.run_rolled_back",
        "playbook_run",
        &run_id,
        json!({"playbook_id": playbook_id, "rollback": rollback_value}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        &state,
        &tenant.company_id,
        "playbook.rolled_back",
        json!({"run_id": run_id, "playbook_id": playbook_id, "incident_id": incident_id,
               "rollback_results": rollback_value}),
    )
    .await;
    Ok(Json(json!({
        "id": run_id, "playbook_id": playbook_id, "incident_id": incident_id,
        "status": "rolled_back", "results": results_value,
        "rollback_results": rollback_value, "rolled_back_at": rolled_back_at
    })))
}

#[derive(Debug, Deserialize)]
pub struct SigmaBacktestRequest {
    pub sigma_yaml: String,
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub limit: Option<u32>,
}

pub async fn backtest_sigma_rule(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<SigmaBacktestRequest>,
) -> AppResult<Json<Value>> {
    if payload.sigma_yaml.trim().is_empty() {
        return Err(AppError::bad_request("sigma_yaml obligatorio"));
    }
    if payload.sigma_yaml.chars().count() > 200_000 {
        return Err(AppError::bad_request(
            "YAML Sigma demasiado grande (máx. 200 KB)",
        ));
    }
    let until = payload.until.unwrap_or_else(Utc::now);
    let since = payload
        .since
        .unwrap_or_else(|| until - chrono::Duration::days(30));
    if since >= until {
        return Err(AppError::bad_request(
            "since debe ser anterior a until (RFC3339)",
        ));
    }
    let limit = payload.limit.unwrap_or(1000).clamp(1, 5000) as i64;
    let documents = super::secops_sigma::parse_sigma_documents(&payload.sigma_yaml)?;
    if documents.is_empty() {
        return Err(AppError::bad_request(
            "no se encontraron selecciones Sigma válidas en el YAML",
        ));
    }
    let mut rules: Vec<(String, String, super::secops_sigma::SigmaRuleSpec)> = Vec::new();
    for document in &documents {
        if let Some(spec) = &document.detection {
            rules.push((
                document.title.clone(),
                document.severity.clone(),
                spec.clone(),
            ));
        } else {
            return Err(AppError::bad_request(
                "el backtest solo admite reglas de detección, no correlaciones",
            ));
        }
    }
    if rules.len() > 20 {
        return Err(AppError::bad_request("máximo 20 reglas Sigma por backtest"));
    }

    let rows: Vec<(
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Value,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, event_type, asset_id, process_name, command_line, source_ip, dest_ip,
                file_hash, file_path, user_name, severity, raw, created_at
         FROM telemetry_events
         WHERE company_id = $1 AND created_at >= $2 AND created_at <= $3
         ORDER BY created_at DESC LIMIT $4",
    )
    .bind(&tenant.company_id)
    .bind(since)
    .bind(until)
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;
    let total_analyzed = rows.len();
    let mut results = Vec::new();
    for (name, severity, spec) in &rules {
        let mut matches = 0usize;
        let mut samples = Vec::new();
        for (
            event_id,
            event_type,
            asset_id,
            process_name,
            command_line,
            source_ip,
            dest_ip,
            file_hash,
            file_path,
            user_name,
            event_severity,
            raw,
            created_at,
        ) in &rows
        {
            let input = super::secops::TelemetryInput {
                asset_id: asset_id.clone(),
                event_type: event_type.clone(),
                process_name: process_name.clone(),
                command_line: command_line.clone(),
                source_ip: source_ip.clone(),
                dest_ip: dest_ip.clone(),
                file_hash: file_hash.clone(),
                file_path: file_path.clone(),
                user_name: user_name.clone(),
                severity: event_severity.clone(),
                raw: raw.clone(),
            };
            if super::secops_sigma::evaluate_rule(spec, &input) {
                matches += 1;
                if samples.len() < 20 {
                    samples.push(json!({
                        "event_id": event_id,
                        "event_type": event_type,
                        "asset_id": asset_id,
                        "process_name": process_name,
                        "source_ip": source_ip,
                        "user_name": user_name,
                        "severity": event_severity,
                        "created_at": created_at
                    }));
                }
            }
        }
        results.push(json!({
            "title": name,
            "severity": severity,
            "matches": matches,
            "match_rate": if total_analyzed == 0 {
                0.0
            } else {
                matches as f64 / total_analyzed as f64
            },
            "samples": samples
        }));
    }
    Ok(Json(json!({
        "since": since,
        "until": until,
        "limit": limit,
        "total_events": total_analyzed,
        "truncated": total_analyzed as i64 == limit,
        "rules": results
    })))
}
