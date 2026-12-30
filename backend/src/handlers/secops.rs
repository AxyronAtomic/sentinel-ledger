#![allow(clippy::type_complexity)]

use super::secops_advanced::{
    frequency_seconds, insert_metric_sample, normalize_hunt_frequency, record_custody_event,
    record_discovered_asset, run_matching_playbooks, sha256_hex, sign_evidence, upsert_hardening,
    with_discovery_source, DiscoveryInput, MetricInput,
};
use super::secops_sigma::{
    correlation_matches, evaluate_rule, parse_correlation_spec, parse_rule_spec,
    SigmaCorrelationSpec,
};
use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    security::{api_key::hash_secret, firewall::is_loopback_or_private},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub(crate) fn short_id(prefix: &str) -> String {
    format!("{prefix}-{}", &Uuid::new_v4().simple().to_string()[..12])
}

fn valid_criticality(value: &str) -> bool {
    matches!(value, "baja" | "media" | "alta" | "critica")
}

async fn agent_auth(state: &AppState, headers: &HeaderMap) -> AppResult<(String, String)> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::unauthorized("token de agente requerido"))?;
    let hash = hash_secret(token);
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT id, company_id FROM assets WHERE agent_token_hash = $1")
            .bind(hash)
            .fetch_optional(&state.pool)
            .await?;
    let (asset_id, company_id) =
        row.ok_or_else(|| AppError::unauthorized("token de agente inválido"))?;
    let ip = crate::security::client_ip::client_ip(headers);
    crate::security::firewall::ensure_ip_allowed(state, Some(&company_id), &ip).await?;
    Ok((asset_id, company_id))
}

#[derive(Debug, Deserialize)]
pub struct CreateAsset {
    pub name: String,
    pub hostname: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub os: String,
    #[serde(default = "default_media")]
    pub criticality: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_media() -> String {
    "media".to_string()
}

pub async fn create_asset(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateAsset>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let name = payload.name.trim();
    let hostname = payload.hostname.trim().to_lowercase();
    if name.is_empty() || hostname.is_empty() {
        return Err(AppError::bad_request("name y hostname son obligatorios"));
    }
    let criticality = payload.criticality.trim().to_lowercase();
    if !valid_criticality(&criticality) {
        return Err(AppError::bad_request(
            "criticality inválida; usa baja, media, alta o critica",
        ));
    }
    let id = short_id("AST");
    let raw_token = format!("agt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let hash = hash_secret(&raw_token);
    let tags: Vec<String> = payload
        .tags
        .iter()
        .map(|tag| tag.trim().to_lowercase())
        .filter(|tag| !tag.is_empty())
        .take(10)
        .collect();
    let row: (String, String, String, String, String, String, Vec<String>, bool, DateTime<Utc>) =
        sqlx::query_as(
            "INSERT INTO assets
                (id, company_id, name, hostname, ip, os, criticality, tags, status, agent_token_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'online', $9)
             RETURNING id, name, hostname, ip, os, criticality, tags, isolated, created_at",
        )
        .bind(&id)
        .bind(&tenant.company_id)
        .bind(name)
        .bind(&hostname)
        .bind(payload.ip.trim())
        .bind(payload.os.trim())
        .bind(&criticality)
        .bind(&tags)
        .bind(&hash)
        .fetch_one(&state.pool)
        .await
        .map_err(|err| {
            if err.to_string().contains("duplicate key") {
                AppError::conflict("ya existe un activo con ese hostname")
            } else {
                err.into()
            }
        })?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "asset.created",
        "asset",
        &id,
        json!({"hostname": hostname, "criticality": criticality}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": row.0, "name": row.1, "hostname": row.2, "ip": row.3, "os": row.4,
            "criticality": row.5, "tags": row.6, "isolated": row.7, "created_at": row.8,
            "status": "online",
            "agent_token": raw_token
        })),
    ))
}

pub async fn list_assets(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(String, String, String, String, String, String, Vec<String>, String, bool, Option<DateTime<Utc>>, DateTime<Utc>)> =
        sqlx::query_as(
            "SELECT id, name, hostname, ip, os, criticality, tags, status, isolated, last_seen, created_at
             FROM assets WHERE company_id = $1 ORDER BY hostname",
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
                    hostname,
                    ip,
                    os,
                    criticality,
                    tags,
                    status,
                    isolated,
                    last_seen,
                    created_at,
                )| {
                    json!({"id": id, "name": name, "hostname": hostname, "ip": ip, "os": os,
                       "criticality": criticality, "tags": tags, "status": status,
                       "isolated": isolated, "last_seen": last_seen, "created_at": created_at})
                },
            )
            .collect(),
    ))
}

pub async fn get_asset(
    Path(asset_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let asset: Option<(String, String, String, String, String, String, Vec<String>, String, bool, Option<DateTime<Utc>>, DateTime<Utc>)> =
        sqlx::query_as(
            "SELECT id, name, hostname, ip, os, criticality, tags, status, isolated, last_seen, created_at
             FROM assets WHERE id = $1 AND company_id = $2",
        )
        .bind(&asset_id)
        .bind(&tenant.company_id)
        .fetch_optional(&state.pool)
        .await?;
    let Some((
        id,
        name,
        hostname,
        ip,
        os,
        criticality,
        tags,
        status,
        isolated,
        last_seen,
        created_at,
    )) = asset
    else {
        return Err(AppError::not_found("activo no encontrado"));
    };
    let metrics: Vec<(String, f64, f64, f64, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, cpu_percent, memory_percent, disk_percent, created_at
         FROM asset_metrics WHERE asset_id = $1 ORDER BY created_at DESC LIMIT 20",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    let controls: Vec<(
        String,
        String,
        String,
        String,
        String,
        String,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, control_type, name, status, version, detail, last_checked_at
         FROM security_controls WHERE asset_id = $1 ORDER BY control_type",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    let findings: Vec<(
        String,
        String,
        String,
        String,
        String,
        String,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, check_name, status, severity, detail, recommendation, created_at
         FROM hardening_findings WHERE asset_id = $1 ORDER BY check_name",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    let commands: Vec<(
        String,
        String,
        Value,
        String,
        Option<Value>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    )> = sqlx::query_as(
        "SELECT id, command_type, args, status, result, created_at, completed_at
         FROM asset_commands WHERE asset_id = $1 ORDER BY created_at DESC LIMIT 20",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "id": id, "name": name, "hostname": hostname, "ip": ip, "os": os,
        "criticality": criticality, "tags": tags, "status": status,
        "isolated": isolated, "last_seen": last_seen, "created_at": created_at,
        "metrics": metrics.into_iter().map(|(id, cpu, mem, disk, at)| json!({"id": id, "cpu_percent": cpu, "memory_percent": mem, "disk_percent": disk, "created_at": at})).collect::<Vec<_>>(),
        "controls": controls.into_iter().map(|(id, kind, name, status, version, detail, checked)| json!({"id": id, "control_type": kind, "name": name, "status": status, "version": version, "detail": detail, "last_checked_at": checked})).collect::<Vec<_>>(),
        "hardening_findings": findings.into_iter().map(|(id, check, status, severity, detail, rec, at)| json!({"id": id, "check_name": check, "status": status, "severity": severity, "detail": detail, "recommendation": rec, "created_at": at})).collect::<Vec<_>>(),
        "commands": commands.into_iter().map(|(id, kind, args, status, result, created, completed)| json!({"id": id, "command_type": kind, "args": args, "status": status, "result": result, "created_at": created, "completed_at": completed})).collect::<Vec<_>>()
    })))
}

pub async fn delete_asset(
    Path(asset_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM assets WHERE id = $1 AND company_id = $2")
        .bind(&asset_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("activo no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct AgentMetrics {
    #[serde(default)]
    pub cpu_percent: f64,
    #[serde(default)]
    pub memory_percent: f64,
    #[serde(default)]
    pub disk_percent: f64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelemetryInput {
    #[serde(default)]
    pub asset_id: Option<String>,
    pub event_type: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub command_line: String,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub dest_ip: String,
    #[serde(default)]
    pub file_hash: String,
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default = "default_media")]
    pub severity: String,
    #[serde(default)]
    pub raw: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlInput {
    pub control_type: String,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HardeningInput {
    pub check_name: String,
    pub status: String,
    #[serde(default = "default_media")]
    pub severity: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub recommendation: String,
}

#[derive(Debug, Deserialize)]
pub struct AgentCheckin {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub metrics: Option<AgentMetrics>,
    #[serde(default)]
    pub telemetry: Vec<TelemetryInput>,
    #[serde(default)]
    pub controls: Vec<ControlInput>,
    #[serde(default)]
    pub hardening: Vec<HardeningInput>,
    #[serde(default)]
    pub metric_samples: Vec<MetricInput>,
    #[serde(default)]
    pub discovered_assets: Vec<DiscoveryInput>,
}

pub(crate) async fn policy_settings(
    pool: &PgPool,
    company_id: &str,
) -> (bool, bool, bool, bool, bool, bool) {
    let row = sqlx::query_as::<_, (String, bool, bool, bool, bool, bool)>(
        "SELECT mode, auto_block_ips, auto_disable_users, auto_isolate_assets,
                auto_revoke_keys, auto_block_private_ips
         FROM security_policies WHERE company_id = $1",
    )
    .bind(company_id)
    .fetch_optional(pool)
    .await;
    let row = match row {
        Ok(row) => row,
        Err(err) => {
            tracing::error!(error = %err, company_id, "no se pudo cargar la política de seguridad");
            None
        }
    };
    match row {
        Some((mode, block, disable, isolate, revoke, block_private)) => (
            mode == "enforce",
            block,
            disable,
            isolate,
            revoke,
            block_private,
        ),
        None => (true, true, false, true, true, false),
    }
}

/// Queue an IP block. Loopback is never blockable; private/ULA/link-local
/// addresses require the tenant's opt-in `auto_block_private_ips` policy.
pub(crate) async fn block_ip_scoped(
    state: &AppState,
    company_id: Option<&str>,
    ip: &str,
    reason: &str,
    incident_id: Option<&str>,
    allow_private: bool,
) -> Option<String> {
    if ip.trim().is_empty() || ip == "unknown" || crate::security::firewall::is_loopback(ip) {
        return None;
    }
    if crate::security::firewall::is_private(ip) && !allow_private {
        return None;
    }
    let existing: Option<String> = match sqlx::query_scalar(
        "SELECT id FROM blocked_entities
         WHERE kind = 'ip' AND value = $1 AND active = TRUE
           AND company_id IS NOT DISTINCT FROM $2
           AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1",
    )
    .bind(ip)
    .bind(company_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(existing) => existing,
        Err(err) => {
            tracing::error!(error = %err, ip, "no se pudo consultar bloqueo existente");
            None
        }
    };
    if let Some(existing) = existing {
        return Some(existing);
    }
    match crate::security::firewall::block_entity(
        &state.pool,
        company_id,
        "ip",
        ip,
        reason,
        incident_id,
        60,
    )
    .await
    {
        Ok(id) => Some(id),
        Err(err) => {
            tracing::error!(error = %err, ip, "no se pudo bloquear IP");
            None
        }
    }
}

pub(crate) async fn block_ip_public(
    state: &AppState,
    company_id: Option<&str>,
    ip: &str,
    reason: &str,
    incident_id: Option<&str>,
) {
    if block_ip_scoped(state, company_id, ip, reason, incident_id, false)
        .await
        .is_none()
    {
        tracing::debug!(
            ip,
            company_id,
            "IP no bloqueada automáticamente (privada, inválida, ya bloqueada o fallo registrado)"
        );
    }
}

pub(crate) async fn record_action(
    pool: &PgPool,
    company_id: &str,
    incident_id: &str,
    action_type: &str,
    target: &str,
    status: &str,
    details: Value,
) {
    if let Err(err) = sqlx::query(
        "INSERT INTO containment_actions
            (id, company_id, incident_id, action_type, target, status, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(short_id("ACT"))
    .bind(company_id)
    .bind(incident_id)
    .bind(action_type)
    .bind(target)
    .bind(status)
    .bind(details)
    .execute(pool)
    .await
    {
        tracing::error!(error = %err, action_type, company_id, "no se pudo registrar acción de contención");
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_soc_incident(
    state: &AppState,
    company_id: &str,
    title: &str,
    summary: &str,
    severity: &str,
    tags: Vec<String>,
    evidence_kind: &str,
    evidence_description: &str,
    evidence_content: &str,
    verdict: &str,
    confidence: f64,
    reason: &str,
    source_ip: Option<&str>,
    asset_id: Option<&str>,
    isolate: bool,
) -> AppResult<String> {
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id FROM incidents
         WHERE company_id = $1 AND title = $2 AND status <> 'cerrado'
           AND created_at > NOW() - INTERVAL '30 minutes'
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(company_id)
    .bind(title)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(existing) = existing {
        return Ok(existing);
    }
    let incident_id = short_id("INC");
    let sla_hours = if severity == "alta" || severity == "critica" {
        4
    } else {
        24
    };
    sqlx::query(
        "INSERT INTO incidents
            (id, company_id, title, severity, status, summary, tags,
             verdict, verdict_confidence, verdict_reason, verdict_decided_by,
             verdict_at, quarantined, sla_due_at)
         VALUES ($1, $2, $3, $4, 'abierto', $5, $6, $7, $8, $9, 'rules',
                 NOW(), $10, NOW() + ($11 * INTERVAL '1 hour'))",
    )
    .bind(&incident_id)
    .bind(company_id)
    .bind(title)
    .bind(severity)
    .bind(summary)
    .bind(&tags)
    .bind(verdict)
    .bind(confidence)
    .bind(reason)
    .bind(verdict == "ataque_confirmado")
    .bind(sla_hours)
    .execute(&state.pool)
    .await?;
    let evidence_id = short_id("EV");
    sqlx::query(
        "INSERT INTO evidences (id, incident_id, kind, description, content)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&evidence_id)
    .bind(&incident_id)
    .bind(evidence_kind)
    .bind(evidence_description)
    .bind(evidence_content)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        company_id,
        None,
        "soc.incident_created",
        "incident",
        &incident_id,
        json!({"title": title, "verdict": verdict, "severity": severity}),
    )
    .await;
    let (enforce, auto_block, _auto_disable, auto_isolate, _auto_revoke, auto_block_private) =
        policy_settings(&state.pool, company_id).await;
    let mut actions = Vec::new();
    if verdict == "ataque_confirmado" && enforce {
        record_action(
            &state.pool,
            company_id,
            &incident_id,
            "quarantine_incident",
            &incident_id,
            "executed",
            json!({}),
        )
        .await;
        actions.push(json!({"action": "quarantine_incident", "status": "executed"}));
        if auto_block {
            if let Some(ip) =
                source_ip.filter(|value| !value.trim().is_empty() && *value != "unknown")
            {
                if is_loopback_or_private(ip) && crate::security::firewall::is_loopback(ip) {
                    record_action(
                        &state.pool,
                        company_id,
                        &incident_id,
                        "block_ip",
                        ip,
                        "skipped",
                        json!({"reason": "loopback_protected"}),
                    )
                    .await;
                    actions.push(json!({"action": "block_ip", "target": ip, "status": "skipped", "reason": "loopback_protected"}));
                } else if crate::security::firewall::is_private(ip) && !auto_block_private {
                    record_action(
                        &state.pool,
                        company_id,
                        &incident_id,
                        "block_ip",
                        ip,
                        "skipped",
                        json!({"reason": "private_ip_policy_disabled"}),
                    )
                    .await;
                    actions.push(json!({"action": "block_ip", "target": ip, "status": "skipped", "reason": "private_ip_policy_disabled"}));
                } else if let Some(block_id) = block_ip_scoped(
                    state,
                    Some(company_id),
                    ip,
                    reason,
                    Some(&incident_id),
                    auto_block_private,
                )
                .await
                {
                    record_action(
                        &state.pool,
                        company_id,
                        &incident_id,
                        "block_ip",
                        ip,
                        "executed",
                        json!({"blocked_entity_id": block_id}),
                    )
                    .await;
                    actions.push(json!({"action": "block_ip", "target": ip, "status": "executed"}));
                }
            }
        }
        if isolate && auto_isolate {
            if let Some(asset_id) = asset_id {
                let asset: Option<(String, String)> = sqlx::query_as(
                    "SELECT hostname, ip FROM assets WHERE id = $1 AND company_id = $2",
                )
                .bind(asset_id)
                .bind(company_id)
                .fetch_optional(&state.pool)
                .await?;
                if let Some((hostname, ip)) = asset {
                    sqlx::query(
                        "UPDATE assets SET isolated = TRUE, status = 'isolated' WHERE id = $1",
                    )
                    .bind(asset_id)
                    .execute(&state.pool)
                    .await?;
                    sqlx::query(
                        "INSERT INTO asset_commands (id, company_id, asset_id, command_type, args)
                         VALUES ($1, $2, $3, 'isolate_network', '{}'::jsonb)",
                    )
                    .bind(short_id("CMD"))
                    .bind(company_id)
                    .bind(asset_id)
                    .execute(&state.pool)
                    .await?;
                    if !ip.is_empty() {
                        if let Some(block_id) = block_ip_scoped(
                            state,
                            Some(company_id),
                            &ip,
                            "aislamiento automático de activo",
                            Some(&incident_id),
                            auto_block_private,
                        )
                        .await
                        {
                            record_action(
                                &state.pool,
                                company_id,
                                &incident_id,
                                "block_ip",
                                &ip,
                                "executed",
                                json!({"blocked_entity_id": block_id, "asset_id": asset_id}),
                            )
                            .await;
                        } else if is_loopback_or_private(&ip) {
                            record_action(
                                &state.pool,
                                company_id,
                                &incident_id,
                                "block_ip",
                                &ip,
                                "skipped",
                                json!({
                                    "reason": if crate::security::firewall::is_loopback(&ip) {
                                        "loopback_protected"
                                    } else {
                                        "private_ip_policy_disabled"
                                    },
                                    "asset_id": asset_id
                                }),
                            )
                            .await;
                        }
                    }
                    record_action(
                        &state.pool,
                        company_id,
                        &incident_id,
                        "isolate_asset",
                        &hostname,
                        "executed",
                        json!({"asset_id": asset_id, "ip": ip}),
                    )
                    .await;
                    actions.push(json!({"action": "isolate_asset", "target": hostname, "status": "executed"}));
                }
            }
        }
    }
    crate::services::outbound::dispatch_event(
        state,
        company_id,
        "security.verdict",
        json!({
            "incident_id": incident_id,
            "verdict": verdict,
            "confidence": confidence,
            "reason": reason,
            "decided_by": "rules",
            "quarantined": verdict == "ataque_confirmado" && enforce
        }),
    )
    .await;
    if !actions.is_empty() {
        crate::services::outbound::dispatch_event(
            state,
            company_id,
            "security.containment",
            json!({"incident_id": incident_id, "verdict": verdict, "actions": actions}),
        )
        .await;
    }
    if let Err(err) =
        run_matching_playbooks(state, company_id, Some(&incident_id), verdict, severity).await
    {
        tracing::error!(error = %err.message, company_id, incident_id, "no se pudieron ejecutar playbooks");
    }
    Ok(incident_id)
}

pub(crate) fn event_field(event: &TelemetryInput, field: &str) -> String {
    match field {
        "event_type" => event.event_type.clone(),
        "process_name" => event.process_name.clone(),
        "command_line" => event.command_line.clone(),
        "source_ip" => event.source_ip.clone(),
        "dest_ip" => event.dest_ip.clone(),
        "file_hash" => event.file_hash.clone(),
        "file_path" => event.file_path.clone(),
        "user_name" => event.user_name.clone(),
        "severity" => event.severity.clone(),
        other => other
            .strip_prefix("raw.")
            .and_then(|path| {
                path.split('.')
                    .try_fold(&event.raw, |value, key| value.get(key))
                    .map(|value| value.to_string().trim_matches('"').to_string())
            })
            .unwrap_or_default(),
    }
}

pub(crate) fn rule_matches(operator: &str, actual: &str, expected: &str) -> bool {
    match operator {
        "equals" => actual.eq_ignore_ascii_case(expected),
        "prefix" => actual.to_lowercase().starts_with(&expected.to_lowercase()),
        "suffix" => actual.to_lowercase().ends_with(&expected.to_lowercase()),
        "regex" => regex::Regex::new(expected)
            .map(|regex| regex.is_match(actual))
            .unwrap_or(false),
        "gt" => actual
            .parse::<f64>()
            .ok()
            .zip(expected.parse::<f64>().ok())
            .is_some_and(|(a, b)| a > b),
        "lt" => actual
            .parse::<f64>()
            .ok()
            .zip(expected.parse::<f64>().ok())
            .is_some_and(|(a, b)| a < b),
        _ => actual.to_lowercase().contains(&expected.to_lowercase()),
    }
}

pub async fn ingest_telemetry(
    state: &AppState,
    company_id: &str,
    asset_id: Option<&str>,
    input: TelemetryInput,
) -> AppResult<Vec<String>> {
    let event_type = input.event_type.trim();
    if event_type.is_empty() || event_type.chars().count() > 80 {
        return Err(AppError::bad_request("event_type obligatorio (máx. 80)"));
    }
    let event_id = short_id("TEL");
    let event_asset = input.asset_id.as_deref().or(asset_id);
    sqlx::query(
        "INSERT INTO telemetry_events
            (id, company_id, asset_id, event_type, process_name, command_line, source_ip,
             dest_ip, file_hash, file_path, user_name, severity, raw)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(&event_id)
    .bind(company_id)
    .bind(event_asset)
    .bind(event_type)
    .bind(input.process_name.chars().take(300).collect::<String>())
    .bind(input.command_line.chars().take(4000).collect::<String>())
    .bind(input.source_ip.trim())
    .bind(input.dest_ip.trim())
    .bind(input.file_hash.trim())
    .bind(input.file_path.chars().take(1000).collect::<String>())
    .bind(input.user_name.chars().take(200).collect::<String>())
    .bind(input.severity.trim())
    .bind(&input.raw)
    .execute(&state.pool)
    .await?;

    let mut incident_ids = Vec::new();
    let rules: Vec<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<Value>,
    )> = sqlx::query_as(
        "SELECT id, name, event_type, field, operator, value, severity, mitre, sigma
         FROM detection_rules WHERE company_id = $1 AND enabled = TRUE",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    let asset_label = event_asset.unwrap_or("sin-activo");
    let source_ip = if input.source_ip.trim().is_empty() {
        None
    } else {
        Some(input.source_ip.trim())
    };
    let mut base_specs: HashMap<String, super::secops_sigma::SigmaRuleSpec> = HashMap::new();
    let mut correlations: Vec<(String, String, String, SigmaCorrelationSpec)> = Vec::new();
    let mut matched_rule_ids: HashSet<String> = HashSet::new();
    for (rule_id, name, filter_type, field, operator, expected, severity, mitre, sigma) in rules {
        if let Some(sigma_value) = sigma.as_ref() {
            if let Some(correlation) = parse_correlation_spec(sigma_value) {
                correlations.push((rule_id, name, severity, correlation));
                continue;
            }
            if let Some(spec) = parse_rule_spec(sigma_value) {
                let matched = evaluate_rule(&spec, &input);
                base_specs.insert(rule_id.clone(), spec);
                if !matched {
                    continue;
                }
                matched_rule_ids.insert(rule_id);
                let mut tags = vec!["deteccion".to_string()];
                if !mitre.trim().is_empty() {
                    tags.push(mitre.trim().to_lowercase().replace('.', "_"));
                }
                let title = format!("[DETECCIÓN] {name}");
                let summary = format!(
                    "Regla Sigma compuesta '{name}' coincidió en activo {asset_label} (event_type={event_type})."
                );
                let evidence = serde_json::to_string(&json!({
                    "rule": name, "mitre": mitre, "asset_id": event_asset,
                    "event_id": event_id, "event_type": event_type,
                    "sigma": true,
                    "process_name": input.process_name,
                    "command_line": input.command_line,
                    "user_name": input.user_name,
                    "source_ip": input.source_ip,
                    "raw": input.raw
                }))
                .unwrap_or_default();
                let incident_id = create_soc_incident(
                    state,
                    company_id,
                    &title,
                    &summary,
                    &severity,
                    tags,
                    "deteccion",
                    "Coincidencia de regla Sigma compuesta",
                    &evidence,
                    "ataque_confirmado",
                    0.9,
                    &format!("Regla Sigma {name}"),
                    source_ip,
                    event_asset,
                    true,
                )
                .await?;
                incident_ids.push(incident_id);
                continue;
            }
        }
        if !filter_type.is_empty() && !filter_type.eq_ignore_ascii_case(event_type) {
            continue;
        }
        let actual = event_field(&input, &field);
        if !rule_matches(&operator, &actual, &expected) {
            continue;
        }
        matched_rule_ids.insert(rule_id);
        let mut tags = vec!["deteccion".to_string()];
        if !mitre.trim().is_empty() {
            tags.push(mitre.trim().to_lowercase().replace('.', "_"));
        }
        let title = format!("[DETECCIÓN] {name}");
        let summary = format!(
            "Regla '{name}' coincidió en activo {asset_label}: {field} ({operator}) '{expected}' sobre '{actual}'."
        );
        let evidence = serde_json::to_string(&json!({
            "rule": name, "mitre": mitre, "asset_id": event_asset, "event_id": event_id,
            "event_type": event_type, "field": field, "actual": actual, "expected": expected
        }))
        .unwrap_or_default();
        let incident_id = create_soc_incident(
            state,
            company_id,
            &title,
            &summary,
            &severity,
            tags,
            "deteccion",
            "Coincidencia de regla de detección",
            &evidence,
            "ataque_confirmado",
            0.9,
            &format!("Regla {name}: {field} {operator} {expected}"),
            source_ip,
            event_asset,
            true,
        )
        .await?;
        incident_ids.push(incident_id);
    }

    if !correlations.is_empty() {
        let triggered: Vec<&(String, String, String, SigmaCorrelationSpec)> = correlations
            .iter()
            .filter(|(_, _, _, spec)| {
                spec.rule_ids
                    .iter()
                    .any(|rule_id| matched_rule_ids.contains(rule_id))
            })
            .collect();
        if !triggered.is_empty() {
            let max_span = triggered
                .iter()
                .map(|(_, _, _, spec)| spec.timespan_seconds)
                .max()
                .unwrap_or(300)
                .clamp(30, 604_800);
            let rows: Vec<(
                String,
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
                "SELECT event_type, process_name, command_line, source_ip, dest_ip,
                        file_hash, file_path, user_name, severity, raw, created_at
                 FROM telemetry_events
                 WHERE company_id = $1
                   AND created_at >= NOW() - ($2 * INTERVAL '1 second')
                 ORDER BY created_at ASC, id ASC LIMIT 5000",
            )
            .bind(company_id)
            .bind(max_span)
            .fetch_all(&state.pool)
            .await?;
            let recent: Vec<(DateTime<Utc>, TelemetryInput)> = rows
                .into_iter()
                .map(
                    |(
                        event_type,
                        process_name,
                        command_line,
                        source_ip,
                        dest_ip,
                        file_hash,
                        file_path,
                        user_name,
                        severity,
                        raw,
                        created_at,
                    )| {
                        (
                            created_at,
                            TelemetryInput {
                                asset_id: None,
                                event_type,
                                process_name,
                                command_line,
                                source_ip,
                                dest_ip,
                                file_hash,
                                file_path,
                                user_name,
                                severity,
                                raw,
                            },
                        )
                    },
                )
                .collect();
            for (_, name, severity, spec) in triggered {
                if !correlation_matches(spec, &base_specs, &input, &recent) {
                    continue;
                }
                let title = format!("[CORRELACIÓN] {name}");
                let summary = format!(
                    "Correlación Sigma '{}' ({}) activada en activo {asset_label} (umbral {} {}).",
                    name, spec.correlation_type, spec.condition_op, spec.threshold
                );
                let evidence = serde_json::to_string(&json!({
                    "correlation": name,
                    "type": spec.correlation_type,
                    "group_by": spec.group_by,
                    "timespan_seconds": spec.timespan_seconds,
                    "threshold": spec.threshold,
                    "condition_op": spec.condition_op,
                    "rules": spec.rule_ids,
                    "asset_id": event_asset,
                    "event_id": event_id,
                    "trigger_event": {
                        "event_type": event_type,
                        "process_name": input.process_name,
                        "user_name": input.user_name,
                        "source_ip": input.source_ip
                    }
                }))
                .unwrap_or_default();
                let incident_id = create_soc_incident(
                    state,
                    company_id,
                    &title,
                    &summary,
                    severity,
                    vec!["deteccion".to_string(), "correlacion".to_string()],
                    "correlacion",
                    "Correlación multi-evento Sigma",
                    &evidence,
                    "ataque_confirmado",
                    0.85,
                    &format!(
                        "Correlación Sigma {name}: {} ({} {})",
                        spec.correlation_type, spec.condition_op, spec.threshold
                    ),
                    source_ip,
                    event_asset,
                    true,
                )
                .await?;
                incident_ids.push(incident_id);
            }
        }
    }

    let indicators: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT indicator_type, value, threat_type FROM threat_indicators
         WHERE company_id = $1 AND (valid_until IS NULL OR valid_until > NOW())",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    let combined = format!(
        "{} {} {} {} {} {}",
        input.process_name,
        input.command_line,
        input.source_ip,
        input.dest_ip,
        input.file_path,
        input.raw
    )
    .to_lowercase();
    for (indicator_type, value, threat_type) in indicators {
        let matched = match indicator_type.as_str() {
            "ip" => input.source_ip.trim() == value.trim() || input.dest_ip.trim() == value.trim(),
            "hash_sha256" => input.file_hash.trim().eq_ignore_ascii_case(value.trim()),
            _ => combined.contains(&value.to_lowercase()),
        };
        if !matched {
            continue;
        }
        let title = format!("[IOC] {indicator_type} {value}");
        let summary = format!(
            "Indicador de amenaza {indicator_type} {value} ({threat_type}) detectado en activo {asset_label}."
        );
        let evidence = serde_json::to_string(&json!({
            "indicator_type": indicator_type, "value": value, "threat_type": threat_type,
            "asset_id": event_asset, "event_id": event_id
        }))
        .unwrap_or_default();
        let source_ip = if indicator_type == "ip" {
            Some(value.as_str())
        } else if !input.source_ip.trim().is_empty() {
            Some(input.source_ip.trim())
        } else {
            None
        };
        let incident_id = create_soc_incident(
            state,
            company_id,
            &title,
            &summary,
            "alta",
            vec!["ioc".to_string(), threat_type.to_lowercase()],
            "ioc",
            "Coincidencia de inteligencia de amenazas",
            &evidence,
            "ataque_confirmado",
            0.88,
            &format!("IoCs {indicator_type} {value}"),
            source_ip,
            event_asset,
            true,
        )
        .await?;
        incident_ids.push(incident_id);
    }
    incident_ids.sort();
    incident_ids.dedup();
    Ok(incident_ids)
}

pub async fn ingest_telemetry_direct(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<TelemetryInput>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    if let Some(asset_id) = payload.asset_id.as_deref() {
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
    let incidents = ingest_telemetry(&state, &tenant.company_id, None, payload).await?;
    Ok(Json(json!({"ingested": true, "incident_ids": incidents})))
}

async fn evaluate_controls(pool: &PgPool, company_id: &str, asset_id: &str) -> AppResult<()> {
    let controls: Vec<(String, String)> =
        sqlx::query_as("SELECT control_type, status FROM security_controls WHERE asset_id = $1")
            .bind(asset_id)
            .fetch_all(pool)
            .await?;
    for (control_type, status) in controls {
        let enabled = matches!(status.as_str(), "enabled" | "active" | "ok" | "running");
        let (check_name, recommendation) = match control_type.as_str() {
            "firewall" => ("firewall_enabled", "Activar firewall del host"),
            "antivirus" => ("antivirus_active", "Activar o actualizar antivirus"),
            "edr" => ("edr_active", "Instalar o activar agente EDR"),
            other => continue_check(other),
        };
        sqlx::query(
            "INSERT INTO hardening_findings
                (id, company_id, asset_id, check_name, status, severity, detail, recommendation)
             VALUES ($1, $2, $3, $4, $5, 'alta', $6, $7)
             ON CONFLICT (asset_id, check_name) DO UPDATE
             SET status = EXCLUDED.status, detail = EXCLUDED.detail,
                 recommendation = EXCLUDED.recommendation, created_at = NOW()",
        )
        .bind(short_id("HRD"))
        .bind(company_id)
        .bind(asset_id)
        .bind(check_name)
        .bind(if enabled { "passed" } else { "failed" })
        .bind(format!("Control {control_type} en estado {status}"))
        .bind(recommendation)
        .execute(pool)
        .await?;
    }
    Ok(())
}

fn continue_check(_other: &str) -> (&'static str, &'static str) {
    ("", "")
}

pub(crate) async fn upsert_controls(
    pool: &PgPool,
    company_id: &str,
    asset_id: &str,
    controls: &[ControlInput],
) -> AppResult<()> {
    for control in controls {
        let kind = control.control_type.trim().to_lowercase();
        let name = control.name.trim();
        if kind.is_empty() || name.is_empty() {
            continue;
        }
        sqlx::query(
            "INSERT INTO security_controls
                (id, company_id, asset_id, control_type, name, status, version, detail, last_checked_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
             ON CONFLICT (asset_id, control_type, name) DO UPDATE
             SET status = EXCLUDED.status, version = EXCLUDED.version,
                 detail = EXCLUDED.detail, last_checked_at = NOW()",
        )
        .bind(short_id("CTL"))
        .bind(company_id)
        .bind(asset_id)
        .bind(&kind)
        .bind(name)
        .bind(control.status.trim().to_lowercase())
        .bind(control.version.trim())
        .bind(control.detail.trim())
        .execute(pool)
        .await?;
    }
    evaluate_controls(pool, company_id, asset_id).await
}

pub async fn agent_checkin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<AgentCheckin>,
) -> AppResult<Json<Value>> {
    let (asset_id, company_id) = agent_auth(&state, &headers).await?;
    if let Some(ip) = payload.ip.as_deref() {
        sqlx::query("UPDATE assets SET ip = $1 WHERE id = $2")
            .bind(ip.trim())
            .bind(&asset_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(os) = payload.os.as_deref() {
        sqlx::query("UPDATE assets SET os = $1 WHERE id = $2")
            .bind(os.trim())
            .bind(&asset_id)
            .execute(&state.pool)
            .await?;
    }
    sqlx::query(
        "UPDATE assets
         SET last_seen = NOW(),
             status = CASE WHEN isolated THEN 'isolated' ELSE 'online' END
         WHERE id = $1",
    )
    .bind(&asset_id)
    .execute(&state.pool)
    .await?;
    if let Some(metrics) = payload.metrics {
        sqlx::query(
            "INSERT INTO asset_metrics
                (id, asset_id, company_id, cpu_percent, memory_percent, disk_percent)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(short_id("MET"))
        .bind(&asset_id)
        .bind(&company_id)
        .bind(metrics.cpu_percent.clamp(0.0, 100.0))
        .bind(metrics.memory_percent.clamp(0.0, 100.0))
        .bind(metrics.disk_percent.clamp(0.0, 100.0))
        .execute(&state.pool)
        .await?;
    }
    for telemetry in payload.telemetry.into_iter().take(100) {
        let mut event = telemetry;
        event.asset_id = Some(asset_id.clone());
        if let Err(err) = ingest_telemetry(&state, &company_id, Some(&asset_id), event).await {
            tracing::error!(error = %err.message, company_id, asset_id, "no se pudo ingerir telemetría del agente");
        }
    }
    if !payload.controls.is_empty() {
        upsert_controls(&state.pool, &company_id, &asset_id, &payload.controls).await?;
    }
    upsert_hardening(&state.pool, &company_id, &asset_id, &payload.hardening).await?;
    if !payload.metric_samples.is_empty() {
        for sample in payload.metric_samples.into_iter().take(500) {
            insert_metric_sample(&state.pool, &company_id, Some(&asset_id), "agent", sample)
                .await?;
        }
    }
    for discovered in payload.discovered_assets.into_iter().take(200) {
        record_discovered_asset(
            &state.pool,
            &company_id,
            with_discovery_source(&discovered, "agent"),
        )
        .await?;
    }
    let commands: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT id, command_type, args FROM asset_commands
         WHERE asset_id = $1 AND status = 'pending' ORDER BY created_at LIMIT 20",
    )
    .bind(&asset_id)
    .fetch_all(&state.pool)
    .await?;
    let asset: Option<(bool, String)> =
        sqlx::query_as("SELECT isolated, status FROM assets WHERE id = $1")
            .bind(&asset_id)
            .fetch_optional(&state.pool)
            .await?;
    let (isolated, status) = asset.unwrap_or((false, "online".to_string()));
    Ok(Json(json!({
        "asset_id": asset_id,
        "isolated": isolated,
        "status": status,
        "commands": commands.into_iter().map(|(id, command_type, args)| json!({"id": id, "command_type": command_type, "args": args})).collect::<Vec<_>>()
    })))
}

#[derive(Debug, Deserialize)]
pub struct AgentAck {
    pub status: String,
    #[serde(default)]
    pub result: Value,
}

pub async fn agent_ack_command(
    Path(command_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<AgentAck>,
) -> AppResult<Json<Value>> {
    let (asset_id, company_id) = agent_auth(&state, &headers).await?;
    let command: Option<(String, Value)> = sqlx::query_as(
        "SELECT command_type, args FROM asset_commands
         WHERE id = $1 AND asset_id = $2 AND company_id = $3",
    )
    .bind(&command_id)
    .bind(&asset_id)
    .bind(&company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((command_type, args)) = command else {
        return Err(AppError::not_found("comando no encontrado"));
    };
    let status = if payload.status == "completed" {
        "completed"
    } else {
        "failed"
    };
    sqlx::query(
        "UPDATE asset_commands
         SET status = $1, result = $2, completed_at = NOW()
         WHERE id = $3",
    )
    .bind(status)
    .bind(&payload.result)
    .bind(&command_id)
    .execute(&state.pool)
    .await?;
    if command_type == "collect_forensics" {
        if let Some(forensics_id) = args.get("forensics_id").and_then(Value::as_str) {
            let artifacts = payload
                .result
                .get("artifacts")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let status_value = if status == "completed" {
                "completed"
            } else {
                "failed"
            };
            let (hash, signature) = if status_value == "completed" {
                let bytes = serde_json::to_vec(&artifacts).unwrap_or_default();
                (
                    Some(sha256_hex(&bytes)),
                    Some(sign_evidence(&state.config.jwt_secret, &bytes)),
                )
            } else {
                (None, None)
            };
            sqlx::query(
                "UPDATE forensic_collections
                 SET status = $1, artifacts = $2, artifacts_hash = $3, signature = $4,
                     completed_at = NOW()
                 WHERE id = $5 AND company_id = $6",
            )
            .bind(status_value)
            .bind(&artifacts)
            .bind(&hash)
            .bind(&signature)
            .bind(forensics_id)
            .bind(&company_id)
            .execute(&state.pool)
            .await?;
            record_custody_event(
                &state.pool,
                forensics_id,
                &company_id,
                if status_value == "completed" {
                    "collected"
                } else {
                    "collection_failed"
                },
                None,
                json!({"asset_id": asset_id, "hash": hash, "signature": signature,
                       "command_id": command_id}),
            )
            .await?;
        }
    }
    if command_type == "restore_network" && status == "completed" {
        sqlx::query("UPDATE assets SET isolated = FALSE, status = 'online' WHERE id = $1")
            .bind(&asset_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(controls) = payload.result.get("controls").and_then(Value::as_array) {
        let parsed: Vec<ControlInput> = controls
            .iter()
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect();
        upsert_controls(&state.pool, &company_id, &asset_id, &parsed).await?;
    }
    if let Some(hardening) = payload.result.get("hardening").and_then(Value::as_array) {
        let parsed: Vec<HardeningInput> = hardening
            .iter()
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect();
        upsert_hardening(&state.pool, &company_id, &asset_id, &parsed).await?;
    }
    if let Some(metrics) = payload
        .result
        .get("metric_samples")
        .and_then(Value::as_array)
    {
        for sample in metrics.iter().take(200) {
            if let Ok(parsed) = serde_json::from_value::<MetricInput>(sample.clone()) {
                if let Err(err) =
                    insert_metric_sample(&state.pool, &company_id, Some(&asset_id), "agent", parsed)
                        .await
                {
                    tracing::error!(error = %err.message, company_id, asset_id, "no se pudo guardar muestra de métrica del agente");
                }
            }
        }
    }
    crate::audit::record(
        &state.pool,
        &company_id,
        None,
        "agent.command_completed",
        "asset",
        &asset_id,
        json!({"command_id": command_id, "command_type": command_type, "status": status}),
    )
    .await;
    Ok(Json(json!({"ok": true, "status": status})))
}

#[derive(Debug, Deserialize)]
pub struct CreateCommand {
    pub command_type: String,
    #[serde(default)]
    pub args: Value,
}

pub async fn create_command(
    Path(asset_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateCommand>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let command_type = payload.command_type.trim().to_lowercase();
    if !matches!(
        command_type.as_str(),
        "isolate_network"
            | "restore_network"
            | "collect_forensics"
            | "enable_firewall"
            | "update_antivirus"
            | "scan_vulnerabilities"
            | "kill_process"
            | "run_hardening"
    ) {
        return Err(AppError::bad_request("command_type inválido"));
    }
    let belongs: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM assets WHERE id = $1 AND company_id = $2)")
            .bind(&asset_id)
            .bind(&tenant.company_id)
            .fetch_one(&state.pool)
            .await?;
    if !belongs {
        return Err(AppError::not_found("activo no encontrado"));
    }
    let id = short_id("CMD");
    sqlx::query(
        "INSERT INTO asset_commands (id, company_id, asset_id, command_type, args, requested_by)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&asset_id)
    .bind(&command_type)
    .bind(&payload.args)
    .bind(&tenant.user_id)
    .execute(&state.pool)
    .await?;
    if command_type == "isolate_network" {
        sqlx::query("UPDATE assets SET isolated = TRUE, status = 'isolated' WHERE id = $1")
            .bind(&asset_id)
            .execute(&state.pool)
            .await?;
    } else if command_type == "restore_network" {
        sqlx::query("UPDATE assets SET isolated = FALSE, status = 'online' WHERE id = $1")
            .bind(&asset_id)
            .execute(&state.pool)
            .await?;
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "asset.command_created",
        "asset",
        &asset_id,
        json!({"command_id": id, "command_type": command_type}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "asset_id": asset_id, "command_type": command_type,
                   "args": payload.args, "status": "pending"}),
        ),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateRule {
    pub name: String,
    #[serde(default)]
    pub event_type: String,
    pub field: String,
    #[serde(default = "default_contains")]
    pub operator: String,
    pub value: String,
    #[serde(default = "default_alta")]
    pub severity: String,
    #[serde(default)]
    pub mitre: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_contains() -> String {
    "contains".to_string()
}
fn default_alta() -> String {
    "alta".to_string()
}
fn default_true() -> bool {
    true
}

pub async fn list_detection_rules(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        bool,
        Option<Value>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, name, event_type, field, operator, value, severity, mitre, enabled, sigma, created_at
             FROM detection_rules WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, name, et, field, op, value, sev, mitre, enabled, sigma, at)| {
                    let sigma_kind = sigma
                        .as_ref()
                        .and_then(|value| value.get("kind"))
                        .and_then(Value::as_str)
                        .unwrap_or("legacy");
                    json!({"id": id, "name": name, "event_type": et, "field": field,
                       "operator": op, "value": value, "severity": sev, "mitre": mitre,
                       "enabled": enabled, "composite": sigma.is_some(),
                       "sigma_kind": sigma_kind, "created_at": at})
                },
            )
            .collect(),
    ))
}

pub async fn create_detection_rule(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateRule>,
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
    let field = payload.field.trim();
    let allowed_fields = [
        "event_type",
        "process_name",
        "command_line",
        "source_ip",
        "dest_ip",
        "file_hash",
        "file_path",
        "user_name",
        "severity",
    ];
    if !allowed_fields.contains(&field) && !field.starts_with("raw.") {
        return Err(AppError::bad_request("field inválido"));
    }
    let operator = payload.operator.trim().to_lowercase();
    if !matches!(
        operator.as_str(),
        "contains" | "equals" | "prefix" | "suffix" | "regex" | "gt" | "lt"
    ) {
        return Err(AppError::bad_request("operator inválido"));
    }
    if operator == "regex" && regex::Regex::new(payload.value.trim()).is_err() {
        return Err(AppError::bad_request("regex inválida"));
    }
    if payload.value.trim().is_empty() {
        return Err(AppError::bad_request("value obligatorio"));
    }
    let severity = payload.severity.trim().to_lowercase();
    if !matches!(severity.as_str(), "alta" | "media" | "baja" | "critica") {
        return Err(AppError::bad_request("severity inválida"));
    }
    let id = short_id("DR");
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO detection_rules
            (id, company_id, name, event_type, field, operator, value, severity, mitre, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(payload.event_type.trim())
    .bind(field)
    .bind(&operator)
    .bind(payload.value.trim())
    .bind(&severity)
    .bind(payload.mitre.trim())
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "detection_rule.created",
        "detection_rule",
        &id,
        json!({"name": name, "field": field, "mitre": payload.mitre}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "event_type": payload.event_type.trim(),
                   "field": field, "operator": operator, "value": payload.value.trim(),
                   "severity": severity, "mitre": payload.mitre.trim(),
                   "enabled": payload.enabled, "created_at": created_at}),
        ),
    ))
}

pub async fn delete_detection_rule(
    Path(rule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let affected = sqlx::query("DELETE FROM detection_rules WHERE id = $1 AND company_id = $2")
        .bind(&rule_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("regla no encontrada"));
    }
    Ok(Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct MonitorInput {
    pub name: String,
    pub url: String,
    #[serde(default = "default_interval")]
    pub interval_seconds: i64,
}
fn default_interval() -> i64 {
    60
}

fn validate_monitor_url(url: &str, production: bool) -> AppResult<(String, String)> {
    let parsed = crate::security::outbound_url::validate(url, production)?;
    let host = parsed.host_str().unwrap_or_default().to_string();
    Ok((url.trim().to_string(), host))
}

pub async fn create_monitor_target(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<MonitorInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let name = payload.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("name obligatorio"));
    }
    let (url, _) = validate_monitor_url(&payload.url, state.config.production)?;
    let interval = payload.interval_seconds.clamp(10, 86400);
    let id = short_id("MON");
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO monitor_targets (id, company_id, name, url, interval_seconds)
         VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(url)
    .bind(interval)
    .fetch_one(&state.pool)
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": name, "url": payload.url.trim(),
                   "interval_seconds": interval, "last_status": "unknown", "created_at": created_at})),
    ))
}

pub async fn list_monitor_targets(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(String, String, String, i64, bool, String, Option<DateTime<Utc>>, Option<String>, DateTime<Utc>)> =
        sqlx::query_as(
            "SELECT id, name, url, interval_seconds, enabled, last_status, last_checked_at, last_error, created_at
             FROM monitor_targets WHERE company_id = $1 ORDER BY created_at DESC",
        )
        .bind(&tenant.company_id)
        .fetch_all(&state.pool)
        .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, name, url, interval, enabled, status, checked, error, at)| {
                    json!({"id": id, "name": name, "url": url, "interval_seconds": interval,
                       "enabled": enabled, "last_status": status, "last_checked_at": checked,
                       "last_error": error, "created_at": at})
                },
            )
            .collect(),
    ))
}

pub async fn delete_monitor_target(
    Path(target_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM monitor_targets WHERE id = $1 AND company_id = $2")
        .bind(&target_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("monitor no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn run_monitoring(state: &AppState) -> AppResult<Value> {
    let targets: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, company_id, name, url, last_status FROM monitor_targets
         WHERE enabled = TRUE
           AND (last_checked_at IS NULL OR last_checked_at + (interval_seconds * INTERVAL '1 second') <= NOW())
         ORDER BY last_checked_at NULLS FIRST LIMIT 20",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut checked = 0;
    let mut down = 0;
    for (id, company_id, name, url, previous) in targets {
        checked += 1;
        let result = match validate_monitor_url(&url, state.config.production) {
            Ok(_) => state
                .external_http
                .get(&url)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
                .map_err(|err| err.to_string()),
            Err(err) => Err(err.message),
        };
        let (status, error) = match result {
            Ok(response) if response.status().is_success() => ("online", None),
            Ok(response) => (
                "offline",
                Some(format!("HTTP {}", response.status().as_u16())),
            ),
            Err(err) => ("offline", Some(err)),
        };
        sqlx::query(
            "UPDATE monitor_targets
             SET last_status = $1, last_checked_at = NOW(), last_error = $2
             WHERE id = $3",
        )
        .bind(status)
        .bind(&error)
        .bind(&id)
        .execute(&state.pool)
        .await?;
        if status == "offline" {
            down += 1;
            if previous != "offline" {
                let title = format!("[MONITOREO] Servicio caído: {name}");
                let summary = format!("El monitor {name} ({url}) no respondió: {error:?}.");
                if let Err(err) = create_soc_incident(
                    state,
                    &company_id,
                    &title,
                    &summary,
                    "media",
                    vec!["monitoreo".to_string()],
                    "monitoreo",
                    "Monitor HTTP sin respuesta",
                    &format!("url={url}; error={error:?}"),
                    "sospechoso",
                    0.5,
                    "Servicio de monitorización caído",
                    None,
                    None,
                    false,
                )
                .await
                {
                    tracing::error!(error = %err.message, company_id, "no se pudo crear incidente de monitorización");
                }
            }
        }
    }
    let offline_assets: Vec<(String, String, String, String)> = sqlx::query_as(
        "UPDATE assets
         SET status = 'offline'
         WHERE status = 'online' AND isolated = FALSE
           AND last_seen IS NOT NULL AND last_seen < NOW() - INTERVAL '300 seconds'
         RETURNING id, company_id, hostname, ip",
    )
    .fetch_all(&state.pool)
    .await?;
    let offline_count = offline_assets.len();
    for (asset_id, company_id, hostname, _ip) in offline_assets {
        let title = format!("[MONITOREO] Activo sin conexión: {hostname}");
        let summary = format!(
            "El agente del activo {hostname} ({asset_id}) no reporta desde hace más de 5 minutos."
        );
        if let Err(err) = create_soc_incident(
            state,
            &company_id,
            &title,
            &summary,
            "media",
            vec!["monitoreo".to_string(), "activo".to_string()],
            "monitoreo",
            "Activo sin heartbeat",
            &format!("asset_id={asset_id}; hostname={hostname}"),
            "sospechoso",
            0.5,
            "Activo sin conexión",
            None,
            Some(&asset_id),
            false,
        )
        .await
        {
            tracing::error!(error = %err.message, company_id, asset_id, "no se pudo crear incidente de activo sin conexión");
        }
    }
    Ok(json!({
        "targets_checked": checked,
        "targets_down": down,
        "assets_marked_offline": offline_count
    }))
}

pub async fn run_monitoring_now(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    Ok(Json(run_monitoring(&state).await?))
}

pub async fn monitoring_overview(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let total_assets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM assets WHERE company_id = $1")
        .bind(&tenant.company_id)
        .fetch_one(&state.pool)
        .await?;
    let online_assets: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM assets WHERE company_id = $1 AND status = 'online'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let offline_assets: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM assets WHERE company_id = $1 AND status = 'offline'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let isolated_assets: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM assets WHERE company_id = $1 AND isolated = TRUE")
            .bind(&tenant.company_id)
            .fetch_one(&state.pool)
            .await?;
    let telemetry_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM telemetry_events WHERE company_id = $1 AND created_at > NOW() - INTERVAL '24 hours'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let controls_failed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_controls WHERE company_id = $1 AND status NOT IN ('enabled','active','ok','running')",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let hardening_failed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM hardening_findings WHERE company_id = $1 AND status = 'failed'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let monitors: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT name, last_status, url FROM monitor_targets WHERE company_id = $1 ORDER BY name",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let open_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE company_id = $1 AND status <> 'cerrado'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let discovered_pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM discovered_assets WHERE company_id = $1 AND promoted_asset_id IS NULL",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    let metric_samples_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM metric_samples WHERE company_id = $1 AND created_at > NOW() - INTERVAL '24 hours'",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    Ok(Json(json!({
        "assets_total": total_assets,
        "assets_online": online_assets,
        "assets_offline": offline_assets,
        "assets_isolated": isolated_assets,
        "telemetry_24h": telemetry_24h,
        "controls_failed": controls_failed,
        "hardening_failed": hardening_failed,
        "open_incidents": open_incidents,
        "discovered_pending": discovered_pending,
        "metric_samples_24h": metric_samples_24h,
        "monitors": monitors.into_iter().map(|(name, status, url)| json!({"name": name, "status": status, "url": url})).collect::<Vec<_>>()
    })))
}

pub async fn protection_overview(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let rows: Vec<(String, String, String, String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT c.asset_id, a.hostname, c.control_type, c.name, c.status, c.version, c.last_checked_at
         FROM security_controls c JOIN assets a ON a.id = c.asset_id
         WHERE c.company_id = $1 ORDER BY a.hostname, c.control_type",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let controls: Vec<Value> = rows
        .into_iter()
        .map(
            |(asset_id, hostname, kind, name, status, version, checked)| {
                json!({"asset_id": asset_id, "hostname": hostname, "control_type": kind,
                   "name": name, "status": status, "version": version, "last_checked_at": checked})
            },
        )
        .collect();
    Ok(Json(json!({"controls": controls})))
}

pub async fn hardening_overview(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let rows: Vec<(String, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT f.id, f.asset_id, a.hostname, f.check_name, f.status, f.severity, f.recommendation
         FROM hardening_findings f JOIN assets a ON a.id = f.asset_id
         WHERE f.company_id = $1 ORDER BY a.hostname, f.check_name",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let passed = rows.iter().filter(|row| row.4 == "passed").count();
    let failed = rows.iter().filter(|row| row.4 != "passed").count();
    let score = if passed + failed == 0 {
        100.0
    } else {
        (passed as f64 / (passed + failed) as f64) * 100.0
    };
    Ok(Json(json!({
        "score_percent": score,
        "passed": passed,
        "failed": failed,
        "findings": rows.into_iter().map(|(id, asset_id, hostname, check, status, severity, recommendation)| {
            json!({"id": id, "asset_id": asset_id, "hostname": hostname, "check_name": check,
                   "status": status, "severity": severity, "recommendation": recommendation})
        }).collect::<Vec<_>>()
    })))
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct HuntQuery {
    pub asset_id: Option<String>,
    pub event_type: Option<String>,
    pub process_name: Option<String>,
    pub command_line: Option<String>,
    pub source_ip: Option<String>,
    pub dest_ip: Option<String>,
    pub file_hash: Option<String>,
    pub user_name: Option<String>,
    pub since_minutes: Option<i64>,
    pub limit: Option<i64>,
}

fn clean_filter(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

pub(crate) async fn execute_hunt(
    state: &AppState,
    company_id: &str,
    query: &HuntQuery,
) -> AppResult<Vec<Value>> {
    let since = query.since_minutes.unwrap_or(1440).clamp(1, 43200);
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let rows: Vec<(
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
        String,
        Value,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, asset_id, event_type, process_name, command_line, source_ip, dest_ip,
                    file_hash, file_path, user_name, severity, raw, created_at
             FROM telemetry_events
             WHERE company_id = $1
               AND ($2::text IS NULL OR asset_id = $2)
               AND ($3::text IS NULL OR event_type = $3)
               AND ($4::text IS NULL OR process_name ILIKE '%' || $4 || '%')
               AND ($5::text IS NULL OR command_line ILIKE '%' || $5 || '%')
               AND ($6::text IS NULL OR source_ip = $6)
               AND ($7::text IS NULL OR dest_ip = $7)
               AND ($8::text IS NULL OR file_hash = $8)
               AND ($9::text IS NULL OR user_name = $9)
               AND created_at >= NOW() - ($10 * INTERVAL '1 minute')
             ORDER BY created_at DESC LIMIT $11",
    )
    .bind(company_id)
    .bind(clean_filter(&query.asset_id))
    .bind(clean_filter(&query.event_type))
    .bind(clean_filter(&query.process_name))
    .bind(clean_filter(&query.command_line))
    .bind(clean_filter(&query.source_ip))
    .bind(clean_filter(&query.dest_ip))
    .bind(clean_filter(&query.file_hash))
    .bind(clean_filter(&query.user_name))
    .bind(since)
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                asset_id,
                event_type,
                process,
                cmd,
                src,
                dst,
                hash,
                path,
                user,
                severity,
                raw,
                at,
            )| {
                json!({"id": id, "asset_id": asset_id, "event_type": event_type,
                   "process_name": process, "command_line": cmd, "source_ip": src,
                   "dest_ip": dst, "file_hash": hash, "file_path": path, "user_name": user,
                   "severity": severity, "raw": raw, "created_at": at})
            },
        )
        .collect())
}

pub async fn run_hunt(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(query): Json<HuntQuery>,
) -> AppResult<Json<Value>> {
    let events = execute_hunt(&state, &tenant.company_id, &query).await?;
    Ok(Json(json!({"count": events.len(), "events": events})))
}

#[derive(Debug, Deserialize)]
pub struct SaveHunt {
    pub name: String,
    #[serde(default)]
    pub hypothesis: String,
    pub query: Value,
    #[serde(default)]
    pub schedule_frequency: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub alert_on_results: Option<bool>,
}

pub async fn save_hunt(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<SaveHunt>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let name = payload.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("name obligatorio"));
    }
    let frequency = normalize_hunt_frequency(payload.schedule_frequency.as_deref())?;
    let enabled = payload.enabled.unwrap_or(true);
    let alert_on_results = payload.alert_on_results.unwrap_or(true);
    let id = short_id("HUNT");
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO saved_hunts
            (id, company_id, name, hypothesis, query, created_by, schedule_frequency,
             enabled, next_run_at, alert_on_results)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                 CASE WHEN $7::text IS NULL THEN NULL ELSE NOW() + $9 * INTERVAL '1 second' END, $10)
         RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(payload.hypothesis.trim())
    .bind(&payload.query)
    .bind(&tenant.user_id)
    .bind(&frequency)
    .bind(enabled)
    .bind(frequency_seconds(frequency.as_deref()))
    .bind(alert_on_results)
    .fetch_one(&state.pool)
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "hypothesis": payload.hypothesis.trim(),
                   "query": payload.query, "created_at": created_at,
                   "schedule_frequency": frequency, "enabled": enabled,
                   "alert_on_results": alert_on_results}),
        ),
    ))
}

pub async fn list_saved_hunts(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        String,
        Value,
        Option<String>,
        bool,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        bool,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, name, hypothesis, query, schedule_frequency, enabled,
                    next_run_at, last_run_at, alert_on_results, created_at
         FROM saved_hunts WHERE company_id = $1 ORDER BY created_at DESC",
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
                    hypothesis,
                    query,
                    schedule_frequency,
                    enabled,
                    next_run_at,
                    last_run_at,
                    alert_on_results,
                    created_at,
                )| {
                    json!({"id": id, "name": name, "hypothesis": hypothesis, "query": query,
                       "schedule_frequency": schedule_frequency, "enabled": enabled,
                       "next_run_at": next_run_at, "last_run_at": last_run_at,
                       "alert_on_results": alert_on_results, "created_at": created_at})
                },
            )
            .collect(),
    ))
}

pub async fn delete_saved_hunt(
    Path(hunt_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    let affected = sqlx::query("DELETE FROM saved_hunts WHERE id = $1 AND company_id = $2")
        .bind(&hunt_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("búsqueda guardada no encontrada"));
    }
    Ok(Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct IndicatorInput {
    pub indicator_type: String,
    pub value: String,
    #[serde(default)]
    pub threat_type: String,
    #[serde(default = "default_confidence")]
    pub confidence: i32,
    #[serde(default = "default_manual")]
    pub source: String,
    #[serde(default)]
    pub valid_until: Option<DateTime<Utc>>,
}
fn default_confidence() -> i32 {
    50
}
fn default_manual() -> String {
    "manual".to_string()
}

pub async fn create_indicator(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<IndicatorInput>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let indicator_type = payload.indicator_type.trim().to_lowercase();
    if !matches!(
        indicator_type.as_str(),
        "ip" | "domain" | "hash_sha256" | "url"
    ) {
        return Err(AppError::bad_request(
            "indicator_type inválido; usa ip, domain, hash_sha256 o url",
        ));
    }
    let value = payload.value.trim();
    if value.is_empty() || value.chars().count() > 500 {
        return Err(AppError::bad_request("value obligatorio (máx. 500)"));
    }
    if !(0..=100).contains(&payload.confidence) {
        return Err(AppError::bad_request("confidence debe estar entre 0 y 100"));
    }
    let id = short_id("IOC");
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO threat_indicators
            (id, company_id, indicator_type, value, threat_type, confidence, source, valid_until)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (company_id, indicator_type, value) DO UPDATE
         SET threat_type = EXCLUDED.threat_type, confidence = EXCLUDED.confidence,
             source = EXCLUDED.source, valid_until = EXCLUDED.valid_until
         RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&indicator_type)
    .bind(value)
    .bind(payload.threat_type.trim())
    .bind(payload.confidence)
    .bind(payload.source.trim())
    .bind(payload.valid_until)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "threat_intel.indicator_added",
        "indicator",
        &id,
        json!({"type": indicator_type, "value": value}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "indicator_type": indicator_type, "value": value,
                   "threat_type": payload.threat_type.trim(), "confidence": payload.confidence,
                   "source": payload.source.trim(), "valid_until": payload.valid_until,
                   "created_at": created_at}),
        ),
    ))
}

pub async fn list_indicators(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
        String,
        String,
        String,
        String,
        i32,
        String,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, indicator_type, value, threat_type, confidence, source, valid_until, created_at
             FROM threat_indicators WHERE company_id = $1 ORDER BY created_at DESC LIMIT 500",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, kind, value, threat_type, confidence, source, valid_until, created_at)| {
                json!({"id": id, "indicator_type": kind, "value": value, "threat_type": threat_type,
                       "confidence": confidence, "source": source, "valid_until": valid_until, "created_at": created_at})
            })
            .collect(),
    ))
}

pub async fn delete_indicator(
    Path(indicator_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let affected = sqlx::query("DELETE FROM threat_indicators WHERE id = $1 AND company_id = $2")
        .bind(&indicator_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("indicador no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

#[derive(Debug, Deserialize)]
pub struct ForensicsRequest {
    pub asset_id: String,
}

pub async fn request_forensics(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<ForensicsRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let incident_ok: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM incidents WHERE id = $1 AND company_id = $2)",
    )
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !incident_ok {
        return Err(AppError::not_found("incidente no encontrado"));
    }
    let asset_ok: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM assets WHERE id = $1 AND company_id = $2)")
            .bind(&payload.asset_id)
            .bind(&tenant.company_id)
            .fetch_one(&state.pool)
            .await?;
    if !asset_ok {
        return Err(AppError::not_found("activo no encontrado"));
    }
    let id = short_id("FOR");
    sqlx::query(
        "INSERT INTO forensic_collections (id, company_id, incident_id, asset_id, requested_by)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&incident_id)
    .bind(&payload.asset_id)
    .bind(&tenant.user_id)
    .execute(&state.pool)
    .await?;
    record_custody_event(
        &state.pool,
        &id,
        &tenant.company_id,
        "requested",
        Some(&tenant.user_id),
        json!({"incident_id": incident_id, "asset_id": payload.asset_id}),
    )
    .await?;
    let command_id = short_id("CMD");
    sqlx::query(
        "INSERT INTO asset_commands (id, company_id, asset_id, command_type, args, requested_by)
         VALUES ($1, $2, $3, 'collect_forensics', $4, $5)",
    )
    .bind(&command_id)
    .bind(&tenant.company_id)
    .bind(&payload.asset_id)
    .bind(json!({"forensics_id": id}))
    .bind(&tenant.user_id)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "forensics.requested",
        "incident",
        &incident_id,
        json!({"collection_id": id, "asset_id": payload.asset_id}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "incident_id": incident_id, "asset_id": payload.asset_id,
                   "status": "pending", "command_id": command_id}),
        ),
    ))
}

pub async fn list_forensics(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    let rows: Vec<(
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
             FROM forensic_collections WHERE company_id = $1 AND incident_id = $2
             ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .bind(&incident_id)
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
                    artifacts,
                    hash,
                    signature,
                    created_at,
                    completed_at,
                )| {
                    json!({"id": id, "incident_id": incident_id, "asset_id": asset_id,
                       "status": status, "artifacts": artifacts, "artifacts_hash": hash,
                       "signature": signature, "created_at": created_at,
                       "completed_at": completed_at})
                },
            )
            .collect(),
    ))
}

pub async fn get_forensics(
    Path(collection_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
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
    Ok(Json(
        json!({"id": id, "incident_id": incident_id, "asset_id": asset_id,
                   "status": status, "artifacts": artifacts, "artifacts_hash": hash,
                   "signature": signature, "created_at": created_at,
                   "completed_at": completed_at}),
    ))
}
