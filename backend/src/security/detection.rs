use crate::AppState;
use regex::Regex;
use serde_json::{json, Value};
use std::{collections::HashMap, sync::OnceLock};
use uuid::Uuid;

pub async fn record_event(
    pool: &sqlx::PgPool,
    company_id: Option<&str>,
    ip: &str,
    event_type: &str,
    path: &str,
    details: Value,
) {
    if let Err(err) = sqlx::query(
        "INSERT INTO security_events (id, company_id, ip, event_type, path, details)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(company_id)
    .bind(ip)
    .bind(event_type)
    .bind(path)
    .bind(details)
    .execute(pool)
    .await
    {
        tracing::error!(error = %err, event_type, "no se pudo registrar evento de seguridad");
    }
}

struct Policy {
    mode: String,
    auto_block_ips: bool,
    auto_disable_users: bool,
    auto_isolate_assets: bool,
    auto_block_private_ips: bool,
}

async fn load_policy(pool: &sqlx::PgPool, company_id: Option<&str>) -> Policy {
    if let Some(company_id) = company_id {
        match sqlx::query_as::<_, (String, bool, bool, bool, bool)>(
            "SELECT mode, auto_block_ips, auto_disable_users, auto_isolate_assets,
                    auto_block_private_ips
             FROM security_policies WHERE company_id = $1",
        )
        .bind(company_id)
        .fetch_optional(pool)
        .await
        {
            Ok(Some((mode, block, disable, isolate, block_private))) => {
                return Policy {
                    mode,
                    auto_block_ips: block,
                    auto_disable_users: disable,
                    auto_isolate_assets: isolate,
                    auto_block_private_ips: block_private,
                };
            }
            Ok(None) => {}
            Err(err) => {
                tracing::error!(error = %err, company_id, "no se pudo cargar la política de seguridad; usando valores por defecto");
            }
        }
    }
    Policy {
        mode: "enforce".to_string(),
        auto_block_ips: true,
        auto_disable_users: false,
        auto_isolate_assets: true,
        auto_block_private_ips: false,
    }
}

async fn record_action(
    pool: &sqlx::PgPool,
    company_id: &str,
    incident_id: Option<&str>,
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
    .bind(format!(
        "ACT-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ))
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

/// Extract every syntactically valid IPv4/IPv6 address from free text.
/// Loopback and private addresses are returned so callers can emit explicit
/// skipped containment records or apply an opt-in private blocking policy.
fn candidate_ips(text: &str) -> Vec<String> {
    static IPV4_RE: OnceLock<Regex> = OnceLock::new();
    static IPV6_RE: OnceLock<Regex> = OnceLock::new();
    let v4_regex = IPV4_RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
    let v6_regex = IPV6_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?",
        )
        .unwrap()
    });
    let mut ips = Vec::new();
    for found in v4_regex
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .chain(v6_regex.find_iter(text).map(|m| m.as_str().to_string()))
    {
        let canonical = match found.parse::<std::net::IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => continue,
        };
        if !ips.contains(&canonical) {
            ips.push(canonical);
        }
    }
    ips
}

fn is_blockable_ip(ip: &str, allow_private: bool) -> bool {
    if ip.trim().is_empty() || ip == "unknown" {
        return false;
    }
    if crate::security::firewall::is_loopback(ip) {
        return false;
    }
    !crate::security::firewall::is_private(ip) || allow_private
}

fn block_skip_reason(ip: &str, allow_private: bool) -> Option<&'static str> {
    if crate::security::firewall::is_loopback(ip) {
        Some("loopback_protected")
    } else if crate::security::firewall::is_private(ip) && !allow_private {
        Some("private_ip_policy_disabled")
    } else {
        None
    }
}

async fn block_ip_once(
    state: &AppState,
    company_id: Option<&str>,
    ip: &str,
    reason: &str,
    incident_id: Option<&str>,
    allow_private: bool,
) -> Option<String> {
    if !is_blockable_ip(ip, allow_private) {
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

async fn isolate_assets_matching_ip(
    state: &AppState,
    company_id: &str,
    ip: &str,
    incident_id: &str,
    block_private: bool,
    reason: &str,
    actions: &mut Vec<Value>,
) {
    if ip.trim().is_empty() || ip == "unknown" {
        return;
    }
    let assets: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT id, hostname, ip FROM assets
         WHERE company_id = $1 AND ip = $2 AND isolated = FALSE
         ORDER BY created_at LIMIT 5",
    )
    .bind(company_id)
    .bind(ip)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, company_id, ip, "no se pudieron consultar activos para aislar");
            return;
        }
    };
    for (asset_id, hostname, asset_ip) in assets {
        let updated = sqlx::query(
            "UPDATE assets SET isolated = TRUE, status = 'isolated'
             WHERE id = $1 AND company_id = $2 AND isolated = FALSE",
        )
        .bind(&asset_id)
        .bind(company_id)
        .execute(&state.pool)
        .await;
        match updated {
            Ok(result) if result.rows_affected() == 0 => continue,
            Ok(_) => {}
            Err(err) => {
                tracing::error!(error = %err, asset_id, "no se pudo aislar activo");
                continue;
            }
        }
        if let Err(err) = sqlx::query(
            "INSERT INTO asset_commands (id, company_id, asset_id, command_type, args)
             VALUES ($1, $2, $3, 'isolate_network', '{}'::jsonb)",
        )
        .bind(format!(
            "CMD-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ))
        .bind(company_id)
        .bind(&asset_id)
        .execute(&state.pool)
        .await
        {
            tracing::error!(error = %err, asset_id, "no se pudo encolar comando de aislamiento");
        }
        if !asset_ip.is_empty() {
            if is_blockable_ip(&asset_ip, block_private) {
                if let Some(block_id) = block_ip_once(
                    state,
                    Some(company_id),
                    &asset_ip,
                    reason,
                    Some(incident_id),
                    block_private,
                )
                .await
                {
                    record_action(
                        &state.pool,
                        company_id,
                        Some(incident_id),
                        "block_ip",
                        &asset_ip,
                        "executed",
                        json!({"blocked_entity_id": block_id, "asset_id": asset_id}),
                    )
                    .await;
                    actions.push(
                        json!({"action": "block_ip", "target": asset_ip, "status": "executed"}),
                    );
                }
            } else if let Some(skip_reason) = block_skip_reason(&asset_ip, block_private) {
                record_action(
                    &state.pool,
                    company_id,
                    Some(incident_id),
                    "block_ip",
                    &asset_ip,
                    "skipped",
                    json!({"reason": skip_reason, "asset_id": asset_id}),
                )
                .await;
                actions.push(json!({"action": "block_ip", "target": asset_ip, "status": "skipped", "reason": skip_reason}));
            }
        }
        record_action(
            &state.pool,
            company_id,
            Some(incident_id),
            "isolate_asset",
            &hostname,
            "executed",
            json!({"asset_id": asset_id, "ip": asset_ip, "queued_command": "isolate_network"}),
        )
        .await;
        actions.push(json!({
            "action": "isolate_asset",
            "target": hostname,
            "status": "executed",
            "asset_id": asset_id,
            "queued_command": "isolate_network"
        }));
    }
}

pub async fn classify_incident(
    state: &AppState,
    company_id: &str,
    incident_id: &str,
) -> Result<Value, crate::error::AppError> {
    let incident: Option<(String, String, String)> = sqlx::query_as(
        "SELECT title, summary, status FROM incidents WHERE id = $1 AND company_id = $2",
    )
    .bind(incident_id)
    .bind(company_id)
    .fetch_optional(&state.pool)
    .await?;
    let (title, summary, _status) =
        incident.ok_or_else(|| crate::error::AppError::not_found("incidente no encontrado"))?;
    let evidences: Vec<(String, String)> =
        sqlx::query_as("SELECT description, content FROM evidences WHERE incident_id = $1")
            .bind(incident_id)
            .fetch_all(&state.pool)
            .await?;
    let mut text = format!("{title} {summary}").to_lowercase();
    for (description, content) in &evidences {
        text.push(' ');
        text.push_str(&description.to_lowercase());
        text.push(' ');
        text.push_str(&content.to_lowercase());
    }
    let high_keywords = [
        "failed password",
        "brute force",
        "fuerza bruta",
        "malware",
        "ransomware",
        "sql injection",
        "inyección sql",
        "inyeccion sql",
        "command and control",
        "exfiltration",
        "exfiltración",
        "exfiltracion",
        "unauthorized access",
        "acceso no autorizado",
        "credenciales expuestas",
        "credential dumping",
        "mimikatz",
        "powershell -enc",
        "reverse shell",
        "c2 beacon",
        "phishing dirigido",
    ];
    let benign_keywords = [
        "falso positivo",
        "false positive",
        "prueba sintética",
        "prueba sintetica",
        "datos sintéticos",
        "datos sinteticos",
        "mantenimiento programado",
        "scanner interno",
        "dato de prueba",
        "benigno",
    ];
    let suspicious_keywords = [
        "intento",
        "sospechoso",
        "sospechosa",
        "alerta",
        "bloquead",
        "phishing",
        "anómal",
        "anomal",
    ];
    let high: Vec<&str> = high_keywords
        .iter()
        .copied()
        .filter(|keyword| text.contains(keyword))
        .collect();
    let benign: Vec<&str> = benign_keywords
        .iter()
        .copied()
        .filter(|keyword| text.contains(keyword))
        .collect();
    let suspicious_count = suspicious_keywords
        .iter()
        .filter(|keyword| text.contains(**keyword))
        .count();

    let (verdict, confidence, reason) =
        if high.len() >= 2 || (!high.is_empty() && suspicious_count >= 1) {
            (
                "ataque_confirmado",
                (0.72 + 0.08 * high.len() as f64).min(0.96),
                format!("Indicadores de ataque: {}", high.join(", ")),
            )
        } else if high.len() == 1 {
            (
                "sospechoso",
                0.65,
                format!("Indicador parcial: {}", high[0]),
            )
        } else if !benign.is_empty() {
            (
                "falso_positivo",
                0.85,
                format!("Indicadores benignos: {}", benign.join(", ")),
            )
        } else {
            (
                "indeterminado",
                0.4,
                "Sin indicadores suficientes para decidir".to_string(),
            )
        };

    let policy = load_policy(&state.pool, Some(company_id)).await;
    let enforce = policy.mode == "enforce";
    let quarantined = verdict == "ataque_confirmado" && enforce;
    sqlx::query(
        "UPDATE incidents
         SET verdict = $1, verdict_confidence = $2, verdict_reason = $3,
             verdict_decided_by = 'rules', verdict_at = NOW(), quarantined = $4,
             updated_at = NOW()
         WHERE id = $5 AND company_id = $6",
    )
    .bind(verdict)
    .bind(confidence)
    .bind(&reason)
    .bind(quarantined)
    .bind(incident_id)
    .bind(company_id)
    .execute(&state.pool)
    .await?;

    let mut actions = Vec::new();
    if verdict == "ataque_confirmado" {
        let status = if enforce {
            "executed"
        } else {
            "pending_approval"
        };
        record_action(
            &state.pool,
            company_id,
            Some(incident_id),
            "quarantine_incident",
            incident_id,
            status,
            json!({"verdict": verdict}),
        )
        .await;
        actions.push(json!({"action": "quarantine_incident", "status": status}));

        let allow_private = policy.auto_block_private_ips;
        let ips = candidate_ips(&text);
        if enforce && policy.auto_block_ips {
            for ip in &ips {
                if is_blockable_ip(ip, allow_private) {
                    if let Some(block_id) = block_ip_once(
                        state,
                        Some(company_id),
                        ip,
                        &reason,
                        Some(incident_id),
                        allow_private,
                    )
                    .await
                    {
                        record_action(
                            &state.pool,
                            company_id,
                            Some(incident_id),
                            "block_ip",
                            ip,
                            "executed",
                            json!({"blocked_entity_id": block_id}),
                        )
                        .await;
                        actions.push(
                            json!({"action": "block_ip", "target": ip, "status": "executed"}),
                        );
                    }
                } else if let Some(skip_reason) = block_skip_reason(ip, allow_private) {
                    record_action(
                        &state.pool,
                        company_id,
                        Some(incident_id),
                        "block_ip",
                        ip,
                        "skipped",
                        json!({"reason": skip_reason}),
                    )
                    .await;
                    actions.push(json!({
                        "action": "block_ip",
                        "target": ip,
                        "status": "skipped",
                        "reason": skip_reason
                    }));
                }
            }
        }
        if enforce && policy.auto_isolate_assets {
            for ip in &ips {
                isolate_assets_matching_ip(
                    state,
                    company_id,
                    ip,
                    incident_id,
                    allow_private,
                    &reason,
                    &mut actions,
                )
                .await;
            }
        }
    }
    if enforce && policy.auto_disable_users && verdict == "ataque_confirmado" {
        if let Some((_, email)) = text.match_indices('@').next().and_then(|_| {
            // Extrae un email aproximado del texto original para desactivarlo si existe.
            let original = format!("{title} {summary}");
            original
                .split_whitespace()
                .find(|word| word.contains('@'))
                .map(|word| {
                    (
                        0usize,
                        word.trim_matches(|c: char| {
                            !c.is_ascii_alphanumeric()
                                && c != '@'
                                && c != '.'
                                && c != '-'
                                && c != '_'
                        })
                        .to_string(),
                    )
                })
        }) {
            let user: Option<String> = sqlx::query_scalar(
                "SELECT id FROM users
                     WHERE email = $1 AND company_id = $2 AND role <> 'administrador'",
            )
            .bind(&email)
            .bind(company_id)
            .fetch_optional(&state.pool)
            .await?;
            if let Some(user_id) = user {
                sqlx::query("UPDATE users SET is_active = FALSE WHERE id = $1")
                    .bind(&user_id)
                    .execute(&state.pool)
                    .await?;
                sqlx::query(
                    "UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
                )
                .bind(&user_id)
                .execute(&state.pool)
                .await?;
                record_action(
                    &state.pool,
                    company_id,
                    Some(incident_id),
                    "disable_user",
                    &email,
                    "executed",
                    json!({"user_id": user_id}),
                )
                .await;
                actions
                    .push(json!({"action": "disable_user", "target": email, "status": "executed"}));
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
            "quarantined": quarantined
        }),
    )
    .await;
    if !actions.is_empty() {
        crate::services::outbound::dispatch_event(
            state,
            company_id,
            "security.containment",
            json!({
                "incident_id": incident_id,
                "verdict": verdict,
                "actions": actions
            }),
        )
        .await;
    }
    Ok(json!({
        "incident_id": incident_id,
        "verdict": verdict,
        "confidence": confidence,
        "reason": reason,
        "decided_by": "rules",
        "quarantined": quarantined,
        "containment_actions": actions
    }))
}

struct RawEvent {
    company_id: Option<String>,
    ip: String,
    event_type: String,
    path: String,
    details: Value,
}

pub async fn run_detection(state: &AppState) -> Result<Value, crate::error::AppError> {
    let events: Vec<(String, Option<String>, String, String, String, Value)> = sqlx::query_as(
        "SELECT id, company_id, ip, event_type, path, details
         FROM security_events
         WHERE processed_at IS NULL AND created_at > NOW() - INTERVAL '15 minutes'
         ORDER BY created_at",
    )
    .fetch_all(&state.pool)
    .await?;
    if events.is_empty() {
        return Ok(json!({
            "events_processed": 0,
            "threats_found": 0,
            "blocked_ips": 0,
            "incidents_created": 0
        }));
    }
    let mut raw = Vec::new();
    let mut ids = Vec::new();
    for (id, company_id, ip, event_type, path, details) in events {
        ids.push(id);
        raw.push(RawEvent {
            company_id,
            ip,
            event_type,
            path,
            details,
        });
    }
    #[allow(clippy::type_complexity)]
    let mut groups: HashMap<(String, String, Option<String>), (i64, Vec<Value>)> = HashMap::new();
    for event in &raw {
        let key = (
            event.event_type.clone(),
            event.ip.clone(),
            event.company_id.clone(),
        );
        let entry = groups.entry(key).or_default();
        entry.0 += 1;
        if entry.1.len() < 5 {
            entry
                .1
                .push(json!({"path": event.path, "details": event.details}));
        }
    }

    let mut threats = Vec::new();
    for ((event_type, ip, company_id), (count, samples)) in &groups {
        let (threshold, label, confidence, verdict) = match event_type.as_str() {
            "injection_attempt" => (1, "Intento de inyección", 0.92, "ataque_confirmado"),
            "login_failed" => (5, "Fuerza bruta de credenciales", 0.92, "ataque_confirmado"),
            "rate_limited" => (
                8,
                "Abuso de límite de peticiones",
                0.82,
                "ataque_confirmado",
            ),
            "csrf_denied" | "origin_denied" => (5, "Ataque CSRF/origen", 0.85, "ataque_confirmado"),
            "invalid_api_key" => (10, "Escaneo de API keys", 0.86, "ataque_confirmado"),
            _ => continue,
        };
        if *count >= threshold {
            threats.push((
                event_type.clone(),
                ip.clone(),
                company_id.clone(),
                *count,
                label,
                confidence,
                verdict,
                samples.clone(),
            ));
        }
    }

    let mut blocked_ips = 0usize;
    let mut incidents_created = 0usize;
    for (event_type, ip, company_id, count, label, confidence, verdict, samples) in threats {
        let policy = load_policy(&state.pool, company_id.as_deref()).await;
        let enforce = policy.mode == "enforce";
        let mut incident_id: Option<String> = None;
        if let Some(company_id) = company_id.as_deref() {
            let existing: Option<String> = sqlx::query_scalar(
                "SELECT id FROM incidents
                 WHERE company_id = $1 AND tags @> ARRAY['seguridad', $2]::text[]
                   AND summary ILIKE '%' || $3 || '%' AND status <> 'cerrado'
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(company_id)
            .bind(&event_type)
            .bind(&ip)
            .fetch_optional(&state.pool)
            .await?;
            if let Some(existing) = existing {
                incident_id = Some(existing);
            } else {
                let new_id = format!("INC-{}", &Uuid::new_v4().simple().to_string()[..12]);
                let title = format!("[SEGURIDAD] {label} desde {ip}");
                let summary = format!(
                    "Detección automática: {label}. IP {ip}, {count} eventos en 15 minutos. Veredicto automático: {verdict} (confianza {:.2}).",
                    confidence
                );
                let reason = format!("Patrón {event_type} detectado {count} veces desde {ip}");
                sqlx::query(
                    "INSERT INTO incidents
                        (id, company_id, title, severity, status, summary, tags,
                         verdict, verdict_confidence, verdict_reason, verdict_decided_by,
                         verdict_at, quarantined, sla_due_at)
                     VALUES ($1, $2, $3, 'alta', 'abierto', $4, $5,
                             $6, $7, $8, 'rules', NOW(), $9, NOW() + INTERVAL '4 hours')",
                )
                .bind(&new_id)
                .bind(company_id)
                .bind(&title)
                .bind(&summary)
                .bind(vec!["seguridad".to_string(), event_type.clone()])
                .bind(verdict)
                .bind(confidence)
                .bind(&reason)
                .bind(enforce)
                .execute(&state.pool)
                .await?;
                let evidence_id = format!("EV-{}", &Uuid::new_v4().simple().to_string()[..12]);
                sqlx::query(
                    "INSERT INTO evidences (id, incident_id, kind, description, content)
                     VALUES ($1, $2, 'seguridad', $3, $4)",
                )
                .bind(&evidence_id)
                .bind(&new_id)
                .bind(format!("Evidencia automática: {label}"))
                .bind(serde_json::to_string(&samples).unwrap_or_default())
                .execute(&state.pool)
                .await?;
                crate::audit::record(
                    &state.pool,
                    company_id,
                    None,
                    "security.incident_detected",
                    "incident",
                    &new_id,
                    json!({"event_type": event_type, "ip": ip, "count": count, "verdict": verdict}),
                )
                .await;
                incident_id = Some(new_id);
                incidents_created += 1;
            }
        }
        let allow_private = policy.auto_block_private_ips;
        if enforce && policy.auto_block_ips && ip != "unknown" && !ip.trim().is_empty() {
            if is_blockable_ip(&ip, allow_private) {
                if let Some(block_id) = block_ip_once(
                    state,
                    company_id.as_deref(),
                    &ip,
                    label,
                    incident_id.as_deref(),
                    allow_private,
                )
                .await
                {
                    blocked_ips += 1;
                    if let Some(company_id) = company_id.as_deref() {
                        record_action(
                            &state.pool,
                            company_id,
                            incident_id.as_deref(),
                            "block_ip",
                            &ip,
                            "executed",
                            json!({"blocked_entity_id": block_id, "events": count}),
                        )
                        .await;
                    }
                }
            } else if let (Some(company_id), Some(skip_reason)) =
                (company_id.as_deref(), block_skip_reason(&ip, allow_private))
            {
                record_action(
                    &state.pool,
                    company_id,
                    incident_id.as_deref(),
                    "block_ip",
                    &ip,
                    "skipped",
                    json!({"reason": skip_reason, "events": count}),
                )
                .await;
            }
        }
        if enforce && policy.auto_isolate_assets {
            if let (Some(company_id), Some(incident_id)) =
                (company_id.as_deref(), incident_id.as_deref())
            {
                let mut isolated_actions = Vec::new();
                isolate_assets_matching_ip(
                    state,
                    company_id,
                    &ip,
                    incident_id,
                    allow_private,
                    label,
                    &mut isolated_actions,
                )
                .await;
            }
        }
        if let (Some(company_id), Some(incident_id)) =
            (company_id.as_deref(), incident_id.as_deref())
        {
            crate::services::outbound::dispatch_event(
                state,
                company_id,
                "security.verdict",
                json!({
                    "incident_id": incident_id,
                    "verdict": verdict,
                    "confidence": confidence,
                    "reason": label,
                    "decided_by": "rules",
                    "quarantined": enforce
                }),
            )
            .await;
        }
    }
    if !ids.is_empty() {
        sqlx::query("UPDATE security_events SET processed_at = NOW() WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&state.pool)
            .await?;
    }
    Ok(json!({
        "events_processed": ids.len(),
        "threats_found": groups.len(),
        "blocked_ips": blocked_ips,
        "incidents_created": incidents_created
    }))
}
