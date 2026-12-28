use crate::handlers::integrations::{IntegrationEvent, IntegrationEvidence};
use serde_json::Value;

fn get<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = value;
    for key in path {
        current = current.get(*key)?;
    }
    Some(current)
}

fn text(value: &Value, path: &[&str]) -> Option<String> {
    get(value, path).and_then(|field| {
        field
            .as_str()
            .map(str::to_string)
            .or_else(|| field.as_i64().map(|n| n.to_string()))
    })
}

fn severity_from_level(level: Option<i64>, fallback: Option<&str>) -> String {
    if let Some(level) = level {
        return if level >= 12 {
            "alta".to_string()
        } else if level >= 7 {
            "media".to_string()
        } else {
            "baja".to_string()
        };
    }
    match fallback.unwrap_or("media").trim().to_lowercase().as_str() {
        "critical" | "crítica" | "critica" | "high" | "alta" | "4" | "5" => "alta".to_string(),
        "low" | "baja" | "info" | "informational" | "1" | "2" => "baja".to_string(),
        _ => "media".to_string(),
    }
}

fn content(payload: &Value) -> String {
    serde_json::to_string(payload)
        .unwrap_or_else(|_| "{}".to_string())
        .chars()
        .take(9000)
        .collect()
}

pub fn normalize_provider_event(
    provider: &str,
    payload: &Value,
) -> Result<IntegrationEvent, String> {
    let key = provider.trim().to_lowercase();
    match key.as_str() {
        "wazuh" => {
            let rule = get(payload, &["rule"]);
            let level = rule.and_then(|r| r.get("level")).and_then(Value::as_i64);
            let rule_desc = rule
                .and_then(|r| r.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("Alerta Wazuh");
            let agent =
                text(payload, &["agent", "name"]).unwrap_or_else(|| "desconocido".to_string());
            let external_id = text(payload, &["id"])
                .or_else(|| text(payload, &["_id"]))
                .or_else(|| {
                    Some(format!(
                        "{}:{}:{}",
                        text(payload, &["timestamp"]).unwrap_or_default(),
                        text(payload, &["rule", "id"]).unwrap_or_default(),
                        agent
                    ))
                })
                .unwrap_or_default();
            let log = text(payload, &["full_log"])
                .or_else(|| text(payload, &["data", "message"]))
                .unwrap_or_else(|| rule_desc.to_string());
            Ok(IntegrationEvent {
                source: "wazuh".to_string(),
                external_id,
                title: rule_desc.chars().take(200).collect(),
                severity: severity_from_level(level, None),
                summary: format!("Agente {agent}: {log}")
                    .chars()
                    .take(4000)
                    .collect(),
                evidence: Some(IntegrationEvidence {
                    kind: "wazuh_log".to_string(),
                    description: format!("Alerta Wazuh de {agent}"),
                    content: content(payload),
                }),
            })
        }
        "elastic" => {
            let external_id = text(payload, &["_id"])
                .or_else(|| text(payload, &["id"]))
                .or_else(|| {
                    Some(format!(
                        "{}:{}",
                        text(payload, &["@timestamp"]).unwrap_or_default(),
                        text(payload, &["rule", "id"]).unwrap_or_default()
                    ))
                })
                .unwrap_or_default();
            let title = text(payload, &["rule", "name"])
                .or_else(|| text(payload, &["kibana", "alert", "name"]))
                .or_else(|| text(payload, &["event", "action"]))
                .unwrap_or_else(|| "Alerta Elastic".to_string());
            let sev_num = get(payload, &["event", "severity"]).and_then(Value::as_i64);
            let sev_str =
                text(payload, &["severity"]).or_else(|| text(payload, &["event", "severity"]));
            let host = text(payload, &["host", "name"])
                .or_else(|| text(payload, &["hostname"]))
                .unwrap_or_else(|| "desconocido".to_string());
            let message = text(payload, &["message"])
                .or_else(|| text(payload, &["rule", "description"]))
                .unwrap_or_else(|| title.clone());
            Ok(IntegrationEvent {
                source: "elastic".to_string(),
                external_id,
                title: title.chars().take(200).collect(),
                severity: severity_from_level(
                    sev_num.map(|n| if n <= 10 { n * 2 } else { n }),
                    sev_str.as_deref(),
                ),
                summary: format!("Host {host}: {message}")
                    .chars()
                    .take(4000)
                    .collect(),
                evidence: Some(IntegrationEvidence {
                    kind: "elastic_alert".to_string(),
                    description: format!("Alerta Elastic de {host}"),
                    content: content(payload),
                }),
            })
        }
        "splunk" => {
            let external_id = text(payload, &["sid"])
                .or_else(|| text(payload, &["result", "_cd"]))
                .or_else(|| text(payload, &["event_id"]))
                .or_else(|| text(payload, &["result", "_time"]))
                .unwrap_or_default();
            let title = text(payload, &["search_name"])
                .or_else(|| text(payload, &["rule_name"]))
                .or_else(|| text(payload, &["name"]))
                .unwrap_or_else(|| "Alerta Splunk".to_string());
            let sev_str =
                text(payload, &["severity"]).or_else(|| text(payload, &["result", "severity"]));
            let raw = text(payload, &["event"])
                .or_else(|| text(payload, &["result", "_raw"]))
                .or_else(|| text(payload, &["_raw"]))
                .unwrap_or_else(|| title.clone());
            Ok(IntegrationEvent {
                source: "splunk".to_string(),
                external_id,
                title: title.chars().take(200).collect(),
                severity: severity_from_level(None, sev_str.as_deref()),
                summary: raw.chars().take(4000).collect(),
                evidence: Some(IntegrationEvidence {
                    kind: "splunk_alert".to_string(),
                    description: "Evento de alerta Splunk".to_string(),
                    content: content(payload),
                }),
            })
        }
        "crowdstrike" => {
            let external_id = text(payload, &["event_id"])
                .or_else(|| text(payload, &["id"]))
                .or_else(|| text(payload, &["detect_id"]))
                .unwrap_or_default();
            let title = text(payload, &["detect_name"])
                .or_else(|| text(payload, &["name"]))
                .or_else(|| text(payload, &["pattern_name"]))
                .unwrap_or_else(|| "Detección CrowdStrike".to_string());
            let sev_str =
                text(payload, &["severity_name"]).or_else(|| text(payload, &["severity"]));
            let host = text(payload, &["hostname"])
                .or_else(|| text(payload, &["device", "hostname"]))
                .unwrap_or_else(|| "desconocido".to_string());
            let summary = text(payload, &["description"])
                .or_else(|| text(payload, &["command_line"]))
                .unwrap_or_else(|| title.clone());
            Ok(IntegrationEvent {
                source: "crowdstrike".to_string(),
                external_id,
                title: title.chars().take(200).collect(),
                severity: severity_from_level(None, sev_str.as_deref()),
                summary: format!("Host {host}: {summary}")
                    .chars()
                    .take(4000)
                    .collect(),
                evidence: Some(IntegrationEvidence {
                    kind: "crowdstrike_detection".to_string(),
                    description: format!("Detección CrowdStrike en {host}"),
                    content: content(payload),
                }),
            })
        }
        "sentinelone" => {
            let external_id = text(payload, &["id"])
                .or_else(|| text(payload, &["alertId"]))
                .or_else(|| text(payload, &["alert_id"]))
                .unwrap_or_default();
            let title = text(payload, &["threatName"])
                .or_else(|| text(payload, &["title"]))
                .or_else(|| text(payload, &["name"]))
                .unwrap_or_else(|| "Alerta SentinelOne".to_string());
            let sev_str =
                text(payload, &["severity"]).or_else(|| text(payload, &["severity_name"]));
            let host = text(payload, &["agentName"])
                .or_else(|| text(payload, &["endpoint"]))
                .or_else(|| text(payload, &["agent", "name"]))
                .unwrap_or_else(|| "desconocido".to_string());
            let summary = text(payload, &["description"])
                .or_else(|| text(payload, &["threatInfo", "threatName"]))
                .unwrap_or_else(|| title.clone());
            Ok(IntegrationEvent {
                source: "sentinelone".to_string(),
                external_id,
                title: title.chars().take(200).collect(),
                severity: severity_from_level(None, sev_str.as_deref()),
                summary: format!("Endpoint {host}: {summary}")
                    .chars()
                    .take(4000)
                    .collect(),
                evidence: Some(IntegrationEvidence {
                    kind: "sentinelone_alert".to_string(),
                    description: format!("Alerta SentinelOne en {host}"),
                    content: content(payload),
                }),
            })
        }
        _ => Err(
            "proveedor no soportado; usa wazuh, elastic, splunk, crowdstrike o sentinelone"
                .to_string(),
        ),
    }
}
