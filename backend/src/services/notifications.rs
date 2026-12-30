use crate::{services::email::send_email, AppState};
use serde_json::{json, Value};
use uuid::Uuid;

fn describe_event(event_type: &str, data: &Value) -> String {
    let title = data
        .get("title")
        .and_then(Value::as_str)
        .or_else(|| data.get("reason").and_then(Value::as_str))
        .or_else(|| data.get("summary").and_then(Value::as_str))
        .unwrap_or("");
    let incident = data
        .get("incident_id")
        .and_then(Value::as_str)
        .or_else(|| data.get("id").and_then(Value::as_str))
        .unwrap_or("");
    if title.is_empty() {
        format!("[{event_type}] {incident}")
    } else {
        format!("[{event_type}] {incident}: {title}")
    }
}

pub async fn dispatch_event(state: &AppState, company_id: &str, event_type: &str, data: Value) {
    let channels: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT id, kind, destination FROM notification_channels
         WHERE company_id = $1 AND enabled = TRUE
           AND (cardinality(events) = 0 OR $2 = ANY(events) OR '*' = ANY(events))",
    )
    .bind(company_id)
    .bind(event_type)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "no se pudieron consultar canales de notificación");
            return;
        }
    };
    let text = describe_event(event_type, &data);
    for (channel_id, kind, destination) in channels {
        let (status, error) = match kind.as_str() {
            "slack" | "teams"
                if crate::security::outbound_url::validate(
                    &destination,
                    state.config.production,
                )
                .is_err() =>
            {
                ("failed", Some("destino no permitido".to_string()))
            }
            "slack" | "teams" => match state
                .external_http
                .post(&destination)
                .json(&json!({"text": text}))
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => ("delivered", None),
                Ok(response) => (
                    "failed",
                    Some(format!("HTTP {}", response.status().as_u16())),
                ),
                Err(err) => ("failed", Some(err.to_string())),
            },
            "email" => {
                if let Some(email_config) = state.config.email.as_ref() {
                    let sent = send_email(
                        &state.http,
                        email_config,
                        &destination,
                        &format!("Sentinel Ledger — {event_type}"),
                        &text,
                        &format!("<p>{}</p>", text.replace('<', "&lt;").replace('>', "&gt;")),
                    )
                    .await;
                    if sent {
                        ("delivered", None)
                    } else {
                        (
                            "failed",
                            Some("proveedor de correo rechazó el envío".to_string()),
                        )
                    }
                } else {
                    ("failed", Some("correo no configurado".to_string()))
                }
            }
            _ => ("failed", Some("canal desconocido".to_string())),
        };
        if let Err(err) = sqlx::query(
            "INSERT INTO notification_deliveries
                (id, channel_id, company_id, event_type, status, last_error)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&channel_id)
        .bind(company_id)
        .bind(event_type)
        .bind(status)
        .bind(&error)
        .execute(&state.pool)
        .await
        {
            tracing::error!(error = %err, "no se pudo registrar notificación");
        }
    }
}
