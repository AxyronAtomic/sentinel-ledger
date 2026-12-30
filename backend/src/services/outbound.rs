use crate::AppState;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub fn sign_payload(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub fn supported_event(event_type: &str) -> bool {
    matches!(
        event_type,
        "decision.created"
            | "incident.created"
            | "incident.updated"
            | "incident.comment.created"
            | "approval.decided"
            | "integration.ingested"
            | "export.run.created"
            | "webhook.test"
            | "security.verdict"
            | "security.containment"
    )
}

/// Envía un evento a los webhooks habilitados de la empresa. Nunca falla la
/// operación original: los errores quedan registrados en `webhook_deliveries`.
pub async fn dispatch_event(state: &AppState, company_id: &str, event_type: &str, data: Value) {
    crate::services::notifications::dispatch_event(state, company_id, event_type, data.clone())
        .await;
    let endpoints: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT id, url, secret FROM webhook_endpoints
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
            tracing::error!(error = %err, "no se pudieron consultar webhooks salientes");
            return;
        }
    };
    for (endpoint_id, url, secret) in endpoints {
        let delivery_id = format!("DLV-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let event = json!({
            "id": delivery_id,
            "type": event_type,
            "created_at": chrono::Utc::now().to_rfc3339(),
            "data": data
        });
        if let Err(err) = sqlx::query(
            "INSERT INTO webhook_deliveries
                (id, endpoint_id, company_id, event_type, payload, status, attempts)
             VALUES ($1, $2, $3, $4, $5, 'pending', 0)",
        )
        .bind(&delivery_id)
        .bind(&endpoint_id)
        .bind(company_id)
        .bind(event_type)
        .bind(&event)
        .execute(&state.pool)
        .await
        {
            tracing::error!(error = %err, "no se pudo registrar entrega de webhook");
            continue;
        }
        deliver(state, &delivery_id, &url, &secret, event_type, &event, 1).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn deliver(
    state: &AppState,
    delivery_id: &str,
    url: &str,
    secret: &str,
    event_type: &str,
    event: &Value,
    attempts: i32,
) {
    let body = match serde_json::to_vec(event) {
        Ok(body) => body,
        Err(err) => {
            tracing::error!(error = %err, delivery_id, "no se pudo serializar el evento de webhook");
            if let Err(db_err) = sqlx::query(
                "UPDATE webhook_deliveries
                 SET status = 'failed', attempts = $1, last_error = $2
                 WHERE id = $3",
            )
            .bind(attempts)
            .bind(format!("evento no serializable: {err}"))
            .bind(delivery_id)
            .execute(&state.pool)
            .await
            {
                tracing::error!(error = %db_err, delivery_id, "no se pudo actualizar entrega de webhook");
            }
            return;
        }
    };
    let signature = sign_payload(secret, &body);
    let pool = &state.pool;
    if let Err(err) = crate::security::outbound_url::validate(url, state.config.production) {
        if let Err(db_err) = sqlx::query(
            "UPDATE webhook_deliveries
             SET status = 'failed', attempts = $1, last_error = $2
             WHERE id = $3",
        )
        .bind(attempts)
        .bind(err.message)
        .bind(delivery_id)
        .execute(pool)
        .await
        {
            tracing::error!(error = %db_err, "no se pudo actualizar entrega de webhook");
        }
        return;
    }
    let result = state
        .external_http
        .post(url)
        .header("content-type", "application/json")
        .header("x-sentinel-event", event_type)
        .header("x-sentinel-delivery", delivery_id)
        .header("x-sentinel-signature", &signature)
        .body(body)
        .send()
        .await;
    match result {
        Ok(response) if response.status().is_success() => {
            let status = response.status().as_u16() as i32;
            if let Err(err) = sqlx::query(
                "UPDATE webhook_deliveries
                 SET status = 'delivered', attempts = $1, response_status = $2,
                     last_error = NULL, delivered_at = NOW()
                 WHERE id = $3",
            )
            .bind(attempts)
            .bind(status)
            .bind(delivery_id)
            .execute(pool)
            .await
            {
                tracing::error!(error = %err, "no se pudo actualizar entrega de webhook");
            }
        }
        Ok(response) => {
            let status = response.status().as_u16() as i32;
            let error = format!("HTTP {status}");
            if let Err(err) = sqlx::query(
                "UPDATE webhook_deliveries
                 SET status = 'failed', attempts = $1, response_status = $2, last_error = $3
                 WHERE id = $4",
            )
            .bind(attempts)
            .bind(status)
            .bind(error)
            .bind(delivery_id)
            .execute(pool)
            .await
            {
                tracing::error!(error = %err, "no se pudo actualizar entrega fallida");
            }
        }
        Err(err) => {
            let error = err.to_string();
            if let Err(db_err) = sqlx::query(
                "UPDATE webhook_deliveries
                 SET status = 'failed', attempts = $1, response_status = NULL, last_error = $2
                 WHERE id = $3",
            )
            .bind(attempts)
            .bind(&error)
            .bind(delivery_id)
            .execute(pool)
            .await
            {
                tracing::error!(error = %db_err, "no se pudo actualizar entrega fallida");
            }
        }
    }
}

/// Reintenta entregas fallidas con hasta 5 intentos.
pub async fn retry_failed_deliveries(state: &AppState) -> usize {
    let rows: Vec<(String, String, String, String, Value, i32)> = match sqlx::query_as(
        "SELECT d.id, e.url, e.secret, d.event_type, d.payload, d.attempts
         FROM webhook_deliveries d
         JOIN webhook_endpoints e ON e.id = d.endpoint_id
         WHERE d.status = 'failed' AND d.attempts < 5 AND e.enabled = TRUE
         ORDER BY d.created_at LIMIT 20",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "no se pudieron consultar reintentos de webhooks");
            return 0;
        }
    };
    let mut retried = 0;
    for (id, url, secret, event_type, payload, attempts) in rows {
        deliver(
            state,
            &id,
            &url,
            &secret,
            &event_type,
            &payload,
            attempts + 1,
        )
        .await;
        retried += 1;
    }
    retried
}
