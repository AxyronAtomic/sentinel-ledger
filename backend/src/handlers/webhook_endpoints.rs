use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{CreateWebhookEndpoint, CreatedWebhookEndpoint, WebhookDelivery, WebhookEndpoint},
    services::outbound::{dispatch_event, supported_event},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use serde_json::json;
use uuid::Uuid;

fn validate_url(url: &str, production: bool) -> AppResult<String> {
    let trimmed = url.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| AppError::bad_request("URL de webhook inválida"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && !(!production && scheme == "http") {
        return Err(AppError::bad_request(
            "la URL del webhook debe usar https (http solo permitido fuera de producción)",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_events(events: &[String]) -> AppResult<Vec<String>> {
    let mut normalized = Vec::new();
    for event in events {
        let value = event.trim();
        if value != "*" && !supported_event(value) {
            return Err(AppError::bad_request(format!(
                "evento de webhook no soportado: {value}"
            )));
        }
        if !normalized.iter().any(|existing| existing == value) {
            normalized.push(value.to_string());
        }
    }
    Ok(normalized)
}

pub async fn list_endpoints(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<WebhookEndpoint>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let endpoints = sqlx::query_as::<_, WebhookEndpoint>(
        "SELECT id, url, events, enabled, created_at
         FROM webhook_endpoints WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(endpoints))
}

pub async fn create_endpoint(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateWebhookEndpoint>,
) -> AppResult<(StatusCode, Json<CreatedWebhookEndpoint>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let url = validate_url(&payload.url, state.config.production)?;
    let events = validate_events(&payload.events)?;
    let secret = payload
        .secret
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "whsec_out_{}{}",
                Uuid::new_v4().simple(),
                Uuid::new_v4().simple()
            )
        });
    if secret.len() < 16 {
        return Err(AppError::bad_request(
            "el secret del webhook debe tener al menos 16 caracteres",
        ));
    }
    let id = format!("WH-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let endpoint = sqlx::query_as::<_, WebhookEndpoint>(
        "INSERT INTO webhook_endpoints (id, company_id, url, secret, events)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, url, events, enabled, created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&url)
    .bind(&secret)
    .bind(&events)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "webhook.created",
        "webhook",
        &endpoint.id,
        json!({"url": url, "events": events}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(CreatedWebhookEndpoint { endpoint, secret }),
    ))
}

pub async fn delete_endpoint(
    Path(endpoint_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1 AND company_id = $2")
        .bind(&endpoint_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("webhook no encontrado"));
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "webhook.deleted",
        "webhook",
        &endpoint_id,
        json!({}),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

pub async fn list_deliveries(
    Path(endpoint_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<WebhookDelivery>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let belongs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM webhook_endpoints WHERE id = $1 AND company_id = $2)",
    )
    .bind(&endpoint_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !belongs {
        return Err(AppError::not_found("webhook no encontrado"));
    }
    let deliveries = sqlx::query_as::<_, WebhookDelivery>(
        "SELECT id, endpoint_id, event_type, status, attempts, response_status,
                last_error, payload, created_at, delivered_at
         FROM webhook_deliveries WHERE endpoint_id = $1
         ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&endpoint_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(deliveries))
}

pub async fn test_endpoint(
    Path(endpoint_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM webhook_endpoints WHERE id = $1 AND company_id = $2)",
    )
    .bind(&endpoint_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !exists {
        return Err(AppError::not_found("webhook no encontrado"));
    }
    let row: (String, String, String) =
        sqlx::query_as("SELECT id, url, secret FROM webhook_endpoints WHERE id = $1")
            .bind(&endpoint_id)
            .fetch_one(&state.pool)
            .await?;
    let (id, url, secret) = row;
    let delivery_id = format!("DLV-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let event = json!({
        "id": delivery_id,
        "type": "webhook.test",
        "created_at": chrono::Utc::now().to_rfc3339(),
        "data": {"message": "Prueba de webhook de Sentinel Ledger"}
    });
    sqlx::query(
        "INSERT INTO webhook_deliveries
            (id, endpoint_id, company_id, event_type, payload, status, attempts)
         VALUES ($1, $2, $3, 'webhook.test', $4, 'pending', 0)",
    )
    .bind(&delivery_id)
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&event)
    .execute(&state.pool)
    .await?;
    let body = serde_json::to_vec(&event).unwrap_or_default();
    let signature = crate::services::outbound::sign_payload(&secret, &body);
    let response = state
        .http
        .post(&url)
        .header("content-type", "application/json")
        .header("x-sentinel-event", "webhook.test")
        .header("x-sentinel-delivery", &delivery_id)
        .header("x-sentinel-signature", &signature)
        .body(body)
        .send()
        .await;
    let (status, response_status, last_error) = match response {
        Ok(res) if res.status().is_success() => {
            ("delivered", Some(res.status().as_u16() as i32), None)
        }
        Ok(res) => {
            let code = res.status().as_u16() as i32;
            ("failed", Some(code), Some(format!("HTTP {code}")))
        }
        Err(err) => ("failed", None, Some(err.to_string())),
    };
    sqlx::query(
        "UPDATE webhook_deliveries
         SET status = $1, attempts = 1, response_status = $2, last_error = $3,
             delivered_at = CASE WHEN $1 = 'delivered' THEN NOW() ELSE NULL END
         WHERE id = $4",
    )
    .bind(status)
    .bind(response_status)
    .bind(&last_error)
    .bind(&delivery_id)
    .execute(&state.pool)
    .await?;
    let _ = dispatch_event; // se mantiene disponible para otros handlers
    Ok(Json(json!({
        "delivery_id": delivery_id,
        "status": status,
        "response_status": response_status,
        "error": last_error
    })))
}
