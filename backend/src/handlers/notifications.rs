use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    security::password::validate_email,
    services::{notifications::dispatch_event, outbound::supported_event},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct CreateNotificationChannel {
    pub kind: String,
    pub destination: String,
    #[serde(default)]
    pub events: Vec<String>,
}

fn validate_events(events: &[String]) -> AppResult<Vec<String>> {
    let mut normalized = Vec::new();
    for event in events {
        let value = event.trim();
        if value != "*" && !supported_event(value) {
            return Err(AppError::bad_request(format!(
                "evento no soportado: {value}"
            )));
        }
        if !normalized.iter().any(|existing| existing == value) {
            normalized.push(value.to_string());
        }
    }
    Ok(normalized)
}

pub async fn list_channels(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<serde_json::Value>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        Vec<String>,
        bool,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, kind, destination, events, enabled, created_at
             FROM notification_channels WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, kind, destination, events, enabled, created_at)| {
                json!({"id": id, "kind": kind, "destination": destination, "events": events, "enabled": enabled, "created_at": created_at})
            })
            .collect(),
    ))
}

pub async fn create_channel(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateNotificationChannel>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let kind = payload.kind.trim().to_lowercase();
    if !matches!(kind.as_str(), "slack" | "teams" | "email") {
        return Err(AppError::bad_request(
            "kind inválido; usa slack, teams o email",
        ));
    }
    let destination = payload.destination.trim().to_string();
    if kind == "email" {
        validate_email(&destination)?;
    } else {
        let parsed = reqwest::Url::parse(&destination)
            .map_err(|_| AppError::bad_request("URL de destino inválida"))?;
        if parsed.scheme() != "https" && !(!state.config.production && parsed.scheme() == "http") {
            return Err(AppError::bad_request(
                "Slack/Teams requieren https (http solo fuera de producción)",
            ));
        }
    }
    let events = validate_events(&payload.events)?;
    let id = format!("CH-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO notification_channels (id, company_id, kind, destination, events)
         VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&kind)
    .bind(&destination)
    .bind(&events)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "notification_channel.created",
        "notification_channel",
        &id,
        json!({"kind": kind, "destination": destination, "events": events}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "kind": kind, "destination": destination, "events": events, "enabled": true, "created_at": created_at}),
        ),
    ))
}

pub async fn delete_channel(
    Path(channel_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected =
        sqlx::query("DELETE FROM notification_channels WHERE id = $1 AND company_id = $2")
            .bind(&channel_id)
            .bind(&tenant.company_id)
            .execute(&state.pool)
            .await?
            .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("canal no encontrado"));
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn test_channel(
    Path(channel_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM notification_channels WHERE id = $1 AND company_id = $2)",
    )
    .bind(&channel_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !exists {
        return Err(AppError::not_found("canal no encontrado"));
    }
    dispatch_event(
        &state,
        &tenant.company_id,
        "webhook.test",
        json!({"title": "Prueba de canal de notificación", "incident_id": "TEST"}),
    )
    .await;
    let last: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT status, last_error FROM notification_deliveries
         WHERE channel_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&channel_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(Json(json!({
        "status": last.as_ref().map(|row| row.0.clone()),
        "error": last.and_then(|row| row.1)
    })))
}
