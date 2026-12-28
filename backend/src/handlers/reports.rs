use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    handlers::analytics::overview_data,
    security::password::validate_email,
    services::email::send_email,
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

fn advance(from: DateTime<Utc>, frequency: &str) -> DateTime<Utc> {
    match frequency {
        "daily" => from + Duration::days(1),
        "weekly" => from + Duration::days(7),
        _ => from + Duration::days(30),
    }
}

fn executive_text(overview: &Value) -> String {
    format!(
        "Sentinel Ledger — Reporte ejecutivo\n\nIncidentes por estado: {}\nIncidentes por severidad: {}\nDecisiones: {}\nRevisiones pendientes: {}\nSLA vencidos: {}\nUsuarios activos: {}\nAlmacenamiento: {} bytes\nTokens IA del mes: {}\nCosto IA estimado: USD {:.4}\nWebhooks entregados/fallidos: {}/{}\nIncidentes últimos 7 días: {}",
        overview["incidents_by_status"],
        overview["incidents_by_severity"],
        overview["decisions_total"],
        overview["pending_reviews"],
        overview["overdue_sla"],
        overview["active_users"],
        overview["storage_bytes"],
        overview["ai_tokens_month"],
        overview["ai_cost_usd_month"].as_f64().unwrap_or(0.0),
        overview["webhook_deliveries"]["delivered"],
        overview["webhook_deliveries"]["failed"],
        overview["incidents_last_7_days"]
    )
}

pub async fn executive_report(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let overview = overview_data(&state.pool, &tenant.company_id).await?;
    Ok(Json(json!({
        "generated_at": Utc::now(),
        "company_id": tenant.company_id,
        "metrics": overview,
        "summary_text": executive_text(&overview)
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateReportSchedule {
    pub frequency: String,
    pub recipient_email: String,
}

pub async fn list_schedules(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        bool,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, frequency, recipient_email, enabled, next_run_at, last_run_at, created_at
             FROM report_schedules WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, frequency, recipient_email, enabled, next_run_at, last_run_at, created_at)| {
                json!({"id": id, "frequency": frequency, "recipient_email": recipient_email,
                       "enabled": enabled, "next_run_at": next_run_at, "last_run_at": last_run_at, "created_at": created_at})
            })
            .collect(),
    ))
}

pub async fn create_schedule(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateReportSchedule>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let frequency = payload.frequency.trim().to_lowercase();
    if !matches!(frequency.as_str(), "daily" | "weekly" | "monthly") {
        return Err(AppError::bad_request(
            "frecuencia inválida; usa daily, weekly o monthly",
        ));
    }
    let recipient_email = validate_email(&payload.recipient_email)?;
    let id = format!("RPT-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let next_run_at = advance(Utc::now(), &frequency);
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO report_schedules
            (id, company_id, frequency, recipient_email, next_run_at)
         VALUES ($1, $2, $3, $4, $5) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&frequency)
    .bind(&recipient_email)
    .bind(next_run_at)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "report_schedule.created",
        "report_schedule",
        &id,
        json!({"frequency": frequency, "recipient_email": recipient_email}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "frequency": frequency, "recipient_email": recipient_email,
                   "enabled": true, "next_run_at": next_run_at, "created_at": created_at}),
        ),
    ))
}

pub async fn delete_schedule(
    Path(schedule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM report_schedules WHERE id = $1 AND company_id = $2")
        .bind(&schedule_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("programación de reporte no encontrada"));
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn run_schedule_now(
    Path(schedule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT frequency, recipient_email FROM report_schedules
         WHERE id = $1 AND company_id = $2",
    )
    .bind(&schedule_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let (frequency, recipient_email) =
        row.ok_or_else(|| AppError::not_found("programación de reporte no encontrada"))?;
    let email_config =
        state.config.email.as_ref().ok_or_else(|| {
            AppError::service_unavailable("correo no configurado (RESEND_API_KEY)")
        })?;
    let overview = overview_data(&state.pool, &tenant.company_id).await?;
    let text = executive_text(&overview);
    let html = format!(
        "<pre>{}</pre>",
        text.replace('<', "&lt;").replace('>', "&gt;")
    );
    let sent = send_email(
        &state.http,
        email_config,
        &recipient_email,
        "Sentinel Ledger — Reporte ejecutivo",
        &text,
        &html,
    )
    .await;
    if !sent {
        return Err(AppError::service_unavailable(
            "el proveedor de correo rechazó el reporte",
        ));
    }
    sqlx::query("UPDATE report_schedules SET last_run_at = NOW(), next_run_at = $1 WHERE id = $2")
        .bind(advance(Utc::now(), &frequency))
        .bind(&schedule_id)
        .execute(&state.pool)
        .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "report.sent",
        "report_schedule",
        &schedule_id,
        json!({"recipient_email": recipient_email}),
    )
    .await;
    Ok(Json(
        json!({"sent": true, "recipient_email": recipient_email}),
    ))
}

pub async fn run_due_reports(state: &AppState) -> AppResult<usize> {
    let due: Vec<(String, String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, company_id, frequency, recipient_email, next_run_at
         FROM report_schedules
         WHERE enabled AND next_run_at <= NOW()
         ORDER BY next_run_at LIMIT 20",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut sent_count = 0;
    for (schedule_id, company_id, frequency, recipient_email, next_run_at) in due {
        let overview = overview_data(&state.pool, &company_id).await?;
        let text = executive_text(&overview);
        let mut sent = false;
        if let Some(email_config) = state.config.email.as_ref() {
            sent = send_email(
                &state.http,
                email_config,
                &recipient_email,
                "Sentinel Ledger — Reporte ejecutivo",
                &text,
                &format!(
                    "<pre>{}</pre>",
                    text.replace('<', "&lt;").replace('>', "&gt;")
                ),
            )
            .await;
        }
        if sent {
            sent_count += 1;
            sqlx::query(
                "UPDATE report_schedules
                 SET last_run_at = NOW(), next_run_at = $1
                 WHERE id = $2 AND next_run_at = $3",
            )
            .bind(advance(next_run_at, &frequency))
            .bind(&schedule_id)
            .bind(next_run_at)
            .execute(&state.pool)
            .await?;
        }
    }
    Ok(sent_count)
}

#[allow(dead_code)]
pub async fn overview_for(pool: &PgPool, company_id: &str) -> AppResult<Value> {
    overview_data(pool, company_id).await
}
