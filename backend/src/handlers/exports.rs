use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    handlers::decisions::{decisions_csv, decisions_xlsx, load_decisions},
    models::{CreateExportSchedule, ExportRunSummary, ExportSchedule},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use uuid::Uuid;

fn parse_format(value: &str) -> AppResult<String> {
    let format = value.trim().to_ascii_lowercase();
    if matches!(format.as_str(), "csv" | "xlsx") {
        Ok(format)
    } else {
        Err(AppError::bad_request("formato inválido; usa csv o xlsx"))
    }
}

fn parse_frequency(value: &str) -> AppResult<String> {
    let frequency = value.trim().to_ascii_lowercase();
    if matches!(frequency.as_str(), "daily" | "weekly" | "monthly") {
        Ok(frequency)
    } else {
        Err(AppError::bad_request(
            "frecuencia inválida; usa daily, weekly o monthly",
        ))
    }
}

fn advance(from: DateTime<Utc>, frequency: &str) -> DateTime<Utc> {
    match frequency {
        "daily" => from + Duration::days(1),
        "weekly" => from + Duration::days(7),
        _ => from + Duration::days(30),
    }
}

async fn plan_allows_scheduled_exports(pool: &PgPool, company_id: &str) -> AppResult<bool> {
    let row = crate::handlers::latest_subscription_row(pool, company_id).await?;
    Ok(row.is_some_and(|subscription| {
        subscription.access_enabled()
            && matches!(
                subscription.plan.as_str(),
                "SENTINEL-LEDGER-EMPRESA" | "SENTINEL-LEDGER-CORPORATIVO"
            )
    }))
}

pub async fn create_schedule(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateExportSchedule>,
) -> AppResult<(StatusCode, Json<ExportSchedule>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    if !plan_allows_scheduled_exports(&state.pool, &tenant.company_id).await? {
        return Err(AppError::forbidden(
            "las exportaciones programadas requieren plan Empresa o Corporativo activo",
        ));
    }
    let format = parse_format(&payload.format)?;
    let frequency = parse_frequency(&payload.frequency)?;
    let id = format!("EXP-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let next_run_at = advance(Utc::now(), &frequency);
    let schedule = sqlx::query_as::<_, ExportSchedule>(
        "INSERT INTO export_schedules
            (id, company_id, created_by, format, frequency, next_run_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, format, frequency, enabled, next_run_at, last_run_at, created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&tenant.user_id)
    .bind(&format)
    .bind(&frequency)
    .bind(next_run_at)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(schedule)))
}

pub async fn list_schedules(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<ExportSchedule>>> {
    let schedules = sqlx::query_as::<_, ExportSchedule>(
        "SELECT id, format, frequency, enabled, next_run_at, last_run_at, created_at
         FROM export_schedules WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(schedules))
}

pub async fn delete_schedule(
    Path(schedule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM export_schedules WHERE id = $1 AND company_id = $2")
        .bind(&schedule_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("programación no encontrada"));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn generate_and_store(
    pool: &PgPool,
    schedule_id: &str,
    company_id: &str,
    format: &str,
    period_key: &str,
) -> AppResult<Option<ExportRunSummary>> {
    let decisions = load_decisions(pool, company_id).await?;
    let content = if format == "xlsx" {
        decisions_xlsx(&decisions)?
    } else {
        decisions_csv(&decisions).into_bytes()
    };
    let run_id = format!("RUN-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let inserted = sqlx::query(
        "INSERT INTO export_runs (id, schedule_id, company_id, format, period_key, content)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (schedule_id, period_key) DO NOTHING",
    )
    .bind(&run_id)
    .bind(schedule_id)
    .bind(company_id)
    .bind(format)
    .bind(period_key)
    .bind(content)
    .execute(pool)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Ok(None);
    }
    let summary = sqlx::query_as::<_, ExportRunSummary>(
        "SELECT id, schedule_id, format, created_at FROM export_runs WHERE id = $1",
    )
    .bind(&run_id)
    .fetch_one(pool)
    .await?;
    Ok(Some(summary))
}

pub async fn run_schedule_now(
    Path(schedule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let format: Option<String> =
        sqlx::query_scalar("SELECT format FROM export_schedules WHERE id = $1 AND company_id = $2")
            .bind(&schedule_id)
            .bind(&tenant.company_id)
            .fetch_optional(&state.pool)
            .await?;
    let format = format.ok_or_else(|| AppError::not_found("programación no encontrada"))?;
    let period_key = format!("manual-{}", Uuid::new_v4().simple());
    let summary = generate_and_store(
        &state.pool,
        &schedule_id,
        &tenant.company_id,
        &format,
        &period_key,
    )
    .await?
    .ok_or_else(|| AppError::conflict("ya existe una exportación con ese periodo"))?;
    sqlx::query("UPDATE export_schedules SET last_run_at = NOW() WHERE id = $1")
        .bind(&schedule_id)
        .execute(&state.pool)
        .await?;
    Ok(Json(serde_json::json!({
        "run": summary,
        "download_url": format!("/api/exports/runs/{}/download", summary.id),
    })))
}

pub async fn list_runs(
    Path(schedule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<ExportRunSummary>>> {
    let belongs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM export_schedules WHERE id = $1 AND company_id = $2)",
    )
    .bind(&schedule_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !belongs {
        return Err(AppError::not_found("programación no encontrada"));
    }
    let runs = sqlx::query_as::<_, ExportRunSummary>(
        "SELECT id, schedule_id, format, created_at FROM export_runs
         WHERE schedule_id = $1 AND company_id = $2
         ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&schedule_id)
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(runs))
}

pub async fn download_run(
    Path(run_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<impl IntoResponse> {
    let row: Option<(String, String, Vec<u8>)> =
        sqlx::query_as("SELECT company_id, format, content FROM export_runs WHERE id = $1")
            .bind(&run_id)
            .fetch_optional(&state.pool)
            .await?;
    let (company_id, format, content) =
        row.ok_or_else(|| AppError::not_found("exportación no encontrada"))?;
    if company_id != tenant.company_id {
        return Err(AppError::not_found("exportación no encontrada"));
    }
    if format == "xlsx" {
        Ok((
            StatusCode::OK,
            [
                (
                    "content-type",
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                ),
                (
                    "content-disposition",
                    "attachment; filename=\"sentinel-ledger-decisions.xlsx\"",
                ),
            ],
            content,
        ))
    } else {
        Ok((
            StatusCode::OK,
            [
                ("content-type", "text/csv; charset=utf-8"),
                (
                    "content-disposition",
                    "attachment; filename=\"sentinel-ledger-decisions.csv\"",
                ),
            ],
            content,
        ))
    }
}

/// Genera las exportaciones vencidas. Pensado para el worker periódico y para tests.
pub async fn run_due_exports(pool: &PgPool) -> AppResult<usize> {
    let due: Vec<(String, String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, company_id, format, frequency, next_run_at
         FROM export_schedules
         WHERE enabled AND next_run_at <= NOW()
         ORDER BY next_run_at LIMIT 20",
    )
    .fetch_all(pool)
    .await?;
    let mut created = 0;
    for (schedule_id, company_id, format, frequency, next_run_at) in due {
        let decisions = load_decisions(pool, &company_id).await?;
        let content = if format == "xlsx" {
            decisions_xlsx(&decisions)?
        } else {
            decisions_csv(&decisions).into_bytes()
        };
        let mut tx = pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE export_schedules
             SET last_run_at = NOW(), next_run_at = $1
             WHERE id = $2 AND enabled AND next_run_at = $3",
        )
        .bind(advance(next_run_at, &frequency))
        .bind(&schedule_id)
        .bind(next_run_at)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            tx.rollback().await?;
            continue;
        }
        let period_key = format!("scheduled-{}", next_run_at.timestamp());
        let run_id = format!("RUN-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let inserted = sqlx::query(
            "INSERT INTO export_runs (id, schedule_id, company_id, format, period_key, content)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (schedule_id, period_key) DO NOTHING",
        )
        .bind(&run_id)
        .bind(&schedule_id)
        .bind(&company_id)
        .bind(&format)
        .bind(&period_key)
        .bind(content)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        if inserted > 0 {
            created += 1;
        }
    }
    Ok(created)
}
