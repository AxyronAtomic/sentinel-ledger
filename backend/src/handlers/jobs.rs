use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    AppState,
};
use axum::{extract::State, Extension, Json};
use serde_json::{json, Value};
use sqlx::PgPool;

pub async fn enqueue(pool: &PgPool, job_type: &str, payload: Value) -> AppResult<i64> {
    let id: i64 =
        sqlx::query_scalar("INSERT INTO jobs (job_type, payload) VALUES ($1, $2) RETURNING id")
            .bind(job_type)
            .bind(payload)
            .fetch_one(pool)
            .await?;
    Ok(id)
}

pub async fn enqueue_if_absent(pool: &PgPool, job_type: &str) -> AppResult<Option<i64>> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM jobs WHERE job_type = $1 AND status IN ('pending', 'running'))",
    )
    .bind(job_type)
    .fetch_one(pool)
    .await?;
    if exists {
        return Ok(None);
    }
    enqueue(pool, job_type, json!({})).await.map(Some)
}

pub async fn process_jobs(state: &AppState, limit: i64) -> AppResult<usize> {
    let mut processed = 0usize;
    for _ in 0..limit {
        let mut tx = state.pool.begin().await?;
        let job: Option<(i64, String, Value, i32)> = sqlx::query_as(
            "SELECT id, job_type, payload, attempts FROM jobs
             WHERE status = 'pending' AND run_at <= NOW()
             ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some((job_id, job_type, payload, attempts)) = job else {
            tx.rollback().await?;
            break;
        };
        sqlx::query(
            "UPDATE jobs SET status = 'running', attempts = attempts + 1, updated_at = NOW()
             WHERE id = $1",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let result: AppResult<()> = match job_type.as_str() {
            "export.run" => crate::handlers::exports::run_due_exports(&state.pool)
                .await
                .map(|_| ()),
            "webhook.retry" => {
                crate::services::outbound::retry_failed_deliveries(state).await;
                Ok(())
            }
            "maintenance.cleanup" => crate::handlers::maintenance::run_cleanup(&state.pool)
                .await
                .map(|_| ()),
            "reports.due" => crate::handlers::reports::run_due_reports(state)
                .await
                .map(|_| ()),
            "security.detect" => crate::security::detection::run_detection(state)
                .await
                .map(|_| ()),
            "monitoring.run" => crate::handlers::secops::run_monitoring(state)
                .await
                .map(|_| ()),
            "hunts.run" => crate::handlers::secops_advanced::run_due_hunts(state)
                .await
                .map(|_| ()),
            "threat_intel.feeds" => crate::handlers::secops_advanced::run_intel_feeds(state)
                .await
                .map(|_| ()),
            "ueba.analyze" => crate::handlers::secops_advanced::run_ueba_analysis(state)
                .await
                .map(|_| ()),
            "discovery.scan" => {
                crate::handlers::secops_collectors::run_discovery_scan_job(state, &payload)
                    .await
                    .map(|_| ())
            }
            "snmp.poll" => crate::handlers::secops_collectors::run_snmp_polls(state)
                .await
                .map(|_| ()),
            other => Err(AppError::bad_request(format!(
                "job_type desconocido: {other}"
            ))),
        };
        match result {
            Ok(()) => {
                sqlx::query(
                    "UPDATE jobs SET status = 'done', last_error = NULL, updated_at = NOW()
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&state.pool)
                .await?;
                processed += 1;
            }
            Err(err) => {
                let message = err.to_string();
                if attempts + 1 >= 3 {
                    sqlx::query(
                        "UPDATE jobs SET status = 'failed', last_error = $1, updated_at = NOW()
                         WHERE id = $2",
                    )
                    .bind(&message)
                    .bind(job_id)
                    .execute(&state.pool)
                    .await?;
                } else {
                    sqlx::query(
                        "UPDATE jobs
                         SET status = 'pending', last_error = $1,
                             run_at = NOW() + INTERVAL '60 seconds', updated_at = NOW()
                         WHERE id = $2",
                    )
                    .bind(&message)
                    .bind(job_id)
                    .execute(&state.pool)
                    .await?;
                }
                tracing::error!(job_id, job_type, error = %message, "job falló");
            }
        }
    }
    Ok(processed)
}

pub async fn list_jobs(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i64,
        String,
        String,
        i32,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, job_type, status, attempts, last_error, created_at
             FROM jobs ORDER BY id DESC LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, job_type, status, attempts, last_error, created_at)| {
                json!({"id": id, "job_type": job_type, "status": status, "attempts": attempts,
                       "last_error": last_error, "created_at": created_at})
            })
            .collect(),
    ))
}
