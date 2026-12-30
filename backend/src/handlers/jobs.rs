use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    AppState,
};
use axum::{
    extract::{Path, State},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::BTreeMap;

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
            "maintenance.cleanup" => {
                match crate::handlers::maintenance::run_cleanup(&state.pool).await {
                    Ok(_) => crate::services::storage::purge_deleted_objects(state)
                        .await
                        .map(|_| ()),
                    Err(err) => Err(err),
                }
            }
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
        DateTime<Utc>,
        DateTime<Utc>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        "SELECT id, job_type, status, attempts, last_error, run_at, created_at, updated_at
             FROM jobs ORDER BY id DESC LIMIT 50",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, job_type, status, attempts, last_error, run_at, created_at, updated_at)| {
                    json!({"id": id, "job_type": job_type, "status": status, "attempts": attempts,
                       "last_error": last_error, "run_at": run_at,
                       "created_at": created_at, "updated_at": updated_at})
                },
            )
            .collect(),
    ))
}

pub async fn jobs_summary(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let grouped: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT job_type, status, COUNT(*)::bigint
         FROM jobs GROUP BY job_type, status ORDER BY job_type, status",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut by_type: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    let mut by_status: BTreeMap<String, i64> = BTreeMap::new();
    let mut total = 0i64;
    for (job_type, status, count) in grouped {
        total += count;
        *by_status.entry(status.clone()).or_insert(0) += count;
        let entry = by_type.entry(job_type).or_default();
        entry.insert(status, json!(count));
    }
    let due_pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs WHERE status = 'pending' AND run_at <= NOW()",
    )
    .fetch_one(&state.pool)
    .await?;
    let stalled_running: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs
         WHERE status = 'running' AND updated_at < NOW() - INTERVAL '15 minutes'",
    )
    .fetch_one(&state.pool)
    .await?;
    let failures_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs
         WHERE status = 'failed' AND updated_at >= NOW() - INTERVAL '24 hours'",
    )
    .fetch_one(&state.pool)
    .await?;
    let oldest_pending_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT MIN(created_at) FROM jobs WHERE status = 'pending'")
            .fetch_one(&state.pool)
            .await?;
    #[allow(clippy::type_complexity)]
    let recent_failures: Vec<(i64, String, i32, Option<String>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, job_type, attempts, last_error, updated_at
             FROM jobs WHERE status = 'failed'
             ORDER BY updated_at DESC LIMIT 10",
    )
    .fetch_all(&state.pool)
    .await?;
    let recent_failures: Vec<Value> = recent_failures
        .into_iter()
        .map(|(id, job_type, attempts, last_error, updated_at)| {
            json!({"id": id, "job_type": job_type, "attempts": attempts,
                   "last_error": last_error, "updated_at": updated_at})
        })
        .collect();
    Ok(Json(json!({
        "total": total,
        "by_status": by_status,
        "by_type": by_type,
        "due_pending": due_pending,
        "stalled_running": stalled_running,
        "failures_24h": failures_24h,
        "oldest_pending_at": oldest_pending_at,
        "recent_failures": recent_failures
    })))
}

pub async fn retry_job(
    Path(job_id): Path<i64>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let retried: Option<(i64, String, String)> = sqlx::query_as(
        "UPDATE jobs
         SET status = 'pending', attempts = 0, last_error = NULL,
             run_at = NOW(), updated_at = NOW()
         WHERE id = $1 AND status = 'failed'
         RETURNING id, job_type, status",
    )
    .bind(job_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((id, job_type, status)) = retried else {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE id = $1)")
            .bind(job_id)
            .fetch_one(&state.pool)
            .await?;
        if !exists {
            return Err(AppError::not_found("job no encontrado"));
        }
        return Err(AppError::bad_request(
            "solo se pueden reintentar jobs en estado failed",
        ));
    };
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "jobs.retried",
        "job",
        &job_id.to_string(),
        json!({"job_type": job_type}),
    )
    .await;
    Ok(Json(
        json!({"id": id, "job_type": job_type, "status": status, "attempts": 0}),
    ))
}
