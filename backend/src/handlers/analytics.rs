use crate::{auth::TenantContext, error::AppResult, AppState};
use axum::{extract::State, Extension, Json};
use serde_json::{json, Map, Value};
use sqlx::PgPool;

async fn grouped_counts(pool: &PgPool, sql: &str, company_id: &str) -> AppResult<Value> {
    let rows: Vec<(String, i64)> = sqlx::query_as(sql).bind(company_id).fetch_all(pool).await?;
    let mut map = Map::new();
    for (key, count) in rows {
        map.insert(key, json!(count));
    }
    Ok(Value::Object(map))
}

pub async fn overview_data(pool: &PgPool, company_id: &str) -> AppResult<Value> {
    let by_status = grouped_counts(
        pool,
        "SELECT status, COUNT(*) FROM incidents WHERE company_id = $1 GROUP BY status",
        company_id,
    )
    .await?;
    let by_severity = grouped_counts(
        pool,
        "SELECT severity, COUNT(*) FROM incidents WHERE company_id = $1 GROUP BY severity",
        company_id,
    )
    .await?;
    let decisions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM decisions WHERE company_id = $1")
        .bind(company_id)
        .fetch_one(pool)
        .await?;
    let pending_reviews: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM reviews r JOIN incidents i ON i.id = r.incident_id
         WHERE i.company_id = $1 AND r.status IN ('pendiente', 'en_progreso')",
    )
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    let overdue_sla: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents
         WHERE company_id = $1 AND status <> 'cerrado'
           AND sla_due_at IS NOT NULL AND sla_due_at < NOW()",
    )
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    let active_users: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE company_id = $1 AND is_active = TRUE")
            .bind(company_id)
            .fetch_one(pool)
            .await?;
    let storage_bytes: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(size_bytes), 0)::bigint FROM attachments WHERE company_id = $1",
    )
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    let (ai_tokens, ai_cost): (i64, f64) = sqlx::query_as(
        "SELECT COALESCE(SUM(input_tokens + output_tokens), 0)::bigint,
                COALESCE(SUM(cost_usd), 0)::double precision
         FROM ai_usage
         WHERE company_id = $1 AND created_at >= date_trunc('month', NOW())",
    )
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    let webhook_delivered: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM webhook_deliveries WHERE company_id = $1 AND status = 'delivered'",
    )
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    let webhook_failed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM webhook_deliveries WHERE company_id = $1 AND status = 'failed'",
    )
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    let export_runs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM export_runs WHERE company_id = $1")
            .bind(company_id)
            .fetch_one(pool)
            .await?;
    let recent_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents
         WHERE company_id = $1 AND created_at >= NOW() - INTERVAL '7 days'",
    )
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    Ok(json!({
        "incidents_by_status": by_status,
        "incidents_by_severity": by_severity,
        "decisions_total": decisions,
        "pending_reviews": pending_reviews,
        "overdue_sla": overdue_sla,
        "active_users": active_users,
        "storage_bytes": storage_bytes,
        "ai_tokens_month": ai_tokens,
        "ai_cost_usd_month": ai_cost,
        "webhook_deliveries": {"delivered": webhook_delivered, "failed": webhook_failed},
        "export_runs": export_runs,
        "incidents_last_7_days": recent_incidents
    }))
}

pub async fn overview(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    Ok(Json(overview_data(&state.pool, &tenant.company_id).await?))
}
