use crate::{auth::TenantContext, error::AppResult, AppState};
use axum::{extract::State, Extension, Json};
use serde_json::json;

pub async fn usage_summary(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    let (input_tokens, output_tokens, cost_usd): (i64, i64, f64) = sqlx::query_as(
        "SELECT COALESCE(SUM(input_tokens), 0)::bigint,
                COALESCE(SUM(output_tokens), 0)::bigint,
                COALESCE(SUM(cost_usd), 0)::double precision
         FROM ai_usage
         WHERE company_id = $1 AND created_at >= date_trunc('month', NOW())",
    )
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    #[allow(clippy::type_complexity)]
    let recent: Vec<(
        String,
        String,
        String,
        Option<String>,
        i32,
        i32,
        f64,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, provider, model, incident_id, input_tokens, output_tokens,
                    cost_usd, status, billing_mode, created_at
             FROM ai_usage WHERE company_id = $1
             ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    let recent_json: Vec<serde_json::Value> = recent
        .into_iter()
        .map(|row| {
            json!({
                "id": row.0,
                "provider": row.1,
                "model": row.2,
                "incident_id": row.3,
                "input_tokens": row.4,
                "output_tokens": row.5,
                "cost_usd": row.6,
                "status": row.7,
                "billing_mode": row.8,
                "created_at": row.9,
            })
        })
        .collect();
    let ai = crate::services::ai_config::effective_ai(&state, &tenant.company_id).await;
    let budget = ai.monthly_token_budget;
    let configured = ai.api_key.is_some();
    Ok(Json(json!({
        "configured": configured,
        "mode": ai.mode,
        "billing_mode": ai.billing_mode,
        "model": if configured { Some(ai.model.clone()) } else { None },
        "monthly_token_budget": budget,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
        "remaining_tokens": if configured { (budget - (input_tokens + output_tokens)).max(0) } else { 0 },
        "cost_usd": cost_usd,
        "recent": recent_json
    })))
}
