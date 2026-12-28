use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{default_evaluation_cases, AnalystSummary, EvaluationReport, EvaluationRun, Evidence},
    services::analyst::{analyst_summary, evaluation_report},
    AppState,
};
use axum::{extract::State, Extension, Json};
use std::collections::HashMap;
use uuid::Uuid;

pub async fn get_evaluation(
    State(state): State<AppState>,
    Extension(_tenant): Extension<TenantContext>,
) -> AppResult<Json<EvaluationReport>> {
    let cases = default_evaluation_cases();
    let mut analyses: HashMap<String, AnalystSummary> = HashMap::new();
    for case in &cases {
        if analyses.contains_key(&case.incident_id) {
            continue;
        }
        let evidences = sqlx::query_as::<_, Evidence>(
            "SELECT id, incident_id, kind, description, content, created_at
             FROM evidences WHERE incident_id = $1 ORDER BY created_at",
        )
        .bind(&case.incident_id)
        .fetch_all(&state.pool)
        .await?;
        let summary = analyst_summary(&case.incident_id, &evidences, true);
        analyses.insert(case.incident_id.clone(), summary);
    }
    Ok(Json(evaluation_report(&cases, &analyses)))
}

pub async fn run_evaluation(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let cases = default_evaluation_cases();
    let mut analyses: HashMap<String, AnalystSummary> = HashMap::new();
    for case in &cases {
        if analyses.contains_key(&case.incident_id) {
            continue;
        }
        let evidences = if case.incident_id.starts_with("INC-NO-EVIDENCE") {
            Vec::new()
        } else {
            sqlx::query_as::<_, Evidence>(
                "SELECT id, incident_id, kind, description, content, created_at
                 FROM evidences WHERE incident_id = $1 ORDER BY created_at",
            )
            .bind(&case.incident_id)
            .fetch_all(&state.pool)
            .await?
        };
        analyses.insert(
            case.incident_id.clone(),
            analyst_summary(&case.incident_id, &evidences, true),
        );
    }
    let report = evaluation_report(&cases, &analyses);
    let passed_count = report.cases.iter().filter(|case| case.passed).count() as i32;
    let id = format!("EVAL-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let model = state
        .config
        .llm
        .as_ref()
        .map(|config| config.model.clone())
        .unwrap_or_else(|| "determinista".to_string());
    sqlx::query(
        "INSERT INTO evaluation_runs
            (id, company_id, status, passed_count, total_cases, false_positive_count,
             omitted_count, median_review_time_ms, total_ai_cost_usd, model, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&report.status)
    .bind(passed_count)
    .bind(report.cases.len() as i32)
    .bind(report.false_positive_count as i32)
    .bind(report.omitted_count as i32)
    .bind(report.median_review_time_ms as i64)
    .bind(report.total_ai_cost_usd)
    .bind(&model)
    .bind(&tenant.user_id)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "evaluation.run",
        "evaluation_run",
        &id,
        serde_json::json!({"status": report.status, "passed": passed_count}),
    )
    .await;
    Ok(Json(serde_json::json!({
        "run_id": id,
        "report": report
    })))
}

pub async fn evaluation_history(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<EvaluationRun>>> {
    let runs = sqlx::query_as::<_, EvaluationRun>(
        "SELECT id, status, passed_count, total_cases, false_positive_count,
                omitted_count, median_review_time_ms, total_ai_cost_usd, model, created_at
         FROM evaluation_runs WHERE company_id = $1
         ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(runs))
}
