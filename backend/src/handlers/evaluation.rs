use crate::{
    auth::TenantContext,
    error::AppResult,
    models::{default_evaluation_cases, AnalystSummary, EvaluationReport, Evidence},
    services::analyst::{analyst_summary, evaluation_report},
    AppState,
};
use axum::{extract::State, Extension, Json};
use std::collections::HashMap;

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
