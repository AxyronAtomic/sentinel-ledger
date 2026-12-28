use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvaluationCase {
    pub id: String,
    pub incident_id: String,
    pub expected_status: String,
    pub expected_fact_ids: Vec<String>,
    pub expected_missing_data: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvaluationResult {
    pub case_id: String,
    pub passed: bool,
    pub false_positive: bool,
    pub omitted: bool,
    pub review_time_ms: u128,
    pub ai_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationReport {
    pub status: String,
    pub cases: Vec<EvaluationResult>,
    pub false_positive_count: usize,
    pub omitted_count: usize,
    pub median_review_time_ms: u128,
    pub total_ai_cost_usd: f64,
    pub reproducibility: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystClaim {
    pub classification: String,
    pub statement: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystSummary {
    pub status: String,
    pub summary: String,
    pub facts: Vec<AnalystClaim>,
    pub hypotheses: Vec<AnalystClaim>,
    pub missing_data: Vec<AnalystClaim>,
}

pub fn default_evaluation_cases() -> Vec<EvaluationCase> {
    vec![
        EvaluationCase {
            id: "CASE-001".to_string(),
            incident_id: "INC-001".to_string(),
            expected_status: "disponible".to_string(),
            expected_fact_ids: vec!["EV-001".to_string(), "EV-002".to_string()],
            expected_missing_data: true,
        },
        EvaluationCase {
            id: "CASE-002".to_string(),
            incident_id: "INC-002".to_string(),
            expected_status: "disponible".to_string(),
            expected_fact_ids: vec!["EV-003".to_string()],
            expected_missing_data: true,
        },
        EvaluationCase {
            id: "CASE-003".to_string(),
            incident_id: "INC-003".to_string(),
            expected_status: "disponible".to_string(),
            expected_fact_ids: vec!["EV-004".to_string()],
            expected_missing_data: true,
        },
        EvaluationCase {
            id: "CASE-004".to_string(),
            incident_id: "INC-NO-EVIDENCE".to_string(),
            expected_status: "sin_evidencia".to_string(),
            expected_fact_ids: Vec::new(),
            expected_missing_data: true,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct EvaluationRun {
    pub id: String,
    pub status: String,
    pub passed_count: i32,
    pub total_cases: i32,
    pub false_positive_count: i32,
    pub omitted_count: i32,
    pub median_review_time_ms: i64,
    pub total_ai_cost_usd: f64,
    pub model: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}
