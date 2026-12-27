use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use super::{AnalystSummary, ApprovalDecision, Decision, Evidence, Proposal, Review};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Incident {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub summary: String,
    pub company_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentDetail {
    pub incident: Incident,
    pub evidences: Vec<Evidence>,
    pub reviews: Vec<Review>,
    pub decisions: Vec<Decision>,
    pub proposals: Vec<Proposal>,
    pub approval_decisions: Vec<ApprovalDecision>,
    pub analysis: AnalystSummary,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateIncident {
    pub title: String,
    pub severity: String,
    pub summary: String,
    #[serde(default = "default_open")]
    pub status: String,
}

fn default_open() -> String {
    "abierto".to_string()
}
