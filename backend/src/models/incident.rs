use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use super::{
    AnalystSummary, ApprovalDecision, Attachment, Comment, Decision, Evidence, Proposal, Review,
};

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Incident {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub summary: String,
    pub company_id: String,
    pub assignee_id: Option<String>,
    pub tags: Vec<String>,
    pub closed_at: Option<DateTime<Utc>>,
    pub sla_due_at: Option<DateTime<Utc>>,
    pub verdict: String,
    pub verdict_confidence: Option<f64>,
    pub verdict_reason: Option<String>,
    pub verdict_decided_by: Option<String>,
    pub verdict_at: Option<DateTime<Utc>>,
    pub quarantined: bool,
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
    pub comments: Vec<Comment>,
    pub attachments: Vec<Attachment>,
    pub analysis: AnalystSummary,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateIncident {
    pub title: String,
    pub severity: String,
    pub summary: String,
    #[serde(default = "default_open")]
    pub status: String,
    #[serde(default)]
    pub assignee_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub template_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UpdateIncident {
    pub title: Option<String>,
    pub summary: Option<String>,
    pub severity: Option<String>,
    pub status: Option<String>,
    #[serde(default)]
    pub assignee_id: Option<Option<String>>,
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateComment {
    pub body: String,
}

fn default_open() -> String {
    "abierto".to_string()
}
