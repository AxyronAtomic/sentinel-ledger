use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct Proposal {
    pub id: String,
    pub incident_id: String,
    pub company_id: String,
    pub title: String,
    pub scope: String,
    pub expected_impact: String,
    pub status: String,
    pub execution_disabled: bool,
    pub required_approvals: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct ApprovalDecision {
    pub id: String,
    pub proposal_id: String,
    pub incident_id: String,
    pub company_id: String,
    pub action: String,
    pub reason: String,
    pub author_id: String,
    pub author_name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateApprovalDecision {
    pub action: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateProposal {
    pub title: String,
    pub scope: String,
    pub expected_impact: String,
    #[serde(default)]
    pub required_approvals: Option<i32>,
}
