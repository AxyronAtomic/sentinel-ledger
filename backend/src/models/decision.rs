use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct Decision {
    pub id: String,
    pub incident_id: String,
    pub company_id: String,
    pub action: String,
    pub reason: String,
    pub author_id: String,
    pub author_name: String,
    pub created_at: DateTime<Utc>,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateDecision {
    pub action: String,
    pub reason: String,
    pub evidence_ids: Vec<String>,
}
