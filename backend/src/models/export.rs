use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Deserialize)]
pub struct CreateExportSchedule {
    pub format: String,
    pub frequency: String,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ExportSchedule {
    pub id: String,
    pub format: String,
    pub frequency: String,
    pub enabled: bool,
    pub next_run_at: DateTime<Utc>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct ExportRunSummary {
    pub id: String,
    pub schedule_id: String,
    pub format: String,
    pub created_at: DateTime<Utc>,
}
