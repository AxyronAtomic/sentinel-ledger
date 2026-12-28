use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CustomRole {
    pub id: String,
    pub company_id: String,
    pub name: String,
    pub base_role: String,
    pub permissions: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCustomRole {
    pub name: String,
    pub base_role: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateCustomRole {
    pub name: Option<String>,
    pub base_role: Option<String>,
    pub permissions: Option<Vec<String>>,
}
