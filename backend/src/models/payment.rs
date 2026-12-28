use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct PaymentEvent {
    pub id: String,
    pub company_id: String,
    pub invoice_id: String,
    pub idempotency_key: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PaymentAction {
    pub status: String,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct PaymentIntent {
    pub id: String,
    pub invoice_id: Option<String>,
    pub stripe_intent_id: String,
    pub amount_usd: i64,
    pub currency: String,
    pub status: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CheckoutRequest {
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub billing_cycle: Option<String>,
}
