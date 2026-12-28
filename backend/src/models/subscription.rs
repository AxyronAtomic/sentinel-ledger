use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Subscription {
    pub id: String,
    pub company_id: String,
    pub plan: String,
    pub status: String,
    pub seats: i32,
    pub billing_cycle: String,
    pub is_trial: bool,
    pub expires_at: DateTime<Utc>,
    pub commercial_active: bool,
    pub access_enabled: bool,
    pub cancel_at_period_end: bool,
}

#[derive(Debug, Clone, FromRow)]
pub struct SubscriptionRow {
    pub id: String,
    pub company_id: String,
    pub plan: String,
    pub status: String,
    pub seats: i32,
    pub billing_cycle: String,
    pub is_trial: bool,
    pub period_end: DateTime<Utc>,
    pub cancel_at_period_end: bool,
}

impl SubscriptionRow {
    pub fn access_enabled(&self) -> bool {
        self.status == "activa" && self.period_end > Utc::now() && self.seats > 0
    }

    pub fn into_subscription(self) -> Subscription {
        let commercial_active = self.status == "activa" && self.period_end > Utc::now();
        Subscription {
            id: self.id,
            company_id: self.company_id,
            plan: self.plan,
            status: self.status,
            seats: self.seats,
            billing_cycle: self.billing_cycle,
            is_trial: self.is_trial,
            expires_at: self.period_end,
            commercial_active,
            access_enabled: commercial_active && self.seats > 0,
            cancel_at_period_end: self.cancel_at_period_end,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubscriptionAction {
    pub action: String,
    pub seats: Option<i32>,
}
