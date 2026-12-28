pub mod api_keys;
pub mod billing;
pub mod catalog;
pub mod decisions;
pub mod evaluation;
pub mod evidences;
pub mod exports;
pub mod health;
pub mod incidents;
pub mod integrations;
pub mod pages;
pub mod portal;
pub mod proposals;
pub mod reviews;
pub mod subscriptions;
pub mod users;
pub mod webhooks;

use crate::error::AppResult;
use sqlx::PgPool;

pub async fn latest_subscription_row(
    pool: &PgPool,
    company_id: &str,
) -> AppResult<Option<crate::models::SubscriptionRow>> {
    sqlx::query_as::<_, crate::models::SubscriptionRow>(
        "SELECT id, company_id, plan, status, seats, billing_cycle, period_end, cancel_at_period_end
         FROM subscriptions WHERE company_id = $1
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(company_id)
    .fetch_optional(pool)
    .await
    .map_err(Into::into)
}

pub async fn company_access_enabled(pool: &PgPool, company_id: &str) -> AppResult<bool> {
    let rows = sqlx::query_as::<_, crate::models::SubscriptionRow>(
        "SELECT id, company_id, plan, status, seats, billing_cycle, period_end, cancel_at_period_end
         FROM subscriptions WHERE company_id = $1",
    )
    .bind(company_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .any(|row| row.into_subscription().access_enabled))
}
