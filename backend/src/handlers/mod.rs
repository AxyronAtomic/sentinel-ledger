pub mod ai;
pub mod ai_settings;
pub mod analytics;
pub mod api_keys;
pub mod attachments;
pub mod audit;
pub mod billing;
pub mod case_templates;
pub mod catalog;
pub mod custom_roles;
pub mod decisions;
pub mod evaluation;
pub mod evidences;
pub mod exports;
pub mod health;
pub mod incidents;
pub mod ingest_rules;
pub mod integrations;
pub mod jobs;
pub mod maintenance;
pub mod notifications;
pub mod openapi;
pub mod pages;
pub mod portal;
pub mod proposals;
pub mod reports;
pub mod reviews;
pub mod scim;
pub mod search;
pub mod secops;
pub mod secops_advanced;
pub mod secops_collectors;
pub mod secops_sigma;
pub mod secops_syslog;
pub mod security_api;
pub mod sso;
pub mod subscriptions;
pub mod two_factor;
pub mod users;
pub mod webhook_endpoints;
pub mod webhooks;

use crate::error::AppResult;
use sqlx::PgPool;

pub async fn latest_subscription_row(
    pool: &PgPool,
    company_id: &str,
) -> AppResult<Option<crate::models::SubscriptionRow>> {
    sqlx::query_as::<_, crate::models::SubscriptionRow>(
        "SELECT id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end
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
        "SELECT id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end
         FROM subscriptions WHERE company_id = $1",
    )
    .bind(company_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .any(|row| row.into_subscription().access_enabled))
}
