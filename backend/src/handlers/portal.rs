use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{Company, Invoice, Subscription, SubscriptionRow, User},
    AppState,
};
use axum::{extract::State, Extension, Json};
use serde::Serialize;
use sqlx::PgPool;

#[derive(Debug, Clone, Serialize)]
pub struct CustomerPortal {
    pub company: Company,
    pub user: User,
    pub subscriptions: Vec<Subscription>,
    pub invoices: Vec<Invoice>,
    pub access_enabled: bool,
    pub sentinel_url: String,
}

pub async fn build_customer_portal(
    pool: &PgPool,
    tenant: &TenantContext,
) -> AppResult<CustomerPortal> {
    let company =
        sqlx::query_as::<_, Company>("SELECT id, name, created_at FROM companies WHERE id = $1")
            .bind(&tenant.company_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| AppError::forbidden("empresa no encontrada"))?;
    let user = sqlx::query_as::<_, User>(
        "SELECT id, company_id, name, role, email, custom_role_id, is_active, created_at FROM users WHERE id = $1",
    )
    .bind(&tenant.user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::forbidden("usuario no encontrado"))?;
    let subscription_rows = sqlx::query_as::<_, SubscriptionRow>(
        "SELECT id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end
         FROM subscriptions WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(pool)
    .await?;
    let subscriptions: Vec<Subscription> = subscription_rows
        .into_iter()
        .map(SubscriptionRow::into_subscription)
        .collect();
    let access_enabled = subscriptions
        .iter()
        .any(|subscription| subscription.access_enabled);
    let invoices = sqlx::query_as::<_, Invoice>(
        "SELECT id, company_id, amount_usd, currency, status, issued_at, due_date AS due_at
         FROM invoices WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(pool)
    .await?;
    Ok(CustomerPortal {
        company,
        user,
        subscriptions,
        invoices,
        access_enabled,
        sentinel_url: "/".to_string(),
    })
}

pub async fn customer_portal(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<CustomerPortal>> {
    Ok(Json(build_customer_portal(&state.pool, &tenant).await?))
}

pub async fn get_context(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    let company =
        sqlx::query_as::<_, Company>("SELECT id, name, created_at FROM companies WHERE id = $1")
            .bind(&tenant.company_id)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::forbidden("empresa no encontrada"))?;
    let user = sqlx::query_as::<_, User>(
        "SELECT id, company_id, name, role, email, custom_role_id, is_active, created_at FROM users WHERE id = $1",
    )
    .bind(&tenant.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::forbidden("usuario no encontrado"))?;
    Ok(Json(serde_json::json!({
        "company": company,
        "user": user,
    })))
}

pub async fn get_access(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    let subscriptions = sqlx::query_as::<_, SubscriptionRow>(
        "SELECT id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end
         FROM subscriptions WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .map(SubscriptionRow::into_subscription)
    .collect::<Vec<_>>();
    let access_enabled = subscriptions
        .iter()
        .any(|subscription| subscription.access_enabled);
    Ok(Json(serde_json::json!({
        "company_id": tenant.company_id,
        "access_enabled": access_enabled,
        "subscriptions": subscriptions,
    })))
}
