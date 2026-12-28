use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{Subscription, SubscriptionAction, SubscriptionRow},
    AppState,
};
use axum::{
    extract::{Path, State},
    Extension, Json,
};
use chrono::{TimeZone, Utc};
use uuid::Uuid;

fn far_future() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2099, 12, 31, 23, 59, 59).unwrap()
}

pub async fn list_subscriptions(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Subscription>>> {
    let rows = sqlx::query_as::<_, SubscriptionRow>(
        "SELECT id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end
         FROM subscriptions WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(SubscriptionRow::into_subscription)
            .collect(),
    ))
}

pub async fn apply_subscription_action(
    Path(company_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<SubscriptionAction>,
) -> AppResult<Json<Subscription>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    if tenant.company_id != company_id {
        return Err(AppError::not_found("empresa no encontrada"));
    }
    let company_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
            .bind(&company_id)
            .fetch_one(&state.pool)
            .await?;
    if !company_exists {
        return Err(AppError::not_found("empresa no encontrada"));
    }

    if payload.action == "activar" {
        if let Some(seats) = payload.seats {
            if !(1..=200).contains(&seats) {
                return Err(AppError::bad_request("plazas fuera de rango (1-200)"));
            }
        }
        let existing = crate::handlers::latest_subscription_row(&state.pool, &company_id).await?;
        let row = if let Some(existing) = existing {
            let seats = payload.seats.unwrap_or(existing.seats);
            sqlx::query_as::<_, SubscriptionRow>(
                "UPDATE subscriptions
                 SET status = 'activa', seats = $1, period_end = $2, cancel_at_period_end = FALSE
                 WHERE id = $3
                 RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
            )
            .bind(seats)
            .bind(far_future())
            .bind(&existing.id)
            .fetch_one(&state.pool)
            .await?
        } else {
            let seats = payload.seats.unwrap_or(10);
            let id = format!(
                "SUB-{company_id}-{}",
                &Uuid::new_v4().simple().to_string()[..8]
            );
            sqlx::query_as::<_, SubscriptionRow>(
                "INSERT INTO subscriptions
                    (id, company_id, plan, status, seats, period_start, period_end, cancel_at_period_end)
                 VALUES ($1, $2, 'SENTINEL-LEDGER-EQUIPO', 'activa', $3, NOW(), $4, FALSE)
                 RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
            )
            .bind(&id)
            .bind(&company_id)
            .bind(seats)
            .bind(far_future())
            .fetch_one(&state.pool)
            .await?
        };
        return Ok(Json(row.into_subscription()));
    }

    let existing = crate::handlers::latest_subscription_row(&state.pool, &company_id)
        .await?
        .ok_or_else(|| AppError::not_found("suscripción no encontrada"))?;
    let row = match payload.action.as_str() {
        "renovar" => {
            sqlx::query_as::<_, SubscriptionRow>(
                "UPDATE subscriptions
                 SET status = 'activa', period_end = $1, cancel_at_period_end = FALSE
                 WHERE id = $2
                 RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
            )
            .bind(far_future())
            .bind(&existing.id)
            .fetch_one(&state.pool)
            .await?
        }
        "cancelar" => {
            sqlx::query_as::<_, SubscriptionRow>(
                "UPDATE subscriptions
                 SET status = 'cancelada', cancel_at_period_end = TRUE
                 WHERE id = $1
                 RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
            )
            .bind(&existing.id)
            .fetch_one(&state.pool)
            .await?
        }
        "plazas" => {
            let seats = payload
                .seats
                .ok_or_else(|| AppError::bad_request("plazas requeridas"))?;
            if !(1..=200).contains(&seats) {
                return Err(AppError::bad_request("plazas fuera de rango (1-200)"));
            }
            sqlx::query_as::<_, SubscriptionRow>(
                "UPDATE subscriptions SET seats = $1 WHERE id = $2
                 RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
            )
            .bind(seats)
            .bind(&existing.id)
            .fetch_one(&state.pool)
            .await?
        }
        "vencer" => {
            sqlx::query_as::<_, SubscriptionRow>(
                "UPDATE subscriptions SET status = 'vencida' WHERE id = $1
                 RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
            )
            .bind(&existing.id)
            .fetch_one(&state.pool)
            .await?
        }
        _ => return Err(AppError::bad_request("acción de suscripción inválida")),
    };
    Ok(Json(row.into_subscription()))
}
