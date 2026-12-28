use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{
        resolve_checkout_plan, CheckoutRequest, Invoice, PaymentAction, PaymentEvent, PaymentIntent,
    },
    services::stripe::StripeClient,
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    Extension, Json,
};
use uuid::Uuid;

pub async fn list_invoices(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Invoice>>> {
    let invoices = sqlx::query_as::<_, Invoice>(
        "SELECT id, company_id, amount_usd, status, issued_at, due_date AS due_at
         FROM invoices WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(invoices))
}

pub async fn list_payment_events(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<PaymentEvent>>> {
    let events = sqlx::query_as::<_, PaymentEvent>(
        "SELECT id, company_id, invoice_id, idempotency_key, status, created_at
         FROM payment_events WHERE company_id = $1 ORDER BY created_at",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(events))
}

pub async fn list_payment_intents(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<PaymentIntent>>> {
    let intents = sqlx::query_as::<_, PaymentIntent>(
        "SELECT p.id, p.invoice_id, p.stripe_intent_id, p.amount_usd, p.currency, p.status
         FROM payment_intents p JOIN invoices i ON i.id = p.invoice_id
         WHERE i.company_id = $1 ORDER BY p.created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(intents))
}

pub async fn apply_payment(
    Path(invoice_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<PaymentAction>,
) -> AppResult<Json<PaymentEvent>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    if tenant.company_id.is_empty() {
        return Err(AppError::not_found("empresa no encontrada"));
    }
    let idempotency_key = payload.idempotency_key.trim();
    if idempotency_key.is_empty() {
        return Err(AppError::bad_request("idempotency_key es obligatorio"));
    }
    if !matches!(
        payload.status.as_str(),
        "confirmado" | "pendiente" | "fallido"
    ) {
        return Err(AppError::bad_request("estado de pago inválido"));
    }

    let existing = sqlx::query_as::<_, PaymentEvent>(
        "SELECT id, company_id, invoice_id, idempotency_key, status, created_at
         FROM payment_events
         WHERE company_id = $1 AND invoice_id = $2 AND idempotency_key = $3",
    )
    .bind(&tenant.company_id)
    .bind(&invoice_id)
    .bind(idempotency_key)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(event) = existing {
        return Ok(Json(event));
    }

    let mut tx = state.pool.begin().await?;
    let invoice: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT id, amount_usd, status FROM invoices
         WHERE id = $1 AND company_id = $2 FOR UPDATE",
    )
    .bind(&invoice_id)
    .bind(&tenant.company_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (invoice_id_found, _amount, _status) =
        invoice.ok_or_else(|| AppError::not_found("factura no encontrada"))?;

    let event_id = format!("PAY-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let event = sqlx::query_as::<_, PaymentEvent>(
        "INSERT INTO payment_events (id, company_id, invoice_id, idempotency_key, status)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (company_id, invoice_id, idempotency_key) DO NOTHING
         RETURNING id, company_id, invoice_id, idempotency_key, status, created_at",
    )
    .bind(&event_id)
    .bind(&tenant.company_id)
    .bind(&invoice_id_found)
    .bind(idempotency_key)
    .bind(&payload.status)
    .fetch_optional(&mut *tx)
    .await?;
    let event = match event {
        Some(event) => event,
        None => {
            tx.rollback().await?;
            return sqlx::query_as::<_, PaymentEvent>(
                "SELECT id, company_id, invoice_id, idempotency_key, status, created_at
                 FROM payment_events
                 WHERE company_id = $1 AND invoice_id = $2 AND idempotency_key = $3",
            )
            .bind(&tenant.company_id)
            .bind(&invoice_id)
            .bind(idempotency_key)
            .fetch_one(&state.pool)
            .await
            .map(Json)
            .map_err(Into::into);
        }
    };

    let new_invoice_status = if payload.status == "confirmado" {
        "pagada"
    } else {
        payload.status.as_str()
    };
    sqlx::query("UPDATE invoices SET status = $1 WHERE id = $2")
        .bind(new_invoice_status)
        .bind(&invoice_id_found)
        .execute(&mut *tx)
        .await?;

    if payload.status == "confirmado" {
        sqlx::query(
            "UPDATE subscriptions
             SET status = 'activa', cancel_at_period_end = FALSE,
                 period_end = GREATEST(period_end, NOW() + INTERVAL '30 days')
             WHERE company_id = $1",
        )
        .bind(&tenant.company_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Json(event))
}

pub async fn create_checkout(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    body: Bytes,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let stripe_config = state
        .config
        .stripe
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable("Stripe no está configurado"))?;
    let payload: CheckoutRequest = if body.is_empty() {
        CheckoutRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::bad_request("JSON de checkout inválido"))?
    };
    let selected_plan = match payload
        .plan
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(plan_name) => {
            let cycle = payload
                .billing_cycle
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("monthly");
            let resolved = resolve_checkout_plan(plan_name, cycle).ok_or_else(|| {
                AppError::bad_request(
                    "plan o ciclo inválido; usa equipo, empresa o corporativo con monthly/annual",
                )
            })?;
            Some(resolved)
        }
        None => {
            if payload
                .billing_cycle
                .as_deref()
                .is_some_and(|cycle| !cycle.trim().is_empty())
            {
                return Err(AppError::bad_request("billing_cycle requiere indicar plan"));
            }
            if stripe_config.price_id.is_none() {
                return Err(AppError::service_unavailable(
                    "STRIPE_PRICE_ID no configurado",
                ));
            }
            None
        }
    };
    let client = StripeClient::new(&state.http, stripe_config);

    let company: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT name, stripe_customer_id FROM companies WHERE id = $1")
            .bind(&tenant.company_id)
            .fetch_optional(&state.pool)
            .await?;
    let (company_name, existing_customer) =
        company.ok_or_else(|| AppError::not_found("empresa no encontrada"))?;

    let customer_id = match existing_customer {
        Some(customer_id) => customer_id,
        None => {
            let customer_id = client
                .create_customer(&tenant.company_id, &tenant.email, &company_name)
                .await?;
            sqlx::query("UPDATE companies SET stripe_customer_id = $1 WHERE id = $2")
                .bind(&customer_id)
                .bind(&tenant.company_id)
                .execute(&state.pool)
                .await?;
            customer_id
        }
    };

    let session = client
        .create_checkout_session(
            &customer_id,
            &tenant.company_id,
            &state.config.base_url,
            selected_plan.as_ref(),
        )
        .await?;
    Ok(Json(serde_json::json!({
        "id": session.id,
        "url": session.url,
        "checkout_url": session.url,
        "plan": selected_plan.as_ref().map(|plan| plan.sku.clone()),
        "billing_cycle": selected_plan.as_ref().map(|plan| plan.billing_cycle.clone()),
        "amount_usd": selected_plan.as_ref().map(|plan| plan.amount_cents as f64 / 100.0),
    })))
}
