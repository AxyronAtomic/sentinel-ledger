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
        "SELECT id, company_id, amount_usd, currency, status, issued_at, due_date AS due_at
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
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "payment.applied",
        "invoice",
        &invoice_id_found,
        serde_json::json!({"status": payload.status, "idempotency_key": idempotency_key}),
    )
    .await;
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
            &state.config.billing_currency,
            state.config.automatic_tax,
        )
        .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "billing.checkout_created",
        "company",
        &tenant.company_id,
        serde_json::json!({
            "plan": selected_plan.as_ref().map(|plan| plan.sku.clone()),
            "billing_cycle": selected_plan.as_ref().map(|plan| plan.billing_cycle.clone()),
            "session_id": session.id
        }),
    )
    .await;
    Ok(Json(serde_json::json!({
        "id": session.id,
        "url": session.url,
        "checkout_url": session.url,
        "plan": selected_plan.as_ref().map(|plan| plan.sku.clone()),
        "billing_cycle": selected_plan.as_ref().map(|plan| plan.billing_cycle.clone()),
        "amount_usd": selected_plan.as_ref().map(|plan| plan.amount_cents as f64 / 100.0),
        "currency": state.config.billing_currency,
        "charge_amount_cents": selected_plan.as_ref().map(|plan| crate::models::convert_cents(plan.amount_cents, &state.config.billing_currency)),
        "automatic_tax": state.config.automatic_tax
    })))
}

pub async fn create_billing_portal(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let stripe_config = state
        .config
        .stripe
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable("Stripe no está configurado"))?;
    let customer_id: Option<String> =
        sqlx::query_scalar("SELECT stripe_customer_id FROM companies WHERE id = $1")
            .bind(&tenant.company_id)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
    let customer_id = customer_id.ok_or_else(|| {
        AppError::conflict("la empresa aún no tiene cliente de Stripe; inicia un checkout primero")
    })?;
    let client = StripeClient::new(&state.http, stripe_config);
    let return_url = format!("{}/portal", state.config.base_url.trim_end_matches('/'));
    let url = client
        .create_billing_portal_session(&customer_id, &return_url)
        .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "billing.portal_opened",
        "company",
        &tenant.company_id,
        serde_json::json!({"customer_id": customer_id}),
    )
    .await;
    Ok(Json(serde_json::json!({ "url": url })))
}

pub async fn change_plan(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CheckoutRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let plan_name = payload
        .plan
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::bad_request("plan requerido"))?;
    let cycle = payload
        .billing_cycle
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("monthly");
    let plan = crate::models::resolve_checkout_plan(plan_name, cycle)
        .ok_or_else(|| AppError::bad_request("plan o ciclo inválido"))?;
    let stripe_config = state
        .config
        .stripe
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable("Stripe no está configurado"))?;
    let subscription: Option<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, stripe_subscription_id, plan FROM subscriptions
         WHERE company_id = $1 AND stripe_subscription_id IS NOT NULL
           AND status IN ('activa', 'vencida', 'pendiente')
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((subscription_id, Some(stripe_subscription_id), previous_plan)) = subscription else {
        return Err(AppError::conflict(
            "no hay una suscripción de Stripe que modificar; usa /api/billing/checkout",
        ));
    };
    let client = StripeClient::new(&state.http, stripe_config);
    client
        .change_subscription_plan(
            &stripe_subscription_id,
            &plan,
            &state.config.billing_currency,
        )
        .await?;
    let estimated_monthly_delta_usd = crate::models::plan_monthly_usd(&plan.sku)
        - crate::models::plan_monthly_usd(&previous_plan);
    let updated = sqlx::query_as::<_, crate::models::SubscriptionRow>(
        "UPDATE subscriptions
         SET plan = $1, billing_cycle = $2, seats = $3, is_trial = FALSE,
             status = 'activa', cancel_at_period_end = FALSE
         WHERE id = $4
         RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
    )
    .bind(&plan.sku)
    .bind(&plan.billing_cycle)
    .bind(plan.seats)
    .bind(&subscription_id)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "billing.plan_changed",
        "subscription",
        &updated.id,
        serde_json::json!({
            "plan": plan.sku,
            "billing_cycle": plan.billing_cycle,
            "seats": plan.seats
        }),
    )
    .await;
    Ok(Json(serde_json::json!({
        "subscription": updated.into_subscription(),
        "plan": plan.sku,
        "billing_cycle": plan.billing_cycle,
        "seats": plan.seats,
        "previous_plan": previous_plan,
        "currency": state.config.billing_currency,
        "proration_behavior": "create_prorations",
        "estimated_monthly_delta_usd": estimated_monthly_delta_usd
    })))
}

#[derive(Debug, serde::Deserialize)]
pub struct SeatsRequest {
    pub seats: i32,
}

pub async fn update_seats(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<SeatsRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    if !(1..=200).contains(&payload.seats) {
        return Err(AppError::bad_request("plazas fuera de rango (1-200)"));
    }
    let subscription: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT id, stripe_subscription_id FROM subscriptions
         WHERE company_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((subscription_id, stripe_subscription_id)) = subscription else {
        return Err(AppError::not_found("suscripción no encontrada"));
    };
    if let Some(stripe_subscription_id) = stripe_subscription_id {
        let stripe_config = state
            .config
            .stripe
            .as_ref()
            .ok_or_else(|| AppError::service_unavailable("Stripe no está configurado"))?;
        let client = StripeClient::new(&state.http, stripe_config);
        client
            .update_subscription_quantity(&stripe_subscription_id, payload.seats)
            .await?;
    }
    let updated = sqlx::query_as::<_, crate::models::SubscriptionRow>(
        "UPDATE subscriptions SET seats = $1 WHERE id = $2
         RETURNING id, company_id, plan, status, seats, billing_cycle, is_trial, period_end, cancel_at_period_end",
    )
    .bind(payload.seats)
    .bind(&subscription_id)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "billing.seats_updated",
        "subscription",
        &updated.id,
        serde_json::json!({"seats": payload.seats, "proration_behavior": "create_prorations"}),
    )
    .await;
    Ok(Json(serde_json::json!({
        "subscription": updated.into_subscription(),
        "proration_behavior": "create_prorations"
    })))
}

pub async fn invoice_pdf(
    Path(invoice_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<impl axum::response::IntoResponse> {
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        String,
        i64,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT i.id, c.name, i.amount_usd, i.currency, i.status, i.issued_at, i.due_date
             FROM invoices i JOIN companies c ON c.id = i.company_id
             WHERE i.id = $1 AND i.company_id = $2",
    )
    .bind(&invoice_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let (id, company_name, amount, currency, status, issued_at, due_at) =
        row.ok_or_else(|| AppError::not_found("factura no encontrada"))?;
    let plan: Option<String> = sqlx::query_scalar(
        "SELECT plan FROM subscriptions WHERE company_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let lines = vec![
        "Sentinel Ledger - Factura".to_string(),
        format!("Factura: {id}"),
        format!("Empresa: {company_name}"),
        format!("Plan: {}", plan.unwrap_or_else(|| "sin plan".to_string())),
        format!("Importe: {amount} {currency}"),
        format!("Estado: {status}"),
        format!("Emitida: {}", issued_at.to_rfc3339()),
        format!("Vence: {}", due_at.to_rfc3339()),
        String::new(),
        "Documento informativo generado por Sentinel Ledger.".to_string(),
        "No sustituye la factura fiscal emitida por el proveedor de pagos.".to_string(),
    ];
    let pdf = crate::services::report::simple_pdf(&lines);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"sentinel-ledger-{id}.pdf\""
    )) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok((StatusCode::OK, headers, pdf))
}
