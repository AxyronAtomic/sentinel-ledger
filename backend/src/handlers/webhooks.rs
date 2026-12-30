use crate::{
    error::{AppError, AppResult},
    models::{canonical_billing_cycle, canonical_plan, seats_for_plan},
    services::stripe::verify_webhook_signature,
    AppState,
};
use axum::{body::Bytes, extract::State, http::HeaderMap, Json};
use chrono::{Duration, TimeZone, Utc};
use serde_json::Value;
use uuid::Uuid;

pub async fn stripe_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<Value>> {
    let stripe_config = state
        .config
        .stripe
        .as_ref()
        .ok_or_else(|| AppError::service_unavailable("Stripe no está configurado"))?;
    let signature = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AppError::bad_request("falta Stripe-Signature"))?;
    let event = verify_webhook_signature(&stripe_config.webhook_secret, &body, signature)?;
    let event_id = event
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let event_type = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    if event_id.is_empty() {
        return Err(AppError::bad_request("evento Stripe sin id"));
    }

    let inserted = sqlx::query(
        "INSERT INTO stripe_events (event_id, event_type) VALUES ($1, $2)
         ON CONFLICT (event_id) DO NOTHING",
    )
    .bind(&event_id)
    .bind(&event_type)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if inserted == 0 {
        state
            .metrics
            .stripe_webhooks
            .with_label_values(&[&event_type, "duplicate"])
            .inc();
        return Ok(Json(
            serde_json::json!({ "received": true, "duplicate": true }),
        ));
    }

    let result = process_event(
        &state,
        &event_type,
        event.get("data").and_then(|d| d.get("object")),
    )
    .await;
    if let Err(err) = result {
        if let Err(db_err) = sqlx::query("DELETE FROM stripe_events WHERE event_id = $1")
            .bind(&event_id)
            .execute(&state.pool)
            .await
        {
            tracing::error!(error = %db_err, event_id, "no se pudo liberar evento de Stripe para reintento");
        }
        state
            .metrics
            .stripe_webhooks
            .with_label_values(&[&event_type, "error"])
            .inc();
        return Err(err);
    }
    state
        .metrics
        .stripe_webhooks
        .with_label_values(&[&event_type, "ok"])
        .inc();
    Ok(Json(serde_json::json!({ "received": true })))
}

async fn process_event(
    state: &AppState,
    event_type: &str,
    object: Option<&Value>,
) -> AppResult<()> {
    let Some(object) = object else {
        return Ok(());
    };
    match event_type {
        "checkout.session.completed" => handle_checkout_completed(state, object).await,
        "customer.subscription.created"
        | "customer.subscription.updated"
        | "customer.subscription.deleted" => {
            handle_subscription_event(state, event_type, object).await
        }
        "invoice.paid" | "invoice.payment_succeeded" => {
            handle_invoice_event(state, object, true).await
        }
        "invoice.payment_failed" => handle_invoice_event(state, object, false).await,
        "payment_intent.succeeded" | "payment_intent.payment_failed" => {
            handle_payment_intent_event(state, event_type, object).await
        }
        _ => Ok(()),
    }
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(|value| value.to_string())
        .filter(|value| !value.is_empty())
}

fn i64_field(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(|field| {
        field
            .as_i64()
            .or_else(|| field.as_f64().map(|number| number as i64))
    })
}

async fn find_company(
    state: &AppState,
    object: &Value,
    customer: Option<&str>,
) -> AppResult<Option<String>> {
    if let Some(company_id) = object
        .get("metadata")
        .and_then(|metadata| metadata.get("company_id"))
        .and_then(Value::as_str)
        .or_else(|| object.get("client_reference_id").and_then(Value::as_str))
    {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
                .bind(company_id)
                .fetch_one(&state.pool)
                .await?;
        if exists {
            return Ok(Some(company_id.to_string()));
        }
    }
    if let Some(customer_id) = customer {
        let company_id: Option<String> =
            sqlx::query_scalar("SELECT id FROM companies WHERE stripe_customer_id = $1")
                .bind(customer_id)
                .fetch_optional(&state.pool)
                .await?;
        return Ok(company_id);
    }
    Ok(None)
}

async fn handle_checkout_completed(state: &AppState, object: &Value) -> AppResult<()> {
    let customer = string_field(object, "customer");
    let Some(company_id) = find_company(state, object, customer.as_deref()).await? else {
        return Ok(());
    };
    if let Some(customer_id) = customer {
        sqlx::query("UPDATE companies SET stripe_customer_id = $1 WHERE id = $2")
            .bind(&customer_id)
            .bind(&company_id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(subscription_id) = string_field(object, "subscription") {
        let period_end = Utc::now() + Duration::days(30);
        let metadata = object.get("metadata");
        let plan = canonical_plan(
            metadata
                .and_then(|value| value.get("plan"))
                .and_then(Value::as_str)
                .or_else(|| {
                    state
                        .config
                        .stripe
                        .as_ref()
                        .and_then(|s| s.product_id.as_deref())
                }),
        );
        let billing_cycle = canonical_billing_cycle(
            metadata
                .and_then(|value| value.get("billing_cycle"))
                .and_then(Value::as_str),
        );
        let seats = metadata
            .and_then(|value| value.get("seats"))
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|seats| (1..=200).contains(seats))
            .unwrap_or_else(|| seats_for_plan(&plan));
        sqlx::query(
            "INSERT INTO subscriptions
                (id, company_id, plan, status, seats, billing_cycle, period_start, period_end,
                 cancel_at_period_end, stripe_subscription_id)
             VALUES ($1, $2, $3, 'activa', $4, $5, NOW(), $6, FALSE, $7)
             ON CONFLICT (stripe_subscription_id) DO UPDATE
             SET plan = EXCLUDED.plan, billing_cycle = EXCLUDED.billing_cycle,
                 seats = EXCLUDED.seats, status = 'activa', cancel_at_period_end = FALSE,
                 period_end = GREATEST(subscriptions.period_end, EXCLUDED.period_end)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&company_id)
        .bind(&plan)
        .bind(seats)
        .bind(billing_cycle)
        .bind(period_end)
        .bind(&subscription_id)
        .execute(&state.pool)
        .await?;
    }
    Ok(())
}

async fn handle_subscription_event(
    state: &AppState,
    event_type: &str,
    object: &Value,
) -> AppResult<()> {
    let customer = string_field(object, "customer");
    let Some(company_id) = find_company(state, object, customer.as_deref()).await? else {
        return Ok(());
    };
    let subscription_id = string_field(object, "id").unwrap_or_default();
    if subscription_id.is_empty() {
        return Ok(());
    }
    let status = if event_type == "customer.subscription.deleted" {
        "cancelada".to_string()
    } else {
        match string_field(object, "status").as_deref() {
            Some("active") | Some("trialing") => "activa".to_string(),
            Some("past_due") | Some("unpaid") | Some("paused") | Some("incomplete") => {
                "vencida".to_string()
            }
            Some("canceled") | Some("incomplete_expired") => "cancelada".to_string(),
            _ => "pendiente".to_string(),
        }
    };
    let period_start = i64_field(object, "current_period_start")
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .unwrap_or_else(Utc::now);
    let period_end = i64_field(object, "current_period_end")
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .unwrap_or_else(|| Utc::now() + Duration::days(30));
    let cancel_at_period_end = object
        .get("cancel_at_period_end")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let metadata = object.get("metadata");
    let plan = canonical_plan(
        metadata
            .and_then(|value| value.get("plan"))
            .and_then(Value::as_str)
            .or_else(|| {
                state
                    .config
                    .stripe
                    .as_ref()
                    .and_then(|s| s.product_id.as_deref())
            }),
    );
    let billing_cycle = canonical_billing_cycle(
        metadata
            .and_then(|value| value.get("billing_cycle"))
            .and_then(Value::as_str),
    );
    let metadata_seats = metadata
        .and_then(|value| value.get("seats"))
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|seats| (1..=200).contains(seats));
    let seats = metadata_seats.unwrap_or_else(|| {
        object
            .get("items")
            .and_then(|items| items.get("data"))
            .and_then(Value::as_array)
            .and_then(|items| items.first())
            .and_then(|item| i64_field(item, "quantity"))
            .filter(|quantity| *quantity > 1)
            .map(|quantity| quantity.clamp(1, 200) as i32)
            .unwrap_or_else(|| seats_for_plan(&plan))
    });

    sqlx::query(
        "INSERT INTO subscriptions
            (id, company_id, plan, status, seats, billing_cycle, period_start, period_end,
             cancel_at_period_end, stripe_subscription_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (stripe_subscription_id) DO UPDATE
         SET company_id = EXCLUDED.company_id,
             plan = EXCLUDED.plan,
             status = EXCLUDED.status,
             seats = EXCLUDED.seats,
             billing_cycle = EXCLUDED.billing_cycle,
             period_start = EXCLUDED.period_start,
             period_end = EXCLUDED.period_end,
             cancel_at_period_end = EXCLUDED.cancel_at_period_end",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&company_id)
    .bind(&plan)
    .bind(&status)
    .bind(seats)
    .bind(billing_cycle)
    .bind(period_start)
    .bind(period_end)
    .bind(cancel_at_period_end)
    .bind(&subscription_id)
    .execute(&state.pool)
    .await?;
    Ok(())
}

async fn handle_invoice_event(state: &AppState, object: &Value, paid: bool) -> AppResult<()> {
    let customer = string_field(object, "customer");
    let Some(company_id) = find_company(state, object, customer.as_deref()).await? else {
        return Ok(());
    };
    let stripe_invoice_id = string_field(object, "id");
    let cents = if paid {
        i64_field(object, "amount_paid")
            .or_else(|| i64_field(object, "amount_due"))
            .unwrap_or(0)
    } else {
        i64_field(object, "amount_due")
            .or_else(|| i64_field(object, "amount_paid"))
            .unwrap_or(0)
    };
    let amount_usd = cents.max(0) / 100;
    let currency = string_field(object, "currency").unwrap_or_else(|| "usd".to_string());
    let status = if paid { "pagada" } else { "fallida" };
    let invoice_id = if let Some(stripe_invoice_id) = stripe_invoice_id {
        let id = format!("INV-{}", &Uuid::new_v4().simple().to_string()[..12]);
        sqlx::query_scalar::<_, String>(
            "INSERT INTO invoices
                (id, company_id, amount_usd, currency, status, issued_at, due_date, stripe_invoice_id)
             VALUES ($1, $2, $3, $4, $5, NOW(), NOW() + INTERVAL '30 days', $6)
             ON CONFLICT (stripe_invoice_id) DO UPDATE
             SET status = EXCLUDED.status, amount_usd = EXCLUDED.amount_usd,
                 currency = EXCLUDED.currency
             RETURNING id",
        )
        .bind(&id)
        .bind(&company_id)
        .bind(amount_usd)
        .bind(&currency)
        .bind(status)
        .bind(&stripe_invoice_id)
        .fetch_one(&state.pool)
        .await?
    } else {
        format!("INV-{}", &Uuid::new_v4().simple().to_string()[..12])
    };

    if paid {
        sqlx::query(
            "UPDATE subscriptions
             SET status = 'activa', cancel_at_period_end = FALSE,
                 period_end = GREATEST(period_end, NOW() + INTERVAL '30 days')
             WHERE company_id = $1",
        )
        .bind(&company_id)
        .execute(&state.pool)
        .await?;
    }

    if let Some(intent_id) = string_field(object, "payment_intent") {
        let currency = string_field(object, "currency").unwrap_or_else(|| "usd".to_string());
        let intent_status = if paid { "succeeded" } else { "failed" };
        sqlx::query(
            "INSERT INTO payment_intents
                (id, invoice_id, stripe_intent_id, amount_usd, currency, status)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (stripe_intent_id) DO UPDATE
             SET status = EXCLUDED.status, amount_usd = EXCLUDED.amount_usd,
                 invoice_id = EXCLUDED.invoice_id",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&invoice_id)
        .bind(&intent_id)
        .bind(amount_usd)
        .bind(currency)
        .bind(intent_status)
        .execute(&state.pool)
        .await?;
    }
    Ok(())
}

async fn handle_payment_intent_event(
    state: &AppState,
    event_type: &str,
    object: &Value,
) -> AppResult<()> {
    let intent_id = match string_field(object, "id") {
        Some(id) => id,
        None => return Ok(()),
    };
    let amount_usd = i64_field(object, "amount").unwrap_or(0).max(0) / 100;
    let currency = string_field(object, "currency").unwrap_or_else(|| "usd".to_string());
    let status = if event_type == "payment_intent.succeeded" {
        "succeeded"
    } else {
        "failed"
    };
    let invoice_id = object
        .get("metadata")
        .and_then(|metadata| metadata.get("invoice_id"))
        .and_then(Value::as_str)
        .map(|value| value.to_string());
    let invoice_id = if let Some(ref invoice_id) = invoice_id {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM invoices WHERE id = $1)")
                .bind(invoice_id)
                .fetch_one(&state.pool)
                .await?;
        exists.then(|| invoice_id.clone())
    } else {
        None
    };
    sqlx::query(
        "INSERT INTO payment_intents
            (id, invoice_id, stripe_intent_id, amount_usd, currency, status)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (stripe_intent_id) DO UPDATE
         SET status = EXCLUDED.status, amount_usd = EXCLUDED.amount_usd,
             invoice_id = COALESCE(EXCLUDED.invoice_id, payment_intents.invoice_id)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&invoice_id)
    .bind(&intent_id)
    .bind(amount_usd)
    .bind(currency)
    .bind(status)
    .execute(&state.pool)
    .await?;
    if status == "succeeded" {
        if let Some(invoice_id) = invoice_id {
            sqlx::query("UPDATE invoices SET status = 'pagada' WHERE id = $1")
                .bind(&invoice_id)
                .execute(&state.pool)
                .await?;
            let company_id: Option<String> =
                sqlx::query_scalar("SELECT company_id FROM invoices WHERE id = $1")
                    .bind(&invoice_id)
                    .fetch_optional(&state.pool)
                    .await?;
            if let Some(company_id) = company_id {
                sqlx::query(
                    "UPDATE subscriptions
                     SET status = 'activa', cancel_at_period_end = FALSE,
                         period_end = GREATEST(period_end, NOW() + INTERVAL '30 days')
                     WHERE company_id = $1",
                )
                .bind(company_id)
                .execute(&state.pool)
                .await?;
            }
        }
    }
    Ok(())
}
