use crate::{
    config::StripeConfig,
    error::{AppError, AppResult},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

fn unix_seconds() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(err) => {
            tracing::warn!(error = %err, "reloj del sistema anterior a UNIX_EPOCH");
            0
        }
    }
}

async fn read_stripe_json(response: reqwest::Response) -> serde_json::Value {
    match response.json().await {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(error = %err, "respuesta de Stripe sin JSON válido");
            serde_json::Value::Null
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckoutSessionResponse {
    pub id: String,
    pub url: Option<String>,
}

pub struct StripeClient<'a> {
    http: &'a reqwest::Client,
    config: &'a StripeConfig,
}

impl<'a> StripeClient<'a> {
    pub fn new(http: &'a reqwest::Client, config: &'a StripeConfig) -> Self {
        Self { http, config }
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}/v1/{}", self.config.api_base.trim_end_matches('/'), path)
    }

    pub async fn create_customer(
        &self,
        company_id: &str,
        email: &str,
        name: &str,
    ) -> AppResult<String> {
        let form = [
            ("email", email.to_string()),
            ("name", name.to_string()),
            ("metadata[company_id]", company_id.to_string()),
        ];
        let response = self
            .http
            .post(self.endpoint("customers"))
            .bearer_auth(&self.config.secret_key)
            .header("Idempotency-Key", format!("customer-{company_id}"))
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe customer request failed");
                AppError::service_unavailable("no se pudo contactar con Stripe")
            })?;
        let status = response.status();
        let body: serde_json::Value = read_stripe_json(response).await;
        if !status.is_success() {
            tracing::error!(%status, body = %body, "stripe customer error");
            return Err(AppError::service_unavailable(
                "Stripe rechazó la creación del cliente",
            ));
        }
        body.get("id")
            .and_then(|value| value.as_str())
            .map(|value| value.to_string())
            .ok_or_else(|| AppError::internal("respuesta de Stripe sin id de cliente"))
    }

    pub async fn create_checkout_session(
        &self,
        customer_id: &str,
        company_id: &str,
        base_url: &str,
        plan: Option<&crate::models::CheckoutPlan>,
        currency: &str,
        automatic_tax: bool,
    ) -> AppResult<CheckoutSessionResponse> {
        let success_url = format!("{}/portal?checkout=success", base_url.trim_end_matches('/'));
        let cancel_url = format!("{}/portal?checkout=cancel", base_url.trim_end_matches('/'));
        let mut form: Vec<(String, String)> = vec![
            ("mode".to_string(), "subscription".to_string()),
            ("customer".to_string(), customer_id.to_string()),
            ("client_reference_id".to_string(), company_id.to_string()),
            ("line_items[0][quantity]".to_string(), "1".to_string()),
            ("success_url".to_string(), success_url),
            ("cancel_url".to_string(), cancel_url),
            ("metadata[company_id]".to_string(), company_id.to_string()),
            (
                "subscription_data[metadata][company_id]".to_string(),
                company_id.to_string(),
            ),
            ("allow_promotion_codes".to_string(), "true".to_string()),
        ];
        if automatic_tax {
            form.push(("automatic_tax[enabled]".to_string(), "true".to_string()));
            form.push(("customer_update[address]".to_string(), "auto".to_string()));
        }
        let currency = currency.trim().to_lowercase();
        let (plan_sku, billing_cycle, seats) = if let Some(plan) = plan {
            form.push((
                "line_items[0][price_data][currency]".to_string(),
                currency.clone(),
            ));
            form.push((
                "line_items[0][price_data][unit_amount]".to_string(),
                crate::models::convert_cents(plan.amount_cents, &currency).to_string(),
            ));
            form.push((
                "line_items[0][price_data][product_data][name]".to_string(),
                format!(
                    "{} ({})",
                    plan.name,
                    if plan.billing_cycle == "annual" {
                        "anual"
                    } else {
                        "mensual"
                    }
                ),
            ));
            form.push((
                "line_items[0][price_data][recurring][interval]".to_string(),
                plan.interval.to_string(),
            ));
            (plan.sku.clone(), plan.billing_cycle.clone(), plan.seats)
        } else {
            let price_id =
                self.config.price_id.as_deref().ok_or_else(|| {
                    AppError::service_unavailable("STRIPE_PRICE_ID no configurado")
                })?;
            form.push(("line_items[0][price]".to_string(), price_id.to_string()));
            (
                self.config
                    .product_id
                    .clone()
                    .unwrap_or_else(|| "SENTINEL-LEDGER-EQUIPO".to_string()),
                "monthly".to_string(),
                10,
            )
        };
        form.push(("metadata[plan]".to_string(), plan_sku.clone()));
        form.push(("metadata[billing_cycle]".to_string(), billing_cycle.clone()));
        form.push(("metadata[seats]".to_string(), seats.to_string()));
        form.push(("subscription_data[metadata][plan]".to_string(), plan_sku));
        form.push((
            "subscription_data[metadata][billing_cycle]".to_string(),
            billing_cycle,
        ));
        form.push((
            "subscription_data[metadata][seats]".to_string(),
            seats.to_string(),
        ));
        form.push(("metadata[currency]".to_string(), currency.clone()));
        form.push((
            "subscription_data[metadata][currency]".to_string(),
            currency,
        ));
        let response = self
            .http
            .post(self.endpoint("checkout/sessions"))
            .bearer_auth(&self.config.secret_key)
            .header(
                "Idempotency-Key",
                format!("checkout-{company_id}-{}", unix_seconds()),
            )
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe checkout request failed");
                AppError::service_unavailable("no se pudo contactar con Stripe")
            })?;
        let status = response.status();
        let body: serde_json::Value = read_stripe_json(response).await;
        if !status.is_success() {
            tracing::error!(%status, body = %body, "stripe checkout error");
            return Err(AppError::service_unavailable(
                "Stripe rechazó la sesión de checkout",
            ));
        }
        let id = body
            .get("id")
            .and_then(|value| value.as_str())
            .ok_or_else(|| AppError::internal("respuesta de Stripe sin id de sesión"))?
            .to_string();
        let url = body
            .get("url")
            .and_then(|value| value.as_str())
            .map(|value| value.to_string());
        Ok(CheckoutSessionResponse { id, url })
    }

    pub async fn create_billing_portal_session(
        &self,
        customer_id: &str,
        return_url: &str,
    ) -> AppResult<String> {
        let form = [
            ("customer", customer_id.to_string()),
            ("return_url", return_url.to_string()),
        ];
        let response = self
            .http
            .post(self.endpoint("billing_portal/sessions"))
            .bearer_auth(&self.config.secret_key)
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe portal request failed");
                AppError::service_unavailable("no se pudo contactar con Stripe")
            })?;
        let status = response.status();
        let body: serde_json::Value = read_stripe_json(response).await;
        if !status.is_success() {
            tracing::error!(%status, body = %body, "stripe portal error");
            return Err(AppError::service_unavailable(
                "Stripe rechazó la sesión del portal de cliente",
            ));
        }
        body.get("url")
            .and_then(|value| value.as_str())
            .map(|value| value.to_string())
            .ok_or_else(|| AppError::internal("respuesta de Stripe sin URL de portal"))
    }

    pub async fn change_subscription_plan(
        &self,
        subscription_id: &str,
        plan: &crate::models::CheckoutPlan,
        currency: &str,
    ) -> AppResult<()> {
        let get_response = self
            .http
            .get(self.endpoint(&format!("subscriptions/{subscription_id}")))
            .bearer_auth(&self.config.secret_key)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe subscription get failed");
                AppError::service_unavailable("no se pudo consultar la suscripción en Stripe")
            })?;
        let get_status = get_response.status();
        let get_body: serde_json::Value = read_stripe_json(get_response).await;
        if !get_status.is_success() {
            tracing::error!(%get_status, body = %get_body, "stripe subscription get error");
            return Err(AppError::service_unavailable(
                "Stripe rechazó la consulta de la suscripción",
            ));
        }
        let item_id = get_body
            .get("items")
            .and_then(|items| items.get("data"))
            .and_then(|data| data.as_array())
            .and_then(|items| items.first())
            .and_then(|item| item.get("id"))
            .and_then(|value| value.as_str())
            .ok_or_else(|| AppError::service_unavailable("suscripción de Stripe sin items"))?
            .to_string();

        let currency = currency.trim().to_lowercase();
        let price_form = [
            ("currency", currency.clone()),
            (
                "unit_amount",
                crate::models::convert_cents(plan.amount_cents, &currency).to_string(),
            ),
            (
                "product_data[name]",
                format!(
                    "{} ({})",
                    plan.name,
                    if plan.billing_cycle == "annual" {
                        "anual"
                    } else {
                        "mensual"
                    }
                ),
            ),
            ("recurring[interval]", plan.interval.to_string()),
        ];
        let price_response = self
            .http
            .post(self.endpoint("prices"))
            .bearer_auth(&self.config.secret_key)
            .form(&price_form)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe price create failed");
                AppError::service_unavailable("no se pudo crear el precio en Stripe")
            })?;
        let price_status = price_response.status();
        let price_body: serde_json::Value = read_stripe_json(price_response).await;
        if !price_status.is_success() {
            tracing::error!(%price_status, body = %price_body, "stripe price error");
            return Err(AppError::service_unavailable(
                "Stripe rechazó la creación del precio",
            ));
        }
        let price_id = price_body
            .get("id")
            .and_then(|value| value.as_str())
            .ok_or_else(|| AppError::internal("respuesta de Stripe sin id de precio"))?
            .to_string();

        let update_form = [
            ("items[0][id]", item_id),
            ("items[0][price]", price_id),
            ("proration_behavior", "create_prorations".to_string()),
            ("metadata[plan]", plan.sku.clone()),
            ("metadata[billing_cycle]", plan.billing_cycle.clone()),
            ("metadata[seats]", plan.seats.to_string()),
            ("metadata[currency]", currency),
        ];
        let update_response = self
            .http
            .post(self.endpoint(&format!("subscriptions/{subscription_id}")))
            .bearer_auth(&self.config.secret_key)
            .form(&update_form)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe subscription update failed");
                AppError::service_unavailable("no se pudo actualizar la suscripción en Stripe")
            })?;
        let update_status = update_response.status();
        let update_body: serde_json::Value = read_stripe_json(update_response).await;
        if !update_status.is_success() {
            tracing::error!(%update_status, body = %update_body, "stripe subscription update error");
            return Err(AppError::service_unavailable(
                "Stripe rechazó el cambio de plan",
            ));
        }
        Ok(())
    }

    pub async fn update_subscription_quantity(
        &self,
        subscription_id: &str,
        seats: i32,
    ) -> AppResult<()> {
        let get_response = self
            .http
            .get(self.endpoint(&format!("subscriptions/{subscription_id}")))
            .bearer_auth(&self.config.secret_key)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe subscription get failed");
                AppError::service_unavailable("no se pudo consultar la suscripción en Stripe")
            })?;
        if !get_response.status().is_success() {
            return Err(AppError::service_unavailable(
                "Stripe rechazó la consulta de la suscripción",
            ));
        }
        let get_body: serde_json::Value = read_stripe_json(get_response).await;
        let item_id = get_body
            .get("items")
            .and_then(|items| items.get("data"))
            .and_then(|data| data.as_array())
            .and_then(|items| items.first())
            .and_then(|item| item.get("id"))
            .and_then(|value| value.as_str())
            .ok_or_else(|| AppError::service_unavailable("suscripción de Stripe sin items"))?
            .to_string();
        let form = [
            ("items[0][id]", item_id),
            ("items[0][quantity]", seats.to_string()),
            ("proration_behavior", "create_prorations".to_string()),
        ];
        let response = self
            .http
            .post(self.endpoint(&format!("subscriptions/{subscription_id}")))
            .bearer_auth(&self.config.secret_key)
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "stripe subscription quantity update failed");
                AppError::service_unavailable("no se pudo actualizar las plazas en Stripe")
            })?;
        if !response.status().is_success() {
            return Err(AppError::service_unavailable(
                "Stripe rechazó el cambio de plazas",
            ));
        }
        Ok(())
    }
}

/// Verifica la firma `Stripe-Signature` y devuelve el evento JSON.
pub fn verify_webhook_signature(
    secret: &str,
    payload: &[u8],
    signature_header: &str,
) -> AppResult<serde_json::Value> {
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<String> = Vec::new();
    for part in signature_header.split(',') {
        let mut pieces = part.trim().splitn(2, '=');
        match (pieces.next(), pieces.next()) {
            (Some("t"), Some(value)) => timestamp = value.parse::<i64>().ok(),
            (Some("v1"), Some(value)) => signatures.push(value.to_string()),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or_else(|| AppError::bad_request("firma Stripe sin timestamp"))?;
    if signatures.is_empty() {
        return Err(AppError::bad_request("firma Stripe sin v1"));
    }
    let now = unix_seconds() as i64;
    if (now - timestamp).abs() > 300 {
        return Err(AppError::bad_request(
            "timestamp de webhook fuera de tolerancia",
        ));
    }

    let signed_payload = [timestamp.to_string().as_bytes(), b".", payload].concat();
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| AppError::internal("secreto de webhook inválido"))?;
    mac.update(&signed_payload);
    let valid = signatures.iter().any(|signature| {
        hex::decode(signature)
            .ok()
            .is_some_and(|bytes| mac.clone().verify_slice(&bytes).is_ok())
    });
    if !valid {
        return Err(AppError::bad_request("firma Stripe inválida"));
    }

    serde_json::from_slice(payload)
        .map_err(|_| AppError::bad_request("payload de webhook inválido"))
}

pub fn sign_webhook_payload(secret: &str, timestamp: i64, payload: &[u8]) -> String {
    let signed_payload = [timestamp.to_string().as_bytes(), b".", payload].concat();
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(&signed_payload);
    let signature = hex::encode(mac.finalize().into_bytes());
    format!("t={timestamp},v1={signature}")
}
