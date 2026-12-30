use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    security::secrets::encrypt_secret,
    AppState,
};
use axum::{extract::State, http::StatusCode, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};

pub const PLATFORM_AI_ADDON_USD: f64 = 49.0;

async fn company_plan(state: &AppState, company_id: &str) -> Option<(String, bool)> {
    match crate::handlers::latest_subscription_row(&state.pool, company_id).await {
        Ok(row) => row.map(|row| (row.plan.clone(), row.access_enabled())),
        Err(err) => {
            tracing::error!(error = %err.message, company_id, "no se pudo consultar el plan para IA");
            None
        }
    }
}

async fn plan_allows_advanced_ai(state: &AppState, company_id: &str) -> bool {
    company_plan(state, company_id)
        .await
        .is_some_and(|(plan, active)| {
            active
                && matches!(
                    plan.as_str(),
                    "SENTINEL-LEDGER-EMPRESA" | "SENTINEL-LEDGER-CORPORATIVO"
                )
        })
}

fn validate_base_url(url: &str, production: bool) -> AppResult<String> {
    let trimmed = url.trim().trim_end_matches('/').to_string();
    crate::security::outbound_url::validate(&trimmed, production)?;
    Ok(trimmed)
}

pub async fn pricing() -> Json<Value> {
    Json(json!({
        "currency": "usd",
        "modes": [
            {
                "mode": "local",
                "monthly_price_usd": 0,
                "plans": ["EQUIPO", "EMPRESA", "CORPORATIVO"],
                "description": "Analista determinista local incluido en todos los planes."
            },
            {
                "mode": "byo",
                "monthly_price_usd": 0,
                "plans": ["EMPRESA", "CORPORATIVO"],
                "description": "El cliente conecta su propio proveedor/modelo compatible OpenAI y paga directamente al proveedor; Sentinel no cobra tokens."
            },
            {
                "mode": "platform",
                "monthly_price_usd": PLATFORM_AI_ADDON_USD,
                "plans": ["EMPRESA", "CORPORATIVO"],
                "requires_addon": true,
                "description": "Modelo gestionado por la plataforma con presupuesto mensual de tokens; requiere addon de IA."
            }
        ],
        "platform_addon_price_usd": PLATFORM_AI_ADDON_USD
    }))
}

pub async fn get_settings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    )> = sqlx::query_as(
        "SELECT mode, base_url, model, embedding_model, api_key_encrypted, monthly_token_budget
             FROM company_ai_settings WHERE company_id = $1",
    )
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let addon: bool = sqlx::query_scalar("SELECT ai_platform_addon FROM companies WHERE id = $1")
        .bind(&tenant.company_id)
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or(false);
    let (mode, base_url, model, embedding_model, has_key, budget) = match row {
        Some((mode, base_url, model, embedding_model, key, budget)) => (
            mode,
            base_url,
            model,
            embedding_model,
            key.is_some(),
            budget,
        ),
        None => ("local".to_string(), None, None, None, false, 100_000),
    };
    let (plan, active) = company_plan(&state, &tenant.company_id)
        .await
        .unwrap_or_else(|| ("SIN PLAN".to_string(), false));
    Ok(Json(json!({
        "mode": mode,
        "base_url": base_url,
        "model": model,
        "embedding_model": embedding_model,
        "has_api_key": has_key,
        "monthly_token_budget": budget,
        "ai_platform_addon": addon,
        "plan": plan,
        "plan_active": active,
        "platform_addon_price_usd": PLATFORM_AI_ADDON_USD
    })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateAiSettings {
    pub mode: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub embedding_model: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub monthly_token_budget: Option<i64>,
    #[serde(default)]
    pub clear_api_key: bool,
}

pub async fn update_settings(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UpdateAiSettings>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let mode = payload.mode.trim().to_lowercase();
    if !matches!(mode.as_str(), "local" | "byo" | "platform") {
        return Err(AppError::bad_request(
            "mode inválido; usa local, byo o platform",
        ));
    }
    let existing_key: Option<String> = sqlx::query_scalar(
        "SELECT api_key_encrypted FROM company_ai_settings WHERE company_id = $1",
    )
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?
    .flatten();

    let (base_url, model, embedding_model, encrypted_key, budget) = match mode.as_str() {
        "local" => (
            None,
            None,
            None,
            None,
            payload.monthly_token_budget.unwrap_or(100_000),
        ),
        "byo" => {
            if !plan_allows_advanced_ai(&state, &tenant.company_id).await {
                return Err(AppError::new(
                    StatusCode::PAYMENT_REQUIRED,
                    "IA BYO requiere plan Empresa o Corporativo activo",
                ));
            }
            let base_url = validate_base_url(
                payload
                    .base_url
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| AppError::bad_request("base_url es obligatoria para BYO"))?,
                state.config.production,
            )?;
            let model = payload
                .model
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| AppError::bad_request("model es obligatorio para BYO"))?
                .to_string();
            let embedding_model = payload
                .embedding_model
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            let key = payload
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            if payload.clear_api_key {
                return Err(AppError::bad_request(
                    "BYO requiere api_key; no se puede borrar la clave en modo BYO",
                ));
            }
            let api_key = match key {
                Some(key) => key,
                None => existing_key
                    .and_then(|value| match crate::security::secrets::decrypt_secret(&value) {
                        Ok(key) => Some(key),
                        Err(err) => {
                            tracing::error!(error = %err, company_id = %tenant.company_id, "no se pudo descifrar la API key BYO existente");
                            None
                        }
                    })
                    .ok_or_else(|| AppError::bad_request("api_key es obligatoria para BYO"))?,
            };
            let encrypted = encrypt_secret(&api_key).map_err(AppError::internal)?;
            let budget = payload.monthly_token_budget.unwrap_or(100_000);
            if budget <= 0 {
                return Err(AppError::bad_request(
                    "monthly_token_budget debe ser positivo",
                ));
            }
            (
                Some(base_url),
                Some(model),
                embedding_model,
                Some(encrypted),
                budget,
            )
        }
        "platform" => {
            if !plan_allows_advanced_ai(&state, &tenant.company_id).await {
                return Err(AppError::new(
                    StatusCode::PAYMENT_REQUIRED,
                    "IA gestionada requiere plan Empresa o Corporativo activo",
                ));
            }
            let addon: bool =
                sqlx::query_scalar("SELECT ai_platform_addon FROM companies WHERE id = $1")
                    .bind(&tenant.company_id)
                    .fetch_optional(&state.pool)
                    .await?
                    .unwrap_or(false);
            if !addon {
                return Err(AppError::new(
                    StatusCode::PAYMENT_REQUIRED,
                    "activa el addon de IA gestionada antes de usar el modelo de la plataforma",
                ));
            }
            if state.config.llm.is_none() {
                return Err(AppError::service_unavailable(
                    "el proveedor de IA gestionada no está configurado en la plataforma",
                ));
            }
            (
                None,
                None,
                None,
                None,
                payload.monthly_token_budget.unwrap_or(100_000),
            )
        }
        _ => unreachable!(),
    };
    sqlx::query(
        "INSERT INTO company_ai_settings
            (company_id, mode, base_url, model, embedding_model, api_key_encrypted, monthly_token_budget, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
         ON CONFLICT (company_id) DO UPDATE
         SET mode = EXCLUDED.mode, base_url = EXCLUDED.base_url, model = EXCLUDED.model,
             embedding_model = EXCLUDED.embedding_model,
             api_key_encrypted = EXCLUDED.api_key_encrypted,
             monthly_token_budget = EXCLUDED.monthly_token_budget,
             updated_at = NOW()",
    )
    .bind(&tenant.company_id)
    .bind(&mode)
    .bind(&base_url)
    .bind(&model)
    .bind(&embedding_model)
    .bind(&encrypted_key)
    .bind(budget)
    .execute(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "ai.settings_updated",
        "company",
        &tenant.company_id,
        json!({"mode": mode, "model": model, "has_key": encrypted_key.is_some()}),
    )
    .await;
    Ok(Json(json!({
        "mode": mode,
        "base_url": base_url,
        "model": model,
        "embedding_model": embedding_model,
        "has_api_key": encrypted_key.is_some(),
        "monthly_token_budget": budget
    })))
}

#[derive(Debug, Deserialize)]
pub struct AiAddonRequest {
    pub enabled: bool,
}

pub async fn toggle_ai_addon(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<AiAddonRequest>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    if payload.enabled && !plan_allows_advanced_ai(&state, &tenant.company_id).await {
        return Err(AppError::new(
            StatusCode::PAYMENT_REQUIRED,
            "el addon de IA requiere plan Empresa o Corporativo activo",
        ));
    }
    let previous: bool =
        sqlx::query_scalar("SELECT ai_platform_addon FROM companies WHERE id = $1")
            .bind(&tenant.company_id)
            .fetch_optional(&state.pool)
            .await?
            .unwrap_or(false);
    sqlx::query("UPDATE companies SET ai_platform_addon = $1 WHERE id = $2")
        .bind(payload.enabled)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?;
    let mut invoice_id: Option<String> = None;
    if payload.enabled && !previous {
        let id = format!("INV-AI-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        sqlx::query(
            "INSERT INTO invoices
                (id, company_id, amount_usd, currency, status, issued_at, due_date)
             VALUES ($1, $2, $3, $4, 'pendiente', NOW(), NOW() + INTERVAL '30 days')",
        )
        .bind(&id)
        .bind(&tenant.company_id)
        .bind(PLATFORM_AI_ADDON_USD as i64)
        .bind(&state.config.billing_currency)
        .execute(&state.pool)
        .await?;
        invoice_id = Some(id);
    }
    if !payload.enabled {
        sqlx::query(
            "UPDATE company_ai_settings SET mode = 'local', updated_at = NOW()
             WHERE company_id = $1 AND mode = 'platform'",
        )
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?;
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "billing.ai_addon_toggled",
        "company",
        &tenant.company_id,
        json!({"enabled": payload.enabled, "invoice_id": invoice_id}),
    )
    .await;
    Ok(Json(json!({
        "enabled": payload.enabled,
        "invoice_id": invoice_id,
        "monthly_price_usd": PLATFORM_AI_ADDON_USD,
        "currency": state.config.billing_currency
    })))
}
