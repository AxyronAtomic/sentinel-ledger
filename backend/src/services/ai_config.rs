use crate::AppState;

#[derive(Debug, Clone)]
pub struct EffectiveAi {
    pub mode: String,
    pub billing_mode: String,
    pub api_key: Option<String>,
    pub base_url: String,
    pub model: String,
    pub embedding_model: Option<String>,
    pub monthly_token_budget: i64,
    pub input_usd_per_1m: f64,
    pub output_usd_per_1m: f64,
}

impl EffectiveAi {
    pub fn http_client<'a>(&self, state: &'a AppState) -> Option<&'a reqwest::Client> {
        if self.mode != "byo" {
            return Some(&state.http);
        }
        match crate::security::outbound_url::validate(&self.base_url, state.config.production) {
            Ok(_url) => Some(&state.external_http),
            Err(err) => {
                tracing::warn!(error = %err.message, base_url = %self.base_url, "URL base BYO de IA inválida; no se usa cliente HTTP");
                None
            }
        }
    }

    fn disabled() -> Self {
        Self {
            mode: "local".to_string(),
            billing_mode: "local".to_string(),
            api_key: None,
            base_url: String::new(),
            model: "determinista".to_string(),
            embedding_model: None,
            monthly_token_budget: 0,
            input_usd_per_1m: 0.0,
            output_usd_per_1m: 0.0,
        }
    }
}

async fn plan_allows_advanced_ai(state: &AppState, company_id: &str) -> bool {
    match crate::handlers::latest_subscription_row(&state.pool, company_id).await {
        Ok(row) => row.is_some_and(|row| {
            row.access_enabled()
                && matches!(
                    row.plan.as_str(),
                    "SENTINEL-LEDGER-EMPRESA" | "SENTINEL-LEDGER-CORPORATIVO"
                )
        }),
        Err(err) => {
            tracing::error!(error = %err.message, company_id, "no se pudo consultar el plan para IA avanzada");
            false
        }
    }
}

pub async fn effective_ai(state: &AppState, company_id: &str) -> EffectiveAi {
    #[allow(clippy::type_complexity)]
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            i64,
        ),
    >(
        "SELECT mode, base_url, model, embedding_model, api_key_encrypted, monthly_token_budget
             FROM company_ai_settings WHERE company_id = $1",
    )
    .bind(company_id)
    .fetch_optional(&state.pool)
    .await;
    let row = match row {
        Ok(row) => row,
        Err(err) => {
            tracing::error!(error = %err, company_id, "no se pudo cargar la configuración de IA");
            None
        }
    };
    if let Some((mode, base_url, model, embedding_model, key_encrypted, budget)) = row {
        match mode.as_str() {
            "byo" => {
                let api_key = key_encrypted.as_deref().and_then(|value| {
                    match crate::security::secrets::decrypt_secret(value) {
                        Ok(key) => Some(key),
                        Err(err) => {
                            tracing::error!(error = %err, company_id, "no se pudo descifrar la API key BYO");
                            None
                        }
                    }
                });
                let Some(api_key) = api_key else {
                    return EffectiveAi::disabled();
                };
                let Some(base_url) = base_url.filter(|value| !value.trim().is_empty()) else {
                    return EffectiveAi::disabled();
                };
                let Some(model) = model.filter(|value| !value.trim().is_empty()) else {
                    return EffectiveAi::disabled();
                };
                if !plan_allows_advanced_ai(state, company_id).await {
                    return EffectiveAi::disabled();
                }
                return EffectiveAi {
                    mode: "byo".to_string(),
                    billing_mode: "byo".to_string(),
                    api_key: Some(api_key),
                    base_url,
                    model,
                    embedding_model,
                    monthly_token_budget: budget.max(1),
                    input_usd_per_1m: 0.0,
                    output_usd_per_1m: 0.0,
                };
            }
            "platform" => {
                let addon: Option<bool> = match sqlx::query_scalar(
                    "SELECT ai_platform_addon FROM companies WHERE id = $1",
                )
                .bind(company_id)
                .fetch_optional(&state.pool)
                .await
                {
                    Ok(addon) => addon,
                    Err(err) => {
                        tracing::error!(error = %err, company_id, "no se pudo consultar addon de IA");
                        None
                    }
                };
                if addon != Some(true) || !plan_allows_advanced_ai(state, company_id).await {
                    return EffectiveAi::disabled();
                }
                let Some(global) = state.config.llm.as_ref() else {
                    return EffectiveAi::disabled();
                };
                return EffectiveAi {
                    mode: "platform".to_string(),
                    billing_mode: "platform".to_string(),
                    api_key: Some(global.api_key.clone()),
                    base_url: global.base_url.clone(),
                    model: global.model.clone(),
                    embedding_model: global.embedding_model.clone(),
                    monthly_token_budget: global.monthly_token_budget.max(1),
                    input_usd_per_1m: global.input_usd_per_1m,
                    output_usd_per_1m: global.output_usd_per_1m,
                };
            }
            _ => return EffectiveAi::disabled(),
        }
    }
    // Compatibilidad: si la empresa no configuró nada y existe LLM global, se usa como plataforma.
    if let Some(global) = state.config.llm.as_ref() {
        return EffectiveAi {
            mode: "platform".to_string(),
            billing_mode: "platform".to_string(),
            api_key: Some(global.api_key.clone()),
            base_url: global.base_url.clone(),
            model: global.model.clone(),
            embedding_model: global.embedding_model.clone(),
            monthly_token_budget: global.monthly_token_budget.max(1),
            input_usd_per_1m: global.input_usd_per_1m,
            output_usd_per_1m: global.output_usd_per_1m,
        };
    }
    EffectiveAi::disabled()
}
