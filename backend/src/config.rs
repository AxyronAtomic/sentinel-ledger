use crate::security::network::IpNetwork;
use std::env;

const PLACEHOLDER_SECRETS: &[&str] = &["cambia", "change-me", "changeme", "dev-only"];

#[derive(Clone, Debug)]
pub struct StripeConfig {
    pub secret_key: String,
    pub webhook_secret: String,
    pub product_id: Option<String>,
    pub price_id: Option<String>,
    pub api_base: String,
}

#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
    pub auto_provision: bool,
    pub jit_company_id: Option<String>,
    pub default_role: String,
    pub group_role_map: std::collections::HashMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

#[derive(Clone, Debug)]
pub struct LlmConfig {
    pub api_key: String,
    pub base_url: String,
    pub model: String,
    pub monthly_token_budget: i64,
    pub input_usd_per_1m: f64,
    pub output_usd_per_1m: f64,
    pub embedding_model: Option<String>,
}

#[derive(Clone, Debug)]
pub struct EmailConfig {
    pub api_key: String,
    pub from: String,
    pub api_base: String,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub production: bool,
    pub environment: String,
    pub addr: String,
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_expires_secs: i64,
    pub jwt_refresh_expires_secs: i64,
    pub stripe: Option<StripeConfig>,
    pub base_url: String,
    pub legacy_tenant_headers: bool,
    pub seed_demo_data: bool,
    pub log_json: bool,
    pub redis_url: Option<String>,
    pub expose_reset_links: bool,
    pub email: Option<EmailConfig>,
    pub storage_dir: String,
    pub llm: Option<LlmConfig>,
    pub oidc: Option<OidcConfig>,
    pub s3: Option<S3Config>,
    pub billing_currency: String,
    pub automatic_tax: bool,
    pub netflow_listen: Option<String>,
    pub netflow_default_company: Option<String>,
    pub forensic_seal_key: Option<String>,
    pub forensic_worm_retention_days: i64,
    pub forensic_worm_mode: String,
    pub syslog_udp_listen: Option<String>,
    pub syslog_tcp_listen: Option<String>,
    pub syslog_default_company: Option<String>,
    pub sflow_listen: Option<String>,
    pub sflow_default_company: Option<String>,
    pub snmp_trap_listen: Option<String>,
    pub snmp_trap_default_company: Option<String>,
    pub trusted_proxies: Vec<IpNetwork>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let _ = dotenvy::dotenv();

        let environment = env::var("ENVIRONMENT").unwrap_or_else(|_| "production".to_string());
        let production = environment == "production";

        let jwt_secret = match env::var("JWT_SECRET") {
            Ok(value) if !value.trim().is_empty() => value,
            _ if production => {
                return Err("JWT_SECRET es obligatorio cuando ENVIRONMENT=production".to_string())
            }
            _ => {
                tracing::warn!("JWT_SECRET no configurado; usando valor de desarrollo");
                "dev-only-sentinel-ledger-secret-change-me-32bytes".to_string()
            }
        };
        if production && jwt_secret.len() < 32 {
            return Err("JWT_SECRET debe tener al menos 32 caracteres en producción".to_string());
        }
        if production && is_placeholder_secret(&jwt_secret) {
            return Err("JWT_SECRET usa un valor de ejemplo; genera uno aleatorio".to_string());
        }
        if production {
            for name in [
                "LEGACY_TENANT_HEADERS",
                "EXPOSE_RESET_LINKS",
                "SEED_DEMO_DATA",
            ] {
                if parse_bool(name, false) {
                    return Err(format!("{name} no puede activarse en producción"));
                }
            }
        }
        let trusted_proxies =
            IpNetwork::parse_list(&env::var("TRUSTED_PROXIES").unwrap_or_default())?;

        let jwt_expires_secs =
            parse_duration_secs(&env::var("JWT_EXPIRES_IN").unwrap_or_else(|_| "24h".to_string()))?;
        let jwt_refresh_expires_secs = parse_duration_secs(
            &env::var("JWT_REFRESH_EXPIRES_IN").unwrap_or_else(|_| "30d".to_string()),
        )?;

        let stripe_secret = env::var("STRIPE_SECRET_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let stripe_webhook = env::var("STRIPE_WEBHOOK_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let stripe = match (stripe_secret, stripe_webhook) {
            (Some(secret_key), Some(webhook_secret)) => Some(StripeConfig {
                secret_key,
                webhook_secret,
                product_id: env::var("STRIPE_PRODUCT_ID").ok().filter(|v| !v.is_empty()),
                price_id: env::var("STRIPE_PRICE_ID").ok().filter(|v| !v.is_empty()),
                api_base: env::var("STRIPE_API_BASE")
                    .unwrap_or_else(|_| "https://api.stripe.com".to_string()),
            }),
            (Some(_), None) => {
                tracing::warn!(
                    "STRIPE_SECRET_KEY definido sin STRIPE_WEBHOOK_SECRET; webhooks deshabilitados"
                );
                None
            }
            _ => None,
        };

        let base_url = env::var("BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:3000".to_string());
        let oidc = match (
            env::var("OIDC_ISSUER")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            env::var("OIDC_CLIENT_ID")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            env::var("OIDC_CLIENT_SECRET")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        ) {
            (Some(issuer), Some(client_id), Some(client_secret)) => Some(OidcConfig {
                issuer,
                client_id,
                client_secret,
                redirect_url: env::var("OIDC_REDIRECT_URL").unwrap_or_else(|_| {
                    format!("{}/api/auth/sso/callback", base_url.trim_end_matches('/'))
                }),
                auto_provision: parse_bool("OIDC_AUTO_PROVISION", false),
                jit_company_id: env::var("OIDC_JIT_COMPANY_ID")
                    .ok()
                    .filter(|v| !v.trim().is_empty()),
                default_role: env::var("OIDC_DEFAULT_ROLE")
                    .unwrap_or_else(|_| "lector".to_string()),
                group_role_map: env::var("OIDC_GROUP_ROLE_MAP")
                    .unwrap_or_default()
                    .split(',')
                    .filter_map(|pair| {
                        let (group, role) = pair.split_once('=')?;
                        let group = group.trim();
                        let role = role.trim();
                        if group.is_empty() || role.is_empty() {
                            None
                        } else {
                            Some((group.to_string(), role.to_string()))
                        }
                    })
                    .collect(),
            }),
            _ => None,
        };

        let forensic_seal_key = env::var("FORENSIC_SEAL_KEY")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if production
            && !forensic_seal_key
                .as_deref()
                .is_some_and(|key| key.len() >= 32)
        {
            return Err(
                "FORENSIC_SEAL_KEY es obligatorio en producción (mínimo 32 caracteres)".to_string(),
            );
        }

        Ok(Self {
            production,
            environment,
            addr: env::var("SENTINEL_LEDGER_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string()),
            database_url: env::var("DATABASE_URL").unwrap_or_else(|_| {
                "postgresql://sentinel:sentinel@localhost:5432/sentinel".to_string()
            }),
            jwt_secret,
            jwt_expires_secs,
            jwt_refresh_expires_secs,
            stripe,
            base_url,
            legacy_tenant_headers: parse_bool("LEGACY_TENANT_HEADERS", !production),
            seed_demo_data: parse_bool("SEED_DEMO_DATA", !production),
            log_json: env::var("LOG_FORMAT")
                .map(|v| v.eq_ignore_ascii_case("json"))
                .unwrap_or(false),
            redis_url: env::var("REDIS_URL").ok().filter(|v| !v.trim().is_empty()),
            expose_reset_links: parse_bool("EXPOSE_RESET_LINKS", !production),
            storage_dir: env::var("STORAGE_DIR").unwrap_or_else(|_| "./data/uploads".to_string()),
            llm: env::var("LLM_API_KEY")
                .or_else(|_| env::var("FREELLMAPI_API_KEY"))
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|api_key| LlmConfig {
                    api_key,
                    base_url: env::var("LLM_BASE_URL")
                        .or_else(|_| env::var("FREELLMAPI_BASE_URL"))
                        .unwrap_or_else(|_| "http://127.0.0.1:3001/v1".to_string()),
                    model: env::var("LLM_MODEL").unwrap_or_else(|_| "local-model".to_string()),
                    monthly_token_budget: env::var("AI_MONTHLY_TOKEN_BUDGET")
                        .ok()
                        .and_then(|value| value.parse::<i64>().ok())
                        .filter(|value| *value > 0)
                        .unwrap_or(100_000),
                    input_usd_per_1m: env::var("LLM_INPUT_USD_PER_1M")
                        .ok()
                        .and_then(|value| value.parse::<f64>().ok())
                        .unwrap_or(0.0),
                    output_usd_per_1m: env::var("LLM_OUTPUT_USD_PER_1M")
                        .ok()
                        .and_then(|value| value.parse::<f64>().ok())
                        .unwrap_or(0.0),
                    embedding_model: env::var("LLM_EMBEDDING_MODEL")
                        .ok()
                        .filter(|v| !v.trim().is_empty()),
                }),
            email: env::var("RESEND_API_KEY")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|api_key| EmailConfig {
                    api_key,
                    from: env::var("EMAIL_FROM")
                        .unwrap_or_else(|_| "Sentinel Ledger <onboarding@resend.dev>".to_string()),
                    api_base: env::var("EMAIL_API_BASE")
                        .unwrap_or_else(|_| "https://api.resend.com".to_string()),
                }),
            oidc,
            s3: match (
                env::var("S3_ENDPOINT")
                    .ok()
                    .filter(|v| !v.trim().is_empty()),
                env::var("S3_BUCKET").ok().filter(|v| !v.trim().is_empty()),
                env::var("S3_ACCESS_KEY")
                    .ok()
                    .filter(|v| !v.trim().is_empty()),
                env::var("S3_SECRET_KEY")
                    .ok()
                    .filter(|v| !v.trim().is_empty()),
            ) {
                (Some(endpoint), Some(bucket), Some(access_key), Some(secret_key)) => {
                    Some(S3Config {
                        endpoint,
                        bucket,
                        access_key,
                        secret_key,
                        region: env::var("S3_REGION").unwrap_or_else(|_| "us-east-1".to_string()),
                    })
                }
                _ => None,
            },
            billing_currency: env::var("BILLING_CURRENCY")
                .unwrap_or_else(|_| "usd".to_string())
                .trim()
                .to_lowercase(),
            automatic_tax: parse_bool("STRIPE_AUTOMATIC_TAX", false),
            netflow_listen: env::var("NETFLOW_LISTEN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            netflow_default_company: env::var("NETFLOW_DEFAULT_COMPANY_ID")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            forensic_seal_key,
            forensic_worm_retention_days: env::var("FORENSIC_WORM_RETENTION_DAYS")
                .ok()
                .and_then(|value| value.parse::<i64>().ok())
                .map(|days| days.clamp(1, 3650))
                .unwrap_or(30),
            forensic_worm_mode: match env::var("FORENSIC_WORM_MODE")
                .unwrap_or_else(|_| "GOVERNANCE".to_string())
                .trim()
                .to_ascii_uppercase()
                .as_str()
            {
                "COMPLIANCE" => "COMPLIANCE".to_string(),
                _ => "GOVERNANCE".to_string(),
            },
            syslog_udp_listen: env::var("SYSLOG_UDP_LISTEN")
                .ok()
                .or_else(|| env::var("SYSLOG_LISTEN").ok())
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            syslog_tcp_listen: env::var("SYSLOG_TCP_LISTEN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            syslog_default_company: env::var("SYSLOG_DEFAULT_COMPANY_ID")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            sflow_listen: env::var("SFLOW_LISTEN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            sflow_default_company: env::var("SFLOW_DEFAULT_COMPANY_ID")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            snmp_trap_listen: env::var("SNMP_TRAP_LISTEN")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            snmp_trap_default_company: env::var("SNMP_TRAP_DEFAULT_COMPANY_ID")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            trusted_proxies,
        })
    }

    #[allow(dead_code)]
    pub fn is_stripe_ready(&self) -> bool {
        self.stripe
            .as_ref()
            .is_some_and(|stripe| stripe.price_id.is_some())
    }
}

fn is_placeholder_secret(secret: &str) -> bool {
    let lower = secret.to_ascii_lowercase();
    PLACEHOLDER_SECRETS
        .iter()
        .any(|marker| lower.contains(marker))
}

fn parse_bool(name: &str, default: bool) -> bool {
    env::var(name)
        .ok()
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}

pub fn parse_duration_secs(value: &str) -> Result<i64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("duración vacía".to_string());
    }
    let (number, multiplier) = match value.chars().last().unwrap() {
        's' => (&value[..value.len() - 1], 1),
        'm' => (&value[..value.len() - 1], 60),
        'h' => (&value[..value.len() - 1], 3600),
        'd' => (&value[..value.len() - 1], 86400),
        'w' => (&value[..value.len() - 1], 604800),
        _ => (value, 1),
    };
    let amount: i64 = number
        .parse()
        .map_err(|_| format!("duración inválida: {value}"))?;
    if amount <= 0 {
        return Err(format!("duración debe ser positiva: {value}"));
    }
    Ok(amount * multiplier)
}
