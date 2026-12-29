use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CatalogProduct {
    pub sku: String,
    pub name: String,
    pub description: String,
    pub independent: bool,
    pub cyber_core_required: bool,
    pub monthly_price_usd: f64,
    pub annual_price_usd: f64,
    pub trial_days: i32,
    pub contracted_seats: i32,
    pub publication_status: String,
    pub conditions: Vec<String>,
}

pub fn default_catalog() -> Vec<CatalogProduct> {
    vec![
        CatalogProduct {
            sku: "SENTINEL-LEDGER-EQUIPO".to_string(),
            name: "Sentinel Ledger Equipo".to_string(),
            description:
                "Plataforma SecOps para equipos pequeños: activos, detección, evidencia, respuesta y trazabilidad."
                    .to_string(),
            independent: true,
            cyber_core_required: false,
            monthly_price_usd: 99.0,
            annual_price_usd: 990.0,
            trial_days: 30,
            contracted_seats: 10,
            publication_status: "vigente".to_string(),
            conditions: vec![
                "Hasta 10 usuarios y 1 empresa.".to_string(),
                "Incidentes, evidencias, decisiones y auditoría sin cargos por volumen.".to_string(),
                "Incluye agentes, colectores, exportación CSV/Excel y API REST.".to_string(),
                "Incluye soporte por correo (48 h hábil).".to_string(),
                "Prueba de 30 días; sin cargo automático por exceso: aviso y 30 días de gracia."
                    .to_string(),
            ],
        },
        CatalogProduct {
            sku: "SENTINEL-LEDGER-EMPRESA".to_string(),
            name: "Sentinel Ledger Empresa".to_string(),
            description: "Operación SecOps multi-equipo con SSO, SCIM, integraciones SIEM/EDR y exportaciones programadas."
                .to_string(),
            independent: true,
            cyber_core_required: false,
            monthly_price_usd: 299.0,
            annual_price_usd: 2988.0,
            trial_days: 30,
            contracted_seats: 50,
            publication_status: "vigente".to_string(),
            conditions: vec![
                "Hasta 50 usuarios y 1 empresa.".to_string(),
                "Incluye todas las funciones del plan Equipo.".to_string(),
                "Integraciones SIEM/EDR, exportaciones programadas y retención de 24 meses."
                    .to_string(),
                "Soporte prioritario por correo (24 h hábil).".to_string(),
                "Prueba de 30 días; tarifa anual publicada de USD 2.988.".to_string(),
            ],
        },
        CatalogProduct {
            sku: "SENTINEL-LEDGER-CORPORATIVO".to_string(),
            name: "Sentinel Ledger Corporativo".to_string(),
            description: "Cobertura SecOps para organizaciones con varias unidades y mayor volumen."
                .to_string(),
            independent: true,
            cyber_core_required: false,
            monthly_price_usd: 799.0,
            annual_price_usd: 7990.0,
            trial_days: 30,
            contracted_seats: 200,
            publication_status: "vigente".to_string(),
            conditions: vec![
                "Hasta 200 usuarios; varias unidades sin recargo oculto.".to_string(),
                "Incluye todo el plan Empresa.".to_string(),
                "Soporte prioritario, acompañamiento de incorporación y revisión conjunta de seguridad."
                    .to_string(),
                "Precio congelado 12 meses para los primeros 10 clientes.".to_string(),
                "Prueba de 30 días y anual equivalente a 10 meses.".to_string(),
            ],
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckoutPlan {
    pub sku: String,
    pub name: String,
    pub amount_cents: i64,
    pub interval: &'static str,
    pub billing_cycle: String,
    pub seats: i32,
}

fn normalize_plan_key(value: &str) -> String {
    value.trim().to_ascii_uppercase().replace(['-', '_'], " ")
}

pub fn resolve_checkout_plan(plan: &str, billing_cycle: &str) -> Option<CheckoutPlan> {
    let key = normalize_plan_key(plan);
    let product = default_catalog().into_iter().find(|product| {
        let sku = normalize_plan_key(&product.sku);
        let short = sku.rsplit(' ').next().unwrap_or_default().to_string();
        sku == key || short == key || normalize_plan_key(&product.name) == key
    })?;
    let (cycle, interval, amount_usd) = match billing_cycle.trim().to_ascii_lowercase().as_str() {
        "monthly" | "mensual" | "month" | "mes" => ("monthly", "month", product.monthly_price_usd),
        "annual" | "anual" | "year" | "año" | "ano" => {
            ("annual", "year", product.annual_price_usd)
        }
        _ => return None,
    };
    Some(CheckoutPlan {
        sku: product.sku,
        name: product.name,
        amount_cents: (amount_usd * 100.0).round() as i64,
        interval,
        billing_cycle: cycle.to_string(),
        seats: product.contracted_seats,
    })
}

pub fn seats_for_plan(plan: &str) -> i32 {
    let sku = plan.trim().to_ascii_uppercase();
    default_catalog()
        .into_iter()
        .find(|product| product.sku.eq_ignore_ascii_case(&sku))
        .map(|product| product.contracted_seats)
        .unwrap_or(10)
}

pub fn canonical_plan(plan: Option<&str>) -> String {
    let Some(value) = plan else {
        return "SENTINEL-LEDGER-EQUIPO".to_string();
    };
    default_catalog()
        .into_iter()
        .find(|product| {
            product.sku.eq_ignore_ascii_case(value.trim())
                || product
                    .sku
                    .rsplit('-')
                    .next()
                    .is_some_and(|short| short.eq_ignore_ascii_case(value.trim()))
                || product.name.eq_ignore_ascii_case(value.trim())
        })
        .map(|product| product.sku)
        .unwrap_or_else(|| "SENTINEL-LEDGER-EQUIPO".to_string())
}

pub fn canonical_billing_cycle(cycle: Option<&str>) -> &'static str {
    match cycle.map(|value| value.trim().to_lowercase()).as_deref() {
        Some("annual") | Some("anual") | Some("year") => "annual",
        _ => "monthly",
    }
}

pub fn currency_rate(currency: &str) -> f64 {
    match currency.trim().to_lowercase().as_str() {
        "eur" => std::env::var("BILLING_RATE_EUR")
            .ok()
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| *value > 0.0)
            .unwrap_or(0.92),
        "mxn" => std::env::var("BILLING_RATE_MXN")
            .ok()
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| *value > 0.0)
            .unwrap_or(17.5),
        _ => 1.0,
    }
}

pub fn convert_cents(amount_cents: i64, currency: &str) -> i64 {
    ((amount_cents as f64) * currency_rate(currency)).round() as i64
}

pub fn plan_monthly_usd(sku: &str) -> f64 {
    default_catalog()
        .into_iter()
        .find(|product| product.sku.eq_ignore_ascii_case(sku))
        .map(|product| product.monthly_price_usd)
        .unwrap_or(0.0)
}
