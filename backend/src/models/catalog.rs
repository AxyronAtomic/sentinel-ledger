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
                "Trazabilidad de incidentes, evidencias y decisiones para un equipo pequeño."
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
                "Incidentes, evidencias y decisiones sin cargos por volumen.".to_string(),
                "Incluye exportación CSV/Excel, API REST y correo de soporte hábil (48 h)."
                    .to_string(),
                "Sin cargo automático por exceso: aviso y 30 días de gracia para elegir plan."
                    .to_string(),
            ],
        },
        CatalogProduct {
            sku: "SENTINEL-LEDGER-EMPRESA".to_string(),
            name: "Sentinel Ledger Empresa".to_string(),
            description: "Operación multi-equipo con integraciones y soporte prioritario."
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
                "API de integración para SIEM/EDR y exportaciones programadas.".to_string(),
                "Soporte prioritario por correo (24 h hábil) y retención de 24 meses.".to_string(),
            ],
        },
        CatalogProduct {
            sku: "SENTINEL-LEDGER-CORPORATIVO".to_string(),
            name: "Sentinel Ledger Corporativo".to_string(),
            description: "Cobertura para organizaciones con varias unidades o mayor volumen."
                .to_string(),
            independent: true,
            cyber_core_required: false,
            monthly_price_usd: 799.0,
            annual_price_usd: 7990.0,
            trial_days: 30,
            contracted_seats: 200,
            publication_status: "vigente".to_string(),
            conditions: vec![
                "Hasta 200 usuarios; varias unidades a cotizar sin recargo oculto.".to_string(),
                "Incluye todo el plan Empresa y acompañamiento de incorporación.".to_string(),
                "Soporte prioritario y revisión conjunta de seguridad.".to_string(),
                "Precio congelado 12 meses para los primeros 10 clientes de piloto.".to_string(),
            ],
        },
    ]
}
