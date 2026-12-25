use axum::{
    extract::{Path, Query},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
};

/* ------------------------------------------------------------------ */
/* Data model                                                         */
/* ------------------------------------------------------------------ */

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub summary: String,
    pub company_id: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub incident_id: String,
    pub kind: String,
    pub description: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Review {
    pub id: String,
    pub incident_id: String,
    pub reviewer: String,
    pub status: String,
    pub notes: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentDetail {
    pub incident: Incident,
    pub evidences: Vec<Evidence>,
    pub reviews: Vec<Review>,
    pub decisions: Vec<Decision>,
    pub proposals: Vec<Proposal>,
    pub approval_decisions: Vec<ApprovalDecision>,
    pub analysis: AnalystSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decision {
    pub id: String,
    pub incident_id: String,
    pub company_id: String,
    pub action: String,
    pub reason: String,
    pub author_id: String,
    pub author_name: String,
    pub created_at: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateDecision {
    pub action: String,
    pub reason: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proposal {
    pub id: String,
    pub incident_id: String,
    pub company_id: String,
    pub title: String,
    pub scope: String,
    pub expected_impact: String,
    pub status: String,
    pub execution_disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalDecision {
    pub id: String,
    pub proposal_id: String,
    pub incident_id: String,
    pub company_id: String,
    pub action: String,
    pub reason: String,
    pub author_id: String,
    pub author_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateApprovalDecision {
    pub action: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvaluationCase {
    pub id: String,
    pub incident_id: String,
    pub expected_status: String,
    pub expected_fact_ids: Vec<String>,
    pub expected_missing_data: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvaluationResult {
    pub case_id: String,
    pub passed: bool,
    pub false_positive: bool,
    pub omitted: bool,
    pub review_time_ms: u128,
    pub ai_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationReport {
    pub status: String,
    pub cases: Vec<EvaluationResult>,
    pub false_positive_count: usize,
    pub omitted_count: usize,
    pub median_review_time_ms: u128,
    pub total_ai_cost_usd: f64,
    pub reproducibility: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CatalogProduct {
    pub sku: String,
    pub name: String,
    pub description: String,
    pub independent: bool,
    pub cyber_core_required: bool,
    pub monthly_price_usd: f64,
    pub contracted_seats: u16,
    pub publication_status: String,
    pub conditions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Subscription {
    pub id: String,
    pub company_id: String,
    pub plan: String,
    pub status: String,
    pub seats: u16,
    pub expires_at: String,
    pub commercial_active: bool,
    pub access_enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubscriptionAction {
    pub action: String,
    pub seats: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Invoice {
    pub id: String,
    pub company_id: String,
    pub amount_usd: u64,
    pub status: String,
    pub issued_at: String,
    pub due_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentEvent {
    pub id: String,
    pub company_id: String,
    pub invoice_id: String,
    pub idempotency_key: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PaymentAction {
    pub status: String,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystClaim {
    pub classification: String,
    pub statement: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystSummary {
    pub status: String,
    pub summary: String,
    pub facts: Vec<AnalystClaim>,
    pub hypotheses: Vec<AnalystClaim>,
    pub missing_data: Vec<AnalystClaim>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Company {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: String,
    pub company_id: String,
    pub name: String,
    pub role: String,
}

#[derive(Debug, Clone)]
pub struct TenantContext {
    pub company_id: String,
    pub user_id: String,
    pub role: String,
}

/* ------------------------------------------------------------------ */
/* Synthetic data store                                               */
/* ------------------------------------------------------------------ */

#[derive(Default)]
pub struct Store {
    pub incidents: HashMap<String, Incident>,
    pub evidences: Vec<Evidence>,
    pub reviews: Vec<Review>,
    pub decisions: Vec<Decision>,
    pub proposals: Vec<Proposal>,
    pub approval_decisions: Vec<ApprovalDecision>,
    pub evaluation_cases: Vec<EvaluationCase>,
    pub catalog_products: Vec<CatalogProduct>,
    pub subscriptions: Vec<Subscription>,
    pub invoices: Vec<Invoice>,
    pub payment_events: Vec<PaymentEvent>,
    pub companies: Vec<Company>,
    pub users: Vec<User>,
}

impl Store {
    pub fn synthetic() -> Self {
        let mut incidents = HashMap::new();

        incidents.insert(
            "INC-001".to_string(),
            Incident {
                id: "INC-001".to_string(),
                title: "Acceso no autorizado en servidor de facturación".to_string(),
                severity: "alta".to_string(),
                status: "abierto".to_string(),
                summary: "Se detectó un intento de acceso desde una IP externa desconocida al servidor de facturación durante el fin de semana."
                    .to_string(),
                company_id: "ACME-001".to_string(),
                created_at: "2026-11-30T08:15:00Z".to_string(),
            },
        );
        incidents.insert(
            "INC-002".to_string(),
            Incident {
                id: "INC-002".to_string(),
                title: "Filtrado de credenciales en repositorio público".to_string(),
                severity: "media".to_string(),
                status: "en_revision".to_string(),
                summary: "Un desarrollador subió accidentalmente una clave de API a un repositorio público de GitHub."
                    .to_string(),
                company_id: "ACME-001".to_string(),
                created_at: "2026-12-02T14:30:00Z".to_string(),
            },
        );
        incidents.insert(
            "INC-003".to_string(),
            Incident {
                id: "INC-003".to_string(),
                title: "Phishing dirigido al departamento de finanzas".to_string(),
                severity: "alta".to_string(),
                status: "cerrado".to_string(),
                summary: "Varios empleados recibieron correos de suplantación solicitando credenciales de acceso al portal financiero."
                    .to_string(),
                company_id: "GLOBAL-002".to_string(),
                created_at: "2026-11-25T09:45:00Z".to_string(),
            },
        );

        let evidences = vec![
            Evidence {
                id: "EV-001".to_string(),
                incident_id: "INC-001".to_string(),
                kind: "log".to_string(),
                description: "Logs de acceso del servidor de facturación (2026-11-30)".to_string(),
                content: "IP 203.0.113.45 intentó autenticación repetidamente contra /api/billing entre las 08:10 y las 08:30 UTC."
                    .to_string(),
            },
            Evidence {
                id: "EV-002".to_string(),
                incident_id: "INC-001".to_string(),
                kind: "captura".to_string(),
                description: "Captura de pantalla de alerta del firewall".to_string(),
                content: "Alerta del firewall: bloqueo de tráfico entrante desde 203.0.113.0/24 por regla de país bloqueado."
                    .to_string(),
            },
            Evidence {
                id: "EV-003".to_string(),
                incident_id: "INC-002".to_string(),
                kind: "commit".to_string(),
                description: "Commit que expone la clave de API".to_string(),
                content: "Commit a1b2c3d en repo acme/billing-sdk agregó la línea `API_KEY=sk_live_xxx...` al archivo .env commiteado."
                    .to_string(),
            },
            Evidence {
                id: "EV-004".to_string(),
                incident_id: "INC-003".to_string(),
                kind: "correo".to_string(),
                description: "Correo de phishing recibido por finanzas".to_string(),
                content: "Asunto: 'Urgente: verifique su cuenta bancaria'. Remitente suplantado: soporte@banco-finanzas.com (falso)."
                    .to_string(),
            },
        ];

        let reviews = vec![
            Review {
                id: "RV-001".to_string(),
                incident_id: "INC-001".to_string(),
                reviewer: "analista.seguridad@acme.com".to_string(),
                status: "pendiente".to_string(),
                notes: "Requiere revisión de los logs del firewall antes de cerrar.".to_string(),
                created_at: "2026-11-30T10:00:00Z".to_string(),
            },
            Review {
                id: "RV-002".to_string(),
                incident_id: "INC-002".to_string(),
                reviewer: "analista.seguridad@acme.com".to_string(),
                status: "en_progreso".to_string(),
                notes: "Se está rotando la clave expuesta y revisando accesos posteriores."
                    .to_string(),
                created_at: "2026-12-02T15:00:00Z".to_string(),
            },
            Review {
                id: "RV-003".to_string(),
                incident_id: "INC-003".to_string(),
                reviewer: "analista.seguridad@global.com".to_string(),
                status: "completada".to_string(),
                notes: "Se bloqueó el dominio del remitente y se capacitó al departamento."
                    .to_string(),
                created_at: "2026-11-25T11:00:00Z".to_string(),
            },
        ];

        let companies = vec![
            Company {
                id: "ACME-001".to_string(),
                name: "ACME Facturación".to_string(),
            },
            Company {
                id: "GLOBAL-002".to_string(),
                name: "Global Finanzas".to_string(),
            },
        ];

        let users = vec![
            User {
                id: "USR-ACME-ANALYST".to_string(),
                company_id: "ACME-001".to_string(),
                name: "Analista ACME".to_string(),
                role: "analista".to_string(),
            },
            User {
                id: "USR-GLOBAL-VIEWER".to_string(),
                company_id: "GLOBAL-002".to_string(),
                name: "Lector Global".to_string(),
                role: "lector".to_string(),
            },
            User {
                id: "USR-ACME-ADMIN".to_string(),
                company_id: "ACME-001".to_string(),
                name: "Administrador ACME".to_string(),
                role: "administrador".to_string(),
            },
        ];

        let proposals = vec![Proposal {
            id: "PROP-001".to_string(),
            incident_id: "INC-001".to_string(),
            company_id: "ACME-001".to_string(),
            title: "Revisión reforzada del servidor de facturación".to_string(),
            scope: "Únicamente documentación y revisión sintética del caso INC-001.".to_string(),
            expected_impact: "Puede mejorar la trazabilidad sin modificar equipos reales."
                .to_string(),
            status: "pendiente".to_string(),
            execution_disabled: true,
        }];
        let evaluation_cases = vec![
            EvaluationCase {
                id: "CASE-001".to_string(),
                incident_id: "INC-001".to_string(),
                expected_status: "disponible".to_string(),
                expected_fact_ids: vec!["EV-001".to_string(), "EV-002".to_string()],
                expected_missing_data: true,
            },
            EvaluationCase {
                id: "CASE-002".to_string(),
                incident_id: "INC-002".to_string(),
                expected_status: "disponible".to_string(),
                expected_fact_ids: vec!["EV-003".to_string()],
                expected_missing_data: true,
            },
            EvaluationCase {
                id: "CASE-003".to_string(),
                incident_id: "INC-003".to_string(),
                expected_status: "disponible".to_string(),
                expected_fact_ids: vec!["EV-004".to_string()],
                expected_missing_data: true,
            },
            EvaluationCase {
                id: "CASE-004".to_string(),
                incident_id: "INC-NO-EVIDENCE".to_string(),
                expected_status: "sin_evidencia".to_string(),
                expected_fact_ids: Vec::new(),
                expected_missing_data: true,
            },
        ];
        let catalog_products = vec![CatalogProduct {
            sku: "SENTINEL-LEDGER-PILOT".to_string(),
            name: "Sentinel Ledger Pilot".to_string(),
            description: "Revisión independiente de incidentes, evidencias y decisiones."
                .to_string(),
            independent: true,
            cyber_core_required: false,
            monthly_price_usd: 500.0,
            contracted_seats: 10,
            publication_status: "borrador_local".to_string(),
            conditions: vec![
                "Datos sintéticos en la demo.".to_string(),
                "Sin ejecución sobre equipos reales.".to_string(),
                "Precio sujeto a aprobación comercial.".to_string(),
                "No requiere contratar Cyber Core.".to_string(),
            ],
        }];
        let subscriptions = vec![Subscription {
            id: "SUB-ACME-001".to_string(),
            company_id: "ACME-001".to_string(),
            plan: "SENTINEL-LEDGER-PILOT".to_string(),
            status: "activa".to_string(),
            seats: 10,
            expires_at: "2099-12-31T23:59:59Z".to_string(),
            commercial_active: true,
            access_enabled: true,
        }];
        let invoices = vec![Invoice {
            id: "INV-ACME-001".to_string(),
            company_id: "ACME-001".to_string(),
            amount_usd: 500,
            status: "pendiente".to_string(),
            issued_at: "2026-12-01T00:00:00Z".to_string(),
            due_at: "2099-12-31T23:59:59Z".to_string(),
        }];
        let payment_events = Vec::new();

        Self {
            incidents,
            evidences,
            reviews,
            decisions: Vec::new(),
            proposals,
            approval_decisions: Vec::new(),
            evaluation_cases,
            catalog_products,
            subscriptions,
            invoices,
            payment_events,
            companies,
            users,
        }
    }

    pub fn incident(&self, id: &str) -> Option<Incident> {
        self.incidents.get(id).cloned()
    }

    pub fn incident_detail(&self, id: &str) -> Option<IncidentDetail> {
        let incident = self.incident(id)?;
        let evidences: Vec<Evidence> = self
            .evidences
            .iter()
            .filter(|e| e.incident_id == id)
            .cloned()
            .collect();
        let reviews: Vec<Review> = self
            .reviews
            .iter()
            .filter(|r| r.incident_id == id)
            .cloned()
            .collect();
        let decisions = self
            .decisions
            .iter()
            .filter(|decision| decision.incident_id == id)
            .cloned()
            .collect();
        let proposals = self
            .proposals
            .iter()
            .filter(|proposal| proposal.incident_id == id)
            .cloned()
            .collect();
        let approval_decisions = self
            .approval_decisions
            .iter()
            .filter(|decision| decision.incident_id == id)
            .cloned()
            .collect();
        let analysis = self.analyst_summary(id, analyst_is_available());
        Some(IncidentDetail {
            incident,
            evidences,
            reviews,
            decisions,
            proposals,
            approval_decisions,
            analysis,
        })
    }

    pub fn incidents_list(&self) -> Vec<Incident> {
        let mut list: Vec<Incident> = self.incidents.values().cloned().collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        list
    }

    pub fn reviews(&self) -> Vec<Review> {
        let mut list: Vec<Review> = self.reviews.clone();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        list
    }

    pub fn pending_reviews(&self) -> Vec<Review> {
        self.reviews()
            .into_iter()
            .filter(|r| r.status == "pendiente" || r.status == "en_progreso")
            .collect()
    }

    pub fn resolve_tenant(&self, company_id: &str, user_id: &str) -> Option<TenantContext> {
        let company_exists = self
            .companies
            .iter()
            .any(|company| company.id == company_id);
        if !company_exists {
            return None;
        }
        let user = self.users.iter().find(|user| {
            user.id == user_id
                && user.company_id == company_id
                && matches!(user.role.as_str(), "lector" | "analista" | "administrador")
        })?;
        Some(TenantContext {
            company_id: company_id.to_string(),
            user_id: user.id.clone(),
            role: user.role.clone(),
        })
    }

    pub fn incidents_for_company(&self, company_id: &str) -> Vec<Incident> {
        let mut list: Vec<Incident> = self
            .incidents
            .values()
            .filter(|incident| incident.company_id == company_id)
            .cloned()
            .collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        list
    }

    pub fn incident_detail_for_company(
        &self,
        id: &str,
        company_id: &str,
    ) -> Option<IncidentDetail> {
        let incident = self.incident(id)?;
        if incident.company_id != company_id {
            return None;
        }
        let evidences = self
            .evidences
            .iter()
            .filter(|evidence| evidence.incident_id == id)
            .cloned()
            .collect();
        let reviews = self
            .reviews
            .iter()
            .filter(|review| review.incident_id == id)
            .cloned()
            .collect();
        let decisions = self
            .decisions
            .iter()
            .filter(|decision| decision.incident_id == id && decision.company_id == company_id)
            .cloned()
            .collect();
        let proposals = self
            .proposals
            .iter()
            .filter(|proposal| proposal.incident_id == id && proposal.company_id == company_id)
            .cloned()
            .collect();
        let approval_decisions = self
            .approval_decisions
            .iter()
            .filter(|decision| decision.incident_id == id && decision.company_id == company_id)
            .cloned()
            .collect();
        let analysis = self.analyst_summary(id, analyst_is_available());
        Some(IncidentDetail {
            incident,
            evidences,
            reviews,
            decisions,
            proposals,
            approval_decisions,
            analysis,
        })
    }

    pub fn evidences_for_company(&self, company_id: &str) -> Vec<Evidence> {
        self.evidences
            .iter()
            .filter(|evidence| {
                self.incidents
                    .get(&evidence.incident_id)
                    .is_some_and(|incident| incident.company_id == company_id)
            })
            .cloned()
            .collect()
    }

    pub fn reviews_for_company(&self, company_id: &str) -> Vec<Review> {
        let mut list: Vec<Review> = self
            .reviews
            .iter()
            .filter(|review| {
                self.incidents
                    .get(&review.incident_id)
                    .is_some_and(|incident| incident.company_id == company_id)
            })
            .cloned()
            .collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        list
    }

    pub fn pending_reviews_for_company(&self, company_id: &str) -> Vec<Review> {
        self.reviews_for_company(company_id)
            .into_iter()
            .filter(|review| review.status == "pendiente" || review.status == "en_progreso")
            .collect()
    }

    pub fn decisions_for_company(&self, company_id: &str) -> Vec<Decision> {
        let mut decisions: Vec<Decision> = self
            .decisions
            .iter()
            .filter(|decision| decision.company_id == company_id)
            .cloned()
            .collect();
        decisions.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        decisions
    }

    pub fn proposals_for_company(&self, company_id: &str) -> Vec<Proposal> {
        self.proposals
            .iter()
            .filter(|proposal| proposal.company_id == company_id)
            .cloned()
            .collect()
    }

    pub fn approval_decisions_for_company(&self, company_id: &str) -> Vec<ApprovalDecision> {
        let mut decisions: Vec<ApprovalDecision> = self
            .approval_decisions
            .iter()
            .filter(|decision| decision.company_id == company_id)
            .cloned()
            .collect();
        decisions.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        decisions
    }

    pub fn decide_proposal(
        &mut self,
        proposal_id: &str,
        tenant: &TenantContext,
        payload: CreateApprovalDecision,
    ) -> Result<ApprovalDecision, StatusCode> {
        if tenant.role != "administrador" {
            return Err(StatusCode::FORBIDDEN);
        }
        if !matches!(payload.action.as_str(), "aprobar" | "rechazar") {
            return Err(StatusCode::BAD_REQUEST);
        }
        if payload.reason.trim().is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let proposal = self
            .proposals
            .iter()
            .find(|proposal| proposal.id == proposal_id)
            .cloned()
            .ok_or(StatusCode::NOT_FOUND)?;
        if proposal.company_id != tenant.company_id {
            return Err(StatusCode::NOT_FOUND);
        }
        if proposal.status != "pendiente" {
            return Err(StatusCode::CONFLICT);
        }
        let author = self
            .users
            .iter()
            .find(|user| user.id == tenant.user_id)
            .ok_or(StatusCode::FORBIDDEN)?;
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs().to_string())
            .unwrap_or_else(|_| "0".to_string());
        let decision = ApprovalDecision {
            id: format!("APR-{:04}", self.approval_decisions.len() + 1),
            proposal_id: proposal.id.clone(),
            incident_id: proposal.incident_id.clone(),
            company_id: proposal.company_id.clone(),
            action: payload.action,
            reason: payload.reason.trim().to_string(),
            author_id: author.id.clone(),
            author_name: author.name.clone(),
            created_at,
        };
        self.approval_decisions.push(decision.clone());
        if let Some(proposal) = self
            .proposals
            .iter_mut()
            .find(|proposal| proposal.id == proposal_id)
        {
            proposal.status = if decision.action == "aprobar" {
                "aprobada".to_string()
            } else {
                "rechazada".to_string()
            };
        }
        Ok(decision)
    }

    pub fn evaluation_report(&self) -> EvaluationReport {
        let mut results = Vec::new();
        for case in &self.evaluation_cases {
            let started = std::time::Instant::now();
            let analysis = if case.incident_id == "INC-NO-EVIDENCE" {
                let evidence_count = self
                    .evidences
                    .iter()
                    .filter(|evidence| evidence.incident_id == case.incident_id)
                    .count();
                if evidence_count == 0 {
                    AnalystSummary {
                        status: "sin_evidencia".to_string(),
                        summary: "Sin evidencia sintética.".to_string(),
                        facts: Vec::new(),
                        hypotheses: Vec::new(),
                        missing_data: vec![AnalystClaim {
                            classification: "dato_faltante".to_string(),
                            statement: "Adjuntar evidencia.".to_string(),
                            evidence_ids: Vec::new(),
                        }],
                    }
                } else {
                    self.analyst_summary(&case.incident_id, true)
                }
            } else {
                self.analyst_summary(&case.incident_id, true)
            };
            let elapsed = started.elapsed().as_millis();

            let actual_fact_ids: Vec<String> = analysis
                .facts
                .iter()
                .flat_map(|claim| claim.evidence_ids.clone())
                .collect();
            let status_matches = analysis.status == case.expected_status;
            let facts_match = actual_fact_ids == case.expected_fact_ids;
            let missing_matches = !analysis.missing_data.is_empty() == case.expected_missing_data;
            let passed = status_matches && facts_match && missing_matches;
            let false_positive = !analysis.facts.is_empty()
                && actual_fact_ids
                    .iter()
                    .any(|evidence_id| !case.expected_fact_ids.contains(evidence_id));
            let omitted = case.expected_status == "disponible"
                && (analysis.status != "disponible"
                    || actual_fact_ids.len() < case.expected_fact_ids.len());

            results.push(EvaluationResult {
                case_id: case.id.clone(),
                passed,
                false_positive,
                omitted,
                review_time_ms: elapsed,
                ai_cost_usd: 0.0,
            });
        }

        let false_positive_count = results
            .iter()
            .filter(|result| result.false_positive)
            .count();
        let omitted_count = results.iter().filter(|result| result.omitted).count();
        let mut times: Vec<u128> = results.iter().map(|result| result.review_time_ms).collect();
        times.sort_unstable();
        let median_review_time_ms = if times.is_empty() {
            0
        } else {
            times[times.len() / 2]
        };
        let all_passed = results.iter().all(|result| result.passed);

        EvaluationReport {
            status: if all_passed {
                "aprobado_para_demo"
            } else {
                "requiere_revision"
            }
            .to_string(),
            cases: results,
            false_positive_count,
            omitted_count,
            median_review_time_ms,
            total_ai_cost_usd: 0.0,
            reproducibility: "Determinista con datos sintéticos; sin llamadas externas ni claves."
                .to_string(),
        }
    }

    pub fn catalog(&self) -> Vec<CatalogProduct> {
        self.catalog_products.clone()
    }

    pub fn subscriptions_for_company(&self, company_id: &str) -> Vec<Subscription> {
        self.subscriptions
            .iter()
            .filter(|subscription| subscription.company_id == company_id)
            .cloned()
            .collect()
    }

    pub fn apply_subscription_action(
        &mut self,
        company_id: &str,
        tenant: &TenantContext,
        payload: SubscriptionAction,
    ) -> Result<Subscription, StatusCode> {
        if tenant.role != "administrador" {
            return Err(StatusCode::FORBIDDEN);
        }
        if tenant.company_id != company_id {
            return Err(StatusCode::NOT_FOUND);
        }
        if !self
            .companies
            .iter()
            .any(|company| company.id == company_id)
        {
            return Err(StatusCode::NOT_FOUND);
        }

        if payload.action == "activar" {
            if let Some(subscription) = self
                .subscriptions
                .iter_mut()
                .find(|subscription| subscription.company_id == company_id)
            {
                if let Some(seats) = payload.seats {
                    if seats == 0 || seats > 10 {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    subscription.seats = seats;
                }
                subscription.status = "activa".to_string();
                subscription.commercial_active = true;
                subscription.access_enabled = subscription.seats > 0;
                return Ok(subscription.clone());
            }
            let seats = payload.seats.unwrap_or(10).min(10);
            let subscription = Subscription {
                id: format!("SUB-{company_id}"),
                company_id: company_id.to_string(),
                plan: "SENTINEL-LEDGER-PILOT".to_string(),
                status: "activa".to_string(),
                seats,
                expires_at: "2099-12-31T23:59:59Z".to_string(),
                commercial_active: true,
                access_enabled: seats > 0,
            };
            self.subscriptions.push(subscription.clone());
            return Ok(subscription);
        }

        let subscription = self
            .subscriptions
            .iter_mut()
            .find(|subscription| subscription.company_id == company_id)
            .ok_or(StatusCode::NOT_FOUND)?;
        match payload.action.as_str() {
            "renovar" => {
                subscription.status = "activa".to_string();
                subscription.expires_at = "2099-12-31T23:59:59Z".to_string();
                subscription.commercial_active = true;
                subscription.access_enabled = subscription.seats > 0;
            }
            "cancelar" => {
                subscription.status = "cancelada".to_string();
                subscription.commercial_active = false;
                subscription.access_enabled = false;
            }
            "plazas" => {
                let seats = payload.seats.ok_or(StatusCode::BAD_REQUEST)?;
                if seats == 0 || seats > 10 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                subscription.seats = seats;
                subscription.access_enabled =
                    subscription.commercial_active && subscription.status == "activa";
            }
            "vencer" => {
                subscription.status = "vencida".to_string();
                subscription.commercial_active = false;
                subscription.access_enabled = false;
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
        Ok(subscription.clone())
    }

    pub fn invoices_for_company(&self, company_id: &str) -> Vec<Invoice> {
        self.invoices
            .iter()
            .filter(|invoice| invoice.company_id == company_id)
            .cloned()
            .collect()
    }

    pub fn payment_events_for_company(&self, company_id: &str) -> Vec<PaymentEvent> {
        self.payment_events
            .iter()
            .filter(|event| event.company_id == company_id)
            .cloned()
            .collect()
    }

    pub fn apply_payment(
        &mut self,
        company_id: &str,
        invoice_id: &str,
        tenant: &TenantContext,
        payload: PaymentAction,
    ) -> Result<PaymentEvent, StatusCode> {
        if tenant.role != "administrador" {
            return Err(StatusCode::FORBIDDEN);
        }
        if tenant.company_id != company_id {
            return Err(StatusCode::NOT_FOUND);
        }
        if payload.idempotency_key.trim().is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !matches!(
            payload.status.as_str(),
            "confirmado" | "pendiente" | "fallido"
        ) {
            return Err(StatusCode::BAD_REQUEST);
        }

        if let Some(existing) = self.payment_events.iter().find(|event| {
            event.company_id == company_id
                && event.invoice_id == invoice_id
                && event.idempotency_key == payload.idempotency_key
        }) {
            return Ok(existing.clone());
        }

        let invoice = self
            .invoices
            .iter()
            .find(|invoice| invoice.id == invoice_id && invoice.company_id == company_id)
            .ok_or(StatusCode::NOT_FOUND)?;
        let invoice_amount = invoice.amount_usd;
        let event = PaymentEvent {
            id: format!("PAY-{:04}", self.payment_events.len() + 1),
            company_id: company_id.to_string(),
            invoice_id: invoice_id.to_string(),
            idempotency_key: payload.idempotency_key.trim().to_string(),
            status: payload.status.clone(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs().to_string())
                .unwrap_or_else(|_| "0".to_string()),
        };
        self.payment_events.push(event.clone());

        if let Some(invoice) = self
            .invoices
            .iter_mut()
            .find(|invoice| invoice.id == invoice_id && invoice.company_id == company_id)
        {
            if payload.status == "confirmado" {
                invoice.status = "pagada".to_string();
            } else {
                invoice.status = payload.status.clone();
            }
        }

        if payload.status == "confirmado" {
            if let Some(subscription) = self
                .subscriptions
                .iter_mut()
                .find(|subscription| subscription.company_id == company_id)
            {
                subscription.status = "activa".to_string();
                subscription.commercial_active = true;
                subscription.access_enabled = subscription.seats > 0;
            }
        }

        let _ = invoice_amount;
        Ok(event)
    }

    pub fn create_decision(
        &mut self,
        incident_id: &str,
        tenant: &TenantContext,
        payload: CreateDecision,
    ) -> Result<Decision, StatusCode> {
        if !matches!(tenant.role.as_str(), "analista" | "administrador") {
            return Err(StatusCode::FORBIDDEN);
        }
        if !matches!(payload.action.as_str(), "confirmar" | "descartar") {
            return Err(StatusCode::BAD_REQUEST);
        }
        if payload.reason.trim().is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let incident = self
            .incidents
            .get(incident_id)
            .ok_or(StatusCode::NOT_FOUND)?;
        if incident.company_id != tenant.company_id {
            return Err(StatusCode::NOT_FOUND);
        }
        for evidence_id in &payload.evidence_ids {
            let belongs = self
                .evidences
                .iter()
                .any(|evidence| evidence.incident_id == incident_id && evidence.id == *evidence_id);
            if !belongs {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        let author = self
            .users
            .iter()
            .find(|user| user.id == tenant.user_id)
            .ok_or(StatusCode::FORBIDDEN)?;
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs().to_string())
            .unwrap_or_else(|_| "0".to_string());
        let decision = Decision {
            id: format!("DEC-{:04}", self.decisions.len() + 1),
            incident_id: incident_id.to_string(),
            company_id: tenant.company_id.clone(),
            action: payload.action,
            reason: payload.reason.trim().to_string(),
            author_id: author.id.clone(),
            author_name: author.name.clone(),
            created_at,
            evidence_ids: payload.evidence_ids,
        };
        self.decisions.push(decision.clone());
        Ok(decision)
    }

    pub fn analyst_summary(&self, incident_id: &str, available: bool) -> AnalystSummary {
        if !available {
            return AnalystSummary {
                status: "no_disponible".to_string(),
                summary: "El analista IA local no respondió. No se generaron conclusiones."
                    .to_string(),
                facts: Vec::new(),
                hypotheses: Vec::new(),
                missing_data: vec![AnalystClaim {
                    classification: "dato_faltante".to_string(),
                    statement: "Resultado del análisis no disponible.".to_string(),
                    evidence_ids: Vec::new(),
                }],
            };
        }

        let evidences: Vec<Evidence> = self
            .evidences
            .iter()
            .filter(|evidence| evidence.incident_id == incident_id)
            .cloned()
            .collect();

        if evidences.is_empty() {
            return AnalystSummary {
                status: "sin_evidencia".to_string(),
                summary: "No hay evidencia registrada para este incidente. No se puede concluir."
                    .to_string(),
                facts: Vec::new(),
                hypotheses: Vec::new(),
                missing_data: vec![AnalystClaim {
                    classification: "dato_faltante".to_string(),
                    statement: "Adjuntar evidencias verificables antes de emitir una conclusión."
                        .to_string(),
                    evidence_ids: Vec::new(),
                }],
            };
        }

        let evidence_ids: Vec<String> = evidences
            .iter()
            .map(|evidence| evidence.id.clone())
            .collect();
        let mut facts = Vec::new();
        let mut hypotheses = Vec::new();
        let mut missing_data = Vec::new();

        match incident_id {
            "INC-001" => {
                facts.push(AnalystClaim {
                    classification: "hecho".to_string(),
                    statement: "Hay registros sintéticos de intentos de autenticación contra la API de facturación."
                        .to_string(),
                    evidence_ids: vec!["EV-001".to_string()],
                });
                facts.push(AnalystClaim {
                    classification: "hecho".to_string(),
                    statement:
                        "El firewall registró una alerta y bloqueo para el rango relacionado."
                            .to_string(),
                    evidence_ids: vec!["EV-002".to_string()],
                });
                hypotheses.push(AnalystClaim {
                    classification: "hipotesis".to_string(),
                    statement: "Los intentos podrían formar una misma actividad automatizada."
                        .to_string(),
                    evidence_ids: evidence_ids.clone(),
                });
                missing_data.push(AnalystClaim {
                    classification: "dato_faltante".to_string(),
                    statement:
                        "Falta confirmar si existió autenticación exitosa o acceso posterior."
                            .to_string(),
                    evidence_ids: Vec::new(),
                });
            }
            "INC-002" => {
                facts.push(AnalystClaim {
                    classification: "hecho".to_string(),
                    statement: "El repositorio sintético registra una clave en un archivo agregado por un commit."
                        .to_string(),
                    evidence_ids: vec!["EV-003".to_string()],
                });
                hypotheses.push(AnalystClaim {
                    classification: "hipotesis".to_string(),
                    statement:
                        "La clave expuesta podría haber sido utilizada fuera del repositorio."
                            .to_string(),
                    evidence_ids: vec!["EV-003".to_string()],
                });
                missing_data.push(AnalystClaim {
                    classification: "dato_faltante".to_string(),
                    statement:
                        "Faltan registros de uso de la clave antes y después de la exposición."
                            .to_string(),
                    evidence_ids: Vec::new(),
                });
            }
            "INC-003" => {
                facts.push(AnalystClaim {
                    classification: "hecho".to_string(),
                    statement: "La evidencia sintética contiene un correo de suplantación dirigido a finanzas."
                        .to_string(),
                    evidence_ids: vec!["EV-004".to_string()],
                });
                hypotheses.push(AnalystClaim {
                    classification: "hipotesis".to_string(),
                    statement: "El remitente falso podría haber intentado obtener credenciales."
                        .to_string(),
                    evidence_ids: vec!["EV-004".to_string()],
                });
                missing_data.push(AnalystClaim {
                    classification: "dato_faltante".to_string(),
                    statement: "Falta saber si algún destinatario entregó credenciales."
                        .to_string(),
                    evidence_ids: Vec::new(),
                });
            }
            _ => {
                missing_data.push(AnalystClaim {
                    classification: "dato_faltante".to_string(),
                    statement: "No existe una plantilla determinista para este incidente."
                        .to_string(),
                    evidence_ids: evidence_ids,
                });
            }
        }

        AnalystSummary {
            status: "disponible".to_string(),
            summary: "Resumen generado localmente a partir de evidencias sintéticas. No constituye una detección real."
                .to_string(),
            facts,
            hypotheses,
            missing_data,
        }
    }
}

fn analyst_is_available() -> bool {
    !matches!(
        std::env::var("SENTINEL_ANALYST_MODE").ok().as_deref(),
        Some("unavailable") | Some("no_disponible")
    )
}

pub type AppState = Arc<RwLock<Store>>;

#[derive(Debug, Deserialize)]
struct TenantQuery {
    company: String,
    user: String,
}

fn tenant_from_headers(store: &Store, headers: &HeaderMap) -> Result<TenantContext, StatusCode> {
    let company_id = headers
        .get("x-sentinel-company")
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let user_id = headers
        .get("x-sentinel-user")
        .and_then(|value| value.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    store
        .resolve_tenant(company_id, user_id)
        .ok_or(StatusCode::FORBIDDEN)
}

/* ------------------------------------------------------------------ */
/* JSON API routes                                                    */
/* ------------------------------------------------------------------ */

async fn list_incidents(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Incident>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.incidents_for_company(&tenant.company_id)))
}

async fn get_incident(
    Path(id): Path<String>,
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<IncidentDetail>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    match store.incident_detail_for_company(&id, &tenant.company_id) {
        Some(detail) => Ok(Json(detail)),
        None => Err(StatusCode::NOT_FOUND),
    }
}

async fn list_evidences(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Evidence>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.evidences_for_company(&tenant.company_id)))
}

async fn list_reviews(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Review>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.reviews_for_company(&tenant.company_id)))
}

async fn list_pending_reviews(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Review>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.pending_reviews_for_company(&tenant.company_id)))
}

async fn get_context(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    let company = store
        .companies
        .iter()
        .find(|company| company.id == tenant.company_id)
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)?;
    let user = store
        .users
        .iter()
        .find(|user| user.id == tenant.user_id)
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)?;
    Ok(Json(serde_json::json!({
        "company": company,
        "user": user,
    })))
}

async fn get_analysis(
    Path(id): Path<String>,
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AnalystSummary>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    if store
        .incident(id.as_str())
        .is_none_or(|incident| incident.company_id != tenant.company_id)
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(store.analyst_summary(&id, analyst_is_available())))
}

async fn list_decisions(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Decision>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.decisions_for_company(&tenant.company_id)))
}

async fn create_decision(
    Path(id): Path<String>,
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
    axum::extract::Json(payload): axum::extract::Json<CreateDecision>,
) -> Result<Json<Decision>, StatusCode> {
    let tenant = {
        let store = state.read().unwrap();
        tenant_from_headers(&store, &headers)?
    };
    let mut store = state.write().unwrap();
    store.create_decision(&id, &tenant, payload).map(Json)
}

fn csv_field(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

async fn export_decisions(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    let decisions = store.decisions_for_company(&tenant.company_id);
    let mut csv = String::from(
        "id,incident_id,company_id,action,reason,author_id,author_name,created_at,evidence_ids\n",
    );
    for decision in decisions {
        let evidence_ids = decision.evidence_ids.join(";");
        csv.push_str(
            &[
                csv_field(&decision.id),
                csv_field(&decision.incident_id),
                csv_field(&decision.company_id),
                csv_field(&decision.action),
                csv_field(&decision.reason),
                csv_field(&decision.author_id),
                csv_field(&decision.author_name),
                csv_field(&decision.created_at),
                csv_field(&evidence_ids),
            ]
            .join(","),
        );
        csv.push('\n');
    }
    Ok((
        [
            ("content-type", "text/csv; charset=utf-8"),
            (
                "content-disposition",
                "attachment; filename=\"sentinel-ledger-decisions.csv\"",
            ),
        ],
        csv,
    ))
}

async fn list_proposals(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Proposal>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.proposals_for_company(&tenant.company_id)))
}

async fn decide_proposal(
    Path(id): Path<String>,
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
    axum::extract::Json(payload): axum::extract::Json<CreateApprovalDecision>,
) -> Result<Json<ApprovalDecision>, StatusCode> {
    let tenant = {
        let store = state.read().unwrap();
        tenant_from_headers(&store, &headers)?
    };
    let mut store = state.write().unwrap();
    store.decide_proposal(&id, &tenant, payload).map(Json)
}

async fn list_approval_decisions(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApprovalDecision>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(
        store.approval_decisions_for_company(&tenant.company_id),
    ))
}

async fn get_evaluation(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EvaluationReport>, StatusCode> {
    let store = state.read().unwrap();
    tenant_from_headers(&store, &headers)?;
    Ok(Json(store.evaluation_report()))
}

async fn get_catalog(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CatalogProduct>>, StatusCode> {
    let store = state.read().unwrap();
    tenant_from_headers(&store, &headers)?;
    Ok(Json(store.catalog()))
}

async fn list_subscriptions(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Subscription>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.subscriptions_for_company(&tenant.company_id)))
}

async fn apply_subscription_action(
    Path(company_id): Path<String>,
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
    axum::extract::Json(payload): axum::extract::Json<SubscriptionAction>,
) -> Result<Json<Subscription>, StatusCode> {
    let tenant = {
        let store = state.read().unwrap();
        tenant_from_headers(&store, &headers)?
    };
    let mut store = state.write().unwrap();
    store
        .apply_subscription_action(&company_id, &tenant, payload)
        .map(Json)
}

async fn get_access(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    let subscriptions = store.subscriptions_for_company(&tenant.company_id);
    let access_enabled = subscriptions
        .iter()
        .any(|subscription| subscription.access_enabled);
    Ok(Json(serde_json::json!({
        "company_id": tenant.company_id,
        "access_enabled": access_enabled,
        "subscriptions": subscriptions,
    })))
}

#[derive(Debug, Clone, Serialize)]
struct CustomerPortal {
    company: Company,
    user: User,
    subscriptions: Vec<Subscription>,
    invoices: Vec<Invoice>,
    access_enabled: bool,
    sentinel_url: String,
}

async fn customer_portal(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CustomerPortal>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    let company = store
        .companies
        .iter()
        .find(|company| company.id == tenant.company_id)
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)?;
    let user = store
        .users
        .iter()
        .find(|user| user.id == tenant.user_id)
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)?;
    let subscriptions = store.subscriptions_for_company(&tenant.company_id);
    let access_enabled = subscriptions
        .iter()
        .any(|subscription| subscription.access_enabled);
    Ok(Json(CustomerPortal {
        company,
        user,
        subscriptions,
        invoices: store.invoices_for_company(&tenant.company_id),
        access_enabled,
        sentinel_url: format!("/?company={}&user={}", tenant.company_id, tenant.user_id),
    }))
}

async fn list_invoices(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Invoice>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.invoices_for_company(&tenant.company_id)))
}

async fn apply_payment(
    Path(invoice_id): Path<String>,
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
    axum::extract::Json(payload): axum::extract::Json<PaymentAction>,
) -> Result<Json<PaymentEvent>, StatusCode> {
    let tenant = {
        let store = state.read().unwrap();
        tenant_from_headers(&store, &headers)?
    };
    let mut store = state.write().unwrap();
    store
        .apply_payment(&tenant.company_id, &invoice_id, &tenant, payload)
        .map(Json)
}

async fn list_payment_events(
    state: axum::extract::State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PaymentEvent>>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = tenant_from_headers(&store, &headers)?;
    Ok(Json(store.payment_events_for_company(&tenant.company_id)))
}

/* ------------------------------------------------------------------ */
/* HTML views (rendered via frontend crate)                           */
/* ------------------------------------------------------------------ */

async fn incidents_page_handler(
    Query(params): Query<TenantQuery>,
    state: axum::extract::State<AppState>,
) -> Result<Html<String>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = store
        .resolve_tenant(&params.company, &params.user)
        .ok_or(StatusCode::FORBIDDEN)?;
    let incidents_json =
        serde_json::to_string(&store.incidents_for_company(&tenant.company_id)).unwrap();
    Ok(Html(frontend::incidents_page(&incidents_json)))
}

async fn customer_portal_page(
    Query(params): Query<TenantQuery>,
    state: axum::extract::State<AppState>,
) -> Result<Html<String>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = store
        .resolve_tenant(&params.company, &params.user)
        .ok_or(StatusCode::FORBIDDEN)?;
    let company = store
        .companies
        .iter()
        .find(|company| company.id == tenant.company_id)
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)?;
    let user = store
        .users
        .iter()
        .find(|user| user.id == tenant.user_id)
        .cloned()
        .ok_or(StatusCode::FORBIDDEN)?;
    let subscriptions = store.subscriptions_for_company(&tenant.company_id);
    let invoices = store.invoices_for_company(&tenant.company_id);
    let access_enabled = subscriptions
        .iter()
        .any(|subscription| subscription.access_enabled);
    let portal_json = serde_json::to_string(&serde_json::json!({
        "company": company,
        "user": user,
        "subscriptions": subscriptions,
        "invoices": invoices,
        "access_enabled": access_enabled,
        "sentinel_url": format!("/?company={}&user={}", tenant.company_id, tenant.user_id),
    }))
    .unwrap();
    Ok(Html(frontend::customer_portal_page(&portal_json)))
}

async fn incident_detail_handler(
    Path(id): Path<String>,
    state: axum::extract::State<AppState>,
    Query(params): Query<TenantQuery>,
) -> Result<Html<String>, StatusCode> {
    let store = state.read().unwrap();
    let tenant = store
        .resolve_tenant(&params.company, &params.user)
        .ok_or(StatusCode::FORBIDDEN)?;
    match store.incident_detail_for_company(&id, &tenant.company_id) {
        Some(detail) => {
            let detail_json = serde_json::to_string(&detail).unwrap();
            Ok(Html(frontend::incident_detail_page(&detail_json)))
        }
        None => Err(StatusCode::NOT_FOUND),
    }
}

/* ------------------------------------------------------------------ */
/* Router                                                             */
/* ------------------------------------------------------------------ */

pub fn app(state: AppState) -> Router {
    Router::new()
        // JSON API
        .route("/api/incidents", get(list_incidents))
        .route("/api/incidents/:id", get(get_incident))
        .route("/api/evidences", get(list_evidences))
        .route("/api/reviews", get(list_reviews))
        .route("/api/reviews/pending", get(list_pending_reviews))
        .route("/api/context", get(get_context))
        .route("/api/incidents/:id/analysis", get(get_analysis))
        .route("/api/decisions", get(list_decisions))
        .route("/api/incidents/:id/decisions", post(create_decision))
        .route("/api/decisions/export.csv", get(export_decisions))
        .route("/api/proposals", get(list_proposals))
        .route("/api/proposals/:id/decisions", post(decide_proposal))
        .route("/api/approvals", get(list_approval_decisions))
        .route("/api/evaluation", get(get_evaluation))
        .route("/api/catalog", get(get_catalog))
        .route("/api/subscriptions", get(list_subscriptions))
        .route(
            "/api/subscriptions/:company_id/action",
            post(apply_subscription_action),
        )
        .route("/api/access", get(get_access))
        .route("/api/invoices", get(list_invoices))
        .route("/api/invoices/:id/payments", post(apply_payment))
        .route("/api/payment-events", get(list_payment_events))
        .route("/api/portal", get(customer_portal))
        // HTML UI
        .route("/", get(incidents_page_handler))
        .route("/incident/:id", get(incident_detail_handler))
        .route("/portal", get(customer_portal_page))
        .with_state(state)
}

/* ------------------------------------------------------------------ */
/* Server entrypoint                                                  */
/* ------------------------------------------------------------------ */

pub async fn run(addr: SocketAddr, state: AppState) -> Result<(), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app(state)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, Response};
    use serde_json::Value;
    use tower::ServiceExt;

    async fn test_app() -> Router {
        let store = Store::synthetic();
        let state = Arc::new(RwLock::new(store));
        app(state)
    }

    async fn json_body(res: Response<Body>) -> Value {
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn acme_request(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .method("GET")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .body(Body::empty())
            .unwrap()
    }

    fn global_request(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .method("GET")
            .header("x-sentinel-company", "GLOBAL-002")
            .header("x-sentinel-user", "USR-GLOBAL-VIEWER")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn incidents_list_returns_synthetic_data() {
        let app = test_app().await;
        let req = acme_request("/api/incidents");
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        let arr = body.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], "INC-002");
        assert_eq!(arr[0]["company_id"], "ACME-001");
    }

    #[tokio::test]
    async fn incident_detail_includes_evidences_and_reviews() {
        let app = test_app().await;
        let req = acme_request("/api/incidents/INC-001");
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body["incident"]["id"], "INC-001");
        assert!(!body["evidences"].as_array().unwrap().is_empty());
        assert!(!body["reviews"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_incident_returns_404() {
        let app = test_app().await;
        let req = acme_request("/api/incidents/NOPE");
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn pending_reviews_excludes_completed() {
        let app = test_app().await;
        let req = acme_request("/api/reviews/pending");
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        let arr = body.as_array().unwrap();
        assert!(!arr.is_empty());
        assert!(!arr.iter().any(|r| r["status"] == "completada"));
    }

    #[tokio::test]
    async fn company_data_isolation_acme_vs_global() {
        let app = test_app().await;
        let acme_res = app
            .clone()
            .oneshot(acme_request("/api/incidents"))
            .await
            .unwrap();
        let acme_body: Value = json_body(acme_res).await;
        let acme_ids: Vec<&str> = acme_body
            .as_array()
            .unwrap()
            .iter()
            .map(|incident| incident["id"].as_str().unwrap())
            .collect();
        assert_eq!(acme_ids, vec!["INC-002", "INC-001"]);

        let global_res = app.oneshot(global_request("/api/incidents")).await.unwrap();
        let global_body: Value = json_body(global_res).await;
        let global_ids: Vec<&str> = global_body
            .as_array()
            .unwrap()
            .iter()
            .map(|incident| incident["id"].as_str().unwrap())
            .collect();
        assert_eq!(global_ids, vec!["INC-003"]);

        let cross_tenant_app = test_app().await;
        let cross_res = cross_tenant_app
            .oneshot(acme_request("/api/incidents/INC-003"))
            .await
            .unwrap();
        assert_eq!(cross_res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn incidents_html_page_contains_incident_ids() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/?company=ACME-001&user=USR-ACME-ANALYST")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(body.contains("INC-001"));
        assert!(body.contains("INC-002"));
        assert!(!body.contains("INC-003"));
    }

    #[tokio::test]
    async fn incident_detail_html_page_contains_synthetic_evidence() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/incident/INC-001?company=ACME-001&user=USR-ACME-ANALYST")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(body.contains("EV-001"));
        assert!(body.contains("EV-002"));
        assert!(body.contains("RV-001"));
    }

    #[tokio::test]
    async fn incident_detail_html_page_returns_404_for_unknown() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/incident/NOPE?company=ACME-001&user=USR-ACME-ANALYST")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn api_requires_matching_tenant_identity() {
        let app = test_app().await;
        let missing_identity = Request::builder()
            .uri("/api/incidents")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(missing_identity).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let mismatched_identity = Request::builder()
            .uri("/api/incidents")
            .method("GET")
            .header("x-sentinel-company", "GLOBAL-002")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(mismatched_identity).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn analysis_links_facts_to_evidence() {
        let store = Store::synthetic();
        let analysis = store.analyst_summary("INC-001", true);
        assert_eq!(analysis.status, "disponible");
        assert!(!analysis.facts.is_empty());
        assert!(!analysis.hypotheses.is_empty());
        assert!(!analysis.missing_data.is_empty());
        assert!(analysis
            .facts
            .iter()
            .all(|claim| !claim.evidence_ids.is_empty()));
    }

    #[tokio::test]
    async fn analysis_without_evidence_is_explicit() {
        let mut store = Store::synthetic();
        store.evidences.clear();
        let analysis = store.analyst_summary("INC-001", true);
        assert_eq!(analysis.status, "sin_evidencia");
        assert!(analysis.facts.is_empty());
        assert!(analysis.hypotheses.is_empty());
        assert_eq!(analysis.missing_data.len(), 1);
    }

    #[tokio::test]
    async fn unavailable_analysis_does_not_invent_conclusions() {
        let store = Store::synthetic();
        let analysis = store.analyst_summary("INC-001", false);
        assert_eq!(analysis.status, "no_disponible");
        assert!(analysis.facts.is_empty());
        assert!(analysis.hypotheses.is_empty());
        assert!(analysis.summary.contains("No se generaron conclusiones"));
    }

    #[tokio::test]
    async fn analysis_endpoint_respects_tenant() {
        let app = test_app().await;
        let acme_req = acme_request("/api/incidents/INC-001/analysis");
        let acme_res = app.clone().oneshot(acme_req).await.unwrap();
        assert_eq!(acme_res.status(), StatusCode::OK);
        let acme_body: Value = json_body(acme_res).await;
        assert_eq!(acme_body["status"], "disponible");

        let cross_res = app
            .oneshot(acme_request("/api/incidents/INC-003/analysis"))
            .await
            .unwrap();
        assert_eq!(cross_res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn decision_registration_requires_reason_and_evidence() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/api/incidents/INC-001/decisions")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"confirmar","reason":"Revisada con logs","evidence_ids":["EV-001"]}"#,
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body["action"], "confirmar");
        assert_eq!(body["author_id"], "USR-ACME-ANALYST");
        assert_eq!(body["evidence_ids"][0], "EV-001");

        let invalid_req = Request::builder()
            .uri("/api/incidents/INC-001/decisions")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"descartar","reason":"","evidence_ids":["EV-003"]}"#,
            ))
            .unwrap();
        let res = app.oneshot(invalid_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn viewer_cannot_register_decision() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/api/incidents/INC-003/decisions")
            .method("POST")
            .header("x-sentinel-company", "GLOBAL-002")
            .header("x-sentinel-user", "USR-GLOBAL-VIEWER")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"confirmar","reason":"Revisado","evidence_ids":["EV-004"]}"#,
            ))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn decision_history_isolated_and_exportable() {
        let app = test_app().await;
        let create_req = Request::builder()
            .uri("/api/incidents/INC-001/decisions")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"confirmar","reason":"Evidencia suficiente","evidence_ids":["EV-001","EV-002"]}"#,
            ))
            .unwrap();
        let res = app.clone().oneshot(create_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let list_req = acme_request("/api/decisions");
        let res = app.clone().oneshot(list_req).await.unwrap();
        let body: Value = json_body(res).await;
        assert_eq!(body.as_array().unwrap().len(), 1);
        assert_eq!(body[0]["company_id"], "ACME-001");
        assert_eq!(body[0]["evidence_ids"][1], "EV-002");

        let export_req = acme_request("/api/decisions/export.csv");
        let res = app.oneshot(export_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let csv = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(csv.contains("Evidencia suficiente"));
        assert!(csv.contains("EV-001;EV-002"));
    }

    #[tokio::test]
    async fn proposal_shows_scope_impact_and_execution_disabled() {
        let app = test_app().await;
        let res = app.oneshot(acme_request("/api/proposals")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body[0]["id"], "PROP-001");
        assert_eq!(body[0]["status"], "pendiente");
        assert_eq!(body[0]["execution_disabled"], true);
        assert!(!body[0]["scope"].as_str().unwrap().is_empty());
        assert!(!body[0]["expected_impact"].as_str().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_administrator_can_approve_proposal() {
        let app = test_app().await;
        let analyst_req = Request::builder()
            .uri("/api/proposals/PROP-001/decisions")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"aprobar","reason":"Revisión completa"}"#,
            ))
            .unwrap();
        let res = app.clone().oneshot(analyst_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let admin_req = Request::builder()
            .uri("/api/proposals/PROP-001/decisions")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"aprobar","reason":"Revisión completa"}"#,
            ))
            .unwrap();
        let res = app.clone().oneshot(admin_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body["action"], "aprobar");
        assert_eq!(body["proposal_id"], "PROP-001");

        let duplicate_req = Request::builder()
            .uri("/api/proposals/PROP-001/decisions")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"rechazar","reason":"Segundo intento"}"#,
            ))
            .unwrap();
        let res = app.oneshot(duplicate_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn proposal_decision_is_tenant_isolated() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/api/proposals/PROP-001/decisions")
            .method("POST")
            .header("x-sentinel-company", "GLOBAL-002")
            .header("x-sentinel-user", "USR-GLOBAL-VIEWER")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"aprobar","reason":"No corresponde"}"#,
            ))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn evaluation_report_is_reproducible_and_cost_free() {
        let store = Store::synthetic();
        let report = store.evaluation_report();
        assert_eq!(report.status, "aprobado_para_demo");
        assert_eq!(report.cases.len(), 4);
        assert_eq!(report.false_positive_count, 0);
        assert_eq!(report.omitted_count, 0);
        assert_eq!(report.total_ai_cost_usd, 0.0);
        assert!(report.reproducibility.contains("Determinista"));
        assert!(report.cases.iter().all(|case| case.passed));
        assert!(report.cases.iter().all(|case| case.ai_cost_usd == 0.0));
    }

    #[tokio::test]
    async fn evaluation_endpoint_requires_tenant_identity() {
        let app = test_app().await;
        let res = app
            .clone()
            .oneshot(acme_request("/api/evaluation"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body["status"], "aprobado_para_demo");
        assert_eq!(body["false_positive_count"], 0);
        assert_eq!(body["omitted_count"], 0);

        let missing = Request::builder()
            .uri("/api/evaluation")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(missing).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn pilot_demo_flow_has_no_external_dependency() {
        let app = test_app().await;
        let incident_res = app
            .clone()
            .oneshot(acme_request("/api/incidents/INC-001"))
            .await
            .unwrap();
        assert_eq!(incident_res.status(), StatusCode::OK);

        let analysis_res = app
            .clone()
            .oneshot(acme_request("/api/incidents/INC-001/analysis"))
            .await
            .unwrap();
        assert_eq!(analysis_res.status(), StatusCode::OK);

        let proposals_res = app
            .clone()
            .oneshot(acme_request("/api/proposals"))
            .await
            .unwrap();
        assert_eq!(proposals_res.status(), StatusCode::OK);

        let evaluation_res = app.oneshot(acme_request("/api/evaluation")).await.unwrap();
        assert_eq!(evaluation_res.status(), StatusCode::OK);
        let body: Value = json_body(evaluation_res).await;
        assert_eq!(body["status"], "aprobado_para_demo");
    }

    #[tokio::test]
    async fn local_inventory_does_not_advertise_external_integration() {
        let inventory = include_str!("../../docs/INVENTARIO-INTEGRACION.md");
        assert!(inventory.contains("Interfaces disponibles"));
        assert!(inventory.contains("Interfaces faltantes"));
        assert!(inventory.contains("No se modificó ni consultó Atomic Platform"));
        assert!(inventory.contains("sin proveedor"));
    }

    #[tokio::test]
    async fn catalog_marks_independent_draft_without_cyber_core() {
        let store = Store::synthetic();
        let catalog = store.catalog();
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog[0].sku, "SENTINEL-LEDGER-PILOT");
        assert_eq!(catalog[0].independent, true);
        assert_eq!(catalog[0].cyber_core_required, false);
        assert_eq!(catalog[0].monthly_price_usd, 500.0);
        assert_eq!(catalog[0].publication_status, "borrador_local");
    }

    #[tokio::test]
    async fn catalog_endpoint_requires_tenant_identity() {
        let app = test_app().await;
        let res = app
            .clone()
            .oneshot(acme_request("/api/catalog"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body[0]["name"], "Sentinel Ledger Pilot");
        assert_eq!(body[0]["cyber_core_required"], false);

        let missing = Request::builder()
            .uri("/api/catalog")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(missing).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn subscription_status_controls_sentinel_access() {
        let app = test_app().await;
        let admin_headers = |uri: &str, body: &str| {
            Request::builder()
                .uri(uri)
                .method("POST")
                .header("x-sentinel-company", "ACME-001")
                .header("x-sentinel-user", "USR-ACME-ADMIN")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        let initial = app
            .clone()
            .oneshot(acme_request("/api/access"))
            .await
            .unwrap();
        let initial_body: Value = json_body(initial).await;
        assert_eq!(initial_body["access_enabled"], true);

        let cancel = app
            .clone()
            .oneshot(admin_headers(
                "/api/subscriptions/ACME-001/action",
                r#"{"action":"cancelar"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(cancel.status(), StatusCode::OK);
        let cancel_body: Value = json_body(cancel).await;
        assert_eq!(cancel_body["status"], "cancelada");
        assert_eq!(cancel_body["access_enabled"], false);

        let renew = app
            .clone()
            .oneshot(admin_headers(
                "/api/subscriptions/ACME-001/action",
                r#"{"action":"renovar"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(renew.status(), StatusCode::OK);
        let renew_body: Value = json_body(renew).await;
        assert_eq!(renew_body["status"], "activa");
        assert_eq!(renew_body["access_enabled"], true);

        let seats = app
            .clone()
            .oneshot(admin_headers(
                "/api/subscriptions/ACME-001/action",
                r#"{"action":"plazas","seats":3}"#,
            ))
            .await
            .unwrap();
        assert_eq!(seats.status(), StatusCode::OK);
        let seats_body: Value = json_body(seats).await;
        assert_eq!(seats_body["seats"], 3);
    }

    #[tokio::test]
    async fn subscription_change_requires_admin_and_valid_seats() {
        let app = test_app().await;
        let analyst = Request::builder()
            .uri("/api/subscriptions/ACME-001/action")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"cancelar"}"#))
            .unwrap();
        let res = app.clone().oneshot(analyst).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);

        let invalid_seats = Request::builder()
            .uri("/api/subscriptions/ACME-001/action")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"plazas","seats":0}"#))
            .unwrap();
        let res = app.clone().oneshot(invalid_seats).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let expired = Request::builder()
            .uri("/api/subscriptions/ACME-001/action")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"vencer"}"#))
            .unwrap();
        let res = app.oneshot(expired).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body["status"], "vencida");
        assert_eq!(body["access_enabled"], false);
    }

    #[tokio::test]
    async fn confirmed_payment_marks_invoice_paid_and_activates_access() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/api/invoices/INV-ACME-001/payments")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"status":"confirmado","idempotency_key":"PAY-DEMO-001"}"#,
            ))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body["status"], "confirmado");

        let invoice_res = app
            .clone()
            .oneshot(acme_request("/api/invoices"))
            .await
            .unwrap();
        let invoice_body: Value = json_body(invoice_res).await;
        assert_eq!(invoice_body[0]["status"], "pagada");

        let access_res = app
            .clone()
            .oneshot(acme_request("/api/access"))
            .await
            .unwrap();
        let access_body: Value = json_body(access_res).await;
        assert_eq!(access_body["access_enabled"], true);
    }

    #[tokio::test]
    async fn payment_retry_is_idempotent() {
        let app = test_app().await;
        let request = |status: &str| {
            Request::builder()
                .uri("/api/invoices/INV-ACME-001/payments")
                .method("POST")
                .header("x-sentinel-company", "ACME-001")
                .header("x-sentinel-user", "USR-ACME-ADMIN")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"status":"{}","idempotency_key":"PAY-IDEM-001"}}"#,
                    status
                )))
                .unwrap()
        };

        let first = app.clone().oneshot(request("pendiente")).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let duplicate = app.clone().oneshot(request("confirmado")).await.unwrap();
        assert_eq!(duplicate.status(), StatusCode::OK);
        let duplicate_body: Value = json_body(duplicate).await;
        assert_eq!(duplicate_body["status"], "pendiente");

        let events_res = app
            .oneshot(acme_request("/api/payment-events"))
            .await
            .unwrap();
        let events_body: Value = json_body(events_res).await;
        assert_eq!(events_body.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn failed_and_pending_payments_do_not_confirm_invoice() {
        let app = test_app().await;
        let failed_req = Request::builder()
            .uri("/api/invoices/INV-ACME-001/payments")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"status":"fallido","idempotency_key":"PAY-FAILED-001"}"#,
            ))
            .unwrap();
        let failed_res = app.clone().oneshot(failed_req).await.unwrap();
        assert_eq!(failed_res.status(), StatusCode::OK);

        let pending_req = Request::builder()
            .uri("/api/invoices/INV-ACME-001/payments")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"status":"pendiente","idempotency_key":"PAY-PENDING-001"}"#,
            ))
            .unwrap();
        let pending_res = app.clone().oneshot(pending_req).await.unwrap();
        assert_eq!(pending_res.status(), StatusCode::OK);

        let invoices_res = app.oneshot(acme_request("/api/invoices")).await.unwrap();
        let invoices_body: Value = json_body(invoices_res).await;
        assert_eq!(invoices_body[0]["status"], "pendiente");
    }

    #[tokio::test]
    async fn payment_mutation_requires_admin_and_valid_status() {
        let app = test_app().await;
        let invalid_status = Request::builder()
            .uri("/api/invoices/INV-ACME-001/payments")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"status":"desconocido","idempotency_key":"PAY-BAD-001"}"#,
            ))
            .unwrap();
        let res = app.clone().oneshot(invalid_status).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let analyst = Request::builder()
            .uri("/api/invoices/INV-ACME-001/payments")
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ANALYST")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"status":"confirmado","idempotency_key":"PAY-BAD-002"}"#,
            ))
            .unwrap();
        let res = app.oneshot(analyst).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn customer_portal_shows_plan_invoices_and_operational_role() {
        let app = test_app().await;
        let res = app
            .clone()
            .oneshot(acme_request("/api/portal"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = json_body(res).await;
        assert_eq!(body["company"]["id"], "ACME-001");
        assert_eq!(body["user"]["role"], "analista");
        assert_eq!(body["subscriptions"][0]["plan"], "SENTINEL-LEDGER-PILOT");
        assert_eq!(body["subscriptions"][0]["seats"], 10);
        assert_eq!(body["invoices"][0]["id"], "INV-ACME-001");
        assert_eq!(body["access_enabled"], true);
        assert!(body["sentinel_url"]
            .as_str()
            .unwrap()
            .contains("USR-ACME-ANALYST"));
    }

    #[tokio::test]
    async fn customer_portal_html_respects_tenant() {
        let app = test_app().await;
        let req = Request::builder()
            .uri("/portal?company=ACME-001&user=USR-ACME-ANALYST")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(html.contains("Portal del cliente"));
        assert!(html.contains("SENTINEL-LEDGER-PILOT"));
        assert!(html.contains("INV-ACME-001"));
    }

    #[tokio::test]
    async fn customer_portal_requires_matching_identity() {
        let app = test_app().await;
        let missing = Request::builder()
            .uri("/api/portal")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(missing).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    fn admin_request_with_body(uri: &str, body: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .method("POST")
            .header("x-sentinel-company", "ACME-001")
            .header("x-sentinel-user", "USR-ACME-ADMIN")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn integral_subscription_and_payment_flow() {
        let app = test_app().await;

        let initial = app
            .clone()
            .oneshot(acme_request("/api/access"))
            .await
            .unwrap();
        let initial_body: Value = json_body(initial).await;
        assert_eq!(initial_body["access_enabled"], true);

        let cancel = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/subscriptions/ACME-001/action",
                r#"{"action":"cancelar"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(cancel.status(), StatusCode::OK);

        let activate = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/subscriptions/ACME-001/action",
                r#"{"action":"activar","seats":5}"#,
            ))
            .await
            .unwrap();
        assert_eq!(activate.status(), StatusCode::OK);
        let activate_body: Value = json_body(activate).await;
        assert_eq!(activate_body["status"], "activa");
        assert_eq!(activate_body["seats"], 5);

        let confirm = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/invoices/INV-ACME-001/payments",
                r#"{"status":"confirmado","idempotency_key":"INTEGRAL-PAY-001"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(confirm.status(), StatusCode::OK);

        let duplicate = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/invoices/INV-ACME-001/payments",
                r#"{"status":"fallido","idempotency_key":"INTEGRAL-PAY-001"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(duplicate.status(), StatusCode::OK);
        let duplicate_body: Value = json_body(duplicate).await;
        assert_eq!(duplicate_body["status"], "confirmado");

        let renew = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/subscriptions/ACME-001/action",
                r#"{"action":"renovar"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(renew.status(), StatusCode::OK);

        let final_cancel = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/subscriptions/ACME-001/action",
                r#"{"action":"cancelar"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(final_cancel.status(), StatusCode::OK);
        let final_cancel_body: Value = json_body(final_cancel).await;
        assert_eq!(final_cancel_body["access_enabled"], false);

        let invoice_res = app
            .clone()
            .oneshot(acme_request("/api/invoices"))
            .await
            .unwrap();
        let invoice_body: Value = json_body(invoice_res).await;
        assert_eq!(invoice_body[0]["status"], "pagada");

        let events_res = app
            .oneshot(acme_request("/api/payment-events"))
            .await
            .unwrap();
        let events_body: Value = json_body(events_res).await;
        assert_eq!(events_body.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn integral_flow_reports_communication_failures() {
        let app = test_app().await;

        let unknown_invoice = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/invoices/INV-NOPE/payments",
                r#"{"status":"confirmado","idempotency_key":"INTEGRAL-NOPE"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(unknown_invoice.status(), StatusCode::NOT_FOUND);

        let invalid_status = app
            .clone()
            .oneshot(admin_request_with_body(
                "/api/invoices/INV-ACME-001/payments",
                r#"{"status":"desconocido","idempotency_key":"INTEGRAL-BAD"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(invalid_status.status(), StatusCode::BAD_REQUEST);

        let mismatched_tenant = app
            .oneshot(
                Request::builder()
                    .uri("/api/subscriptions/GLOBAL-002/action")
                    .method("POST")
                    .header("x-sentinel-company", "ACME-001")
                    .header("x-sentinel-user", "USR-ACME-ADMIN")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"action":"cancelar"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatched_tenant.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn launch_review_is_blocked_not_approved() {
        let review = include_str!("../../docs/LANZAMIENTO.md");
        assert!(review.contains("lanzamiento permanece bloqueado"));
        assert!(review.contains("Sin ejecución sobre"));
        assert!(review.contains("Sin autenticación de producción"));
        assert!(review.contains("Procedimiento ante fallos"));
    }
}
