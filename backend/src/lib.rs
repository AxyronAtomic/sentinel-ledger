use axum::{
    extract::{Path, Query},
    http::{HeaderMap, StatusCode},
    response::{Html, Json},
    routing::get,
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
        ];

        Self {
            incidents,
            evidences,
            reviews,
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
        Some(IncidentDetail {
            incident,
            evidences,
            reviews,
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
        Some(IncidentDetail {
            incident,
            evidences,
            reviews,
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
        // HTML UI
        .route("/", get(incidents_page_handler))
        .route("/incident/:id", get(incident_detail_handler))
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
}
