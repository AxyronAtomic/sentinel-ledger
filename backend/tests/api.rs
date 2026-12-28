use axum::body::{to_bytes, Body};
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use backend::{
    app,
    config::{Config, StripeConfig},
    db::{pools, seed},
    services::stripe::sign_webhook_payload,
    AppState,
};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;
use uuid::Uuid;

fn base_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_else(|_| {
            "postgresql://sentinel:sentinel@127.0.0.1:5432/sentinel_test".to_string()
        })
}

fn config_with(database_url: String) -> Config {
    Config {
        production: false,
        environment: "test".to_string(),
        addr: "127.0.0.1:0".to_string(),
        database_url,
        jwt_secret: "test_secret_sentinel_ledger_0123456789abcdef".to_string(),
        jwt_expires_secs: 3600,
        jwt_refresh_expires_secs: 86400,
        stripe: None,
        base_url: "http://localhost:3000".to_string(),
        legacy_tenant_headers: true,
        seed_demo_data: false,
        log_json: false,
        redis_url: None,
        expose_reset_links: true,
    }
}

async fn test_state_with(config: Config) -> AppState {
    let url = base_url();
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("PostgreSQL de pruebas disponible (TEST_DATABASE_URL o DATABASE_URL)");
    let schema = format!("test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&admin)
        .await
        .expect("crear schema de prueba");
    let pool = pools::create_pool_with_schema(&url, &schema)
        .await
        .expect("conectar al schema de prueba");
    pools::run_migrations(&pool).await.expect("migraciones");
    seed::seed_demo_data(&pool).await.expect("seed demo");
    AppState::new(pool, config)
}

async fn test_state() -> AppState {
    let url = base_url();
    test_state_with(config_with(url)).await
}

async fn json_body(res: Response<Body>) -> Value {
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn body_text(res: Response<Body>) -> String {
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn request(
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Request<Body> {
    let mut builder = Request::builder().uri(uri).method(method);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

fn acme(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    request(
        method,
        uri,
        &[
            ("x-sentinel-company", "ACME-001"),
            ("x-sentinel-user", "USR-ACME-ANALYST"),
        ],
        body,
    )
}

fn acme_admin(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    request(
        method,
        uri,
        &[
            ("x-sentinel-company", "ACME-001"),
            ("x-sentinel-user", "USR-ACME-ADMIN"),
        ],
        body,
    )
}

fn acme_approver(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    request(
        method,
        uri,
        &[
            ("x-sentinel-company", "ACME-001"),
            ("x-sentinel-user", "USR-ACME-APPROVER"),
        ],
        body,
    )
}

fn global_viewer(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    request(
        method,
        uri,
        &[
            ("x-sentinel-company", "GLOBAL-002"),
            ("x-sentinel-user", "USR-GLOBAL-VIEWER"),
        ],
        body,
    )
}

fn bearer(token: &str) -> Vec<(&'static str, String)> {
    vec![("authorization", format!("Bearer {token}"))]
}

async fn register_user(app: &Router, email: &str) -> Value {
    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/register",
            &[],
            Some(json!({
                "email": email,
                "password": "Segura123!",
                "name": "Nuevo Usuario",
                "company_name": "Empresa Nueva"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    json_body(res).await
}

async fn send_with_headers(
    app: &Router,
    method: &str,
    uri: &str,
    headers: Vec<(&'static str, String)>,
    body: Option<Value>,
) -> Response<Body> {
    let mut builder = Request::builder().uri(uri).method(method);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let request = match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    app.clone().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn demo_endpoints_read_from_postgres_and_isolate_tenants() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    let ids: Vec<&str> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|incident| incident["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["INC-002", "INC-001"]);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let detail = json_body(res).await;
    assert_eq!(detail["incident"]["id"], "INC-001");
    assert!(!detail["evidences"].as_array().unwrap().is_empty());
    assert!(!detail["reviews"].as_array().unwrap().is_empty());

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-003", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let res = app
        .clone()
        .oneshot(global_viewer("GET", "/api/incidents", None))
        .await
        .unwrap();
    let global = json_body(res).await;
    assert_eq!(global.as_array().unwrap().len(), 1);
    assert_eq!(global[0]["id"], "INC-003");

    let res = app
        .clone()
        .oneshot(request("GET", "/api/incidents", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let mismatched = request(
        "GET",
        "/api/incidents",
        &[
            ("x-sentinel-company", "GLOBAL-002"),
            ("x-sentinel-user", "USR-ACME-ANALYST"),
        ],
        None,
    );
    let res = app.oneshot(mismatched).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn reviews_analysis_evaluation_and_catalog_work() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/reviews/pending", None))
        .await
        .unwrap();
    let pending = json_body(res).await;
    assert!(!pending.as_array().unwrap().is_empty());
    assert!(!pending
        .as_array()
        .unwrap()
        .iter()
        .any(|review| review["status"] == "completada"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/analysis", None))
        .await
        .unwrap();
    let analysis = json_body(res).await;
    assert_eq!(analysis["status"], "disponible");
    assert!(analysis["facts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|claim| !claim["evidence_ids"].as_array().unwrap().is_empty()));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/evaluation", None))
        .await
        .unwrap();
    let report = json_body(res).await;
    assert_eq!(report["status"], "aprobado_para_demo");
    assert_eq!(report["false_positive_count"], 0);
    assert_eq!(report["omitted_count"], 0);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/catalog", None))
        .await
        .unwrap();
    let catalog = json_body(res).await;
    assert_eq!(catalog[0]["sku"], "SENTINEL-LEDGER-EQUIPO");
    assert_eq!(catalog[0]["monthly_price_usd"], 99.0);
    assert_eq!(catalog[0]["annual_price_usd"], 990.0);
    assert_eq!(catalog[0]["cyber_core_required"], false);
    assert_eq!(catalog[2]["sku"], "SENTINEL-LEDGER-CORPORATIVO");
    assert_eq!(catalog[2]["monthly_price_usd"], 799.0);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/context", None))
        .await
        .unwrap();
    let context = json_body(res).await;
    assert_eq!(context["company"]["id"], "ACME-001");
    assert_eq!(context["user"]["role"], "analista");
}

#[tokio::test]
async fn decisions_are_persisted_isolated_and_exported() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Evidencia suficiente",
                "evidence_ids": ["EV-001", "EV-002"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let decision = json_body(res).await;
    assert_eq!(decision["action"], "confirmar");
    assert_eq!(decision["author_id"], "USR-ACME-ANALYST");
    assert_eq!(decision["evidence_ids"][1], "EV-002");

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/decisions", None))
        .await
        .unwrap();
    let list = json_body(res).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/decisions/export.csv", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csv = body_text(res).await;
    assert!(csv.contains("Evidencia suficiente"));
    assert!(csv.contains("EV-001;EV-002"));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "descartar",
                "reason": "",
                "evidence_ids": ["EV-003"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(global_viewer(
            "POST",
            "/api/incidents/INC-003/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Revisado",
                "evidence_ids": ["EV-004"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .oneshot(acme("GET", "/api/context", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn proposal_decisions_require_admin_and_are_single_use() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/proposals/PROP-001/decisions",
            Some(json!({"action": "aprobar", "reason": "Revisión completa"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/proposals/PROP-001/decisions",
            Some(json!({"action": "aprobar", "reason": "Revisión completa"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["action"], "aprobar");
    assert_eq!(body["proposal_id"], "PROP-001");
    assert_eq!(body["author_name"], "Administrador ACME");

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/proposals/PROP-001/decisions",
            Some(json!({"action": "rechazar", "reason": "Segundo intento"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/approvals", None))
        .await
        .unwrap();
    let approvals = json_body(res).await;
    assert_eq!(approvals.as_array().unwrap().len(), 1);

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/proposals/PROP-001/decisions",
            &[
                ("x-sentinel-company", "GLOBAL-002"),
                ("x-sentinel-user", "USR-GLOBAL-VIEWER"),
            ],
            Some(json!({"action": "aprobar", "reason": "No corresponde"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn roles_granulares_aprobador_y_gestion_de_usuarios() {
    let state = test_state().await;
    let app = app(state);

    // Un aprobador puede decidir propuestas, pero no operar incidentes ni facturación.
    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            "/api/proposals/PROP-001/decisions",
            Some(json!({"action": "aprobar", "reason": "Aprobado por separación de funciones"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["author_name"], "Aprobador ACME");

    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "No debería poder",
                "evidence_ids": ["EV-001"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            "/api/subscriptions/ACME-001/action",
            Some(json!({"action": "activar", "seats": 5})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_approver("GET", "/api/users", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Solo el administrador lista usuarios y cambia roles.
    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/users", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let users = json_body(res).await;
    assert!(users
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["email"] == "aprobador@acme.test" && u["role"] == "aprobador"));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ANALYST/role",
            Some(json!({"role": "aprobador"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["role"], "aprobador");

    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ANALYST/role",
            Some(json!({"role": "superadmin"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // No se puede degradar al último administrador de la empresa.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ADMIN/role",
            Some(json!({"role": "analista"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // No se puede modificar un usuario de otra empresa.
    let res = app
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-GLOBAL-VIEWER/role",
            Some(json!({"role": "administrador"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn export_escapes_csv_formulas_and_generates_valid_xlsx() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "=HYPERLINK(\"http://malicioso.test\")",
                "evidence_ids": ["EV-001"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/decisions/export.csv", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csv = body_text(res).await;
    assert!(csv.starts_with('\u{FEFF}'));
    assert!(
        csv.contains("\"'=HYPERLINK(\"\"http://malicioso.test\"\")\""),
        "csv sin neutralizar fórmula: {csv}"
    );

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/decisions/export.xlsx", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("content-type").unwrap(),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    );
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    assert!(bytes.len() > 100);
    assert_eq!(&bytes[..4], b"PK\x03\x04", "xlsx debe ser un ZIP válido");
}

#[tokio::test]
async fn subscription_and_payment_flow_is_persistent_and_idempotent() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/subscriptions/ACME-001/action",
            Some(json!({"action": "cancelar"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cancelled = json_body(res).await;
    assert_eq!(cancelled["status"], "cancelada");
    assert_eq!(cancelled["access_enabled"], false);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/access", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["access_enabled"], false);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/subscriptions/ACME-001/action",
            Some(json!({"action": "activar", "seats": 5})),
        ))
        .await
        .unwrap();
    let activated = json_body(res).await;
    assert_eq!(activated["status"], "activa");
    assert_eq!(activated["seats"], 5);
    assert_eq!(activated["access_enabled"], true);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/subscriptions/ACME-001/action",
            Some(json!({"action": "plazas", "seats": 0})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/invoices/INV-ACME-001/payments",
            Some(json!({"status": "confirmado", "idempotency_key": "PAY-TEST-001"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["status"], "confirmado");

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/invoices/INV-ACME-001/payments",
            Some(json!({"status": "fallido", "idempotency_key": "PAY-TEST-001"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["status"], "confirmado");

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/invoices", None))
        .await
        .unwrap();
    let invoices = json_body(res).await;
    assert_eq!(invoices[0]["status"], "pagada");

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/payment-events", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 1);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/portal", None))
        .await
        .unwrap();
    let portal = json_body(res).await;
    assert_eq!(portal["company"]["id"], "ACME-001");
    assert_eq!(portal["invoices"][0]["id"], "INV-ACME-001");
    assert_eq!(portal["access_enabled"], true);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/invoices/INV-ACME-001/payments",
            Some(json!({"status": "desconocido", "idempotency_key": "PAY-BAD"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .oneshot(acme_admin(
            "POST",
            "/api/invoices/INV-NOPE/payments",
            Some(json!({"status": "confirmado", "idempotency_key": "PAY-NOPE"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn register_login_refresh_and_me_work_with_jwt() {
    let state = test_state().await;
    let app = app(state.clone());

    let auth = register_user(&app, "nuevo@example.com").await;
    assert_eq!(auth["user"]["email"], "nuevo@example.com");
    assert_eq!(auth["user"]["role"], "administrador");
    let access_token = auth["access_token"].as_str().unwrap().to_string();
    let refresh_token = auth["refresh_token"].as_str().unwrap().to_string();

    let res = send_with_headers(&app, "GET", "/api/users/me", bearer(&access_token), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let me = json_body(res).await;
    assert_eq!(me["email"], "nuevo@example.com");
    assert_eq!(me["company"]["name"], "Empresa Nueva");

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/refresh",
        vec![],
        Some(json!({"refresh_token": refresh_token})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let refreshed = json_body(res).await;
    let new_access = refreshed["access_token"].as_str().unwrap().to_string();
    let new_refresh = refreshed["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(new_refresh, refresh_token);

    // El refresh token anterior queda revocado.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/refresh",
        vec![],
        Some(json!({"refresh_token": refresh_token})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = send_with_headers(&app, "GET", "/api/incidents", bearer(&new_access), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 0);

    // Login de usuario demo sembrado.
    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[],
            Some(json!({"email": "admin@acme.test", "password": "DemoPass123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let login = json_body(res).await;
    assert_eq!(login["user"]["id"], "USR-ACME-ADMIN");

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[],
            Some(json!({"email": "admin@acme.test", "password": "incorrecta"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Contraseña almacenada con bcrypt, nunca en claro.
    let stored_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM users WHERE email = 'nuevo@example.com'")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(stored_hash.starts_with("$2"));
    assert_ne!(stored_hash, "Segura123!");
}

#[tokio::test]
async fn registration_validates_input_and_rejects_duplicate_email() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/register",
            &[],
            Some(json!({"email": "no-es-email", "password": "Segura123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/register",
            &[],
            Some(json!({"email": "corta@example.com", "password": "123"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let _ = register_user(&app, "duplicado@example.com").await;
    let res = app
        .oneshot(request(
            "POST",
            "/api/auth/register",
            &[],
            Some(json!({"email": "duplicado@example.com", "password": "Segura123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn authenticated_user_can_create_and_read_real_incident_data() {
    let state = test_state().await;
    let app = app(state);

    let auth = register_user(&app, "soc@example.com").await;
    let token = auth["access_token"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "POST",
        "/api/incidents",
        bearer(&token),
        Some(json!({
            "title": "Incidente real",
            "severity": "alta",
            "summary": "Detectado en entorno del cliente"
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let incident = json_body(res).await;
    let incident_id = incident["id"].as_str().unwrap().to_string();
    assert_eq!(incident["company_id"], auth["user"]["company_id"]);

    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/incidents/{incident_id}/evidences"),
        bearer(&token),
        Some(json!({
            "kind": "log",
            "description": "Evidencia real",
            "content": "contenido persistido"
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let evidence = json_body(res).await;
    let evidence_id = evidence["id"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/incidents/{incident_id}/reviews"),
        bearer(&token),
        Some(json!({"status": "pendiente", "notes": "Revisar logs"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/incidents/{incident_id}/decisions"),
        bearer(&token),
        Some(json!({
            "action": "confirmar",
            "reason": "Revisión completada",
            "evidence_ids": [evidence_id]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = send_with_headers(
        &app,
        "GET",
        &format!("/api/incidents/{incident_id}"),
        bearer(&token),
        None,
    )
    .await;
    let detail = json_body(res).await;
    assert_eq!(detail["evidences"].as_array().unwrap().len(), 1);
    assert_eq!(detail["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(detail["decisions"].as_array().unwrap().len(), 1);
    assert_eq!(detail["analysis"]["facts"].as_array().unwrap().len(), 0);

    // Aislamiento: un usuario de otra empresa no ve el incidente.
    let res = app
        .clone()
        .oneshot(acme("GET", &format!("/api/incidents/{incident_id}"), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn api_keys_authenticate_and_can_be_revoked() {
    let state = test_state().await;
    let app = app(state);

    let auth = register_user(&app, "keys@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "POST",
        "/api/keys",
        bearer(&access),
        Some(json!({"name": "Integración CI"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    let raw_key = created["key"].as_str().unwrap().to_string();
    let key_id = created["id"].as_str().unwrap().to_string();
    assert!(raw_key.starts_with("sl_"));
    assert!(created["key_hash"].is_null());

    let res = send_with_headers(
        &app,
        "GET",
        "/api/incidents",
        vec![("authorization", format!("Bearer {raw_key}"))],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = send_with_headers(&app, "GET", "/api/keys", bearer(&access), None).await;
    let keys = json_body(res).await;
    assert_eq!(keys.as_array().unwrap().len(), 1);

    let res = send_with_headers(
        &app,
        "DELETE",
        &format!("/api/keys/{key_id}"),
        bearer(&access),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = send_with_headers(
        &app,
        "GET",
        "/api/incidents",
        vec![("authorization", format!("Bearer {raw_key}"))],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn middleware_can_refresh_near_expiry_tokens() {
    let url = base_url();
    let mut config = config_with(url);
    config.jwt_expires_secs = 60;
    let state = test_state_with(config).await;
    let app = app(state);

    let auth = register_user(&app, "refresh@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();
    let refresh = auth["refresh_token"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "GET",
        "/api/users/me",
        vec![
            ("authorization", format!("Bearer {access}")),
            ("x-refresh-token", refresh),
        ],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().contains_key("x-access-token"));
    assert!(res.headers().contains_key("x-refresh-token"));
}

#[tokio::test]
async fn stripe_webhook_updates_invoice_intent_and_subscription() {
    let url = base_url();
    let mut config = config_with(url);
    config.stripe = Some(StripeConfig {
        secret_key: "sk_test_mock".to_string(),
        webhook_secret: "whsec_test_secret".to_string(),
        product_id: Some("prod_test".to_string()),
        price_id: Some("price_test".to_string()),
        api_base: "http://127.0.0.1:1".to_string(),
    });
    let state = test_state_with(config).await;
    let app = app(state);

    // Cancelamos primero para comprobar que el pago reactiva el acceso.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/subscriptions/ACME-001/action",
            Some(json!({"action": "cancelar"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let event = json!({
        "id": "evt_invoice_paid_1",
        "type": "invoice.paid",
        "data": {
            "object": {
                "id": "in_stripe_inv_1",
                "customer": "cus_mock",
                "subscription": "sub_mock",
                "amount_paid": 50000,
                "amount_due": 50000,
                "currency": "usd",
                "payment_intent": "pi_mock_1",
                "metadata": {"company_id": "ACME-001"}
            }
        }
    });
    let payload = serde_json::to_vec(&event).unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let signature = sign_webhook_payload("whsec_test_secret", timestamp, &payload);

    let invalid = request(
        "POST",
        "/api/stripe/webhooks",
        &[("stripe-signature", "t=1,v1=deadbeef")],
        None,
    );
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stripe/webhooks")
                .method("POST")
                .header("stripe-signature", "t=1,v1=deadbeef")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let _ = invalid;

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stripe/webhooks")
                .method("POST")
                .header("stripe-signature", signature.clone())
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["received"], true);

    // Reenvío idempotente del mismo evento.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stripe/webhooks")
                .method("POST")
                .header("stripe-signature", signature)
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["duplicate"], true);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/invoices", None))
        .await
        .unwrap();
    let invoices = json_body(res).await;
    assert_eq!(invoices.as_array().unwrap().len(), 2);
    assert!(invoices
        .as_array()
        .unwrap()
        .iter()
        .any(|invoice| invoice["status"] == "pagada" && invoice["amount_usd"] == 500));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/payment-intents", None))
        .await
        .unwrap();
    let intents = json_body(res).await;
    assert_eq!(intents.as_array().unwrap().len(), 1);
    assert_eq!(intents[0]["stripe_intent_id"], "pi_mock_1");
    assert_eq!(intents[0]["status"], "succeeded");

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/access", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["access_enabled"], true);
}

#[tokio::test]
async fn stripe_checkout_uses_customer_metadata_and_mock_endpoint() {
    let calls: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_calls = calls.clone();
    let mock_app = Router::new()
        .route(
            "/v1/customers",
            axum::routing::post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    let mock_calls = mock_calls.clone();
                    async move {
                        mock_calls
                            .lock()
                            .unwrap()
                            .push(("/v1/customers".to_string(), body));
                        axum::Json(json!({"id": "cus_created_123"}))
                    }
                }
            }),
        )
        .route(
            "/v1/checkout/sessions",
            axum::routing::post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    let mock_calls = mock_calls.clone();
                    async move {
                        mock_calls
                            .lock()
                            .unwrap()
                            .push(("/v1/checkout/sessions".to_string(), body));
                        axum::Json(json!({
                            "id": "cs_test_123",
                            "url": "https://checkout.stripe.test/session/cs_test_123"
                        }))
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let url = base_url();
    let mut config = config_with(url);
    config.stripe = Some(StripeConfig {
        secret_key: "sk_test_mock".to_string(),
        webhook_secret: "whsec_test_secret".to_string(),
        product_id: Some("prod_test".to_string()),
        price_id: Some("price_test".to_string()),
        api_base: format!("http://{addr}"),
    });
    let state = test_state_with(config).await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/billing/checkout", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["id"], "cs_test_123");
    assert_eq!(
        body["url"],
        "https://checkout.stripe.test/session/cs_test_123"
    );

    let recorded = calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert!(recorded[0].1.contains("metadata%5Bcompany_id%5D=ACME-001"));
    assert!(recorded[1]
        .1
        .contains("line_items%5B0%5D%5Bprice%5D=price_test"));
    assert!(recorded[1].1.contains("customer=cus_created_123"));
    assert!(recorded[1].1.contains("mode=subscription"));

    let stored: Option<String> =
        sqlx::query_scalar("SELECT stripe_customer_id FROM companies WHERE id = 'ACME-001'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored.as_deref(), Some("cus_created_123"));

    // Segunda llamada reutiliza el cliente guardado.
    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/billing/checkout", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let recorded = calls.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    assert!(recorded.last().unwrap().0 == "/v1/checkout/sessions");
}

#[tokio::test]
async fn stripe_checkout_works_against_stripe_mock_service() {
    let Ok(stripe_mock_url) = std::env::var("STRIPE_MOCK_URL") else {
        eprintln!("STRIPE_MOCK_URL no definido; se omite la prueba con stripe-mock");
        return;
    };
    let url = base_url();
    let mut config = config_with(url);
    config.stripe = Some(StripeConfig {
        secret_key: "sk_test_mock".to_string(),
        webhook_secret: "whsec_test_secret".to_string(),
        product_id: Some("prod_mock".to_string()),
        price_id: Some("price_mock".to_string()),
        api_base: stripe_mock_url,
    });
    let state = test_state_with(config).await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/billing/checkout", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    let session_id = body["id"].as_str().expect("id de sesión de checkout");
    assert!(
        session_id.starts_with("cs_"),
        "id de sesión inesperado: {session_id}"
    );

    let stored: Option<String> =
        sqlx::query_scalar("SELECT stripe_customer_id FROM companies WHERE id = 'ACME-001'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let customer_id = stored.expect("stripe_customer_id persistido");
    assert!(customer_id.starts_with("cus_"));

    // La segunda llamada reutiliza el cliente guardado contra stripe-mock.
    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/billing/checkout", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let stored_again: Option<String> =
        sqlx::query_scalar("SELECT stripe_customer_id FROM companies WHERE id = 'ACME-001'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_again.as_deref(), Some(customer_id.as_str()));

    // Checkout multi-plan con price_data recurrente contra stripe-mock.
    let res = app
        .oneshot(acme_admin(
            "POST",
            "/api/billing/checkout",
            Some(json!({"plan": "empresa", "billing_cycle": "monthly"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let plan_body = json_body(res).await;
    assert_eq!(plan_body["plan"], "SENTINEL-LEDGER-EMPRESA");
    assert_eq!(plan_body["billing_cycle"], "monthly");
    assert!(plan_body["id"].as_str().unwrap().starts_with("cs_"));
}

#[tokio::test]
async fn siem_edr_integration_ingests_idempotently_with_api_key() {
    let state = test_state().await;
    let app = app(state);

    let auth = register_user(&app, "integracion@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();
    // El primer usuario registrado en una empresa nueva es administrador.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/keys",
        bearer(&access),
        Some(json!({"name": "SIEM EDR"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let key = json_body(res).await["key"].as_str().unwrap().to_string();
    let headers = vec![("authorization", format!("Bearer {key}"))];

    let event = json!({
        "source": "CrowdStrike-EDR",
        "external_id": "alert-2026-001",
        "title": "Detección de proceso sospechoso",
        "severity": "high",
        "summary": "El EDR bloqueó la ejecución de un binario no firmado en un servidor.",
        "evidence": {
            "kind": "edr",
            "description": "Alerta original del EDR",
            "content": "Host SRV-01; proceso powershell.exe; acción bloqueada."
        }
    });
    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/events",
        headers.clone(),
        Some(event.clone()),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    assert_eq!(created["duplicate"], false);
    assert_eq!(created["source"], "crowdstrike-edr");
    let incident_id = created["incident_id"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "GET",
        &format!("/api/incidents/{incident_id}"),
        headers.clone(),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let detail = json_body(res).await;
    assert_eq!(detail["incident"]["severity"], "alta");
    assert_eq!(detail["incident"]["status"], "abierto");
    assert_eq!(detail["evidences"][0]["kind"], "edr");

    // Reenvío del mismo evento: idempotente, no duplica incidente.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/events",
        headers.clone(),
        Some(event),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let duplicate = json_body(res).await;
    assert_eq!(duplicate["duplicate"], true);
    assert_eq!(duplicate["incident_id"], incident_id);

    let res = send_with_headers(&app, "GET", "/api/integrations/events", headers, None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["events"].as_array().unwrap().len(), 1);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/events",
        bearer(&access),
        Some(json!({
            "source": "fuente inválida!",
            "external_id": "x",
            "title": "x",
            "severity": "low",
            "summary": "x"
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn pages_health_and_prometheus_metrics_are_available() {
    let state = test_state().await;
    let app = app(state);

    // Las páginas ya no resuelven el tenant por query params ni incrustan datos.
    let res = app
        .clone()
        .oneshot(request(
            "GET",
            "/?company=ACME-001&user=USR-ACME-ANALYST",
            &[],
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        res.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert!(res
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));
    let csp = res
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!csp.contains("unsafe-inline"));
    let html = body_text(res).await;
    assert!(html.contains("/static/auth.js"));
    assert!(html.contains("/static/incidents.js"));
    assert!(html.contains("/portal"));
    assert!(!html.contains("INC-001"));
    assert!(!html.contains("INC-003"));

    let res = app
        .clone()
        .oneshot(request(
            "GET",
            "/incident/INC-001?company=ACME-001&user=USR-ACME-ANALYST",
            &[],
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let detail_html = body_text(res).await;
    assert!(detail_html.contains("Cargando detalle"));
    assert!(!detail_html.contains("EV-001"));

    let res = app
        .clone()
        .oneshot(request(
            "GET",
            "/portal?company=ACME-001&user=USR-ACME-ANALYST",
            &[],
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let portal_html = body_text(res).await;
    assert!(portal_html.contains("Portal del cliente"));
    assert!(!portal_html.contains("INV-ACME-001"));

    let res = app
        .clone()
        .oneshot(request("GET", "/login", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let login_html = body_text(res).await;
    assert!(login_html.contains("Iniciar sesión"));
    assert!(login_html.contains("id=\"login-form\""));
    assert!(login_html.contains("/static/login.js"));

    let res = app
        .clone()
        .oneshot(request("GET", "/static/auth.js", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("javascript"));
    assert_eq!(
        res.headers().get("cache-control").unwrap(),
        "public, max-age=3600"
    );

    let res = app
        .clone()
        .oneshot(request("GET", "/static/styles.css", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/css"));

    let res = app
        .clone()
        .oneshot(request("GET", "/static/no-existe.js", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let res = app
        .clone()
        .oneshot(request("GET", "/comercial", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(request("GET", "/health", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let health = json_body(res).await;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["database"], "ok");

    let res = app
        .oneshot(request("GET", "/metrics", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let metrics = body_text(res).await;
    assert!(metrics.contains("sentinel_http_requests_total"));
    assert!(metrics.contains("sentinel_http_request_duration_seconds"));
    assert!(metrics.contains("sentinel_db_up"));
}

#[tokio::test]
async fn legacy_headers_can_be_disabled_for_production_mode() {
    let url = base_url();
    let mut config = config_with(url);
    config.legacy_tenant_headers = false;
    let state = test_state_with(config).await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let auth = register_user(&app, "prod@example.com").await;
    let token = auth["access_token"].as_str().unwrap().to_string();
    let res = send_with_headers(&app, "GET", "/api/incidents", bearer(&token), None).await;
    assert_eq!(res.status(), StatusCode::OK);
}

fn cookie_value(set_cookies: &[String], name: &str) -> String {
    let prefix = format!("{name}=");
    set_cookies
        .iter()
        .find_map(|cookie| {
            cookie
                .split(';')
                .next()
                .and_then(|pair| pair.strip_prefix(&prefix))
                .map(str::to_string)
        })
        .expect("cookie presente")
}

#[tokio::test]
async fn httponly_cookie_session_requires_csrf_for_mutations() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[],
            Some(json!({"email": "admin@acme.test", "password": "DemoPass123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let set_cookies: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    let access_cookie = set_cookies
        .iter()
        .find(|cookie| cookie.starts_with("sentinel_access="))
        .expect("cookie de acceso");
    assert!(access_cookie.contains("HttpOnly"));
    assert!(access_cookie.contains("SameSite=Lax"));
    let refresh_cookie = set_cookies
        .iter()
        .find(|cookie| cookie.starts_with("sentinel_refresh="))
        .expect("cookie de refresh");
    assert!(refresh_cookie.contains("HttpOnly"));
    assert!(refresh_cookie.contains("SameSite=Strict"));
    assert!(refresh_cookie.contains("Path=/api"));
    let csrf_cookie = set_cookies
        .iter()
        .find(|cookie| cookie.starts_with("sentinel_csrf="))
        .expect("cookie CSRF");
    assert!(!csrf_cookie.contains("HttpOnly"));

    let access = cookie_value(&set_cookies, "sentinel_access");
    let csrf = cookie_value(&set_cookies, "sentinel_csrf");
    let cookie_header = format!("sentinel_access={access}; sentinel_csrf={csrf}");

    let res = send_with_headers(
        &app,
        "GET",
        "/api/users/me",
        vec![("cookie", cookie_header.clone())],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let payload = json!({
        "title": "Incidente CSRF",
        "severity": "media",
        "summary": "Prueba de protección CSRF"
    });
    let res = send_with_headers(
        &app,
        "POST",
        "/api/incidents",
        vec![("cookie", cookie_header.clone())],
        Some(payload.clone()),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/incidents",
        vec![("cookie", cookie_header), ("x-csrf-token", csrf)],
        Some(payload),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn cookie_refresh_and_logout_validate_csrf_and_origin() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[("origin", "https://evil.example")],
            Some(json!({"email": "admin@acme.test", "password": "DemoPass123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[],
            Some(json!({"email": "admin@acme.test", "password": "DemoPass123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let set_cookies: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    let refresh = cookie_value(&set_cookies, "sentinel_refresh");
    let csrf = cookie_value(&set_cookies, "sentinel_csrf");
    let cookie_header = format!("sentinel_refresh={refresh}; sentinel_csrf={csrf}");

    // El middleware renueva la sesión usando la cookie de refresh (solo en /api).
    let res = send_with_headers(
        &app,
        "GET",
        "/api/users/me",
        vec![("cookie", cookie_header.clone())],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let rotated: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    assert!(rotated
        .iter()
        .any(|value| value.starts_with("sentinel_access=")));
    let refresh = cookie_value(&rotated, "sentinel_refresh");
    let csrf = cookie_value(&rotated, "sentinel_csrf");
    let cookie_header = format!("sentinel_refresh={refresh}; sentinel_csrf={csrf}");

    // Un POST sin cabecera CSRF no puede usar la cookie de refresh.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/refresh",
        vec![("cookie", cookie_header.clone())],
        Some(json!({})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/refresh",
        vec![("cookie", cookie_header), ("x-csrf-token", csrf.clone())],
        Some(json!({})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let rotated: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect();
    let refresh = cookie_value(&rotated, "sentinel_refresh");
    let csrf = cookie_value(&rotated, "sentinel_csrf");
    let cookie_header = format!("sentinel_refresh={refresh}; sentinel_csrf={csrf}");

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/logout",
        vec![("cookie", cookie_header), ("x-csrf-token", csrf)],
        Some(json!({})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|value| value.to_str().unwrap().contains("Max-Age=0")));
}

#[tokio::test]
async fn redis_rate_limiter_shares_state_between_instances() {
    let Ok(redis_url) = std::env::var("REDIS_URL") else {
        eprintln!("REDIS_URL no definido; se omite la prueba del rate limiter con Redis");
        return;
    };
    let url = base_url();
    let mut config = config_with(url);
    config.redis_url = Some(redis_url);
    let app_a = app(test_state_with(config.clone()).await);
    let app_b = app(test_state_with(config).await);
    let client = format!("test-{}", Uuid::new_v4().simple());
    let body = Some(json!({"email": "no-es-email", "password": "x"}));

    for _ in 0..30 {
        let res = app_a
            .clone()
            .oneshot(request(
                "POST",
                "/api/auth/login",
                &[("x-forwarded-for", &client)],
                body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
    // La segunda instancia comparte el contador en Redis y bloquea igualmente.
    let res = app_b
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[("x-forwarded-for", &client)],
            body,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn auth_endpoints_are_rate_limited_per_client() {
    let state = test_state().await;
    let app = app(state);
    let body = Some(json!({"email": "no-es-email", "password": "x"}));

    for _ in 0..30 {
        let res = app
            .clone()
            .oneshot(request(
                "POST",
                "/api/auth/login",
                &[("x-forwarded-for", "203.0.113.10")],
                body.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[("x-forwarded-for", "203.0.113.10")],
            body.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);

    // Otro cliente no queda bloqueado por el primero.
    let res = app
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[("x-forwarded-for", "203.0.113.11")],
            body,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn checkout_supports_plans_and_billing_cycles() {
    let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_calls = calls.clone();
    let mock_app = Router::new()
        .route(
            "/v1/customers",
            axum::routing::post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    mock_calls.lock().unwrap().push(body);
                    async move { axum::Json(json!({"id": "cus_plan_123"})) }
                }
            }),
        )
        .route(
            "/v1/checkout/sessions",
            axum::routing::post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    mock_calls.lock().unwrap().push(body);
                    async move {
                        axum::Json(json!({
                            "id": "cs_plan_123",
                            "url": "https://checkout.stripe.test/session/cs_plan_123"
                        }))
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let url = base_url();
    let mut config = config_with(url);
    config.stripe = Some(StripeConfig {
        secret_key: "sk_test_mock".to_string(),
        webhook_secret: "whsec_test_secret".to_string(),
        product_id: None,
        price_id: None,
        api_base: format!("http://{addr}"),
    });
    let state = test_state_with(config).await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/checkout",
            Some(json!({"plan": "empresa", "billing_cycle": "annual"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    assert_eq!(body["plan"], "SENTINEL-LEDGER-EMPRESA");
    assert_eq!(body["billing_cycle"], "annual");
    assert_eq!(body["amount_usd"], 2988.0);
    let recorded = calls.lock().unwrap().clone();
    let session = recorded.last().unwrap();
    assert!(session.contains("line_items%5B0%5D%5Bprice_data%5D%5Bunit_amount%5D=298800"));
    assert!(session.contains("line_items%5B0%5D%5Bprice_data%5D%5Brecurring%5D%5Binterval%5D=year"));
    assert!(session.contains("metadata%5Bplan%5D=SENTINEL-LEDGER-EMPRESA"));
    assert!(session.contains("metadata%5Bbilling_cycle%5D=annual"));
    assert!(session.contains("metadata%5Bseats%5D=50"));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/checkout",
            Some(json!({"plan": "inexistente", "billing_cycle": "monthly"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/checkout",
            Some(json!({"billing_cycle": "monthly"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Sin plan y sin STRIPE_PRICE_ID no se puede cobrar: 503.
    let res = app
        .oneshot(acme_admin("POST", "/api/billing/checkout", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn invitation_flow_creates_user_with_role_and_accepts_once() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "nuevo@acme.test", "role": "analista"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "nuevo@acme.test", "role": "analista"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let invitation = json_body(res).await;
    let token = invitation["invite_token"].as_str().unwrap().to_string();
    assert!(invitation["invite_url"]
        .as_str()
        .unwrap()
        .contains("invite_token="));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "nuevo@acme.test", "role": "analista"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "analista@acme.test", "role": "analista"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "otro@acme.test", "role": "superadmin"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/users/invitations", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 1);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/accept-invitation",
        vec![],
        Some(json!({"token": token, "password": "NuevoPass123!", "name": "Nuevo Analista"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let accepted = json_body(res).await;
    assert_eq!(accepted["user"]["email"], "nuevo@acme.test");
    assert_eq!(accepted["user"]["role"], "analista");
    assert_eq!(accepted["user"]["company_id"], "ACME-001");

    // El token de invitación es de un solo uso.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/accept-invitation",
        vec![],
        Some(json!({"token": token, "password": "NuevoPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Login con la cuenta aceptada.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(json!({"email": "nuevo@acme.test", "password": "NuevoPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    // Invitación revocada no se puede aceptar.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "revocada@acme.test", "role": "lector"})),
        ))
        .await
        .unwrap();
    let revoked = json_body(res).await;
    let revoked_id = revoked["id"].as_str().unwrap().to_string();
    let revoked_token = revoked["invite_token"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/users/invitations/{revoked_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/accept-invitation",
        vec![],
        Some(json!({"token": revoked_token, "password": "NuevoPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn password_reset_flow_invalidates_refresh_and_token_single_use() {
    let state = test_state().await;
    let app = app(state);

    let auth = register_user(&app, "reset@example.com").await;
    let old_refresh = auth["refresh_token"].as_str().unwrap().to_string();

    // Email inexistente responde igual pero sin token.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/forgot-password",
        vec![],
        Some(json!({"email": "noexiste@example.com"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(json_body(res).await.get("reset_token").is_none());

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/forgot-password",
        vec![],
        Some(json!({"email": "reset@example.com"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let forgot = json_body(res).await;
    let reset_token = forgot["reset_token"].as_str().unwrap().to_string();
    assert!(forgot["reset_url"]
        .as_str()
        .unwrap()
        .contains("reset_token="));

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/reset-password",
        vec![],
        Some(json!({"token": "invalido", "password": "NuevaPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/reset-password",
        vec![],
        Some(json!({"token": reset_token, "password": "NuevaPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    // Token de un solo uso.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/reset-password",
        vec![],
        Some(json!({"token": reset_token, "password": "OtraPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Refresh anterior revocado.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/refresh",
        vec![],
        Some(json!({"refresh_token": old_refresh})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(json!({"email": "reset@example.com", "password": "DemoPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(json!({"email": "reset@example.com", "password": "NuevaPass123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn scheduled_exports_require_plan_and_generate_runs() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Decisión para exportación programada",
                "evidence_ids": ["EV-001"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Plan Equipo no incluye exportaciones programadas.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/exports/schedules",
            Some(json!({"format": "csv", "frequency": "daily"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    sqlx::query(
        "UPDATE subscriptions SET plan = 'SENTINEL-LEDGER-EMPRESA' WHERE company_id = 'ACME-001'",
    )
    .execute(&pool)
    .await
    .unwrap();

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/exports/schedules",
            Some(json!({"format": "csv", "frequency": "daily"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/exports/schedules",
            Some(json!({"format": "pdf", "frequency": "daily"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/exports/schedules",
            Some(json!({"format": "csv", "frequency": "daily"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let schedule = json_body(res).await;
    let schedule_id = schedule["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/exports/schedules/{schedule_id}/run"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let run = json_body(res).await;
    let download_url = run["download_url"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme("GET", &download_url, None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/csv"));
    let csv = body_text(res).await;
    assert!(csv.contains("Decisión para exportación programada"));

    // Aislamiento entre empresas al descargar.
    let res = app
        .clone()
        .oneshot(global_viewer("GET", &download_url, None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Programación vencida: el worker genera el run y avanza next_run_at.
    sqlx::query(
        "UPDATE export_schedules SET next_run_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(&schedule_id)
    .execute(&pool)
    .await
    .unwrap();
    let created = backend::handlers::exports::run_due_exports(&pool)
        .await
        .unwrap();
    assert_eq!(created, 1);
    let created_again = backend::handlers::exports::run_due_exports(&pool)
        .await
        .unwrap();
    assert_eq!(created_again, 0);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/exports/schedules/{schedule_id}/runs"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let runs = json_body(res).await;
    assert_eq!(runs.as_array().unwrap().len(), 2);

    // Segunda programación en Excel.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/exports/schedules",
            Some(json!({"format": "xlsx", "frequency": "monthly"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let xlsx_schedule = json_body(res).await;
    let xlsx_id = xlsx_schedule["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/exports/schedules/{xlsx_id}/run"),
            None,
        ))
        .await
        .unwrap();
    let xlsx_run = json_body(res).await;
    let xlsx_url = xlsx_run["download_url"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme_admin("GET", &xlsx_url, None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&bytes[..4], b"PK\x03\x04");

    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/exports/schedules/{schedule_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/exports/schedules", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn checkout_webhook_persists_plan_cycle_and_seats() {
    let url = base_url();
    let mut config = config_with(url);
    config.stripe = Some(StripeConfig {
        secret_key: "sk_test_mock".to_string(),
        webhook_secret: "whsec_test_secret".to_string(),
        product_id: None,
        price_id: None,
        api_base: "http://127.0.0.1:1".to_string(),
    });
    let state = test_state_with(config).await;
    let app = app(state);
    let event = json!({
        "id": "evt_checkout_completed_plan",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_plan_mock",
                "subscription": "sub_plan_mock",
                "metadata": {
                    "company_id": "ACME-001",
                    "plan": "SENTINEL-LEDGER-EMPRESA",
                    "billing_cycle": "annual",
                    "seats": "50"
                }
            }
        }
    });
    let payload = serde_json::to_vec(&event).unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let signature = sign_webhook_payload("whsec_test_secret", timestamp, &payload);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stripe/webhooks")
                .method("POST")
                .header("stripe-signature", signature)
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/subscriptions", None))
        .await
        .unwrap();
    let subscriptions = json_body(res).await;
    let subscription = subscriptions
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["plan"] == "SENTINEL-LEDGER-EMPRESA")
        .expect("suscripción del plan Empresa");
    assert_eq!(subscription["billing_cycle"], "annual");
    assert_eq!(subscription["seats"], 50);
}
