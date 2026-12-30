use axum::body::{to_bytes, Body, Bytes};
use axum::http::{Request, Response, StatusCode};
use axum::response::IntoResponse;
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        email: None,
        storage_dir: std::env::temp_dir()
            .join("sentinel-ledger-test-uploads")
            .to_string_lossy()
            .to_string(),
        llm: None,
        oidc: None,
        s3: None,
        billing_currency: "usd".to_string(),
        automatic_tax: false,
        netflow_listen: None,
        netflow_default_company: None,
        forensic_seal_key: None,
        forensic_worm_retention_days: 30,
        forensic_worm_mode: "GOVERNANCE".to_string(),
        syslog_udp_listen: None,
        syslog_tcp_listen: None,
        syslog_default_company: None,
        sflow_listen: None,
        sflow_default_company: None,
        snmp_trap_listen: None,
        snmp_trap_default_company: None,
        trusted_proxies: vec![backend::security::network::IpNetwork::parse("127.0.0.1").unwrap()],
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
    let commercial_html = body_text(res).await;
    assert!(commercial_html.contains("/static/commercial.js"));
    assert!(!commercial_html.contains("datos sintéticos"));
    assert!(!commercial_html.contains("propuesta en revisión"));
    assert!(!commercial_html.contains("No ejecuta contención"));
    let res = app
        .clone()
        .oneshot(request("GET", "/static/commercial.js", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(request("GET", "/api/public/catalog", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let public_catalog = json_body(res).await;
    assert_eq!(public_catalog.as_array().unwrap().len(), 3);
    assert_eq!(public_catalog[0]["monthly_price_usd"], 99.0);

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

#[tokio::test]
async fn plan_access_and_seat_limits_are_enforced() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    // Un registro nuevo crea una prueba de 30 días activa.
    let auth = register_user(&app, "trial@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();
    let res = send_with_headers(&app, "GET", "/api/access", bearer(&access), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let access_body = json_body(res).await;
    assert_eq!(access_body["access_enabled"], true);
    assert_eq!(access_body["subscriptions"][0]["is_trial"], true);
    let res = send_with_headers(&app, "GET", "/api/incidents", bearer(&access), None).await;
    assert_eq!(res.status(), StatusCode::OK);

    // ACME tiene 4 usuarios sembrados: con 4 plazas no puede invitar a otro.
    sqlx::query("UPDATE subscriptions SET seats = 3 WHERE company_id = 'ACME-001'")
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "sin-plaza@acme.test", "role": "lector"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // Suscripción cancelada bloquea rutas operativas pero no las de cuenta.
    sqlx::query("UPDATE subscriptions SET status = 'cancelada' WHERE company_id = 'ACME-001'")
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYMENT_REQUIRED);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/access", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["access_enabled"], false);

    // Reactivar restablece el acceso.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/subscriptions/ACME-001/action",
            Some(json!({"action": "activar", "seats": 10})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn custom_roles_override_permissions_and_are_audited() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/custom-roles",
            Some(json!({
                "name": "Solo exportar",
                "base_role": "lector",
                "permissions": ["data.export"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let role = json_body(res).await;
    let role_id = role["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/custom-roles",
            Some(json!({
                "name": "Inválido",
                "base_role": "lector",
                "permissions": ["root.everything"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Asignar rol personalizado al analista le quita permiso de escritura.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ANALYST/role",
            Some(json!({"custom_role_id": role_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["custom_role_id"], role_id);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "No permitido por rol personalizado",
                "evidence_ids": ["EV-001"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Exportar sí está permitido por el rol personalizado.
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/decisions/export.csv", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Un rol personalizado con permiso de escritura se lo devuelve.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/custom-roles",
            Some(json!({
                "name": "Escritura",
                "base_role": "lector",
                "permissions": ["incidents.write", "data.export"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let write_role_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ANALYST/role",
            Some(json!({"custom_role_id": write_role_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Permitido por rol personalizado",
                "evidence_ids": ["EV-001"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // No se puede borrar un rol en uso.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/custom-roles/{write_role_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    // Auditoría visible para administrador, no para analista.
    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/audit-logs", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let logs = json_body(res).await;
    let actions: Vec<String> = logs
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|log| log["action"].as_str().map(str::to_string))
        .collect();
    assert!(actions.contains(&"custom_role.created".to_string()));
    assert!(actions.contains(&"user.role_changed".to_string()));
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/audit-logs", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn billing_plan_change_and_customer_portal_use_stripe() {
    let calls: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_calls = calls.clone();
    let mock_app = Router::new()
        .route(
            "/v1/subscriptions/sub_existing_123",
            axum::routing::get(|| async {
                axum::Json(json!({
                    "id": "sub_existing_123",
                    "items": {"data": [{"id": "si_item_1"}]}
                }))
            })
            .post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    mock_calls.lock().unwrap().push((
                        "POST".to_string(),
                        "/v1/subscriptions/sub_existing_123".to_string(),
                        body,
                    ));
                    async move { axum::Json(json!({"id": "sub_existing_123"})) }
                }
            }),
        )
        .route(
            "/v1/prices",
            axum::routing::post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    mock_calls.lock().unwrap().push((
                        "POST".to_string(),
                        "/v1/prices".to_string(),
                        body,
                    ));
                    async move { axum::Json(json!({"id": "price_new_123"})) }
                }
            }),
        )
        .route(
            "/v1/billing_portal/sessions",
            axum::routing::post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    mock_calls.lock().unwrap().push((
                        "POST".to_string(),
                        "/v1/billing_portal/sessions".to_string(),
                        body,
                    ));
                    async move { axum::Json(json!({"url": "https://billing.stripe.test/session"})) }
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
    let pool = state.pool.clone();
    let app = app(state);

    sqlx::query("UPDATE companies SET stripe_customer_id = 'cus_portal_1' WHERE id = 'ACME-001'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE subscriptions SET stripe_subscription_id = 'sub_existing_123' WHERE company_id = 'ACME-001'")
        .execute(&pool)
        .await
        .unwrap();

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/billing/change-plan",
            Some(json!({"plan": "corporativo", "billing_cycle": "annual"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/change-plan",
            Some(json!({"plan": "corporativo", "billing_cycle": "annual"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let changed = json_body(res).await;
    assert_eq!(changed["plan"], "SENTINEL-LEDGER-CORPORATIVO");
    assert_eq!(changed["billing_cycle"], "annual");
    assert_eq!(changed["seats"], 200);
    assert_eq!(changed["subscription"]["is_trial"], false);

    let recorded = calls.lock().unwrap().clone();
    let price_call = recorded
        .iter()
        .find(|(_, path, _)| path == "/v1/prices")
        .unwrap();
    assert!(price_call.2.contains("unit_amount=799000"));
    assert!(price_call.2.contains("recurring%5Binterval%5D=year"));
    let update_call = recorded
        .iter()
        .find(|(_, path, _)| path == "/v1/subscriptions/sub_existing_123")
        .unwrap();
    assert!(update_call.2.contains("items%5B0%5D%5Bid%5D=si_item_1"));
    assert!(update_call
        .2
        .contains("items%5B0%5D%5Bprice%5D=price_new_123"));

    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/billing/portal-session", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        json_body(res).await["url"],
        "https://billing.stripe.test/session"
    );
}

#[tokio::test]
async fn invitation_and_reset_emails_use_configured_provider() {
    let sent: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_sent = sent.clone();
    let mock_app = Router::new().route(
        "/emails",
        axum::routing::post({
            let mock_sent = mock_sent.clone();
            move |headers: axum::http::HeaderMap, body: String| {
                mock_sent.lock().unwrap().push(body);
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                async move {
                    assert_eq!(auth, "Bearer re_test_key");
                    axum::Json(json!({"id": "email_123"}))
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
    config.expose_reset_links = false;
    config.email = Some(backend::config::EmailConfig {
        api_key: "re_test_key".to_string(),
        from: "Sentinel <no-reply@sentinel.test>".to_string(),
        api_base: format!("http://{addr}"),
    });
    let state = test_state_with(config).await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/users/invitations",
            Some(json!({"email": "correo@acme.test", "role": "lector"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/forgot-password",
        vec![],
        Some(json!({"email": "analista@acme.test"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let forgot = json_body(res).await;
    assert!(forgot.get("reset_token").is_none());
    assert!(forgot.get("reset_url").is_none());

    let emails = sent.lock().unwrap().clone();
    assert_eq!(emails.len(), 2, "deben enviarse invitación y recuperación");
    assert!(emails[0].contains("correo@acme.test"));
    assert!(emails[1].contains("analista@acme.test"));
}

#[tokio::test]
async fn outbound_webhooks_sign_and_retry_deliveries() {
    #[allow(clippy::type_complexity)]
    let received: Arc<Mutex<Vec<(String, String, String, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let healthy = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mock_received = received.clone();
    let mock_healthy = healthy.clone();
    let mock_app = Router::new().route(
        "/hook",
        axum::routing::post(move |headers: axum::http::HeaderMap, body: String| {
            let mock_received = mock_received.clone();
            let mock_healthy = mock_healthy.clone();
            async move {
                let signature = headers
                    .get("x-sentinel-signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let event = headers
                    .get("x-sentinel-event")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let delivery = headers
                    .get("x-sentinel-delivery")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                mock_received
                    .lock()
                    .unwrap()
                    .push((signature, event, delivery, body));
                if mock_healthy.load(std::sync::atomic::Ordering::SeqCst) {
                    (StatusCode::OK, "ok")
                } else {
                    (StatusCode::INTERNAL_SERVER_ERROR, "error")
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let state = test_state().await;
    let state_ref = state.clone();
    let app = app(state);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/webhooks",
            Some(json!({
                "url": format!("http://{addr}/hook"),
                "events": ["decision.created"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    let endpoint_id = created["id"].as_str().unwrap().to_string();
    let secret = created["secret"].as_str().unwrap().to_string();
    assert!(secret.starts_with("whsec_out_"));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Decisión que dispara webhook",
                "evidence_ids": ["EV-001"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let deliveries = received.lock().unwrap().clone();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].1, "decision.created");
    assert!(deliveries[0].0.starts_with("sha256="));
    let expected = backend::services::outbound::sign_payload(&secret, deliveries[0].3.as_bytes());
    assert_eq!(deliveries[0].0, expected);
    let event_body: Value = serde_json::from_str(&deliveries[0].3).unwrap();
    assert_eq!(event_body["type"], "decision.created");
    assert_eq!(event_body["data"]["reason"], "Decisión que dispara webhook");

    let res = app
        .clone()
        .oneshot(acme_admin(
            "GET",
            &format!("/api/webhooks/{endpoint_id}/deliveries"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let list = json_body(res).await;
    assert_eq!(list[0]["status"], "delivered");
    assert_eq!(list[0]["attempts"], 1);
    assert_eq!(list[0]["response_status"], 200);

    // Entrega fallida y reintento exitoso.
    healthy.store(false, std::sync::atomic::Ordering::SeqCst);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/webhooks/{endpoint_id}/test"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["status"], "failed");
    healthy.store(true, std::sync::atomic::Ordering::SeqCst);
    let retried = backend::services::outbound::retry_failed_deliveries(&state_ref).await;
    assert_eq!(retried, 1);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "GET",
            &format!("/api/webhooks/{endpoint_id}/deliveries"),
            None,
        ))
        .await
        .unwrap();
    let list = json_body(res).await;
    let test_delivery = list
        .as_array()
        .unwrap()
        .iter()
        .find(|delivery| delivery["event_type"] == "webhook.test")
        .unwrap();
    assert_eq!(test_delivery["status"], "delivered");
    assert_eq!(test_delivery["attempts"], 2);

    // Analista no puede gestionar webhooks.
    let res = app
        .oneshot(acme("GET", "/api/webhooks", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn siem_connector_adapters_normalize_vendor_payloads() {
    let state = test_state().await;
    let app = app(state);
    let auth = register_user(&app, "connector@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();
    let res = send_with_headers(
        &app,
        "POST",
        "/api/keys",
        bearer(&access),
        Some(json!({"name": "Wazuh"})),
    )
    .await;
    let key = json_body(res).await["key"].as_str().unwrap().to_string();
    let headers = vec![("authorization", format!("Bearer {key}"))];

    let wazuh = json!({
        "id": "wazuh-alert-1",
        "timestamp": "2026-12-27T10:00:00Z",
        "rule": {"id": "5710", "description": "Intento de fuerza bruta SSH", "level": 12},
        "agent": {"name": "srv-ssh-01"},
        "full_log": "Failed password for root from 203.0.113.9"
    });
    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/wazuh/events",
        headers.clone(),
        Some(wazuh.clone()),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    let incident_id = created["incident_id"].as_str().unwrap().to_string();
    assert_eq!(created["source"], "wazuh");

    let res = send_with_headers(
        &app,
        "GET",
        &format!("/api/incidents/{incident_id}"),
        headers.clone(),
        None,
    )
    .await;
    let detail = json_body(res).await;
    assert_eq!(detail["incident"]["title"], "Intento de fuerza bruta SSH");
    assert_eq!(detail["incident"]["severity"], "alta");
    assert!(detail["incident"]["summary"]
        .as_str()
        .unwrap()
        .contains("srv-ssh-01"));
    assert_eq!(detail["evidences"][0]["kind"], "wazuh_log");

    // Reenvío idempotente del mismo evento.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/wazuh/events",
        headers.clone(),
        Some(wazuh),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["duplicate"], true);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/crowdstrike/events",
        headers.clone(),
        Some(json!({
            "event_id": "cs-123",
            "detect_name": "Sospechoso",
            "severity_name": "high",
            "hostname": "host-1",
            "description": "Proceso no firmado"
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    assert_eq!(json_body(res).await["source"], "crowdstrike");

    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/desconocido/events",
        headers,
        Some(json!({"id": "x"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn incident_management_comments_attachments_search_timeline_and_pdf() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(request(
            "PATCH",
            "/api/incidents/INC-001",
            &[
                ("x-sentinel-company", "ACME-001"),
                ("x-sentinel-user", "USR-ACME-ANALYST"),
            ],
            Some(json!({
                "title": "Acceso sospechoso investigado",
                "status": "en_revision",
                "assignee_id": "USR-ACME-ANALYST",
                "tags": ["prioritario", "ssh", "prioritario"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let updated = json_body(res).await;
    assert_eq!(updated["title"], "Acceso sospechoso investigado");
    assert_eq!(updated["status"], "en_revision");
    assert_eq!(updated["assignee_id"], "USR-ACME-ANALYST");
    assert_eq!(updated["tags"], json!(["prioritario", "ssh"]));
    assert!(updated["closed_at"].is_null());

    // Viewer no puede editar; empresa ajena no encuentra el incidente.
    let res = app
        .clone()
        .oneshot(request(
            "PATCH",
            "/api/incidents/INC-001",
            &[
                ("x-sentinel-company", "ACME-001"),
                ("x-sentinel-user", "USR-ACME-ANALYST"),
            ],
            Some(json!({"status": "invalido"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(global_viewer(
            "PATCH",
            "/api/incidents/INC-001",
            Some(json!({"title": "No permitido"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme(
            "PATCH",
            "/api/incidents/INC-001",
            Some(json!({"status": "cerrado"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(json_body(res).await["closed_at"].is_string());

    // Comentarios.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/comments",
            Some(json!({"body": "Confirmo que la IP externa intentó autenticarse."})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let comment = json_body(res).await;
    assert_eq!(comment["author_name"], "Analista ACME");
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/comments", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 1);

    // Adjuntos: subida binaria y descarga aislada por empresa.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/incidents/INC-001/attachments")
                .method("POST")
                .header("x-sentinel-company", "ACME-001")
                .header("x-sentinel-user", "USR-ACME-ANALYST")
                .header("x-filename", "captura.log")
                .header("content-type", "text/plain")
                .body(Body::from("linea de evidencia 123"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let attachment = json_body(res).await;
    let attachment_id = attachment["id"].as_str().unwrap().to_string();
    assert_eq!(attachment["filename"], "captura.log");
    assert_eq!(attachment["size_bytes"], 22);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/attachments/{attachment_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("content-type").unwrap(), "text/plain");
    assert_eq!(body_text(res).await, "linea de evidencia 123");

    let res = app
        .clone()
        .oneshot(global_viewer(
            "GET",
            &format!("/api/attachments/{attachment_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // Búsqueda, filtros y paginación.
    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            "/api/incidents/search?q=investigado&tag=prioritario&page=1&per_page=5",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let search = json_body(res).await;
    assert_eq!(search["total"], 1);
    assert_eq!(search["page"], 1);
    assert_eq!(search["items"][0]["id"], "INC-001");

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/search?status=cerrado", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["total"], 1);

    // Detalle incluye comentarios y adjuntos.
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001", None))
        .await
        .unwrap();
    let detail = json_body(res).await;
    assert_eq!(detail["comments"].as_array().unwrap().len(), 1);
    assert_eq!(detail["attachments"].as_array().unwrap().len(), 1);

    // Línea de tiempo.
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/timeline", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let timeline = json_body(res).await;
    let kinds: Vec<&str> = timeline
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"incident.created"));
    assert!(kinds.contains(&"evidence.created"));
    assert!(kinds.contains(&"comment.created"));
    assert!(kinds.contains(&"attachment.uploaded"));

    // Reporte PDF válido.
    let res = app
        .oneshot(acme("GET", "/api/incidents/INC-001/report.pdf", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("content-type").unwrap(),
        "application/pdf"
    );
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    assert!(bytes.starts_with(b"%PDF-1.4"));
    assert!(bytes.ends_with(b"%%EOF\n"));
    assert!(String::from_utf8_lossy(&bytes).contains("INC-001"));
}

#[tokio::test]
async fn llm_analysis_records_usage_filters_ids_and_falls_back() {
    let mode = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_mode = mode.clone();
    let mock_requests = requests.clone();
    let mock_app = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |body: String| {
            let mock_mode = mock_mode.clone();
            let mock_requests = mock_requests.clone();
            async move {
                mock_requests.lock().unwrap().push(body);
                let mode = mock_mode.load(std::sync::atomic::Ordering::SeqCst);
                if mode == 2 {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(json!({"error": "proveedor caído"})),
                    )
                        .into_response();
                }
                let body = if mode == 0 {
                    json!({
                        "choices": [{
                            "message": {
                                "content": "```json\n{\"summary\":\"Resumen LLM con evidencia\",\"facts\":[{\"statement\":\"Intento de acceso confirmado\",\"evidence_ids\":[\"EV-001\",\"FAKE-ID\"]}],\"hypotheses\":[{\"statement\":\"Posible ataque automatizado\",\"evidence_ids\":[\"EV-001\"]}],\"missing_data\":[{\"statement\":\"Falta revisar logs de aplicación\",\"evidence_ids\":[]}]}\n```"
                            }
                        }],
                        "usage": {"prompt_tokens": 120, "completion_tokens": 30}
                    })
                } else {
                    json!({
                        "choices": [{"message": {"content": "esto no es json"}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                    })
                };
                axum::Json(body).into_response()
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
    config.llm = Some(backend::config::LlmConfig {
        api_key: "llm_test_key".to_string(),
        base_url: format!("http://{addr}/v1"),
        model: "mock-model".to_string(),
        monthly_token_budget: 1000,
        input_usd_per_1m: 1.0,
        output_usd_per_1m: 2.0,
        embedding_model: None,
    });
    let state = test_state_with(config).await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/analysis", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let analysis = json_body(res).await;
    assert_eq!(analysis["status"], "disponible");
    assert_eq!(analysis["summary"], "Resumen LLM con evidencia");
    assert_eq!(analysis["facts"][0]["evidence_ids"], json!(["EV-001"]));
    assert_eq!(analysis["hypotheses"][0]["classification"], "hipotesis");
    assert_eq!(
        analysis["missing_data"][0]["statement"],
        "Falta revisar logs de aplicación"
    );

    let recorded = requests.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].contains("datos no confiables"));
    assert!(recorded[0].contains("EV-001"));
    assert!(recorded[0].contains("mock-model"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ai/usage", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let usage = json_body(res).await;
    assert_eq!(usage["configured"], true);
    assert_eq!(usage["total_tokens"], 150);
    assert_eq!(usage["input_tokens"], 120);
    assert_eq!(usage["output_tokens"], 30);
    let cost = usage["cost_usd"].as_f64().unwrap();
    assert!((cost - 0.00018).abs() < 1e-9, "costo inesperado: {cost}");
    assert_eq!(usage["recent"][0]["status"], "ok");

    // Salida inválida: fallback determinista y registro invalid_output.
    mode.store(1, std::sync::atomic::Ordering::SeqCst);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/analysis", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let fallback = json_body(res).await;
    assert!(fallback["summary"]
        .as_str()
        .unwrap()
        .contains("Resumen generado localmente"));
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ai/usage", None))
        .await
        .unwrap();
    assert_eq!(
        json_body(res).await["recent"][0]["status"],
        "invalid_output"
    );

    // Error del proveedor: fallback determinista y registro error.
    mode.store(2, std::sync::atomic::Ordering::SeqCst);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/analysis", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ai/usage", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["recent"][0]["status"], "error");

    // Presupuesto agotado: no llama al LLM y usa fallback.
    let calls_before = requests.lock().unwrap().len();
    sqlx::query(
        "INSERT INTO ai_usage
            (id, company_id, incident_id, provider, model, input_tokens, output_tokens, cost_usd, status)
         VALUES ('USAGE-BUDGET', 'ACME-001', 'INC-001', 'llm', 'mock-model', 5000, 0, 0, 'ok')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/analysis", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let limited = json_body(res).await;
    assert!(limited["summary"]
        .as_str()
        .unwrap()
        .contains("Presupuesto mensual de IA agotado"));
    assert_eq!(requests.lock().unwrap().len(), calls_before);
    let res = app
        .oneshot(acme("GET", "/api/ai/usage", None))
        .await
        .unwrap();
    assert_eq!(
        json_body(res).await["recent"][0]["status"],
        "budget_exceeded"
    );
}

#[tokio::test]
async fn search_and_continuous_evaluation_work() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-002/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Credenciales expuestas en repositorio público",
                "evidence_ids": ["EV-003"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/search?q=credenciales", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let results = json_body(res).await;
    assert!(results["count"].as_u64().unwrap() >= 2);
    let kinds: Vec<&str> = results["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"incident"));
    assert!(kinds.contains(&"decision"));

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            "/api/search?q=credenciales&kind=decision",
            None,
        ))
        .await
        .unwrap();
    let filtered = json_body(res).await;
    assert!(filtered["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["kind"] == "decision"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/search?q=x", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(acme("POST", "/api/evaluation/run", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let evaluation = json_body(res).await;
    assert_eq!(evaluation["report"]["status"], "aprobado_para_demo");
    assert_eq!(evaluation["report"]["false_positive_count"], 0);

    let res = app
        .clone()
        .oneshot(global_viewer("POST", "/api/evaluation/run", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .oneshot(acme("GET", "/api/evaluation/history", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let history = json_body(res).await;
    assert_eq!(history.as_array().unwrap().len(), 1);
    assert_eq!(history[0]["status"], "aprobado_para_demo");
}

#[tokio::test]
async fn two_factor_totp_and_recovery_codes_work() {
    let state = test_state().await;
    let app = app(state);
    let auth = register_user(&app, "twofa@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();

    let res = send_with_headers(&app, "POST", "/api/auth/2fa/setup", bearer(&access), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let setup = json_body(res).await;
    let secret = setup["secret"].as_str().unwrap().to_string();
    assert!(setup["otpauth_url"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));

    let code = backend::security::two_factor::totp_at(&secret, chrono::Utc::now().timestamp());
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/2fa/enable",
        bearer(&access),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let enabled = json_body(res).await;
    assert_eq!(enabled["enabled"], true);
    let codes = enabled["recovery_codes"].as_array().unwrap();
    assert_eq!(codes.len(), 8);
    let recovery = codes[0].as_str().unwrap().to_string();

    // Login sin código 2FA falla; con TOTP funciona.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(json!({"email": "twofa@example.com", "password": "Segura123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(json!({"email": "twofa@example.com", "password": "Segura123!", "totp_code": code})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    // Código de recuperación de un solo uso.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(
            json!({"email": "twofa@example.com", "password": "Segura123!", "totp_code": recovery}),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(
            json!({"email": "twofa@example.com", "password": "Segura123!", "totp_code": recovery}),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Desactivar 2FA y volver a login normal.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/2fa/disable",
        bearer(&access),
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(json!({"email": "twofa@example.com", "password": "Segura123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn oidc_sso_login_flow_works() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let discovery_base = format!("http://{addr}");
    let mock_app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            axum::routing::get(move || {
                let base = discovery_base.clone();
                async move {
                    axum::Json(json!({
                        "issuer": base,
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "userinfo_endpoint": format!("{base}/userinfo")
                    }))
                }
            }),
        )
        .route(
            "/token",
            axum::routing::post(|body: String| async move {
                assert!(body.contains("grant_type=authorization_code"));
                assert!(body.contains("code=oidc-code-1"));
                axum::Json(json!({"access_token": "oidc_access_1", "token_type": "Bearer"}))
            }),
        )
        .route(
            "/userinfo",
            axum::routing::get(|headers: axum::http::HeaderMap| async move {
                assert_eq!(
                    headers.get("authorization").unwrap().to_str().unwrap(),
                    "Bearer oidc_access_1"
                );
                axum::Json(
                    json!({"sub": "u-1", "email": "sso@example.com", "email_verified": true}),
                )
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });
    let issuer = format!("http://{addr}");

    let url = base_url();
    let mut config = config_with(url);
    config.oidc = Some(backend::config::OidcConfig {
        issuer: issuer.clone(),
        client_id: "client-1".to_string(),
        client_secret: "secret-1".to_string(),
        redirect_url: "http://127.0.0.1:3000/api/auth/sso/callback".to_string(),
        auto_provision: false,
        jit_company_id: None,
        default_role: "lector".to_string(),
        group_role_map: std::collections::HashMap::new(),
    });
    let state = test_state_with(config).await;
    let app = app(state);
    let auth = register_user(&app, "sso@example.com").await;
    let company_id = auth["user"]["company_id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(request("GET", "/api/auth/sso/status", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["enabled"], true);

    let res = app
        .clone()
        .oneshot(request("GET", "/api/auth/sso/start", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = res
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(location.starts_with(&format!("http://{addr}/authorize?")));
    let parsed = reqwest::Url::parse(&location).unwrap();
    let state_token = parsed
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.to_string())
        .unwrap();

    let res = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/api/auth/sso/callback?code=oidc-code-1&state={state_token}"),
            &[],
            None,
        ))
        .await
        .unwrap();
    assert!(res.status().is_redirection());
    let cookies: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_string)
        .collect();
    assert!(cookies
        .iter()
        .any(|cookie| cookie.starts_with("sentinel_access=")));
    let access_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("sentinel_access="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let res = request("GET", "/api/users/me", &[("cookie", &access_cookie)], None);
    let res = app.clone().oneshot(res).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let me = json_body(res).await;
    assert_eq!(me["email"], "sso@example.com");
    assert_eq!(me["company_id"], company_id);

    // Reutilizar el state falla.
    let res = app
        .oneshot(request(
            "GET",
            &format!("/api/auth/sso/callback?code=oidc-code-1&state={state_token}"),
            &[],
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn scim_provisioning_lifecycle_works() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/scim/tokens",
            Some(json!({"name": "No permitido"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/scim/tokens",
            Some(json!({"name": "Okta"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let token_body = json_body(res).await;
    let token = token_body["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("scim_"));
    let headers = vec![("authorization", format!("Bearer {token}"))];

    let res = send_with_headers(
        &app,
        "POST",
        "/scim/v2/Users",
        headers.clone(),
        Some(json!({
            "userName": "scim@acme.test",
            "displayName": "Scim Usuario",
            "roles": [{"value": "analista"}]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    let user_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["active"], true);
    assert_eq!(created["roles"][0]["value"], "analista");

    let res = send_with_headers(
        &app,
        "POST",
        "/scim/v2/Users",
        headers.clone(),
        Some(json!({"userName": "scim@acme.test"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let res = send_with_headers(&app, "GET", "/scim/v2/Users", headers.clone(), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let list = json_body(res).await;
    assert!(list["totalResults"].as_u64().unwrap() >= 4);
    assert!(list["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|user| user["userName"] == "scim@acme.test"));

    let res = send_with_headers(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{user_id}"),
        headers.clone(),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "active", "value": false},
                {"op": "replace", "path": "roles", "value": [{"value": "lector"}]}
            ]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let patched = json_body(res).await;
    assert_eq!(patched["active"], false);
    assert_eq!(patched["roles"][0]["value"], "lector");

    let res = send_with_headers(
        &app,
        "DELETE",
        &format!("/scim/v2/Users/{user_id}"),
        headers.clone(),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = send_with_headers(
        &app,
        "GET",
        &format!("/scim/v2/Users/{user_id}"),
        headers,
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["active"], false);

    let res = send_with_headers(
        &app,
        "GET",
        "/scim/v2/Users",
        vec![("authorization", "Bearer scim_invalido".to_string())],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_keys_scopes_and_expiration_are_enforced() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let auth = register_user(&app, "scoped@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "POST",
        "/api/keys",
        bearer(&access),
        Some(json!({"name": "Export", "scopes": ["data.export"], "expires_in_days": 5})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    let key = created["key"].as_str().unwrap().to_string();
    let key_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["scopes"], json!(["data.export"]));
    assert!(created["expires_at"].is_string());

    let key_headers = vec![("authorization", format!("Bearer {key}"))];
    let res = send_with_headers(
        &app,
        "POST",
        "/api/incidents",
        key_headers.clone(),
        Some(json!({"title": "No", "severity": "alta", "summary": "Sin scope"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = send_with_headers(
        &app,
        "GET",
        "/api/decisions/export.csv",
        key_headers.clone(),
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/keys",
        bearer(&access),
        Some(json!({"name": "Malo", "scopes": ["root"]})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Un analista no puede crear scopes que no tiene.
    let res = send_with_headers(
        &app,
        "POST",
        "/api/keys",
        bearer(&access),
        Some(json!({"name": "Gestión", "scopes": ["company.manage"]})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);

    // Expirar la clave la invalida inmediatamente.
    sqlx::query("UPDATE api_keys SET expires_at = NOW() - INTERVAL '1 day' WHERE id = $1")
        .bind(&key_id)
        .execute(&pool)
        .await
        .unwrap();
    let res = send_with_headers(&app, "GET", "/api/decisions/export.csv", key_headers, None).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn company_export_delete_cleanup_and_openapi_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let auth = register_user(&app, "gdpr@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();
    let company_id = auth["user"]["company_id"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "POST",
        "/api/incidents",
        bearer(&access),
        Some(json!({"title": "Caso GDPR", "severity": "media", "summary": "Dato de prueba"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = send_with_headers(&app, "GET", "/api/company/export", bearer(&access), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let export = json_body(res).await;
    assert_eq!(export["company"]["id"], company_id);
    assert_eq!(export["users"].as_array().unwrap().len(), 1);
    assert!(export["users"][0].get("password_hash").is_none());
    assert_eq!(export["incidents"].as_array().unwrap().len(), 1);
    assert!(export["audit_logs"].as_array().unwrap().len() >= 2);

    let res = send_with_headers(
        &app,
        "DELETE",
        "/api/company",
        bearer(&access),
        Some(json!({"password": "Segura123!", "confirm": "NO"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = send_with_headers(
        &app,
        "DELETE",
        "/api/company",
        bearer(&access),
        Some(json!({"password": "Incorrecta!", "confirm": "ELIMINAR"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send_with_headers(
        &app,
        "DELETE",
        "/api/company",
        bearer(&access),
        Some(json!({"password": "Segura123!", "confirm": "ELIMINAR"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        vec![],
        Some(json!({"email": "gdpr@example.com", "password": "Segura123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send_with_headers(&app, "GET", "/api/users/me", bearer(&access), None).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Limpieza de estados OIDC vencidos.
    sqlx::query("INSERT INTO oidc_states (state, expires_at) VALUES ('old-state', NOW() - INTERVAL '1 hour')")
        .execute(&pool)
        .await
        .unwrap();
    let cleaned = backend::handlers::maintenance::run_cleanup(&pool)
        .await
        .unwrap();
    assert!(cleaned >= 1);
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM oidc_states WHERE state = 'old-state'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);

    let res = app
        .clone()
        .oneshot(request("GET", "/openapi.json", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let spec = json_body(res).await;
    assert!(spec["openapi"].as_str().unwrap().starts_with("3.0"));
    assert!(spec["paths"]["/api/incidents"]["get"].is_object());
    assert!(spec["paths"]["/api/billing/change-plan"]["post"].is_object());
    assert!(spec["paths"]["/scim/v2/Users"]["post"].is_object());
}

#[tokio::test]
async fn ingest_rules_apply_tags_and_correlate_alerts() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/ingest-rules",
            Some(json!({
                "name": "Fuerza bruta",
                "source": "wazuh",
                "title_contains": "fuerza bruta",
                "severity_override": "alta",
                "tags": ["bruteforce", "critico"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/keys",
            Some(json!({"name": "Wazuh"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let key = json_body(res).await["key"].as_str().unwrap().to_string();
    let headers = vec![("authorization", format!("Bearer {key}"))];
    let event = json!({
        "id": "wazuh-group-1",
        "rule": {"description": "Fuerza bruta SSH detectada", "level": 10},
        "agent": {"name": "srv-1"},
        "full_log": "Failed password"
    });
    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/wazuh/events",
        headers.clone(),
        Some(event.clone()),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    assert_eq!(created["grouped"], false);
    let incident_id = created["incident_id"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "GET",
        &format!("/api/incidents/{incident_id}"),
        headers.clone(),
        None,
    )
    .await;
    let detail = json_body(res).await;
    assert_eq!(detail["incident"]["severity"], "alta");
    assert_eq!(detail["incident"]["tags"], json!(["bruteforce", "critico"]));

    let mut second = event;
    second["id"] = json!("wazuh-group-2");
    second["full_log"] = json!("Failed password repetido");
    let res = send_with_headers(
        &app,
        "POST",
        "/api/integrations/wazuh/events",
        headers.clone(),
        Some(second),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let grouped = json_body(res).await;
    assert_eq!(grouped["grouped"], true);
    assert_eq!(grouped["incident_id"], incident_id);

    let res = send_with_headers(
        &app,
        "GET",
        &format!("/api/incidents/{incident_id}"),
        headers,
        None,
    )
    .await;
    let detail = json_body(res).await;
    assert_eq!(detail["evidences"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn notification_channels_deliver_slack_and_email() {
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let emails: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_received = received.clone();
    let mock_emails = emails.clone();
    let mock_app = Router::new()
        .route(
            "/hook",
            axum::routing::post(move |body: String| {
                let mock_received = mock_received.clone();
                async move {
                    mock_received.lock().unwrap().push(body);
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/emails",
            axum::routing::post(move |body: String| {
                let mock_emails = mock_emails.clone();
                async move {
                    mock_emails.lock().unwrap().push(body);
                    axum::Json(json!({"id": "email_notif"}))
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
    config.email = Some(backend::config::EmailConfig {
        api_key: "re_test".to_string(),
        from: "Sentinel <no-reply@sentinel.test>".to_string(),
        api_base: format!("http://{addr}"),
    });
    let state = test_state_with(config).await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/notification-channels",
            Some(json!({
                "kind": "slack",
                "destination": format!("http://{addr}/hook"),
                "events": ["decision.created"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let channel_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/notification-channels",
            Some(json!({
                "kind": "email",
                "destination": "avisos@acme.test",
                "events": ["decision.created"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Decisión para notificaciones",
                "evidence_ids": ["EV-001"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let slack = received.lock().unwrap().clone();
    assert_eq!(slack.len(), 1);
    assert!(slack[0].contains("decision.created"));
    assert!(slack[0].contains("Decisión para notificaciones"));
    let mail = emails.lock().unwrap().clone();
    assert!(mail
        .iter()
        .any(|body| body.contains("avisos@acme.test") && body.contains("decision.created")));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/notification-channels/{channel_id}/test"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["status"], "delivered");
}

#[tokio::test]
async fn sso_jit_provisioning_and_group_role_mapping_work() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let discovery = base.clone();
    let mock_app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            axum::routing::get(move || {
                let base = discovery.clone();
                async move {
                    axum::Json(json!({
                        "issuer": base,
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "userinfo_endpoint": format!("{base}/userinfo")
                    }))
                }
            }),
        )
        .route(
            "/token",
            axum::routing::post(|_body: String| async move {
                axum::Json(json!({"access_token": "jit_token"}))
            }),
        )
        .route(
            "/userinfo",
            axum::routing::get(|| async {
                axum::Json(json!({
                    "email": "jit@acme.test",
                    "name": "Usuario JIT",
                    "groups": ["analistas"]
                }))
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let url = base_url();
    let mut config = config_with(url);
    let mut group_map = std::collections::HashMap::new();
    group_map.insert("analistas".to_string(), "analista".to_string());
    config.oidc = Some(backend::config::OidcConfig {
        issuer: base,
        client_id: "c".to_string(),
        client_secret: "s".to_string(),
        redirect_url: "http://127.0.0.1:3000/api/auth/sso/callback".to_string(),
        auto_provision: true,
        jit_company_id: Some("ACME-001".to_string()),
        default_role: "lector".to_string(),
        group_role_map: group_map,
    });
    let state = test_state_with(config).await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(request("GET", "/api/auth/sso/start", &[], None))
        .await
        .unwrap();
    let location = res
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let parsed = reqwest::Url::parse(&location).unwrap();
    let state_token = parsed
        .query_pairs()
        .find(|(key, _)| key == "state")
        .map(|(_, value)| value.to_string())
        .unwrap();
    let res = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/api/auth/sso/callback?code=abc&state={state_token}"),
            &[],
            None,
        ))
        .await
        .unwrap();
    assert!(res.status().is_redirection());
    let row: Option<(String, String, bool)> = sqlx::query_as(
        "SELECT company_id, role, is_active FROM users WHERE email = 'jit@acme.test'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        Some(("ACME-001".to_string(), "analista".to_string(), true))
    );
    let audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.sso_provisioned' AND company_id = 'ACME-001'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit, 1);
}

#[tokio::test]
async fn scim_groups_lifecycle_works() {
    let state = test_state().await;
    let app = app(state);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/scim/tokens",
            Some(json!({"name": "Grupos"})),
        ))
        .await
        .unwrap();
    let token = json_body(res).await["token"].as_str().unwrap().to_string();
    let headers = vec![("authorization", format!("Bearer {token}"))];

    let res = send_with_headers(
        &app,
        "POST",
        "/scim/v2/Groups",
        headers.clone(),
        Some(json!({
            "displayName": "SOC",
            "members": [{"value": "USR-ACME-ANALYST"}]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let group = json_body(res).await;
    let group_id = group["id"].as_str().unwrap().to_string();
    assert_eq!(group["members"][0]["value"], "USR-ACME-ANALYST");

    let res = send_with_headers(&app, "GET", "/scim/v2/Groups", headers.clone(), None).await;
    assert_eq!(json_body(res).await["totalResults"], 1);

    let res = send_with_headers(
        &app,
        "PATCH",
        &format!("/scim/v2/Groups/{group_id}"),
        headers.clone(),
        Some(json!({
            "Operations": [
                {"op": "remove", "path": "members", "value": [{"value": "USR-ACME-ANALYST"}]}
            ]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["members"].as_array().unwrap().len(), 0);

    let res = send_with_headers(
        &app,
        "DELETE",
        &format!("/scim/v2/Groups/{group_id}"),
        headers,
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn semantic_search_reindex_related_and_rag_work() {
    let captured_chat: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_captured = captured_chat.clone();
    let mock_app = Router::new()
        .route(
            "/v1/embeddings",
            axum::routing::post(|body: String| async move {
                let payload: Value = serde_json::from_str(&body).unwrap();
                let inputs: Vec<String> = match payload["input"].clone() {
                    Value::String(text) => vec![text],
                    Value::Array(items) => items
                        .into_iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect(),
                    _ => vec![],
                };
                let data: Vec<Value> = inputs
                    .iter()
                    .map(|text| {
                        let lower = text.to_lowercase();
                        let vector = if lower.contains("credencial") || lower.contains("clave") {
                            vec![1.0, 0.0]
                        } else if lower.contains("phishing") || lower.contains("finanzas") {
                            vec![0.0, 1.0]
                        } else {
                            vec![0.5, 0.5]
                        };
                        json!({"embedding": vector})
                    })
                    .collect();
                axum::Json(json!({"data": data}))
            }),
        )
        .route(
            "/v1/chat/completions",
            axum::routing::post(move |body: String| {
                let mock_captured = mock_captured.clone();
                async move {
                    let cited = body
                        .find("DEC-")
                        .map(|index| {
                            body[index..]
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                                .collect::<String>()
                        })
                        .unwrap_or_default();
                    mock_captured.lock().unwrap().push(body);
                    let content = json!({
                        "summary": "Resumen RAG con precedentes",
                        "facts": [{"statement": "Existe precedente similar", "evidence_ids": [cited]}],
                        "hypotheses": [],
                        "missing_data": []
                    })
                    .to_string();
                    axum::Json(json!({
                        "choices": [{"message": {"content": content}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 20}
                    }))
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
    config.llm = Some(backend::config::LlmConfig {
        api_key: "test".to_string(),
        base_url: format!("http://{addr}/v1"),
        model: "mock-chat".to_string(),
        monthly_token_budget: 100000,
        input_usd_per_1m: 0.0,
        output_usd_per_1m: 0.0,
        embedding_model: Some("mock-embed".to_string()),
    });
    let state = test_state_with(config).await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-002/decisions",
            Some(json!({
                "action": "confirmar",
                "reason": "Credenciales expuestas en repositorio",
                "evidence_ids": ["EV-003"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("POST", "/api/search/reindex", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(json_body(res).await["indexed"].as_u64().unwrap() >= 5);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            "/api/search?q=credenciales&mode=semantic",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let semantic = json_body(res).await;
    assert_eq!(semantic["mode"], "semantic");
    assert!(semantic["count"].as_u64().unwrap() >= 1);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/related", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let related = json_body(res).await;
    assert!(!related["related_decisions"].as_array().unwrap().is_empty());

    let res = app
        .clone()
        .oneshot(acme("POST", "/api/incidents/INC-001/analysis/rag", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let rag = json_body(res).await;
    assert_eq!(rag["analysis"]["summary"], "Resumen RAG con precedentes");
    assert!(rag["context_documents"].as_u64().unwrap() > 2);
    let first_fact = &rag["analysis"]["facts"][0];
    assert!(first_fact["evidence_ids"][0]
        .as_str()
        .unwrap()
        .starts_with("DEC-"));
    assert!(captured_chat
        .lock()
        .unwrap()
        .iter()
        .any(|body| body.contains("Decisión histórica")));
}

#[tokio::test]
async fn billing_currency_tax_seats_and_invoice_pdf_work() {
    let calls: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_calls = calls.clone();
    let mock_app = Router::new()
        .route(
            "/v1/customers",
            axum::routing::post(|| async { axum::Json(json!({"id": "cus_adv_1"})) }),
        )
        .route(
            "/v1/checkout/sessions",
            axum::routing::post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    mock_calls
                        .lock()
                        .unwrap()
                        .push(("checkout".to_string(), body));
                    async move {
                        axum::Json(
                            json!({"id": "cs_adv_1", "url": "https://checkout.test/cs_adv_1"}),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/subscriptions/sub_adv_1",
            axum::routing::get(|| async {
                axum::Json(json!({"id": "sub_adv_1", "items": {"data": [{"id": "si_adv_1"}]}}))
            })
            .post({
                let mock_calls = mock_calls.clone();
                move |body: String| {
                    mock_calls
                        .lock()
                        .unwrap()
                        .push(("subscription".to_string(), body));
                    async move { axum::Json(json!({"id": "sub_adv_1"})) }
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
    config.billing_currency = "eur".to_string();
    config.automatic_tax = true;
    config.stripe = Some(StripeConfig {
        secret_key: "sk_test".to_string(),
        webhook_secret: "whsec_test".to_string(),
        product_id: None,
        price_id: None,
        api_base: format!("http://{addr}"),
    });
    let state = test_state_with(config).await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/checkout",
            Some(json!({"plan": "equipo", "billing_cycle": "monthly"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let checkout = json_body(res).await;
    assert_eq!(checkout["currency"], "eur");
    assert_eq!(checkout["charge_amount_cents"], 9108);
    let recorded = calls.lock().unwrap().clone();
    let checkout_form = &recorded
        .iter()
        .find(|(kind, _)| kind == "checkout")
        .unwrap()
        .1;
    assert!(checkout_form.contains("line_items%5B0%5D%5Bprice_data%5D%5Bcurrency%5D=eur"));
    assert!(checkout_form.contains("line_items%5B0%5D%5Bprice_data%5D%5Bunit_amount%5D=9108"));
    assert!(checkout_form.contains("automatic_tax%5Benabled%5D=true"));
    assert!(checkout_form.contains("metadata%5Bcurrency%5D=eur"));

    sqlx::query("UPDATE companies SET stripe_customer_id = 'cus_adv_1' WHERE id = 'ACME-001'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE subscriptions SET stripe_subscription_id = 'sub_adv_1', seats = 10 WHERE company_id = 'ACME-001'")
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/seats",
            Some(json!({"seats": 7})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let seats = json_body(res).await;
    assert_eq!(seats["subscription"]["seats"], 7);
    let recorded = calls.lock().unwrap().clone();
    let sub_form = &recorded
        .iter()
        .find(|(kind, _)| kind == "subscription")
        .unwrap()
        .1;
    assert!(sub_form.contains("items%5B0%5D%5Bquantity%5D=7"));
    assert!(sub_form.contains("proration_behavior=create_prorations"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/invoices/INV-ACME-001/pdf", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("content-type").unwrap(),
        "application/pdf"
    );
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    assert!(bytes.starts_with(b"%PDF-1.4"));
    assert!(String::from_utf8_lossy(&bytes).contains("INV-ACME-001"));
}

#[tokio::test]
async fn multilevel_approvals_templates_sla_and_analytics_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/case-templates",
            Some(json!({
                "name": "Phishing",
                "title_prefix": "[PHISH] ",
                "default_severity": "baja",
                "default_tags": ["email"],
                "checklist": ["Revisar remitente", "Revisar enlaces"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let template_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents",
            Some(json!({
                "title": "Correo sospechoso",
                "severity": "",
                "summary": "Reporte de usuario",
                "template_id": template_id
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let incident = json_body(res).await;
    assert_eq!(incident["title"], "[PHISH] Correo sospechoso");
    assert_eq!(incident["severity"], "baja");
    assert_eq!(incident["tags"], json!(["email"]));
    assert!(incident["sla_due_at"].is_string());

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents/INC-001/proposals",
            Some(json!({
                "title": "Aislar servidor",
                "scope": "Solo el servidor de facturación",
                "expected_impact": "Reduce exposición",
                "required_approvals": 2
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let proposal_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            &format!("/api/proposals/{proposal_id}/decisions"),
            Some(json!({"action": "aprobar", "reason": "Primera aprobación"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/proposals", None))
        .await
        .unwrap();
    let proposals = json_body(res).await;
    let target = proposals
        .as_array()
        .unwrap()
        .iter()
        .find(|proposal| proposal["id"] == proposal_id)
        .unwrap();
    assert_eq!(target["status"], "pendiente");

    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            &format!("/api/proposals/{proposal_id}/decisions"),
            Some(json!({"action": "aprobar", "reason": "Repetida"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/proposals/{proposal_id}/decisions"),
            Some(json!({"action": "aprobar", "reason": "Segunda aprobación"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/proposals", None))
        .await
        .unwrap();
    let proposals = json_body(res).await;
    let target = proposals
        .as_array()
        .unwrap()
        .iter()
        .find(|proposal| proposal["id"] == proposal_id)
        .unwrap();
    assert_eq!(target["status"], "aprobada");

    sqlx::query("UPDATE incidents SET sla_due_at = NOW() - INTERVAL '1 hour' WHERE id = 'INC-001'")
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/sla/overdue", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let overdue = json_body(res).await;
    assert!(overdue
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == "INC-001"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/analytics/overview", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let overview = json_body(res).await;
    assert!(overview["overdue_sla"].as_i64().unwrap() >= 1);
    assert!(overview["active_users"].as_i64().unwrap() >= 3);
    assert!(overview["incidents_by_status"].is_object());
}

#[tokio::test]
async fn reports_audit_export_and_job_queue_work() {
    let emails: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_emails = emails.clone();
    let mock_app = Router::new().route(
        "/emails",
        axum::routing::post(move |body: String| {
            let mock_emails = mock_emails.clone();
            async move {
                mock_emails.lock().unwrap().push(body);
                axum::Json(json!({"id": "email_report"}))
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
    config.email = Some(backend::config::EmailConfig {
        api_key: "re_test".to_string(),
        from: "Sentinel <no-reply@sentinel.test>".to_string(),
        api_base: format!("http://{addr}"),
    });
    let state = test_state_with(config).await;
    let state_ref = state.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/reports/schedules",
            Some(json!({"frequency": "daily", "recipient_email": "jefe@acme.test"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let schedule_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/reports/schedules/{schedule_id}/run"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["sent"], true);
    let sent = emails.lock().unwrap().clone();
    assert!(sent
        .iter()
        .any(|body| body.contains("jefe@acme.test") && body.contains("Reporte ejecutivo")));

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/reports/executive", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(json_body(res).await["metrics"]["decisions_total"].is_number());

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/audit-logs/export.csv", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csv = body_text(res).await;
    assert!(csv.starts_with('\u{FEFF}'));
    assert!(csv.contains("report.sent"));

    let job_id =
        backend::handlers::jobs::enqueue(&state_ref.pool, "maintenance.cleanup", json!({}))
            .await
            .unwrap();
    let processed = backend::handlers::jobs::process_jobs(&state_ref, 5)
        .await
        .unwrap();
    assert!(processed >= 1);
    let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&state_ref.pool)
        .await
        .unwrap();
    assert_eq!(status, "done");

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/jobs", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(json_body(res)
        .await
        .as_array()
        .unwrap()
        .iter()
        .any(|job| job["job_type"] == "maintenance.cleanup" && job["status"] == "done"));

    // Observabilidad de jobs: resumen, fallos recientes y reintento manual.
    let failed_job =
        backend::handlers::jobs::enqueue(&state_ref.pool, "maintenance.cleanup", json!({}))
            .await
            .unwrap();
    sqlx::query(
        "UPDATE jobs SET status = 'failed', attempts = 3, last_error = 'fallo de prueba'
         WHERE id = $1",
    )
    .bind(failed_job)
    .execute(&state_ref.pool)
    .await
    .unwrap();

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/jobs/summary", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/jobs/summary", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let summary = json_body(res).await;
    assert!(summary["total"].as_i64().unwrap() >= 2);
    assert!(summary["by_status"]["failed"].as_i64().unwrap() >= 1);
    assert!(
        summary["by_type"]["maintenance.cleanup"]["done"]
            .as_i64()
            .unwrap()
            >= 1
    );
    assert!(summary["failures_24h"].as_i64().unwrap() >= 1);
    assert!(summary["recent_failures"]
        .as_array()
        .unwrap()
        .iter()
        .any(|job| job["id"] == failed_job && job["last_error"] == "fallo de prueba"));
    assert!(summary.get("stalled_running").is_some());

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/jobs/{failed_job}/retry"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let retried = json_body(res).await;
    assert_eq!(retried["status"], "pending");
    assert_eq!(retried["attempts"], 0);
    let db_state: (String, i32, Option<String>) =
        sqlx::query_as("SELECT status, attempts, last_error FROM jobs WHERE id = $1")
            .bind(failed_job)
            .fetch_one(&state_ref.pool)
            .await
            .unwrap();
    assert_eq!(db_state.0, "pending");
    assert_eq!(db_state.1, 0);
    assert!(db_state.2.is_none());
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/jobs/{failed_job}/retry"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/jobs/999999999/retry",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn attachments_use_s3_when_configured() {
    let store: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let auth_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_store = store.clone();
    let mock_auth = auth_headers.clone();
    let mock_app = Router::new().route(
        "/bucket/*key",
        axum::routing::any(
            move |method: axum::http::Method,
                  uri: axum::http::Uri,
                  headers: axum::http::HeaderMap,
                  body: Bytes| {
                let mock_store = mock_store.clone();
                let mock_auth = mock_auth.clone();
                async move {
                    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
                        mock_auth.lock().unwrap().push(auth.to_string());
                    }
                    let key = uri.path().to_string();
                    if method == axum::http::Method::PUT {
                        mock_store.lock().unwrap().insert(key, body.to_vec());
                        (StatusCode::OK, Bytes::new())
                    } else if method == axum::http::Method::GET {
                        let data = mock_store
                            .lock()
                            .unwrap()
                            .get(&key)
                            .cloned()
                            .unwrap_or_default();
                        (StatusCode::OK, Bytes::from(data))
                    } else {
                        (StatusCode::METHOD_NOT_ALLOWED, Bytes::new())
                    }
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let url = base_url();
    let mut config = config_with(url);
    config.s3 = Some(backend::config::S3Config {
        endpoint: format!("http://{addr}"),
        bucket: "bucket".to_string(),
        access_key: "AKIATEST".to_string(),
        secret_key: "secret".to_string(),
        region: "us-east-1".to_string(),
    });
    let state = test_state_with(config).await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/incidents/INC-001/attachments")
                .method("POST")
                .header("x-sentinel-company", "ACME-001")
                .header("x-sentinel-user", "USR-ACME-ANALYST")
                .header("x-filename", "s3.txt")
                .header("content-type", "text/plain")
                .body(Body::from("contenido en s3"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let attachment_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/attachments/{attachment_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_text(res).await, "contenido en s3");
    let recorded = auth_headers.lock().unwrap().clone();
    assert!(recorded
        .iter()
        .all(|header| header.starts_with("AWS4-HMAC-SHA256 Credential=AKIATEST/")));
    assert!(!store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn retention_cleanup_respects_plan_age() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);
    let auth = register_user(&app, "retention@example.com").await;
    let access = auth["access_token"].as_str().unwrap().to_string();
    let company_id = auth["user"]["company_id"].as_str().unwrap().to_string();
    let res = send_with_headers(
        &app,
        "POST",
        "/api/incidents",
        bearer(&access),
        Some(json!({"title": "Viejo", "severity": "baja", "summary": "Retención"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let incident_id = json_body(res).await["id"].as_str().unwrap().to_string();
    // Empresa en plan Equipo (prueba): 400 días aún no supera 365 -> se borra.
    sqlx::query("UPDATE incidents SET updated_at = NOW() - INTERVAL '400 days' WHERE id = $1")
        .bind(&incident_id)
        .execute(&pool)
        .await
        .unwrap();
    backend::handlers::maintenance::run_cleanup(&pool)
        .await
        .unwrap();
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM incidents WHERE id = $1)")
        .bind(&incident_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!exists);
    let _ = company_id;
}

#[tokio::test]
async fn pwa_manifest_and_service_worker_are_served() {
    let state = test_state().await;
    let app = app(state);
    let res = app
        .clone()
        .oneshot(request("GET", "/static/manifest.webmanifest", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("content-type").unwrap(),
        "application/manifest+json; charset=utf-8"
    );
    let manifest = body_text(res).await;
    assert!(manifest.contains("standalone"));

    let res = app
        .oneshot(request("GET", "/sw.js", &[], None))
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
}

#[tokio::test]
async fn autonomous_detection_blocks_ip_and_creates_verdict_incident() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    for _ in 0..5 {
        let res = send_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            vec![("x-forwarded-for", "198.51.100.9".to_string())],
            Some(json!({"email": "admin@acme.test", "password": "Incorrecta123!"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/security/detect", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let report = json_body(res).await;
    assert!(report["threats_found"].as_u64().unwrap() >= 1);
    assert!(report["blocked_ips"].as_u64().unwrap() >= 1);

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/security/blocked", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let blocked = json_body(res).await;
    let block = blocked
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["value"] == "198.51.100.9")
        .expect("IP bloqueada");
    let block_id = block["id"].as_str().unwrap().to_string();
    assert_eq!(block["active"], true);

    let res = from_ip(&app, "198.51.100.9").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = from_ip(&app, "198.51.100.10").await;
    assert_eq!(res.status(), StatusCode::OK);

    let incident: Option<(String, bool, f64)> = sqlx::query_as(
        "SELECT verdict, quarantined, verdict_confidence FROM incidents
         WHERE company_id = 'ACME-001' AND tags @> ARRAY['seguridad', 'login_failed']::text[]
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    let (verdict, quarantined, confidence) = incident.expect("incidente de seguridad");
    assert_eq!(verdict, "ataque_confirmado");
    assert!(quarantined);
    assert!(confidence >= 0.9);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/security/blocked/{block_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = from_ip(&app, "198.51.100.9").await;
    assert_eq!(res.status(), StatusCode::OK);

    // Política monitor: detecta y crea incidente pero no bloquea.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "PUT",
            "/api/security/policy",
            Some(json!({
                "mode": "monitor",
                "auto_block_ips": true,
                "auto_disable_users": false,
                "auto_revoke_keys": true
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    for _ in 0..5 {
        let res = send_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            vec![("x-forwarded-for", "198.51.100.11".to_string())],
            Some(json!({"email": "admin@acme.test", "password": "Incorrecta123!"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/security/detect", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["blocked_ips"], 0);
    let res = from_ip(&app, "198.51.100.11").await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/security/blocked", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn incident_classification_distinguishes_attack_and_false_positive() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents",
            Some(json!({
                "title": "Ataque detectado en servidor",
                "severity": "alta",
                "summary": "Fuerza bruta con malware y acceso no autorizado desde 203.0.113.55"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let incident = json_body(res).await;
    let incident_id = incident["id"].as_str().unwrap().to_string();
    assert_eq!(incident["verdict"], "ataque_confirmado");
    assert_eq!(incident["quarantined"], true);
    assert!(incident["verdict_confidence"].as_f64().unwrap() > 0.7);

    let res = from_ip(&app, "203.0.113.55").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/incidents/{incident_id}/containment"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let actions = json_body(res).await;
    assert!(actions
        .as_array()
        .unwrap()
        .iter()
        .any(|action| action["action_type"] == "block_ip" && action["target"] == "203.0.113.55"));
    assert!(actions
        .as_array()
        .unwrap()
        .iter()
        .any(|action| action["action_type"] == "quarantine_incident"));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents",
            Some(json!({
                "title": "Revisión de mantenimiento",
                "severity": "baja",
                "summary": "Prueba sintética de mantenimiento programado; falso positivo sin impacto desde 198.51.100.77"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let benign = json_body(res).await;
    assert_eq!(benign["verdict"], "falso_positivo");
    assert_eq!(benign["quarantined"], false);
    let res = from_ip(&app, "198.51.100.77").await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/incidents/{incident_id}/classify"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["verdict"], "ataque_confirmado");

    let res = app
        .clone()
        .oneshot(global_viewer(
            "POST",
            "/api/incidents/INC-001/classify",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = send_with_headers(
        &app,
        "GET",
        "/api/incidents?q=1%27%20OR%201%3D1%20--",
        vec![("x-forwarded-for", "198.51.100.20".to_string())],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn ai_byo_and_platform_addon_pricing_work() {
    let captured: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let mock_captured = captured.clone();
    let mock_app = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |headers: axum::http::HeaderMap, body: String| {
            let mock_captured = mock_captured.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                mock_captured.lock().unwrap().push((auth, body.clone()));
                let is_byo = body.contains("byo-model");
                let summary = if is_byo {
                    "Respuesta BYO"
                } else {
                    "Respuesta Plataforma"
                };
                let content = json!({
                    "summary": summary,
                    "facts": [{"statement": "Hecho de prueba", "evidence_ids": ["EV-001"]}],
                    "hypotheses": [],
                    "missing_data": []
                })
                .to_string();
                axum::Json(json!({
                    "choices": [{"message": {"content": content}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                }))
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
    config.llm = Some(backend::config::LlmConfig {
        api_key: "platform-key".to_string(),
        base_url: format!("http://{addr}/v1"),
        model: "platform-model".to_string(),
        monthly_token_budget: 100000,
        input_usd_per_1m: 1.0,
        output_usd_per_1m: 2.0,
        embedding_model: None,
    });
    let state = test_state_with(config).await;
    let pool = state.pool.clone();
    let app = app(state);
    sqlx::query(
        "UPDATE subscriptions SET plan = 'SENTINEL-LEDGER-EMPRESA' WHERE company_id = 'ACME-001'",
    )
    .execute(&pool)
    .await
    .unwrap();

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ai/pricing", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let pricing = json_body(res).await;
    assert_eq!(pricing["platform_addon_price_usd"], 49.0);
    assert_eq!(pricing["modes"].as_array().unwrap().len(), 3);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "PUT",
            "/api/ai/settings",
            Some(json!({
                "mode": "byo",
                "base_url": format!("http://{addr}/v1"),
                "model": "byo-model",
                "api_key": "sk-byo-super-secret"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let settings = json_body(res).await;
    assert_eq!(settings["mode"], "byo");
    assert_eq!(settings["has_api_key"], true);
    assert!(settings.get("api_key").is_none());
    let encrypted: Option<String> = sqlx::query_scalar(
        "SELECT api_key_encrypted FROM company_ai_settings WHERE company_id = 'ACME-001'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let encrypted = encrypted.expect("clave cifrada");
    assert!(!encrypted.contains("sk-byo-super-secret"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/analysis", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["summary"], "Respuesta BYO");
    let calls = captured.lock().unwrap().clone();
    let (auth, body) = calls.last().unwrap();
    assert_eq!(auth, "Bearer sk-byo-super-secret");
    assert!(body.contains("byo-model"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ai/usage", None))
        .await
        .unwrap();
    let usage = json_body(res).await;
    assert_eq!(usage["mode"], "byo");
    assert_eq!(usage["recent"][0]["billing_mode"], "byo");
    assert_eq!(usage["cost_usd"], 0.0);

    // Plataforma requiere addon.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "PUT",
            "/api/ai/settings",
            Some(json!({"mode": "platform"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYMENT_REQUIRED);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/ai-addon",
            Some(json!({"enabled": true})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let addon = json_body(res).await;
    assert_eq!(addon["monthly_price_usd"], 49.0);
    let invoice_id = addon["invoice_id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/invoices", None))
        .await
        .unwrap();
    let invoices = json_body(res).await;
    let ai_invoice = invoices
        .as_array()
        .unwrap()
        .iter()
        .find(|invoice| invoice["id"] == invoice_id)
        .expect("factura del addon");
    assert_eq!(ai_invoice["amount_usd"], 49);
    assert_eq!(ai_invoice["status"], "pendiente");

    let res = app
        .clone()
        .oneshot(acme_admin(
            "PUT",
            "/api/ai/settings",
            Some(json!({"mode": "platform"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/incidents/INC-001/analysis", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["summary"], "Respuesta Plataforma");
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ai/usage", None))
        .await
        .unwrap();
    let usage = json_body(res).await;
    assert_eq!(usage["mode"], "platform");
    assert_eq!(usage["recent"][0]["billing_mode"], "platform");

    let res = app
        .clone()
        .oneshot(acme(
            "PUT",
            "/api/ai/settings",
            Some(json!({"mode": "platform"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/billing/ai-addon",
            Some(json!({"enabled": false})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/ai/settings", None))
        .await
        .unwrap();
    let settings = json_body(res).await;
    assert_eq!(settings["mode"], "local");
    assert_eq!(settings["ai_platform_addon"], false);
}

#[tokio::test]
async fn secops_monitoring_assets_detection_response_and_hardening_work() {
    let mock_app = Router::new()
        .route("/up", axum::routing::get(|| async { StatusCode::OK }))
        .route(
            "/down",
            axum::routing::get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/monitor-targets",
            Some(json!({
                "name": "Servicio caído",
                "url": format!("http://{addr}/down"),
                "interval_seconds": 10
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/monitor-targets",
            Some(json!({
                "name": "Servicio sano",
                "url": format!("http://{addr}/up"),
                "interval_seconds": 10
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/monitoring/run", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let run = json_body(res).await;
    assert_eq!(run["targets_checked"], 2);
    assert_eq!(run["targets_down"], 1);
    let monitor_incident: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE company_id = 'ACME-001' AND tags @> ARRAY['monitoreo']::text[]",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(monitor_incident, 1);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/assets",
            Some(json!({
                "name": "Servidor crítico",
                "hostname": "srv-01",
                "ip": "203.0.113.66",
                "os": "linux",
                "criticality": "alta",
                "tags": ["produccion"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let asset = json_body(res).await;
    let asset_id = asset["id"].as_str().unwrap().to_string();
    let agent_token = asset["agent_token"].as_str().unwrap().to_string();
    let agent_headers = vec![("authorization", format!("Bearer {agent_token}"))];

    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({
            "ip": "203.0.113.66",
            "metrics": {"cpu_percent": 42.5, "memory_percent": 55.0, "disk_percent": 70.0},
            "controls": [
                {"control_type": "firewall", "name": "ufw", "status": "disabled", "version": "0.36"},
                {"control_type": "antivirus", "name": "clamav", "status": "enabled", "version": "1.0"}
            ]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let checkin = json_body(res).await;
    assert_eq!(checkin["asset_id"], asset_id);
    assert_eq!(checkin["status"], "online");

    let res = app
        .clone()
        .oneshot(acme("GET", &format!("/api/assets/{asset_id}"), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let detail = json_body(res).await;
    assert_eq!(detail["metrics"][0]["cpu_percent"], 42.5);
    assert_eq!(detail["controls"].as_array().unwrap().len(), 2);
    assert!(detail["hardening_findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |finding| finding["check_name"] == "firewall_enabled" && finding["status"] == "failed"
        ));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules",
            Some(json!({
                "name": "Mimikatz",
                "event_type": "process_start",
                "field": "process_name",
                "operator": "contains",
                "value": "mimikatz",
                "severity": "alta",
                "mitre": "T1003"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "asset_id": asset_id,
                "event_type": "process_start",
                "process_name": "mimikatz.exe",
                "command_line": "mimikatz sekurlsa::logonpasswords",
                "source_ip": "203.0.113.66",
                "severity": "alta",
                "raw": {"pid": 4242}
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ingest = json_body(res).await;
    assert!(!ingest["incident_ids"].as_array().unwrap().is_empty());

    let incident: Option<(String, String, bool)> = sqlx::query_as(
        "SELECT id, verdict, quarantined FROM incidents
         WHERE company_id = 'ACME-001' AND title = '[DETECCIÓN] Mimikatz' LIMIT 1",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    let (detection_incident_id, verdict, quarantined) = incident.expect("incidente de detección");
    assert_eq!(verdict, "ataque_confirmado");
    assert!(quarantined);

    let res = app
        .clone()
        .oneshot(acme("GET", &format!("/api/assets/{asset_id}"), None))
        .await
        .unwrap();
    let isolated = json_body(res).await;
    assert_eq!(isolated["isolated"], true);
    assert_eq!(isolated["status"], "isolated");

    let res = from_ip(&app, "203.0.113.66").await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let commands = json_body(res).await["commands"].as_array().unwrap().clone();
    let isolate_command = commands
        .iter()
        .find(|command| command["command_type"] == "isolate_network")
        .expect("comando de aislamiento");
    let isolate_id = isolate_command["id"].as_str().unwrap().to_string();
    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/agents/commands/{isolate_id}/ack"),
        agent_headers.clone(),
        Some(json!({"status": "completed", "result": {"isolated": true}})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/assets/{asset_id}/commands"),
            Some(json!({"command_type": "enable_firewall"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let firewall_command_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({})),
    )
    .await;
    let commands = json_body(res).await["commands"].as_array().unwrap().clone();
    assert!(commands
        .iter()
        .any(|command| command["id"] == firewall_command_id));
    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/agents/commands/{firewall_command_id}/ack"),
        agent_headers.clone(),
        Some(json!({
            "status": "completed",
            "result": {"controls": [
                {"control_type": "firewall", "name": "ufw", "status": "enabled", "version": "0.36"}
            ]}
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/hardening/overview", None))
        .await
        .unwrap();
    let hardening = json_body(res).await;
    assert!(hardening["passed"].as_i64().unwrap() >= 1);
    assert!(hardening["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |finding| finding["check_name"] == "firewall_enabled" && finding["status"] == "passed"
        ));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/protection/overview", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!json_body(res).await["controls"]
        .as_array()
        .unwrap()
        .is_empty());

    // Activo sin heartbeat -> offline y nuevo incidente de monitoreo.
    sqlx::query("UPDATE assets SET last_seen = NOW() - INTERVAL '10 minutes' WHERE id = $1")
        .bind(&asset_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE assets SET isolated = FALSE, status = 'online' WHERE id = $1")
        .bind(&asset_id)
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/monitoring/run", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["assets_marked_offline"], 1);
    let offline_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE company_id = 'ACME-001' AND title LIKE '[MONITOREO] Activo sin conexión:%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(offline_incidents, 1);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/monitoring/overview", None))
        .await
        .unwrap();
    let overview = json_body(res).await;
    assert_eq!(overview["assets_offline"], 1);
    assert!(overview["open_incidents"].as_i64().unwrap() >= 2);
    let _ = detection_incident_id;
}

#[tokio::test]
async fn secops_threat_intel_hunts_and_forensics_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/assets",
            Some(json!({
                "name": "Estación SOC",
                "hostname": "soc-01",
                "ip": "203.0.113.88",
                "os": "windows",
                "criticality": "media"
            })),
        ))
        .await
        .unwrap();
    let asset = json_body(res).await;
    let asset_id = asset["id"].as_str().unwrap().to_string();
    let agent_token = asset["agent_token"].as_str().unwrap().to_string();
    let agent_headers = vec![("authorization", format!("Bearer {agent_token}"))];

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/threat-intel/indicators",
            Some(json!({
                "indicator_type": "ip",
                "value": "198.51.100.250",
                "threat_type": "c2",
                "confidence": 90,
                "source": "feed-prueba"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "asset_id": asset_id,
                "event_type": "network_connection",
                "process_name": "curl",
                "command_line": "curl https://198.51.100.250/exfil",
                "source_ip": "198.51.100.250",
                "dest_ip": "203.0.113.88",
                "severity": "media"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!json_body(res).await["incident_ids"]
        .as_array()
        .unwrap()
        .is_empty());
    let ioc_incident: Option<(String, String)> = sqlx::query_as(
        "SELECT title, verdict FROM incidents
         WHERE company_id = 'ACME-001' AND tags @> ARRAY['ioc']::text[] LIMIT 1",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    let (title, verdict) = ioc_incident.expect("incidente IoC");
    assert!(title.contains("198.51.100.250"));
    assert_eq!(verdict, "ataque_confirmado");

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "asset_id": asset_id,
                "event_type": "process_start",
                "process_name": "mimikatz.exe",
                "command_line": "mimikatz sekurlsa",
                "user_name": "admin",
                "source_ip": "203.0.113.88",
                "severity": "alta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/hunts/run",
            Some(json!({"process_name": "mimikatz", "since_minutes": 60})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let hunt = json_body(res).await;
    assert!(hunt["count"].as_u64().unwrap() >= 1);
    assert_eq!(hunt["events"][0]["process_name"], "mimikatz.exe");

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/hunts/saved",
            Some(json!({
                "name": "Credential dumping",
                "hypothesis": "Uso de mimikatz en estaciones",
                "query": {"process_name": "mimikatz"}
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let hunt_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/hunts/saved", None))
        .await
        .unwrap();
    assert!(json_body(res)
        .await
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == hunt_id));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents",
            Some(json!({
                "title": "Caso forense",
                "severity": "media",
                "summary": "Prueba sintética para recolección forense"
            })),
        ))
        .await
        .unwrap();
    let incident_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/incidents/{incident_id}/forensics"),
            Some(json!({"asset_id": asset_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let collection = json_body(res).await;
    let collection_id = collection["id"].as_str().unwrap().to_string();
    let command_id = collection["command_id"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let commands = json_body(res).await["commands"].as_array().unwrap().clone();
    assert!(commands.iter().any(
        |command| command["id"] == command_id && command["command_type"] == "collect_forensics"
    ));

    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/agents/commands/{command_id}/ack"),
        agent_headers.clone(),
        Some(json!({
            "status": "completed",
            "result": {"artifacts": [
                {"type": "process_list", "data": ["mimikatz.exe"]},
                {"type": "network_connections", "data": ["198.51.100.250:443"]}
            ]}
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/incidents/{incident_id}/forensics"),
            None,
        ))
        .await
        .unwrap();
    let collections = json_body(res).await;
    let found = collections
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == collection_id)
        .unwrap();
    assert_eq!(found["status"], "completed");
    assert_eq!(found["artifacts"].as_array().unwrap().len(), 2);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["status"], "completed");

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/threat-intel/indicators", None))
        .await
        .unwrap();
    let indicators = json_body(res).await;
    let indicator_id = indicators[0]["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme(
            "DELETE",
            &format!("/api/threat-intel/indicators/{indicator_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Agente sin token no puede ingresar.
    let res = send_with_headers(&app, "POST", "/api/agents/checkin", vec![], Some(json!({}))).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn secops_advanced_forensics_custody_hardening_sigma_and_playbooks_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/assets",
            Some(json!({
                "name": "Servidor avanzado",
                "hostname": "adv-01",
                "ip": "203.0.113.66",
                "os": "linux",
                "criticality": "alta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let asset = json_body(res).await;
    let asset_id = asset["id"].as_str().unwrap().to_string();
    let agent_token = asset["agent_token"].as_str().unwrap().to_string();
    let agent_headers = vec![("authorization", format!("Bearer {agent_token}"))];

    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({
            "controls": [
                {"control_type": "firewall", "name": "ufw", "status": "disabled", "detail": "inactivo"}
            ],
            "hardening": [
                {"check_name": "firewall_enabled", "status": "failed", "severity": "alta",
                 "detail": "ufw desactivado", "recommendation": "Activar firewall"}
            ]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/hardening/overview", None))
        .await
        .unwrap();
    let hardening = json_body(res).await;
    assert_eq!(hardening["failed"], 1);
    let finding_id = hardening["findings"][0]["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/hardening/remediate",
            Some(json!({"finding_id": finding_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let remediation = json_body(res).await;
    let command_id = remediation["commands"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        remediation["commands"][0]["command_type"],
        "enable_firewall"
    );

    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let commands = json_body(res).await["commands"].as_array().unwrap().clone();
    assert!(commands.iter().any(|command| command["id"] == command_id));

    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/agents/commands/{command_id}/ack"),
        agent_headers.clone(),
        Some(json!({
            "status": "completed",
            "result": {
                "controls": [
                    {"control_type": "firewall", "name": "ufw", "status": "enabled", "version": "0.36"}
                ],
                "hardening": [
                    {"check_name": "firewall_enabled", "status": "passed", "severity": "alta",
                     "detail": "ufw activo", "recommendation": ""}
                ]
            }
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/hardening/overview", None))
        .await
        .unwrap();
    let hardening = json_body(res).await;
    assert_eq!(hardening["failed"], 0);
    assert_eq!(hardening["score_percent"], 100.0);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/protection/overview", None))
        .await
        .unwrap();
    let protection = json_body(res).await;
    assert!(protection["controls"]
        .as_array()
        .unwrap()
        .iter()
        .any(|control| control["control_type"] == "firewall" && control["status"] == "enabled"));

    let sigma_yaml = "title: PowerShell cifrado\nid: sigma-test-1\nlevel: high\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains: '-enc'\n  condition: selection\ntags:\n  - attack.t1059.001\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/import-sigma",
            Some(json!({"sigma_yaml": sigma_yaml})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let imported = json_body(res).await;
    assert_eq!(imported["imported"], 1);
    let rule = &imported["rules"][0];
    assert_eq!(rule["field"], "command_line");
    assert_eq!(rule["operator"], "contains");
    assert_eq!(rule["severity"], "alta");
    assert_eq!(rule["mitre"], "T1059.001");
    assert_eq!(rule["event_type"], "process_start");

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "asset_id": asset_id,
                "event_type": "process_start",
                "process_name": "powershell.exe",
                "command_line": "powershell.exe -enc SQBFAFgA",
                "source_ip": "203.0.113.66",
                "severity": "alta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let detection = json_body(res).await;
    let incident_id = detection["incident_ids"][0]
        .as_str()
        .expect("incidente de regla Sigma")
        .to_string();

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents",
            Some(json!({
                "title": "Caso cadena de custodia",
                "severity": "media",
                "summary": "Prueba de custodia y firma forense"
            })),
        ))
        .await
        .unwrap();
    let custody_incident_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/incidents/{custody_incident_id}/forensics"),
            Some(json!({"asset_id": asset_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let collection = json_body(res).await;
    let collection_id = collection["id"].as_str().unwrap().to_string();
    let forensics_command = collection["command_id"].as_str().unwrap().to_string();

    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let commands = json_body(res).await["commands"].as_array().unwrap().clone();
    assert!(commands
        .iter()
        .any(|command| command["id"] == forensics_command));

    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/agents/commands/{forensics_command}/ack"),
        agent_headers.clone(),
        Some(json!({
            "status": "completed",
            "result": {"artifacts": [
                {"type": "process_list", "data": ["powershell.exe"]},
                {"type": "network_connections", "data": ["198.51.100.10:443"]}
            ]}
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}"),
            None,
        ))
        .await
        .unwrap();
    let forensics = json_body(res).await;
    assert_eq!(forensics["status"], "completed");
    assert!(forensics["artifacts_hash"].as_str().unwrap().len() == 64);
    assert!(forensics["signature"]
        .as_str()
        .unwrap()
        .starts_with("hmac-sha256="));

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/verify"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let verified = json_body(res).await;
    assert_eq!(verified["intact"], true);
    assert_eq!(verified["hash_matches"], true);
    assert_eq!(verified["signature_valid"], true);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/forensics/{collection_id}/custody"),
            Some(json!({"action": "exported", "details": {"dest": "perito"}})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/custody"),
            None,
        ))
        .await
        .unwrap();
    let custody = json_body(res).await;
    let actions: Vec<String> = custody["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["action"].as_str().map(str::to_string))
        .collect();
    for expected in ["requested", "collected", "verified", "exported"] {
        assert!(
            actions.iter().any(|action| action == expected),
            "falta {expected}"
        );
    }

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/manifest"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let manifest = json_body(res).await;
    assert_eq!(
        manifest["collection"]["artifacts_hash"],
        forensics["artifacts_hash"]
    );
    assert!(manifest["exported_at"].is_string());

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/forensics", None))
        .await
        .unwrap();
    let listed = json_body(res).await;
    assert!(listed
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == collection_id && item["status"] == "completed"));

    // Seguridad multiempresa: otra empresa no puede ver ni listar la evidencia.
    let res = app
        .clone()
        .oneshot(global_viewer(
            "GET",
            &format!("/api/forensics/{collection_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = app
        .clone()
        .oneshot(global_viewer("GET", "/api/forensics", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 0);

    // Manipulación de artefactos: la verificación debe detectar el cambio.
    sqlx::query(
        "UPDATE forensic_collections
         SET artifacts = '{\"tampered\": true}'::jsonb
         WHERE id = $1",
    )
    .bind(&collection_id)
    .execute(&pool)
    .await
    .unwrap();
    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/verify"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let tampered = json_body(res).await;
    assert_eq!(tampered["intact"], false);
    assert_eq!(tampered["hash_matches"], false);
    let _ = incident_id;
}

#[tokio::test]
async fn secops_advanced_playbooks_ueba_discovery_metrics_hunts_and_feeds_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/assets",
            Some(json!({
                "name": "Activo playbook",
                "hostname": "pb-01",
                "ip": "203.0.113.200",
                "os": "linux",
                "criticality": "critica"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let asset = json_body(res).await;
    let asset_id = asset["id"].as_str().unwrap().to_string();
    let agent_token = asset["agent_token"].as_str().unwrap().to_string();
    let agent_headers = vec![("authorization", format!("Bearer {agent_token}"))];

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/playbooks",
            Some(json!({
                "name": "Contención automática",
                "trigger_event": "ataque_confirmado",
                "conditions": {"severity": ["alta", "critica"]},
                "steps": [
                    {"action": "tag_incident", "args": {"tags": ["playbook-auto"]}},
                    {"action": "isolate_asset", "args": {"asset_id": asset_id}}
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let playbook_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/threat-intel/indicators",
            Some(json!({
                "indicator_type": "ip",
                "value": "198.51.100.77",
                "threat_type": "c2",
                "confidence": 95,
                "source": "test"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "asset_id": asset_id,
                "event_type": "network_connection",
                "process_name": "curl",
                "command_line": "curl https://198.51.100.77/payload",
                "source_ip": "198.51.100.77",
                "dest_ip": "203.0.113.200",
                "severity": "alta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let incident_id = json_body(res).await["incident_ids"][0]
        .as_str()
        .unwrap()
        .to_string();

    let tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = $1")
        .bind(&incident_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(tags.contains(&"playbook-auto".to_string()));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "GET",
            &format!("/api/playbooks/runs?incident_id={incident_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let runs = json_body(res).await;
    let run = &runs[0];
    assert_eq!(run["playbook_id"], playbook_id);
    assert_eq!(run["status"], "awaiting_approval");
    assert_eq!(run["results"][0]["action"], "tag_incident");
    assert_eq!(run["results"][0]["status"], "completed");
    assert_eq!(run["results"][1]["action"], "isolate_asset");
    assert_eq!(run["results"][1]["status"], "pending_approval");
    let run_id = run["id"].as_str().unwrap().to_string();

    // Un lector no puede aprobar acciones destructivas.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/approve"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/approve"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let approved = json_body(res).await;
    assert_eq!(approved["status"], "completed");
    assert_eq!(approved["results"][1]["status"], "completed");
    let isolated: bool = sqlx::query_scalar("SELECT isolated FROM assets WHERE id = $1")
        .bind(&asset_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(isolated);

    for _ in 0..6 {
        let res = app
            .clone()
            .oneshot(acme(
                "POST",
                "/api/telemetry/events",
                Some(json!({
                    "asset_id": asset_id,
                    "event_type": "process_start",
                    "process_name": "mimikatz.exe",
                    "command_line": "mimikatz sekurlsa",
                    "user_name": "root",
                    "source_ip": "203.0.113.201",
                    "severity": "alta"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ueba/anomalies", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ueba = json_body(res).await;
    assert!(ueba["count"].as_u64().unwrap() >= 1);
    let kinds: Vec<String> = ueba["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|anomaly| anomaly["kind"].as_str().map(str::to_string))
        .collect();
    assert!(kinds.iter().any(|kind| kind == "user_spike"));
    assert!(kinds.iter().any(|kind| kind == "new_high_severity_process"));

    let res = app
        .clone()
        .oneshot(acme("POST", "/api/ueba/analyze", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ueba_analysis = json_body(res).await;
    assert!(!ueba_analysis["incident_ids"].as_array().unwrap().is_empty());
    let ueba_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE company_id = 'ACME-001' AND tags @> ARRAY['ueba']::text[]",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ueba_incidents >= 1);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/discovery/assets",
            Some(json!({"ip": "203.0.113.150", "hostname": "snmp-switch", "source": "snmp"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let discovered_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/discovery/assets/{discovered_id}/promote"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let promoted = json_body(res).await;
    assert!(promoted["agent_token"]
        .as_str()
        .unwrap()
        .starts_with("agt_"));

    let res = send_with_headers(
        &app,
        "POST",
        "/api/agents/checkin",
        agent_headers.clone(),
        Some(json!({
            "discovered_assets": [{"ip": "203.0.113.151", "hostname": "peer-01"}],
            "metric_samples": [
                {"source": "snmp", "metric_name": "ifInOctets", "value": 1234.5,
                 "labels": {"if": "eth0"}}
            ]
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/discovery/assets", None))
        .await
        .unwrap();
    let discovered = json_body(res).await;
    assert!(discovered
        .as_array()
        .unwrap()
        .iter()
        .any(|asset| asset["ip"] == "203.0.113.151" && asset["hostname"] == "peer-01"));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/metrics/samples",
            Some(json!({
                "source": "netflow",
                "samples": [
                    {"metric_name": "bytes_out", "value": 500.0,
                     "labels": {"dst": "203.0.113.9"}}
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    assert_eq!(json_body(res).await["inserted"], 1);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/metrics/samples?source=snmp", None))
        .await
        .unwrap();
    let snmp = json_body(res).await;
    assert!(snmp
        .as_array()
        .unwrap()
        .iter()
        .any(|sample| sample["metric_name"] == "ifInOctets"));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/hunts/saved",
            Some(json!({
                "name": "Mimikatz check",
                "hypothesis": "Credential dumping",
                "query": {"process_name": "mimikatz"},
                "schedule_frequency": "daily"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let hunt = json_body(res).await;
    assert_eq!(hunt["schedule_frequency"], "daily");
    let hunt_id = hunt["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme(
            "PATCH",
            &format!("/api/hunts/saved/{hunt_id}"),
            Some(json!({"schedule_frequency": "weekly", "enabled": true})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["schedule_frequency"], "weekly");

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/hunts/saved/{hunt_id}/run"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let hunt_run = json_body(res).await;
    assert!(hunt_run["count"].as_u64().unwrap() >= 1);
    assert!(hunt_run["incident_id"].is_string());
    let hunt_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE company_id = 'ACME-001' AND title LIKE '[HUNT]%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(hunt_incidents >= 1);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buffer = [0u8; 4096];
            let read = AsyncReadExt::read(&mut socket, &mut buffer)
                .await
                .unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..read]);
            let (content_type, body) = if request.contains("/misp") {
                (
                    "application/json",
                    r#"{"response":[{"Attribute":[{"type":"domain","value":"malicious.example","category":"Network activity"},{"type":"sha256","value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","category":"Payload"}]}]}"#,
                )
            } else if request.contains("/csv") {
                (
                    "text/csv",
                    "indicator_type,value,threat_type,confidence\nip,198.51.100.101,scanner,80\n",
                )
            } else {
                (
                    "application/json",
                    r#"{"type":"bundle","objects":[{"type":"indicator","pattern":"[ipv4-addr:value = '198.51.100.99']","labels":["c2"],"confidence":90,"valid_until":"2030-01-01T00:00:00Z"}]}"#,
                )
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = AsyncWriteExt::write_all(&mut socket, response.as_bytes()).await;
            let _ = AsyncWriteExt::shutdown(&mut socket).await;
        }
    });

    for (name, feed_type, path) in [
        ("STIX test", "stix", "stix"),
        ("MISP test", "misp", "misp"),
        ("CSV test", "csv", "csv"),
    ] {
        let res = app
            .clone()
            .oneshot(acme(
                "POST",
                "/api/threat-intel/feeds",
                Some(json!({
                    "name": name,
                    "feed_type": feed_type,
                    "url": format!("http://{addr}/{path}")
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let feed_id = json_body(res).await["id"].as_str().unwrap().to_string();
        let res = app
            .clone()
            .oneshot(acme(
                "POST",
                &format!("/api/threat-intel/feeds/{feed_id}/run"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let result = json_body(res).await;
        assert!(
            result["imported"].as_u64().unwrap() >= 1,
            "feed {feed_type}"
        );
    }
    server.abort();

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/threat-intel/indicators", None))
        .await
        .unwrap();
    let indicators = json_body(res).await;
    let values: Vec<String> = indicators
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|indicator| indicator["value"].as_str().map(str::to_string))
        .collect();
    assert!(values.contains(&"198.51.100.99".to_string()));
    assert!(values.contains(&"malicious.example".to_string()));
    assert!(values.contains(&"198.51.100.101".to_string()));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/threat-intel/feeds", None))
        .await
        .unwrap();
    let feeds = json_body(res).await;
    assert_eq!(feeds.as_array().unwrap().len(), 3);
    assert!(feeds
        .as_array()
        .unwrap()
        .iter()
        .all(|feed| feed["last_status"] == "ok"));
}

const SNMP_TEST_RESPONSE: [u8; 98] = [
    48, 96, 2, 1, 1, 4, 6, 112, 117, 98, 108, 105, 99, 162, 83, 2, 1, 1, 2, 1, 0, 2, 1, 0, 48, 72,
    48, 29, 6, 8, 43, 6, 1, 2, 1, 1, 1, 0, 4, 17, 76, 105, 110, 117, 120, 32, 116, 101, 115, 116,
    32, 115, 119, 105, 116, 99, 104, 48, 21, 6, 8, 43, 6, 1, 2, 1, 1, 5, 0, 4, 9, 99, 111, 114,
    101, 45, 116, 101, 115, 116, 48, 16, 6, 8, 43, 6, 1, 2, 1, 1, 3, 0, 67, 4, 0, 6, 151, 228,
];

#[tokio::test]
async fn secops_collectors_discovery_scan_snmp_netflow_and_role_permissions_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state.clone());

    // Permisos expuestos en /api/users/me para la UI SOC por roles.
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/users/me", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let analyst_me = json_body(res).await;
    let analyst_perms: Vec<String> = analyst_me["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    assert!(analyst_perms.contains(&"incidents.write".to_string()));
    assert!(!analyst_perms.contains(&"proposals.approve".to_string()));

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/users/me", None))
        .await
        .unwrap();
    let admin_perms: Vec<String> = json_body(res).await["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    assert!(admin_perms.contains(&"company.manage".to_string()));
    assert!(admin_perms.contains(&"proposals.approve".to_string()));

    // Escaneo de descubrimiento: rangos públicos y excesivos se rechazan.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/discovery/scans",
            Some(json!({"cidr": "8.8.8.0/24", "ports": [80]})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/discovery/scans",
            Some(json!({"cidr": "10.0.0.0/16", "ports": [80]})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/discovery/scans",
            Some(json!({"cidr": "127.0.0.1/32", "ports": [listen_port]})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let scan = json_body(res).await;
    let scan_id = scan["id"].as_str().unwrap().to_string();
    assert_eq!(scan["status"], "queued");

    let processed = backend::handlers::jobs::process_jobs(&state, 20)
        .await
        .unwrap();
    assert!(processed >= 1);
    let _ = accept.await;

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/discovery/scans/{scan_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let completed = json_body(res).await;
    assert_eq!(completed["status"], "completed");
    assert_eq!(completed["hosts_scanned"], 1);
    assert_eq!(completed["hosts_found"], 1);
    let services = completed["open_services"].as_array().unwrap();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0]["ip"], "127.0.0.1");
    assert_eq!(
        services[0]["ports"].as_array().unwrap()[0].as_u64(),
        Some(u64::from(listen_port))
    );

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/discovery/assets", None))
        .await
        .unwrap();
    let discovered = json_body(res).await;
    assert!(discovered
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["ip"] == "127.0.0.1" && item["source"] == "scan"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/metrics/samples?source=scan", None))
        .await
        .unwrap();
    let scan_metrics = json_body(res).await;
    assert!(scan_metrics
        .as_array()
        .unwrap()
        .iter()
        .any(|sample| sample["metric_name"] == "open_ports"));

    // Aislamiento multiempresa del escaneo.
    let res = app
        .clone()
        .oneshot(global_viewer("GET", "/api/discovery/scans", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 0);
    let res = app
        .clone()
        .oneshot(global_viewer(
            "GET",
            &format!("/api/discovery/scans/{scan_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // SNMP: creación, permisos, ocultación de community y poll real contra UDP mock.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/collectors/snmp",
            Some(
                json!({"name": "Switch", "host": "127.0.0.1", "port": 161, "community": "public"}),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let snmp_port = udp.local_addr().unwrap().port();
    let responder = tokio::spawn(async move {
        let mut buffer = [0u8; 1024];
        if let Ok((_, peer)) = udp.recv_from(&mut buffer).await {
            let _ = udp.send_to(&SNMP_TEST_RESPONSE, peer).await;
        }
    });
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/snmp",
            Some(json!({
                "name": "Switch core",
                "host": "127.0.0.1",
                "port": snmp_port,
                "community": "public",
                "interval_seconds": 60
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let snmp = json_body(res).await;
    let snmp_id = snmp["id"].as_str().unwrap().to_string();
    assert_eq!(snmp["community_set"], true);
    assert!(snmp.get("community").is_none());
    assert!(snmp.get("community_enc").is_none());

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/snmp",
            Some(json!({
                "name": "Duplicado",
                "host": "127.0.0.1",
                "port": snmp_port,
                "community": "public"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/collectors/snmp", None))
        .await
        .unwrap();
    let snmp_list = json_body(res).await;
    assert_eq!(snmp_list.as_array().unwrap().len(), 1);
    assert!(snmp_list[0].get("community_enc").is_none());

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/collectors/snmp/{snmp_id}/poll"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let polled = json_body(res).await;
    assert_eq!(polled["ok"], true);
    assert_eq!(polled["sys_name"], "core-test");
    assert_eq!(polled["uptime_ticks"], 432100);
    let _ = responder.await;

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/metrics/samples?source=snmp", None))
        .await
        .unwrap();
    let snmp_metrics = json_body(res).await;
    let snmp_samples = snmp_metrics.as_array().unwrap();
    assert!(snmp_samples
        .iter()
        .any(|sample| sample["metric_name"] == "snmp_up" && sample["value"] == 1.0));
    assert!(snmp_samples.iter().any(|sample| {
        sample["metric_name"] == "sysUpTime_seconds" && sample["value"] == 4321.0
    }));
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/discovery/assets", None))
        .await
        .unwrap();
    assert!(json_body(res)
        .await
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["source"] == "snmp" && item["hostname"] == "core-test"));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/collectors/snmp/{snmp_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // NetFlow: binding por IP exportadora, ingesta v5 y métricas/descubrimiento.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/collectors/netflow/bindings",
            Some(json!({"name": "Router", "exporter_ip": "127.0.0.1"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/netflow/bindings",
            Some(json!({"name": "Router borde", "exporter_ip": "127.0.0.1"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let binding_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/netflow/bindings",
            Some(json!({"name": "Duplicado", "exporter_ip": "127.0.0.1"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let mut packet = vec![0u8; 24 + 48];
    packet[0..2].copy_from_slice(&5u16.to_be_bytes());
    packet[2..4].copy_from_slice(&1u16.to_be_bytes());
    let record = &mut packet[24..72];
    record[0..4].copy_from_slice(&[10, 1, 2, 3]);
    record[4..8].copy_from_slice(&[10, 1, 2, 9]);
    record[16..20].copy_from_slice(&7u32.to_be_bytes());
    record[20..24].copy_from_slice(&1234u32.to_be_bytes());
    record[32..34].copy_from_slice(&50000u16.to_be_bytes());
    record[34..36].copy_from_slice(&443u16.to_be_bytes());
    record[37] = 0x18;
    record[38] = 6;
    let processed = backend::handlers::secops_collectors::process_netflow_datagram(
        &state,
        "127.0.0.1".parse().unwrap(),
        &packet,
        &mut backend::handlers::secops_collectors::NetflowTemplates::default(),
    )
    .await
    .unwrap();
    assert_eq!(processed, 1);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/metrics/samples?source=netflow", None))
        .await
        .unwrap();
    let flow_metrics = json_body(res).await;
    let flow_samples = flow_metrics.as_array().unwrap();
    assert!(flow_samples
        .iter()
        .any(|sample| sample["metric_name"] == "netflow_bytes" && sample["value"] == 1234.0));
    assert!(flow_samples
        .iter()
        .any(|sample| sample["metric_name"] == "netflow_packets" && sample["value"] == 7.0));
    assert!(flow_samples.iter().any(|sample| {
        sample["labels"]["src_ip"] == "10.1.2.3"
            && sample["labels"]["dst_ip"] == "10.1.2.9"
            && sample["labels"]["dst_port"] == 443
    }));
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/discovery/assets", None))
        .await
        .unwrap();
    let discovered = json_body(res).await;
    assert!(discovered
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["ip"] == "10.1.2.3" && item["source"] == "netflow"));
    assert!(discovered
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["ip"] == "10.1.2.9" && item["source"] == "netflow"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/collectors/status", None))
        .await
        .unwrap();
    let status = json_body(res).await;
    assert_eq!(status["netflow_bindings"], 1);
    assert_eq!(status["snmp_targets"], 0);
    assert!(status["netflow_samples_24h"].as_i64().unwrap() >= 2);

    let res = app
        .clone()
        .oneshot(global_viewer(
            "GET",
            "/api/collectors/netflow/bindings",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 0);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/collectors/netflow/bindings/{binding_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Limpieza defensiva por si el escaneo dejó filas de jobs en otros tests.
    let _ = sqlx::query("SELECT 1").execute(&pool).await;
}

#[tokio::test]
async fn secops_autonomy_sigma_correlation_ueba_baseline_forensic_seal_and_soar_rollback_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state.clone());

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/assets",
            Some(json!({
                "name": "Host autonomía",
                "hostname": "auto-01",
                "ip": "203.0.113.80",
                "os": "linux",
                "criticality": "alta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let asset = json_body(res).await;
    let asset_id = asset["id"].as_str().unwrap().to_string();
    let agent_token = asset["agent_token"].as_str().unwrap().to_string();

    // Sigma compuesto: selection and not filter.
    let sigma_composite = "title: Acceso sospechoso con exclusión\nlevel: high\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains: 'mimikatz'\n    User|contains: 'admin'\n  filter:\n    CommandLine|contains: 'benigno'\n  condition: selection and not filter\ntags:\n  - attack.t1003\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/import-sigma",
            Some(json!({"sigma_yaml": sigma_composite})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let imported = json_body(res).await;
    assert_eq!(imported["imported"], 1);
    assert_eq!(imported["rules"][0]["composite"], true);
    assert_eq!(imported["rules"][0]["kind"], "detection");

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "asset_id": asset_id,
                "event_type": "process_start",
                "command_line": "mimikatz sekurlsa",
                "user_name": "admin_root",
                "severity": "alta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!json_body(res).await["incident_ids"]
        .as_array()
        .unwrap()
        .is_empty());

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "asset_id": asset_id,
                "event_type": "process_start",
                "command_line": "mimikatz benigno",
                "user_name": "admin_root",
                "severity": "alta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(json_body(res).await["incident_ids"]
        .as_array()
        .unwrap()
        .is_empty());

    // Sigma correlación event_count agrupada por usuario.
    let sigma_correlation = "title: Fallos de login\nid: login-fail\nlevel: medium\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    User: victim\n  condition: selection\n---\ntitle: Fuerza bruta login\nlevel: critical\ncorrelation:\n  type: event_count\n  rules:\n    - Fallos de login\n  group-by:\n    - User\n  timespan: 5m\n  condition:\n    gte: 3\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/import-sigma",
            Some(json!({"sigma_yaml": sigma_correlation})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let correlation_import = json_body(res).await;
    assert_eq!(correlation_import["imported"], 2);
    assert!(correlation_import["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["kind"] == "correlation" && rule["operator"] == "correlation"));

    // Referencia desconocida debe fallar sin crear reglas parciales.
    let bad_corr = "title: Correlación rota\ncorrelation:\n  type: event_count\n  rules:\n    - No existe\n  timespan: 5m\n  condition:\n    gte: 2\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/import-sigma",
            Some(json!({"sigma_yaml": bad_corr})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    for _ in 0..3 {
        let res = app
            .clone()
            .oneshot(acme(
                "POST",
                "/api/telemetry/events",
                Some(json!({
                    "asset_id": asset_id,
                    "event_type": "process_start",
                    "process_name": "login",
                    "user_name": "victim",
                    "severity": "media"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
    let correlation_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE company_id = 'ACME-001' AND title = '[CORRELACIÓN] Fuerza bruta login'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(correlation_incidents, 1);

    // UEBA: configuración por tenant y supresión de falsos positivos.
    for _ in 0..6 {
        let res = app
            .clone()
            .oneshot(acme(
                "POST",
                "/api/telemetry/events",
                Some(json!({
                    "asset_id": asset_id,
                    "event_type": "process_start",
                    "process_name": "normal",
                    "user_name": "spike_user",
                    "source_ip": "203.0.113.240",
                    "severity": "media"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ueba/anomalies", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ueba = json_body(res).await;
    assert_eq!(ueba["settings"]["sensitivity"], 1.0);
    assert_eq!(ueba["settings"]["min_baseline_days"], 7);
    assert!(ueba["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "user_spike" && item["entity"] == "spike_user"));

    let res = app
        .clone()
        .oneshot(acme(
            "PUT",
            "/api/ueba/settings",
            Some(json!({"sensitivity": 2.0, "min_baseline_days": 14})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let settings = json_body(res).await;
    assert_eq!(settings["sensitivity"], 2.0);
    assert_eq!(settings["min_baseline_days"], 14);
    let res = app
        .clone()
        .oneshot(acme(
            "PUT",
            "/api/ueba/settings",
            Some(json!({"sensitivity": 10.0})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/ueba/suppressions",
            Some(json!({
                "kind": "user_spike",
                "entity": "spike_user",
                "reason": "falso positivo de prueba",
                "expires_hours": 24
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let suppression = json_body(res).await;
    let suppression_id = suppression["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ueba/anomalies", None))
        .await
        .unwrap();
    let suppressed = json_body(res).await;
    assert!(suppressed["suppressed_count"].as_u64().unwrap() >= 1);
    assert!(!suppressed["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "user_spike" && item["entity"] == "spike_user"));
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ueba/suppressions", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 1);
    let res = app
        .clone()
        .oneshot(acme(
            "DELETE",
            &format!("/api/ueba/suppressions/{suppression_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/ueba/anomalies", None))
        .await
        .unwrap();
    assert!(json_body(res).await["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["kind"] == "user_spike" && item["entity"] == "spike_user"));

    // Forense: cadena de custodia encadenada + sellado WORM/HMAC + detección de manipulación.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents",
            Some(json!({
                "title": "Caso cadena encadenada",
                "severity": "media",
                "summary": "Prueba de cadena y sellado"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let incident_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/incidents/{incident_id}/forensics"),
            Some(json!({"asset_id": asset_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let collection = json_body(res).await;
    let collection_id = collection["id"].as_str().unwrap().to_string();
    let command_id = collection["command_id"].as_str().unwrap().to_string();
    let agent_headers = vec![("authorization", format!("Bearer {agent_token}"))];
    let res = send_with_headers(
        &app,
        "POST",
        &format!("/api/agents/commands/{command_id}/ack"),
        agent_headers,
        Some(json!({
            "status": "completed",
            "result": {"artifacts": [
                {"type": "process_list", "data": ["pid 1 init"]},
                {"type": "auth_logs", "data": ["login ok"]}
            ]}
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/custody/verify"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let chain = json_body(res).await;
    assert_eq!(chain["valid"], true);
    assert_eq!(chain["chain_valid"], true);
    assert!(chain["hashed_entries"].as_u64().unwrap() >= 2);
    assert_eq!(chain["legacy_entries"], 0);
    assert_eq!(chain["root_hash"].as_str().unwrap().len(), 64);

    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/manifest"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let manifest = json_body(res).await;
    assert_eq!(manifest["custody_root"].as_str().unwrap().len(), 64);
    assert!(manifest["custody"]
        .as_array()
        .unwrap()
        .iter()
        .all(|event| event["entry_hash"].as_str().is_some()));

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/forensics/{collection_id}/seal"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let seal = json_body(res).await;
    assert_eq!(seal["provider"], "local");
    assert_eq!(seal["seal_hash"].as_str().unwrap().len(), 64);
    assert!(seal["hmac"].as_str().unwrap().starts_with("hmac-sha256="));
    assert!(seal["object_uri"]
        .as_str()
        .unwrap()
        .starts_with("local:forensics/"));
    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/seals"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 1);
    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/custody/verify"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["valid"], true);
    let collection_isolation = app
        .clone()
        .oneshot(global_viewer(
            "GET",
            &format!("/api/forensics/{collection_id}/seals"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(collection_isolation.status(), StatusCode::NOT_FOUND);

    sqlx::query(
        "UPDATE forensic_custody_events
         SET details = '{\"tampered\": true}'::jsonb
         WHERE collection_id = $1 AND action = 'requested'",
    )
    .bind(&collection_id)
    .execute(&pool)
    .await
    .unwrap();
    let res = app
        .clone()
        .oneshot(acme(
            "GET",
            &format!("/api/forensics/{collection_id}/custody/verify"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let broken = json_body(res).await;
    assert_eq!(broken["valid"], false);
    assert_eq!(broken["chain_valid"], false);
    assert!(broken["broken_index"].as_u64().is_some());

    // SOAR: reintentos y rollback de acciones ejecutadas.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/playbooks",
            Some(json!({
                "name": "Playbook reintentos",
                "trigger_event": "any",
                "conditions": {},
                "steps": [
                    {"action": "tag_incident", "args": {"tags": ["x"]}, "retries": 2}
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let retry_playbook_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/{retry_playbook_id}/run"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let retry_run = json_body(res).await;
    assert_eq!(retry_run["status"], "failed");
    assert_eq!(retry_run["results"][0]["attempts"], 3);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/playbooks",
            Some(json!({
                "name": "Playbook rollback",
                "trigger_event": "any",
                "conditions": {},
                "steps": [
                    {"action": "tag_incident", "args": {"tags": ["rollbacktag"]}},
                    {"action": "isolate_asset", "args": {"asset_id": asset_id}}
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let rollback_playbook_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/{rollback_playbook_id}/run"),
            Some(json!({"incident_id": incident_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let run = json_body(res).await;
    let run_id = run["id"].as_str().unwrap().to_string();
    assert_eq!(run["status"], "awaiting_approval");
    let incident_tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = $1")
        .bind(&incident_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(incident_tags.iter().any(|tag| tag == "rollbacktag"));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/approve"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let approved = json_body(res).await;
    assert_eq!(approved["status"], "completed");
    assert_eq!(approved["results"][1]["result"]["isolated"], true);
    let res = app
        .clone()
        .oneshot(acme("GET", &format!("/api/assets/{asset_id}"), None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["isolated"], true);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/rollback"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/rollback"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let rolled = json_body(res).await;
    assert_eq!(rolled["status"], "rolled_back");
    let rollback_results = rolled["rollback_results"].as_array().unwrap();
    assert!(rollback_results
        .iter()
        .any(|item| item["action"] == "tag_incident" && item["status"] == "completed"));
    assert!(rollback_results.iter().any(|item| {
        item["action"] == "isolate_asset"
            && item["rollback_action"] == "restore_network"
            && item["status"] == "completed"
    }));
    let res = app
        .clone()
        .oneshot(acme("GET", &format!("/api/assets/{asset_id}"), None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await["isolated"], false);
    let restore_commands: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM asset_commands WHERE asset_id = $1 AND command_type = 'restore_network'",
    )
    .bind(&asset_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(restore_commands >= 1);
    let incident_tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = $1")
        .bind(&incident_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!incident_tags.iter().any(|tag| tag == "rollbacktag"));

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/rollback"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn secops_syslog_bindings_ingestion_detection_and_cross_tenant_fail_closed_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state.clone());

    // Regla Sigma que debe dispararse con el mensaje syslog (app sshd -> process_name).
    let sigma = "title: Acceso SSH sospechoso syslog\nlevel: high\nlogsource:\n  category: syslog\ndetection:\n  selection:\n    ProcessName|contains: 'sshd'\n  condition: selection\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/import-sigma",
            Some(json!({"sigma_yaml": sigma})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/collectors/syslog/bindings",
            Some(json!({"name": "Firewall", "exporter_ip": "198.51.100.10"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/syslog/bindings",
            Some(json!({"name": "Firewall perimetral", "exporter_ip": "198.51.100.10"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let binding_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/syslog/bindings",
            Some(json!({"name": "Duplicado", "exporter_ip": "198.51.100.10"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let exporter: std::net::IpAddr = "198.51.100.10".parse().unwrap();
    let processed = backend::handlers::secops_syslog::process_syslog_datagram(
        &state,
        exporter,
        b"<34>Oct 11 22:14:15 fw sshd[123]: Failed password for root from 203.0.113.5",
    )
    .await
    .unwrap();
    assert_eq!(processed, 1);

    let events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM telemetry_events
         WHERE company_id = 'ACME-001' AND event_type = 'syslog'
           AND process_name = 'sshd'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
    let incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE company_id = 'ACME-001' AND title = '[DETECCIÓN] Acceso SSH sospechoso syslog'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(incidents, 1);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/collectors/status", None))
        .await
        .unwrap();
    let status = json_body(res).await;
    assert_eq!(status["syslog_bindings"], 1);
    assert!(status["syslog_events_24h"].as_i64().unwrap() >= 1);
    assert_eq!(status["syslog_listener_udp"], false);

    let res = app
        .clone()
        .oneshot(global_viewer(
            "GET",
            "/api/collectors/syslog/bindings",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 0);
    let res = app
        .clone()
        .oneshot(global_viewer(
            "DELETE",
            &format!("/api/collectors/syslog/bindings/{binding_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Si dos empresas reclaman la misma IP exportadora, se descarta el mensaje.
    sqlx::query(
        "INSERT INTO collector_bindings (id, company_id, kind, name, exporter_ip)
         VALUES ('BDG-AMBIG', 'GLOBAL-002', 'syslog', 'Global', '198.51.100.10')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let processed = backend::handlers::secops_syslog::process_syslog_datagram(
        &state,
        exporter,
        b"<34>Oct 11 22:14:16 fw sshd[124]: ambiguous tenant message",
    )
    .await
    .unwrap();
    assert_eq!(processed, 0);
    sqlx::query("DELETE FROM collector_bindings WHERE id = 'BDG-AMBIG'")
        .execute(&pool)
        .await
        .unwrap();

    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/collectors/syslog/bindings/{binding_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/collectors/syslog/bindings", None))
        .await
        .unwrap();
    assert_eq!(json_body(res).await.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn sigma_modifiers_and_historical_backtest_work() {
    let state = test_state().await;
    let app = app(state.clone());
    let b64 = "RXZpbFBheWxvYWRYWVo=";

    for (line, ip) in [
        (format!("powershell -e {b64}"), "10.9.8.7"),
        ("cmd \\u0045\\u0076\\u0069\\u006c\\u0050\\u0061\\u0079\\u006c\\u006f\\u0061\\u0064\\u0058\\u0059\\u005a".to_string(), "10.9.8.8"),
        ("benign tool".to_string(), "10.9.8.9"),
    ] {
        let res = app
            .clone()
            .oneshot(acme(
                "POST",
                "/api/telemetry/events",
                Some(json!({
                    "event_type": "process_start",
                    "command_line": line,
                    "source_ip": ip,
                    "user_name": "bt_modifier_user",
                    "severity": "media"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    // Importar regla con modificadores cidr + base64: debe detectar solo el evento A.
    let sigma = "title: Base64 payload desde red interna\nlevel: high\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|base64|contains: 'EvilPayloadXYZ'\n    SourceIP|cidr: '10.9.8.0/24'\n  condition: selection\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/import-sigma",
            Some(json!({"sigma_yaml": sigma})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/telemetry/events",
            Some(json!({
                "event_type": "process_start",
                "command_line": format!("powershell -e {b64}"),
                "source_ip": "10.9.8.7",
                "user_name": "bt_modifier_user",
                "severity": "media"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!json_body(res).await["incident_ids"]
        .as_array()
        .unwrap()
        .is_empty());

    // Backtest con modificación wide y cidr sobre la telemetría histórica.
    let backtest_yaml = "title: Wide payload\nlevel: medium\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|wide|contains: 'EvilPayloadXYZ'\n  condition: selection\n---\ntitle: Red interna 10.9.8/24\nlevel: low\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    SourceIP|cidr: '10.9.8.0/24'\n  condition: selection\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/backtest",
            Some(json!({"sigma_yaml": backtest_yaml, "limit": 500})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let report = json_body(res).await;
    let rules = report["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules[0]["matches"].as_u64().unwrap() >= 1);
    assert!(rules[0]["samples"]
        .as_array()
        .unwrap()
        .iter()
        .any(|sample| sample["source_ip"] == "10.9.8.8"));
    assert!(rules[1]["matches"].as_u64().unwrap() >= 3);
    assert_eq!(report["truncated"], false);
    assert!(report["total_events"].as_u64().unwrap() >= 3);

    // Correlación no soportada en backtest.
    let corr = "title: Corr\ncorrelation:\n  type: event_count\n  rules:\n    - x\n  timespan: 5m\n  condition:\n    gte: 2\n";
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/detection-rules/backtest",
            Some(json!({"sigma_yaml": corr})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn soar_dry_run_conditions_branching_and_cancel_work() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state.clone());

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/incidents",
            Some(json!({
                "title": "Caso SOAR ramificado",
                "severity": "alta",
                "summary": "Prueba dry-run y cancelación"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let incident_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let steps = json!([
        {"action": "tag_incident", "args": {"tags": ["soar_dry"]}, "when": {"severity": "alta"}},
        {"action": "tag_incident", "args": {"tags": ["never"]}, "when": {"severity": "critica"}},
        {"action": "tag_incident", "args": {"tags": ["branch_ok"]}, "when": {"step_status": {"index": 0, "status": "completed"}}},
        {"action": "tag_incident", "args": {"tags": ["branch_prev"]}, "when": {"previous_status": "completed"}},
        {"action": "block_ip", "args": {"ip": "203.0.113.200"}}
    ]);
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/playbooks",
            Some(json!({
                "name": "SOAR ramificado",
                "trigger_event": "manual",
                "conditions": {"severity": "alta"},
                "steps": steps
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let playbook_id = json_body(res).await["id"].as_str().unwrap().to_string();

    // Dry-run: no ejecuta acciones ni persiste ejecución.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/{playbook_id}/run"),
            Some(json!({"incident_id": incident_id, "dry_run": true})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let dry = json_body(res).await;
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["status"], "dry_run");
    assert_eq!(dry["would_run"], 3);
    assert_eq!(dry["would_require_approval"], 1);
    assert_eq!(dry["skipped"], 1);
    assert_eq!(dry["results"][0]["status"], "would_run");
    assert_eq!(dry["results"][1]["status"], "skipped");
    assert_eq!(dry["results"][2]["status"], "would_run");
    assert_eq!(dry["results"][3]["status"], "would_run");
    assert_eq!(dry["results"][4]["status"], "would_require_approval");
    let tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = $1")
        .bind(&incident_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(tags.is_empty());
    let runs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM playbook_runs WHERE company_id = 'ACME-001' AND playbook_id = $1",
    )
    .bind(&playbook_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(runs, 0);

    // Ejecución real: aplica pasos condicionales y deja el bloqueo esperando aprobación.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/{playbook_id}/run"),
            Some(json!({"incident_id": incident_id})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let run = json_body(res).await;
    assert_eq!(run["status"], "awaiting_approval");
    assert_eq!(run["results"][1]["status"], "skipped");
    assert_eq!(run["results"][2]["status"], "completed");
    assert_eq!(run["results"][3]["status"], "completed");
    assert_eq!(run["results"][4]["status"], "pending_approval");
    let run_id = run["id"].as_str().unwrap().to_string();
    let tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = $1")
        .bind(&incident_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(tags.contains(&"soar_dry".to_string()));
    assert!(tags.contains(&"branch_ok".to_string()));
    assert!(tags.contains(&"branch_prev".to_string()));
    assert!(!tags.contains(&"never".to_string()));

    // Cancelar ejecución pendiente de aprobación.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/cancel"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cancelled = json_body(res).await;
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(cancelled["results"][4]["status"], "cancelled");
    assert_eq!(cancelled["results"][4]["reason"], "run_cancelled");

    // Ya no se puede aprobar ni cancelar de nuevo.
    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/approve"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/cancel"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = app
        .clone()
        .oneshot(global_viewer(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/cancel"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn private_ipv6_containment_is_opt_in_and_records_skips() {
    let state = test_state().await;
    let pool = state.pool.clone();
    // Asset that should be isolated via queued agent command when policy opts in.
    sqlx::query(
        "INSERT INTO assets (id, company_id, name, hostname, ip, os, criticality, agent_token_hash)
         VALUES ('AST-PRIV-1', 'ACME-001', 'Priv Host', 'priv-host', '10.9.8.7', 'linux', 'alta', 'hash-priv-1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let app = app(state);

    // Default policy: loopback/private must be skipped explicitly, never blocked.
    for _ in 0..5 {
        let res = send_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            vec![("x-forwarded-for", "127.0.0.1".to_string())],
            Some(json!({"email": "admin@acme.test", "password": "Incorrecta123!"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    for _ in 0..5 {
        let res = send_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            vec![("x-forwarded-for", "10.9.8.7".to_string())],
            Some(json!({"email": "admin@acme.test", "password": "Incorrecta123!"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/security/detect", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let report = json_body(res).await;
    assert_eq!(report["blocked_ips"], 0);

    let blocked_private: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM blocked_entities WHERE kind = 'ip' AND value IN ('127.0.0.1', '10.9.8.7') AND active = TRUE",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(blocked_private, 0);
    let skipped: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM containment_actions WHERE action_type = 'block_ip' AND status = 'skipped'
           AND target IN ('127.0.0.1', '10.9.8.7')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        skipped >= 2,
        "expected explicit skipped containment records, got {skipped}"
    );
    let isolated: (bool, String) =
        sqlx::query_as("SELECT isolated, status FROM assets WHERE id = 'AST-PRIV-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        isolated.0 && isolated.1 == "isolated",
        "auto_isolate_assets should isolate matching asset and queue an agent command"
    );

    // Opt in to private/IPv6 containment through the policy API.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "PUT",
            "/api/security/policy",
            Some(json!({
                "mode": "enforce",
                "auto_block_ips": true,
                "auto_disable_users": false,
                "auto_revoke_keys": true,
                "auto_isolate_assets": true,
                "auto_block_private_ips": true
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let policy = json_body(res).await;
    assert_eq!(policy["auto_block_private_ips"], true);
    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/security/policy", None))
        .await
        .unwrap();
    let policy = json_body(res).await;
    assert_eq!(policy["auto_block_private_ips"], true);

    for _ in 0..5 {
        let res = send_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            vec![("x-forwarded-for", "10.9.8.7".to_string())],
            Some(json!({"email": "admin@acme.test", "password": "Incorrecta123!"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    for _ in 0..5 {
        let res = send_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            vec![("x-forwarded-for", "fd00::1234".to_string())],
            Some(json!({"email": "admin@acme.test", "password": "Incorrecta123!"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = app
        .clone()
        .oneshot(acme_admin("POST", "/api/security/detect", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let report = json_body(res).await;
    assert!(
        report["blocked_ips"].as_u64().unwrap() >= 2,
        "report={report}"
    );

    for ip in ["10.9.8.7", "fd00::1234"] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM blocked_entities WHERE kind = 'ip' AND value = $1 AND active = TRUE)",
        )
        .bind(ip)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(exists, "expected {ip} to be blocked");
    }
    // Loopback is still protected even when private blocking is enabled.
    let loopback_blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM blocked_entities WHERE kind = 'ip' AND value = '127.0.0.1' AND active = TRUE)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!loopback_blocked);

    // Opt-in private block is enforced by the middleware for that address.
    let res = send_with_headers(
        &app,
        "GET",
        "/api/incidents",
        vec![
            ("x-forwarded-for", "10.9.8.7".to_string()),
            ("x-sentinel-company", "ACME-001".to_string()),
            ("x-sentinel-user", "USR-ACME-ANALYST".to_string()),
        ],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Asset with matching IP was isolated and a connected-agent command queued.
    let asset: (bool, String) =
        sqlx::query_as("SELECT isolated, status FROM assets WHERE id = 'AST-PRIV-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(asset.0);
    assert_eq!(asset.1, "isolated");
    let pending_cmd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM asset_commands WHERE asset_id = 'AST-PRIV-1' AND command_type = 'isolate_network' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(pending_cmd >= 1);
    let isolate_recorded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM containment_actions WHERE action_type = 'isolate_asset' AND status = 'executed'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(isolate_recorded >= 1);
}

#[test]
fn firewall_classifies_ipv4_ipv6_private_and_loopback() {
    use backend::security::firewall::{is_loopback, is_loopback_or_private, is_private};
    assert!(is_loopback("127.0.0.1"));
    assert!(is_loopback("::1"));
    assert!(is_loopback("[::1]"));
    assert!(is_loopback("::ffff:127.0.0.1"));
    assert!(is_loopback("unknown"));
    assert!(!is_loopback("10.0.0.1"));
    assert!(is_private("10.0.0.1"));
    assert!(is_private("172.16.5.4"));
    assert!(is_private("192.168.1.5"));
    assert!(is_private("169.254.10.20"));
    assert!(is_private("100.64.0.9"));
    assert!(is_private("fc00::1"));
    assert!(is_private("fd12:3456::1"));
    assert!(is_private("fe80::1%eth0"));
    assert!(is_private("::ffff:192.168.1.9"));
    assert!(!is_private("198.51.100.9"));
    assert!(!is_private("2001:db8::1"));
    assert!(is_loopback_or_private("fd00::1234"));
    assert!(!is_loopback_or_private("198.51.100.9"));
}

fn sflow_simple_packet() -> Vec<u8> {
    let mut header = vec![0u8; 14 + 20 + 20];
    header[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut header[14..34];
    ip[0] = 0x45;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&[10, 20, 30, 1]);
    ip[16..20].copy_from_slice(&[10, 20, 30, 2]);
    let tcp = &mut header[34..54];
    tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[13] = 0x18;
    let mut record = Vec::new();
    record.extend(1u32.to_be_bytes()); // ethernet
    record.extend(74u32.to_be_bytes());
    record.extend(4u32.to_be_bytes());
    record.extend((header.len() as u32).to_be_bytes());
    record.extend(&header);
    let mut sample = Vec::new();
    sample.extend(1u32.to_be_bytes());
    sample.extend(0u32.to_be_bytes());
    sample.extend(1000u32.to_be_bytes());
    sample.extend(10u32.to_be_bytes());
    sample.extend(0u32.to_be_bytes());
    sample.extend(1u32.to_be_bytes());
    sample.extend(2u32.to_be_bytes());
    sample.extend(1u32.to_be_bytes());
    sample.extend(1u32.to_be_bytes()); // raw header record
    sample.extend((record.len() as u32).to_be_bytes());
    sample.extend(record);
    let mut packet = Vec::new();
    packet.extend(5u32.to_be_bytes());
    packet.extend(1u32.to_be_bytes());
    packet.extend([127, 0, 0, 1]);
    packet.extend(0u32.to_be_bytes());
    packet.extend(1u32.to_be_bytes());
    packet.extend(100u32.to_be_bytes());
    packet.extend(1u32.to_be_bytes());
    packet.extend(1u32.to_be_bytes()); // flow sample
    packet.extend((sample.len() as u32).to_be_bytes());
    packet.extend(sample);
    packet
}

fn snmp_v2c_trap_packet() -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, content.len() as u8];
        out.extend_from_slice(content);
        out
    }
    fn oid(parts: &[u64]) -> Vec<u8> {
        let mut content = vec![(parts[0] * 40 + parts[1]) as u8];
        for &component in parts.iter().skip(2) {
            let mut chunks = vec![(component & 0x7f) as u8];
            let mut value = component >> 7;
            while value > 0 {
                chunks.push(((value & 0x7f) as u8) | 0x80);
                value >>= 7;
            }
            chunks.reverse();
            content.extend(chunks);
        }
        tlv(0x06, &content)
    }
    let mut entry = oid(&[1, 3, 6, 1, 2, 1, 1, 5, 0]);
    entry.extend(tlv(0x04, b"edge-trap"));
    let var_list = tlv(0x30, &tlv(0x30, &entry));
    let mut pdu = vec![0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00];
    pdu.extend(var_list);
    let mut message = vec![0x02, 0x01, 0x01];
    message.extend(tlv(0x04, b"public"));
    message.extend(tlv(0xA7, &pdu));
    tlv(0x30, &message)
}

#[tokio::test]
async fn collectors_snmpv3_sflow_and_snmp_traps_are_tenant_bound() {
    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state.clone());

    // SNMPv3 target creation: credentials hidden, authPriv rejected, short password rejected.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/snmp",
            Some(json!({
                "name": "Switch v3",
                "host": "127.0.0.1",
                "port": 1161,
                "version": "3",
                "security_username": "monitor",
                "security_level": "authNoPriv",
                "auth_protocol": "SHA1",
                "auth_password": "supersecret1",
                "interval_seconds": 60
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created = json_body(res).await;
    assert_eq!(created["version"], "3");
    assert_eq!(created["security_username"], "monitor");
    assert_eq!(created["security_level"], "authNoPriv");
    assert_eq!(created["auth_protocol"], "SHA1");
    assert_eq!(created["community_set"], false);
    assert_eq!(created["credentials_set"], true);
    assert!(created.get("auth_password").is_none());
    assert!(created.get("auth_password_enc").is_none());
    let v3_id = created["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/snmp",
            Some(json!({
                "name": "Priv no soportado",
                "host": "127.0.0.1",
                "port": 1162,
                "version": "3",
                "security_username": "monitor",
                "security_level": "authPriv",
                "auth_password": "supersecret1"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/snmp",
            Some(json!({
                "name": "Password corta",
                "host": "127.0.0.1",
                "port": 1163,
                "version": "3",
                "security_username": "monitor",
                "auth_password": "corta"
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/collectors/snmp", None))
        .await
        .unwrap();
    let list = json_body(res).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["security_username"], "monitor");
    assert!(list[0].get("auth_password_enc").is_none());
    assert!(list[0].get("community_enc").is_none());

    // sFlow: fail-closed without binding, then ingest with binding.
    let sflow_packet = sflow_simple_packet();
    let processed = backend::handlers::secops_collectors::process_sflow_datagram(
        &state,
        "127.0.0.1".parse().unwrap(),
        &sflow_packet,
    )
    .await
    .unwrap();
    assert_eq!(
        processed, 0,
        "sFlow without tenant binding must be discarded"
    );
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/collectors/sflow/bindings",
            Some(json!({"name": "Switch sFlow", "exporter_ip": "127.0.0.1"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/sflow/bindings",
            Some(json!({"name": "Switch sFlow", "exporter_ip": "127.0.0.1"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let sflow_binding_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let processed = backend::handlers::secops_collectors::process_sflow_datagram(
        &state,
        "127.0.0.1".parse().unwrap(),
        &sflow_packet,
    )
    .await
    .unwrap();
    assert_eq!(processed, 1);
    let processed = backend::handlers::secops_collectors::process_sflow_datagram(
        &state,
        "127.0.0.2".parse().unwrap(),
        &sflow_packet,
    )
    .await
    .unwrap();
    assert_eq!(processed, 0, "unbound exporter IP must be discarded");

    // Cross-tenant duplicate exporter binding fails closed.
    sqlx::query(
        "INSERT INTO collector_bindings (id, company_id, kind, name, exporter_ip)
         VALUES ('BDG-CROSS-1', 'GLOBAL-002', 'sflow', 'Cross', '127.0.0.1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let processed = backend::handlers::secops_collectors::process_sflow_datagram(
        &state,
        "127.0.0.1".parse().unwrap(),
        &sflow_packet,
    )
    .await
    .unwrap();
    assert_eq!(
        processed, 0,
        "ambiguous tenant binding must discard datagram"
    );
    sqlx::query("DELETE FROM collector_bindings WHERE id = 'BDG-CROSS-1'")
        .execute(&pool)
        .await
        .unwrap();

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/metrics/samples?source=sflow", None))
        .await
        .unwrap();
    let samples = json_body(res).await;
    assert!(samples.as_array().unwrap().iter().any(|sample| {
        sample["metric_name"] == "sflow_bytes"
            && sample["labels"]["src_ip"] == "10.20.30.1"
            && sample["labels"]["dst_port"] == 443
    }));
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/discovery/assets", None))
        .await
        .unwrap();
    assert!(json_body(res)
        .await
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["ip"] == "10.20.30.1" && item["source"] == "sflow"));

    // SNMP traps: fail-closed without binding, then ingest with binding.
    let trap_packet = snmp_v2c_trap_packet();
    let processed = backend::handlers::secops_collectors::process_snmp_trap_datagram(
        &state,
        "127.0.0.1".parse().unwrap(),
        &trap_packet,
    )
    .await
    .unwrap();
    assert_eq!(
        processed, 0,
        "SNMP trap without tenant binding must be discarded"
    );
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/collectors/snmp-traps/bindings",
            Some(json!({"name": "Trap receiver", "exporter_ip": "127.0.0.1"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let trap_binding_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let processed = backend::handlers::secops_collectors::process_snmp_trap_datagram(
        &state,
        "127.0.0.1".parse().unwrap(),
        &trap_packet,
    )
    .await
    .unwrap();
    assert_eq!(processed, 1);
    let trap_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM telemetry_events
         WHERE company_id = 'ACME-001' AND event_type = 'snmp_trap'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(trap_events, 1);
    let trap_raw: Value = sqlx::query_scalar(
        "SELECT raw FROM telemetry_events
         WHERE company_id = 'ACME-001' AND event_type = 'snmp_trap' LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(trap_raw["collector"], "snmp_trap");
    assert_eq!(trap_raw["version"], "v2c");
    assert!(trap_raw["summary"].as_str().unwrap().contains("edge-trap"));

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/collectors/status", None))
        .await
        .unwrap();
    let status = json_body(res).await;
    assert_eq!(status["sflow_bindings"], 1);
    assert_eq!(status["snmp_trap_bindings"], 1);
    assert_eq!(status["sflow_samples_24h"].as_i64().unwrap(), 2);
    assert_eq!(status["snmp_traps_24h"], 1);
    assert_eq!(status["sflow_listener"], false);
    assert_eq!(status["snmp_trap_listener"], false);

    let res = app
        .clone()
        .oneshot(global_viewer("GET", "/api/collectors/sflow/bindings", None))
        .await
        .unwrap();
    assert!(json_body(res).await.as_array().unwrap().is_empty());

    for (uri, id) in [
        (
            format!("/api/collectors/sflow/bindings/{sflow_binding_id}"),
            "sflow",
        ),
        (
            format!("/api/collectors/snmp-traps/bindings/{trap_binding_id}"),
            "trap",
        ),
    ] {
        let res = app
            .clone()
            .oneshot(acme_admin("DELETE", &uri, None))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "delete {id}");
    }
    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/collectors/snmp/{v3_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn forensic_sealing_fails_closed_in_production_and_verifies_sealed_objects() {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    type HmacSha256 = Hmac<Sha256>;

    let artifacts = json!([{"type": "process_list", "data": ["pid 1 init"]}]);
    let artifact_bytes = serde_json::to_vec(&artifacts).unwrap();
    let artifacts_hash = hex::encode(Sha256::digest(&artifact_bytes));

    // Producción sin FORENSIC_SEAL_KEY: el sellado debe fallar cerrado.
    let mut prod_config = config_with(base_url());
    prod_config.production = true;
    prod_config.forensic_seal_key = None;
    let prod_state = test_state_with(prod_config).await;
    let prod_pool = prod_state.pool.clone();
    let prod_app = app(prod_state);
    let prod_signature = "hmac-sha256=test";
    sqlx::query(
        "INSERT INTO forensic_collections
            (id, company_id, incident_id, status, artifacts, artifacts_hash, signature, completed_at)
         VALUES ('FOR-PROD-1', 'ACME-001', 'INC-001', 'completed', $1, $2, $3, NOW())",
    )
    .bind(&artifacts)
    .bind(&artifacts_hash)
    .bind(prod_signature)
    .execute(&prod_pool)
    .await
    .unwrap();
    let res = prod_app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/forensics/FOR-PROD-1/seal",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let seals: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM forensic_seals WHERE collection_id = 'FOR-PROD-1'",
    )
    .fetch_one(&prod_pool)
    .await
    .unwrap();
    assert_eq!(seals, 0);

    // Entorno de pruebas con FORENSIC_SEAL_KEY: sellar, verificar objeto y detectar manipulación.
    let seal_key = "forensic_test_seal_key_0123456789abcdef";
    let mut config = config_with(base_url());
    config.forensic_seal_key = Some(seal_key.to_string());
    let state = test_state_with(config).await;
    let pool = state.pool.clone();
    let jwt_secret = state.config.jwt_secret.clone();
    let storage_dir = state.config.storage_dir.clone();
    let app = app(state);

    let mut mac = HmacSha256::new_from_slice(jwt_secret.as_bytes()).unwrap();
    mac.update(&artifact_bytes);
    let artifact_signature = format!("hmac-sha256={}", hex::encode(mac.finalize().into_bytes()));
    sqlx::query(
        "INSERT INTO forensic_collections
            (id, company_id, incident_id, status, artifacts, artifacts_hash, signature, completed_at)
         VALUES ('FOR-SEAL-1', 'ACME-001', 'INC-001', 'completed', $1, $2, $3, NOW())",
    )
    .bind(&artifacts)
    .bind(&artifacts_hash)
    .bind(&artifact_signature)
    .execute(&pool)
    .await
    .unwrap();

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/forensics/FOR-SEAL-1/seal",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let first_seal = json_body(res).await;
    assert_eq!(first_seal["details"]["key_source"], "FORENSIC_SEAL_KEY");
    let first_object_key = first_seal["object_key"].as_str().unwrap().to_string();
    assert_eq!(first_seal["provider"], "local");

    // Un segundo sello sobre la misma colección usa una clave de objeto distinta.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/forensics/FOR-SEAL-1/seal",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let second_seal = json_body(res).await;
    assert_ne!(second_seal["object_key"], first_seal["object_key"]);

    let res = app
        .clone()
        .oneshot(acme("GET", "/api/forensics/FOR-SEAL-1/verify", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let verified = json_body(res).await;
    assert_eq!(verified["intact"], true, "verify={verified}");
    assert_eq!(verified["seals_valid"], true);
    assert_eq!(verified["seals_checked"], 2);
    assert!(verified["seals"]
        .as_array()
        .unwrap()
        .iter()
        .all(|seal| seal["intact"] == true
            && seal["hash_matches"] == true
            && seal["hmac_valid"] == true));

    // Manipular el objeto local sellado debe invalidar la verificación del sello.
    let object_path = std::path::Path::new(&storage_dir).join(&first_object_key);
    let mut perms = std::fs::metadata(&object_path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o644);
        std::fs::set_permissions(&object_path, perms).unwrap();
    }
    let mut contents = std::fs::read(&object_path).unwrap();
    contents.extend_from_slice(b" ");
    std::fs::write(&object_path, contents).unwrap();
    let res = app
        .clone()
        .oneshot(acme("GET", "/api/forensics/FOR-SEAL-1/verify", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let tampered = json_body(res).await;
    assert_eq!(tampered["intact"], false);
    assert_eq!(tampered["seals_valid"], false);
    let bad_seal = tampered["seals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|seal| seal["id"] == first_seal["id"])
        .unwrap();
    assert_eq!(bad_seal["intact"], false);
    assert_eq!(bad_seal["hash_matches"], false);
}

#[tokio::test]
async fn soar_cooperative_cancel_and_user_actions_with_rollback_work() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let state = test_state().await;
    let pool = state.pool.clone();
    let app = app(state);

    // Usuario objetivo adicional para acciones disable_user / force_logout.
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, company_id, name, is_active)
         VALUES ('USR-TARGET-1', 'target@acme.test', 'hash', 'lector', 'ACME-001', 'Target', TRUE)",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Mock HTTP lento para mantener la ejecución en estado running.
    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let arrived_mock = arrived.clone();
    let release_mock = release.clone();
    let mock_app = Router::new().route(
        "/hook",
        axum::routing::post(move |_body: String| {
            let arrived = arrived_mock.clone();
            let release = release_mock.clone();
            async move {
                arrived.notify_one();
                release.notified().await;
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/notification-channels",
            Some(json!({
                "kind": "slack",
                "destination": format!("http://{addr}/hook"),
                "events": ["security.verdict"]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/playbooks",
            Some(json!({
                "name": "Cancelable en curso",
                "trigger_event": "manual",
                "conditions": {},
                "steps": [
                    {"action": "webhook", "args": {"event_type": "security.verdict"}},
                    {"action": "tag_incident", "args": {"tags": ["should_not_run"]}}
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let cancel_playbook_id = json_body(res).await["id"].as_str().unwrap().to_string();

    let app_run = app.clone();
    let uri = format!("/api/playbooks/{cancel_playbook_id}/run");
    let handle = tokio::spawn(async move {
        app_run
            .oneshot(acme("POST", &uri, Some(json!({"incident_id": "INC-001"}))))
            .await
            .unwrap()
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), arrived.notified())
        .await
        .expect("el webhook del playbook debió iniciar");
    let run_id: String = sqlx::query_scalar(
        "SELECT id FROM playbook_runs
         WHERE company_id = 'ACME-001' AND playbook_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&cancel_playbook_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let run_status: String = sqlx::query_scalar("SELECT status FROM playbook_runs WHERE id = $1")
        .bind(&run_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(run_status, "running");

    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/runs/{run_id}/cancel"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let request = json_body(res).await;
    assert_eq!(request["status"], "cancelling");
    assert_eq!(request["cancel_requested"], true);
    let cancel_row: (bool, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT cancel_requested, cancel_requested_at FROM playbook_runs WHERE id = $1",
    )
    .bind(&run_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(cancel_row.0);
    assert!(cancel_row.1.is_some());

    release.notify_one();
    let finished = handle.await.unwrap();
    assert_eq!(finished.status(), StatusCode::CREATED);
    let finished_body = json_body(finished).await;
    assert_eq!(finished_body["status"], "cancelled", "body={finished_body}");
    assert!(finished_body["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|result| result["status"] == "cancelled" && result["reason"] == "run_cancelled"));
    let tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = 'INC-001'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!tags.iter().any(|tag| tag == "should_not_run"));
    let final_status: String = sqlx::query_scalar("SELECT status FROM playbook_runs WHERE id = $1")
        .bind(&run_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(final_status, "cancelled");

    // Playbook con disable_user + force_logout (aprobaciones) y rollback.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/playbooks",
            Some(json!({
                "name": "Acciones de usuario",
                "trigger_event": "manual",
                "conditions": {},
                "steps": [
                    {"action": "disable_user", "args": {"email": "target@acme.test"}},
                    {"action": "force_logout", "args": {"user_id": "USR-TARGET-1"}},
                    {"action": "tag_incident", "args": {"tags": ["user_action_done"]}}
                ]
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let user_playbook_id = json_body(res).await["id"].as_str().unwrap().to_string();
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            &format!("/api/playbooks/{user_playbook_id}/run"),
            Some(json!({"incident_id": "INC-002"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let run = json_body(res).await;
    assert_eq!(run["status"], "awaiting_approval");
    let user_run_id = run["id"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            &format!("/api/playbooks/runs/{user_run_id}/approve"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let approved = json_body(res).await;
    assert_eq!(approved["status"], "awaiting_approval");
    let active: bool = sqlx::query_scalar("SELECT is_active FROM users WHERE id = 'USR-TARGET-1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!active, "disable_user debe desactivar al usuario");

    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            &format!("/api/playbooks/runs/{user_run_id}/approve"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let completed = json_body(res).await;
    assert_eq!(completed["status"], "completed", "body={completed}");
    assert_eq!(completed["results"][1]["result"]["sessions_revoked"], 0);
    let tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = 'INC-002'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(tags.iter().any(|tag| tag == "user_action_done"));

    let res = app
        .clone()
        .oneshot(acme_approver(
            "POST",
            &format!("/api/playbooks/runs/{user_run_id}/rollback"),
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let rolled = json_body(res).await;
    assert_eq!(rolled["status"], "rolled_back");
    let rollback = rolled["rollback_results"].as_array().unwrap();
    assert!(rollback.iter().any(|item| item["action"] == "disable_user"
        && item["rollback_action"] == "enable_user"
        && item["status"] == "completed"));
    assert!(rollback
        .iter()
        .any(|item| item["action"] == "force_logout" && item["status"] == "skipped"));
    let active: bool = sqlx::query_scalar("SELECT is_active FROM users WHERE id = 'USR-TARGET-1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(active, "rollback de disable_user debe reactivar al usuario");
    let tags: Vec<String> = sqlx::query_scalar("SELECT tags FROM incidents WHERE id = 'INC-002'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!tags.iter().any(|tag| tag == "user_action_done"));
}

#[tokio::test]
async fn user_activation_audit_csv_scim_and_api_key_controls_work() {
    let state = test_state().await;
    let app = app(state);

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/users", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let users = json_body(res).await;
    let analyst = users
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["email"] == "analista@acme.test")
        .unwrap();
    assert_eq!(analyst["is_active"], true);

    // No administrador no puede desactivar usuarios.
    let res = app
        .clone()
        .oneshot(acme(
            "PATCH",
            "/api/users/USR-ACME-APPROVER/active",
            Some(json!({"active": false})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Un administrador no puede desactivarse a sí mismo.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ADMIN/active",
            Some(json!({"active": false})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ANALYST/active",
            Some(json!({"active": false})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let updated = json_body(res).await;
    assert_eq!(updated["is_active"], false);

    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[],
            Some(json!({"email": "analista@acme.test", "password": "DemoPass123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = app
        .clone()
        .oneshot(acme_admin(
            "PATCH",
            "/api/users/USR-ACME-ANALYST/active",
            Some(json!({"active": true})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["is_active"], true);
    let res = app
        .clone()
        .oneshot(request(
            "POST",
            "/api/auth/login",
            &[],
            Some(json!({"email": "analista@acme.test", "password": "DemoPass123!"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Exportación CSV de auditoría incluye los eventos de activación.
    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/audit-logs/export.csv", None))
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
    assert!(csv.contains("user.deactivated"));
    assert!(csv.contains("user.activated"));

    // Tokens SCIM: crear, usar, listar sin exponer token, revocar y verificar rechazo.
    let res = app
        .clone()
        .oneshot(acme(
            "POST",
            "/api/scim/tokens",
            Some(json!({"name": "No admin"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/scim/tokens",
            Some(json!({"name": "Okta E2E"})),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let scim_created = json_body(res).await;
    let scim_id = scim_created["id"].as_str().unwrap().to_string();
    let scim_token = scim_created["token"].as_str().unwrap().to_string();
    assert!(scim_token.starts_with("scim_"));

    let res = send_with_headers(
        &app,
        "GET",
        "/scim/v2/Users",
        vec![("authorization", format!("Bearer {scim_token}"))],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/scim/tokens", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let tokens = json_body(res).await;
    let listed = tokens
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == scim_id.as_str())
        .unwrap();
    assert!(listed.get("token").is_none());
    assert!(listed.get("token_hash").is_none());
    assert!(listed["revoked_at"].is_null());

    let res = app
        .clone()
        .oneshot(acme_admin(
            "DELETE",
            &format!("/api/scim/tokens/{scim_id}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = send_with_headers(
        &app,
        "GET",
        "/scim/v2/Users",
        vec![("authorization", format!("Bearer {scim_token}"))],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Claves API personales: crear con scopes, listar sin exponer hash, revocar.
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/keys",
            Some(json!({
                "name": "UI E2E",
                "scopes": ["incidents.write"],
                "expires_in_days": 30
            })),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let key_created = json_body(res).await;
    let key_id = key_created["id"].as_str().unwrap().to_string();
    assert!(key_created["key"].as_str().unwrap().starts_with("sl_"));
    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/keys", None))
        .await
        .unwrap();
    let keys = json_body(res).await;
    let listed_key = keys
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["id"] == key_id.as_str())
        .unwrap();
    assert_eq!(listed_key["scopes"], json!(["incidents.write"]));
    assert!(listed_key.get("key").is_none());
    assert!(listed_key.get("key_hash").is_none());
    let res = app
        .clone()
        .oneshot(acme_admin("DELETE", &format!("/api/keys/{key_id}"), None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(acme_admin("GET", "/api/audit-logs", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let audit = body_text(res).await;
    assert!(audit.contains("scim.token_created"));
    assert!(audit.contains("scim.token_revoked"));
}

#[tokio::test]
async fn readiness_and_liveness_endpoints_reflect_state() {
    let state = test_state().await;
    let ready_state = state.clone();
    let app = app(state);

    let res = app
        .clone()
        .oneshot(request("GET", "/livez", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(json_body(res).await["status"], "alive");

    let res = app
        .clone()
        .oneshot(request("GET", "/readyz", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ready = json_body(res).await;
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["database"], "ok");

    ready_state
        .ready
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let res = app
        .clone()
        .oneshot(request("GET", "/readyz", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let not_ready = json_body(res).await;
    assert_eq!(not_ready["status"], "not_ready");
    assert_eq!(not_ready["ready"], false);
}

#[tokio::test]
async fn public_catalog_conditions_match_prices_and_plan_scope() {
    let state = test_state().await;
    let app = app(state);
    let res = app
        .clone()
        .oneshot(request("GET", "/api/public/catalog", &[], None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let catalog = json_body(res).await;
    let products = catalog.as_array().unwrap();
    assert_eq!(products.len(), 3);
    for product in products {
        let monthly = product["monthly_price_usd"].as_f64().unwrap();
        let annual = product["annual_price_usd"].as_f64().unwrap();
        let conditions: Vec<&str> = product["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        if conditions
            .iter()
            .any(|condition| condition.contains("10 meses"))
        {
            assert!(
                (annual - monthly * 10.0).abs() < 0.001,
                "{} anuncia 10 meses pero {} != {} * 10",
                product["sku"],
                annual,
                monthly
            );
        }
        if product["sku"] == "SENTINEL-LEDGER-EQUIPO" {
            assert!(!product["description"]
                .as_str()
                .unwrap()
                .contains("multiempresa"));
            assert!(conditions
                .iter()
                .any(|condition| condition.contains("1 empresa")));
        }
    }
}

async fn from_ip(app: &Router, ip: &str) -> Response<Body> {
    send_with_headers(
        app,
        "GET",
        "/api/incidents",
        vec![
            ("x-forwarded-for", ip.to_string()),
            ("x-sentinel-company", "ACME-001".to_string()),
            ("x-sentinel-user", "USR-ACME-ADMIN".to_string()),
        ],
        None,
    )
    .await
}

async fn register_tenant(app: &Router, email: &str, ip: &str) -> (String, String) {
    let res = send_with_headers(
        app,
        "POST",
        "/api/auth/register",
        vec![("x-forwarded-for", ip.to_string())],
        Some(json!({"email": email, "password": "Segura123!"})),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let body = json_body(res).await;
    (
        format!("Bearer {}", body["access_token"].as_str().unwrap()),
        body["user"]["company_id"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn tenant_incidents_cannot_block_another_company() {
    let app = app(test_state().await);
    let (victim, _) = register_tenant(&app, "victima@uno.test", "198.51.100.10").await;
    let (attacker, _) = register_tenant(&app, "atacante@dos.test", "198.51.100.20").await;

    let res = send_with_headers(
        &app,
        "POST",
        "/api/incidents",
        vec![
            ("authorization", attacker),
            ("x-forwarded-for", "198.51.100.20".to_string()),
        ],
        Some(json!({
            "title": "malware ransomware",
            "severity": "alta",
            "summary": "origen 198.51.100.10"
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED);

    let res = send_with_headers(
        &app,
        "GET",
        "/api/incidents",
        vec![
            ("authorization", victim),
            ("x-forwarded-for", "198.51.100.10".to_string()),
        ],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn registration_cannot_join_an_existing_company() {
    let app = app(test_state().await);
    let res = send_with_headers(
        &app,
        "POST",
        "/api/auth/register",
        vec![],
        Some(json!({
            "email": "intruso@x.test",
            "password": "Segura123!",
            "company_id": "ACME-001"
        })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn forwarded_header_is_ignored_without_trusted_proxy() {
    let mut config = config_with(base_url());
    config.trusted_proxies.clear();
    let app = app(test_state_with(config).await);
    let mut last = StatusCode::OK;
    for attempt in 0..40 {
        last = send_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            vec![("x-forwarded-for", format!("203.0.113.{attempt}"))],
            Some(json!({"email": "nadie@x.test", "password": "Incorrecta123!"})),
        )
        .await
        .status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn search_terms_are_not_treated_as_attacks() {
    let app = app(test_state().await);
    let res = app
        .oneshot(acme("GET", "/api/search?q=union%20select", None))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn last_administrator_cannot_be_removed_through_scim() {
    let app = app(test_state().await);
    let res = app
        .clone()
        .oneshot(acme_admin(
            "POST",
            "/api/scim/tokens",
            Some(json!({"name": "idp"})),
        ))
        .await
        .unwrap();
    let token = json_body(res).await["token"].as_str().unwrap().to_string();
    let res = send_with_headers(
        &app,
        "DELETE",
        "/scim/v2/Users/USR-ACME-ADMIN",
        vec![("authorization", format!("Bearer {token}"))],
        None,
    )
    .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn deleted_attachments_are_purged_from_storage() {
    let state = test_state().await;
    let file = std::path::Path::new(&state.config.storage_dir).join("purge/test.txt");
    tokio::fs::create_dir_all(file.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&file, b"x").await.unwrap();
    let incident: String =
        sqlx::query_scalar("SELECT id FROM incidents WHERE company_id = 'ACME-001' LIMIT 1")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO attachments
            (id, company_id, incident_id, uploaded_by, filename, content_type, size_bytes, storage_path)
         VALUES ('ATT-PURGE', 'ACME-001', $1, 'USR-ACME-ADMIN', 'test.txt', 'text/plain', 1,
                 'purge/test.txt')",
    )
    .bind(&incident)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM attachments WHERE id = 'ATT-PURGE'")
        .execute(&state.pool)
        .await
        .unwrap();
    let purged = backend::services::storage::purge_deleted_objects(&state)
        .await
        .unwrap();
    assert_eq!(purged, 1);
    assert!(!file.exists());
}
