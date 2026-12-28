pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod handlers;
pub mod metrics;
pub mod models;
pub mod schemas;
pub mod security;
pub mod services;

use axum::{
    middleware,
    routing::{get, patch, post},
    Router,
};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tower_http::trace::TraceLayer;

pub use auth::TenantContext;
pub use config::Config;
pub use models::*;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub metrics: Arc<metrics::Metrics>,
    pub rate_limiter: Arc<security::rate_limit::RateLimiter>,
    pub http: reqwest::Client,
}

impl AppState {
    pub fn new(pool: PgPool, config: Config) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let redis_url = config.redis_url.clone();
        Self {
            pool,
            config: Arc::new(config),
            metrics: Arc::new(metrics::Metrics::new()),
            rate_limiter: Arc::new(security::rate_limit::RateLimiter::with_redis(
                30,
                Duration::from_secs(60),
                redis_url,
            )),
            http,
        }
    }
}

pub fn app(state: AppState) -> Router {
    use handlers::*;

    let protected = Router::new()
        .route("/api/users/me", get(auth::routes::me))
        .route("/api/users", get(users::list_users))
        .route("/api/users/:id/role", patch(users::update_user_role))
        .route(
            "/api/users/invitations",
            get(users::list_invitations).post(users::create_invitation),
        )
        .route(
            "/api/users/invitations/:id",
            axum::routing::delete(users::revoke_invitation),
        )
        .route("/api/context", get(portal::get_context))
        .route(
            "/api/incidents",
            get(incidents::list_incidents).post(incidents::create_incident),
        )
        .route("/api/incidents/:id", get(incidents::get_incident))
        .route("/api/incidents/:id/analysis", get(incidents::get_analysis))
        .route(
            "/api/incidents/:id/evidences",
            post(evidences::create_evidence),
        )
        .route("/api/incidents/:id/reviews", post(reviews::create_review))
        .route(
            "/api/incidents/:id/decisions",
            post(decisions::create_decision),
        )
        .route("/api/evidences", get(evidences::list_evidences))
        .route("/api/reviews", get(reviews::list_reviews))
        .route("/api/reviews/pending", get(reviews::list_pending_reviews))
        .route("/api/decisions", get(decisions::list_decisions))
        .route(
            "/api/decisions/export.csv",
            get(decisions::export_decisions),
        )
        .route(
            "/api/decisions/export.xlsx",
            get(decisions::export_decisions_xlsx),
        )
        .route("/api/proposals", get(proposals::list_proposals))
        .route(
            "/api/proposals/:id/decisions",
            post(proposals::decide_proposal),
        )
        .route("/api/approvals", get(proposals::list_approval_decisions))
        .route("/api/evaluation", get(evaluation::get_evaluation))
        .route("/api/catalog", get(catalog::get_catalog))
        .route("/api/subscriptions", get(subscriptions::list_subscriptions))
        .route(
            "/api/subscriptions/:company_id/action",
            post(subscriptions::apply_subscription_action),
        )
        .route("/api/access", get(portal::get_access))
        .route("/api/invoices", get(billing::list_invoices))
        .route("/api/invoices/:id/payments", post(billing::apply_payment))
        .route("/api/payment-events", get(billing::list_payment_events))
        .route("/api/payment-intents", get(billing::list_payment_intents))
        .route("/api/billing/checkout", post(billing::create_checkout))
        .route("/api/portal", get(portal::customer_portal))
        .route(
            "/api/keys",
            get(api_keys::list_api_keys).post(api_keys::create_api_key),
        )
        .route(
            "/api/keys/:id",
            axum::routing::delete(api_keys::revoke_api_key),
        )
        .route(
            "/api/integrations/events",
            get(integrations::list_events).post(integrations::ingest_event),
        )
        .route(
            "/api/exports/schedules",
            get(exports::list_schedules).post(exports::create_schedule),
        )
        .route(
            "/api/exports/schedules/:id",
            axum::routing::delete(exports::delete_schedule),
        )
        .route(
            "/api/exports/schedules/:id/run",
            post(exports::run_schedule_now),
        )
        .route("/api/exports/schedules/:id/runs", get(exports::list_runs))
        .route("/api/exports/runs/:id/download", get(exports::download_run))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::middleware::require_auth,
        ));

    let auth_public = Router::new()
        .route("/api/auth/register", post(auth::routes::register))
        .route("/api/auth/login", post(auth::routes::login))
        .route(
            "/api/auth/accept-invitation",
            post(auth::routes::accept_invitation),
        )
        .route(
            "/api/auth/forgot-password",
            post(auth::routes::forgot_password),
        )
        .route(
            "/api/auth/reset-password",
            post(auth::routes::reset_password),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::rate_limit::limit_auth,
        ));

    let public = Router::new()
        .route("/health", get(health::health))
        .route("/metrics", get(health::metrics))
        .route("/api/auth/refresh", post(auth::routes::refresh))
        .route("/api/auth/logout", post(auth::routes::logout))
        .route("/api/stripe/webhooks", post(webhooks::stripe_webhook))
        .route("/", get(pages::incidents_page_handler))
        .route("/login", get(pages::login_page))
        .route("/incident/:id", get(pages::incident_detail_handler))
        .route("/portal", get(pages::customer_portal_page))
        .route("/comercial", get(pages::commercial_page))
        .route("/static/*name", get(pages::static_asset))
        .merge(auth_public);

    Router::new()
        .merge(public)
        .merge(protected)
        .layer(middleware::from_fn_with_state(
            state.metrics.clone(),
            metrics::track_metrics,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::headers::security_headers,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

pub async fn run(addr: std::net::SocketAddr, state: AppState) -> Result<(), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
