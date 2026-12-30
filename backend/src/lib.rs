pub mod audit;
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
use std::sync::{atomic::AtomicBool, Arc};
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
    pub ready: Arc<AtomicBool>,
    pub shutdown: Arc<tokio::sync::watch::Sender<bool>>,
    pub external_http: reqwest::Client,
}

impl AppState {
    pub fn new(pool: PgPool, config: Config) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let redis_url = config.redis_url.clone();
        let external_http = security::outbound_url::client(config.production);
        let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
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
            ready: Arc::new(AtomicBool::new(true)),
            shutdown: Arc::new(shutdown_tx),
            external_http,
        }
    }
}

pub fn app(state: AppState) -> Router {
    use handlers::*;

    let operational = Router::new()
        .route(
            "/api/incidents",
            get(incidents::list_incidents).post(incidents::create_incident),
        )
        .route(
            "/api/incidents/:id",
            get(incidents::get_incident).patch(incidents::update_incident),
        )
        .route("/api/incidents/search", get(incidents::search_incidents))
        .route("/api/sla/overdue", get(incidents::sla_overdue))
        .route("/api/search/reindex", post(search::reindex_search))
        .route(
            "/api/incidents/:id/comments",
            get(incidents::list_comments).post(incidents::add_comment),
        )
        .route("/api/incidents/:id/timeline", get(incidents::get_timeline))
        .route(
            "/api/incidents/:id/report.pdf",
            get(incidents::get_report_pdf),
        )
        .route(
            "/api/incidents/:id/classify",
            post(security_api::classify_now),
        )
        .route(
            "/api/incidents/:id/containment",
            get(security_api::list_containment),
        )
        .route(
            "/api/incidents/:id/attachments",
            post(attachments::upload_attachment)
                .layer(axum::extract::DefaultBodyLimit::max(10 * 1024 * 1024)),
        )
        .route(
            "/api/attachments/:id",
            get(attachments::download_attachment),
        )
        .route("/api/incidents/:id/analysis", get(incidents::get_analysis))
        .route(
            "/api/incidents/:id/analysis/rag",
            post(incidents::rag_analysis),
        )
        .route("/api/incidents/:id/related", get(incidents::get_related))
        .route(
            "/api/incidents/:id/evidences",
            post(evidences::create_evidence),
        )
        .route("/api/incidents/:id/reviews", post(reviews::create_review))
        .route(
            "/api/incidents/:id/decisions",
            post(decisions::create_decision),
        )
        .route(
            "/api/incidents/:id/proposals",
            post(proposals::create_proposal),
        )
        .route(
            "/api/case-templates",
            get(case_templates::list_templates).post(case_templates::create_template),
        )
        .route(
            "/api/case-templates/:id",
            axum::routing::delete(case_templates::delete_template),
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
        .route("/api/evaluation/run", post(evaluation::run_evaluation))
        .route(
            "/api/evaluation/history",
            get(evaluation::evaluation_history),
        )
        .route("/api/search", get(search::search))
        .route("/api/analytics/overview", get(analytics::overview))
        .route(
            "/api/integrations/events",
            get(integrations::list_events).post(integrations::ingest_event),
        )
        .route(
            "/api/integrations/:provider/events",
            post(integrations::ingest_provider_event),
        )
        .route(
            "/api/ingest-rules",
            get(ingest_rules::list_rules).post(ingest_rules::create_rule),
        )
        .route(
            "/api/ingest-rules/:id",
            patch(ingest_rules::update_rule).delete(ingest_rules::delete_rule),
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
        .route(
            "/api/assets",
            get(secops::list_assets).post(secops::create_asset),
        )
        .route(
            "/api/assets/:id",
            get(secops::get_asset).delete(secops::delete_asset),
        )
        .route("/api/assets/:id/commands", post(secops::create_command))
        .route(
            "/api/detection-rules",
            get(secops::list_detection_rules).post(secops::create_detection_rule),
        )
        .route(
            "/api/detection-rules/:id",
            axum::routing::delete(secops::delete_detection_rule),
        )
        .route(
            "/api/monitor-targets",
            get(secops::list_monitor_targets).post(secops::create_monitor_target),
        )
        .route(
            "/api/monitor-targets/:id",
            axum::routing::delete(secops::delete_monitor_target),
        )
        .route("/api/monitoring/overview", get(secops::monitoring_overview))
        .route("/api/monitoring/run", post(secops::run_monitoring_now))
        .route("/api/protection/overview", get(secops::protection_overview))
        .route("/api/hardening/overview", get(secops::hardening_overview))
        .route(
            "/api/telemetry/events",
            post(secops::ingest_telemetry_direct),
        )
        .route("/api/hunts/run", post(secops::run_hunt))
        .route(
            "/api/hunts/saved",
            get(secops::list_saved_hunts).post(secops::save_hunt),
        )
        .route(
            "/api/threat-intel/indicators",
            get(secops::list_indicators).post(secops::create_indicator),
        )
        .route(
            "/api/threat-intel/indicators/:id",
            axum::routing::delete(secops::delete_indicator),
        )
        .route(
            "/api/incidents/:id/forensics",
            get(secops::list_forensics).post(secops::request_forensics),
        )
        .route("/api/forensics", get(secops_advanced::list_forensics))
        .route("/api/forensics/:id", get(secops::get_forensics))
        .route(
            "/api/forensics/:id/custody",
            get(secops_advanced::list_forensic_custody)
                .post(secops_advanced::append_forensic_custody),
        )
        .route(
            "/api/forensics/:id/custody/verify",
            get(secops_advanced::verify_forensic_custody),
        )
        .route(
            "/api/forensics/:id/seal",
            post(secops_advanced::seal_forensics),
        )
        .route(
            "/api/forensics/:id/seals",
            get(secops_advanced::list_forensic_seals),
        )
        .route(
            "/api/forensics/:id/verify",
            get(secops_advanced::verify_forensics),
        )
        .route(
            "/api/forensics/:id/manifest",
            get(secops_advanced::forensic_manifest),
        )
        .route(
            "/api/hunts/saved/:id",
            axum::routing::patch(secops_advanced::update_saved_hunt)
                .delete(secops::delete_saved_hunt),
        )
        .route(
            "/api/hunts/saved/:id/run",
            post(secops_advanced::run_saved_hunt_now),
        )
        .route(
            "/api/threat-intel/feeds",
            get(secops_advanced::list_feeds).post(secops_advanced::create_feed),
        )
        .route(
            "/api/threat-intel/feeds/:id",
            axum::routing::delete(secops_advanced::delete_feed),
        )
        .route(
            "/api/threat-intel/feeds/:id/run",
            post(secops_advanced::run_feed_now),
        )
        .route(
            "/api/discovery/assets",
            get(secops_advanced::list_discovered_assets)
                .post(secops_advanced::create_discovered_asset),
        )
        .route(
            "/api/discovery/assets/:id/promote",
            post(secops_advanced::promote_discovered_asset),
        )
        .route(
            "/api/metrics/samples",
            get(secops_advanced::list_metrics).post(secops_advanced::ingest_metrics),
        )
        .route(
            "/api/discovery/scans",
            get(secops_collectors::list_discovery_scans)
                .post(secops_collectors::create_discovery_scan),
        )
        .route(
            "/api/discovery/scans/:id",
            get(secops_collectors::get_discovery_scan),
        )
        .route(
            "/api/collectors/status",
            get(secops_collectors::list_collector_status),
        )
        .route(
            "/api/collectors/snmp",
            get(secops_collectors::list_snmp_targets).post(secops_collectors::create_snmp_target),
        )
        .route(
            "/api/collectors/snmp/:id",
            axum::routing::delete(secops_collectors::delete_snmp_target),
        )
        .route(
            "/api/collectors/snmp/:id/poll",
            post(secops_collectors::poll_snmp_target_now),
        )
        .route(
            "/api/collectors/netflow/bindings",
            get(secops_collectors::list_netflow_bindings)
                .post(secops_collectors::create_netflow_binding),
        )
        .route(
            "/api/collectors/netflow/bindings/:id",
            axum::routing::delete(secops_collectors::delete_netflow_binding),
        )
        .route(
            "/api/collectors/syslog/bindings",
            get(secops_syslog::list_syslog_bindings).post(secops_syslog::create_syslog_binding),
        )
        .route(
            "/api/collectors/syslog/bindings/:id",
            axum::routing::delete(secops_syslog::delete_syslog_binding),
        )
        .route(
            "/api/collectors/sflow/bindings",
            get(secops_collectors::list_sflow_bindings)
                .post(secops_collectors::create_sflow_binding),
        )
        .route(
            "/api/collectors/sflow/bindings/:id",
            axum::routing::delete(secops_collectors::delete_sflow_binding),
        )
        .route(
            "/api/collectors/snmp-traps/bindings",
            get(secops_collectors::list_snmp_trap_bindings)
                .post(secops_collectors::create_snmp_trap_binding),
        )
        .route(
            "/api/collectors/snmp-traps/bindings/:id",
            axum::routing::delete(secops_collectors::delete_snmp_trap_binding),
        )
        .route(
            "/api/hardening/remediate",
            post(secops_advanced::remediate_hardening),
        )
        .route(
            "/api/detection-rules/import-sigma",
            post(secops_advanced::import_sigma_rules),
        )
        .route(
            "/api/detection-rules/backtest",
            post(secops_advanced::backtest_sigma_rule),
        )
        .route("/api/ueba/anomalies", get(secops_advanced::ueba_anomalies))
        .route("/api/ueba/analyze", post(secops_advanced::analyze_ueba))
        .route(
            "/api/ueba/settings",
            get(secops_advanced::get_ueba_settings).put(secops_advanced::update_ueba_settings),
        )
        .route(
            "/api/ueba/suppressions",
            get(secops_advanced::list_ueba_suppressions)
                .post(secops_advanced::create_ueba_suppression),
        )
        .route(
            "/api/ueba/suppressions/:id",
            axum::routing::delete(secops_advanced::delete_ueba_suppression),
        )
        .route(
            "/api/playbooks",
            get(secops_advanced::list_playbooks).post(secops_advanced::create_playbook),
        )
        .route(
            "/api/playbooks/:id",
            axum::routing::patch(secops_advanced::update_playbook)
                .delete(secops_advanced::delete_playbook),
        )
        .route(
            "/api/playbooks/:id/run",
            post(secops_advanced::run_playbook),
        )
        .route(
            "/api/playbooks/runs",
            get(secops_advanced::list_playbook_runs),
        )
        .route(
            "/api/playbooks/runs/:id/approve",
            post(secops_advanced::approve_playbook_run),
        )
        .route(
            "/api/playbooks/runs/:id/reject",
            post(secops_advanced::reject_playbook_run),
        )
        .route(
            "/api/playbooks/runs/:id/cancel",
            post(secops_advanced::cancel_playbook_run),
        )
        .route(
            "/api/playbooks/runs/:id/rollback",
            post(secops_advanced::rollback_playbook_run),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::subscription::require_active_access,
        ));

    let account = Router::new()
        .route("/api/users/me", get(auth::routes::me))
        .route("/api/auth/2fa/setup", post(two_factor::setup))
        .route("/api/auth/2fa/enable", post(two_factor::enable))
        .route("/api/auth/2fa/disable", post(two_factor::disable))
        .route("/api/users", get(users::list_users))
        .route("/api/users/:id/role", patch(users::update_user_role))
        .route("/api/users/:id/active", patch(users::update_user_active))
        .route(
            "/api/users/invitations",
            get(users::list_invitations).post(users::create_invitation),
        )
        .route(
            "/api/users/invitations/:id",
            axum::routing::delete(users::revoke_invitation),
        )
        .route(
            "/api/custom-roles",
            get(custom_roles::list_custom_roles).post(custom_roles::create_custom_role),
        )
        .route(
            "/api/custom-roles/:id",
            patch(custom_roles::update_custom_role).delete(custom_roles::delete_custom_role),
        )
        .route("/api/audit-logs", get(audit::list_audit_logs))
        .route("/api/security/events", get(security_api::list_events))
        .route("/api/security/blocked", get(security_api::list_blocked))
        .route(
            "/api/security/blocked/:id",
            axum::routing::delete(security_api::unblock_entity),
        )
        .route(
            "/api/security/policy",
            get(security_api::get_policy).put(security_api::update_policy),
        )
        .route("/api/security/detect", post(security_api::detect_now))
        .route("/api/audit-logs/export.csv", get(audit::export_audit_csv))
        .route("/api/reports/executive", get(reports::executive_report))
        .route(
            "/api/reports/schedules",
            get(reports::list_schedules).post(reports::create_schedule),
        )
        .route(
            "/api/reports/schedules/:id",
            axum::routing::delete(reports::delete_schedule),
        )
        .route(
            "/api/reports/schedules/:id/run",
            post(reports::run_schedule_now),
        )
        .route("/api/jobs", get(jobs::list_jobs))
        .route("/api/jobs/summary", get(jobs::jobs_summary))
        .route("/api/jobs/:id/retry", post(jobs::retry_job))
        .route("/api/context", get(portal::get_context))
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
        .route("/api/billing/change-plan", post(billing::change_plan))
        .route(
            "/api/billing/portal-session",
            post(billing::create_billing_portal),
        )
        .route("/api/billing/seats", post(billing::update_seats))
        .route("/api/invoices/:id/pdf", get(billing::invoice_pdf))
        .route("/api/portal", get(portal::customer_portal))
        .route("/api/ai/usage", get(ai::usage_summary))
        .route("/api/ai/pricing", get(ai_settings::pricing))
        .route(
            "/api/ai/settings",
            get(ai_settings::get_settings).put(ai_settings::update_settings),
        )
        .route("/api/billing/ai-addon", post(ai_settings::toggle_ai_addon))
        .route(
            "/api/keys",
            get(api_keys::list_api_keys).post(api_keys::create_api_key),
        )
        .route(
            "/api/keys/:id",
            axum::routing::delete(api_keys::revoke_api_key),
        )
        .route(
            "/api/webhooks",
            get(webhook_endpoints::list_endpoints).post(webhook_endpoints::create_endpoint),
        )
        .route(
            "/api/webhooks/:id",
            axum::routing::delete(webhook_endpoints::delete_endpoint),
        )
        .route(
            "/api/webhooks/:id/deliveries",
            get(webhook_endpoints::list_deliveries),
        )
        .route(
            "/api/webhooks/:id/test",
            post(webhook_endpoints::test_endpoint),
        )
        .route(
            "/api/scim/tokens",
            get(scim::list_tokens).post(scim::create_token),
        )
        .route(
            "/api/scim/tokens/:id",
            axum::routing::delete(scim::revoke_token),
        )
        .route(
            "/api/notification-channels",
            get(notifications::list_channels).post(notifications::create_channel),
        )
        .route(
            "/api/notification-channels/:id",
            axum::routing::delete(notifications::delete_channel),
        )
        .route(
            "/api/notification-channels/:id/test",
            post(notifications::test_channel),
        )
        .route("/api/company/export", get(maintenance::export_company))
        .route(
            "/api/company",
            axum::routing::delete(maintenance::delete_company),
        );

    let protected = account
        .merge(operational)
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
        .route("/readyz", get(health::readyz))
        .route("/livez", get(health::livez))
        .route("/openapi.json", get(openapi::openapi_json))
        .route("/api/public/catalog", get(catalog::public_catalog))
        .route("/metrics", get(health::metrics))
        .route("/api/auth/refresh", post(auth::routes::refresh))
        .route("/api/auth/sso/status", get(sso::status))
        .route("/api/auth/sso/start", get(sso::start))
        .route("/api/auth/sso/callback", get(sso::callback))
        .route("/api/auth/logout", post(auth::routes::logout))
        .route("/api/stripe/webhooks", post(webhooks::stripe_webhook))
        .route("/api/agents/checkin", post(secops::agent_checkin))
        .route(
            "/api/agents/commands/:id/ack",
            post(secops::agent_ack_command),
        )
        .route("/", get(pages::incidents_page_handler))
        .route("/login", get(pages::login_page))
        .route("/incident/:id", get(pages::incident_detail_handler))
        .route("/portal", get(pages::customer_portal_page))
        .route("/comercial", get(pages::commercial_page))
        .route("/static/*name", get(pages::static_asset))
        .route("/sw.js", get(pages::service_worker))
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(scim::service_provider_config),
        )
        .route(
            "/scim/v2/Users",
            get(scim::list_users).post(scim::create_user),
        )
        .route(
            "/scim/v2/Users/:id",
            get(scim::get_user)
                .patch(scim::patch_user)
                .delete(scim::delete_user),
        )
        .route(
            "/scim/v2/Groups",
            get(scim::list_groups).post(scim::create_group),
        )
        .route(
            "/scim/v2/Groups/:id",
            get(scim::get_group)
                .patch(scim::patch_group)
                .delete(scim::delete_group),
        )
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
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::firewall::enforce_security,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security::client_ip::resolve_client_ip,
        ))
        .with_state(state)
}

pub async fn run(addr: std::net::SocketAddr, state: AppState) -> Result<(), std::io::Error> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let ready = state.ready.clone();
    let shutdown = state.shutdown.clone();
    let service = app(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            ready.store(false, std::sync::atomic::Ordering::SeqCst);
            let _ = shutdown.send(true);
            tracing::info!("señal de apagado recibida; cerrando aceptación de tráfico");
        })
        .await
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(err) => {
                    tracing::warn!(error = %err, "no se pudo registrar SIGTERM; se usará Ctrl+C");
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
