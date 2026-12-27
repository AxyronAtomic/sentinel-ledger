use axum::{
    extract::{MatchedPath, Request, State},
    middleware::Next,
    response::Response,
};
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, Opts, Registry, TextEncoder,
};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone)]
pub struct Metrics {
    registry: Registry,
    pub http_requests: IntCounterVec,
    pub http_latency: HistogramVec,
    pub auth_events: IntCounterVec,
    pub decisions_created: IntCounterVec,
    pub stripe_webhooks: IntCounterVec,
    pub db_up: IntGauge,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let http_requests = IntCounterVec::new(
            Opts::new("sentinel_http_requests_total", "Total HTTP requests"),
            &["method", "path", "status"],
        )
        .unwrap();
        let http_latency = HistogramVec::new(
            HistogramOpts::new(
                "sentinel_http_request_duration_seconds",
                "HTTP request duration seconds",
            )
            .buckets(vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ]),
            &["method", "path"],
        )
        .unwrap();
        let auth_events = IntCounterVec::new(
            Opts::new("sentinel_auth_events_total", "Authentication events"),
            &["event", "result"],
        )
        .unwrap();
        let decisions_created = IntCounterVec::new(
            Opts::new("sentinel_decisions_total", "Decisiones registradas"),
            &["action"],
        )
        .unwrap();
        let stripe_webhooks = IntCounterVec::new(
            Opts::new("sentinel_stripe_webhooks_total", "Eventos webhook Stripe"),
            &["event", "result"],
        )
        .unwrap();
        let db_up = IntGauge::new("sentinel_db_up", "PostgreSQL disponible (1/0)").unwrap();

        registry.register(Box::new(http_requests.clone())).unwrap();
        registry.register(Box::new(http_latency.clone())).unwrap();
        registry.register(Box::new(auth_events.clone())).unwrap();
        registry
            .register(Box::new(decisions_created.clone()))
            .unwrap();
        registry
            .register(Box::new(stripe_webhooks.clone()))
            .unwrap();
        registry.register(Box::new(db_up.clone())).unwrap();

        Self {
            registry,
            http_requests,
            http_latency,
            auth_events,
            decisions_created,
            stripe_webhooks,
            db_up,
        }
    }

    pub fn encode(&self) -> String {
        let encoder = TextEncoder::new();
        let mut buffer = Vec::new();
        let metric_families = self.registry.gather();
        encoder
            .encode(&metric_families, &mut buffer)
            .unwrap_or_default();
        String::from_utf8(buffer).unwrap_or_default()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn track_metrics(
    State(metrics): State<Arc<Metrics>>,
    req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());
    let response = next.run(req).await;
    let status = response.status().as_u16().to_string();
    let elapsed = started.elapsed().as_secs_f64();

    metrics
        .http_requests
        .with_label_values(&[method.as_str(), &path, &status])
        .inc();
    metrics
        .http_latency
        .with_label_values(&[method.as_str(), &path])
        .observe(elapsed);
    response
}
