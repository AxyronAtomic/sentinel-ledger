use crate::{error::AppError, AppState};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::Mutex as AsyncMutex;

const WINDOW: Duration = Duration::from_secs(60);
const MAX_REQUESTS: usize = 30;
const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// Limitador de tasa en memoria por instancia. Si se configura `REDIS_URL`,
/// el contador compartido se incrementa de forma atómica en Redis y solo se
/// usa este respaldo local cuando Redis no está disponible.
pub struct RateLimiter {
    window: Duration,
    max_requests: usize,
    hits: Mutex<HashMap<String, Vec<Instant>>>,
    redis_url: Option<String>,
    redis: AsyncMutex<Option<redis::aio::ConnectionManager>>,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self::build(max_requests, window, None)
    }

    pub fn with_redis(max_requests: usize, window: Duration, redis_url: Option<String>) -> Self {
        Self::build(max_requests, window, redis_url)
    }

    fn build(max_requests: usize, window: Duration, redis_url: Option<String>) -> Self {
        Self {
            max_requests,
            window,
            hits: Mutex::new(HashMap::new()),
            redis_url: redis_url.filter(|value| !value.trim().is_empty()),
            redis: AsyncMutex::new(None),
        }
    }

    pub async fn check(&self, key: &str) -> bool {
        if let Some(connection) = self.redis_connection().await {
            if let Some(allowed) = self.check_redis(key, connection).await {
                return allowed;
            }
        }
        self.check_local(key)
    }

    fn check_local(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut hits = self
            .hits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Evita crecimiento indefinido eliminando claves inactivas.
        hits.retain(|_, timestamps| {
            timestamps.retain(|timestamp| now.duration_since(*timestamp) < self.window);
            !timestamps.is_empty()
        });
        let entry = hits.entry(key.to_string()).or_default();
        entry.retain(|timestamp| now.duration_since(*timestamp) < self.window);
        if entry.len() >= self.max_requests {
            return false;
        }
        entry.push(now);
        true
    }

    async fn redis_connection(&self) -> Option<redis::aio::ConnectionManager> {
        let url = self.redis_url.as_deref()?;
        let mut guard = self.redis.lock().await;
        if let Some(connection) = guard.as_ref() {
            return Some(connection.clone());
        }
        let client = match redis::Client::open(url) {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(%error, "REDIS_URL inválido; rate limiter usará memoria local");
                return None;
            }
        };
        match tokio::time::timeout(
            REDIS_CONNECT_TIMEOUT,
            redis::aio::ConnectionManager::new(client),
        )
        .await
        {
            Ok(Ok(connection)) => {
                *guard = Some(connection.clone());
                Some(connection)
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "no se pudo conectar a Redis para rate limiting");
                None
            }
            Err(_) => {
                tracing::warn!("timeout conectando a Redis para rate limiting");
                None
            }
        }
    }

    async fn check_redis(
        &self,
        key: &str,
        mut connection: redis::aio::ConnectionManager,
    ) -> Option<bool> {
        let script = redis::Script::new(
            "local current = redis.call('INCR', KEYS[1])
             if current == 1 then
               redis.call('EXPIRE', KEYS[1], ARGV[1])
             end
             return current",
        );
        let ttl = self.window.as_secs().max(1);
        let result: Result<i64, redis::RedisError> = script
            .key(format!("sentinel:rate:{key}"))
            .arg(ttl)
            .invoke_async(&mut connection)
            .await;
        match result {
            Ok(count) => Some(count >= 0 && (count as usize) <= self.max_requests),
            Err(error) => {
                tracing::warn!(%error, "fallo de Redis en rate limiting; usando respaldo local");
                None
            }
        }
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(MAX_REQUESTS, WINDOW)
    }
}

fn client_key(req: &Request) -> String {
    if let Some(forwarded) = req.headers().get("x-forwarded-for") {
        if let Ok(value) = forwarded.to_str() {
            if let Some(first) = value
                .split(',')
                .next()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                return first.to_string();
            }
        }
    }
    if let Some(real_ip) = req.headers().get("x-real-ip") {
        if let Ok(value) = real_ip.to_str() {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

pub async fn limit_auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let client = client_key(&req);
    let path = req.uri().path().to_string();
    let key = format!("{}:{}", path, client);
    if !state.rate_limiter.check(&key).await {
        crate::security::detection::record_event(
            &state.pool,
            None,
            &client,
            "rate_limited",
            &path,
            serde_json::json!({}),
        )
        .await;
        state
            .metrics
            .auth_events
            .with_label_values(&["rate_limit", "denied"])
            .inc();
        return AppError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "demasiados intentos; espera un minuto antes de volver a intentar",
        )
        .into_response();
    }
    next.run(req).await
}
