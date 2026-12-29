use crate::{db::pools::check_health, AppState};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use std::sync::atomic::Ordering;

pub async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = check_health(&state.pool).await;
    state.metrics.db_up.set(if db_ok { 1 } else { 0 });
    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(serde_json::json!({
            "status": if db_ok { "ok" } else { "degraded" },
            "database": if db_ok { "ok" } else { "unavailable" },
            "environment": state.config.environment,
        })),
    )
}

pub async fn readyz(State(state): State<AppState>) -> impl IntoResponse {
    let ready_flag = state.ready.load(Ordering::SeqCst);
    let db_ok = check_health(&state.pool).await;
    state.metrics.db_up.set(if db_ok { 1 } else { 0 });
    let ready = ready_flag && db_ok;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "ready": ready_flag,
            "database": if db_ok { "ok" } else { "unavailable" },
            "environment": state.config.environment,
        })),
    )
}

pub async fn livez() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"status": "alive"})))
}

pub async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = check_health(&state.pool).await;
    state.metrics.db_up.set(if db_ok { 1 } else { 0 });
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.encode(),
    )
}
