use crate::{auth::TenantContext, error::AppError, AppState};
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension,
};

/// Bloquea las rutas operativas cuando la empresa no tiene una suscripción
/// activa con plazas disponibles. Las rutas de cuenta/facturación quedan fuera
/// de este middleware para permitir renovar o pagar.
pub async fn require_active_access(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    req: Request,
    next: Next,
) -> Response {
    match crate::handlers::company_access_enabled(&state.pool, &tenant.company_id).await {
        Ok(true) => next.run(req).await,
        Ok(false) => AppError::new(
            axum::http::StatusCode::PAYMENT_REQUIRED,
            "suscripción inactiva, vencida o sin plazas disponibles",
        )
        .into_response(),
        Err(err) => err.into_response(),
    }
}
