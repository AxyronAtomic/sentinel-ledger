use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{CreateReview, Review},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use uuid::Uuid;

pub async fn list_reviews(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Review>>> {
    let reviews = sqlx::query_as::<_, Review>(
        "SELECT r.id, r.incident_id, r.reviewer_id AS reviewer, r.status, r.notes, r.created_at
         FROM reviews r JOIN incidents i ON i.id = r.incident_id
         WHERE i.company_id = $1 ORDER BY r.created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(reviews))
}

pub async fn list_pending_reviews(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Review>>> {
    let reviews = sqlx::query_as::<_, Review>(
        "SELECT r.id, r.incident_id, r.reviewer_id AS reviewer, r.status, r.notes, r.created_at
         FROM reviews r JOIN incidents i ON i.id = r.incident_id
         WHERE i.company_id = $1 AND r.status IN ('pendiente', 'en_progreso')
         ORDER BY r.created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(reviews))
}

pub async fn create_review(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateReview>,
) -> AppResult<(StatusCode, Json<Review>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let belongs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM incidents WHERE id = $1 AND company_id = $2)",
    )
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !belongs {
        return Err(AppError::not_found("incidente no encontrado"));
    }
    if !matches!(
        payload.status.as_str(),
        "pendiente" | "en_progreso" | "completada"
    ) {
        return Err(AppError::bad_request("estado de revisión inválido"));
    }
    if payload.notes.trim().is_empty() {
        return Err(AppError::bad_request("las notas son obligatorias"));
    }
    let id = format!("RV-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let review = sqlx::query_as::<_, Review>(
        "INSERT INTO reviews (id, incident_id, reviewer_id, status, notes)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, incident_id, reviewer_id AS reviewer, status, notes, created_at",
    )
    .bind(&id)
    .bind(&incident_id)
    .bind(&tenant.email)
    .bind(&payload.status)
    .bind(payload.notes.trim())
    .fetch_one(&state.pool)
    .await?;
    sqlx::query("UPDATE incidents SET updated_at = NOW() WHERE id = $1")
        .bind(&incident_id)
        .execute(&state.pool)
        .await?;
    Ok((StatusCode::CREATED, Json(review)))
}
