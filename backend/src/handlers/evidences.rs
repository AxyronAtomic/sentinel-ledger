use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{CreateEvidence, Evidence},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use uuid::Uuid;

pub async fn list_evidences(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Evidence>>> {
    let evidences = sqlx::query_as::<_, Evidence>(
        "SELECT e.id, e.incident_id, e.kind, e.description, e.content, e.created_at
         FROM evidences e JOIN incidents i ON i.id = e.incident_id
         WHERE i.company_id = $1 ORDER BY e.created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(evidences))
}

pub async fn create_evidence(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateEvidence>,
) -> AppResult<(StatusCode, Json<Evidence>)> {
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
    let kind = payload.kind.trim();
    let description = payload.description.trim();
    let content = payload.content.trim();
    if kind.is_empty() || description.is_empty() || content.is_empty() {
        return Err(AppError::bad_request(
            "tipo, descripción y contenido son obligatorios",
        ));
    }
    let id = format!("EV-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let evidence = sqlx::query_as::<_, Evidence>(
        "INSERT INTO evidences (id, incident_id, kind, description, content)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, incident_id, kind, description, content, created_at",
    )
    .bind(&id)
    .bind(&incident_id)
    .bind(kind)
    .bind(description)
    .bind(content)
    .fetch_one(&state.pool)
    .await?;
    sqlx::query("UPDATE incidents SET updated_at = NOW() WHERE id = $1")
        .bind(&incident_id)
        .execute(&state.pool)
        .await?;
    Ok((StatusCode::CREATED, Json(evidence)))
}
