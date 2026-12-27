use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{ApprovalDecision, Decision, Evidence, Incident, IncidentDetail, Proposal, Review},
    services::analyst::{analyst_is_available, analyst_summary},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use sqlx::PgPool;
use uuid::Uuid;

pub async fn list_incidents(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Incident>>> {
    let incidents = sqlx::query_as::<_, Incident>(
        "SELECT id, title, severity, status, summary, company_id, created_at, updated_at
         FROM incidents WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(incidents))
}

pub async fn get_incident(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<IncidentDetail>> {
    let detail = load_incident_detail(&state.pool, &id, &tenant.company_id)
        .await?
        .ok_or_else(|| AppError::not_found("incidente no encontrado"))?;
    Ok(Json(detail))
}

pub async fn create_incident(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<crate::models::CreateIncident>,
) -> AppResult<(StatusCode, Json<Incident>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let title = payload.title.trim();
    let summary = payload.summary.trim();
    let severity = payload.severity.trim();
    if title.is_empty() || summary.is_empty() || severity.is_empty() {
        return Err(AppError::bad_request(
            "título, severidad y resumen son obligatorios",
        ));
    }
    let id = format!("INC-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let incident = sqlx::query_as::<_, Incident>(
        "INSERT INTO incidents (id, company_id, title, severity, status, summary)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, title, severity, status, summary, company_id, created_at, updated_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(title)
    .bind(severity)
    .bind(payload.status.trim())
    .bind(summary)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(incident)))
}

pub async fn load_incident_detail(
    pool: &PgPool,
    id: &str,
    company_id: &str,
) -> AppResult<Option<IncidentDetail>> {
    let incident = sqlx::query_as::<_, Incident>(
        "SELECT id, title, severity, status, summary, company_id, created_at, updated_at
         FROM incidents WHERE id = $1 AND company_id = $2",
    )
    .bind(id)
    .bind(company_id)
    .fetch_optional(pool)
    .await?;
    let Some(incident) = incident else {
        return Ok(None);
    };

    let evidences = sqlx::query_as::<_, Evidence>(
        "SELECT id, incident_id, kind, description, content, created_at
         FROM evidences WHERE incident_id = $1 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;

    let reviews = sqlx::query_as::<_, Review>(
        "SELECT id, incident_id, reviewer_id AS reviewer, status, notes, created_at
         FROM reviews WHERE incident_id = $1 ORDER BY created_at",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;

    let decisions = sqlx::query_as::<_, Decision>(
        "SELECT d.id, d.incident_id, d.company_id, d.action, d.reason, d.author_id,
                u.name AS author_name, d.created_at, d.evidence_ids
         FROM decisions d JOIN users u ON u.id = d.author_id
         WHERE d.incident_id = $1 AND d.company_id = $2
         ORDER BY d.created_at",
    )
    .bind(id)
    .bind(company_id)
    .fetch_all(pool)
    .await?;

    let proposals = sqlx::query_as::<_, Proposal>(
        "SELECT id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled
         FROM proposals WHERE incident_id = $1 AND company_id = $2",
    )
    .bind(id)
    .bind(company_id)
    .fetch_all(pool)
    .await?;

    let approval_decisions = sqlx::query_as::<_, ApprovalDecision>(
        "SELECT a.id, a.proposal_id, a.incident_id, a.company_id, a.action, a.reason,
                a.author_id, u.name AS author_name, a.created_at
         FROM approval_decisions a JOIN users u ON u.id = a.author_id
         WHERE a.incident_id = $1 AND a.company_id = $2
         ORDER BY a.created_at",
    )
    .bind(id)
    .bind(company_id)
    .fetch_all(pool)
    .await?;

    let analysis = analyst_summary(id, &evidences, analyst_is_available());
    Ok(Some(IncidentDetail {
        incident,
        evidences,
        reviews,
        decisions,
        proposals,
        approval_decisions,
        analysis,
    }))
}

pub async fn get_analysis(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<crate::models::AnalystSummary>> {
    let belongs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM incidents WHERE id = $1 AND company_id = $2)",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !belongs {
        return Err(AppError::not_found("incidente no encontrado"));
    }
    let evidences = sqlx::query_as::<_, Evidence>(
        "SELECT id, incident_id, kind, description, content, created_at
         FROM evidences WHERE incident_id = $1 ORDER BY created_at",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(analyst_summary(
        &id,
        &evidences,
        analyst_is_available(),
    )))
}
