use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{
        ApprovalDecision, Attachment, Comment, CreateComment, Decision, Evidence, Incident,
        IncidentDetail, Proposal, Review, UpdateIncident,
    },
    services::{
        analyst::{analyst_is_available, analyst_summary},
        report::incident_report_pdf,
    },
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const INCIDENT_COLUMNS: &str =
    "id, title, severity, status, summary, company_id, assignee_id, tags, closed_at, sla_due_at, verdict, verdict_confidence, verdict_reason, verdict_decided_by, verdict_at, quarantined, created_at, updated_at";

fn sla_due_for(
    severity: &str,
    from: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    let hours = match severity {
        "alta" => 4,
        "baja" => 72,
        _ => 24,
    };
    from + chrono::Duration::hours(hours)
}

fn validate_tags(tags: &[String]) -> AppResult<Vec<String>> {
    if tags.len() > 10 {
        return Err(AppError::bad_request("máximo 10 etiquetas por incidente"));
    }
    let mut normalized = Vec::new();
    for tag in tags {
        let value = tag.trim().to_lowercase();
        if value.is_empty() || value.chars().count() > 30 {
            return Err(AppError::bad_request(
                "las etiquetas deben tener entre 1 y 30 caracteres",
            ));
        }
        if !normalized.iter().any(|existing| existing == &value) {
            normalized.push(value);
        }
    }
    Ok(normalized)
}

async fn validate_assignee(pool: &PgPool, company_id: &str, assignee_id: &str) -> AppResult<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND company_id = $2 AND is_active = TRUE)",
    )
    .bind(assignee_id)
    .bind(company_id)
    .fetch_one(pool)
    .await?;
    if !exists {
        return Err(AppError::bad_request(
            "el responsable no pertenece a la empresa o está inactivo",
        ));
    }
    Ok(())
}

fn validate_status(status: &str) -> AppResult<()> {
    if matches!(status, "abierto" | "en_revision" | "cerrado") {
        Ok(())
    } else {
        Err(AppError::bad_request(
            "estado inválido; usa abierto, en_revision o cerrado",
        ))
    }
}

pub async fn list_incidents(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Incident>>> {
    let incidents = sqlx::query_as::<_, Incident>(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents WHERE company_id = $1 ORDER BY created_at DESC"
    ))
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(incidents))
}

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
    pub status: Option<String>,
    pub severity: Option<String>,
    pub assignee: Option<String>,
    pub tag: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

pub async fn search_incidents(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(query): Query<SearchQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let q = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(status) = status {
        validate_status(status)?;
    }
    let severity = query
        .severity
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let assignee = query
        .assignee
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let tag = query
        .tag
        .as_deref()
        .map(|value| value.trim().to_lowercase())
        .filter(|value| !value.is_empty());
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * per_page;

    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents
         WHERE company_id = $1
           AND ($2::text IS NULL OR title ILIKE '%' || $2 || '%' OR summary ILIKE '%' || $2 || '%')
           AND ($3::text IS NULL OR status = $3)
           AND ($4::text IS NULL OR severity = $4)
           AND ($5::text IS NULL OR assignee_id = $5)
           AND ($6::text IS NULL OR $6 = ANY(tags))",
    )
    .bind(&tenant.company_id)
    .bind(q)
    .bind(status)
    .bind(severity)
    .bind(assignee)
    .bind(tag.as_deref())
    .fetch_one(&state.pool)
    .await?;
    let items = sqlx::query_as::<_, Incident>(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents
         WHERE company_id = $1
           AND ($2::text IS NULL OR title ILIKE '%' || $2 || '%' OR summary ILIKE '%' || $2 || '%')
           AND ($3::text IS NULL OR status = $3)
           AND ($4::text IS NULL OR severity = $4)
           AND ($5::text IS NULL OR assignee_id = $5)
           AND ($6::text IS NULL OR $6 = ANY(tags))
         ORDER BY created_at DESC LIMIT $7 OFFSET $8"
    ))
    .bind(&tenant.company_id)
    .bind(q)
    .bind(status)
    .bind(severity)
    .bind(assignee)
    .bind(tag.as_deref())
    .bind(per_page)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "items": items,
        "total": total,
        "page": page,
        "per_page": per_page
    })))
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
    let mut title = payload.title.trim().to_string();
    let summary = payload.summary.trim().to_string();
    let mut severity = payload.severity.trim().to_string();
    let mut tags = payload.tags.clone();
    if let Some(template_id) = payload.template_id.as_deref() {
        let template: Option<(String, String, Vec<String>)> = sqlx::query_as(
            "SELECT title_prefix, default_severity, default_tags FROM case_templates
             WHERE id = $1 AND company_id = $2",
        )
        .bind(template_id)
        .bind(&tenant.company_id)
        .fetch_optional(&state.pool)
        .await?;
        let (prefix, default_severity, default_tags) =
            template.ok_or_else(|| AppError::not_found("plantilla no encontrada"))?;
        if !prefix.is_empty() && !title.starts_with(&prefix) {
            title = format!("{prefix}{title}");
        }
        if severity.is_empty() {
            severity = default_severity;
        }
        tags.extend(default_tags);
    }
    if title.is_empty() || summary.is_empty() || severity.is_empty() {
        return Err(AppError::bad_request(
            "título, severidad y resumen son obligatorios",
        ));
    }
    validate_status(payload.status.trim())?;
    let tags = validate_tags(&tags)?;
    if title.chars().count() > 200 || summary.chars().count() > 4000 {
        return Err(AppError::bad_request(
            "título (máx. 200) o resumen (máx. 4000) demasiado largos",
        ));
    }
    if let Some(assignee_id) = payload.assignee_id.as_deref() {
        validate_assignee(&state.pool, &tenant.company_id, assignee_id).await?;
    }
    let id = format!("INC-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let sla_due_at = sla_due_for(&severity, chrono::Utc::now());
    let incident = sqlx::query_as::<_, Incident>(&format!(
        "INSERT INTO incidents (id, company_id, title, severity, status, summary, assignee_id, tags, closed_at, sla_due_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                 CASE WHEN $5 = 'cerrado' THEN NOW() ELSE NULL END, $9)
         RETURNING {INCIDENT_COLUMNS}"
    ))
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&title)
    .bind(&severity)
    .bind(payload.status.trim())
    .bind(&summary)
    .bind(&payload.assignee_id)
    .bind(&tags)
    .bind(sla_due_at)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "incident.created",
        "incident",
        &incident.id,
        json!({"title": incident.title, "severity": incident.severity}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        &state,
        &tenant.company_id,
        "incident.created",
        serde_json::to_value(&incident).unwrap_or_default(),
    )
    .await;
    if let Err(err) =
        crate::security::detection::classify_incident(&state, &tenant.company_id, &incident.id)
            .await
    {
        tracing::error!(error = %err.message, company_id = %tenant.company_id, incident_id = %incident.id, "no se pudo clasificar incidente");
    }
    let incident = sqlx::query_as::<_, Incident>(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents WHERE id = $1 AND company_id = $2"
    ))
    .bind(&incident.id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    Ok((StatusCode::CREATED, Json(incident)))
}

pub async fn update_incident(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UpdateIncident>,
) -> AppResult<Json<Incident>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let current = sqlx::query_as::<_, Incident>(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents WHERE id = $1 AND company_id = $2"
    ))
    .bind(&id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("incidente no encontrado"))?;

    let title = payload
        .title
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or(current.title);
    let summary = payload
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or(current.summary);
    let previous_severity = current.severity.clone();
    let severity = payload
        .severity
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or(previous_severity.clone());
    let status = payload
        .status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or(current.status.clone());
    validate_status(&status)?;
    if title.chars().count() > 200 || summary.chars().count() > 4000 {
        return Err(AppError::bad_request(
            "título (máx. 200) o resumen (máx. 4000) demasiado largos",
        ));
    }
    let tags = match payload.tags {
        Some(tags) => validate_tags(&tags)?,
        None => current.tags.clone(),
    };
    let assignee_id = match payload.assignee_id {
        Some(Some(value)) if !value.trim().is_empty() => {
            validate_assignee(&state.pool, &tenant.company_id, value.trim()).await?;
            Some(value.trim().to_string())
        }
        Some(_) => None,
        None => current.assignee_id.clone(),
    };
    let closed_at = if status == "cerrado" {
        current.closed_at.or(Some(chrono::Utc::now()))
    } else {
        None
    };

    let sla_due_at = if severity != previous_severity && status != "cerrado" {
        Some(sla_due_for(&severity, chrono::Utc::now()))
    } else {
        current.sla_due_at
    };
    let updated = sqlx::query_as::<_, Incident>(&format!(
        "UPDATE incidents
         SET title = $1, summary = $2, severity = $3, status = $4,
             assignee_id = $5, tags = $6, closed_at = $7, sla_due_at = $8, updated_at = NOW()
         WHERE id = $9 AND company_id = $10
         RETURNING {INCIDENT_COLUMNS}"
    ))
    .bind(&title)
    .bind(&summary)
    .bind(&severity)
    .bind(&status)
    .bind(&assignee_id)
    .bind(&tags)
    .bind(closed_at)
    .bind(sla_due_at)
    .bind(&id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "incident.updated",
        "incident",
        &updated.id,
        json!({"status": updated.status, "assignee_id": updated.assignee_id, "tags": updated.tags}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        &state,
        &tenant.company_id,
        "incident.updated",
        serde_json::to_value(&updated).unwrap_or_default(),
    )
    .await;
    Ok(Json(updated))
}

pub async fn add_comment(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateComment>,
) -> AppResult<(StatusCode, Json<Comment>)> {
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
    let body = payload.body.trim();
    if body.is_empty() || body.chars().count() > 4000 {
        return Err(AppError::bad_request(
            "el comentario es obligatorio (máximo 4000 caracteres)",
        ));
    }
    let id = format!("CMT-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let comment = sqlx::query_as::<_, Comment>(
        "INSERT INTO incident_comments (id, incident_id, company_id, author_id, body)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, incident_id, author_id,
                   (SELECT name FROM users WHERE id = $4) AS author_name,
                   body, created_at",
    )
    .bind(&id)
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .bind(&tenant.user_id)
    .bind(body)
    .fetch_one(&state.pool)
    .await?;
    sqlx::query("UPDATE incidents SET updated_at = NOW() WHERE id = $1")
        .bind(&incident_id)
        .execute(&state.pool)
        .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "incident.comment_created",
        "incident",
        &incident_id,
        json!({"comment_id": comment.id}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        &state,
        &tenant.company_id,
        "incident.comment.created",
        serde_json::to_value(&comment).unwrap_or_default(),
    )
    .await;
    Ok((StatusCode::CREATED, Json(comment)))
}

pub async fn list_comments(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Comment>>> {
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
    let comments = sqlx::query_as::<_, Comment>(
        "SELECT c.id, c.incident_id, c.author_id, u.name AS author_name, c.body, c.created_at
         FROM incident_comments c JOIN users u ON u.id = c.author_id
         WHERE c.incident_id = $1 ORDER BY c.created_at",
    )
    .bind(&incident_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(comments))
}

pub async fn get_timeline(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<serde_json::Value>>> {
    let detail = load_incident_detail(&state.pool, &id, &tenant.company_id)
        .await?
        .ok_or_else(|| AppError::not_found("incidente no encontrado"))?;
    let mut events: Vec<(chrono::DateTime<chrono::Utc>, serde_json::Value)> = Vec::new();
    events.push((
        detail.incident.created_at,
        json!({"kind": "incident.created", "title": detail.incident.title, "actor": null}),
    ));
    for evidence in &detail.evidences {
        events.push((
            evidence.created_at,
            json!({"kind": "evidence.created", "id": evidence.id, "title": evidence.description}),
        ));
    }
    for review in &detail.reviews {
        events.push((
            review.created_at,
            json!({"kind": "review.created", "id": review.id, "title": format!("{} — {}", review.status, review.reviewer)}),
        ));
    }
    for decision in &detail.decisions {
        events.push((
            decision.created_at,
            json!({"kind": "decision.created", "id": decision.id, "title": format!("{}: {}", decision.action, decision.reason), "actor": decision.author_name}),
        ));
    }
    for proposal in &detail.proposals {
        events.push((
            detail.incident.created_at,
            json!({"kind": "proposal.created", "id": proposal.id, "title": proposal.title, "status": proposal.status}),
        ));
    }
    for approval in &detail.approval_decisions {
        events.push((
            approval.created_at,
            json!({"kind": "approval.decided", "id": approval.id, "title": format!("{}: {}", approval.action, approval.reason), "actor": approval.author_name}),
        ));
    }
    for comment in &detail.comments {
        events.push((
            comment.created_at,
            json!({"kind": "comment.created", "id": comment.id, "title": comment.body, "actor": comment.author_name}),
        ));
    }
    for attachment in &detail.attachments {
        events.push((
            attachment.created_at,
            json!({"kind": "attachment.uploaded", "id": attachment.id, "title": attachment.filename}),
        ));
    }
    events.sort_by_key(|(at, _)| *at);
    Ok(Json(
        events
            .into_iter()
            .map(|(at, mut value)| {
                value["at"] = json!(at);
                value
            })
            .collect(),
    ))
}

pub async fn get_report_pdf(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<impl IntoResponse> {
    let detail = load_incident_detail(&state.pool, &id, &tenant.company_id)
        .await?
        .ok_or_else(|| AppError::not_found("incidente no encontrado"))?;
    let pdf = incident_report_pdf(&detail);
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"sentinel-ledger-{id}.pdf\""
    )) {
        response_headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok((StatusCode::OK, response_headers, pdf))
}

pub async fn load_incident_detail(
    pool: &PgPool,
    id: &str,
    company_id: &str,
) -> AppResult<Option<IncidentDetail>> {
    let incident = sqlx::query_as::<_, Incident>(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents WHERE id = $1 AND company_id = $2"
    ))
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
        "SELECT id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled, required_approvals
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

    let comments = sqlx::query_as::<_, Comment>(
        "SELECT c.id, c.incident_id, c.author_id, u.name AS author_name, c.body, c.created_at
         FROM incident_comments c JOIN users u ON u.id = c.author_id
         WHERE c.incident_id = $1 ORDER BY c.created_at",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;

    let attachments = sqlx::query_as::<_, Attachment>(
        "SELECT id, incident_id, filename, content_type, size_bytes, uploaded_by, created_at
         FROM attachments WHERE incident_id = $1 ORDER BY created_at",
    )
    .bind(id)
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
        comments,
        attachments,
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
    Ok(Json(
        crate::services::llm::analyze_incident(&state, &tenant.company_id, &id, &evidences).await,
    ))
}

pub async fn get_related(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    let incident: Option<(String, String, String)> = sqlx::query_as(
        "SELECT title, summary, status FROM incidents WHERE id = $1 AND company_id = $2",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let (title, summary, _) =
        incident.ok_or_else(|| AppError::not_found("incidente no encontrado"))?;
    let text = format!("{title} {summary}");
    let related_incidents: Vec<serde_json::Value> =
        if crate::services::embeddings::embeddings_configured(&state, &tenant.company_id).await {
            crate::services::embeddings::semantic_search(
            &state,
            &tenant.company_id,
            &text,
            Some("incident"),
        )
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, _, incident_id, _, _, _)| incident_id != &id)
        .take(5)
        .map(|(kind, id, incident_id, title, snippet, rank)| {
            json!({"kind": kind, "id": id, "incident_id": incident_id, "title": title, "snippet": snippet, "rank": rank})
        })
        .collect()
        } else {
            let rows: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT id, title, summary FROM incidents
             WHERE company_id = $1 AND id <> $2
             ORDER BY created_at DESC LIMIT 5",
            )
            .bind(&tenant.company_id)
            .bind(&id)
            .fetch_all(&state.pool)
            .await?;
            rows.into_iter()
            .map(|(incident_id, title, snippet)| {
                json!({"kind": "incident", "id": incident_id, "incident_id": incident_id, "title": title, "snippet": snippet})
            })
            .collect()
        };
    let related_decisions: Vec<(
        String,
        String,
        String,
        String,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT d.id, d.incident_id, d.action, d.reason, d.created_at
             FROM decisions d
             WHERE d.company_id = $1 AND d.incident_id <> $2
             ORDER BY d.created_at DESC LIMIT 5",
    )
    .bind(&tenant.company_id)
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    let related_decisions: Vec<serde_json::Value> = related_decisions
        .into_iter()
        .map(|(decision_id, incident_id, action, reason, created_at)| {
            json!({"id": decision_id, "incident_id": incident_id, "action": action, "reason": reason, "created_at": created_at})
        })
        .collect();
    Ok(Json(json!({
        "incident_id": id,
        "related_incidents": related_incidents,
        "related_decisions": related_decisions
    })))
}

pub async fn rag_analysis(
    Path(id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let detail = load_incident_detail(&state.pool, &id, &tenant.company_id)
        .await?
        .ok_or_else(|| AppError::not_found("incidente no encontrado"))?;
    let related: Vec<(String, String, String, Vec<String>)> = sqlx::query_as(
        "SELECT d.id, d.incident_id, d.action || ': ' || d.reason, d.evidence_ids
         FROM decisions d
         WHERE d.company_id = $1 AND d.incident_id <> $2
         ORDER BY d.created_at DESC LIMIT 5",
    )
    .bind(&tenant.company_id)
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    let mut evidences = detail.evidences.clone();
    for (decision_id, incident_id, content, cited) in &related {
        evidences.push(Evidence {
            id: decision_id.clone(),
            incident_id: detail.incident.id.clone(),
            kind: "historico".to_string(),
            description: format!("Decisión histórica del incidente {incident_id}"),
            content: format!(
                "{content} (evidencias citadas: {})",
                if cited.is_empty() {
                    "ninguna".to_string()
                } else {
                    cited.join(", ")
                }
            ),
            created_at: detail.incident.created_at,
        });
    }
    let analysis =
        crate::services::llm::analyze_incident(&state, &tenant.company_id, &id, &evidences).await;
    Ok(Json(json!({
        "analysis": analysis,
        "related_decisions": related.len(),
        "context_documents": evidences.len()
    })))
}

pub async fn sla_overdue(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Incident>>> {
    let incidents = sqlx::query_as::<_, Incident>(&format!(
        "SELECT {INCIDENT_COLUMNS} FROM incidents
         WHERE company_id = $1 AND status <> 'cerrado'
           AND sla_due_at IS NOT NULL AND sla_due_at < NOW()
         ORDER BY sla_due_at"
    ))
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(incidents))
}
