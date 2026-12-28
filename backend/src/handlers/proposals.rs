use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{ApprovalDecision, CreateApprovalDecision, CreateProposal, Proposal},
    AppState,
};
use axum::{
    extract::{Path, State},
    Extension, Json,
};
use uuid::Uuid;

pub async fn list_proposals(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Proposal>>> {
    let proposals = sqlx::query_as::<_, Proposal>(
        "SELECT id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled, required_approvals
         FROM proposals WHERE company_id = $1",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(proposals))
}

pub async fn decide_proposal(
    Path(proposal_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateApprovalDecision>,
) -> AppResult<Json<ApprovalDecision>> {
    if !tenant.can_approve_proposals() {
        return Err(AppError::forbidden(
            "se requiere rol aprobador o administrador",
        ));
    }
    if !matches!(payload.action.as_str(), "aprobar" | "rechazar") {
        return Err(AppError::bad_request("acción inválida"));
    }
    let reason = payload.reason.trim();
    if reason.is_empty() {
        return Err(AppError::bad_request("la razón es obligatoria"));
    }

    let mut tx = state.pool.begin().await?;
    let proposal = sqlx::query_as::<_, Proposal>(
        "SELECT id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled, required_approvals
         FROM proposals WHERE id = $1 FOR UPDATE",
    )
    .bind(&proposal_id)
    .fetch_optional(&mut *tx)
    .await?;
    let proposal = match proposal {
        Some(proposal) if proposal.company_id == tenant.company_id => proposal,
        _ => return Err(AppError::not_found("propuesta no encontrada")),
    };
    if proposal.status != "pendiente" {
        return Err(AppError::conflict("la propuesta ya fue decidida"));
    }
    let already_decided: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM approval_decisions WHERE proposal_id = $1 AND author_id = $2)",
    )
    .bind(&proposal_id)
    .bind(&tenant.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if already_decided {
        return Err(AppError::conflict(
            "ya registraste una decisión para esta propuesta",
        ));
    }
    let author: Option<(String, String)> =
        sqlx::query_as("SELECT id, name FROM users WHERE id = $1")
            .bind(&tenant.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (author_id, author_name) =
        author.ok_or_else(|| AppError::forbidden("usuario no válido"))?;
    let approvals: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM approval_decisions WHERE proposal_id = $1 AND action = 'aprobar'",
    )
    .bind(&proposal_id)
    .fetch_one(&mut *tx)
    .await?;
    let new_status = if payload.action == "aprobar" {
        if approvals + 1 >= proposal.required_approvals as i64 {
            "aprobada"
        } else {
            "pendiente"
        }
    } else {
        "rechazada"
    };
    sqlx::query("UPDATE proposals SET status = $1 WHERE id = $2")
        .bind(new_status)
        .bind(&proposal_id)
        .execute(&mut *tx)
        .await?;
    let id = format!("APR-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let decision = sqlx::query_as::<_, ApprovalDecision>(
        "INSERT INTO approval_decisions
            (id, proposal_id, incident_id, company_id, action, reason, author_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, proposal_id, incident_id, company_id, action, reason,
                   author_id, $8::text AS author_name, created_at",
    )
    .bind(&id)
    .bind(&proposal.id)
    .bind(&proposal.incident_id)
    .bind(&proposal.company_id)
    .bind(&payload.action)
    .bind(reason)
    .bind(&author_id)
    .bind(&author_name)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "proposal.decided",
        "proposal",
        &proposal.id,
        serde_json::json!({"action": decision.action}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        &state,
        &tenant.company_id,
        "approval.decided",
        serde_json::to_value(&decision).unwrap_or_default(),
    )
    .await;
    Ok(Json(decision))
}

pub async fn list_approval_decisions(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<ApprovalDecision>>> {
    let decisions = sqlx::query_as::<_, ApprovalDecision>(
        "SELECT a.id, a.proposal_id, a.incident_id, a.company_id, a.action, a.reason,
                a.author_id, u.name AS author_name, a.created_at
         FROM approval_decisions a JOIN users u ON u.id = a.author_id
         WHERE a.company_id = $1 ORDER BY a.created_at",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(decisions))
}

pub async fn create_proposal(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateProposal>,
) -> AppResult<(axum::http::StatusCode, Json<Proposal>)> {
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
    let title = payload.title.trim();
    let scope = payload.scope.trim();
    let impact = payload.expected_impact.trim();
    if title.is_empty() || scope.is_empty() || impact.is_empty() {
        return Err(AppError::bad_request(
            "título, alcance e impacto esperado son obligatorios",
        ));
    }
    let required = payload.required_approvals.unwrap_or(1);
    if !(1..=5).contains(&required) {
        return Err(AppError::bad_request(
            "required_approvals debe estar entre 1 y 5",
        ));
    }
    let id = format!("PROP-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let proposal = sqlx::query_as::<_, Proposal>(
        "INSERT INTO proposals
            (id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled, required_approvals)
         VALUES ($1, $2, $3, $4, $5, $6, 'pendiente', TRUE, $7)
         RETURNING id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled, required_approvals",
    )
    .bind(&id)
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .bind(title)
    .bind(scope)
    .bind(impact)
    .bind(required)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "proposal.created",
        "proposal",
        &proposal.id,
        serde_json::json!({"incident_id": incident_id, "required_approvals": required}),
    )
    .await;
    Ok((axum::http::StatusCode::CREATED, Json(proposal)))
}
