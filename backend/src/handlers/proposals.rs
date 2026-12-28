use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{ApprovalDecision, CreateApprovalDecision, Proposal},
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
        "SELECT id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled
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
        "SELECT id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled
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
    let author: Option<(String, String)> =
        sqlx::query_as("SELECT id, name FROM users WHERE id = $1")
            .bind(&tenant.user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (author_id, author_name) =
        author.ok_or_else(|| AppError::forbidden("usuario no válido"))?;
    let new_status = if payload.action == "aprobar" {
        "aprobada"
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
