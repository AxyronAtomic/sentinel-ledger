use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{CreatedInvitation, Invitation, InviteUserRequest, UpdateUserRole, User},
    schemas::postgres::is_valid_role,
    security::{api_key::hash_secret, password::validate_email},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{Duration, Utc};
use uuid::Uuid;

pub async fn list_users(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<User>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let users = sqlx::query_as::<_, User>(
        "SELECT id, company_id, name, role, email, created_at
         FROM users WHERE company_id = $1 ORDER BY created_at, email",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(users))
}

pub async fn update_user_role(
    Path(user_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UpdateUserRole>,
) -> AppResult<Json<User>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let role = payload.role.trim();
    if !is_valid_role(role) {
        return Err(AppError::bad_request(
            "rol inválido; usa lector, analista, aprobador o administrador",
        ));
    }
    let mut tx = state.pool.begin().await?;
    let target = sqlx::query_as::<_, User>(
        "SELECT id, company_id, name, role, email, created_at
         FROM users WHERE id = $1 AND company_id = $2 FOR UPDATE",
    )
    .bind(&user_id)
    .bind(&tenant.company_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::not_found("usuario no encontrado"))?;

    if target.role == "administrador" && role != "administrador" {
        let admins: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users WHERE company_id = $1 AND role = 'administrador'",
        )
        .bind(&tenant.company_id)
        .fetch_one(&mut *tx)
        .await?;
        if admins <= 1 {
            return Err(AppError::conflict(
                "la empresa debe conservar al menos un administrador",
            ));
        }
    }

    let updated = sqlx::query_as::<_, User>(
        "UPDATE users SET role = $1 WHERE id = $2 AND company_id = $3
         RETURNING id, company_id, name, role, email, created_at",
    )
    .bind(role)
    .bind(&user_id)
    .bind(&tenant.company_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(updated))
}

pub async fn list_invitations(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Invitation>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let invitations = sqlx::query_as::<_, Invitation>(
        "SELECT id, email, role, expires_at, accepted_at, revoked_at, created_at
         FROM user_invitations WHERE company_id = $1
         ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(invitations))
}

pub async fn create_invitation(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<InviteUserRequest>,
) -> AppResult<(StatusCode, Json<CreatedInvitation>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let email = validate_email(&payload.email)?;
    let role = payload.role.trim();
    if !is_valid_role(role) {
        return Err(AppError::bad_request(
            "rol inválido; usa lector, analista, aprobador o administrador",
        ));
    }
    let user_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
            .bind(&email)
            .fetch_one(&state.pool)
            .await?;
    if user_exists {
        return Err(AppError::conflict("el email ya está registrado"));
    }
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_invitations
            WHERE company_id = $1 AND email = $2
              AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()
        )",
    )
    .bind(&tenant.company_id)
    .bind(&email)
    .fetch_one(&state.pool)
    .await?;
    if pending {
        return Err(AppError::conflict(
            "ya existe una invitación pendiente para ese email",
        ));
    }

    let invitation_id = Uuid::new_v4().to_string();
    let token = format!("inv_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = hash_secret(&token);
    let expires_at = Utc::now() + Duration::days(7);
    sqlx::query(
        "INSERT INTO user_invitations
            (id, company_id, email, role, token_hash, invited_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&invitation_id)
    .bind(&tenant.company_id)
    .bind(&email)
    .bind(role)
    .bind(&token_hash)
    .bind(&tenant.user_id)
    .bind(expires_at)
    .execute(&state.pool)
    .await?;

    let invite_url = format!(
        "{}/login?invite_token={token}",
        state.config.base_url.trim_end_matches('/')
    );
    Ok((
        StatusCode::CREATED,
        Json(CreatedInvitation {
            id: invitation_id,
            email,
            role: role.to_string(),
            expires_at,
            invite_token: token,
            invite_url,
        }),
    ))
}

pub async fn revoke_invitation(
    Path(invitation_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query(
        "UPDATE user_invitations SET revoked_at = NOW()
         WHERE id = $1 AND company_id = $2
           AND accepted_at IS NULL AND revoked_at IS NULL",
    )
    .bind(&invitation_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found(
            "invitación no encontrada o ya utilizada",
        ));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}
