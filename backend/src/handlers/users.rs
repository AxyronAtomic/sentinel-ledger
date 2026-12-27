use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{UpdateUserRole, User},
    schemas::postgres::is_valid_role,
    AppState,
};
use axum::{
    extract::{Path, State},
    Extension, Json,
};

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
