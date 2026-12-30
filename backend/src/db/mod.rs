pub mod admins;
pub mod pools;
pub mod seed;

use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
};
use sqlx::PgPool;

pub async fn resolve_legacy_tenant(
    pool: &PgPool,
    company_id: &str,
    user_id: &str,
) -> AppResult<TenantContext> {
    let company_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
            .bind(company_id)
            .fetch_one(pool)
            .await?;
    if !company_exists {
        return Err(AppError::forbidden("empresa no válida"));
    }
    let user: Option<(String, String, String, bool, Vec<String>)> = sqlx::query_as(
        "SELECT u.id, u.email, u.role, u.is_active,
                COALESCE(c.permissions, ARRAY[]::TEXT[])
         FROM users u LEFT JOIN custom_roles c ON c.id = u.custom_role_id
         WHERE u.id = $1 AND u.company_id = $2",
    )
    .bind(user_id)
    .bind(company_id)
    .fetch_optional(pool)
    .await?;
    let (id, email, role, active, custom_permissions) =
        user.ok_or_else(|| AppError::forbidden("identidad no válida para la empresa"))?;
    if !active {
        return Err(AppError::unauthorized("usuario desactivado"));
    }
    if !crate::schemas::postgres::is_valid_role(&role) {
        return Err(AppError::forbidden("rol no válido"));
    }
    let permissions = if custom_permissions.is_empty() {
        None
    } else {
        Some(custom_permissions)
    };
    Ok(TenantContext::with_permissions(
        company_id.to_string(),
        id,
        role,
        email,
        permissions,
    ))
}

pub async fn load_tenant_by_user(pool: &PgPool, user_id: &str) -> AppResult<TenantContext> {
    let row: Option<(String, String, String, String, bool, Vec<String>)> = sqlx::query_as(
        "SELECT u.company_id, u.id, u.role, u.email, u.is_active,
                COALESCE(c.permissions, ARRAY[]::TEXT[])
         FROM users u LEFT JOIN custom_roles c ON c.id = u.custom_role_id
         WHERE u.id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    let (company_id, id, role, email, active, custom_permissions) =
        row.ok_or_else(|| AppError::unauthorized("usuario no válido"))?;
    if !active {
        return Err(AppError::unauthorized("usuario desactivado"));
    }
    let permissions = if custom_permissions.is_empty() {
        None
    } else {
        Some(custom_permissions)
    };
    Ok(TenantContext::with_permissions(
        company_id,
        id,
        role,
        email,
        permissions,
    ))
}
