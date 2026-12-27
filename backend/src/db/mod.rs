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
    let user: Option<(String, String, String)> =
        sqlx::query_as("SELECT id, email, role FROM users WHERE id = $1 AND company_id = $2")
            .bind(user_id)
            .bind(company_id)
            .fetch_optional(pool)
            .await?;
    let (id, email, role) =
        user.ok_or_else(|| AppError::forbidden("identidad no válida para la empresa"))?;
    if !crate::schemas::postgres::is_valid_role(&role) {
        return Err(AppError::forbidden("rol no válido"));
    }
    Ok(TenantContext {
        company_id: company_id.to_string(),
        user_id: id,
        role,
        email,
    })
}
