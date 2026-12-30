use crate::error::{AppError, AppResult};
use sqlx::{Postgres, Transaction};

pub async fn ensure_admin_remains(
    tx: &mut Transaction<'_, Postgres>,
    company_id: &str,
    user_id: &str,
) -> AppResult<()> {
    sqlx::query("SELECT id FROM companies WHERE id = $1 FOR UPDATE")
        .bind(company_id)
        .execute(&mut **tx)
        .await?;
    let removes_last: bool = sqlx::query_scalar(
        "SELECT EXISTS(
             SELECT 1 FROM users
             WHERE id = $2 AND company_id = $1 AND role = 'administrador' AND is_active)
         AND NOT EXISTS(
             SELECT 1 FROM users
             WHERE id <> $2 AND company_id = $1 AND role = 'administrador' AND is_active)",
    )
    .bind(company_id)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    if removes_last {
        return Err(AppError::conflict(
            "la empresa debe conservar al menos un administrador",
        ));
    }
    Ok(())
}
