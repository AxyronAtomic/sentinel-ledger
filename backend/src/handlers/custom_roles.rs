use crate::{
    auth::{TenantContext, ALL_PERMISSIONS},
    error::{AppError, AppResult},
    models::{CreateCustomRole, CustomRole, UpdateCustomRole},
    schemas::postgres::is_valid_role,
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use uuid::Uuid;

fn validate_permissions(permissions: &[String]) -> AppResult<Vec<String>> {
    let mut normalized = Vec::new();
    for permission in permissions {
        let value = permission.trim();
        if !ALL_PERMISSIONS.contains(&value) {
            return Err(AppError::bad_request(format!(
                "permiso inválido: {value}; usa {ALL_PERMISSIONS:?}"
            )));
        }
        if !normalized.iter().any(|existing| existing == value) {
            normalized.push(value.to_string());
        }
    }
    Ok(normalized)
}

fn validate_name(name: &str) -> AppResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 60 {
        return Err(AppError::bad_request(
            "nombre de rol obligatorio (máximo 60 caracteres)",
        ));
    }
    Ok(trimmed.to_string())
}

pub async fn list_custom_roles(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<CustomRole>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let roles = sqlx::query_as::<_, CustomRole>(
        "SELECT id, company_id, name, base_role, permissions, created_at
         FROM custom_roles WHERE company_id = $1 ORDER BY created_at",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(roles))
}

pub async fn create_custom_role(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateCustomRole>,
) -> AppResult<(StatusCode, Json<CustomRole>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let name = validate_name(&payload.name)?;
    let base_role = payload.base_role.trim();
    if !is_valid_role(base_role) {
        return Err(AppError::bad_request(
            "base_role inválido; usa lector, analista, aprobador o administrador",
        ));
    }
    let permissions = validate_permissions(&payload.permissions)?;
    let id = format!("ROLE-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let role = sqlx::query_as::<_, CustomRole>(
        "INSERT INTO custom_roles (id, company_id, name, base_role, permissions)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, company_id, name, base_role, permissions, created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&name)
    .bind(base_role)
    .bind(&permissions)
    .fetch_one(&state.pool)
    .await
    .map_err(|err| {
        if err.to_string().contains("duplicate key") {
            AppError::conflict("ya existe un rol con ese nombre")
        } else {
            err.into()
        }
    })?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "custom_role.created",
        "custom_role",
        &role.id,
        serde_json::json!({"name": role.name, "base_role": role.base_role, "permissions": role.permissions}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(role)))
}

pub async fn update_custom_role(
    Path(role_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<UpdateCustomRole>,
) -> AppResult<Json<CustomRole>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let existing = sqlx::query_as::<_, CustomRole>(
        "SELECT id, company_id, name, base_role, permissions, created_at
         FROM custom_roles WHERE id = $1 AND company_id = $2",
    )
    .bind(&role_id)
    .bind(&tenant.company_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("rol no encontrado"))?;
    let name = match payload.name {
        Some(value) => validate_name(&value)?,
        None => existing.name,
    };
    let base_role = match payload.base_role {
        Some(value) => {
            let value = value.trim().to_string();
            if !is_valid_role(&value) {
                return Err(AppError::bad_request("base_role inválido"));
            }
            value
        }
        None => existing.base_role,
    };
    let permissions = match payload.permissions {
        Some(values) => validate_permissions(&values)?,
        None => existing.permissions,
    };
    let role = sqlx::query_as::<_, CustomRole>(
        "UPDATE custom_roles SET name = $1, base_role = $2, permissions = $3
         WHERE id = $4 AND company_id = $5
         RETURNING id, company_id, name, base_role, permissions, created_at",
    )
    .bind(&name)
    .bind(&base_role)
    .bind(&permissions)
    .bind(&role_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "custom_role.updated",
        "custom_role",
        &role.id,
        serde_json::json!({"name": role.name, "base_role": role.base_role, "permissions": role.permissions}),
    )
    .await;
    Ok(Json(role))
}

pub async fn delete_custom_role(
    Path(role_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let in_use: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE custom_role_id = $1")
        .bind(&role_id)
        .fetch_one(&state.pool)
        .await?;
    if in_use > 0 {
        return Err(AppError::conflict(
            "el rol personalizado está asignado a usuarios",
        ));
    }
    let affected = sqlx::query("DELETE FROM custom_roles WHERE id = $1 AND company_id = $2")
        .bind(&role_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("rol no encontrado"));
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "custom_role.deleted",
        "custom_role",
        &role_id,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(serde_json::json!({ "ok": true })))
}
