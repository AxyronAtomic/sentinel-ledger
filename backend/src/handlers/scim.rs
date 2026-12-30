use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    schemas::postgres::is_valid_role,
    security::{
        api_key::hash_secret,
        password::{hash_password, validate_email},
    },
    AppState,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

pub const SCIM_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

struct ScimAuth {
    company_id: String,
    actor_id: Option<String>,
}

async fn authenticate_scim(state: &AppState, headers: &HeaderMap) -> AppResult<ScimAuth> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::unauthorized("token SCIM requerido"))?;
    let hash = hash_secret(token);
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT company_id, created_by FROM scim_tokens
         WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?;
    let (company_id, actor_id) =
        row.ok_or_else(|| AppError::unauthorized("token SCIM inválido"))?;
    let ip = crate::security::client_ip::client_ip(headers);
    crate::security::firewall::ensure_ip_allowed(state, Some(&company_id), &ip).await?;
    Ok(ScimAuth {
        company_id,
        actor_id,
    })
}

fn scim_user(
    id: &str,
    email: &str,
    name: &str,
    role: &str,
    active: bool,
    created_at: chrono::DateTime<chrono::Utc>,
) -> Value {
    let mut parts = name.splitn(2, ' ');
    let given = parts.next().unwrap_or(name);
    let family = parts.next().unwrap_or("");
    json!({
        "schemas": [SCIM_USER_SCHEMA],
        "id": id,
        "userName": email,
        "displayName": name,
        "name": {
            "formatted": name,
            "givenName": given,
            "familyName": family
        },
        "emails": [{"value": email, "primary": true}],
        "active": active,
        "roles": [{"value": role, "primary": true}],
        "meta": {
            "resourceType": "User",
            "created": created_at.to_rfc3339(),
            "lastModified": created_at.to_rfc3339()
        }
    })
}

async fn fetch_scim_user(state: &AppState, company_id: &str, user_id: &str) -> AppResult<Value> {
    let row: Option<(
        String,
        String,
        String,
        String,
        bool,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, email, name, role, is_active, created_at
             FROM users WHERE id = $1 AND company_id = $2",
    )
    .bind(user_id)
    .bind(company_id)
    .fetch_optional(&state.pool)
    .await?;
    let (id, email, name, role, active, created_at) =
        row.ok_or_else(|| AppError::not_found("usuario SCIM no encontrado"))?;
    Ok(scim_user(&id, &email, &name, &role, active, created_at))
}

pub async fn service_provider_config() -> Json<Value> {
    Json(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": true},
        "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": false, "maxResults": 100},
        "changePassword": {"supported": false},
        "sort": {"supported": false},
        "etag": {"supported": false},
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "Token SCIM de empresa"
        }]
    }))
}

pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let auth = authenticate_scim(&state, &headers).await?;
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        String,
        bool,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, email, name, role, is_active, created_at
             FROM users WHERE company_id = $1 ORDER BY created_at, email",
    )
    .bind(&auth.company_id)
    .fetch_all(&state.pool)
    .await?;
    let total = rows.len();
    let resources: Vec<Value> = rows
        .into_iter()
        .map(|(id, email, name, role, active, created_at)| {
            scim_user(&id, &email, &name, &role, active, created_at)
        })
        .collect();
    Ok(Json(json!({
        "schemas": [SCIM_LIST_SCHEMA],
        "totalResults": total,
        "startIndex": 1,
        "itemsPerPage": total,
        "Resources": resources
    })))
}

pub async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> AppResult<impl IntoResponse> {
    let auth = authenticate_scim(&state, &headers).await?;
    let raw_email = payload
        .get("userName")
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("emails")
                .and_then(Value::as_array)
                .and_then(|emails| emails.first())
                .and_then(|email| email.get("value"))
                .and_then(Value::as_str)
        })
        .ok_or_else(|| AppError::bad_request("userName o emails requerido"))?;
    let email = validate_email(raw_email)?;
    let role = payload
        .get("roles")
        .and_then(Value::as_array)
        .and_then(|roles| roles.first())
        .and_then(|role| role.get("value"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("lector");
    if !is_valid_role(role) {
        return Err(AppError::bad_request(
            "rol SCIM inválido; usa lector, analista, aprobador o administrador",
        ));
    }
    let display_name = payload
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            payload
                .get("name")
                .and_then(|name| name.get("formatted"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| email.split('@').next().unwrap_or("usuario").to_string());
    let seat_row: Option<(i32, i32)> = sqlx::query_as(
        "SELECT s.seats, (SELECT COUNT(*)::int FROM users u WHERE u.company_id = $1 AND u.is_active = TRUE)
         FROM subscriptions s
         WHERE s.company_id = $1 AND s.status = 'activa' AND s.period_end > NOW()
         ORDER BY s.created_at DESC LIMIT 1",
    )
    .bind(&auth.company_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((seats, used)) = seat_row else {
        return Err(AppError::new(
            StatusCode::PAYMENT_REQUIRED,
            "suscripción inactiva o vencida",
        ));
    };
    if used >= seats {
        return Err(AppError::conflict(
            "la empresa alcanzó el límite de plazas de su plan",
        ));
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
        .bind(&email)
        .fetch_one(&state.pool)
        .await?;
    if exists {
        return Err(AppError::conflict("el email ya está registrado"));
    }
    let password_hash = hash_password(format!("Scim-{}!", Uuid::new_v4().simple())).await?;
    let user_id = Uuid::new_v4().to_string();
    let active = payload
        .get("active")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO users (id, email, password_hash, role, company_id, name, is_active)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING created_at",
    )
    .bind(&user_id)
    .bind(&email)
    .bind(&password_hash)
    .bind(role)
    .bind(&auth.company_id)
    .bind(&display_name)
    .bind(active)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &auth.company_id,
        auth.actor_id.as_deref(),
        "scim.user_created",
        "user",
        &user_id,
        json!({"email": email, "role": role}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(scim_user(
            &user_id,
            &email,
            &display_name,
            role,
            active,
            created_at,
        )),
    ))
}

pub async fn get_user(
    Path(user_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let auth = authenticate_scim(&state, &headers).await?;
    Ok(Json(
        fetch_scim_user(&state, &auth.company_id, &user_id).await?,
    ))
}

pub async fn patch_user(
    Path(user_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> AppResult<Json<Value>> {
    let auth = authenticate_scim(&state, &headers).await?;
    let existing: Option<(String, String, String)> =
        sqlx::query_as("SELECT email, name, role FROM users WHERE id = $1 AND company_id = $2")
            .bind(&user_id)
            .bind(&auth.company_id)
            .fetch_optional(&state.pool)
            .await?;
    let (email, mut name, mut role) =
        existing.ok_or_else(|| AppError::not_found("usuario SCIM no encontrado"))?;
    let mut active_update: Option<bool> = None;
    if let Some(operations) = payload.get("Operations").and_then(Value::as_array) {
        for operation in operations {
            let path = operation
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let value = operation.get("value");
            if path == "active" || path.is_empty() && value.and_then(Value::as_bool).is_some() {
                if let Some(active) = value.and_then(Value::as_bool) {
                    active_update = Some(active);
                } else if let Some(value) =
                    value.and_then(|v| v.get("active")).and_then(Value::as_bool)
                {
                    active_update = Some(value);
                }
            } else if path == "roles" || path.starts_with("roles") {
                let new_role = value
                    .and_then(|v| v.as_array())
                    .and_then(|roles| roles.first())
                    .and_then(|role| role.get("value"))
                    .and_then(Value::as_str)
                    .or_else(|| value.and_then(Value::as_str));
                if let Some(new_role) = new_role {
                    if !is_valid_role(new_role) {
                        return Err(AppError::bad_request("rol SCIM inválido"));
                    }
                    role = new_role.to_string();
                }
            } else if path == "displayName" || path == "name.formatted" {
                if let Some(new_name) = value.and_then(Value::as_str) {
                    name = new_name.trim().chars().take(120).collect();
                }
            }
        }
    }
    let mut tx = state.pool.begin().await?;
    if active_update == Some(false) || role != "administrador" {
        crate::db::admins::ensure_admin_remains(&mut tx, &auth.company_id, &user_id).await?;
    }
    if let Some(active) = active_update {
        sqlx::query("UPDATE users SET is_active = $1 WHERE id = $2 AND company_id = $3")
            .bind(active)
            .bind(&user_id)
            .bind(&auth.company_id)
            .execute(&mut *tx)
            .await?;
        if !active {
            sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = NOW()
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(&user_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    sqlx::query("UPDATE users SET name = $1, role = $2 WHERE id = $3 AND company_id = $4")
        .bind(&name)
        .bind(&role)
        .bind(&user_id)
        .bind(&auth.company_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &auth.company_id,
        auth.actor_id.as_deref(),
        "scim.user_updated",
        "user",
        &user_id,
        json!({"role": role, "active": active_update}),
    )
    .await;
    let _ = email;
    Ok(Json(
        fetch_scim_user(&state, &auth.company_id, &user_id).await?,
    ))
}

pub async fn delete_user(
    Path(user_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<StatusCode> {
    let auth = authenticate_scim(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    crate::db::admins::ensure_admin_remains(&mut tx, &auth.company_id, &user_id).await?;
    let affected =
        sqlx::query("UPDATE users SET is_active = FALSE WHERE id = $1 AND company_id = $2")
            .bind(&user_id)
            .bind(&auth.company_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("usuario SCIM no encontrado"));
    }
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW()
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(&user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &auth.company_id,
        auth.actor_id.as_deref(),
        "scim.user_deleted",
        "user",
        &user_id,
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
pub struct CreateScimToken {
    pub name: String,
}

pub async fn create_token(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateScimToken>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let name = payload.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("el nombre es obligatorio"));
    }
    let raw = format!(
        "scim_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let hash = hash_secret(&raw);
    let id = Uuid::new_v4().to_string();
    let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO scim_tokens (id, company_id, name, token_hash, created_by)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(name)
    .bind(&hash)
    .bind(&tenant.user_id)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "scim.token_created",
        "scim_token",
        &id,
        json!({"name": name}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "name": name,
            "token": raw,
            "created_at": created_at
        })),
    ))
}

pub async fn list_tokens(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Value>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    )> = sqlx::query_as(
        "SELECT id, name, created_at, revoked_at FROM scim_tokens
             WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, created_at, revoked_at)| {
                json!({"id": id, "name": name, "created_at": created_at, "revoked_at": revoked_at})
            })
            .collect(),
    ))
}

pub async fn revoke_token(
    Path(token_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query(
        "UPDATE scim_tokens SET revoked_at = NOW()
         WHERE id = $1 AND company_id = $2 AND revoked_at IS NULL",
    )
    .bind(&token_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("token SCIM no encontrado"));
    }
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "scim.token_revoked",
        "scim_token",
        &token_id,
        json!({}),
    )
    .await;
    Ok(Json(json!({"ok": true})))
}

const SCIM_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";

async fn fetch_scim_group(state: &AppState, company_id: &str, group_id: &str) -> AppResult<Value> {
    let row: Option<(String, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT id, display_name, created_at FROM scim_groups
         WHERE id = $1 AND company_id = $2",
    )
    .bind(group_id)
    .bind(company_id)
    .fetch_optional(&state.pool)
    .await?;
    let (id, display_name, created_at) =
        row.ok_or_else(|| AppError::not_found("grupo SCIM no encontrado"))?;
    let members: Vec<(String, String)> = sqlx::query_as(
        "SELECT u.id, u.email FROM scim_group_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.group_id = $1 ORDER BY u.email",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;
    let members: Vec<Value> = members
        .into_iter()
        .map(|(user_id, email)| json!({"value": user_id, "display": email}))
        .collect();
    Ok(json!({
        "schemas": [SCIM_GROUP_SCHEMA],
        "id": id,
        "displayName": display_name,
        "members": members,
        "meta": {"resourceType": "Group", "created": created_at.to_rfc3339(), "lastModified": created_at.to_rfc3339()}
    }))
}

fn member_values(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("value")
                        .and_then(Value::as_str)
                        .or_else(|| item.as_str())
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn add_group_members(
    state: &AppState,
    company_id: &str,
    group_id: &str,
    members: &[String],
) -> AppResult<()> {
    for user_id in members {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND company_id = $2)",
        )
        .bind(user_id)
        .bind(company_id)
        .fetch_one(&state.pool)
        .await?;
        if !exists {
            return Err(AppError::bad_request(
                "miembro SCIM no pertenece a la empresa",
            ));
        }
        sqlx::query(
            "INSERT INTO scim_group_members (group_id, user_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(group_id)
        .bind(user_id)
        .execute(&state.pool)
        .await?;
    }
    Ok(())
}

pub async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let auth = authenticate_scim(&state, &headers).await?;
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM scim_groups WHERE company_id = $1 ORDER BY display_name",
    )
    .bind(&auth.company_id)
    .fetch_all(&state.pool)
    .await?;
    let mut resources = Vec::new();
    for id in &ids {
        resources.push(fetch_scim_group(&state, &auth.company_id, id).await?);
    }
    let total = resources.len();
    Ok(Json(json!({
        "schemas": [SCIM_LIST_SCHEMA],
        "totalResults": total,
        "startIndex": 1,
        "itemsPerPage": total,
        "Resources": resources
    })))
}

pub async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> AppResult<impl IntoResponse> {
    let auth = authenticate_scim(&state, &headers).await?;
    let display_name = payload
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::bad_request("displayName requerido"))?
        .to_string();
    let group_id = format!("GRP-{}", &Uuid::new_v4().simple().to_string()[..12]);
    sqlx::query("INSERT INTO scim_groups (id, company_id, display_name) VALUES ($1, $2, $3)")
        .bind(&group_id)
        .bind(&auth.company_id)
        .bind(&display_name)
        .execute(&state.pool)
        .await
        .map_err(|err| {
            if err.to_string().contains("duplicate key") {
                AppError::conflict("ya existe un grupo con ese nombre")
            } else {
                err.into()
            }
        })?;
    let members = member_values(payload.get("members"));
    add_group_members(&state, &auth.company_id, &group_id, &members).await?;
    let group = fetch_scim_group(&state, &auth.company_id, &group_id).await?;
    Ok((StatusCode::CREATED, Json(group)))
}

pub async fn get_group(
    Path(group_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let auth = authenticate_scim(&state, &headers).await?;
    Ok(Json(
        fetch_scim_group(&state, &auth.company_id, &group_id).await?,
    ))
}

pub async fn patch_group(
    Path(group_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> AppResult<Json<Value>> {
    let auth = authenticate_scim(&state, &headers).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM scim_groups WHERE id = $1 AND company_id = $2)",
    )
    .bind(&group_id)
    .bind(&auth.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !exists {
        return Err(AppError::not_found("grupo SCIM no encontrado"));
    }
    if let Some(operations) = payload.get("Operations").and_then(Value::as_array) {
        for operation in operations {
            let op = operation
                .get("op")
                .and_then(Value::as_str)
                .unwrap_or("replace")
                .to_lowercase();
            let path = operation.get("path").and_then(Value::as_str).unwrap_or("");
            let value = operation.get("value");
            if path == "displayName" {
                if let Some(name) = value.and_then(Value::as_str) {
                    sqlx::query(
                        "UPDATE scim_groups SET display_name = $1 WHERE id = $2 AND company_id = $3",
                    )
                    .bind(name.trim())
                    .bind(&group_id)
                    .bind(&auth.company_id)
                    .execute(&state.pool)
                    .await?;
                }
            } else if path == "members" || path.is_empty() {
                let members = member_values(value);
                if op == "add" {
                    add_group_members(&state, &auth.company_id, &group_id, &members).await?;
                } else if op == "remove" {
                    for user_id in members {
                        sqlx::query(
                            "DELETE FROM scim_group_members WHERE group_id = $1 AND user_id = $2",
                        )
                        .bind(&group_id)
                        .bind(&user_id)
                        .execute(&state.pool)
                        .await?;
                    }
                } else {
                    sqlx::query("DELETE FROM scim_group_members WHERE group_id = $1")
                        .bind(&group_id)
                        .execute(&state.pool)
                        .await?;
                    add_group_members(&state, &auth.company_id, &group_id, &members).await?;
                }
            }
        }
    }
    crate::audit::record(
        &state.pool,
        &auth.company_id,
        auth.actor_id.as_deref(),
        "scim.group_updated",
        "scim_group",
        &group_id,
        json!({}),
    )
    .await;
    Ok(Json(
        fetch_scim_group(&state, &auth.company_id, &group_id).await?,
    ))
}

pub async fn delete_group(
    Path(group_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<StatusCode> {
    let auth = authenticate_scim(&state, &headers).await?;
    let affected = sqlx::query("DELETE FROM scim_groups WHERE id = $1 AND company_id = $2")
        .bind(&group_id)
        .bind(&auth.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("grupo SCIM no encontrado"));
    }
    crate::audit::record(
        &state.pool,
        &auth.company_id,
        auth.actor_id.as_deref(),
        "scim.group_deleted",
        "scim_group",
        &group_id,
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
