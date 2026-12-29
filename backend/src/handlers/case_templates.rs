use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct TemplatePayload {
    pub name: String,
    #[serde(default)]
    pub title_prefix: String,
    #[serde(default = "default_severity")]
    pub default_severity: String,
    #[serde(default)]
    pub default_tags: Vec<String>,
    #[serde(default)]
    pub checklist: Vec<String>,
}

fn default_severity() -> String {
    "media".to_string()
}

#[allow(clippy::type_complexity)]
fn validate(
    payload: &TemplatePayload,
) -> AppResult<(String, String, String, Vec<String>, Vec<String>)> {
    let name = payload.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(AppError::bad_request(
            "nombre de plantilla obligatorio (máx. 80)",
        ));
    }
    let title_prefix = payload.title_prefix.trim_start().chars().take(40).collect();
    let severity = payload.default_severity.trim().to_lowercase();
    if !matches!(severity.as_str(), "alta" | "media" | "baja") {
        return Err(AppError::bad_request("default_severity inválido"));
    }
    let tags: Vec<String> = payload
        .default_tags
        .iter()
        .map(|tag| tag.trim().to_lowercase())
        .filter(|tag| !tag.is_empty() && tag.chars().count() <= 30)
        .take(10)
        .collect();
    let checklist: Vec<String> = payload
        .checklist
        .iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty() && item.chars().count() <= 200)
        .take(20)
        .collect();
    Ok((name.to_string(), title_prefix, severity, tags, checklist))
}

pub async fn list_templates(
    State(state): State<AppState>,
    Extension(_tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<serde_json::Value>>> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        String,
        Vec<String>,
        Vec<String>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, name, title_prefix, default_severity, default_tags, checklist, created_at
             FROM case_templates WHERE company_id = $1 ORDER BY name",
    )
    .bind(&_tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    name,
                    title_prefix,
                    default_severity,
                    default_tags,
                    checklist,
                    created_at,
                )| {
                    json!({"id": id, "name": name, "title_prefix": title_prefix,
                       "default_severity": default_severity, "default_tags": default_tags,
                       "checklist": checklist, "created_at": created_at})
                },
            )
            .collect(),
    ))
}

pub async fn create_template(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<TemplatePayload>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let (name, title_prefix, severity, tags, checklist) = validate(&payload)?;
    let id = format!("TPL-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO case_templates
            (id, company_id, name, title_prefix, default_severity, default_tags, checklist)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&name)
    .bind(&title_prefix)
    .bind(&severity)
    .bind(&tags)
    .bind(&checklist)
    .fetch_one(&state.pool)
    .await
    .map_err(|err| {
        if err.to_string().contains("duplicate key") {
            AppError::conflict("ya existe una plantilla con ese nombre")
        } else {
            err.into()
        }
    })?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "case_template.created",
        "case_template",
        &id,
        json!({"name": name}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id, "name": name, "title_prefix": title_prefix,
                   "default_severity": severity, "default_tags": tags,
                   "checklist": checklist, "created_at": created_at})),
    ))
}

pub async fn delete_template(
    Path(template_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM case_templates WHERE id = $1 AND company_id = $2")
        .bind(&template_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("plantilla no encontrada"));
    }
    Ok(Json(json!({"ok": true})))
}
