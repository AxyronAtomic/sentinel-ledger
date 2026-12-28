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
pub struct IngestRulePayload {
    pub name: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub title_contains: String,
    #[serde(default)]
    pub severity_override: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

fn validate(
    payload: &IngestRulePayload,
) -> AppResult<(String, String, String, String, Vec<String>)> {
    let name = payload.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(AppError::bad_request(
            "nombre de regla obligatorio (máx. 120)",
        ));
    }
    let source = payload.source.trim().to_lowercase();
    if !source.is_empty() && source.len() > 40 {
        return Err(AppError::bad_request("source demasiado largo"));
    }
    let title_contains = payload.title_contains.trim().to_lowercase();
    if title_contains.chars().count() > 120 {
        return Err(AppError::bad_request("title_contains demasiado largo"));
    }
    let severity = match payload.severity_override.trim().to_lowercase().as_str() {
        "" => String::new(),
        "alta" | "high" | "critical" => "alta".to_string(),
        "media" | "medium" => "media".to_string(),
        "baja" | "low" | "info" => "baja".to_string(),
        _ => return Err(AppError::bad_request("severity_override inválido")),
    };
    let mut tags: Vec<String> = Vec::new();
    for tag in &payload.tags {
        let value = tag.trim().to_lowercase();
        if value.is_empty() || value.chars().count() > 30 {
            return Err(AppError::bad_request("etiqueta inválida"));
        }
        if !tags.iter().any(|existing| existing == &value) {
            tags.push(value);
        }
    }
    if tags.len() > 10 {
        return Err(AppError::bad_request("máximo 10 etiquetas por regla"));
    }
    Ok((name.to_string(), source, title_contains, severity, tags))
}

pub async fn list_rules(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<serde_json::Value>>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        String,
        String,
        String,
        Vec<String>,
        bool,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(
        "SELECT id, name, source, title_contains, severity_override, tags, enabled, created_at
             FROM ingest_rules WHERE company_id = $1 ORDER BY created_at DESC",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, name, source, title_contains, severity_override, tags, enabled, created_at)| {
                json!({"id": id, "name": name, "source": source, "title_contains": title_contains,
                       "severity_override": severity_override, "tags": tags, "enabled": enabled, "created_at": created_at})
            })
            .collect(),
    ))
}

pub async fn create_rule(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<IngestRulePayload>,
) -> AppResult<(StatusCode, Json<serde_json::Value>)> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let (name, source, title_contains, severity_override, tags) = validate(&payload)?;
    let id = format!("RULE-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO ingest_rules
            (id, company_id, name, source, title_contains, severity_override, tags, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&name)
    .bind(&source)
    .bind(&title_contains)
    .bind(&severity_override)
    .bind(&tags)
    .bind(payload.enabled)
    .fetch_one(&state.pool)
    .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "ingest_rule.created",
        "ingest_rule",
        &id,
        json!({"name": name}),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "source": source, "title_contains": title_contains,
                   "severity_override": severity_override, "tags": tags,
                   "enabled": payload.enabled, "created_at": created_at}),
        ),
    ))
}

pub async fn update_rule(
    Path(rule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<IngestRulePayload>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let (name, source, title_contains, severity_override, tags) = validate(&payload)?;
    let affected = sqlx::query(
        "UPDATE ingest_rules
         SET name = $1, source = $2, title_contains = $3, severity_override = $4,
             tags = $5, enabled = $6
         WHERE id = $7 AND company_id = $8",
    )
    .bind(&name)
    .bind(&source)
    .bind(&title_contains)
    .bind(&severity_override)
    .bind(&tags)
    .bind(payload.enabled)
    .bind(&rule_id)
    .bind(&tenant.company_id)
    .execute(&state.pool)
    .await?
    .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("regla no encontrada"));
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn delete_rule(
    Path(rule_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_manage_company() {
        return Err(AppError::forbidden("se requiere rol administrador"));
    }
    let affected = sqlx::query("DELETE FROM ingest_rules WHERE id = $1 AND company_id = $2")
        .bind(&rule_id)
        .bind(&tenant.company_id)
        .execute(&state.pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::not_found("regla no encontrada"));
    }
    Ok(Json(json!({"ok": true})))
}
