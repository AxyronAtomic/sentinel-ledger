use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::Attachment,
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use uuid::Uuid;

const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

fn sanitize_filename(value: Option<&str>) -> String {
    let raw = value.unwrap_or("archivo");
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\r' && *c != '\n')
        .collect();
    let trimmed = cleaned
        .trim()
        .trim_matches('.')
        .chars()
        .take(180)
        .collect::<String>();
    if trimmed.is_empty() {
        "archivo".to_string()
    } else {
        trimmed
    }
}

pub async fn upload_attachment(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<(StatusCode, Json<Attachment>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let belongs: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM incidents WHERE id = $1 AND company_id = $2)",
    )
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .fetch_one(&state.pool)
    .await?;
    if !belongs {
        return Err(AppError::not_found("incidente no encontrado"));
    }
    if body.is_empty() {
        return Err(AppError::bad_request("el archivo está vacío"));
    }
    if body.len() > MAX_ATTACHMENT_BYTES {
        return Err(AppError::bad_request(
            "el archivo supera el máximo de 10 MB",
        ));
    }
    let filename = sanitize_filename(
        headers
            .get("x-filename")
            .and_then(|value| value.to_str().ok()),
    );
    let raw_content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream");
    let content_type = raw_content_type
        .split(';')
        .next()
        .unwrap_or("application/octet-stream")
        .trim()
        .to_string();
    let id = format!("ATT-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let relative_path = format!(
        "{}/{}/{}-{}",
        tenant.company_id.replace(['/', '\\'], "_"),
        incident_id.replace(['/', '\\'], "_"),
        id,
        filename.replace(' ', "_")
    );
    let full_path = std::path::Path::new(&state.config.storage_dir).join(&relative_path);
    if let Some(parent) = full_path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|err| {
            tracing::error!(error = %err, "no se pudo crear directorio de adjuntos");
            AppError::internal("no se pudo almacenar el archivo")
        })?;
    }
    tokio::fs::write(&full_path, &body).await.map_err(|err| {
        tracing::error!(error = %err, "no se pudo escribir adjunto");
        AppError::internal("no se pudo almacenar el archivo")
    })?;
    let attachment = sqlx::query_as::<_, Attachment>(
        "INSERT INTO attachments
            (id, company_id, incident_id, uploaded_by, filename, content_type, size_bytes, storage_path)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, incident_id, filename, content_type, size_bytes, uploaded_by, created_at",
    )
    .bind(&id)
    .bind(&tenant.company_id)
    .bind(&incident_id)
    .bind(&tenant.user_id)
    .bind(&filename)
    .bind(&content_type)
    .bind(body.len() as i64)
    .bind(&relative_path)
    .fetch_one(&state.pool)
    .await?;
    sqlx::query("UPDATE incidents SET updated_at = NOW() WHERE id = $1")
        .bind(&incident_id)
        .execute(&state.pool)
        .await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "attachment.uploaded",
        "incident",
        &incident_id,
        serde_json::json!({"attachment_id": attachment.id, "filename": attachment.filename, "size": attachment.size_bytes}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(attachment)))
}

pub async fn download_attachment(
    Path(attachment_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<impl IntoResponse> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT company_id, filename, content_type, storage_path
         FROM attachments WHERE id = $1",
    )
    .bind(&attachment_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((company_id, filename, content_type, storage_path)) = row else {
        return Err(AppError::not_found("adjunto no encontrado"));
    };
    if company_id != tenant.company_id {
        return Err(AppError::not_found("adjunto no encontrado"));
    }
    let full_path = std::path::Path::new(&state.config.storage_dir).join(&storage_path);
    let bytes = tokio::fs::read(&full_path).await.map_err(|err| {
        tracing::error!(error = %err, "no se pudo leer adjunto");
        AppError::not_found("archivo no disponible")
    })?;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    let disposition = format!(
        "attachment; filename=\"{}\"",
        filename.replace('"', "").replace(['\r', '\n'], "")
    );
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        response_headers.insert(header::CONTENT_DISPOSITION, value);
    }
    Ok((StatusCode::OK, response_headers, bytes))
}
