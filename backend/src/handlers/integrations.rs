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
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct IntegrationEvent {
    pub source: String,
    pub external_id: String,
    pub title: String,
    pub severity: String,
    pub summary: String,
    #[serde(default)]
    pub evidence: Option<IntegrationEvidence>,
}

#[derive(Debug, Deserialize)]
pub struct IntegrationEvidence {
    pub kind: String,
    pub description: String,
    pub content: String,
}

#[derive(Debug, Serialize)]
pub struct IntegrationEventResult {
    pub incident_id: String,
    pub source: String,
    pub external_id: String,
    pub duplicate: bool,
    pub grouped: bool,
}

fn title_fingerprint(title: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    for word in title
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
    {
        words.push(word.chars().take(24).collect());
        if words.len() >= 8 {
            break;
        }
    }
    words.join("-")
}

fn normalize_severity(raw: &str) -> &'static str {
    match raw.trim().to_lowercase().as_str() {
        "critical" | "crítica" | "critica" | "alta" | "high" => "alta",
        "low" | "baja" | "informational" | "info" => "baja",
        _ => "media",
    }
}

fn validate_source(source: &str) -> AppResult<String> {
    let cleaned = source.trim().to_lowercase();
    let valid = !cleaned.is_empty()
        && cleaned.len() <= 40
        && cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(AppError::bad_request(
            "source inválido; usa hasta 40 caracteres alfanuméricos, '-', '_' o '.'",
        ));
    }
    Ok(cleaned)
}

fn bounded(field: &str, value: &str, max: usize) -> AppResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(AppError::bad_request(format!("{field} es obligatorio")));
    }
    if trimmed.chars().count() > max {
        return Err(AppError::bad_request(format!(
            "{field} supera el máximo de {max} caracteres"
        )));
    }
    Ok(trimmed.to_string())
}

pub async fn ingest_event(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<IntegrationEvent>,
) -> AppResult<(StatusCode, Json<IntegrationEventResult>)> {
    ingest_normalized(&state, &tenant, payload).await
}

pub async fn ingest_provider_event(
    Path(provider): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<Value>,
) -> AppResult<(StatusCode, Json<IntegrationEventResult>)> {
    let event = crate::services::connectors::normalize_provider_event(&provider, &payload)
        .map_err(AppError::bad_request)?;
    ingest_normalized(&state, &tenant, event).await
}

async fn ingest_normalized(
    state: &AppState,
    tenant: &TenantContext,
    payload: IntegrationEvent,
) -> AppResult<(StatusCode, Json<IntegrationEventResult>)> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    let source = validate_source(&payload.source)?;
    let external_id = bounded("external_id", &payload.external_id, 128)?;
    let title = bounded("title", &payload.title, 200)?;
    let severity = normalize_severity(&payload.severity).to_string();
    let summary = bounded("summary", &payload.summary, 4000)?;
    let evidence = match payload.evidence {
        Some(evidence) => Some((
            bounded("evidence.kind", &evidence.kind, 40)?,
            bounded("evidence.description", &evidence.description, 240)?,
            bounded("evidence.content", &evidence.content, 10000)?,
        )),
        None => None,
    };
    let mut severity = severity;
    let mut rule_tags: Vec<String> = Vec::new();
    let rules: Vec<(String, String, String, Vec<String>)> = match sqlx::query_as(
        "SELECT source, title_contains, severity_override, tags
         FROM ingest_rules WHERE company_id = $1 AND enabled = TRUE",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rules) => rules,
        Err(err) => {
            tracing::error!(error = %err, company_id = %tenant.company_id, "no se pudieron cargar reglas de ingesta");
            Vec::new()
        }
    };
    let title_lower = title.to_lowercase();
    for (rule_source, contains, severity_override, tags) in rules {
        if !rule_source.is_empty() && rule_source != source {
            continue;
        }
        if !contains.is_empty() && !title_lower.contains(&contains) {
            continue;
        }
        if !severity_override.is_empty() {
            severity = severity_override;
        }
        for tag in tags {
            if rule_tags.len() < 10 && !rule_tags.contains(&tag) {
                rule_tags.push(tag);
            }
        }
    }
    let fingerprint = title_fingerprint(&title);

    let mut tx = state.pool.begin().await?;
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT incident_id FROM integration_events
         WHERE company_id = $1 AND source = $2 AND external_id = $3",
    )
    .bind(&tenant.company_id)
    .bind(&source)
    .bind(&external_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(incident_id) = existing {
        tx.commit().await?;
        crate::audit::record(
            &state.pool,
            &tenant.company_id,
            Some(&tenant.user_id),
            "integration.duplicate",
            "integration_event",
            &incident_id,
            serde_json::json!({"source": source, "external_id": external_id}),
        )
        .await;
        return Ok((
            StatusCode::OK,
            Json(IntegrationEventResult {
                incident_id,
                source,
                external_id,
                duplicate: true,
                grouped: false,
            }),
        ));
    }

    // Correlación: misma fuente y título normalizado dentro de 24 h en un caso abierto.
    let grouped_incident: Option<String> = sqlx::query_scalar(
        "SELECT e.incident_id
         FROM integration_events e JOIN incidents i ON i.id = e.incident_id
         WHERE e.company_id = $1 AND e.source = $2 AND e.fingerprint = $3
           AND e.created_at > NOW() - INTERVAL '24 hours'
           AND i.status <> 'cerrado'
         ORDER BY e.created_at DESC LIMIT 1",
    )
    .bind(&tenant.company_id)
    .bind(&source)
    .bind(&fingerprint)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(incident_id) = grouped_incident {
        if let Some((kind, description, content)) = evidence {
            let evidence_id = format!("EV-{}", &Uuid::new_v4().simple().to_string()[..12]);
            sqlx::query(
                "INSERT INTO evidences (id, incident_id, kind, description, content)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&evidence_id)
            .bind(&incident_id)
            .bind(&kind)
            .bind(&description)
            .bind(&content)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE incidents SET updated_at = NOW() WHERE id = $1")
            .bind(&incident_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO integration_events (id, company_id, source, external_id, incident_id, fingerprint)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&tenant.company_id)
        .bind(&source)
        .bind(&external_id)
        .bind(&incident_id)
        .bind(&fingerprint)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        crate::audit::record(
            &state.pool,
            &tenant.company_id,
            Some(&tenant.user_id),
            "integration.grouped",
            "incident",
            &incident_id,
            serde_json::json!({"source": source, "external_id": external_id}),
        )
        .await;
        crate::services::outbound::dispatch_event(
            state,
            &tenant.company_id,
            "integration.ingested",
            serde_json::json!({
                "incident_id": incident_id,
                "source": source,
                "external_id": external_id,
                "title": title,
                "severity": severity,
                "grouped": true
            }),
        )
        .await;
        if let Err(err) =
            crate::security::detection::classify_incident(state, &tenant.company_id, &incident_id)
                .await
        {
            tracing::error!(error = %err.message, company_id = %tenant.company_id, incident_id, "no se pudo clasificar incidente agrupado");
        }
        return Ok((
            StatusCode::OK,
            Json(IntegrationEventResult {
                incident_id,
                source,
                external_id,
                duplicate: false,
                grouped: true,
            }),
        ));
    }

    let incident_id = format!("INC-{}", &Uuid::new_v4().simple().to_string()[..12]);
    sqlx::query(
        "INSERT INTO incidents (id, company_id, title, severity, status, summary, tags)
         VALUES ($1, $2, $3, $4, 'abierto', $5, $6)",
    )
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .bind(&title)
    .bind(&severity)
    .bind(&summary)
    .bind(&rule_tags)
    .execute(&mut *tx)
    .await?;

    if let Some((kind, description, content)) = evidence {
        let evidence_id = format!("EV-{}", &Uuid::new_v4().simple().to_string()[..12]);
        sqlx::query(
            "INSERT INTO evidences (id, incident_id, kind, description, content)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&evidence_id)
        .bind(&incident_id)
        .bind(&kind)
        .bind(&description)
        .bind(&content)
        .execute(&mut *tx)
        .await?;
    }

    let mapping_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO integration_events (id, company_id, source, external_id, incident_id, fingerprint)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&mapping_id)
    .bind(&tenant.company_id)
    .bind(&source)
    .bind(&external_id)
    .bind(&incident_id)
    .bind(&fingerprint)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "integration.ingested",
        "incident",
        &incident_id,
        serde_json::json!({"source": source, "external_id": external_id}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        state,
        &tenant.company_id,
        "integration.ingested",
        serde_json::json!({
            "incident_id": incident_id,
            "source": source,
            "external_id": external_id,
            "title": title,
            "severity": severity
        }),
    )
    .await;
    if let Err(err) =
        crate::security::detection::classify_incident(state, &tenant.company_id, &incident_id).await
    {
        tracing::error!(error = %err.message, company_id = %tenant.company_id, incident_id, "no se pudo clasificar incidente ingestado");
    }
    Ok((
        StatusCode::CREATED,
        Json(IntegrationEventResult {
            incident_id,
            source,
            external_id,
            duplicate: false,
            grouped: false,
        }),
    ))
}

pub async fn list_events(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Value>> {
    #[derive(sqlx::FromRow, Serialize)]
    struct Row {
        id: String,
        source: String,
        external_id: String,
        incident_id: String,
        created_at: chrono::DateTime<chrono::Utc>,
    }
    let rows = sqlx::query_as::<_, Row>(
        "SELECT id, source, external_id, incident_id, created_at
         FROM integration_events WHERE company_id = $1
         ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&tenant.company_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({ "events": rows })))
}
