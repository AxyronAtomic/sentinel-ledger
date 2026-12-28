use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    AppState,
};
use axum::{
    extract::{Query, State},
    Extension, Json,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
pub struct SearchParams {
    pub q: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
}

pub async fn search(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Query(params): Query<SearchParams>,
) -> AppResult<Json<serde_json::Value>> {
    let query = params.q.trim();
    if query.chars().count() < 2 {
        return Err(AppError::bad_request(
            "la búsqueda requiere al menos 2 caracteres",
        ));
    }
    let kind = params
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(kind) = kind {
        if !matches!(kind, "incident" | "decision" | "evidence") {
            return Err(AppError::bad_request(
                "kind inválido; usa incident, decision o evidence",
            ));
        }
    }
    let mode = params
        .mode
        .as_deref()
        .unwrap_or("auto")
        .trim()
        .to_lowercase();
    if !matches!(mode.as_str(), "auto" | "semantic" | "fulltext") {
        return Err(AppError::bad_request(
            "mode inválido; usa auto, semantic o fulltext",
        ));
    }
    if mode != "fulltext" {
        if let Some(rows) =
            crate::services::embeddings::semantic_search(&state, &tenant.company_id, query, kind)
                .await
        {
            if !rows.is_empty() || mode == "semantic" {
                let results: Vec<serde_json::Value> = rows
                    .into_iter()
                    .map(|(kind, id, incident_id, title, snippet, rank)| {
                        json!({
                            "kind": kind,
                            "id": id,
                            "incident_id": incident_id,
                            "title": title,
                            "snippet": snippet,
                            "rank": rank
                        })
                    })
                    .collect();
                return Ok(Json(json!({
                    "query": query,
                    "mode": "semantic",
                    "count": results.len(),
                    "results": results
                })));
            }
        } else if mode == "semantic" {
            return Err(AppError::service_unavailable(
                "búsqueda semántica no configurada; define LLM_EMBEDDING_MODEL",
            ));
        }
    }
    let rows: Vec<(String, String, String, String, String, f64)> = sqlx::query_as(
        "SELECT kind, id, incident_id, title, snippet, rank FROM (
            SELECT 'incident'::text AS kind, i.id, i.id AS incident_id, i.title,
                   i.summary AS snippet,
                   (ts_rank(to_tsvector('spanish', i.title || ' ' || i.summary),
                            plainto_tsquery('spanish', $2))
                    + CASE WHEN i.title ILIKE '%' || $2 || '%' OR i.summary ILIKE '%' || $2 || '%'
                           THEN 1.0 ELSE 0.0 END)::double precision AS rank
            FROM incidents i
            WHERE i.company_id = $1
              AND (to_tsvector('spanish', i.title || ' ' || i.summary) @@ plainto_tsquery('spanish', $2)
                   OR i.title ILIKE '%' || $2 || '%' OR i.summary ILIKE '%' || $2 || '%')
            UNION ALL
            SELECT 'decision'::text, d.id, d.incident_id,
                   d.action || ': ' || d.reason, d.reason,
                   (ts_rank(to_tsvector('spanish', d.reason),
                            plainto_tsquery('spanish', $2))
                    + CASE WHEN d.reason ILIKE '%' || $2 || '%' THEN 1.0 ELSE 0.0 END)::double precision
            FROM decisions d
            WHERE d.company_id = $1
              AND (to_tsvector('spanish', d.reason) @@ plainto_tsquery('spanish', $2)
                   OR d.reason ILIKE '%' || $2 || '%')
            UNION ALL
            SELECT 'evidence'::text, e.id, e.incident_id, e.description, e.content,
                   (ts_rank(to_tsvector('spanish', e.description || ' ' || e.content),
                            plainto_tsquery('spanish', $2))
                    + CASE WHEN e.description ILIKE '%' || $2 || '%' OR e.content ILIKE '%' || $2 || '%'
                           THEN 1.0 ELSE 0.0 END)::double precision
            FROM evidences e JOIN incidents i ON i.id = e.incident_id
            WHERE i.company_id = $1
              AND (to_tsvector('spanish', e.description || ' ' || e.content) @@ plainto_tsquery('spanish', $2)
                   OR e.description ILIKE '%' || $2 || '%' OR e.content ILIKE '%' || $2 || '%')
         ) results
         WHERE ($3::text IS NULL OR kind = $3)
         ORDER BY rank DESC, title LIMIT 50",
    )
    .bind(&tenant.company_id)
    .bind(query)
    .bind(kind)
    .fetch_all(&state.pool)
    .await?;
    let results: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(kind, id, incident_id, title, snippet, rank)| {
            json!({
                "kind": kind,
                "id": id,
                "incident_id": incident_id,
                "title": title,
                "snippet": snippet,
                "rank": rank
            })
        })
        .collect();
    Ok(Json(json!({
        "query": query,
        "mode": "fulltext",
        "count": results.len(),
        "results": results
    })))
}

pub async fn reindex_search(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<serde_json::Value>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    if !crate::services::embeddings::embeddings_configured(&state, &tenant.company_id).await {
        return Err(AppError::service_unavailable(
            "búsqueda semántica no configurada; define LLM_EMBEDDING_MODEL",
        ));
    }
    let indexed = crate::services::embeddings::reindex_company(&state, &tenant.company_id).await?;
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "search.reindexed",
        "company",
        &tenant.company_id,
        json!({"documents": indexed}),
    )
    .await;
    Ok(Json(json!({"indexed": indexed})))
}
