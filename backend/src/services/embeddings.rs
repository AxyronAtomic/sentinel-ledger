use crate::{error::AppResult, AppState};
use serde_json::{json, Value};
use uuid::Uuid;

fn parse_vector(value: &Value) -> Vec<f32> {
    match value.as_array() {
        Some(items) => items
            .iter()
            .filter_map(|item| item.as_f64().map(|number| number as f32))
            .collect(),
        None => {
            tracing::warn!(value = %value, "vector de embeddings no es un arreglo JSON; se usa vector vacío");
            Vec::new()
        }
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0f32;
    let mut norm_a = 0.0f32;
    let mut norm_b = 0.0f32;
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    let denominator = norm_a.sqrt() * norm_b.sqrt();
    if denominator == 0.0 {
        0.0
    } else {
        dot / denominator
    }
}

async fn request_embeddings(
    state: &AppState,
    ai: &crate::services::ai_config::EffectiveAi,
    inputs: &[String],
) -> Option<Vec<Vec<f32>>> {
    let model = ai.embedding_model.as_ref()?;
    let api_key = ai.api_key.as_ref()?;
    let endpoint = format!("{}/embeddings", ai.base_url.trim_end_matches('/'));
    let response = match ai
        .http_client(state)?
        .post(endpoint)
        .bearer_auth(api_key)
        .json(&json!({"model": model, "input": inputs}))
        .send()
        .await
    {
        Ok(response) => response,
        Err(err) => {
            tracing::error!(error = %err, "falló la llamada al proveedor de embeddings");
            return None;
        }
    };
    if !response.status().is_success() {
        tracing::error!(status = %response.status(), "proveedor de embeddings rechazó la solicitud");
        return None;
    }
    let body: Value = match response.json().await {
        Ok(body) => body,
        Err(err) => {
            tracing::error!(error = %err, "respuesta de embeddings no es JSON válido");
            return None;
        }
    };
    let data = body.get("data")?.as_array()?;
    let mut vectors = Vec::new();
    for item in data {
        vectors.push(parse_vector(item.get("embedding")?));
    }
    if vectors.len() != inputs.len() {
        tracing::error!("respuesta de embeddings con cantidad inesperada");
        return None;
    }
    Some(vectors)
}

pub async fn embeddings_configured(state: &AppState, company_id: &str) -> bool {
    let ai = crate::services::ai_config::effective_ai(state, company_id).await;
    ai.api_key.is_some() && ai.embedding_model.is_some()
}

pub async fn reindex_company(state: &AppState, company_id: &str) -> AppResult<usize> {
    let ai = crate::services::ai_config::effective_ai(state, company_id).await;
    if ai.api_key.is_none() || ai.embedding_model.is_none() {
        return Err(crate::error::AppError::service_unavailable(
            "búsqueda semántica no configurada",
        ));
    }
    let mut documents: Vec<(String, String, String)> = Vec::new();
    let incidents: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, title || ' ' || summary FROM incidents WHERE company_id = $1 ORDER BY created_at DESC LIMIT 300",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    for (id, text) in incidents {
        documents.push(("incident".to_string(), id, text));
    }
    let decisions: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, reason FROM decisions WHERE company_id = $1 ORDER BY created_at DESC LIMIT 300",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    for (id, text) in decisions {
        documents.push(("decision".to_string(), id, text));
    }
    let evidences: Vec<(String, String)> = sqlx::query_as(
        "SELECT e.id, e.description || ' ' || e.content
         FROM evidences e JOIN incidents i ON i.id = e.incident_id
         WHERE i.company_id = $1 ORDER BY e.created_at DESC LIMIT 300",
    )
    .bind(company_id)
    .fetch_all(&state.pool)
    .await?;
    for (id, text) in evidences {
        documents.push(("evidence".to_string(), id, text));
    }
    if documents.is_empty() {
        return Ok(0);
    }
    let mut indexed = 0usize;
    for chunk in documents.chunks(32) {
        let inputs: Vec<String> = chunk
            .iter()
            .map(|(_, _, text)| text.chars().take(2000).collect())
            .collect();
        let Some(vectors) = request_embeddings(state, &ai, &inputs).await else {
            return Err(crate::error::AppError::service_unavailable(
                "no se pudieron generar embeddings",
            ));
        };
        for ((document_type, document_id, text), vector) in chunk.iter().zip(vectors) {
            let content_hash = crate::security::api_key::hash_secret(text);
            sqlx::query(
                "INSERT INTO document_embeddings
                    (id, company_id, document_type, document_id, content_hash, embedding)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (company_id, document_type, document_id)
                 DO UPDATE SET content_hash = EXCLUDED.content_hash,
                               embedding = EXCLUDED.embedding,
                               created_at = NOW()",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(company_id)
            .bind(document_type)
            .bind(document_id)
            .bind(content_hash)
            .bind(json!(vector))
            .execute(&state.pool)
            .await?;
            indexed += 1;
        }
    }
    Ok(indexed)
}

#[allow(clippy::type_complexity)]
pub async fn semantic_search(
    state: &AppState,
    company_id: &str,
    query: &str,
    kind: Option<&str>,
) -> Option<Vec<(String, String, String, String, String, f64)>> {
    let ai = crate::services::ai_config::effective_ai(state, company_id).await;
    if ai.api_key.is_none() || ai.embedding_model.is_none() {
        return None;
    }
    let vectors = request_embeddings(state, &ai, &[query.to_string()]).await?;
    let query_vector = vectors.into_iter().next()?;
    let stored: Vec<(String, String, Value)> = match sqlx::query_as(
        "SELECT document_type, document_id, embedding FROM document_embeddings
         WHERE company_id = $1 AND ($2::text IS NULL OR document_type = $2)",
    )
    .bind(company_id)
    .bind(kind)
    .fetch_all(&state.pool)
    .await
    {
        Ok(stored) => stored,
        Err(err) => {
            tracing::error!(error = %err, company_id, "no se pudieron cargar embeddings");
            return None;
        }
    };
    if stored.is_empty() {
        return None;
    }
    let mut scored: Vec<(f32, String, String)> = stored
        .into_iter()
        .map(|(document_type, document_id, embedding)| {
            let vector = parse_vector(&embedding);
            (
                cosine_similarity(&query_vector, &vector),
                document_type,
                document_id,
            )
        })
        .collect();
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    scored.truncate(25);
    let mut results = Vec::new();
    for (score, document_type, document_id) in scored {
        if score < 0.05 {
            continue;
        }
        let entry: Option<(String, String, String, String, String, f64)> = match document_type
            .as_str()
        {
            "incident" => {
                let found: Option<(String, String, String)> = match sqlx::query_as(
                    "SELECT id, title, summary FROM incidents WHERE id = $1 AND company_id = $2",
                )
                .bind(&document_id)
                .bind(company_id)
                .fetch_optional(&state.pool)
                .await
                {
                    Ok(found) => found,
                    Err(err) => {
                        tracing::warn!(error = %err, company_id, document_id = %document_id, "no se pudo recuperar incidente para búsqueda semántica");
                        None
                    }
                };
                found.map(|(id, title, snippet)| {
                    (
                        document_type.clone(),
                        id.clone(),
                        id,
                        title,
                        snippet,
                        score as f64,
                    )
                })
            }
            "decision" => {
                let found: Option<(String, String, String, String)> = match sqlx::query_as(
                    "SELECT id, incident_id, action || ': ' || reason, reason
                         FROM decisions WHERE id = $1 AND company_id = $2",
                )
                .bind(&document_id)
                .bind(company_id)
                .fetch_optional(&state.pool)
                .await
                {
                    Ok(found) => found,
                    Err(err) => {
                        tracing::warn!(error = %err, company_id, document_id = %document_id, "no se pudo recuperar decisión para búsqueda semántica");
                        None
                    }
                };
                found.map(|(id, incident_id, title, snippet)| {
                    (
                        document_type.clone(),
                        id,
                        incident_id,
                        title,
                        snippet,
                        score as f64,
                    )
                })
            }
            "evidence" => {
                let found: Option<(String, String, String, String)> = match sqlx::query_as(
                    "SELECT e.id, e.incident_id, e.description, e.content
                         FROM evidences e JOIN incidents i ON i.id = e.incident_id
                         WHERE e.id = $1 AND i.company_id = $2",
                )
                .bind(&document_id)
                .bind(company_id)
                .fetch_optional(&state.pool)
                .await
                {
                    Ok(found) => found,
                    Err(err) => {
                        tracing::warn!(error = %err, company_id, document_id = %document_id, "no se pudo recuperar evidencia para búsqueda semántica");
                        None
                    }
                };
                found.map(|(id, incident_id, title, snippet)| {
                    (
                        document_type.clone(),
                        id,
                        incident_id,
                        title,
                        snippet,
                        score as f64,
                    )
                })
            }
            _ => None,
        };
        if let Some(entry) = entry {
            results.push(entry);
        }
    }
    Some(results)
}
