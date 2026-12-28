use crate::{
    auth::TenantContext,
    error::{AppError, AppResult},
    models::{CreateDecision, Decision},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use rust_xlsxwriter::{Format, Workbook};
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) async fn load_decisions(pool: &PgPool, company_id: &str) -> AppResult<Vec<Decision>> {
    let decisions = sqlx::query_as::<_, Decision>(
        "SELECT d.id, d.incident_id, d.company_id, d.action, d.reason, d.author_id,
                u.name AS author_name, d.created_at, d.evidence_ids
         FROM decisions d JOIN users u ON u.id = d.author_id
         WHERE d.company_id = $1 ORDER BY d.created_at",
    )
    .bind(company_id)
    .fetch_all(pool)
    .await?;
    Ok(decisions)
}

pub async fn list_decisions(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<Json<Vec<Decision>>> {
    Ok(Json(load_decisions(&state.pool, &tenant.company_id).await?))
}

pub async fn create_decision(
    Path(incident_id): Path<String>,
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(payload): Json<CreateDecision>,
) -> AppResult<Json<Decision>> {
    if !tenant.can_write_operations() {
        return Err(AppError::forbidden(
            "se requiere rol analista o administrador",
        ));
    }
    if !matches!(payload.action.as_str(), "confirmar" | "descartar") {
        return Err(AppError::bad_request("acción inválida"));
    }
    let reason = payload.reason.trim();
    if reason.is_empty() {
        return Err(AppError::bad_request("la razón es obligatoria"));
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
    let valid_evidence_ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM evidences WHERE incident_id = $1")
            .bind(&incident_id)
            .fetch_all(&state.pool)
            .await?;
    for evidence_id in &payload.evidence_ids {
        if !valid_evidence_ids.contains(evidence_id) {
            return Err(AppError::bad_request(
                "la evidencia no pertenece al incidente",
            ));
        }
    }
    let author: Option<(String, String)> =
        sqlx::query_as("SELECT id, name FROM users WHERE id = $1")
            .bind(&tenant.user_id)
            .fetch_optional(&state.pool)
            .await?;
    let (author_id, author_name) =
        author.ok_or_else(|| AppError::forbidden("usuario no válido"))?;
    let id = format!("DEC-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let decision = sqlx::query_as::<_, Decision>(
        "INSERT INTO decisions (id, incident_id, company_id, action, reason, author_id, evidence_ids)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, incident_id, company_id, action, reason, author_id,
                   $8::text AS author_name, created_at, evidence_ids",
    )
    .bind(&id)
    .bind(&incident_id)
    .bind(&tenant.company_id)
    .bind(&payload.action)
    .bind(reason)
    .bind(&author_id)
    .bind(&payload.evidence_ids)
    .bind(&author_name)
    .fetch_one(&state.pool)
    .await?;
    state
        .metrics
        .decisions_created
        .with_label_values(&[&payload.action])
        .inc();
    crate::audit::record(
        &state.pool,
        &tenant.company_id,
        Some(&tenant.user_id),
        "decision.created",
        "decision",
        &decision.id,
        serde_json::json!({"incident_id": incident_id, "action": decision.action}),
    )
    .await;
    crate::services::outbound::dispatch_event(
        &state,
        &tenant.company_id,
        "decision.created",
        serde_json::to_value(&decision).unwrap_or_default(),
    )
    .await;
    Ok(Json(decision))
}

fn csv_field(value: &str) -> String {
    // Evita que Excel interprete texto del usuario como fórmula.
    let needs_guard = matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    );
    let safe = if needs_guard {
        format!("'{value}")
    } else {
        value.to_string()
    };
    format!("\"{}\"", safe.replace('"', "\"\""))
}

pub(crate) fn decisions_csv(decisions: &[Decision]) -> String {
    // BOM UTF-8 para que Excel en español reconozca acentos correctamente.
    let mut csv = String::from(
        "\u{FEFF}id,incident_id,company_id,action,reason,author_id,author_name,created_at,evidence_ids\n",
    );
    for decision in decisions {
        let evidence_ids = decision.evidence_ids.join(";");
        let created_at = decision.created_at.to_rfc3339();
        csv.push_str(
            &[
                csv_field(&decision.id),
                csv_field(&decision.incident_id),
                csv_field(&decision.company_id),
                csv_field(&decision.action),
                csv_field(&decision.reason),
                csv_field(&decision.author_id),
                csv_field(&decision.author_name),
                csv_field(&created_at),
                csv_field(&evidence_ids),
            ]
            .join(","),
        );
        csv.push('\n');
    }
    csv
}

pub async fn export_decisions(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<impl IntoResponse> {
    if !tenant.can_export() {
        return Err(AppError::forbidden("rol no autorizado para exportar"));
    }
    let decisions = load_decisions(&state.pool, &tenant.company_id).await?;
    Ok((
        StatusCode::OK,
        [
            ("content-type", "text/csv; charset=utf-8"),
            (
                "content-disposition",
                "attachment; filename=\"sentinel-ledger-decisions.csv\"",
            ),
        ],
        decisions_csv(&decisions),
    ))
}

fn xlsx_error(err: rust_xlsxwriter::XlsxError) -> AppError {
    tracing::error!(error = %err, "no se pudo generar exportación Excel");
    AppError::internal("no se pudo generar el archivo Excel")
}

pub(crate) fn decisions_xlsx(decisions: &[Decision]) -> AppResult<Vec<u8>> {
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    worksheet.set_name("Decisiones").map_err(xlsx_error)?;

    let headers = [
        "id",
        "incident_id",
        "company_id",
        "action",
        "reason",
        "author_id",
        "author_name",
        "created_at",
        "evidence_ids",
    ];
    let widths = [22.0, 22.0, 18.0, 14.0, 48.0, 22.0, 24.0, 24.0, 28.0];
    let header_format = Format::new().set_bold();
    for (column, header) in headers.iter().enumerate() {
        worksheet
            .write_string_with_format(0, column as u16, *header, &header_format)
            .map_err(xlsx_error)?;
        worksheet
            .set_column_width(column as u16, widths[column])
            .map_err(xlsx_error)?;
    }
    for (index, decision) in decisions.iter().enumerate() {
        let row = (index + 1) as u32;
        let values = [
            decision.id.clone(),
            decision.incident_id.clone(),
            decision.company_id.clone(),
            decision.action.clone(),
            decision.reason.clone(),
            decision.author_id.clone(),
            decision.author_name.clone(),
            decision.created_at.to_rfc3339(),
            decision.evidence_ids.join("; "),
        ];
        for (column, value) in values.iter().enumerate() {
            worksheet
                .write_string(row, column as u16, value)
                .map_err(xlsx_error)?;
        }
    }
    worksheet.set_freeze_panes(1, 0).map_err(xlsx_error)?;
    if !decisions.is_empty() {
        worksheet
            .autofilter(0, 0, decisions.len() as u32, headers.len() as u16 - 1)
            .map_err(xlsx_error)?;
    }
    workbook.save_to_buffer().map_err(xlsx_error)
}

pub async fn export_decisions_xlsx(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> AppResult<impl IntoResponse> {
    if !tenant.can_export() {
        return Err(AppError::forbidden("rol no autorizado para exportar"));
    }
    let decisions = load_decisions(&state.pool, &tenant.company_id).await?;
    let bytes = decisions_xlsx(&decisions)?;
    Ok((
        StatusCode::OK,
        [
            (
                "content-type",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ),
            (
                "content-disposition",
                "attachment; filename=\"sentinel-ledger-decisions.xlsx\"",
            ),
        ],
        bytes,
    ))
}
