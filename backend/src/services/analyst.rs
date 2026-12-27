use crate::models::{
    AnalystClaim, AnalystSummary, EvaluationCase, EvaluationReport, EvaluationResult, Evidence,
};
use std::collections::HashMap;

pub fn analyst_is_available() -> bool {
    !matches!(
        std::env::var("SENTINEL_ANALYST_MODE").ok().as_deref(),
        Some("unavailable") | Some("no_disponible")
    )
}

pub fn analyst_summary(
    incident_id: &str,
    evidences: &[Evidence],
    available: bool,
) -> AnalystSummary {
    if !available {
        return AnalystSummary {
            status: "no_disponible".to_string(),
            summary: "El analista IA local no respondió. No se generaron conclusiones.".to_string(),
            facts: Vec::new(),
            hypotheses: Vec::new(),
            missing_data: vec![AnalystClaim {
                classification: "dato_faltante".to_string(),
                statement: "Resultado del análisis no disponible.".to_string(),
                evidence_ids: Vec::new(),
            }],
        };
    }

    if evidences.is_empty() {
        return AnalystSummary {
            status: "sin_evidencia".to_string(),
            summary: "No hay evidencia registrada para este incidente. No se puede concluir."
                .to_string(),
            facts: Vec::new(),
            hypotheses: Vec::new(),
            missing_data: vec![AnalystClaim {
                classification: "dato_faltante".to_string(),
                statement: "Adjuntar evidencias verificables antes de emitir una conclusión."
                    .to_string(),
                evidence_ids: Vec::new(),
            }],
        };
    }

    let evidence_ids: Vec<String> = evidences
        .iter()
        .map(|evidence| evidence.id.clone())
        .collect();
    let mut facts = Vec::new();
    let mut hypotheses = Vec::new();
    let mut missing_data = Vec::new();

    match incident_id {
        "INC-001" => {
            facts.push(AnalystClaim {
                classification: "hecho".to_string(),
                statement:
                    "Hay registros sintéticos de intentos de autenticación contra la API de facturación."
                        .to_string(),
                evidence_ids: vec!["EV-001".to_string()],
            });
            facts.push(AnalystClaim {
                classification: "hecho".to_string(),
                statement: "El firewall registró una alerta y bloqueo para el rango relacionado."
                    .to_string(),
                evidence_ids: vec!["EV-002".to_string()],
            });
            hypotheses.push(AnalystClaim {
                classification: "hipotesis".to_string(),
                statement: "Los intentos podrían formar una misma actividad automatizada."
                    .to_string(),
                evidence_ids: evidence_ids.clone(),
            });
            missing_data.push(AnalystClaim {
                classification: "dato_faltante".to_string(),
                statement: "Falta confirmar si existió autenticación exitosa o acceso posterior."
                    .to_string(),
                evidence_ids: Vec::new(),
            });
        }
        "INC-002" => {
            facts.push(AnalystClaim {
                classification: "hecho".to_string(),
                statement:
                    "El repositorio sintético registra una clave en un archivo agregado por un commit."
                        .to_string(),
                evidence_ids: vec!["EV-003".to_string()],
            });
            hypotheses.push(AnalystClaim {
                classification: "hipotesis".to_string(),
                statement: "La clave expuesta podría haber sido utilizada fuera del repositorio."
                    .to_string(),
                evidence_ids: vec!["EV-003".to_string()],
            });
            missing_data.push(AnalystClaim {
                classification: "dato_faltante".to_string(),
                statement: "Faltan registros de uso de la clave antes y después de la exposición."
                    .to_string(),
                evidence_ids: Vec::new(),
            });
        }
        "INC-003" => {
            facts.push(AnalystClaim {
                classification: "hecho".to_string(),
                statement:
                    "La evidencia sintética contiene un correo de suplantación dirigido a finanzas."
                        .to_string(),
                evidence_ids: vec!["EV-004".to_string()],
            });
            hypotheses.push(AnalystClaim {
                classification: "hipotesis".to_string(),
                statement: "El remitente falso podría haber intentado obtener credenciales."
                    .to_string(),
                evidence_ids: vec!["EV-004".to_string()],
            });
            missing_data.push(AnalystClaim {
                classification: "dato_faltante".to_string(),
                statement: "Falta saber si algún destinatario entregó credenciales.".to_string(),
                evidence_ids: Vec::new(),
            });
        }
        _ => {
            missing_data.push(AnalystClaim {
                classification: "dato_faltante".to_string(),
                statement: "No existe una plantilla determinista para este incidente.".to_string(),
                evidence_ids,
            });
        }
    }

    AnalystSummary {
        status: "disponible".to_string(),
        summary: "Resumen generado localmente a partir de evidencias sintéticas. No constituye una detección real."
            .to_string(),
        facts,
        hypotheses,
        missing_data,
    }
}

pub fn evaluation_report(
    cases: &[EvaluationCase],
    analyses: &HashMap<String, AnalystSummary>,
) -> EvaluationReport {
    let mut results = Vec::new();
    for case in cases {
        let started = std::time::Instant::now();
        let analysis = analyses
            .get(&case.incident_id)
            .cloned()
            .unwrap_or_else(|| analyst_summary(&case.incident_id, &[], true));
        let elapsed = started.elapsed().as_millis();

        let actual_fact_ids: Vec<String> = analysis
            .facts
            .iter()
            .flat_map(|claim| claim.evidence_ids.clone())
            .collect();
        let status_matches = analysis.status == case.expected_status;
        let facts_match = actual_fact_ids == case.expected_fact_ids;
        let missing_matches = !analysis.missing_data.is_empty() == case.expected_missing_data;
        let passed = status_matches && facts_match && missing_matches;
        let false_positive = !analysis.facts.is_empty()
            && actual_fact_ids
                .iter()
                .any(|evidence_id| !case.expected_fact_ids.contains(evidence_id));
        let omitted = case.expected_status == "disponible"
            && (analysis.status != "disponible"
                || actual_fact_ids.len() < case.expected_fact_ids.len());

        results.push(EvaluationResult {
            case_id: case.id.clone(),
            passed,
            false_positive,
            omitted,
            review_time_ms: elapsed,
            ai_cost_usd: 0.0,
        });
    }

    let false_positive_count = results
        .iter()
        .filter(|result| result.false_positive)
        .count();
    let omitted_count = results.iter().filter(|result| result.omitted).count();
    let mut times: Vec<u128> = results.iter().map(|result| result.review_time_ms).collect();
    times.sort_unstable();
    let median_review_time_ms = if times.is_empty() {
        0
    } else {
        times[times.len() / 2]
    };
    let all_passed = results.iter().all(|result| result.passed);

    EvaluationReport {
        status: if all_passed {
            "aprobado_para_demo"
        } else {
            "requiere_revision"
        }
        .to_string(),
        cases: results,
        false_positive_count,
        omitted_count,
        median_review_time_ms,
        total_ai_cost_usd: 0.0,
        reproducibility: "Determinista con datos sintéticos; sin llamadas externas ni claves."
            .to_string(),
    }
}
