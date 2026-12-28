use crate::models::IncidentDetail;

fn pdf_escape(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            '\r' | '\n' => out.push(' '),
            c if (c as u32) >= 32 && (c as u32) <= 126 => out.push(c),
            c if (c as u32) <= 255 => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn wrap_line(line: &str, max_chars: usize) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    for word in line.split_whitespace() {
        if current.len() + word.len() + 1 > max_chars && !current.is_empty() {
            result.push(current);
            current = String::new();
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        result.push(current);
    }
    if result.is_empty() {
        result.push(String::new());
    }
    result
}

pub fn simple_pdf(lines: &[String]) -> Vec<u8> {
    let expanded: Vec<String> = lines.iter().flat_map(|line| wrap_line(line, 95)).collect();
    build_pdf(&expanded)
}

fn build_pdf(lines: &[String]) -> Vec<u8> {
    let lines_per_page = 48;
    let chunks: Vec<&[String]> = if lines.is_empty() {
        vec![&[]]
    } else {
        lines.chunks(lines_per_page).collect()
    };
    let page_count = chunks.len();
    let mut objects: Vec<String> = Vec::new();
    // 1: Catalog, 2: Pages, 3: Font, then per page: Content + Page
    objects.push(String::new()); // placeholder catalog
    objects.push(String::new()); // placeholder pages
    objects.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_string(),
    );
    let mut page_ids = Vec::new();
    for chunk in chunks {
        let mut stream = String::from("BT /F1 10 Tf 50 800 Td 14 TL\n");
        for line in chunk {
            stream.push_str(&format!("({}) Tj T*\n", pdf_escape(line)));
        }
        stream.push_str("ET\n");
        let content_id = objects.len() + 1;
        objects.push(format!(
            "<< /Length {} >>\nstream\n{}endstream",
            stream.len(),
            stream
        ));
        let page_id = objects.len() + 1;
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {} 0 R >>",
            content_id
        ));
        page_ids.push(page_id);
    }
    let kids = page_ids
        .iter()
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    objects[0] = "<< /Type /Catalog /Pages 2 0 R >>".to_string();
    objects[1] = format!("<< /Type /Pages /Kids [{kids}] /Count {page_count} >>");

    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = vec![0usize];
    for (index, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.push_str(&format!("{} 0 obj\n{}\nendobj\n", index + 1, object));
    }
    let xref_pos = pdf.len();
    pdf.push_str(&format!("xref\n0 {}\n", objects.len() + 1));
    pdf.push_str("0000000000 65535 f \n");
    for offset in offsets.iter().skip(1) {
        pdf.push_str(&format!("{offset:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
        objects.len() + 1,
        xref_pos
    ));
    pdf.into_bytes()
}

pub fn incident_report_pdf(detail: &IncidentDetail) -> Vec<u8> {
    let incident = &detail.incident;
    let mut lines = vec![
        "Sentinel Ledger - Reporte de incidente".to_string(),
        format!("ID: {}", incident.id),
        format!("Titulo: {}", incident.title),
        format!(
            "Severidad: {} | Estado: {}",
            incident.severity, incident.status
        ),
        format!("Empresa: {}", incident.company_id),
        format!("Creado: {}", incident.created_at.to_rfc3339()),
        format!("Actualizado: {}", incident.updated_at.to_rfc3339()),
        format!(
            "Responsable: {}",
            incident.assignee_id.as_deref().unwrap_or("sin asignar")
        ),
        format!(
            "Etiquetas: {}",
            if incident.tags.is_empty() {
                "ninguna".to_string()
            } else {
                incident.tags.join(", ")
            }
        ),
        String::new(),
        "Resumen:".to_string(),
    ];
    for line in wrap_line(&incident.summary, 95) {
        lines.push(line);
    }
    lines.push(String::new());
    lines.push("Evidencias:".to_string());
    for evidence in &detail.evidences {
        lines.push(format!(
            "- [{}] {}: {}",
            evidence.id, evidence.description, evidence.content
        ));
    }
    lines.push(String::new());
    lines.push("Revisiones:".to_string());
    for review in &detail.reviews {
        lines.push(format!(
            "- {} {} ({}): {}",
            review.id, review.reviewer, review.status, review.notes
        ));
    }
    lines.push(String::new());
    lines.push("Decisiones:".to_string());
    for decision in &detail.decisions {
        lines.push(format!(
            "- {} {} por {}: {}",
            decision.id, decision.action, decision.author_name, decision.reason
        ));
    }
    lines.push(String::new());
    lines.push("Propuestas y aprobaciones:".to_string());
    for proposal in &detail.proposals {
        lines.push(format!(
            "- {} [{}]: {}",
            proposal.id, proposal.status, proposal.title
        ));
    }
    for approval in &detail.approval_decisions {
        lines.push(format!(
            "- {} {} por {}: {}",
            approval.id, approval.action, approval.author_name, approval.reason
        ));
    }
    lines.push(String::new());
    lines.push("Comentarios:".to_string());
    for comment in &detail.comments {
        lines.push(format!(
            "- {} ({}): {}",
            comment.author_name,
            comment.created_at.to_rfc3339(),
            comment.body
        ));
    }
    lines.push(String::new());
    lines.push("Adjuntos:".to_string());
    for attachment in &detail.attachments {
        lines.push(format!(
            "- {} ({} bytes, {})",
            attachment.filename, attachment.size_bytes, attachment.content_type
        ));
    }
    let expanded: Vec<String> = lines
        .into_iter()
        .flat_map(|line| {
            if line.starts_with("- ") {
                wrap_line(&line, 95)
            } else {
                vec![line]
            }
        })
        .collect();
    build_pdf(&expanded)
}
