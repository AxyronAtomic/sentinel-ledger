/* ------------------------------------------------------------------ */
/* HTML views                                                         */
/* ------------------------------------------------------------------ */

const CSS: &str = r#"
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f7fa; color: #1a1a1a; line-height: 1.5; }
header { background: #0f172a; color: #fff; padding: 1rem 2rem; }
header h1 { font-size: 1.25rem; letter-spacing: 0.05em; }
.container { max-width: 1000px; margin: 0 auto; padding: 1.5rem 1rem; }
nav { margin-bottom: 1.5rem; }
nav a { color: #2563eb; text-decoration: none; margin-right: 1.5rem; font-weight: 500; }
nav a:hover { text-decoration: underline; }
h2 { font-size: 1.125rem; margin-bottom: 0.75rem; color: #0f172a; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; box-shadow: 0 1px 2px rgba(0,0,0,0.04); }
.badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
.badge-alta { background: #fee2e2; color: #991b1b; }
.badge-media { background: #fef3c7; color: #92400e; }
.badge-abierto { background: #dbeafe; color: #1e40af; }
.badge-en_revision { background: #fce7f3; color: #9d174d; }
.badge-cerrado { background: #d1fae5; color: #065f46; }
table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
th, td { text-align: left; padding: 0.75rem; border-bottom: 1px solid #e2e8f0; }
th { font-size: 0.875rem; font-weight: 600; color: #64748b; }
tr:hover { background: #f8fafc; }
.empty { color: #64748b; font-style: italic; }
.small { font-size: 0.875rem; color: #64748b; }
.api-link { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.875rem; color: #2563eb; }
.api-link:hover { text-decoration: underline; }
"#;

const INCIDENTS_PAGE: &str = r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel Ledger — Incidentes</title>
<style>{CSS}</style>
</head>
<body>
<header><h1>Sentinel Ledger</h1></header>
<div class="container">
<nav>
<a href="/">Incidentes</a>
<a href="/api/evidences">Evidencias (JSON)</a>
<a href="/api/reviews">Revisiones (JSON)</a>
</nav>
<h2>Incidentes</h2>
<p class="small">Datos sintéticos de demo. Seleccione un incidente para ver su detalle, evidencias y revisiones pendientes.</p>
<div id="incidents-list" class="card">Cargando incidentes...</div>
<h2>API REST</h2>
<p class="small">Endpoints disponibles para integración:</p>
<ul>
<li><a class="api-link" href="/api/incidents">GET /api/incidents</a> — listado de incidentes</li>
<li><a class="api-link" href="/api/incidents/INC-001">GET /api/incidents/INC-001</a> — detalle con evidencias y revisiones</li>
<li><a class="api-link" href="/api/evidences">GET /api/evidences</a> — listado de evidencias</li>
<li><a class="api-link" href="/api/reviews">GET /api/reviews</a> — revisiones</li>
<li><a class="api-link" href="/api/reviews/pending">GET /api/reviews/pending</a> — revisiones pendientes</li>
<li><a class="api-link" href="/api/evaluation">GET /api/evaluation</a> — evaluación sintética reproducible</li>
</ul>
</div>
<script>
const data = {INCIDENTS_JSON};
const container = document.getElementById('incidents-list');
const tenantParams = window.location.search || '?company=ACME-001&user=USR-ACME-ANALYST';
if (!data || data.length === 0) {
  container.innerHTML = '<p class="empty">No hay incidentes.</p>';
} else {
  let html = '<table><thead><tr><th>ID</th><th>Título</th><th>Severidad</th><th>Estado</th><th>Empresa</th><th>Fecha</th></tr></thead><tbody>';
  for (const inc of data) {
    html += `<tr>
      <td><a href="/incident/${inc.id}${tenantParams}">${inc.id}</a></td>
      <td>${inc.title}</td>
      <td><span class="badge badge-${inc.severity}">${inc.severity}</span></td>
      <td><span class="badge badge-${inc.status.replace('_','-')}">${inc.status}</span></td>
      <td>${inc.company_id}</td>
      <td>${inc.created_at}</td>
    </tr>`;
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}
</script>
</body>
</html>"#;

const INCIDENT_DETAIL_PAGE: &str = r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel Ledger — Detalle del incidente</title>
<style>{CSS}</style>
</head>
<body>
<header><h1>Sentinel Ledger</h1></header>
<div class="container">
<nav>
<a href="/">← Volver a incidentes</a>
</nav>
<h2 id="detail-title">Cargando detalle...</h2>
<div id="detail-body" class="card">Cargando...</div>
</div>
<script>
const data = {DETAIL_JSON};
document.getElementById('detail-title').textContent = data.incident.title;
const sevBadge = 'badge-' + data.incident.severity;
const stBadge = 'badge-' + data.incident.status.replace('_','-');
document.getElementById('detail-body').innerHTML = `
<div class="card">
  <p><strong>ID:</strong> ${data.incident.id}</p>
  <p><strong>Severidad:</strong> <span class="badge ${sevBadge}">${data.incident.severity}</span></p>
  <p><strong>Estado:</strong> <span class="badge ${stBadge}">${data.incident.status}</span></p>
  <p><strong>Empresa:</strong> ${data.incident.company_id}</p>
  <p><strong>Creado:</strong> ${data.incident.created_at}</p>
  <p><strong>Resumen:</strong> ${data.incident.summary}</p>
</div>
<h2>Evidencias</h2>
<div class="card">
${data.evidences.length ? '<table><thead><tr><th>ID</th><th>Tipo</th><th>Descripción</th><th>Contenido</th></tr></thead><tbody>' + data.evidences.map(ev => `<tr><td>${ev.id}</td><td>${ev.kind}</td><td>${ev.description}</td><td>${ev.content}</td></tr>`).join('') + '</tbody></table>' : '<p class="empty">Sin evidencias.</p>'}
</div>
<h2>Revisiones</h2>
<div class="card">
${data.reviews.length ? '<table><thead><tr><th>ID</th><th>Revisor</th><th>Estado</th><th>Notas</th><th>Fecha</th></tr></thead><tbody>' + data.reviews.map(rv => `<tr><td>${rv.id}</td><td>${rv.reviewer}</td><td><span class="badge badge-${rv.status.replace('_','-')}">${rv.status}</span></td><td>${rv.notes}</td><td>${rv.created_at}</td></tr>`).join('') + '</tbody></table>' : '<p class="empty">Sin revisiones.</p>'}
</div>
<h2>Análisis del analista IA local</h2>
<div class="card">
  <p><strong>Estado:</strong> ${data.analysis.status}</p>
  <p>${data.analysis.summary}</p>
  <h3>Hechos</h3>
  ${data.analysis.facts.length ? data.analysis.facts.map(claim => `<p>${claim.statement}<br/><span class="small">Evidencia: ${claim.evidence_ids.join(', ') || 'ninguna'}</span></p>`).join('') : '<p class="empty">Sin hechos concluidos.</p>'}
  <h3>Hipótesis</h3>
  ${data.analysis.hypotheses.length ? data.analysis.hypotheses.map(claim => `<p>${claim.statement}<br/><span class="small">Evidencia: ${claim.evidence_ids.join(', ') || 'ninguna'}</span></p>`).join('') : '<p class="empty">Sin hipótesis disponibles.</p>'}
  <h3>Datos faltantes</h3>
  ${data.analysis.missing_data.length ? data.analysis.missing_data.map(claim => `<p>${claim.statement}</p>`).join('') : '<p class="empty">No se registraron datos faltantes.</p>'}
</div>
<h2>Historial de decisiones</h2>
<div class="card" id="decisions-list">
${data.decisions.length ? '<table><thead><tr><th>ID</th><th>Acción</th><th>Motivo</th><th>Autor</th><th>Fecha (epoch)</th><th>Evidencias</th></tr></thead><tbody>' + data.decisions.map(decision => `<tr><td>${decision.id}</td><td>${decision.action}</td><td>${decision.reason}</td><td>${decision.author_name}</td><td>${decision.created_at}</td><td>${decision.evidence_ids.join(', ') || 'ninguna'}</td></tr>`).join('') + '</tbody></table>' : '<p class="empty">Sin decisiones registradas.</p>'}
</div>
<h2>Propuestas de aprobación</h2>
<div class="card">
${data.proposals.length ? data.proposals.map(proposal => `<div class="card"><p><strong>${proposal.title}</strong></p><p><strong>Alcance:</strong> ${proposal.scope}</p><p><strong>Impacto esperado:</strong> ${proposal.expected_impact}</p><p><strong>Estado:</strong> ${proposal.status}</p><p><strong>Ejecución sobre equipos reales:</strong> ${proposal.execution_disabled ? 'Deshabilitada' : 'Habilitada'}</p><label>Motivo<br/><textarea id="approval-reason-${proposal.id}" rows="2" style="width:100%"></textarea></label><br/><button type="button" onclick="decideProposal('${proposal.id}','aprobar')">Aprobar</button> <button type="button" onclick="decideProposal('${proposal.id}','rechazar')">Rechazar</button></div>`).join('') : '<p class="empty">Sin propuestas.</p>'}
</div>
<h2>Decisiones de aprobación</h2>
<div class="card">
${data.approval_decisions.length ? '<table><thead><tr><th>ID</th><th>Propuesta</th><th>Acción</th><th>Motivo</th><th>Autor</th><th>Fecha</th></tr></thead><tbody>' + data.approval_decisions.map(decision => `<tr><td>${decision.id}</td><td>${decision.proposal_id}</td><td>${decision.action}</td><td>${decision.reason}</td><td>${decision.author_name}</td><td>${decision.created_at}</td></tr>`).join('') + '</tbody></table>' : '<p class="empty">Sin decisiones de aprobación.</p>'}
</div>
<h2>Registrar decisión sintética</h2>
<div class="card">
  <label>Acción
    <select id="decision-action"><option value="confirmar">Confirmar</option><option value="descartar">Descartar</option></select>
  </label>
  <label>Motivo<br/><textarea id="decision-reason" rows="3" style="width:100%"></textarea></label>
  <label>Evidencias
    <select id="decision-evidence" multiple style="width:100%">
      ${data.evidences.map(ev => `<option value="${ev.id}">${ev.id} — ${ev.description}</option>`).join('')}
    </select>
  </label>
  <button id="decision-submit" type="button">Registrar decisión</button>
  <button id="decision-export" type="button">Exportar CSV</button>
  <p id="decision-result" class="small"></p>
</div>
`;
const tenantParams = new URLSearchParams(window.location.search);
const tenantHeaders = {
  'Content-Type': 'application/json',
  'X-Sentinel-Company': tenantParams.get('company') || 'ACME-001',
  'X-Sentinel-User': tenantParams.get('user') || 'USR-ACME-ANALYST'
};
window.decideProposal = async (proposalId, action) => {
  const reason = document.getElementById('approval-reason-' + proposalId).value;
  const response = await fetch('/api/proposals/' + proposalId + '/decisions', {
    method: 'POST',
    headers: tenantHeaders,
    body: JSON.stringify({ action, reason })
  });
  document.getElementById('decision-result').textContent = response.ok
    ? 'Decisión de aprobación registrada localmente.'
    : 'No se pudo decidir: ' + await response.text();
  if (response.ok) window.location.reload();
};
document.getElementById('decision-submit').addEventListener('click', async () => {
  const evidenceIds = Array.from(document.getElementById('decision-evidence').selectedOptions).map(option => option.value);
  const response = await fetch(`/api/incidents/${data.incident.id}/decisions`, {
    method: 'POST',
    headers: tenantHeaders,
    body: JSON.stringify({
      action: document.getElementById('decision-action').value,
      reason: document.getElementById('decision-reason').value,
      evidence_ids: evidenceIds
    })
  });
  document.getElementById('decision-result').textContent = response.ok
    ? 'Decisión registrada localmente.'
    : 'No se pudo registrar: ' + await response.text();
  if (response.ok) window.location.reload();
});
document.getElementById('decision-export').addEventListener('click', async () => {
  const response = await fetch('/api/decisions/export.csv', { headers: tenantHeaders });
  if (!response.ok) {
    document.getElementById('decision-result').textContent = 'No se pudo exportar.';
    return;
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'sentinel-ledger-decisions.csv';
  link.click();
  URL.revokeObjectURL(url);
});
</script>
</body>
</html>"#;

fn render_page(template: &str, css: &str, data_json: &str) -> String {
    template
        .replace("{CSS}", css)
        .replace("{INCIDENTS_JSON}", data_json)
        .replace("{DETAIL_JSON}", data_json)
}

pub fn incidents_page(incidents_json: &str) -> String {
    render_page(INCIDENTS_PAGE, CSS, incidents_json)
}

pub fn incident_detail_page(detail_json: &str) -> String {
    render_page(INCIDENT_DETAIL_PAGE, CSS, detail_json)
}

const CUSTOMER_PORTAL_PAGE: &str = r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Portal del cliente — Sentinel Ledger</title>
<style>{CSS}</style>
</head>
<body>
<header><h1>Portal del cliente</h1></header>
<div class="container">
<nav><a href="{SENTINEL_URL}">Entrar a Sentinel Ledger</a></nav>
<h2>Empresa</h2>
<div class="card" id="company"></div>
<h2>Usuario</h2>
<div class="card" id="user"></div>
<h2>Plan y plazas</h2>
<div class="card" id="subscriptions"></div>
<h2>Facturas</h2>
<div class="card" id="invoices"></div>
<h2>Estado de acceso</h2>
<div class="card" id="access"></div>
</div>
<script>
const data = {PORTAL_JSON};
document.getElementById('company').innerHTML = `<p><strong>${data.company.name}</strong> (${data.company.id})</p>`;
document.getElementById('user').innerHTML = `<p>${data.user.name} — rol operativo: ${data.user.role}</p>`;
document.getElementById('subscriptions').innerHTML = data.subscriptions.length
  ? data.subscriptions.map(subscription => `<p><strong>${subscription.plan}</strong> — ${subscription.status}, ${subscription.seats} plazas, vence ${subscription.expires_at}</p>`).join('')
  : '<p class="empty">Sin suscripción.</p>';
document.getElementById('invoices').innerHTML = data.invoices.length
  ? data.invoices.map(invoice => `<p>${invoice.id} — USD ${invoice.amount_usd} — ${invoice.status}</p>`).join('')
  : '<p class="empty">Sin facturas.</p>';
document.getElementById('access').innerHTML = data.access_enabled
  ? '<p>El estado comercial permite entrar. Los permisos operativos siguen definidos por el rol.</p>'
  : '<p>El estado comercial no permite entrar. No se modificaron permisos operativos.</p>';
</script>
</body>
</html>"#;

pub fn customer_portal_page(portal_json: &str) -> String {
    let sentinel_url = portal_json
        .find("\"sentinel_url\":\"")
        .and_then(|start| {
            let value = &portal_json[start + 16..];
            value.find('"').map(|end| value[..end].to_string())
        })
        .unwrap_or_else(|| "/".to_string());
    CUSTOMER_PORTAL_PAGE
        .replace("{CSS}", CSS)
        .replace("{PORTAL_JSON}", portal_json)
        .replace("{SENTINEL_URL}", &sentinel_url)
}
