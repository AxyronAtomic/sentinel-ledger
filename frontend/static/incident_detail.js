const auth = window.SentinelAuth;
auth.bindLogout();
const detailTitle = document.getElementById('detail-title');
const detailBody = document.getElementById('detail-body');
const incidentId = decodeURIComponent(window.location.pathname.split('/').filter(Boolean).pop() || '');
let currentUser = null;

function badge(value) {
  return String(value || '').replace(/_/g, '-').replace(/[^a-z0-9-]/gi, '');
}

function evidenceTable(evidences) {
  if (!evidences.length) return '<p class="empty">Sin evidencias.</p>';
  return '<table><thead><tr><th>ID</th><th>Tipo</th><th>Descripción</th><th>Contenido</th></tr></thead><tbody>' +
    evidences.map(function (ev) {
      return '<tr><td>' + auth.escapeHtml(ev.id) + '</td><td>' + auth.escapeHtml(ev.kind) + '</td><td>' +
        auth.escapeHtml(ev.description) + '</td><td>' + auth.escapeHtml(ev.content) + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function reviewTable(reviews) {
  if (!reviews.length) return '<p class="empty">Sin revisiones.</p>';
  return '<table><thead><tr><th>ID</th><th>Revisor</th><th>Estado</th><th>Notas</th><th>Fecha</th></tr></thead><tbody>' +
    reviews.map(function (rv) {
      return '<tr><td>' + auth.escapeHtml(rv.id) + '</td><td>' + auth.escapeHtml(rv.reviewer) + '</td>' +
        '<td><span class="badge badge-' + badge(rv.status) + '">' + auth.escapeHtml(rv.status) + '</span></td>' +
        '<td>' + auth.escapeHtml(rv.notes) + '</td><td>' + auth.escapeHtml(auth.formatDate(rv.created_at)) + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function decisionTable(decisions) {
  if (!decisions.length) return '<p class="empty">Sin decisiones registradas.</p>';
  return '<table><thead><tr><th>ID</th><th>Acción</th><th>Motivo</th><th>Autor</th><th>Fecha</th><th>Evidencias</th></tr></thead><tbody>' +
    decisions.map(function (decision) {
      return '<tr><td>' + auth.escapeHtml(decision.id) + '</td><td>' + auth.escapeHtml(decision.action) + '</td><td>' +
        auth.escapeHtml(decision.reason) + '</td><td>' + auth.escapeHtml(decision.author_name) + '</td><td>' +
        auth.escapeHtml(auth.formatDate(decision.created_at)) + '</td><td>' +
        auth.escapeHtml((decision.evidence_ids || []).join(', ') || 'ninguna') + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function approvalTable(decisions) {
  if (!decisions.length) return '<p class="empty">Sin decisiones de aprobación.</p>';
  return '<table><thead><tr><th>ID</th><th>Propuesta</th><th>Acción</th><th>Motivo</th><th>Autor</th><th>Fecha</th></tr></thead><tbody>' +
    decisions.map(function (decision) {
      return '<tr><td>' + auth.escapeHtml(decision.id) + '</td><td>' + auth.escapeHtml(decision.proposal_id) + '</td><td>' +
        auth.escapeHtml(decision.action) + '</td><td>' + auth.escapeHtml(decision.reason) + '</td><td>' +
        auth.escapeHtml(decision.author_name) + '</td><td>' + auth.escapeHtml(auth.formatDate(decision.created_at)) + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function claimsList(claims, emptyText) {
  if (!claims.length) return '<p class="empty">' + auth.escapeHtml(emptyText) + '</p>';
  return claims.map(function (claim) {
    return '<p>' + auth.escapeHtml(claim.statement) +
      '<br/><span class="small">Evidencia: ' + auth.escapeHtml((claim.evidence_ids || []).join(', ') || 'ninguna') + '</span></p>';
  }).join('');
}

function proposalsHtml(proposals) {
  if (!proposals.length) return '<p class="empty">Sin propuestas.</p>';
  const canAdmin = currentUser && (currentUser.role === 'administrador' || currentUser.role === 'aprobador');
  return proposals.map(function (proposal) {
    const proposalId = auth.escapeHtml(proposal.id);
    let actions = '';
    if (canAdmin && proposal.status === 'pendiente') {
      actions = '<label>Motivo<br/><textarea id="approval-reason-' + proposalId + '" rows="2"></textarea></label>' +
        '<div class="actions">' +
        '<button type="button" data-proposal-action="aprobar" data-proposal-id="' + proposalId + '">Aprobar</button>' +
        '<button type="button" class="danger" data-proposal-action="rechazar" data-proposal-id="' + proposalId + '">Rechazar</button>' +
        '</div>';
    }
    return '<div class="card"><p><strong>' + auth.escapeHtml(proposal.title) + '</strong></p>' +
      '<p><strong>Alcance:</strong> ' + auth.escapeHtml(proposal.scope) + '</p>' +
      '<p><strong>Impacto esperado:</strong> ' + auth.escapeHtml(proposal.expected_impact) + '</p>' +
      '<p><strong>Estado:</strong> ' + auth.escapeHtml(proposal.status) + '</p>' +
      '<p><strong>Ejecución sobre equipos reales:</strong> ' + (proposal.execution_disabled ? 'Deshabilitada' : 'Habilitada') + '</p>' +
      actions + '</div>';
  }).join('');
}

function renderDetail(data) {
  detailTitle.textContent = data.incident.title;
  const sevBadge = 'badge-' + badge(data.incident.severity);
  const stBadge = 'badge-' + badge(data.incident.status);
  const evidenceOptions = data.evidences.map(function (ev) {
    return '<option value="' + auth.escapeHtml(ev.id) + '">' + auth.escapeHtml(ev.id) + ' — ' + auth.escapeHtml(ev.description) + '</option>';
  }).join('');
  detailBody.innerHTML =
    '<div class="card">' +
      '<p><strong>ID:</strong> ' + auth.escapeHtml(data.incident.id) + '</p>' +
      '<p><strong>Severidad:</strong> <span class="badge ' + sevBadge + '">' + auth.escapeHtml(data.incident.severity) + '</span></p>' +
      '<p><strong>Estado:</strong> <span class="badge ' + stBadge + '">' + auth.escapeHtml(data.incident.status) + '</span></p>' +
      '<p><strong>Empresa:</strong> ' + auth.escapeHtml(data.incident.company_id) + '</p>' +
      '<p><strong>Creado:</strong> ' + auth.escapeHtml(auth.formatDate(data.incident.created_at)) + '</p>' +
      '<p><strong>Resumen:</strong> ' + auth.escapeHtml(data.incident.summary) + '</p>' +
    '</div>' +
    '<h2>Evidencias</h2><div class="card">' + evidenceTable(data.evidences || []) + '</div>' +
    '<h2>Revisiones</h2><div class="card">' + reviewTable(data.reviews || []) + '</div>' +
    '<h2>Análisis del analista IA local</h2><div class="card">' +
      '<p><strong>Estado:</strong> ' + auth.escapeHtml(data.analysis.status) + '</p>' +
      '<p>' + auth.escapeHtml(data.analysis.summary) + '</p>' +
      '<h3>Hechos</h3>' + claimsList(data.analysis.facts || [], 'Sin hechos concluidos.') +
      '<h3>Hipótesis</h3>' + claimsList(data.analysis.hypotheses || [], 'Sin hipótesis disponibles.') +
      '<h3>Datos faltantes</h3>' +
      ((data.analysis.missing_data || []).length
        ? data.analysis.missing_data.map(function (claim) { return '<p>' + auth.escapeHtml(claim.statement) + '</p>'; }).join('')
        : '<p class="empty">No se registraron datos faltantes.</p>') +
    '</div>' +
    '<h2>Historial de decisiones</h2><div class="card" id="decisions-list">' + decisionTable(data.decisions || []) + '</div>' +
    '<h2>Propuestas de aprobación</h2><div class="card" id="proposals-list">' + proposalsHtml(data.proposals || []) + '</div>' +
    '<h2>Decisiones de aprobación</h2><div class="card">' + approvalTable(data.approval_decisions || []) + '</div>' +
    '<h2>Registrar decisión</h2><div class="card">' +
      '<label>Acción<select id="decision-action"><option value="confirmar">Confirmar</option><option value="descartar">Descartar</option></select></label>' +
      '<label>Motivo<br/><textarea id="decision-reason" rows="3"></textarea></label>' +
      '<label>Evidencias (selección múltiple)<select id="decision-evidence" multiple class="select-multi">' + evidenceOptions + '</select></label>' +
      '<div class="actions">' +
        '<button id="decision-submit" type="button">Registrar decisión</button>' +
        '<button id="decision-export" type="button" class="secondary">Exportar CSV</button>' +
        '<button id="decision-export-xlsx" type="button" class="secondary">Exportar Excel</button>' +
      '</div>' +
      '<p id="decision-result" class="small" role="status"></p>' +
    '</div>';
  document.getElementById('proposals-list').addEventListener('click', onProposalClick);
  const canWrite = currentUser && (currentUser.role === 'analista' || currentUser.role === 'administrador');
  const submitButton = document.getElementById('decision-submit');
  if (!canWrite) {
    submitButton.disabled = true;
    submitButton.title = 'Requiere rol analista o administrador';
  }
  submitButton.addEventListener('click', submitDecision);
  document.getElementById('decision-export').addEventListener('click', function () {
    exportDecisions('csv');
  });
  document.getElementById('decision-export-xlsx').addEventListener('click', function () {
    exportDecisions('xlsx');
  });
}

function setMessage(text, isError) {
  const target = document.getElementById('decision-result');
  if (!target) return;
  target.textContent = text;
  target.className = isError ? 'error' : 'success';
}

async function onProposalClick(event) {
  const button = event.target.closest('[data-proposal-action]');
  if (!button) return;
  const proposalId = button.getAttribute('data-proposal-id');
  const action = button.getAttribute('data-proposal-action');
  const reasonField = document.getElementById('approval-reason-' + proposalId);
  const reason = reasonField ? reasonField.value : '';
  button.disabled = true;
  try {
    const response = await auth.authFetch('/api/proposals/' + encodeURIComponent(proposalId) + '/decisions', {
      method: 'POST',
      body: JSON.stringify({ action: action, reason: reason })
    });
    if (!response.ok) {
      throw new Error(await auth.readError(response, 'No se pudo decidir la propuesta.'));
    }
    await loadIncident();
  } catch (error) {
    setMessage(error.message || 'No se pudo decidir la propuesta.', true);
    button.disabled = false;
  }
}

async function submitDecision() {
  const button = document.getElementById('decision-submit');
  const evidenceIds = Array.from(document.getElementById('decision-evidence').selectedOptions).map(function (option) { return option.value; });
  button.disabled = true;
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/decisions', {
      method: 'POST',
      body: JSON.stringify({
        action: document.getElementById('decision-action').value,
        reason: document.getElementById('decision-reason').value,
        evidence_ids: evidenceIds
      })
    });
    if (!response.ok) {
      throw new Error(await auth.readError(response, 'No se pudo registrar la decisión.'));
    }
    await loadIncident();
  } catch (error) {
    setMessage(error.message || 'No se pudo registrar la decisión.', true);
    button.disabled = false;
  }
}

async function exportDecisions(format) {
  const extension = format === 'xlsx' ? 'xlsx' : 'csv';
  try {
    const response = await auth.authFetch('/api/decisions/export.' + extension);
    if (!response.ok) {
      throw new Error(await auth.readError(response, 'No se pudo exportar.'));
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sentinel-ledger-decisions.' + extension;
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    setMessage(error.message || 'No se pudo exportar.', true);
  }
}

async function loadIncident() {
  const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId));
  if (response.status === 404) {
    detailTitle.textContent = 'Incidente no encontrado';
    detailBody.innerHTML = '<p class="empty">No existe el incidente o no tienes acceso a él.</p>';
    return;
  }
  if (!response.ok) {
    throw new Error(await auth.readError(response, 'No se pudo cargar el incidente.'));
  }
  renderDetail(await response.json());
}

async function init() {
  try {
    currentUser = await auth.loadCurrentUser();
    auth.showUser(currentUser);
    await loadIncident();
  } catch (error) {
    detailTitle.textContent = 'Error';
    detailBody.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo cargar el incidente.') + '</p>';
  }
}
init();
