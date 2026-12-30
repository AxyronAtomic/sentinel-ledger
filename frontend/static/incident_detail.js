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
  return '<table><thead><tr><th scope="col">ID</th><th scope="col">Tipo</th><th scope="col">Descripción</th><th scope="col">Contenido</th></tr></thead><tbody>' +
    evidences.map(function (ev) {
      return '<tr><td>' + auth.escapeHtml(ev.id) + '</td><td>' + auth.escapeHtml(ev.kind) + '</td><td>' +
        auth.escapeHtml(ev.description) + '</td><td>' + auth.escapeHtml(ev.content) + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function reviewTable(reviews) {
  if (!reviews.length) return '<p class="empty">Sin revisiones.</p>';
  return '<table><thead><tr><th scope="col">ID</th><th scope="col">Revisor</th><th scope="col">Estado</th><th scope="col">Notas</th><th scope="col">Fecha</th></tr></thead><tbody>' +
    reviews.map(function (rv) {
      return '<tr><td>' + auth.escapeHtml(rv.id) + '</td><td>' + auth.escapeHtml(rv.reviewer) + '</td>' +
        '<td><span class="badge badge-' + badge(rv.status) + '">' + auth.escapeHtml(rv.status) + '</span></td>' +
        '<td>' + auth.escapeHtml(rv.notes) + '</td><td>' + auth.escapeHtml(auth.formatDate(rv.created_at)) + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function decisionTable(decisions) {
  if (!decisions.length) return '<p class="empty">Sin decisiones registradas.</p>';
  return '<table><thead><tr><th scope="col">ID</th><th scope="col">Acción</th><th scope="col">Motivo</th><th scope="col">Autor</th><th scope="col">Fecha</th><th scope="col">Evidencias</th></tr></thead><tbody>' +
    decisions.map(function (decision) {
      return '<tr><td>' + auth.escapeHtml(decision.id) + '</td><td>' + auth.escapeHtml(decision.action) + '</td><td>' +
        auth.escapeHtml(decision.reason) + '</td><td>' + auth.escapeHtml(decision.author_name) + '</td><td>' +
        auth.escapeHtml(auth.formatDate(decision.created_at)) + '</td><td>' +
        auth.escapeHtml((decision.evidence_ids || []).join(', ') || 'ninguna') + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function approvalTable(decisions) {
  if (!decisions.length) return '<p class="empty">Sin decisiones de aprobación.</p>';
  return '<table><thead><tr><th scope="col">ID</th><th scope="col">Propuesta</th><th scope="col">Acción</th><th scope="col">Motivo</th><th scope="col">Autor</th><th scope="col">Fecha</th></tr></thead><tbody>' +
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

function commentsTable(comments) {
  if (!comments.length) return '<p class="empty">Sin comentarios.</p>';
  return '<table><thead><tr><th scope="col">Autor</th><th scope="col">Comentario</th><th scope="col">Fecha</th></tr></thead><tbody>' +
    comments.map(function (comment) {
      return '<tr><td>' + auth.escapeHtml(comment.author_name) + '</td><td>' + auth.escapeHtml(comment.body) +
        '</td><td>' + auth.escapeHtml(auth.formatDate(comment.created_at)) + '</td></tr>';
    }).join('') + '</tbody></table>';
}

function attachmentsTable(attachments) {
  if (!attachments.length) return '<p class="empty">Sin adjuntos.</p>';
  return '<table><thead><tr><th scope="col">Archivo</th><th scope="col">Tipo</th><th scope="col">Tamaño</th><th scope="col">Fecha</th></tr></thead><tbody>' +
    attachments.map(function (attachment) {
      return '<tr><td><a class="api-link" target="_blank" rel="noopener" href="/api/attachments/' +
        encodeURIComponent(attachment.id) + '">' + auth.escapeHtml(attachment.filename) + '</a></td><td>' +
        auth.escapeHtml(attachment.content_type) + '</td><td>' + auth.escapeHtml(attachment.size_bytes) +
        ' bytes</td><td>' + auth.escapeHtml(auth.formatDate(attachment.created_at)) + '</td></tr>';
    }).join('') + '</tbody></table>';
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
    return '<div class="card proposal-card"><p><strong>' + auth.escapeHtml(proposal.title) + '</strong></p>' +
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
  const metaItem = function (label, value) {
    return '<div class="detail-meta-item"><span class="meta-label">' + auth.escapeHtml(label) +
      '</span><span class="meta-value">' + value + '</span></div>';
  };
  detailBody.innerHTML =
    '<div class="card detail-summary">' +
      '<div class="detail-meta-grid">' +
        metaItem('ID', auth.escapeHtml(data.incident.id)) +
        metaItem('Severidad', '<span class="badge ' + sevBadge + '">' + auth.escapeHtml(data.incident.severity) + '</span>') +
        metaItem('Estado', '<span class="badge ' + stBadge + '">' + auth.escapeHtml(data.incident.status) + '</span>') +
        metaItem('Empresa', auth.escapeHtml(data.incident.company_id)) +
        metaItem('Responsable', auth.escapeHtml(data.incident.assignee_id || 'sin asignar')) +
        metaItem('Creado', auth.escapeHtml(auth.formatDate(data.incident.created_at))) +
        (data.incident.closed_at ? metaItem('Cerrado', auth.escapeHtml(auth.formatDate(data.incident.closed_at))) : '') +
        metaItem('Etiquetas', auth.escapeHtml((data.incident.tags || []).join(', ') || 'ninguna')) +
      '</div>' +
      '<div class="detail-summary-text"><strong>Resumen:</strong> ' + auth.escapeHtml(data.incident.summary) + '</div>' +
      '<div class="detail-verdict"><strong>Veredicto:</strong> ' + auth.escapeHtml(data.incident.verdict || 'indeterminado') +
      (data.incident.verdict_confidence ? ' <span class="badge">confianza ' + Number(data.incident.verdict_confidence).toFixed(2) + '</span>' : '') +
      (data.incident.quarantined ? ' <span class="badge badge-alta">cuarentena</span>' : '') + '</div>' +
      (data.incident.verdict_reason ? '<p class="small"><strong>Motivo:</strong> ' + auth.escapeHtml(data.incident.verdict_reason) + '</p>' : '') +
      '<div class="actions detail-actions"><button type="button" id="report-pdf" class="secondary">Descargar reporte PDF</button>' +
      '<button type="button" id="timeline-load" class="secondary">Ver línea de tiempo</button>' +
      '<button type="button" id="rag-load" class="secondary">Análisis con precedentes (RAG)</button>' +
      '<button type="button" id="related-load" class="secondary">Casos relacionados</button>' +
      '<button type="button" id="classify-now" class="secondary">Reevaluar veredicto</button>' +
      '<button type="button" id="containment-load" class="secondary">Acciones de contención</button></div>' +
    '</div>' +
    '<div id="timeline-box" class="card" hidden></div>' +
    '<div id="rag-box" class="card" hidden></div>' +
    '<div id="security-box" class="card" hidden></div>' +
    '<h2>Comentarios</h2><div class="card">' + commentsTable(data.comments || []) +
      '<label>Nuevo comentario<br/><textarea id="comment-body" rows="2"></textarea></label>' +
      '<div class="actions"><button type="button" id="comment-submit">Agregar comentario</button></div>' +
      '<p id="comment-result" class="small" role="status"></p></div>' +
    '<h2>Adjuntos</h2><div class="card">' + attachmentsTable(data.attachments || []) +
      '<label>Archivo (máx. 10 MB)<input type="file" id="attachment-file" /></label>' +
      '<div class="actions"><button type="button" id="attachment-upload">Subir adjunto</button></div>' +
      '<p id="attachment-result" class="small" role="status"></p></div>' +
    '<h2>Editar incidente</h2><div class="card">' +
      '<label>Título<input type="text" id="edit-title" value="' + auth.escapeHtml(data.incident.title) + '" /></label>' +
      '<label>Resumen<textarea id="edit-summary" rows="2">' + auth.escapeHtml(data.incident.summary) + '</textarea></label>' +
      '<label>Severidad<select id="edit-severity">' +
        ['alta','media','baja'].map(function (v) { return '<option value="' + v + '"' + (data.incident.severity === v ? ' selected' : '') + '>' + v + '</option>'; }).join('') +
      '</select></label>' +
      '<label>Estado<select id="edit-status">' +
        ['abierto','en_revision','cerrado'].map(function (v) { return '<option value="' + v + '"' + (data.incident.status === v ? ' selected' : '') + '>' + v + '</option>'; }).join('') +
      '</select></label>' +
      '<label>Responsable (ID de usuario)<input type="text" id="edit-assignee" value="' + auth.escapeHtml(data.incident.assignee_id || '') + '" /></label>' +
      '<label>Etiquetas separadas por coma<input type="text" id="edit-tags" value="' + auth.escapeHtml((data.incident.tags || []).join(', ')) + '" /></label>' +
      '<div class="actions"><button type="button" id="incident-update">Guardar cambios</button></div>' +
      '<p id="edit-result" class="small" role="status"></p></div>' +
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
  document.getElementById('comment-submit').addEventListener('click', submitComment);
  document.getElementById('attachment-upload').addEventListener('click', uploadAttachment);
  document.getElementById('incident-update').addEventListener('click', updateIncident);
  document.getElementById('report-pdf').addEventListener('click', downloadReportPdf);
  document.getElementById('timeline-load').addEventListener('click', loadTimeline);
  document.getElementById('rag-load').addEventListener('click', loadRagAnalysis);
  document.getElementById('related-load').addEventListener('click', loadRelated);
  document.getElementById('classify-now').addEventListener('click', classifyIncidentNow);
  document.getElementById('containment-load').addEventListener('click', loadContainment);
  const canWrite = currentUser && (currentUser.role === 'analista' || currentUser.role === 'administrador');
  const submitButton = document.getElementById('decision-submit');
  if (!canWrite) {
    submitButton.disabled = true;
    submitButton.title = 'Requiere rol analista o administrador';
    ['comment-submit', 'attachment-upload', 'incident-update', 'classify-now'].forEach(function (id) {
      const element = document.getElementById(id);
      if (element) element.disabled = true;
    });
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


async function submitComment() {
  const result = document.getElementById('comment-result');
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/comments', {
      method: 'POST',
      body: JSON.stringify({ body: document.getElementById('comment-body').value })
    });
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo agregar el comentario.'));
    await loadIncident();
  } catch (error) {
    result.textContent = error.message || 'No se pudo agregar el comentario.';
    result.className = 'error';
  }
}

async function uploadAttachment() {
  const result = document.getElementById('attachment-result');
  const input = document.getElementById('attachment-file');
  const file = input.files && input.files[0];
  if (!file) {
    result.textContent = 'Selecciona un archivo.';
    return;
  }
  try {
    const bytes = await file.arrayBuffer();
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/attachments', {
      method: 'POST',
      headers: {
        'Content-Type': file.type || 'application/octet-stream',
        'X-Filename': file.name
      },
      body: bytes
    });
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo subir el adjunto.'));
    await loadIncident();
  } catch (error) {
    result.textContent = error.message || 'No se pudo subir el adjunto.';
    result.className = 'error';
  }
}

async function updateIncident() {
  const result = document.getElementById('edit-result');
  const assignee = document.getElementById('edit-assignee').value.trim();
  const tags = document.getElementById('edit-tags').value.split(',').map(function (tag) { return tag.trim(); }).filter(Boolean);
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId), {
      method: 'PATCH',
      body: JSON.stringify({
        title: document.getElementById('edit-title').value,
        summary: document.getElementById('edit-summary').value,
        severity: document.getElementById('edit-severity').value,
        status: document.getElementById('edit-status').value,
        assignee_id: assignee || null,
        tags: tags
      })
    });
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo actualizar el incidente.'));
    await loadIncident();
  } catch (error) {
    result.textContent = error.message || 'No se pudo actualizar el incidente.';
    result.className = 'error';
  }
}

async function downloadReportPdf() {
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/report.pdf');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo generar el PDF.'));
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sentinel-ledger-' + incidentId + '.pdf';
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    setMessage(error.message || 'No se pudo generar el PDF.', true);
  }
}

async function loadTimeline() {
  const box = document.getElementById('timeline-box');
  box.hidden = false;
  box.innerHTML = '<p class="small">Cargando línea de tiempo...</p>';
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/timeline');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo cargar la línea de tiempo.'));
    const events = await response.json();
    box.innerHTML = events.length
      ? '<table><thead><tr><th scope="col">Fecha</th><th scope="col">Tipo</th><th scope="col">Detalle</th><th scope="col">Actor</th></tr></thead><tbody>' +
        events.map(function (event) {
          return '<tr><td>' + auth.escapeHtml(auth.formatDate(event.at)) + '</td><td>' +
            auth.escapeHtml(event.kind) + '</td><td>' + auth.escapeHtml(event.title) + '</td><td>' +
            auth.escapeHtml(event.actor || '') + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin eventos.</p>';
  } catch (error) {
    box.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo cargar la línea de tiempo.') + '</p>';
  }
}


async function loadRagAnalysis() {
  const box = document.getElementById('rag-box');
  box.hidden = false;
  box.innerHTML = '<p class="small">Analizando con precedentes...</p>';
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/analysis/rag', { method: 'POST', body: '{}' });
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo generar el análisis RAG.'));
    const data = await response.json();
    const analysis = data.analysis;
    box.innerHTML = '<h3>Análisis con precedentes</h3><p>' + auth.escapeHtml(analysis.summary) + '</p>' +
      '<p class="small">Documentos usados como contexto: ' + auth.escapeHtml(data.context_documents) +
      ' · Decisiones relacionadas: ' + auth.escapeHtml(data.related_decisions) + '</p>' +
      '<h4>Hechos</h4>' + claimsList(analysis.facts || [], 'Sin hechos.');
  } catch (error) {
    box.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo generar el análisis RAG.') + '</p>';
  }
}

async function loadRelated() {
  const box = document.getElementById('rag-box');
  box.hidden = false;
  box.innerHTML = '<p class="small">Buscando casos relacionados...</p>';
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/related');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudieron cargar los relacionados.'));
    const data = await response.json();
    const incidents = (data.related_incidents || []).map(function (item) {
      return '<li><a href="/incident/' + encodeURIComponent(item.incident_id) + '">' + auth.escapeHtml(item.incident_id) + '</a> — ' + auth.escapeHtml(item.title) + '</li>';
    }).join('');
    const decisions = (data.related_decisions || []).map(function (item) {
      return '<li>' + auth.escapeHtml(item.incident_id) + ' — ' + auth.escapeHtml(item.action) + ': ' + auth.escapeHtml(item.reason) + '</li>';
    }).join('');
    box.innerHTML = '<h3>Casos relacionados</h3><ul>' + (incidents || '<li>Ninguno</li>') + '</ul>' +
      '<h3>Decisiones históricas</h3><ul>' + (decisions || '<li>Ninguna</li>') + '</ul>';
  } catch (error) {
    box.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudieron cargar los relacionados.') + '</p>';
  }
}


async function classifyIncidentNow() {
  const box = document.getElementById('security-box');
  box.hidden = false;
  box.innerHTML = '<p class="small">Evaluando veredicto...</p>';
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/classify', { method: 'POST', body: '{}' });
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo clasificar el incidente.'));
    const data = await response.json();
    box.innerHTML = '<p><strong>Veredicto:</strong> ' + auth.escapeHtml(data.verdict) + ' (' +
      Number(data.confidence).toFixed(2) + ')</p><p>' + auth.escapeHtml(data.reason) + '</p>';
    await loadIncident();
  } catch (error) {
    box.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo clasificar el incidente.') + '</p>';
  }
}

async function loadContainment() {
  const box = document.getElementById('security-box');
  box.hidden = false;
  box.innerHTML = '<p class="small">Cargando acciones...</p>';
  try {
    const response = await auth.authFetch('/api/incidents/' + encodeURIComponent(incidentId) + '/containment');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudieron cargar las acciones.'));
    const actions = await response.json();
    box.innerHTML = actions.length
      ? '<table><thead><tr><th scope="col">Acción</th><th scope="col">Objetivo</th><th scope="col">Estado</th><th scope="col">Ejecutado por</th><th scope="col">Fecha</th></tr></thead><tbody>' +
        actions.map(function (action) {
          return '<tr><td>' + auth.escapeHtml(action.action_type) + '</td><td>' + auth.escapeHtml(action.target) + '</td><td>' +
            auth.escapeHtml(action.status) + '</td><td>' + auth.escapeHtml(action.executed_by) + '</td><td>' +
            auth.escapeHtml(auth.formatDate(action.created_at)) + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin acciones de contención.</p>';
  } catch (error) {
    box.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudieron cargar las acciones.') + '</p>';
  }
}
