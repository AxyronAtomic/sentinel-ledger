const auth = window.SentinelAuth;
auth.bindLogout();
const container = document.getElementById('incidents-list');

function badge(value) {
  return String(value || '').replace(/_/g, '-').replace(/[^a-z0-9-]/gi, '');
}

function renderIncidents(data) {
  if (!Array.isArray(data) || data.length === 0) {
    container.innerHTML = '<p class="empty">No hay incidentes.</p>';
    return;
  }
  let html = '<table><thead><tr><th scope="col">ID</th><th scope="col">Título</th><th scope="col">Severidad</th><th scope="col">Estado</th><th scope="col">Empresa</th><th scope="col">Fecha</th></tr></thead><tbody>';
  for (const inc of data) {
    html += '<tr>' +
      '<td><a class="api-link" href="/incident/' + encodeURIComponent(inc.id) + '">' + auth.escapeHtml(inc.id) + '</a></td>' +
      '<td>' + auth.escapeHtml(inc.title) + '</td>' +
      '<td><span class="badge badge-' + badge(inc.severity) + '">' + auth.escapeHtml(inc.severity) + '</span></td>' +
      '<td><span class="badge badge-' + badge(inc.status) + '">' + auth.escapeHtml(inc.status) + '</span></td>' +
      '<td>' + auth.escapeHtml(inc.company_id) + '</td>' +
      '<td>' + auth.escapeHtml(auth.formatDate(inc.created_at)) + '</td>' +
      '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

const searchForm = document.getElementById('incident-search-form');
const searchClear = document.getElementById('search-clear');
searchForm.addEventListener('submit', async function (event) {
  event.preventDefault();
  const params = new URLSearchParams();
  const q = document.getElementById('search-q').value.trim();
  const status = document.getElementById('search-status').value;
  const severity = document.getElementById('search-severity').value;
  const tag = document.getElementById('search-tag').value.trim();
  if (q) params.set('q', q);
  if (status) params.set('status', status);
  if (severity) params.set('severity', severity);
  if (tag) params.set('tag', tag);
  try {
    const response = await auth.authFetch('/api/incidents/search?' + params.toString());
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo buscar.'));
    const data = await response.json();
    renderIncidents(data.items || []);
  } catch (error) {
    container.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo buscar.') + '</p>';
  }
});
searchClear.addEventListener('click', async function () {
  searchForm.reset();
  try {
    const response = await auth.authFetch('/api/incidents');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudieron cargar los incidentes.'));
    renderIncidents(await response.json());
  } catch (error) {
    container.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudieron cargar los incidentes.') + '</p>';
  }
});

const exportMessage = document.getElementById('export-message');
async function downloadExport(path, filename) {
  exportMessage.textContent = '';
  try {
    const response = await auth.authFetch(path);
    if (!response.ok) {
      throw new Error(await auth.readError(response, 'No se pudo exportar.'));
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    exportMessage.textContent = error.message || 'No se pudo exportar.';
  }
}
document.getElementById('export-csv').addEventListener('click', function () {
  downloadExport('/api/decisions/export.csv', 'sentinel-ledger-decisions.csv');
});
document.getElementById('export-xlsx').addEventListener('click', function () {
  downloadExport('/api/decisions/export.xlsx', 'sentinel-ledger-decisions.xlsx');
});

async function init() {
  try {
    auth.showUser(await auth.loadCurrentUser());
    const response = await auth.authFetch('/api/incidents');
    if (!response.ok) {
      throw new Error(await auth.readError(response, 'No se pudieron cargar los incidentes.'));
    }
    renderIncidents(await response.json());
  } catch (error) {
    container.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudieron cargar los incidentes.') + '</p>';
  }
}
init();
