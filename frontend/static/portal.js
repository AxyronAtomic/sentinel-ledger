const auth = window.SentinelAuth;
auth.bindLogout();

async function init() {
  try {
    auth.showUser(await auth.loadCurrentUser());
    const response = await auth.authFetch('/api/portal');
    if (!response.ok) {
      throw new Error(await auth.readError(response, 'No se pudo cargar el portal.'));
    }
    const data = await response.json();
    document.getElementById('company').innerHTML =
      '<p><strong>' + auth.escapeHtml(data.company.name) + '</strong> (' + auth.escapeHtml(data.company.id) + ')</p>';
    document.getElementById('user').innerHTML =
      '<p>' + auth.escapeHtml(data.user.name) + ' — rol operativo: ' + auth.escapeHtml(data.user.role) + '</p>';
    document.getElementById('subscriptions').innerHTML = data.subscriptions.length
      ? data.subscriptions.map(function (subscription) {
          return '<p><strong>' + auth.escapeHtml(subscription.plan) + '</strong> — ' +
            auth.escapeHtml(subscription.status) + ', ' + auth.escapeHtml(subscription.seats) +
            ' plazas, vence ' + auth.escapeHtml(auth.formatDate(subscription.expires_at)) + '</p>';
        }).join('')
      : '<p class="empty">Sin suscripción.</p>';
    document.getElementById('invoices').innerHTML = data.invoices.length
      ? data.invoices.map(function (invoice) {
          const amount = invoice.amount_usd === null ? 'Importe pendiente de definir' : 'USD ' + invoice.amount_usd;
          return '<p>' + auth.escapeHtml(invoice.id) + ' — ' + auth.escapeHtml(amount) + ' — ' + auth.escapeHtml(invoice.status) + '</p>';
        }).join('')
      : '<p class="empty">Sin facturas.</p>';
    document.getElementById('access').innerHTML = data.access_enabled
      ? '<p>El estado comercial permite entrar. Los permisos operativos siguen definidos por el rol.</p>'
      : '<p>El estado comercial no permite entrar. No se modificaron permisos operativos.</p>';
    if (data.user.role === 'administrador') {
      await loadUsers();
    }
  } catch (error) {
    document.getElementById('company').innerHTML =
      '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo cargar el portal.') + '</p>';
  }
}
init();


async function loadUsers() {
  const section = document.getElementById('users-section');
  const target = document.getElementById('users-list');
  section.hidden = false;
  const response = await auth.authFetch('/api/users');
  if (!response.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(response, 'No se pudieron cargar los usuarios.')) + '</p>';
    return;
  }
  const users = await response.json();
  const roles = ['lector', 'analista', 'aprobador', 'administrador'];
  target.innerHTML = '<table><thead><tr><th>Nombre</th><th>Correo</th><th>Rol</th><th>Acción</th></tr></thead><tbody>' +
    users.map(function (user) {
      const options = roles.map(function (role) {
        return '<option value="' + role + '"' + (user.role === role ? ' selected' : '') + '>' + role + '</option>';
      }).join('');
      return '<tr><td>' + auth.escapeHtml(user.name) + '</td><td>' + auth.escapeHtml(user.email) + '</td>' +
        '<td><select data-user-role="' + auth.escapeHtml(user.id) + '">' + options + '</select></td>' +
        '<td><button type="button" data-save-role="' + auth.escapeHtml(user.id) + '">Guardar</button></td></tr>';
    }).join('') + '</tbody></table><p id="users-message" class="small" role="status"></p>';
  target.addEventListener('click', async function (event) {
    const button = event.target.closest('[data-save-role]');
    if (!button) return;
    const userId = button.getAttribute('data-save-role');
    const select = target.querySelector('[data-user-role="' + userId + '"]');
    const message = document.getElementById('users-message');
    button.disabled = true;
    try {
      const res = await auth.authFetch('/api/users/' + encodeURIComponent(userId) + '/role', {
        method: 'PATCH',
        body: JSON.stringify({ role: select.value })
      });
      if (!res.ok) {
        throw new Error(await auth.readError(res, 'No se pudo actualizar el rol.'));
      }
      message.textContent = 'Rol actualizado.';
      message.className = 'success';
    } catch (error) {
      message.textContent = error.message || 'No se pudo actualizar el rol.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  });
}
