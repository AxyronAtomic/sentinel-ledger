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
            ' plazas, ciclo ' + auth.escapeHtml(subscription.billing_cycle || 'monthly') +
            ', vence ' + auth.escapeHtml(auth.formatDate(subscription.expires_at)) + '</p>';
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
      setupBilling();
      await loadUsers();
      await loadInvitations();
      await loadExportSchedules();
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


function setupBilling() {
  const section = document.getElementById('billing-section');
  const message = document.getElementById('billing-message');
  section.hidden = false;
  section.addEventListener('click', async function (event) {
    const button = event.target.closest('[data-checkout-plan]');
    if (!button) return;
    message.textContent = '';
    message.className = 'small';
    button.disabled = true;
    try {
      const response = await auth.authFetch('/api/billing/checkout', {
        method: 'POST',
        body: JSON.stringify({
          plan: button.getAttribute('data-checkout-plan'),
          billing_cycle: button.getAttribute('data-checkout-cycle')
        })
      });
      if (!response.ok) {
        throw new Error(await auth.readError(response, 'No se pudo iniciar el checkout.'));
      }
      const result = await response.json();
      if (result.url) {
        window.location.href = result.url;
        return;
      }
      message.textContent = 'Sesión de checkout creada sin URL de pago.';
    } catch (error) {
      message.textContent = error.message || 'No se pudo iniciar el checkout.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  });
}

async function loadInvitations() {
  const target = document.getElementById('invitations-list');
  const response = await auth.authFetch('/api/users/invitations');
  if (!response.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(response, 'No se pudieron cargar las invitaciones.')) + '</p>';
    return;
  }
  const invitations = await response.json();
  if (!invitations.length) {
    target.innerHTML = '<p class="empty">Sin invitaciones.</p>';
    return;
  }
  target.innerHTML = '<table><thead><tr><th>Email</th><th>Rol</th><th>Estado</th><th>Vence</th><th>Acción</th></tr></thead><tbody>' +
    invitations.map(function (invitation) {
      const status = invitation.accepted_at ? 'aceptada' : (invitation.revoked_at ? 'revocada' : 'pendiente');
      const action = status === 'pendiente'
        ? '<button type="button" class="danger" data-revoke-invitation="' + auth.escapeHtml(invitation.id) + '">Revocar</button>'
        : '';
      return '<tr><td>' + auth.escapeHtml(invitation.email) + '</td><td>' + auth.escapeHtml(invitation.role) + '</td><td>' +
        auth.escapeHtml(status) + '</td><td>' + auth.escapeHtml(auth.formatDate(invitation.expires_at)) + '</td><td>' + action + '</td></tr>';
    }).join('') + '</tbody></table>';
  target.onclick = async function (event) {
    const button = event.target.closest('[data-revoke-invitation]');
    if (!button) return;
    button.disabled = true;
    try {
      const res = await auth.authFetch('/api/users/invitations/' + encodeURIComponent(button.getAttribute('data-revoke-invitation')), { method: 'DELETE' });
      if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo revocar.'));
      await loadInvitations();
    } catch (error) {
      document.getElementById('invite-user-message').textContent = error.message || 'No se pudo revocar.';
    }
  };
}

document.addEventListener('DOMContentLoaded', function () {
  const form = document.getElementById('invite-user-form');
  if (!form) return;
  form.addEventListener('submit', async function (event) {
    event.preventDefault();
    const message = document.getElementById('invite-user-message');
    const button = document.getElementById('invite-user-submit');
    message.textContent = '';
    message.className = 'small';
    button.disabled = true;
    try {
      const response = await auth.authFetch('/api/users/invitations', {
        method: 'POST',
        body: JSON.stringify({
          email: document.getElementById('invite-user-email').value,
          role: document.getElementById('invite-user-role').value
        })
      });
      if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo crear la invitación.'));
      const created = await response.json();
      message.textContent = 'Invitación creada. Comparte este enlace: ' + created.invite_url;
      message.className = 'success';
      form.reset();
      await loadInvitations();
    } catch (error) {
      message.textContent = error.message || 'No se pudo crear la invitación.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  });
});

async function loadExportSchedules() {
  const section = document.getElementById('exports-section');
  const target = document.getElementById('export-schedules-list');
  section.hidden = false;
  const response = await auth.authFetch('/api/exports/schedules');
  if (!response.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(response, 'No se pudieron cargar las programaciones.')) + '</p>';
    return;
  }
  const schedules = await response.json();
  if (!schedules.length) {
    target.innerHTML = '<p class="empty">Sin exportaciones programadas.</p>';
    return;
  }
  target.innerHTML = '<table><thead><tr><th>ID</th><th>Formato</th><th>Frecuencia</th><th>Próxima</th><th>Última</th><th>Acciones</th></tr></thead><tbody>' +
    schedules.map(function (schedule) {
      const id = auth.escapeHtml(schedule.id);
      return '<tr><td>' + id + '</td><td>' + auth.escapeHtml(schedule.format) + '</td><td>' +
        auth.escapeHtml(schedule.frequency) + '</td><td>' + auth.escapeHtml(auth.formatDate(schedule.next_run_at)) + '</td><td>' +
        auth.escapeHtml(schedule.last_run_at ? auth.formatDate(schedule.last_run_at) : 'nunca') + '</td><td>' +
        '<button type="button" data-run-export="' + id + '">Ejecutar ahora</button> ' +
        '<button type="button" data-export-runs="' + id + '">Descargas</button> ' +
        '<button type="button" class="danger" data-delete-export="' + id + '">Eliminar</button>' +
        '<div data-export-runs-list="' + id + '"></div></td></tr>';
    }).join('') + '</tbody></table>';
  target.onclick = async function (event) {
    const runButton = event.target.closest('[data-run-export]');
    const runsButton = event.target.closest('[data-export-runs]');
    const deleteButton = event.target.closest('[data-delete-export]');
    const message = document.getElementById('export-message');
    try {
      if (runButton) {
        runButton.disabled = true;
        const id = runButton.getAttribute('data-run-export');
        const res = await auth.authFetch('/api/exports/schedules/' + encodeURIComponent(id) + '/run', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo ejecutar la exportación.'));
        const result = await res.json();
        message.textContent = 'Exportación generada.';
        message.className = 'success';
        window.location.href = result.download_url;
        await loadExportSchedules();
      } else if (runsButton) {
        const id = runsButton.getAttribute('data-export-runs');
        const container = target.querySelector('[data-export-runs-list="' + id + '"]');
        const res = await auth.authFetch('/api/exports/schedules/' + encodeURIComponent(id) + '/runs');
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar las descargas.'));
        const runs = await res.json();
        container.innerHTML = runs.length
          ? runs.map(function (run) {
              return '<a href="/api/exports/runs/' + encodeURIComponent(run.id) + '/download">' +
                auth.escapeHtml(auth.formatDate(run.created_at)) + ' (' + auth.escapeHtml(run.format) + ')</a>';
            }).join('<br/>')
          : '<span class="small">Sin descargas.</span>';
      } else if (deleteButton) {
        const id = deleteButton.getAttribute('data-delete-export');
        const res = await auth.authFetch('/api/exports/schedules/' + encodeURIComponent(id), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar la programación.'));
        message.textContent = 'Programación eliminada.';
        message.className = 'success';
        await loadExportSchedules();
      }
    } catch (error) {
      message.textContent = error.message || 'No se pudo completar la operación.';
      message.className = 'error';
    }
  };
}

document.addEventListener('DOMContentLoaded', function () {
  const form = document.getElementById('export-schedule-form');
  if (!form) return;
  form.addEventListener('submit', async function (event) {
    event.preventDefault();
    const message = document.getElementById('export-message');
    const button = document.getElementById('export-schedule-submit');
    message.textContent = '';
    message.className = 'small';
    button.disabled = true;
    try {
      const response = await auth.authFetch('/api/exports/schedules', {
        method: 'POST',
        body: JSON.stringify({
          format: document.getElementById('export-format').value,
          frequency: document.getElementById('export-frequency').value
        })
      });
      if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo programar la exportación.'));
      message.textContent = 'Exportación programada.';
      message.className = 'success';
      await loadExportSchedules();
    } catch (error) {
      message.textContent = error.message || 'No se pudo programar la exportación.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  });
});
