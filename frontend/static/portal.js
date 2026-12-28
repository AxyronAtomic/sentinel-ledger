const auth = window.SentinelAuth;
auth.bindLogout();
let currentUser = null;

async function init() {
  try {
    currentUser = await auth.loadCurrentUser();
    auth.showUser(currentUser);
    const response = await auth.authFetch('/api/portal');
    if (!response.ok) {
      throw new Error(await auth.readError(response, 'No se pudo cargar el portal.'));
    }
    const data = await response.json();
    document.getElementById('company').innerHTML =
      '<p><strong>' + auth.escapeHtml(data.company.name) + '</strong> (' + auth.escapeHtml(data.company.id) + ')</p>';
    document.getElementById('user').innerHTML =
      '<p>' + auth.escapeHtml(data.user.name) + ' — rol operativo: ' + auth.escapeHtml(data.user.role) +
      (data.user.custom_role_id ? ' (rol personalizado)' : '') + '</p>';
    document.getElementById('subscriptions').innerHTML = data.subscriptions.length
      ? data.subscriptions.map(function (subscription) {
          return '<p><strong>' + auth.escapeHtml(subscription.plan) + '</strong> — ' +
            auth.escapeHtml(subscription.status) + ', ' + auth.escapeHtml(subscription.seats) +
            ' plazas, ciclo ' + auth.escapeHtml(subscription.billing_cycle || 'monthly') +
            (subscription.is_trial ? ' (prueba)' : '') +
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
    setupSecurity();
    if (currentUser.role === 'administrador') {
      setupBilling();
      await loadUsers();
      await loadInvitations();
      await loadCustomRoles();
      await loadExportSchedules();
      await loadWebhooks();
      await loadAudit();
      await loadAiUsage();
      setupAdminForms();
    }
  } catch (error) {
    document.getElementById('company').innerHTML =
      '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo cargar el portal.') + '</p>';
  }
}
init();

function setupSecurity() {
  const section = document.getElementById('security-section');
  section.hidden = false;
  const status = document.getElementById('twofa-status');
  status.textContent = currentUser.two_factor_enabled ? 'activado' : 'desactivado';
  const message = document.getElementById('twofa-message');
  document.getElementById('twofa-setup').onclick = async function () {
    message.textContent = '';
    message.className = 'small';
    try {
      const res = await auth.authFetch('/api/auth/2fa/setup', { method: 'POST', body: '{}' });
      if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo iniciar 2FA.'));
      const data = await res.json();
      document.getElementById('twofa-secret').textContent = data.secret;
      const uri = document.getElementById('twofa-uri');
      uri.href = data.otpauth_url;
      document.getElementById('twofa-setup-box').hidden = false;
      message.textContent = 'Escanea o agrega el secreto y confirma con un código.';
    } catch (error) {
      message.textContent = error.message || 'No se pudo iniciar 2FA.';
      message.className = 'error';
    }
  };
  document.getElementById('twofa-enable').onclick = async function () {
    try {
      const res = await auth.authFetch('/api/auth/2fa/enable', {
        method: 'POST',
        body: JSON.stringify({ code: document.getElementById('twofa-code').value })
      });
      if (!res.ok) throw new Error(await auth.readError(res, 'Código inválido.'));
      const data = await res.json();
      message.textContent = '2FA activado. Códigos de recuperación (guárdalos): ' + data.recovery_codes.join(', ');
      message.className = 'success';
      currentUser.two_factor_enabled = true;
      status.textContent = 'activado';
    } catch (error) {
      message.textContent = error.message || 'Código inválido.';
      message.className = 'error';
    }
  };
  document.getElementById('twofa-disable').onclick = async function () {
    try {
      const res = await auth.authFetch('/api/auth/2fa/disable', {
        method: 'POST',
        body: JSON.stringify({ code: document.getElementById('twofa-code').value })
      });
      if (!res.ok) throw new Error(await auth.readError(res, 'Código inválido.'));
      message.textContent = '2FA desactivado.';
      message.className = 'success';
      currentUser.two_factor_enabled = false;
      status.textContent = 'desactivado';
      document.getElementById('twofa-setup-box').hidden = true;
    } catch (error) {
      message.textContent = error.message || 'Código inválido.';
      message.className = 'error';
    }
  };
}

function setupBilling() {
  const section = document.getElementById('billing-section');
  const message = document.getElementById('billing-message');
  section.hidden = false;
  section.onclick = async function (event) {
    const planButton = event.target.closest('[data-checkout-plan]');
    if (planButton) {
      message.textContent = '';
      message.className = 'small';
      planButton.disabled = true;
      const plan = planButton.getAttribute('data-checkout-plan');
      const cycle = planButton.getAttribute('data-checkout-cycle');
      try {
        let res = await auth.authFetch('/api/billing/change-plan', {
          method: 'POST',
          body: JSON.stringify({ plan: plan, billing_cycle: cycle })
        });
        if (res.status === 409) {
          res = await auth.authFetch('/api/billing/checkout', {
            method: 'POST',
            body: JSON.stringify({ plan: plan, billing_cycle: cycle })
          });
        }
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo iniciar el cobro.'));
        const result = await res.json();
        if (result.url) {
          window.location.href = result.url;
          return;
        }
        message.textContent = 'Plan actualizado correctamente.';
        message.className = 'success';
        setTimeout(function () { window.location.reload(); }, 800);
      } catch (error) {
        message.textContent = error.message || 'No se pudo iniciar el cobro.';
        message.className = 'error';
      } finally {
        planButton.disabled = false;
      }
      return;
    }
    if (event.target.closest('#billing-portal')) {
      message.textContent = '';
      try {
        const res = await auth.authFetch('/api/billing/portal-session', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo abrir el portal de Stripe.'));
        const data = await res.json();
        window.location.href = data.url;
      } catch (error) {
        message.textContent = error.message || 'No se pudo abrir el portal de Stripe.';
        message.className = 'error';
      }
    }
  };
}

async function loadUsers() {
  const section = document.getElementById('users-section');
  const target = document.getElementById('users-list');
  section.hidden = false;
  const [usersRes, rolesRes] = await Promise.all([
    auth.authFetch('/api/users'),
    auth.authFetch('/api/custom-roles')
  ]);
  if (!usersRes.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(usersRes, 'No se pudieron cargar los usuarios.')) + '</p>';
    return;
  }
  const users = await usersRes.json();
  const customRoles = rolesRes.ok ? await rolesRes.json() : [];
  const roles = ['lector', 'analista', 'aprobador', 'administrador'];
  target.innerHTML = '<table><thead><tr><th>Nombre</th><th>Correo</th><th>Rol</th><th>Acción</th></tr></thead><tbody>' +
    users.map(function (user) {
      let options = roles.map(function (role) {
        return '<option value="' + role + '"' + (user.role === role && !user.custom_role_id ? ' selected' : '') + '>' + role + '</option>';
      }).join('');
      options += customRoles.map(function (role) {
        const value = 'custom:' + role.id;
        const selected = user.custom_role_id === role.id ? ' selected' : '';
        return '<option value="' + auth.escapeHtml(value) + '"' + selected + '>' +
          auth.escapeHtml(role.name) + ' (personalizado)</option>';
      }).join('');
      return '<tr><td>' + auth.escapeHtml(user.name) + '</td><td>' + auth.escapeHtml(user.email) + '</td>' +
        '<td><select data-user-role="' + auth.escapeHtml(user.id) + '">' + options + '</select></td>' +
        '<td><button type="button" data-save-role="' + auth.escapeHtml(user.id) + '">Guardar</button></td></tr>';
    }).join('') + '</tbody></table><p id="users-message" class="small" role="status"></p>';
  target.onclick = async function (event) {
    const button = event.target.closest('[data-save-role]');
    if (!button) return;
    const userId = button.getAttribute('data-save-role');
    const select = target.querySelector('[data-user-role="' + userId + '"]');
    const message = document.getElementById('users-message');
    const value = select.value;
    const payload = value.indexOf('custom:') === 0
      ? { custom_role_id: value.slice(7) }
      : { role: value };
    button.disabled = true;
    try {
      const res = await auth.authFetch('/api/users/' + encodeURIComponent(userId) + '/role', {
        method: 'PATCH',
        body: JSON.stringify(payload)
      });
      if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo actualizar el rol.'));
      message.textContent = 'Rol actualizado.';
      message.className = 'success';
      await loadAudit();
    } catch (error) {
      message.textContent = error.message || 'No se pudo actualizar el rol.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  };
}

async function loadCustomRoles() {
  const target = document.getElementById('custom-roles-list');
  const response = await auth.authFetch('/api/custom-roles');
  if (!response.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(response, 'No se pudieron cargar los roles.')) + '</p>';
    return;
  }
  const roles = await response.json();
  if (!roles.length) {
    target.innerHTML = '<p class="empty">Sin roles personalizados.</p>';
    return;
  }
  target.innerHTML = '<table><thead><tr><th>Nombre</th><th>Rol base</th><th>Permisos</th><th>Acción</th></tr></thead><tbody>' +
    roles.map(function (role) {
      return '<tr><td>' + auth.escapeHtml(role.name) + '</td><td>' + auth.escapeHtml(role.base_role) + '</td><td>' +
        auth.escapeHtml((role.permissions || []).join(', ')) + '</td><td>' +
        '<button type="button" class="danger" data-delete-custom-role="' + auth.escapeHtml(role.id) + '">Eliminar</button></td></tr>';
    }).join('') + '</tbody></table>';
  target.onclick = async function (event) {
    const button = event.target.closest('[data-delete-custom-role]');
    if (!button) return;
    const message = document.getElementById('custom-role-message');
    try {
      const res = await auth.authFetch('/api/custom-roles/' + encodeURIComponent(button.getAttribute('data-delete-custom-role')), { method: 'DELETE' });
      if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el rol.'));
      message.textContent = 'Rol eliminado.';
      message.className = 'success';
      await loadCustomRoles();
      await loadUsers();
    } catch (error) {
      message.textContent = error.message || 'No se pudo eliminar el rol.';
      message.className = 'error';
    }
  };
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

async function loadWebhooks() {
  const section = document.getElementById('webhooks-section');
  const target = document.getElementById('webhooks-list');
  section.hidden = false;
  const response = await auth.authFetch('/api/webhooks');
  if (!response.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(response, 'No se pudieron cargar los webhooks.')) + '</p>';
    return;
  }
  const endpoints = await response.json();
  if (!endpoints.length) {
    target.innerHTML = '<p class="empty">Sin webhooks.</p>';
    return;
  }
  target.innerHTML = '<table><thead><tr><th>URL</th><th>Eventos</th><th>Estado</th><th>Acciones</th></tr></thead><tbody>' +
    endpoints.map(function (endpoint) {
      return '<tr><td>' + auth.escapeHtml(endpoint.url) + '</td><td>' +
        auth.escapeHtml((endpoint.events || []).join(', ') || 'todos') + '</td><td>' +
        (endpoint.enabled ? 'activo' : 'inactivo') + '</td><td>' +
        '<button type="button" data-test-webhook="' + auth.escapeHtml(endpoint.id) + '">Probar</button> ' +
        '<button type="button" class="danger" data-delete-webhook="' + auth.escapeHtml(endpoint.id) + '">Eliminar</button></td></tr>';
    }).join('') + '</tbody></table>';
  target.onclick = async function (event) {
    const message = document.getElementById('webhook-message');
    const testButton = event.target.closest('[data-test-webhook]');
    const deleteButton = event.target.closest('[data-delete-webhook]');
    try {
      if (testButton) {
        const res = await auth.authFetch('/api/webhooks/' + encodeURIComponent(testButton.getAttribute('data-test-webhook')) + '/test', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo probar el webhook.'));
        const result = await res.json();
        message.textContent = 'Prueba: ' + result.status + (result.response_status ? ' (HTTP ' + result.response_status + ')' : '');
        message.className = result.status === 'delivered' ? 'success' : 'error';
      } else if (deleteButton) {
        const res = await auth.authFetch('/api/webhooks/' + encodeURIComponent(deleteButton.getAttribute('data-delete-webhook')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el webhook.'));
        await loadWebhooks();
      }
    } catch (error) {
      message.textContent = error.message || 'No se pudo completar la operación.';
      message.className = 'error';
    }
  };
}

async function loadAudit() {
  const section = document.getElementById('audit-section');
  const target = document.getElementById('audit-list');
  section.hidden = false;
  const response = await auth.authFetch('/api/audit-logs?limit=50');
  if (!response.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(response, 'No se pudo cargar la auditoría.')) + '</p>';
    return;
  }
  const logs = await response.json();
  target.innerHTML = logs.length
    ? '<table><thead><tr><th>Acción</th><th>Actor</th><th>Objetivo</th><th>Fecha</th></tr></thead><tbody>' +
      logs.map(function (log) {
        return '<tr><td>' + auth.escapeHtml(log.action) + '</td><td>' + auth.escapeHtml(log.actor_id || 'sistema') + '</td><td>' +
          auth.escapeHtml(log.target_type + ' ' + log.target_id) + '</td><td>' +
          auth.escapeHtml(auth.formatDate(log.created_at)) + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin eventos de auditoría.</p>';
}

async function loadAiUsage() {
  const section = document.getElementById('ai-section');
  const target = document.getElementById('ai-usage');
  section.hidden = false;
  const response = await auth.authFetch('/api/ai/usage');
  if (!response.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(response, 'No se pudo cargar el consumo de IA.')) + '</p>';
    return;
  }
  const data = await response.json();
  target.innerHTML = '<p><strong>Configurado:</strong> ' + (data.configured ? 'sí (' + auth.escapeHtml(data.model) + ')' : 'no (analista local)') + '</p>' +
    '<p><strong>Tokens este mes:</strong> ' + auth.escapeHtml(data.total_tokens) + ' / ' + auth.escapeHtml(data.monthly_token_budget) + '</p>' +
    '<p><strong>Costo estimado:</strong> USD ' + auth.escapeHtml(Number(data.cost_usd || 0).toFixed(4)) + '</p>' +
    '<p><strong>Últimas llamadas:</strong> ' + (data.recent || []).slice(0, 5).map(function (use) {
      return auth.escapeHtml(use.status + ' (' + use.input_tokens + '+' + use.output_tokens + ' tokens)');
    }).join(', ') + '</p>';
}

function setupAdminForms() {
  const inviteForm = document.getElementById('invite-user-form');
  if (inviteForm) {
    inviteForm.onsubmit = async function (event) {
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
        inviteForm.reset();
        await loadInvitations();
        await loadAudit();
      } catch (error) {
        message.textContent = error.message || 'No se pudo crear la invitación.';
        message.className = 'error';
      } finally {
        button.disabled = false;
      }
    };
  }
  const customRoleForm = document.getElementById('custom-role-form');
  if (customRoleForm) {
    customRoleForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('custom-role-message');
      const permissions = Array.from(document.querySelectorAll('input[name="role-perm"]:checked')).map(function (input) { return input.value; });
      try {
        const response = await auth.authFetch('/api/custom-roles', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('custom-role-name').value,
            base_role: document.getElementById('custom-role-base').value,
            permissions: permissions
          })
        });
        if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo crear el rol.'));
        message.textContent = 'Rol creado.';
        message.className = 'success';
        customRoleForm.reset();
        await loadCustomRoles();
        await loadUsers();
      } catch (error) {
        message.textContent = error.message || 'No se pudo crear el rol.';
        message.className = 'error';
      }
    };
  }
  const exportForm = document.getElementById('export-schedule-form');
  if (exportForm) {
    exportForm.onsubmit = async function (event) {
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
    };
  }
  const webhookForm = document.getElementById('webhook-form');
  if (webhookForm) {
    webhookForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('webhook-message');
      const events = document.getElementById('webhook-events').value.split(',').map(function (value) { return value.trim(); }).filter(Boolean);
      try {
        const response = await auth.authFetch('/api/webhooks', {
          method: 'POST',
          body: JSON.stringify({ url: document.getElementById('webhook-url').value, events: events })
        });
        if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo crear el webhook.'));
        const created = await response.json();
        message.textContent = 'Webhook creado. Secret (se muestra solo una vez): ' + created.secret;
        message.className = 'success';
        webhookForm.reset();
        await loadWebhooks();
        await loadAudit();
      } catch (error) {
        message.textContent = error.message || 'No se pudo crear el webhook.';
        message.className = 'error';
      }
    };
  }
  const exportCompanyButton = document.getElementById('export-company');
  if (exportCompanyButton) {
    exportCompanyButton.onclick = async function () {
      const message = document.getElementById('gdpr-message');
      try {
        const response = await auth.authFetch('/api/company/export');
        if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo exportar.'));
        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = 'sentinel-ledger-company-export.json';
        link.click();
        URL.revokeObjectURL(url);
      } catch (error) {
        message.textContent = error.message || 'No se pudo exportar.';
        message.className = 'error';
      }
    };
  }
  const deleteForm = document.getElementById('delete-company-form');
  if (deleteForm) {
    deleteForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('gdpr-message');
      const button = deleteForm.querySelector('button[type="submit"]');
      button.disabled = true;
      try {
        const response = await auth.authFetch('/api/company', {
          method: 'DELETE',
          body: JSON.stringify({
            password: document.getElementById('delete-company-password').value,
            confirm: document.getElementById('delete-company-confirm').value
          })
        });
        if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo eliminar la empresa.'));
        await auth.logout();
      } catch (error) {
        message.textContent = error.message || 'No se pudo eliminar la empresa.';
        message.className = 'error';
        button.disabled = false;
      }
    };
  }
}
