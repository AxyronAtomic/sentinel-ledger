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
      await loadAnalytics();
      await loadReports();
      await loadNotifications();
      await loadRules();
      await loadTemplates();
      await loadAiSettings();
      await loadSecurityAdmin();
      await loadSocPanel();
      setupAdminForms();
      setupGapForms();
      setupSecurityAdminForms();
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


async function loadAnalytics() {
  const section = document.getElementById('analytics-section');
  const target = document.getElementById('analytics-overview');
  if (!section || !target) return;
  section.hidden = false;
  const res = await auth.authFetch('/api/analytics/overview');
  if (!res.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(res, 'No se pudo cargar el panel.')) + '</p>';
    return;
  }
  const data = await res.json();
  const statuses = Object.keys(data.incidents_by_status || {}).map(function (key) {
    return key + ': ' + data.incidents_by_status[key];
  }).join(', ') || 'sin datos';
  target.innerHTML =
    '<p><strong>Incidentes por estado:</strong> ' + auth.escapeHtml(statuses) + '</p>' +
    '<p><strong>Decisiones:</strong> ' + auth.escapeHtml(data.decisions_total) + '</p>' +
    '<p><strong>Revisiones pendientes:</strong> ' + auth.escapeHtml(data.pending_reviews) + '</p>' +
    '<p><strong>SLA vencidos:</strong> ' + auth.escapeHtml(data.overdue_sla) + '</p>' +
    '<p><strong>Usuarios activos:</strong> ' + auth.escapeHtml(data.active_users) + '</p>' +
    '<p><strong>Almacenamiento:</strong> ' + auth.escapeHtml(data.storage_bytes) + ' bytes</p>' +
    '<p><strong>IA del mes:</strong> ' + auth.escapeHtml(data.ai_tokens_month) + ' tokens / USD ' + auth.escapeHtml(Number(data.ai_cost_usd_month || 0).toFixed(4)) + '</p>';
}

async function loadReports() {
  const section = document.getElementById('reports-section');
  const target = document.getElementById('report-schedules-list');
  if (!section || !target) return;
  section.hidden = false;
  const res = await auth.authFetch('/api/reports/schedules');
  if (!res.ok) {
    target.innerHTML = '<p class="error">' + auth.escapeHtml(await auth.readError(res, 'No se pudieron cargar los reportes.')) + '</p>';
    return;
  }
  const schedules = await res.json();
  if (!schedules.length) {
    target.innerHTML = '<p class="empty">Sin reportes programados.</p>';
    return;
  }
  target.innerHTML = '<table><thead><tr><th>Frecuencia</th><th>Destinatario</th><th>Próximo</th><th>Acciones</th></tr></thead><tbody>' +
    schedules.map(function (schedule) {
      const id = auth.escapeHtml(schedule.id);
      return '<tr><td>' + auth.escapeHtml(schedule.frequency) + '</td><td>' + auth.escapeHtml(schedule.recipient_email) +
        '</td><td>' + auth.escapeHtml(auth.formatDate(schedule.next_run_at)) + '</td><td>' +
        '<button type="button" data-run-report="' + id + '">Enviar ahora</button> ' +
        '<button type="button" class="danger" data-delete-report="' + id + '">Eliminar</button></td></tr>';
    }).join('') + '</tbody></table>';
  target.onclick = async function (event) {
    const run = event.target.closest('[data-run-report]');
    const del = event.target.closest('[data-delete-report]');
    const message = document.getElementById('report-message');
    try {
      if (run) {
        const res = await auth.authFetch('/api/reports/schedules/' + encodeURIComponent(run.getAttribute('data-run-report')) + '/run', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo enviar el reporte.'));
        message.textContent = 'Reporte enviado.';
        message.className = 'success';
        await loadReports();
      } else if (del) {
        const res = await auth.authFetch('/api/reports/schedules/' + encodeURIComponent(del.getAttribute('data-delete-report')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar.'));
        await loadReports();
      }
    } catch (error) {
      message.textContent = error.message || 'No se pudo completar la operación.';
      message.className = 'error';
    }
  };
}

async function loadNotifications() {
  const section = document.getElementById('notifications-section');
  const target = document.getElementById('notifications-list');
  if (!section || !target) return;
  section.hidden = false;
  const res = await auth.authFetch('/api/notification-channels');
  if (!res.ok) return;
  const channels = await res.json();
  target.innerHTML = channels.length
    ? '<table><thead><tr><th>Canal</th><th>Destino</th><th>Eventos</th><th>Acciones</th></tr></thead><tbody>' +
      channels.map(function (channel) {
        const id = auth.escapeHtml(channel.id);
        return '<tr><td>' + auth.escapeHtml(channel.kind) + '</td><td>' + auth.escapeHtml(channel.destination) + '</td><td>' +
          auth.escapeHtml((channel.events || []).join(', ') || 'todos') + '</td><td>' +
          '<button type="button" data-test-channel="' + id + '">Probar</button> ' +
          '<button type="button" class="danger" data-delete-channel="' + id + '">Eliminar</button></td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin canales.</p>';
  target.onclick = async function (event) {
    const message = document.getElementById('notification-message');
    const test = event.target.closest('[data-test-channel]');
    const del = event.target.closest('[data-delete-channel]');
    try {
      if (test) {
        const res = await auth.authFetch('/api/notification-channels/' + encodeURIComponent(test.getAttribute('data-test-channel')) + '/test', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo probar el canal.'));
        const data = await res.json();
        message.textContent = 'Resultado: ' + data.status;
        message.className = data.status === 'delivered' ? 'success' : 'error';
      } else if (del) {
        const res = await auth.authFetch('/api/notification-channels/' + encodeURIComponent(del.getAttribute('data-delete-channel')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el canal.'));
        await loadNotifications();
      }
    } catch (error) {
      message.textContent = error.message || 'No se pudo completar la operación.';
      message.className = 'error';
    }
  };
}

async function loadRules() {
  const section = document.getElementById('rules-section');
  const target = document.getElementById('rules-list');
  if (!section || !target) return;
  section.hidden = false;
  const res = await auth.authFetch('/api/ingest-rules');
  if (!res.ok) return;
  const rules = await res.json();
  target.innerHTML = rules.length
    ? '<table><thead><tr><th>Nombre</th><th>Fuente</th><th>Título contiene</th><th>Severidad</th><th>Etiquetas</th><th>Acción</th></tr></thead><tbody>' +
      rules.map(function (rule) {
        return '<tr><td>' + auth.escapeHtml(rule.name) + '</td><td>' + auth.escapeHtml(rule.source || 'cualquiera') + '</td><td>' +
          auth.escapeHtml(rule.title_contains || '-') + '</td><td>' + auth.escapeHtml(rule.severity_override || '-') + '</td><td>' +
          auth.escapeHtml((rule.tags || []).join(', ')) + '</td><td>' +
          '<button type="button" class="danger" data-delete-rule="' + auth.escapeHtml(rule.id) + '">Eliminar</button></td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin reglas.</p>';
  target.onclick = async function (event) {
    const del = event.target.closest('[data-delete-rule]');
    if (!del) return;
    const res = await auth.authFetch('/api/ingest-rules/' + encodeURIComponent(del.getAttribute('data-delete-rule')), { method: 'DELETE' });
    if (res.ok) await loadRules();
  };
}

async function loadTemplates() {
  const section = document.getElementById('templates-section');
  const target = document.getElementById('templates-list');
  if (!section || !target) return;
  section.hidden = false;
  const res = await auth.authFetch('/api/case-templates');
  if (!res.ok) return;
  const templates = await res.json();
  target.innerHTML = templates.length
    ? '<table><thead><tr><th>Nombre</th><th>Prefijo</th><th>Severidad</th><th>Etiquetas</th><th>Acción</th></tr></thead><tbody>' +
      templates.map(function (template) {
        return '<tr><td>' + auth.escapeHtml(template.name) + '</td><td>' + auth.escapeHtml(template.title_prefix) + '</td><td>' +
          auth.escapeHtml(template.default_severity) + '</td><td>' + auth.escapeHtml((template.default_tags || []).join(', ')) + '</td><td>' +
          '<button type="button" class="danger" data-delete-template="' + auth.escapeHtml(template.id) + '">Eliminar</button></td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin plantillas.</p>';
  target.onclick = async function (event) {
    const del = event.target.closest('[data-delete-template]');
    if (!del) return;
    const res = await auth.authFetch('/api/case-templates/' + encodeURIComponent(del.getAttribute('data-delete-template')), { method: 'DELETE' });
    if (res.ok) await loadTemplates();
  };
}

function setupGapForms() {
  const reportForm = document.getElementById('report-schedule-form');
  if (reportForm) {
    reportForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('report-message');
      try {
        const res = await auth.authFetch('/api/reports/schedules', {
          method: 'POST',
          body: JSON.stringify({
            frequency: document.getElementById('report-frequency').value,
            recipient_email: document.getElementById('report-email').value
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo programar el reporte.'));
        message.textContent = 'Reporte programado.';
        message.className = 'success';
        reportForm.reset();
        await loadReports();
      } catch (error) {
        message.textContent = error.message || 'No se pudo programar el reporte.';
        message.className = 'error';
      }
    };
  }
  const notificationForm = document.getElementById('notification-form');
  if (notificationForm) {
    notificationForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('notification-message');
      const events = document.getElementById('notification-events').value.split(',').map(function (value) { return value.trim(); }).filter(Boolean);
      try {
        const res = await auth.authFetch('/api/notification-channels', {
          method: 'POST',
          body: JSON.stringify({
            kind: document.getElementById('notification-kind').value,
            destination: document.getElementById('notification-destination').value,
            events: events
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear el canal.'));
        message.textContent = 'Canal creado.';
        message.className = 'success';
        notificationForm.reset();
        await loadNotifications();
      } catch (error) {
        message.textContent = error.message || 'No se pudo crear el canal.';
        message.className = 'error';
      }
    };
  }
  const ruleForm = document.getElementById('ingest-rule-form');
  if (ruleForm) {
    ruleForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('rule-message');
      const tags = document.getElementById('rule-tags').value.split(',').map(function (value) { return value.trim(); }).filter(Boolean);
      try {
        const res = await auth.authFetch('/api/ingest-rules', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('rule-name').value,
            source: document.getElementById('rule-source').value,
            title_contains: document.getElementById('rule-title').value,
            severity_override: document.getElementById('rule-severity').value,
            tags: tags
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear la regla.'));
        message.textContent = 'Regla creada.';
        message.className = 'success';
        ruleForm.reset();
        await loadRules();
      } catch (error) {
        message.textContent = error.message || 'No se pudo crear la regla.';
        message.className = 'error';
      }
    };
  }
  const templateForm = document.getElementById('template-form');
  if (templateForm) {
    templateForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('template-message');
      const tags = document.getElementById('template-tags').value.split(',').map(function (value) { return value.trim(); }).filter(Boolean);
      try {
        const res = await auth.authFetch('/api/case-templates', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('template-name').value,
            title_prefix: document.getElementById('template-prefix').value,
            default_severity: document.getElementById('template-severity').value,
            default_tags: tags
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear la plantilla.'));
        message.textContent = 'Plantilla creada.';
        message.className = 'success';
        templateForm.reset();
        await loadTemplates();
      } catch (error) {
        message.textContent = error.message || 'No se pudo crear la plantilla.';
        message.className = 'error';
      }
    };
  }
}


async function loadAiSettings() {
  const message = document.getElementById('ai-settings-message');
  if (!message) return;
  try {
    const [settingsRes, pricingRes] = await Promise.all([
      auth.authFetch('/api/ai/settings'),
      auth.authFetch('/api/ai/pricing')
    ]);
    if (settingsRes.ok) {
      const settings = await settingsRes.json();
      document.getElementById('ai-mode').value = settings.mode || 'local';
      document.getElementById('ai-base-url').value = settings.base_url || '';
      document.getElementById('ai-model').value = settings.model || '';
      document.getElementById('ai-embedding-model').value = settings.embedding_model || '';
      document.getElementById('ai-budget').value = settings.monthly_token_budget || 100000;
      document.getElementById('ai-addon-toggle').textContent = settings.ai_platform_addon
        ? 'Desactivar addon IA gestionada'
        : 'Activar addon IA gestionada (+USD 49/mes)';
      message.textContent = 'Modo actual: ' + settings.mode + ' · addon plataforma: ' +
        (settings.ai_platform_addon ? 'activo' : 'inactivo') + ' · plan: ' + settings.plan;
    }
    if (pricingRes.ok) {
      const pricing = await pricingRes.json();
      document.getElementById('ai-pricing').textContent =
        'Precios: local USD 0 · BYO USD 0 (pagas tu proveedor) · IA gestionada plataforma USD ' +
        pricing.platform_addon_price_usd + '/mes.';
    }
  } catch (_error) {}
}

async function loadSecurityAdmin() {
  const section = document.getElementById('security-admin-section');
  if (!section) return;
  section.hidden = false;
  try {
    const policyRes = await auth.authFetch('/api/security/policy');
    if (policyRes.ok) {
      const policy = await policyRes.json();
      document.getElementById('security-mode').value = policy.mode || 'enforce';
      document.getElementById('security-auto-block').checked = policy.auto_block_ips !== false;
      document.getElementById('security-auto-disable').checked = !!policy.auto_disable_users;
    }
    const blockedRes = await auth.authFetch('/api/security/blocked');
    const target = document.getElementById('security-blocked-list');
    if (blockedRes.ok) {
      const blocked = await blockedRes.json();
      target.innerHTML = blocked.length
        ? '<table><thead><tr><th>Tipo</th><th>Valor</th><th>Motivo</th><th>Activo</th><th>Acción</th></tr></thead><tbody>' +
          blocked.map(function (item) {
            return '<tr><td>' + auth.escapeHtml(item.kind) + '</td><td>' + auth.escapeHtml(item.value) + '</td><td>' +
              auth.escapeHtml(item.reason || '') + '</td><td>' + (item.active ? 'sí' : 'no') + '</td><td>' +
              (item.active ? '<button type="button" data-unblock="' + auth.escapeHtml(item.id) + '">Desbloquear</button>' : '') +
              '</td></tr>';
          }).join('') + '</tbody></table>'
        : '<p class="empty">Sin bloqueos.</p>';
      target.onclick = async function (event) {
        const button = event.target.closest('[data-unblock]');
        if (!button) return;
        const res = await auth.authFetch('/api/security/blocked/' + encodeURIComponent(button.getAttribute('data-unblock')), { method: 'DELETE' });
        if (res.ok) await loadSecurityAdmin();
      };
    }
    const eventsRes = await auth.authFetch('/api/security/events');
    const eventsTarget = document.getElementById('security-events-list');
    if (eventsRes.ok) {
      const events = await eventsRes.json();
      eventsTarget.innerHTML = events.length
        ? '<table><thead><tr><th>Evento</th><th>IP</th><th>Ruta</th><th>Procesado</th><th>Fecha</th></tr></thead><tbody>' +
          events.slice(0, 30).map(function (item) {
            return '<tr><td>' + auth.escapeHtml(item.event_type) + '</td><td>' + auth.escapeHtml(item.ip) + '</td><td>' +
              auth.escapeHtml(item.path) + '</td><td>' + (item.processed_at ? 'sí' : 'no') + '</td><td>' +
              auth.escapeHtml(auth.formatDate(item.created_at)) + '</td></tr>';
          }).join('') + '</tbody></table>'
        : '<p class="empty">Sin eventos.</p>';
    }
  } catch (_error) {}
}

function setupSecurityAdminForms() {
  const aiForm = document.getElementById('ai-settings-form');
  if (aiForm) {
    aiForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('ai-settings-message');
      const payload = {
        mode: document.getElementById('ai-mode').value,
        base_url: document.getElementById('ai-base-url').value || null,
        model: document.getElementById('ai-model').value || null,
        embedding_model: document.getElementById('ai-embedding-model').value || null,
        monthly_token_budget: Number(document.getElementById('ai-budget').value) || 100000
      };
      const apiKey = document.getElementById('ai-api-key').value.trim();
      if (apiKey) payload.api_key = apiKey;
      try {
        const res = await auth.authFetch('/api/ai/settings', { method: 'PUT', body: JSON.stringify(payload) });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo guardar la configuración de IA.'));
        message.textContent = 'Configuración de IA guardada.';
        message.className = 'success';
        document.getElementById('ai-api-key').value = '';
        await loadAiSettings();
      } catch (error) {
        message.textContent = error.message || 'No se pudo guardar la configuración de IA.';
        message.className = 'error';
      }
    };
  }
  const addon = document.getElementById('ai-addon-toggle');
  if (addon) {
    addon.onclick = async function () {
      const message = document.getElementById('ai-settings-message');
      const enable = !addon.textContent.startsWith('Desactivar');
      try {
        const res = await auth.authFetch('/api/billing/ai-addon', { method: 'POST', body: JSON.stringify({ enabled: enable }) });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo cambiar el addon.'));
        const result = await res.json();
        message.textContent = enable
          ? 'Addon activado. Factura pendiente: ' + (result.invoice_id || 'creada')
          : 'Addon desactivado.';
        message.className = 'success';
        await loadAiSettings();
      } catch (error) {
        message.textContent = error.message || 'No se pudo cambiar el addon.';
        message.className = 'error';
      }
    };
  }
  const policyForm = document.getElementById('security-policy-form');
  if (policyForm) {
    policyForm.onsubmit = async function (event) {
      event.preventDefault();
      const message = document.getElementById('security-message');
      try {
        const res = await auth.authFetch('/api/security/policy', {
          method: 'PUT',
          body: JSON.stringify({
            mode: document.getElementById('security-mode').value,
            auto_block_ips: document.getElementById('security-auto-block').checked,
            auto_disable_users: document.getElementById('security-auto-disable').checked,
            auto_revoke_keys: true
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo guardar la política.'));
        message.textContent = 'Política de seguridad guardada.';
        message.className = 'success';
      } catch (error) {
        message.textContent = error.message || 'No se pudo guardar la política.';
        message.className = 'error';
      }
    };
  }
  const detect = document.getElementById('security-detect-now');
  if (detect) {
    detect.onclick = async function () {
      const message = document.getElementById('security-message');
      try {
        const res = await auth.authFetch('/api/security/detect', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo ejecutar la detección.'));
        const report = await res.json();
        message.textContent = 'Detección ejecutada: ' + report.threats_found + ' amenazas, ' +
          report.blocked_ips + ' IPs bloqueadas, ' + report.incidents_created + ' incidentes.';
        message.className = 'success';
        await loadSecurityAdmin();
      await loadSocPanel();
      } catch (error) {
        message.textContent = error.message || 'No se pudo ejecutar la detección.';
        message.className = 'error';
      }
    };
  }
}


async function loadSocPanel() {
  const section = document.getElementById('soc-section');
  if (!section) return;
  section.hidden = false;
  try {
    const [overviewRes, assetsRes, hardeningRes] = await Promise.all([
      auth.authFetch('/api/monitoring/overview'),
      auth.authFetch('/api/assets'),
      auth.authFetch('/api/hardening/overview')
    ]);
    if (overviewRes.ok) {
      const o = await overviewRes.json();
      document.getElementById('soc-overview').innerHTML =
        '<p><strong>Activos:</strong> ' + o.assets_total + ' (online ' + o.assets_online +
        ', offline ' + o.assets_offline + ', aislados ' + o.assets_isolated + ')</p>' +
        '<p><strong>Telemetría 24h:</strong> ' + o.telemetry_24h +
        ' · <strong>Controles fallidos:</strong> ' + o.controls_failed +
        ' · <strong>Hardening fallido:</strong> ' + o.hardening_failed +
        ' · <strong>Incidentes abiertos:</strong> ' + o.open_incidents + '</p>' +
        '<p><strong>Monitores:</strong> ' + ((o.monitors || []).map(function (m) {
          return auth.escapeHtml(m.name + ': ' + m.status);
        }).join(', ') || 'ninguno') + '</p>';
    }
    if (assetsRes.ok) {
      const assets = await assetsRes.json();
      document.getElementById('soc-assets-list').innerHTML = assets.length
        ? '<table><thead><tr><th>Host</th><th>IP</th><th>SO</th><th>Criticidad</th><th>Estado</th><th>Aislado</th></tr></thead><tbody>' +
          assets.map(function (asset) {
            return '<tr><td>' + auth.escapeHtml(asset.hostname) + '</td><td>' + auth.escapeHtml(asset.ip) + '</td><td>' +
              auth.escapeHtml(asset.os) + '</td><td>' + auth.escapeHtml(asset.criticality) + '</td><td>' +
              auth.escapeHtml(asset.status) + '</td><td>' + (asset.isolated ? 'sí' : 'no') + '</td></tr>';
          }).join('') + '</tbody></table>'
        : '<p class="empty">Sin activos registrados.</p>';
    }
    if (hardeningRes.ok) {
      const h = await hardeningRes.json();
      document.getElementById('soc-hardening').innerHTML =
        '<p><strong>Score de hardening:</strong> ' + Number(h.score_percent || 0).toFixed(1) + '% (' +
        h.passed + ' OK / ' + h.failed + ' fallidos)</p>' +
        ((h.findings || []).length
          ? '<table><thead><tr><th>Host</th><th>Check</th><th>Estado</th><th>Recomendación</th></tr></thead><tbody>' +
            h.findings.map(function (f) {
              return '<tr><td>' + auth.escapeHtml(f.hostname) + '</td><td>' + auth.escapeHtml(f.check_name) + '</td><td>' +
                auth.escapeHtml(f.status) + '</td><td>' + auth.escapeHtml(f.recommendation || '') + '</td></tr>';
            }).join('') + '</tbody></table>'
          : '<p class="empty">Sin hallazgos.</p>');
    }
  } catch (_error) {}
}
