const auth = window.SentinelAuth;
auth.bindLogout();
let currentUser = null;

function hasPermission(permission) {
  return Boolean(currentUser && Array.isArray(currentUser.permissions) &&
    currentUser.permissions.includes(permission));
}

function canAuditRead() {
  return hasPermission('company.manage') || hasPermission('audit.read');
}

function setLoading(target, text) {
  if (!target) return;
  target.innerHTML = '<p class="small">' + auth.escapeHtml(text || 'Cargando...') + '</p>';
}

function showLoadError(target, error, fallback) {
  if (!target) return;
  target.innerHTML = '<p class="error">' +
    auth.escapeHtml((error && error.message) || fallback || 'No se pudieron cargar los datos.') + '</p>';
}

function setupPortalNav() {
  const links = Array.from(document.querySelectorAll('.portal-nav a[href^="#"]'));
  if (!links.length) return;
  const targets = links.map(function (link) {
    return { link: link, target: document.querySelector(link.getAttribute('href')) };
  });
  const sidebar = links[0].closest('.portal-sidebar');
  function syncVisibility() {
    let visibleCount = 0;
    targets.forEach(function (item) {
      const li = item.link.closest('li');
      const visible = Boolean(item.target && !item.target.hidden);
      if (li) li.hidden = !visible;
      if (visible) visibleCount += 1;
    });
    if (sidebar) sidebar.classList.toggle('has-nav', visibleCount > 0);
  }
  const observer = new MutationObserver(syncVisibility);
  targets.forEach(function (item) {
    if (item.target) observer.observe(item.target, { attributes: true, attributeFilter: ['hidden'] });
  });
  syncVisibility();
  links.forEach(function (link) {
    link.addEventListener('click', function (event) {
      const target = document.querySelector(link.getAttribute('href'));
      if (!target || target.hidden) return;
      event.preventDefault();
      const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      target.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, '', link.getAttribute('href'));
      }
    });
  });
  if ('IntersectionObserver' in window) {
    const visible = targets.filter(function (item) { return item.target; });
    const io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        links.forEach(function (link) { link.classList.remove('active'); });
        const match = targets.find(function (item) { return item.target === entry.target; });
        if (match) match.link.classList.add('active');
      });
    }, { rootMargin: '-20% 0px -65% 0px', threshold: 0 });
    visible.forEach(function (item) { io.observe(item.target); });
  }
}

async function init() {
  setupPortalNav();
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
    setupSocPermissions();
    setupApiKeysForm();
    setupAuditExport();
    await loadSocPanel();
    const canManage = hasPermission('company.manage');
    if (canManage) {
      const jobsRefresh = document.getElementById('jobs-refresh');
      if (jobsRefresh) jobsRefresh.onclick = function () { loadJobs(); };
      setupBilling();
      setupAdminForms();
      setupGapForms();
      setupSecurityAdminForms();
      setupScimTokenForm();
      await Promise.allSettled([
        loadUsers(),
        loadInvitations(),
        loadCustomRoles(),
        loadScimTokens(),
        loadExportSchedules(),
        loadWebhooks(),
        loadAiSettings(),
        loadReports(),
        loadNotifications(),
        loadRules(),
        loadTemplates(),
        loadSecurityAdmin(),
        loadJobs()
      ]);
    } else {
      const aiSettingsCard = document.getElementById('ai-settings-card');
      if (aiSettingsCard) aiSettingsCard.hidden = true;
    }
    const commonLoads = [loadAiPricing(), loadAiUsage(), loadAnalytics(), loadApiKeys()];
    if (canAuditRead()) commonLoads.push(loadAudit());
    await Promise.allSettled(commonLoads);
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

function formatPlanPrice(value) {
  if (value === null || value === undefined) return 'Sin precio público';
  const number = Number(value);
  if (!Number.isFinite(number)) return 'Sin precio público';
  return number.toLocaleString('es-ES', { maximumFractionDigits: 2 });
}

async function loadBillingPlans() {
  const target = document.getElementById('billing-plans');
  if (!target) return;
  target.textContent = 'Cargando planes...';
  try {
    const res = await auth.authFetch('/api/catalog');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar los planes.'));
    const plans = await res.json();
    target.innerHTML = '';
    plans.forEach(function (plan) {
      if (!plan || typeof plan !== 'object') return;
      const key = String(plan.sku || plan.name || '').trim().toLowerCase();
      if (!key) return;
      [['monthly', plan.monthly_price_usd, 'mensual'], ['annual', plan.annual_price_usd, 'anual']].forEach(function (item) {
        const button = document.createElement('button');
        button.type = 'button';
        button.setAttribute('data-checkout-plan', key);
        button.setAttribute('data-checkout-cycle', item[0]);
        const priceText = (item[1] === null || item[1] === undefined)
          ? 'Sin precio público'
          : 'USD ' + formatPlanPrice(item[1]);
        button.textContent = (plan.name || plan.sku) + ' ' + item[2] + ' — ' + priceText;
        target.appendChild(button);
      });
    });
    if (!plans.length) target.textContent = 'No hay planes disponibles.';
  } catch (error) {
    target.textContent = (error && error.message) || 'No se pudieron cargar los planes.';
  }
}

function setupBilling() {
  const section = document.getElementById('billing-section');
  const message = document.getElementById('billing-message');
  section.hidden = false;
  loadBillingPlans();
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
  if (!rolesRes.ok) {
    console.warn('No se pudieron cargar los roles personalizados:', await auth.readError(rolesRes, 'roles no disponibles'));
  }
  const roles = ['lector', 'analista', 'aprobador', 'administrador'];
  target.innerHTML = '<table aria-label="Usuarios de la empresa"><thead><tr><th scope="col">Nombre</th><th scope="col">Correo</th><th scope="col">Rol</th><th scope="col">Estado</th><th scope="col">Acciones</th></tr></thead><tbody>' +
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
      const active = user.is_active !== false;
      const self = currentUser && currentUser.id === user.id;
      const toggleLabel = active ? 'Desactivar' : 'Activar';
      const toggleClass = active ? 'danger' : 'secondary';
      const toggleDisabled = self && active ? ' disabled' : '';
      return '<tr><td>' + auth.escapeHtml(user.name) + '</td><td>' + auth.escapeHtml(user.email) + '</td>' +
        '<td><select aria-label="Rol de ' + auth.escapeHtml(user.name) + '" data-user-role="' + auth.escapeHtml(user.id) + '">' + options + '</select></td>' +
        '<td>' + (active ? 'activo' : 'inactivo') + '</td>' +
        '<td><button type="button" data-save-role="' + auth.escapeHtml(user.id) + '" aria-label="Guardar rol de ' + auth.escapeHtml(user.name) + '">Guardar</button> ' +
        '<button type="button" class="' + toggleClass + '" data-toggle-user-active="' + auth.escapeHtml(user.id) + '" data-next-active="' + (active ? 'false' : 'true') + '"' + toggleDisabled +
        ' aria-label="' + toggleLabel + ' a ' + auth.escapeHtml(user.name) + '">' + toggleLabel + '</button></td></tr>';
    }).join('') + '</tbody></table><p id="users-message" class="small" role="status"></p>';
  if (!rolesRes.ok) {
    const rolesWarning = document.getElementById('users-message');
    if (rolesWarning) {
      rolesWarning.textContent = 'No se pudieron cargar los roles personalizados; se muestran solo los roles base.';
      rolesWarning.className = 'small error';
    }
  }
  target.onclick = async function (event) {
    const saveButton = event.target.closest('[data-save-role]');
    const toggleButton = event.target.closest('[data-toggle-user-active]');
    if (!saveButton && !toggleButton) return;
    const message = document.getElementById('users-message');
    const button = saveButton || toggleButton;
    button.disabled = true;
    try {
      if (saveButton) {
        const userId = saveButton.getAttribute('data-save-role');
        const select = target.querySelector('[data-user-role="' + userId + '"]');
        const value = select.value;
        const payload = value.indexOf('custom:') === 0
          ? { custom_role_id: value.slice(7) }
          : { role: value };
        const res = await auth.authFetch('/api/users/' + encodeURIComponent(userId) + '/role', {
          method: 'PATCH',
          body: JSON.stringify(payload)
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo actualizar el rol.'));
        message.textContent = 'Rol actualizado.';
        message.className = 'success';
      } else {
        const userId = toggleButton.getAttribute('data-toggle-user-active');
        const active = toggleButton.getAttribute('data-next-active') === 'true';
        const res = await auth.authFetch('/api/users/' + encodeURIComponent(userId) + '/active', {
          method: 'PATCH',
          body: JSON.stringify({ active: active })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo cambiar el estado del usuario.'));
        await loadUsers();
        const refreshedMessage = document.getElementById('users-message');
        refreshedMessage.textContent = active ? 'Usuario activado.' : 'Usuario desactivado y sesiones revocadas.';
        refreshedMessage.className = 'success';
      }
      await loadAudit();
    } catch (error) {
      const currentMessage = document.getElementById('users-message') || message;
      currentMessage.textContent = error.message || 'No se pudo actualizar el usuario.';
      currentMessage.className = 'error';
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
  target.innerHTML = '<table><thead><tr><th scope="col">Nombre</th><th scope="col">Rol base</th><th scope="col">Permisos</th><th scope="col">Acción</th></tr></thead><tbody>' +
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
  target.innerHTML = '<table><thead><tr><th scope="col">Email</th><th scope="col">Rol</th><th scope="col">Estado</th><th scope="col">Vence</th><th scope="col">Acción</th></tr></thead><tbody>' +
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
      const message = document.getElementById('invite-user-message');
      message.textContent = error.message || 'No se pudo revocar.';
      message.className = 'small error';
      button.disabled = false;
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
  target.innerHTML = '<table><thead><tr><th scope="col">ID</th><th scope="col">Formato</th><th scope="col">Frecuencia</th><th scope="col">Próxima</th><th scope="col">Última</th><th scope="col">Acciones</th></tr></thead><tbody>' +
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
  target.innerHTML = '<table><thead><tr><th scope="col">URL</th><th scope="col">Eventos</th><th scope="col">Estado</th><th scope="col">Acciones</th></tr></thead><tbody>' +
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

async function loadScimTokens() {
  if (!hasPermission('company.manage')) return;
  const target = document.getElementById('scim-tokens-list');
  if (!target) return;
  setLoading(target, 'Cargando tokens SCIM...');
  try {
    const response = await auth.authFetch('/api/scim/tokens');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudieron cargar los tokens SCIM.'));
    const tokens = await response.json();
    target.innerHTML = tokens.length
      ? '<table aria-label="Tokens SCIM"><thead><tr><th scope="col">Nombre</th><th scope="col">Creado</th><th scope="col">Estado</th><th scope="col">Acción</th></tr></thead><tbody>' +
        tokens.map(function (item) {
          const active = !item.revoked_at;
          const action = active
            ? '<button type="button" class="danger" data-revoke-scim-token="' + auth.escapeHtml(item.id) + '" aria-label="Revocar token SCIM ' + auth.escapeHtml(item.name) + '">Revocar</button>'
            : '<span class="small">revocado ' + auth.escapeHtml(auth.formatDate(item.revoked_at)) + '</span>';
          return '<tr><td>' + auth.escapeHtml(item.name) + '</td><td>' + auth.escapeHtml(auth.formatDate(item.created_at)) +
            '</td><td>' + (active ? 'activo' : 'revocado') + '</td><td>' + action + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin tokens SCIM.</p>';
    target.onclick = async function (event) {
      const button = event.target.closest('[data-revoke-scim-token]');
      if (!button) return;
      const message = document.getElementById('scim-token-message');
      button.disabled = true;
      try {
        const res = await auth.authFetch('/api/scim/tokens/' + encodeURIComponent(button.getAttribute('data-revoke-scim-token')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo revocar el token SCIM.'));
        message.textContent = 'Token SCIM revocado.';
        message.className = 'success';
        await loadScimTokens();
        await loadAudit();
      } catch (error) {
        message.textContent = error.message || 'No se pudo revocar el token SCIM.';
        message.className = 'error';
      } finally {
        button.disabled = false;
      }
    };
  } catch (error) {
    showLoadError(target, error, 'No se pudieron cargar los tokens SCIM.');
  }
}

function setupScimTokenForm() {
  const form = document.getElementById('scim-token-form');
  if (!form) return;
  form.onsubmit = async function (event) {
    event.preventDefault();
    const message = document.getElementById('scim-token-message');
    const button = document.getElementById('scim-token-submit');
    const name = document.getElementById('scim-token-name').value.trim();
    message.textContent = '';
    message.className = 'small';
    button.disabled = true;
    try {
      const response = await auth.authFetch('/api/scim/tokens', {
        method: 'POST',
        body: JSON.stringify({ name: name })
      });
      if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo crear el token SCIM.'));
      const created = await response.json();
      message.textContent = 'Token SCIM creado (se muestra solo una vez): ' + created.token;
      message.className = 'success';
      form.reset();
      await loadScimTokens();
      await loadAudit();
    } catch (error) {
      message.textContent = error.message || 'No se pudo crear el token SCIM.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  };
}

async function loadApiKeys() {
  const section = document.getElementById('api-keys-section');
  const target = document.getElementById('api-keys-list');
  if (!section || !target) return;
  section.hidden = false;
  setLoading(target, 'Cargando claves API...');
  try {
    const response = await auth.authFetch('/api/keys');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudieron cargar las claves API.'));
    const keys = await response.json();
    target.innerHTML = keys.length
      ? '<table aria-label="Claves API personales"><thead><tr><th scope="col">Nombre</th><th scope="col">Prefijo</th><th scope="col">Scopes</th><th scope="col">Creada</th><th scope="col">Expira</th><th scope="col">Último uso</th><th scope="col">Acción</th></tr></thead><tbody>' +
        keys.map(function (key) {
          const scopes = (key.scopes || []).length ? key.scopes.join(', ') : 'permisos del usuario';
          return '<tr><td>' + auth.escapeHtml(key.name) + '</td><td><code>' + auth.escapeHtml(key.key_prefix) +
            '…</code></td><td>' + auth.escapeHtml(scopes) + '</td><td>' + auth.escapeHtml(auth.formatDate(key.created_at)) +
            '</td><td>' + auth.escapeHtml(key.expires_at ? auth.formatDate(key.expires_at) : 'sin expiración') +
            '</td><td>' + auth.escapeHtml(key.last_used_at ? auth.formatDate(key.last_used_at) : 'nunca') +
            '</td><td><button type="button" class="danger" data-revoke-api-key="' + auth.escapeHtml(key.id) +
            '" aria-label="Revocar clave API ' + auth.escapeHtml(key.name) + '">Revocar</button></td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin claves API activas.</p>';
    target.onclick = async function (event) {
      const button = event.target.closest('[data-revoke-api-key]');
      if (!button) return;
      const message = document.getElementById('api-key-message');
      button.disabled = true;
      try {
        const res = await auth.authFetch('/api/keys/' + encodeURIComponent(button.getAttribute('data-revoke-api-key')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo revocar la clave API.'));
        message.textContent = 'Clave API revocada.';
        message.className = 'success';
        await loadApiKeys();
      } catch (error) {
        message.textContent = error.message || 'No se pudo revocar la clave API.';
        message.className = 'error';
      } finally {
        button.disabled = false;
      }
    };
  } catch (error) {
    showLoadError(target, error, 'No se pudieron cargar las claves API.');
  }
}

function setupApiKeysForm() {
  const form = document.getElementById('api-key-form');
  if (!form) return;
  form.querySelectorAll('input[name="api-key-scope"]').forEach(function (input) {
    if (!hasPermission(input.value)) {
      input.disabled = true;
      input.title = 'Tu usuario no tiene este permiso';
    }
  });
  form.onsubmit = async function (event) {
    event.preventDefault();
    const message = document.getElementById('api-key-message');
    const button = document.getElementById('api-key-submit');
    const name = document.getElementById('api-key-name').value.trim();
    const scopes = Array.from(form.querySelectorAll('input[name="api-key-scope"]:checked'))
      .filter(function (input) { return !input.disabled; })
      .map(function (input) { return input.value; });
    const expiresValue = document.getElementById('api-key-expires').value.trim();
    const payload = { name: name, scopes: scopes };
    if (expiresValue) payload.expires_in_days = parseInt(expiresValue, 10);
    message.textContent = '';
    message.className = 'small';
    button.disabled = true;
    try {
      const response = await auth.authFetch('/api/keys', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo crear la clave API.'));
      const created = await response.json();
      message.textContent = 'Clave API creada (se muestra solo una vez): ' + created.key;
      message.className = 'success';
      form.reset();
      setupApiKeysForm();
      await loadApiKeys();
    } catch (error) {
      message.textContent = error.message || 'No se pudo crear la clave API.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  };
}

function setupAuditExport() {
  const button = document.getElementById('audit-export-csv');
  if (!button) return;
  button.onclick = async function () {
    const message = document.getElementById('audit-export-message');
    if (!canAuditRead()) return;
    message.textContent = '';
    message.className = 'small';
    button.disabled = true;
    try {
      const response = await auth.authFetch('/api/audit-logs/export.csv');
      if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo exportar la auditoría.'));
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'sentinel-ledger-audit.csv';
      link.click();
      URL.revokeObjectURL(url);
      message.textContent = 'Auditoría exportada (CSV).';
      message.className = 'success';
    } catch (error) {
      message.textContent = error.message || 'No se pudo exportar la auditoría.';
      message.className = 'error';
    } finally {
      button.disabled = false;
    }
  };
}

async function loadAudit() {
  if (!canAuditRead()) return;
  const section = document.getElementById('audit-section');
  const target = document.getElementById('audit-list');
  if (!section || !target) return;
  section.hidden = false;
  setLoading(target, 'Cargando auditoría...');
  try {
    const response = await auth.authFetch('/api/audit-logs?limit=50');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo cargar la auditoría.'));
    const logs = await response.json();
    target.innerHTML = logs.length
      ? '<table aria-label="Auditoría reciente"><thead><tr><th scope="col">Acción</th><th scope="col">Actor</th><th scope="col">Objetivo</th><th scope="col">Fecha</th></tr></thead><tbody>' +
        logs.map(function (log) {
          return '<tr><td>' + auth.escapeHtml(log.action) + '</td><td>' + auth.escapeHtml(log.actor_id || 'sistema') + '</td><td>' +
            auth.escapeHtml(log.target_type + ' ' + log.target_id) + '</td><td>' +
            auth.escapeHtml(auth.formatDate(log.created_at)) + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin eventos de auditoría.</p>';
  } catch (error) {
    showLoadError(target, error, 'No se pudo cargar la auditoría.');
  }
}

async function loadJobs() {
  if (!hasPermission('company.manage')) return;
  const section = document.getElementById('jobs-section');
  const summaryTarget = document.getElementById('jobs-summary');
  const listTarget = document.getElementById('jobs-list');
  if (!section || !summaryTarget || !listTarget) return;
  section.hidden = false;
  setLoading(summaryTarget, 'Cargando salud de jobs...');
  setLoading(listTarget, 'Cargando jobs recientes...');
  try {
    const [summaryRes, jobsRes] = await Promise.all([
      auth.authFetch('/api/jobs/summary'),
      auth.authFetch('/api/jobs')
    ]);
    if (!summaryRes.ok) throw new Error(await auth.readError(summaryRes, 'No se pudo cargar la salud de jobs.'));
    if (!jobsRes.ok) throw new Error(await auth.readError(jobsRes, 'No se pudieron cargar los jobs.'));
    const summary = await summaryRes.json();
    const jobs = await jobsRes.json();
    const byStatus = Object.keys(summary.by_status || {}).map(function (status) {
      return status + ': ' + summary.by_status[status];
    }).join(', ') || 'sin datos';
    const byType = Object.keys(summary.by_type || {}).map(function (type) {
      const statuses = summary.by_type[type] || {};
      return type + ' (' + Object.keys(statuses).map(function (status) {
        return status + '=' + statuses[status];
      }).join(', ') + ')';
    }).join(' · ') || 'sin datos';
    const failures = summary.recent_failures || [];
    summaryTarget.innerHTML =
      '<p><strong>Total:</strong> ' + auth.escapeHtml(summary.total) +
      ' · <strong>Por estado:</strong> ' + auth.escapeHtml(byStatus) + '</p>' +
      '<p><strong>Pendientes vencidos:</strong> ' + auth.escapeHtml(summary.due_pending) +
      ' · <strong>Corriendo estancados (&gt;15m):</strong> ' + auth.escapeHtml(summary.stalled_running) +
      ' · <strong>Fallos 24h:</strong> ' + auth.escapeHtml(summary.failures_24h) + '</p>' +
      '<p><strong>Pendiente más antiguo:</strong> ' +
      auth.escapeHtml(summary.oldest_pending_at ? auth.formatDate(summary.oldest_pending_at) : 'ninguno') + '</p>' +
      '<p><strong>Por tipo:</strong> ' + auth.escapeHtml(byType) + '</p>' +
      '<h4>Fallos recientes (últimos 10)</h4>' +
      (failures.length
        ? '<table><thead><tr><th scope="col">ID</th><th scope="col">Tipo</th><th scope="col">Intentos</th><th scope="col">Último error</th><th scope="col">Fecha</th><th scope="col">Acción</th></tr></thead><tbody>' +
          failures.map(function (job) {
            return '<tr><td>' + auth.escapeHtml(job.id) + '</td><td>' + auth.escapeHtml(job.job_type) +
              '</td><td>' + auth.escapeHtml(job.attempts) + '</td><td>' + auth.escapeHtml(job.last_error || '') +
              '</td><td>' + auth.escapeHtml(auth.formatDate(job.updated_at)) + '</td><td>' +
              '<button type="button" class="secondary" data-retry-job="' + auth.escapeHtml(job.id) + '">Reintentar</button>' +
              '</td></tr>';
          }).join('') + '</tbody></table>'
        : '<p class="empty">Sin fallos recientes.</p>');
    listTarget.innerHTML = jobs.length
      ? '<table><thead><tr><th scope="col">ID</th><th scope="col">Tipo</th><th scope="col">Estado</th><th scope="col">Intentos</th><th scope="col">Programado</th><th scope="col">Último error</th><th scope="col">Acción</th></tr></thead><tbody>' +
        jobs.map(function (job) {
          const action = job.status === 'failed'
            ? '<button type="button" class="secondary" data-retry-job="' + auth.escapeHtml(job.id) + '">Reintentar</button>'
            : '';
          return '<tr><td>' + auth.escapeHtml(job.id) + '</td><td>' + auth.escapeHtml(job.job_type) +
            '</td><td>' + auth.escapeHtml(job.status) + '</td><td>' + auth.escapeHtml(job.attempts) +
            '</td><td>' + auth.escapeHtml(auth.formatDate(job.run_at)) + '</td><td>' +
            auth.escapeHtml(job.last_error || '') + '</td><td>' + action + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin jobs registrados.</p>';
    const retry = async function (button) {
      const id = button.getAttribute('data-retry-job');
      const message = document.getElementById('jobs-message');
      button.disabled = true;
      message.textContent = '';
      message.className = 'small';
      try {
        const res = await auth.authFetch('/api/jobs/' + encodeURIComponent(id) + '/retry', {
          method: 'POST', body: '{}'
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo reintentar el job.'));
        message.textContent = 'Job ' + id + ' reprogramado como pendiente.';
        message.className = 'success';
        await loadJobs();
      } catch (error) {
        message.textContent = error.message || 'No se pudo reintentar el job.';
        message.className = 'error';
        button.disabled = false;
      }
    };
    summaryTarget.onclick = function (event) {
      const button = event.target.closest('[data-retry-job]');
      if (button) retry(button);
    };
    listTarget.onclick = function (event) {
      const button = event.target.closest('[data-retry-job]');
      if (button) retry(button);
    };
  } catch (error) {
    showLoadError(summaryTarget, error, 'No se pudo cargar la salud de jobs.');
    showLoadError(listTarget, error, 'No se pudieron cargar los jobs.');
  }
}

async function loadAiUsage() {
  const section = document.getElementById('ai-section');
  const target = document.getElementById('ai-usage');
  if (!section || !target) return;
  section.hidden = false;
  setLoading(target, 'Cargando consumo de IA...');
  try {
    const response = await auth.authFetch('/api/ai/usage');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo cargar el consumo de IA.'));
    const data = await response.json();
    target.innerHTML = '<p><strong>Configurado:</strong> ' + (data.configured ? 'sí (' + auth.escapeHtml(data.model) + ')' : 'no (analista local)') + '</p>' +
      '<p><strong>Tokens este mes:</strong> ' + auth.escapeHtml(data.total_tokens) + ' / ' + auth.escapeHtml(data.monthly_token_budget) + '</p>' +
      '<p><strong>Costo estimado:</strong> USD ' + auth.escapeHtml(Number(data.cost_usd || 0).toFixed(4)) + '</p>' +
      '<p><strong>Últimas llamadas:</strong> ' + ((data.recent || []).slice(0, 5).map(function (use) {
        return auth.escapeHtml(use.status + ' (' + use.input_tokens + '+' + use.output_tokens + ' tokens)');
      }).join(', ') || 'ninguna') + '</p>';
  } catch (error) {
    showLoadError(target, error, 'No se pudo cargar el consumo de IA.');
  }
}

async function loadAiPricing() {
  const target = document.getElementById('ai-pricing');
  if (!target) return;
  try {
    const response = await auth.authFetch('/api/ai/pricing');
    if (!response.ok) throw new Error(await auth.readError(response, 'No se pudo cargar el precio de IA.'));
    const pricing = await response.json();
    target.textContent = 'Precios: local USD 0 · BYO USD 0 (pagas tu proveedor) · IA gestionada plataforma USD ' +
      pricing.platform_addon_price_usd + '/mes.';
  } catch (error) {
    target.textContent = (error && error.message) || 'No se pudo cargar el precio de IA.';
  }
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
  target.innerHTML = '<table><thead><tr><th scope="col">Frecuencia</th><th scope="col">Destinatario</th><th scope="col">Próximo</th><th scope="col">Acciones</th></tr></thead><tbody>' +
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
  setLoading(target, 'Cargando canales...');
  try {
    const res = await auth.authFetch('/api/notification-channels');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar los canales.'));
    const channels = await res.json();
    target.innerHTML = channels.length
      ? '<table><thead><tr><th scope="col">Canal</th><th scope="col">Destino</th><th scope="col">Eventos</th><th scope="col">Acciones</th></tr></thead><tbody>' +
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
  } catch (error) {
    showLoadError(target, error, 'No se pudieron cargar los canales.');
  }
}

async function loadRules() {
  const section = document.getElementById('rules-section');
  const target = document.getElementById('rules-list');
  if (!section || !target) return;
  section.hidden = false;
  setLoading(target, 'Cargando reglas...');
  try {
    const res = await auth.authFetch('/api/ingest-rules');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar las reglas.'));
    const rules = await res.json();
    target.innerHTML = rules.length
      ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">Fuente</th><th scope="col">Título contiene</th><th scope="col">Severidad</th><th scope="col">Etiquetas</th><th scope="col">Acción</th></tr></thead><tbody>' +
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
      const message = document.getElementById('rule-message');
      try {
        const res = await auth.authFetch('/api/ingest-rules/' + encodeURIComponent(del.getAttribute('data-delete-rule')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar la regla.'));
        await loadRules();
      } catch (error) {
        message.textContent = error.message || 'No se pudo eliminar la regla.';
        message.className = 'error';
      }
    };
  } catch (error) {
    showLoadError(target, error, 'No se pudieron cargar las reglas.');
  }
}

async function loadTemplates() {
  const section = document.getElementById('templates-section');
  const target = document.getElementById('templates-list');
  if (!section || !target) return;
  section.hidden = false;
  setLoading(target, 'Cargando plantillas...');
  try {
    const res = await auth.authFetch('/api/case-templates');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar las plantillas.'));
    const templates = await res.json();
    target.innerHTML = templates.length
      ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">Prefijo</th><th scope="col">Severidad</th><th scope="col">Etiquetas</th><th scope="col">Acción</th></tr></thead><tbody>' +
        templates.map(function (template) {
          return '<tr><td>' + auth.escapeHtml(template.name) + '</td><td>' + auth.escapeHtml(template.title_prefix) + '</td><td>' +
            auth.escapeHtml(template.default_severity) + '</td><td>' + auth.escapeHtml((template.default_tags || []).join(', ')) + '</td><td>' +
            '<button type="button" class="danger" data-delete-template="' + auth.escapeHtml(template.id) + '">Eliminar</button></td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin plantillas.</p>';
    target.onclick = async function (event) {
      const del = event.target.closest('[data-delete-template]');
      if (!del) return;
      const message = document.getElementById('template-message');
      try {
        const res = await auth.authFetch('/api/case-templates/' + encodeURIComponent(del.getAttribute('data-delete-template')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar la plantilla.'));
        await loadTemplates();
      } catch (error) {
        message.textContent = error.message || 'No se pudo eliminar la plantilla.';
        message.className = 'error';
      }
    };
  } catch (error) {
    showLoadError(target, error, 'No se pudieron cargar las plantillas.');
  }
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
    if (!settingsRes.ok) throw new Error(await auth.readError(settingsRes, 'No se pudo cargar la configuración de IA.'));
    if (pricingRes.ok) {
      const pricing = await pricingRes.json();
      document.getElementById('ai-pricing').textContent =
        'Precios: local USD 0 · BYO USD 0 (pagas tu proveedor) · IA gestionada plataforma USD ' +
        pricing.platform_addon_price_usd + '/mes.';
    } else {
      console.warn('No se pudo cargar el precio de IA:', await auth.readError(pricingRes, 'precio no disponible'));
    }
  } catch (error) {
    message.textContent = (error && error.message) || 'No se pudo cargar la configuración de IA.';
    message.className = 'error';
  }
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
      const privateBlock = document.getElementById('security-auto-block-private');
      if (privateBlock) privateBlock.checked = !!policy.auto_block_private_ips;
      document.getElementById('security-auto-disable').checked = !!policy.auto_disable_users;
    }
    if (!policyRes.ok) throw new Error(await auth.readError(policyRes, 'No se pudo cargar la política de seguridad.'));
    const blockedRes = await auth.authFetch('/api/security/blocked');
    const target = document.getElementById('security-blocked-list');
    if (!blockedRes.ok) {
      showLoadError(target, new Error(await auth.readError(blockedRes, 'No se pudieron cargar los bloqueos.')), 'No se pudieron cargar los bloqueos.');
    } else {
      const blocked = await blockedRes.json();
      target.innerHTML = blocked.length
        ? '<table><thead><tr><th scope="col">Tipo</th><th scope="col">Valor</th><th scope="col">Motivo</th><th scope="col">Activo</th><th scope="col">Acción</th></tr></thead><tbody>' +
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
        const message = document.getElementById('security-message');
        button.disabled = true;
        try {
          const res = await auth.authFetch('/api/security/blocked/' + encodeURIComponent(button.getAttribute('data-unblock')), { method: 'DELETE' });
          if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo desbloquear la entidad.'));
          if (message) {
            message.textContent = 'Entidad desbloqueada.';
            message.className = 'small success';
          }
          await loadSecurityAdmin();
        } catch (error) {
          if (message) {
            message.textContent = error.message || 'No se pudo desbloquear la entidad.';
            message.className = 'small error';
          }
          button.disabled = false;
        }
      };
    }
    const eventsRes = await auth.authFetch('/api/security/events');
    const eventsTarget = document.getElementById('security-events-list');
    if (!eventsRes.ok) {
      showLoadError(eventsTarget, new Error(await auth.readError(eventsRes, 'No se pudieron cargar los eventos de seguridad.')), 'No se pudieron cargar los eventos de seguridad.');
    } else {
      const events = await eventsRes.json();
      eventsTarget.innerHTML = events.length
        ? '<table><thead><tr><th scope="col">Evento</th><th scope="col">IP</th><th scope="col">Ruta</th><th scope="col">Procesado</th><th scope="col">Fecha</th></tr></thead><tbody>' +
          events.slice(0, 30).map(function (item) {
            return '<tr><td>' + auth.escapeHtml(item.event_type) + '</td><td>' + auth.escapeHtml(item.ip) + '</td><td>' +
              auth.escapeHtml(item.path) + '</td><td>' + (item.processed_at ? 'sí' : 'no') + '</td><td>' +
              auth.escapeHtml(auth.formatDate(item.created_at)) + '</td></tr>';
          }).join('') + '</tbody></table>'
        : '<p class="empty">Sin eventos.</p>';
    }
  } catch (error) {
    showLoadError(document.getElementById('security-blocked-list'), error, 'No se pudo cargar la administración de seguridad.');
    const message = document.getElementById('security-message');
    if (message) {
      message.textContent = (error && error.message) || 'No se pudo cargar la administración de seguridad.';
      message.className = 'small error';
    }
  }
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
            auto_block_private_ips: !!(document.getElementById('security-auto-block-private') || {}).checked,
            auto_isolate_assets: true,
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


let socActionsReady = false;

function canSocWrite() {
  return hasPermission('incidents.write');
}

function canSocApprove() {
  return hasPermission('proposals.approve');
}

function canSocManage() {
  return hasPermission('company.manage');
}

function setupSocPermissions() {
  document.querySelectorAll('[data-soc-perm]').forEach(function (element) {
    element.hidden = !hasPermission(element.getAttribute('data-soc-perm'));
  });
}

function socMessage(id, text, kind) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.className = 'small' + (kind ? ' ' + kind : '');
}

function setupSocActions() {
  if (socActionsReady) return;
  socActionsReady = true;

  const remediate = document.getElementById('soc-remediate-all');
  if (remediate) {
    remediate.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/hardening/remediate', {
          method: 'POST', body: JSON.stringify({})
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo solicitar la remediación.'));
        const data = await res.json();
        socMessage('soc-remediate-message', 'Comandos encolados: ' + (data.commands || []).length +
          '. El agente los ejecutará en el siguiente check-in.', 'success');
        await loadSocHardening();
      } catch (error) {
        socMessage('soc-remediate-message', error.message || 'Error', 'error');
      }
    };
  }

  const discoveryForm = document.getElementById('soc-discovery-form');
  if (discoveryForm) {
    discoveryForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const res = await auth.authFetch('/api/discovery/assets', {
          method: 'POST',
          body: JSON.stringify({
            ip: document.getElementById('soc-discovery-ip').value.trim(),
            hostname: document.getElementById('soc-discovery-hostname').value.trim(),
            source: document.getElementById('soc-discovery-source').value
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo reportar el activo.'));
        discoveryForm.reset();
        socMessage('soc-discovery-message', 'Activo descubierto registrado.', 'success');
        await loadSocDiscovery();
      } catch (error) {
        socMessage('soc-discovery-message', error.message || 'Error', 'error');
      }
    };
  }

  const huntForm = document.getElementById('soc-hunt-form');
  if (huntForm) {
    huntForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const processName = document.getElementById('soc-hunt-process').value.trim();
        const query = {};
        if (processName) query.process_name = processName;
        const frequency = document.getElementById('soc-hunt-frequency').value;
        const res = await auth.authFetch('/api/hunts/saved', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('soc-hunt-name').value.trim(),
            hypothesis: document.getElementById('soc-hunt-hypothesis').value.trim(),
            query: query,
            schedule_frequency: frequency || null,
            enabled: Boolean(frequency)
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo guardar la hipótesis.'));
        huntForm.reset();
        socMessage('soc-hunt-message', 'Hipótesis guardada.', 'success');
        await loadSocHunts();
      } catch (error) {
        socMessage('soc-hunt-message', error.message || 'Error', 'error');
      }
    };
  }

  const feedForm = document.getElementById('soc-feed-form');
  if (feedForm) {
    feedForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const res = await auth.authFetch('/api/threat-intel/feeds', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('soc-feed-name').value.trim(),
            feed_type: document.getElementById('soc-feed-type').value,
            url: document.getElementById('soc-feed-url').value.trim()
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear el feed.'));
        feedForm.reset();
        socMessage('soc-feed-message', 'Feed creado.', 'success');
        await loadSocFeeds();
      } catch (error) {
        socMessage('soc-feed-message', error.message || 'Error', 'error');
      }
    };
  }

  const playbookForm = document.getElementById('soc-playbook-form');
  if (playbookForm) {
    playbookForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const severity = document.getElementById('soc-playbook-severity').value;
        const conditions = severity ? { severity: severity } : {};
        let steps;
        try {
          steps = collectPlaybookSteps();
        } catch (_error) {
          throw new Error(_error.message || 'Los pasos deben ser JSON válido.');
        }
        document.getElementById('soc-playbook-steps').value = JSON.stringify(steps);
        const res = await auth.authFetch('/api/playbooks', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('soc-playbook-name').value.trim(),
            trigger_event: document.getElementById('soc-playbook-trigger').value,
            conditions: conditions,
            steps: steps
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear el playbook.'));
        socMessage('soc-playbook-message', 'Playbook creado.', 'success');
        await loadSocPlaybooks();
      } catch (error) {
        socMessage('soc-playbook-message', error.message || 'Error', 'error');
      }
    };
  }

  const sigmaForm = document.getElementById('soc-sigma-form');
  if (sigmaForm) {
    sigmaForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const yaml = document.getElementById('soc-sigma-yaml').value;
        const res = await auth.authFetch('/api/detection-rules/import-sigma', {
          method: 'POST',
          body: JSON.stringify({ sigma_yaml: yaml })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo importar la regla Sigma.'));
        const data = await res.json();
        socMessage('soc-sigma-message', 'Reglas importadas: ' + data.imported +
          '. Nota: las condiciones AND/OR complejas de Sigma se expanden en reglas individuales.', 'success');
      } catch (error) {
        socMessage('soc-sigma-message', error.message || 'Error', 'error');
      }
    };
  }

  const backtestForm = document.getElementById('soc-sigma-backtest-form');
  if (backtestForm) {
    backtestForm.onsubmit = async function (event) {
      event.preventDefault();
      const result = document.getElementById('soc-sigma-backtest-results');
      const button = document.getElementById('soc-sigma-backtest-submit');
      const yaml = document.getElementById('soc-sigma-yaml').value;
      if (!yaml.trim()) {
        result.innerHTML = '<p class="error">Escribe una regla Sigma en el campo superior antes de ejecutar el backtest.</p>';
        return;
      }
      const days = Math.min(90, Math.max(1, Number(document.getElementById('soc-sigma-backtest-days').value) || 30));
      const limit = Math.min(5000, Math.max(1, Number(document.getElementById('soc-sigma-backtest-limit').value) || 1000));
      const until = new Date();
      const since = new Date(until.getTime() - days * 24 * 60 * 60 * 1000);
      setLoading(result, 'Analizando telemetría histórica...');
      if (button) button.disabled = true;
      try {
        const res = await auth.authFetch('/api/detection-rules/backtest', {
          method: 'POST',
          body: JSON.stringify({
            sigma_yaml: yaml,
            since: since.toISOString(),
            until: until.toISOString(),
            limit: limit
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo ejecutar el backtest Sigma.'));
        const data = await res.json();
        const rules = data.rules || [];
        result.innerHTML =
          '<p class="small">Eventos analizados: ' + auth.escapeHtml(data.total_events) +
          ' · ventana: ' + auth.escapeHtml(auth.formatDate(data.since)) + ' → ' +
          auth.escapeHtml(auth.formatDate(data.until)) + ' · límite: ' + auth.escapeHtml(data.limit) +
          (data.truncated ? ' (límite alcanzado; reduce la ventana o sube el límite)' : '') + '</p>' +
          (rules.length
            ? '<table><thead><tr><th scope="col">Regla</th><th scope="col">Severidad</th><th scope="col">Coincidencias</th><th scope="col">Tasa</th><th scope="col">Muestras</th></tr></thead><tbody>' +
              rules.map(function (rule) {
                const rate = Number(rule.match_rate || 0) * 100;
                return '<tr><td>' + auth.escapeHtml(rule.title) + '</td><td>' + auth.escapeHtml(rule.severity) +
                  '</td><td>' + auth.escapeHtml(rule.matches) + '</td><td>' + rate.toFixed(2) + '%</td><td class="small">' +
                  auth.escapeHtml((rule.samples || []).slice(0, 5).map(function (sample) {
                    return (sample.process_name || sample.event_type || sample.event_id) +
                      (sample.user_name ? ' / ' + sample.user_name : '');
                  }).join(', ') || 'sin muestras') + '</td></tr>';
              }).join('') + '</tbody></table>'
            : '<p class="empty">Sin reglas de detección evaluadas.</p>');
      } catch (error) {
        result.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo ejecutar el backtest Sigma.') + '</p>';
      } finally {
        if (button) button.disabled = false;
      }
    };
  }

  const uebaRefresh = document.getElementById('soc-ueba-refresh');
  if (uebaRefresh) {
    uebaRefresh.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/ueba/anomalies');
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron calcular anomalías.'));
        const data = await res.json();
        renderUeba(data);
        socMessage('soc-ueba-message', 'Anomalías detectadas: ' + data.count + '.', 'success');
      } catch (error) {
        socMessage('soc-ueba-message', error.message || 'Error', 'error');
      }
    };
  }
  const uebaIncidents = document.getElementById('soc-ueba-incidents');
  if (uebaIncidents) {
    uebaIncidents.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/ueba/analyze', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron crear incidentes UEBA.'));
        const data = await res.json();
        renderUeba(data);
        socMessage('soc-ueba-message', 'Incidentes UEBA creados: ' + (data.incident_ids || []).length + '.', 'success');
      } catch (error) {
        socMessage('soc-ueba-message', error.message || 'Error', 'error');
      }
    };
  }

  const scanForm = document.getElementById('soc-scan-form');
  if (scanForm) {
    scanForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const ports = document.getElementById('soc-scan-ports').value.split(',')
          .map(function (value) { return Number(value.trim()); })
          .filter(function (value) { return Number.isInteger(value) && value > 0 && value <= 65535; });
        const res = await auth.authFetch('/api/discovery/scans', {
          method: 'POST',
          body: JSON.stringify({
            cidr: document.getElementById('soc-scan-cidr').value.trim(),
            ports: ports
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo lanzar el escaneo.'));
        const data = await res.json();
        socMessage('soc-scan-message', 'Escaneo en cola (' + data.id + '). El worker lo ejecutará en segundo plano.',
          'success');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-scan-message', error.message || 'Error', 'error');
      }
    };
  }
  const scanRefresh = document.getElementById('soc-scan-refresh');
  if (scanRefresh) {
    scanRefresh.onclick = function () { loadSocCollectors(); };
  }

  const snmpForm = document.getElementById('soc-snmp-form');
  if (snmpForm) {
    snmpForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const res = await auth.authFetch('/api/collectors/snmp', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('soc-snmp-name').value.trim(),
            host: document.getElementById('soc-snmp-host').value.trim(),
            port: Number(document.getElementById('soc-snmp-port').value || 161),
            community: document.getElementById('soc-snmp-community').value,
            interval_seconds: Number(document.getElementById('soc-snmp-interval').value || 300)
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear el objetivo SNMP.'));
        snmpForm.reset();
        document.getElementById('soc-snmp-port').value = '161';
        document.getElementById('soc-snmp-interval').value = '300';
        socMessage('soc-snmp-message', 'Objetivo SNMP añadido; la community se guardó cifrada.', 'success');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-snmp-message', error.message || 'Error', 'error');
      }
    };
  }

  const netflowForm = document.getElementById('soc-netflow-form');
  if (netflowForm) {
    netflowForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const res = await auth.authFetch('/api/collectors/netflow/bindings', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('soc-netflow-name').value.trim(),
            exporter_ip: document.getElementById('soc-netflow-ip').value.trim()
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear el binding NetFlow.'));
        netflowForm.reset();
        socMessage('soc-netflow-message', 'Binding NetFlow creado.', 'success');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-netflow-message', error.message || 'Error', 'error');
      }
    };
  }

  const syslogForm = document.getElementById('soc-syslog-form');
  if (syslogForm) {
    syslogForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const res = await auth.authFetch('/api/collectors/syslog/bindings', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('soc-syslog-name').value.trim(),
            exporter_ip: document.getElementById('soc-syslog-ip').value.trim()
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear el binding Syslog.'));
        syslogForm.reset();
        socMessage('soc-syslog-message', 'Binding Syslog creado.', 'success');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-syslog-message', error.message || 'Error', 'error');
      }
    };
  }

  const uebaSettingsForm = document.getElementById('soc-ueba-settings-form');
  if (uebaSettingsForm) {
    uebaSettingsForm.onsubmit = async function (event) {
      event.preventDefault();
      try {
        const res = await auth.authFetch('/api/ueba/settings', {
          method: 'PUT',
          body: JSON.stringify({
            sensitivity: Number(document.getElementById('soc-ueba-sensitivity').value),
            min_baseline_days: Number(document.getElementById('soc-ueba-baseline-days').value)
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo guardar la configuración UEBA.'));
        const data = await res.json();
        socMessage('soc-ueba-settings-message', 'Configuración guardada: sensibilidad ' +
          data.sensitivity + ', línea base ' + data.min_baseline_days + ' días.', 'success');
        await loadSocUeba();
      } catch (error) {
        socMessage('soc-ueba-settings-message', error.message || 'Error', 'error');
      }
    };
  }
  initPlaybookBuilder();
}

const PLAYBOOK_ACTIONS = ['webhook', 'notify', 'tag_incident', 'block_ip', 'isolate_asset',
  'restore_network', 'command', 'kill_process'];
const PLAYBOOK_COMMAND_TYPES = ['isolate_network', 'restore_network', 'enable_firewall',
  'update_antivirus', 'scan_vulnerabilities', 'collect_forensics', 'kill_process', 'run_hardening'];

function playbookArgFields(action) {
  if (action === 'tag_incident') return [{ name: 'tags', label: 'Etiquetas (separadas por coma)', type: 'text' }];
  if (action === 'block_ip') return [{ name: 'ip', label: 'IP pública', type: 'text' }];
  if (action === 'isolate_asset' || action === 'restore_network') {
    return [{ name: 'asset_id', label: 'ID de activo', type: 'text' }];
  }
  if (action === 'command') {
    return [
      { name: 'asset_id', label: 'ID de activo', type: 'text' },
      { name: 'command_type', label: 'Comando', type: 'select', options: PLAYBOOK_COMMAND_TYPES }
    ];
  }
  if (action === 'kill_process') {
    return [
      { name: 'asset_id', label: 'ID de activo', type: 'text' },
      { name: 'pid', label: 'PID (opcional)', type: 'text' },
      { name: 'name', label: 'Nombre de proceso (opcional)', type: 'text' }
    ];
  }
  if (action === 'webhook' || action === 'notify') {
    return [{ name: 'event_type', label: 'Tipo de evento (opcional)', type: 'text' }];
  }
  return [];
}

function renderPlaybookArgs(row, action, existing) {
  const container = row.querySelector('.playbook-step-args');
  if (!container) return;
  container.innerHTML = '';
  playbookArgFields(action).forEach(function (field) {
    const label = document.createElement('label');
    label.textContent = field.label;
    let input;
    const current = existing && existing[field.name] !== undefined ? existing[field.name] : '';
    if (field.type === 'select') {
      input = document.createElement('select');
      field.options.forEach(function (option) {
        const item = document.createElement('option');
        item.value = option;
        item.textContent = option;
        input.appendChild(item);
      });
      input.value = current || field.options[0];
    } else {
      input = document.createElement('input');
      input.type = 'text';
      input.value = Array.isArray(current) ? current.join(', ') : String(current);
    }
    input.setAttribute('data-step-arg', field.name);
    label.appendChild(input);
    container.appendChild(label);
  });
}

function addPlaybookStepRow(action, args, retries, when) {
  const builder = document.getElementById('soc-playbook-builder');
  if (!builder) return;
  const row = document.createElement('div');
  row.className = 'card';
  row.setAttribute('data-playbook-step', '');
  const header = document.createElement('div');
  header.className = 'actions';
  const select = document.createElement('select');
  select.setAttribute('data-step-action', '');
  select.setAttribute('aria-label', 'Acción del paso');
  PLAYBOOK_ACTIONS.forEach(function (option) {
    const item = document.createElement('option');
    item.value = option;
    item.textContent = option;
    select.appendChild(item);
  });
  select.value = action || 'tag_incident';
  const retriesLabel = document.createElement('label');
  retriesLabel.textContent = 'Reintentos (0-5) ';
  const retriesInput = document.createElement('input');
  retriesInput.type = 'number';
  retriesInput.min = '0';
  retriesInput.max = '5';
  retriesInput.value = String(retries || 0);
  retriesInput.setAttribute('data-step-retries', '');
  retriesInput.className = 'field-inline';
  retriesLabel.appendChild(retriesInput);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'secondary';
  remove.textContent = 'Quitar';
  remove.onclick = function () { row.remove(); };
  header.appendChild(select);
  header.appendChild(retriesLabel);
  header.appendChild(remove);
  const argsDiv = document.createElement('div');
  argsDiv.className = 'form-spaced playbook-step-args';
  const whenLabel = document.createElement('label');
  whenLabel.textContent = 'Condición when (JSON opcional; ej. {"previous_status":"completed"}) ';
  const whenInput = document.createElement('input');
  whenInput.type = 'text';
  whenInput.placeholder = '{"previous_status":"completed"}';
  whenInput.setAttribute('data-step-when', '');
  whenInput.value = when && typeof when === 'object' ? JSON.stringify(when) : '';
  whenLabel.appendChild(whenInput);
  row.appendChild(header);
  row.appendChild(argsDiv);
  row.appendChild(whenLabel);
  builder.appendChild(row);
  renderPlaybookArgs(row, select.value, args || {});
  select.onchange = function () { renderPlaybookArgs(row, select.value, {}); };
}

function initPlaybookBuilder() {
  const builder = document.getElementById('soc-playbook-builder');
  if (!builder || builder.getAttribute('data-ready') === '1') return;
  builder.setAttribute('data-ready', '1');
  builder.innerHTML = '';
  addPlaybookStepRow('tag_incident', { tags: ['revisar'] }, 0, null);
  const addButton = document.getElementById('soc-playbook-add-step');
  if (addButton) {
    addButton.onclick = function () { addPlaybookStepRow('tag_incident', {}, 0, null); };
  }
  const raw = document.getElementById('soc-playbook-steps');
  if (raw) {
    raw.addEventListener('input', function () { builder.innerHTML = ''; });
  }
}

function collectPlaybookSteps() {
  const rows = document.querySelectorAll('#soc-playbook-builder [data-playbook-step]');
  if (!rows.length) {
    let parsed;
    try {
      parsed = JSON.parse(document.getElementById('soc-playbook-steps').value);
    } catch (_error) {
      throw new Error('Los pasos JSON no son válidos.');
    }
    if (!Array.isArray(parsed)) throw new Error('Los pasos deben ser un array JSON.');
    return parsed;
  }
  return Array.prototype.map.call(rows, function (row, index) {
    const action = row.querySelector('[data-step-action]').value;
    const args = {};
    row.querySelectorAll('[data-step-arg]').forEach(function (input) {
      const name = input.getAttribute('data-step-arg');
      const value = input.value.trim();
      if (name === 'tags') {
        const tags = value.split(',').map(function (tag) { return tag.trim(); }).filter(Boolean);
        if (tags.length) args.tags = tags;
      } else if (value) {
        args[name] = value;
      }
    });
    const step = { action: action, args: args };
    const retries = Number(row.querySelector('[data-step-retries]').value || 0);
    if (retries > 0) step.retries = Math.min(5, Math.max(0, Math.floor(retries)));
    const whenInput = row.querySelector('[data-step-when]');
    const whenText = whenInput ? whenInput.value.trim() : '';
    if (whenText) {
      let when;
      try {
        when = JSON.parse(whenText);
      } catch (_error) {
        throw new Error('La condición when del paso ' + (index + 1) + ' debe ser JSON válido.');
      }
      if (!when || typeof when !== 'object' || Array.isArray(when)) {
        throw new Error('La condición when del paso ' + (index + 1) + ' debe ser un objeto JSON.');
      }
      step.when = when;
    }
    return step;
  });
}

function renderUeba(data) {
  const container = document.getElementById('soc-ueba-list');
  if (!container) return;
  if (data && data.settings) {
    const sensitivity = document.getElementById('soc-ueba-sensitivity');
    const days = document.getElementById('soc-ueba-baseline-days');
    if (sensitivity) sensitivity.value = data.settings.sensitivity;
    if (days) days.value = data.settings.min_baseline_days;
  }
  const anomalies = (data && data.anomalies) || [];
  container.innerHTML = anomalies.length
    ? '<table><thead><tr><th scope="col">Tipo</th><th scope="col">Entidad</th><th scope="col">Severidad</th><th scope="col">Detalle</th><th scope="col">Acción</th></tr></thead><tbody>' +
      anomalies.map(function (item) {
        const action = canSocWrite()
          ? '<button type="button" class="secondary" data-suppress-kind="' + auth.escapeHtml(item.kind) +
            '" data-suppress-entity="' + auth.escapeHtml(item.entity || '') + '">Silenciar 7 días</button>'
          : '';
        return '<tr><td>' + auth.escapeHtml(item.kind) + '</td><td>' + auth.escapeHtml(item.entity || '') +
          '</td><td>' + auth.escapeHtml(item.severity || '') + '</td><td>' +
          auth.escapeHtml(item.detail || '') + '</td><td>' + action + '</td></tr>';
      }).join('') + '</tbody></table>' +
      (data && data.suppressed_count ? '<p class="small">Anomalías suprimidas: ' + data.suppressed_count + '.</p>' : '')
    : '<p class="empty">Sin anomalías de comportamiento.</p>';
  container.querySelectorAll('[data-suppress-kind]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/ueba/suppressions', {
          method: 'POST',
          body: JSON.stringify({
            kind: button.getAttribute('data-suppress-kind'),
            entity: button.getAttribute('data-suppress-entity'),
            reason: 'Marcado como falso positivo desde el portal',
            expires_hours: 168
          })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo crear la supresión UEBA.'));
        socMessage('soc-ueba-message', 'Anomalía silenciada durante 7 días.', 'success');
        await loadSocUeba();
      } catch (error) {
        socMessage('soc-ueba-message', error.message || 'Error', 'error');
      }
    };
  });
}

async function loadSocUeba() {
  try {
    const res = await auth.authFetch('/api/ueba/anomalies');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar las anomalías UEBA.'));
    renderUeba(await res.json());
  } catch (error) {
    showLoadError(document.getElementById('soc-ueba-list'), error, 'No se pudieron cargar las anomalías UEBA.');
  }
  await loadSocUebaSuppressions();
}

async function loadSocUebaSuppressions() {
  const container = document.getElementById('soc-ueba-suppressions');
  if (!container) return;
  const res = await auth.authFetch('/api/ueba/suppressions');
  if (!res.ok) {
    showLoadError(container, new Error(await auth.readError(res, 'No se pudieron cargar las supresiones UEBA.')), 'No se pudieron cargar las supresiones UEBA.');
    return;
  }
  const items = await res.json();
  container.innerHTML = items.length
    ? '<table><thead><tr><th scope="col">Tipo</th><th scope="col">Entidad</th><th scope="col">Motivo</th><th scope="col">Vence</th><th scope="col">Acción</th></tr></thead><tbody>' +
      items.map(function (item) {
        const action = canSocWrite()
          ? '<button type="button" class="secondary" data-delete-suppression="' + auth.escapeHtml(item.id) + '">Eliminar</button>'
          : 'solo lectura';
        return '<tr><td>' + auth.escapeHtml(item.kind) + '</td><td>' + auth.escapeHtml(item.entity) +
          '</td><td>' + auth.escapeHtml(item.reason || '') + '</td><td>' +
          auth.escapeHtml(item.expires_at ? auth.formatDate(item.expires_at) : 'permanente') +
          '</td><td>' + action + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin supresiones activas.</p>';
  container.querySelectorAll('[data-delete-suppression]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/ueba/suppressions/' +
          encodeURIComponent(button.getAttribute('data-delete-suppression')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar la supresión.'));
        socMessage('soc-ueba-message', 'Supresión eliminada.', 'success');
        await loadSocUeba();
      } catch (error) {
        socMessage('soc-ueba-message', error.message || 'Error', 'error');
      }
    };
  });
}

async function loadSocHardening() {
  const container = document.getElementById('soc-hardening');
  if (!container) return;
  let res;
  try {
    res = await auth.authFetch('/api/hardening/overview');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo cargar el hardening.'));
  } catch (error) {
    showLoadError(container, error, 'No se pudo cargar el hardening.');
    return;
  }
  try {
  const h = await res.json();
  container.innerHTML =
    '<p><strong>Score de hardening:</strong> ' + Number(h.score_percent || 0).toFixed(1) + '% (' +
    h.passed + ' OK / ' + h.failed + ' fallidos)</p>' +
    ((h.findings || []).length
      ? '<table><thead><tr><th scope="col">Host</th><th scope="col">Check</th><th scope="col">Estado</th><th scope="col">Recomendación</th><th scope="col">Acción</th></tr></thead><tbody>' +
        h.findings.map(function (f) {
          const action = f.status !== 'passed' && canSocWrite()
            ? '<button type="button" class="secondary" data-remediate-finding="' + auth.escapeHtml(f.id) + '">Remediar</button>'
            : '';
          return '<tr><td>' + auth.escapeHtml(f.hostname) + '</td><td>' + auth.escapeHtml(f.check_name) + '</td><td>' +
            auth.escapeHtml(f.status) + '</td><td>' + auth.escapeHtml(f.recommendation || '') + '</td><td>' + action + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin hallazgos.</p>');
  container.querySelectorAll('[data-remediate-finding]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/hardening/remediate', {
          method: 'POST', body: JSON.stringify({ finding_id: button.getAttribute('data-remediate-finding') })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo solicitar la remediación.'));
        const data = await res.json();
        socMessage('soc-remediate-message', 'Remediación encolada: ' + (data.commands || []).length + ' comando(s).',
          'success');
      } catch (error) {
        socMessage('soc-remediate-message', error.message || 'Error', 'error');
      }
    };
  });
  } catch (error) {
    showLoadError(container, error, 'No se pudo cargar el hardening.');
  }
}

async function loadSocDiscovery() {
  const list = document.getElementById('soc-discovery-list');
  if (!list) return;
  const res = await auth.authFetch('/api/discovery/assets');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar los activos descubiertos.')), 'No se pudieron cargar los activos descubiertos.');
    return;
  }
  const assets = await res.json();
  list.innerHTML = assets.length
    ? '<table><thead><tr><th scope="col">IP</th><th scope="col">Hostname</th><th scope="col">Fuente</th><th scope="col">Último visto</th><th scope="col">Estado</th></tr></thead><tbody>' +
      assets.map(function (item) {
        const action = item.promoted_asset_id
          ? 'Promovido'
          : (canSocWrite()
            ? '<button type="button" class="secondary" data-promote-discovery="' + auth.escapeHtml(item.id) + '">Promover a activo</button>'
            : 'Pendiente');
        return '<tr><td>' + auth.escapeHtml(item.ip) + '</td><td>' + auth.escapeHtml(item.hostname || '') +
          '</td><td>' + auth.escapeHtml(item.source) + '</td><td>' + auth.escapeHtml(auth.formatDate(item.last_seen)) +
          '</td><td>' + action + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin activos descubiertos.</p>';
  list.querySelectorAll('[data-promote-discovery]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/discovery/assets/' + encodeURIComponent(button.getAttribute('data-promote-discovery')) + '/promote', {
          method: 'POST', body: '{}'
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo promover el activo.'));
        const data = await res.json();
        socMessage('soc-discovery-message', 'Activo creado: ' + data.hostname +
          '. Token de agente generado (se muestra solo ahora; configúralo en el host).', 'success');
        await loadSocDiscovery();
        await loadSocPanelOverview();
      } catch (error) {
        socMessage('soc-discovery-message', error.message || 'Error', 'error');
      }
    };
  });
  const metrics = document.getElementById('soc-metrics-list');
  try {
    const metricsRes = await auth.authFetch('/api/metrics/samples?limit=10');
    if (!metricsRes.ok) throw new Error(await auth.readError(metricsRes, 'No se pudieron cargar las métricas recientes.'));
    const samples = await metricsRes.json();
    metrics.innerHTML = samples.length
      ? '<table><thead><tr><th scope="col">Fuente</th><th scope="col">Métrica</th><th scope="col">Valor</th><th scope="col">Fecha</th></tr></thead><tbody>' +
        samples.map(function (sample) {
          return '<tr><td>' + auth.escapeHtml(sample.source) + '</td><td>' + auth.escapeHtml(sample.metric_name) +
            '</td><td>' + auth.escapeHtml(String(sample.value)) + '</td><td>' +
            auth.escapeHtml(auth.formatDate(sample.created_at)) + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin métricas recientes.</p>';
  } catch (error) {
    showLoadError(metrics, error, 'No se pudieron cargar las métricas recientes.');
  }
}

async function loadSocHunts() {
  const list = document.getElementById('soc-hunts-list');
  if (!list) return;
  const res = await auth.authFetch('/api/hunts/saved');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar las hipótesis.')), 'No se pudieron cargar las hipótesis.');
    return;
  }
  const hunts = await res.json();
  list.innerHTML = hunts.length
    ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">Frecuencia</th><th scope="col">Activo</th><th scope="col">Último resultado</th><th scope="col">Acciones</th></tr></thead><tbody>' +
      hunts.map(function (hunt) {
        const actions = canSocWrite()
          ? '<button type="button" class="secondary" data-run-hunt="' + auth.escapeHtml(hunt.id) + '">Ejecutar</button> ' +
            (hunt.schedule_frequency
              ? '<button type="button" class="secondary" data-toggle-hunt="' + auth.escapeHtml(hunt.id) + '" data-enabled="' +
                (hunt.enabled ? 'false' : 'true') + '">' + (hunt.enabled ? 'Desactivar' : 'Activar') + '</button>'
              : '')
          : 'solo lectura';
        return '<tr><td>' + auth.escapeHtml(hunt.name) + '</td><td>' +
          auth.escapeHtml(hunt.schedule_frequency || 'manual') + '</td><td>' + (hunt.enabled ? 'sí' : 'no') +
          '</td><td>' + auth.escapeHtml(hunt.last_run_at ? auth.formatDate(hunt.last_run_at) : 'nunca') + '</td><td>' +
          actions + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin hipótesis guardadas.</p>';
  list.querySelectorAll('[data-run-hunt]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/hunts/saved/' + encodeURIComponent(button.getAttribute('data-run-hunt')) + '/run', {
          method: 'POST', body: '{}'
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo ejecutar la hipótesis.'));
        const data = await res.json();
        socMessage('soc-hunt-message', 'Eventos encontrados: ' + data.count +
          (data.incident_id ? ' · incidente ' + data.incident_id : ''), 'success');
        await loadSocHunts();
      } catch (error) {
        socMessage('soc-hunt-message', error.message || 'Error', 'error');
      }
    };
  });
  list.querySelectorAll('[data-toggle-hunt]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/hunts/saved/' + encodeURIComponent(button.getAttribute('data-toggle-hunt')), {
          method: 'PATCH',
          body: JSON.stringify({ enabled: button.getAttribute('data-enabled') === 'true' })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo actualizar la programación.'));
        await loadSocHunts();
      } catch (error) {
        socMessage('soc-hunt-message', error.message || 'Error', 'error');
      }
    };
  });
}

async function loadSocFeeds() {
  const list = document.getElementById('soc-feeds-list');
  if (!list) return;
  const res = await auth.authFetch('/api/threat-intel/feeds');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar los feeds.')), 'No se pudieron cargar los feeds.');
    return;
  }
  const feeds = await res.json();
  list.innerHTML = feeds.length
    ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">Tipo</th><th scope="col">Estado</th><th scope="col">Última ejecución</th><th scope="col">Acciones</th></tr></thead><tbody>' +
      feeds.map(function (feed) {
        const actions = canSocWrite()
          ? '<button type="button" class="secondary" data-run-feed="' + auth.escapeHtml(feed.id) + '">Ejecutar</button> ' +
            '<button type="button" class="secondary" data-delete-feed="' + auth.escapeHtml(feed.id) + '">Eliminar</button>'
          : 'solo lectura';
        return '<tr><td>' + auth.escapeHtml(feed.name) + '</td><td>' + auth.escapeHtml(feed.feed_type) +
          '</td><td>' + auth.escapeHtml(feed.last_status || 'pendiente') + (feed.last_error ? ': ' + auth.escapeHtml(feed.last_error) : '') +
          '</td><td>' + auth.escapeHtml(feed.last_run_at ? auth.formatDate(feed.last_run_at) : 'nunca') + '</td><td>' +
          actions + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin feeds configurados.</p>';
  list.querySelectorAll('[data-run-feed]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/threat-intel/feeds/' + encodeURIComponent(button.getAttribute('data-run-feed')) + '/run', {
          method: 'POST', body: '{}'
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo ejecutar el feed.'));
        const data = await res.json();
        socMessage('soc-feed-message', 'Indicadores importados: ' + data.imported + '.', 'success');
        await loadSocFeeds();
      } catch (error) {
        socMessage('soc-feed-message', error.message || 'Error', 'error');
        await loadSocFeeds();
      }
    };
  });
  list.querySelectorAll('[data-delete-feed]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/threat-intel/feeds/' + encodeURIComponent(button.getAttribute('data-delete-feed')), {
          method: 'DELETE'
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el feed.'));
        await loadSocFeeds();
      } catch (error) {
        socMessage('soc-feed-message', error.message || 'Error', 'error');
      }
    };
  });
}

async function loadSocPlaybooks() {
  const list = document.getElementById('soc-playbooks-list');
  if (!list) return;
  setLoading(list, 'Cargando playbooks...');
  try {
    const res = await auth.authFetch('/api/playbooks');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar los playbooks.'));
    const playbooks = await res.json();
    list.innerHTML = playbooks.length
      ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">Disparador</th><th scope="col">Estado</th><th scope="col">Pasos</th><th scope="col">Acciones</th></tr></thead><tbody>' +
        playbooks.map(function (pb) {
          const stepNames = (pb.steps || []).map(function (step) {
            return step.action + (step.requires_approval ? ' (aprobación)' : '') +
              (step.when ? ' si ' + JSON.stringify(step.when) : '');
          }).join(', ');
          const actions = canSocWrite()
            ? '<button type="button" class="secondary" data-dryrun-playbook="' + auth.escapeHtml(pb.id) + '">Simular</button> ' +
              '<button type="button" class="secondary" data-run-playbook="' + auth.escapeHtml(pb.id) + '">Ejecutar ahora</button> ' +
              '<button type="button" class="secondary" data-delete-playbook="' + auth.escapeHtml(pb.id) + '">Eliminar</button>'
            : 'solo lectura';
          return '<tr><td>' + auth.escapeHtml(pb.name) + '</td><td>' + auth.escapeHtml(pb.trigger_event) +
            '</td><td>' + (pb.enabled ? 'activo' : 'inactivo') + '</td><td>' + auth.escapeHtml(stepNames) + '</td><td>' +
            actions + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin playbooks.</p>';

    const incidentInput = document.getElementById('soc-playbook-incident');
    const dryResult = document.getElementById('soc-playbook-dryrun-result');
    const runPlaybook = async function (button, dryRun) {
      const incidentId = incidentInput ? incidentInput.value.trim() : '';
      const payload = {};
      if (incidentId) payload.incident_id = incidentId;
      if (dryRun) payload.dry_run = true;
      button.disabled = true;
      try {
        const res = await auth.authFetch('/api/playbooks/' +
          encodeURIComponent(button.getAttribute(dryRun ? 'data-dryrun-playbook' : 'data-run-playbook')) + '/run', {
          method: 'POST', body: JSON.stringify(payload)
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo ' + (dryRun ? 'simular' : 'ejecutar') + ' el playbook.'));
        const data = await res.json();
        if (dryRun) {
          const steps = (data.results || []).map(function (step) {
            return 'paso ' + (Number(step.index) + 1) + ' ' + step.action + ': ' + step.status +
              (step.reason ? ' (' + step.reason + ')' : '');
          });
          if (dryResult) {
            dryResult.innerHTML = '<p class="success">Simulación de ' +
              auth.escapeHtml(data.playbook_name || data.playbook_id) +
              (data.incident_id ? ' sobre ' + auth.escapeHtml(data.incident_id) : ' sin incidente') +
              ': se ejecutarían ' + auth.escapeHtml(data.would_run) +
              ', requieren aprobación ' + auth.escapeHtml(data.would_require_approval) +
              ', omitidos ' + auth.escapeHtml(data.skipped) + '.</p>' +
              (steps.length ? '<p class="small">' + auth.escapeHtml(steps.join(' · ')) + '</p>' : '');
          }
          socMessage('soc-playbook-message', 'Simulación completada sin persistir cambios.', 'success');
        } else {
          socMessage('soc-playbook-message', 'Ejecución ' + data.id + ': ' + data.status + '.', 'success');
          await loadSocPlaybookRuns();
        }
      } catch (error) {
        if (dryRun && dryResult) {
          dryResult.innerHTML = '<p class="error">' + auth.escapeHtml(error.message || 'No se pudo simular el playbook.') + '</p>';
        }
        socMessage('soc-playbook-message', error.message || 'Error', 'error');
      } finally {
        button.disabled = false;
      }
    };
    list.querySelectorAll('[data-dryrun-playbook]').forEach(function (button) {
      button.onclick = function () { runPlaybook(button, true); };
    });
    list.querySelectorAll('[data-run-playbook]').forEach(function (button) {
      button.onclick = function () { runPlaybook(button, false); };
    });
    list.querySelectorAll('[data-delete-playbook]').forEach(function (button) {
      button.onclick = async function () {
        try {
          const res = await auth.authFetch('/api/playbooks/' + encodeURIComponent(button.getAttribute('data-delete-playbook')), {
            method: 'DELETE'
          });
          if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el playbook.'));
          await loadSocPlaybooks();
        } catch (error) {
          socMessage('soc-playbook-message', error.message || 'Error', 'error');
        }
      };
    });
    await loadSocPlaybookRuns();
  } catch (error) {
    showLoadError(list, error, 'No se pudieron cargar los playbooks.');
  }
}

async function loadSocPlaybookRuns() {
  const list = document.getElementById('soc-playbook-runs');
  if (!list) return;
  setLoading(list, 'Cargando ejecuciones...');
  try {
    const res = await auth.authFetch('/api/playbooks/runs');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudieron cargar las ejecuciones.'));
    const runs = await res.json();
    list.innerHTML = runs.length
      ? '<table><thead><tr><th scope="col">Ejecución</th><th scope="col">Incidente</th><th scope="col">Estado</th><th scope="col">Pasos</th><th scope="col">Acciones</th></tr></thead><tbody>' +
        runs.map(function (run) {
          const steps = (run.results || []).map(function (step) {
            const attempts = step.attempts ? ' (' + step.attempts + ' intento' + (step.attempts > 1 ? 's' : '') + ')' : '';
            const reason = step.reason ? ' [' + step.reason + ']' : '';
            return step.action + ': ' + step.status + attempts + reason;
          }).join(', ');
          let actions = '';
          if (run.status === 'awaiting_approval') {
            actions = canSocApprove()
              ? '<button type="button" data-approve-run="' + auth.escapeHtml(run.id) + '">Aprobar</button> ' +
                '<button type="button" class="secondary" data-reject-run="' + auth.escapeHtml(run.id) + '">Rechazar</button>'
              : 'pendiente de aprobación';
            if (canSocWrite()) {
              actions += (actions ? ' ' : '') +
                '<button type="button" class="secondary" data-cancel-run="' + auth.escapeHtml(run.id) + '">Cancelar</button>';
            }
          } else if (['running', 'approving'].indexOf(run.status) >= 0 && canSocWrite()) {
            actions = '<button type="button" class="secondary" data-cancel-run="' + auth.escapeHtml(run.id) + '">Cancelar solicitud</button>';
          }
          const rollbackSummary = (run.rollback_results || []).map(function (item) {
            return (item.rollback_action || item.action) + ': ' + item.status;
          }).join(', ');
          if (rollbackSummary) {
            actions += (actions ? ' ' : '') + '<span class="small">Rollback: ' + auth.escapeHtml(rollbackSummary) + '</span>';
          }
          if (canSocApprove() && ['completed', 'failed', 'rejected', 'cancelled'].indexOf(run.status) >= 0) {
            actions += (actions ? ' ' : '') +
              '<button type="button" class="secondary" data-rollback-run="' + auth.escapeHtml(run.id) + '">Revertir acciones</button>';
          }
          if (run.status === 'rolled_back' && !rollbackSummary) {
            actions = 'revertida';
          }
          return '<tr><td>' + auth.escapeHtml(run.id) + '</td><td>' + auth.escapeHtml(run.incident_id || '') +
            '</td><td>' + auth.escapeHtml(run.status) + '</td><td>' + auth.escapeHtml(steps) + '</td><td>' + actions + '</td></tr>';
        }).join('') + '</tbody></table>'
      : '<p class="empty">Sin ejecuciones.</p>';
    const act = async function (runId, action) {
      try {
        const res = await auth.authFetch('/api/playbooks/runs/' + encodeURIComponent(runId) + '/' + action, {
          method: 'POST', body: '{}'
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo actualizar la ejecución.'));
        await loadSocPlaybookRuns();
      } catch (error) {
        socMessage('soc-playbook-message', error.message || 'Error', 'error');
      }
    };
    list.querySelectorAll('[data-approve-run]').forEach(function (button) {
      button.onclick = function () { act(button.getAttribute('data-approve-run'), 'approve'); };
    });
    list.querySelectorAll('[data-reject-run]').forEach(function (button) {
      button.onclick = function () { act(button.getAttribute('data-reject-run'), 'reject'); };
    });
    list.querySelectorAll('[data-cancel-run]').forEach(function (button) {
      button.onclick = function () { act(button.getAttribute('data-cancel-run'), 'cancel'); };
    });
    list.querySelectorAll('[data-rollback-run]').forEach(function (button) {
      button.onclick = async function () {
        try {
          const res = await auth.authFetch('/api/playbooks/runs/' +
            encodeURIComponent(button.getAttribute('data-rollback-run')) + '/rollback', {
            method: 'POST', body: '{}'
          });
          if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo revertir la ejecución.'));
          const data = await res.json();
          const applied = (data.rollback_results || []).filter(function (item) { return item.status === 'completed'; }).length;
          const skipped = (data.rollback_results || []).filter(function (item) { return item.status === 'skipped'; }).length;
          const failed = (data.rollback_results || []).filter(function (item) { return item.status === 'failed'; }).length;
          socMessage('soc-playbook-message', 'Rollback aplicado: ' + applied + ' reversibles, ' +
            skipped + ' omitidos, ' + failed + ' fallidos.', failed ? 'error' : 'success');
          await loadSocPlaybookRuns();
        } catch (error) {
          socMessage('soc-playbook-message', error.message || 'Error', 'error');
        }
      };
    });
  } catch (error) {
    showLoadError(list, error, 'No se pudieron cargar las ejecuciones.');
  }
}

async function loadSocForensics() {
  const list = document.getElementById('soc-forensics-list');
  if (!list) return;
  const res = await auth.authFetch('/api/forensics');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar las recolecciones forenses.')), 'No se pudieron cargar las recolecciones forenses.');
    return;
  }
  const collections = await res.json();
  list.innerHTML = collections.length
    ? '<table><thead><tr><th scope="col">Recolección</th><th scope="col">Incidente</th><th scope="col">Estado</th><th scope="col">SHA-256</th><th scope="col">Acciones</th></tr></thead><tbody>' +
      collections.map(function (item) {
        const hash = item.artifacts_hash ? item.artifacts_hash.slice(0, 16) + '…' : 'pendiente';
        const actions = item.status === 'completed'
          ? (canSocWrite()
            ? '<button type="button" class="secondary" data-verify-forensic="' + auth.escapeHtml(item.id) + '">Verificar integridad</button> ' +
              '<button type="button" class="secondary" data-chain-forensic="' + auth.escapeHtml(item.id) + '">Verificar cadena</button> ' +
              '<button type="button" class="secondary" data-custody-forensic="' + auth.escapeHtml(item.id) + '">Registrar acceso</button> ' +
              '<button type="button" class="secondary" data-seal-forensic="' + auth.escapeHtml(item.id) + '">Sellar</button> ' +
              '<button type="button" class="secondary" data-manifest-forensic="' + auth.escapeHtml(item.id) + '">Exportar manifiesto</button>'
            : 'solo lectura')
          : '';
        return '<tr><td>' + auth.escapeHtml(item.id) + '</td><td>' + auth.escapeHtml(item.incident_id || '') +
          '</td><td>' + auth.escapeHtml(item.status) + '</td><td>' + auth.escapeHtml(hash) + '</td><td>' + actions + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin recolecciones forenses.</p>';
  list.querySelectorAll('[data-verify-forensic]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const id = button.getAttribute('data-verify-forensic');
        const res = await auth.authFetch('/api/forensics/' + encodeURIComponent(id) + '/verify');
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo verificar la evidencia.'));
        const data = await res.json();
        socMessage('soc-forensics-message', data.intact
          ? 'Evidencia íntegra: hash SHA-256 y firma HMAC válidos.'
          : 'ALERTA: la evidencia no supera la verificación de integridad.', data.intact ? 'success' : 'error');
        await loadSocForensics();
      } catch (error) {
        socMessage('soc-forensics-message', error.message || 'Error', 'error');
      }
    };
  });
  list.querySelectorAll('[data-custody-forensic]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const id = button.getAttribute('data-custody-forensic');
        const res = await auth.authFetch('/api/forensics/' + encodeURIComponent(id) + '/custody', {
          method: 'POST', body: JSON.stringify({ action: 'accessed', details: { source: 'portal' } })
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo registrar el acceso.'));
        socMessage('soc-forensics-message', 'Evento de cadena de custodia registrado.', 'success');
      } catch (error) {
        socMessage('soc-forensics-message', error.message || 'Error', 'error');
      }
    };
  });
  list.querySelectorAll('[data-chain-forensic]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const id = button.getAttribute('data-chain-forensic');
        const res = await auth.authFetch('/api/forensics/' + encodeURIComponent(id) + '/custody/verify');
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo verificar la cadena de custodia.'));
        const data = await res.json();
        socMessage('soc-forensics-message', data.valid
          ? 'Cadena de custodia válida: ' + data.entries + ' entradas (raíz ' +
            (data.root_hash ? data.root_hash.slice(0, 16) + '…' : 'sin hash') + ').'
          : 'ALERTA: cadena de custodia rota en la entrada ' + data.broken_index + '.',
          data.valid ? 'success' : 'error');
      } catch (error) {
        socMessage('soc-forensics-message', error.message || 'Error', 'error');
      }
    };
  });
  list.querySelectorAll('[data-seal-forensic]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const id = button.getAttribute('data-seal-forensic');
        const res = await auth.authFetch('/api/forensics/' + encodeURIComponent(id) + '/seal', {
          method: 'POST', body: '{}'
        });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo sellar el manifiesto forense.'));
        const data = await res.json();
        socMessage('soc-forensics-message', 'Manifiesto sellado (' + data.provider + '): ' +
          data.seal_hash.slice(0, 16) + '… → ' + data.object_uri, 'success');
      } catch (error) {
        socMessage('soc-forensics-message', error.message || 'Error', 'error');
      }
    };
  });
  list.querySelectorAll('[data-manifest-forensic]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const id = button.getAttribute('data-manifest-forensic');
        const res = await auth.authFetch('/api/forensics/' + encodeURIComponent(id) + '/manifest');
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo exportar el manifiesto.'));
        const data = await res.json();
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = 'forensic-manifest-' + id + '.json';
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        socMessage('soc-forensics-message', 'Manifiesto exportado con hash y firma.', 'success');
        await loadSocForensics();
      } catch (error) {
        socMessage('soc-forensics-message', error.message || 'Error', 'error');
      }
    };
  });
}


async function loadSocCollectors() {
  const status = document.getElementById('soc-collectors-status');
  if (status) {
    try {
      const res = await auth.authFetch('/api/collectors/status');
      if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo cargar el estado de colectores.'));
      if (res.ok) {
        const c = await res.json();
        status.textContent = 'Listener NetFlow: ' +
          (c.netflow_listener ? 'activo' : 'desactivado (configura NETFLOW_LISTEN)') +
          ' · Bindings NetFlow: ' + c.netflow_bindings +
          ' · Muestras NetFlow 24h: ' + c.netflow_samples_24h +
          ' · Objetivos SNMP: ' + c.snmp_targets +
          ' · Muestras SNMP 24h: ' + c.snmp_samples_24h +
          ' · Syslog UDP/TCP: ' + (c.syslog_listener_udp ? 'sí' : 'no') + '/' +
          (c.syslog_listener_tcp ? 'sí' : 'no') +
          ' · Bindings Syslog: ' + c.syslog_bindings +
          ' · Eventos Syslog 24h: ' + c.syslog_events_24h;
      }
    } catch (error) {
      status.textContent = (error && error.message) || 'No se pudo cargar el estado de colectores.';
      status.className = 'small error';
    }
  }
  await Promise.allSettled([loadSocScans(), loadSocSnmp(), loadSocNetflow(), loadSocSyslog()]);
}

async function loadSocScans() {
  const list = document.getElementById('soc-scans-list');
  if (!list) return;
  const res = await auth.authFetch('/api/discovery/scans');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar los escaneos.')), 'No se pudieron cargar los escaneos.');
    return;
  }
  const scans = await res.json();
  list.innerHTML = scans.length
    ? '<table><thead><tr><th scope="col">Escaneo</th><th scope="col">CIDR</th><th scope="col">Estado</th><th scope="col">Hosts</th><th scope="col">Hallados</th><th scope="col">Fecha</th></tr></thead><tbody>' +
      scans.map(function (scan) {
        return '<tr><td>' + auth.escapeHtml(scan.id) + '</td><td>' + auth.escapeHtml(scan.cidr) +
          '</td><td>' + auth.escapeHtml(scan.status) +
          (scan.error ? ': ' + auth.escapeHtml(scan.error) : '') +
          '</td><td>' + auth.escapeHtml(String(scan.hosts_scanned)) +
          '</td><td>' + auth.escapeHtml(String(scan.hosts_found)) +
          '</td><td>' + auth.escapeHtml(auth.formatDate(scan.created_at)) + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin escaneos registrados.</p>';
}

async function loadSocSnmp() {
  const list = document.getElementById('soc-snmp-list');
  if (!list) return;
  const res = await auth.authFetch('/api/collectors/snmp');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar los objetivos SNMP.')), 'No se pudieron cargar los objetivos SNMP.');
    return;
  }
  const targets = await res.json();
  list.innerHTML = targets.length
    ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">Host</th><th scope="col">Intervalo</th><th scope="col">Último estado</th><th scope="col">Acciones</th></tr></thead><tbody>' +
      targets.map(function (target) {
        let actions = 'solo lectura';
        if (canSocManage()) {
          actions = '<button type="button" class="secondary" data-poll-snmp="' + auth.escapeHtml(target.id) +
            '">Consultar ahora</button> <button type="button" class="secondary" data-delete-snmp="' +
            auth.escapeHtml(target.id) + '">Eliminar</button>';
        } else if (canSocWrite()) {
          actions = '<button type="button" class="secondary" data-poll-snmp="' + auth.escapeHtml(target.id) +
            '">Consultar ahora</button>';
        }
        return '<tr><td>' + auth.escapeHtml(target.name) + '</td><td>' +
          auth.escapeHtml(target.host) + ':' + auth.escapeHtml(String(target.port)) +
          '</td><td>' + auth.escapeHtml(String(target.interval_seconds)) + 's</td><td>' +
          auth.escapeHtml(target.last_status || 'pendiente') +
          (target.last_error ? ': ' + auth.escapeHtml(target.last_error) : '') +
          '</td><td>' + actions + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin objetivos SNMP.</p>';
  list.querySelectorAll('[data-poll-snmp]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/collectors/snmp/' +
          encodeURIComponent(button.getAttribute('data-poll-snmp')) + '/poll', { method: 'POST', body: '{}' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo consultar el objetivo SNMP.'));
        const data = await res.json();
        socMessage('soc-snmp-message', data.ok
          ? 'SNMP OK: ' + data.sys_name + ' · uptime ' + data.uptime_ticks + ' ticks'
          : 'SNMP con error: ' + (data.error || 'desconocido'), data.ok ? 'success' : 'error');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-snmp-message', error.message || 'Error', 'error');
      }
    };
  });
  list.querySelectorAll('[data-delete-snmp]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/collectors/snmp/' +
          encodeURIComponent(button.getAttribute('data-delete-snmp')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el objetivo SNMP.'));
        socMessage('soc-snmp-message', 'Objetivo SNMP eliminado.', 'success');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-snmp-message', error.message || 'Error', 'error');
      }
    };
  });
}

async function loadSocNetflow() {
  const list = document.getElementById('soc-netflow-list');
  if (!list) return;
  const res = await auth.authFetch('/api/collectors/netflow/bindings');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar los bindings NetFlow.')), 'No se pudieron cargar los bindings NetFlow.');
    return;
  }
  const bindings = await res.json();
  list.innerHTML = bindings.length
    ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">IP exportadora</th><th scope="col">Creado</th><th scope="col">Acciones</th></tr></thead><tbody>' +
      bindings.map(function (binding) {
        const actions = canSocManage()
          ? '<button type="button" class="secondary" data-delete-netflow="' + auth.escapeHtml(binding.id) +
            '">Eliminar</button>'
          : 'solo lectura';
        return '<tr><td>' + auth.escapeHtml(binding.name) + '</td><td>' +
          auth.escapeHtml(binding.exporter_ip) + '</td><td>' +
          auth.escapeHtml(auth.formatDate(binding.created_at)) + '</td><td>' + actions + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin bindings NetFlow.</p>';
  list.querySelectorAll('[data-delete-netflow]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/collectors/netflow/bindings/' +
          encodeURIComponent(button.getAttribute('data-delete-netflow')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el binding NetFlow.'));
        socMessage('soc-netflow-message', 'Binding NetFlow eliminado.', 'success');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-netflow-message', error.message || 'Error', 'error');
      }
    };
  });
}

async function loadSocSyslog() {
  const list = document.getElementById('soc-syslog-list');
  if (!list) return;
  const res = await auth.authFetch('/api/collectors/syslog/bindings');
  if (!res.ok) {
    showLoadError(list, new Error(await auth.readError(res, 'No se pudieron cargar los bindings Syslog.')), 'No se pudieron cargar los bindings Syslog.');
    return;
  }
  const bindings = await res.json();
  list.innerHTML = bindings.length
    ? '<table><thead><tr><th scope="col">Nombre</th><th scope="col">IP exportadora</th><th scope="col">Creado</th><th scope="col">Acciones</th></tr></thead><tbody>' +
      bindings.map(function (binding) {
        const actions = canSocManage()
          ? '<button type="button" class="secondary" data-delete-syslog="' + auth.escapeHtml(binding.id) +
            '">Eliminar</button>'
          : 'solo lectura';
        return '<tr><td>' + auth.escapeHtml(binding.name) + '</td><td>' +
          auth.escapeHtml(binding.exporter_ip) + '</td><td>' +
          auth.escapeHtml(auth.formatDate(binding.created_at)) + '</td><td>' + actions + '</td></tr>';
      }).join('') + '</tbody></table>'
    : '<p class="empty">Sin bindings Syslog.</p>';
  list.querySelectorAll('[data-delete-syslog]').forEach(function (button) {
    button.onclick = async function () {
      try {
        const res = await auth.authFetch('/api/collectors/syslog/bindings/' +
          encodeURIComponent(button.getAttribute('data-delete-syslog')), { method: 'DELETE' });
        if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo eliminar el binding Syslog.'));
        socMessage('soc-syslog-message', 'Binding Syslog eliminado.', 'success');
        await loadSocCollectors();
      } catch (error) {
        socMessage('soc-syslog-message', error.message || 'Error', 'error');
      }
    };
  });
}

async function loadSocPanelOverview() {
  const target = document.getElementById('soc-overview');
  try {
    const res = await auth.authFetch('/api/monitoring/overview');
    if (!res.ok) throw new Error(await auth.readError(res, 'No se pudo cargar el resumen SOC.'));
    const o = await res.json();
  document.getElementById('soc-overview').innerHTML =
    '<p><strong>Activos:</strong> ' + o.assets_total + ' (online ' + o.assets_online +
    ', offline ' + o.assets_offline + ', aislados ' + o.assets_isolated + ')</p>' +
    '<p><strong>Telemetría 24h:</strong> ' + o.telemetry_24h +
    ' · <strong>Controles fallidos:</strong> ' + o.controls_failed +
    ' · <strong>Hardening fallido:</strong> ' + o.hardening_failed +
    ' · <strong>Incidentes abiertos:</strong> ' + o.open_incidents +
    ' · <strong>Activos descubiertos pendientes:</strong> ' + (o.discovered_pending || 0) +
    ' · <strong>Muestras de métricas 24h:</strong> ' + (o.metric_samples_24h || 0) + '</p>' +
    '<p><strong>Monitores:</strong> ' + ((o.monitors || []).map(function (m) {
      return auth.escapeHtml(m.name + ': ' + m.status);
    }).join(', ') || 'ninguno') + '</p>';
  } catch (error) {
    showLoadError(target, error, 'No se pudo cargar el resumen SOC.');
  }
}

async function loadSocPanel() {
  const section = document.getElementById('soc-section');
  if (section) section.hidden = false;
  setupSocActions();
  try {
    const assetsRes = await auth.authFetch('/api/assets');
    if (!assetsRes.ok) {
      showLoadError(document.getElementById('soc-assets-list'), new Error(await auth.readError(assetsRes, 'No se pudieron cargar los activos.')), 'No se pudieron cargar los activos.');
    } else {
      const assets = await assetsRes.json();
      document.getElementById('soc-assets-list').innerHTML = assets.length
        ? '<table><thead><tr><th scope="col">Host</th><th scope="col">IP</th><th scope="col">SO</th><th scope="col">Criticidad</th><th scope="col">Estado</th><th scope="col">Aislado</th></tr></thead><tbody>' +
          assets.map(function (asset) {
            return '<tr><td>' + auth.escapeHtml(asset.hostname) + '</td><td>' + auth.escapeHtml(asset.ip) + '</td><td>' +
              auth.escapeHtml(asset.os) + '</td><td>' + auth.escapeHtml(asset.criticality) + '</td><td>' +
              auth.escapeHtml(asset.status) + '</td><td>' + (asset.isolated ? 'sí' : 'no') + '</td></tr>';
          }).join('') + '</tbody></table>'
        : '<p class="empty">Sin activos registrados.</p>';
    }
  } catch (error) {
    showLoadError(document.getElementById('soc-assets-list'), error, 'No se pudieron cargar los activos.');
  }
  await Promise.allSettled([
    loadSocPanelOverview(),
    loadSocHardening(),
    loadSocDiscovery(),
    loadSocHunts(),
    loadSocFeeds(),
    loadSocPlaybooks(),
    loadSocForensics(),
    loadSocCollectors(),
    loadSocUeba()
  ]);
}
