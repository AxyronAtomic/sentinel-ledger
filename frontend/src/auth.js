(function () {
  const CSRF_COOKIE = 'sentinel_csrf';
  const CSRF_HEADER = 'X-CSRF-Token';

  function getCookie(name) {
    const prefix = name + '=';
    const cookies = document.cookie ? document.cookie.split(';') : [];
    for (const raw of cookies) {
      const cookie = raw.trim();
      if (cookie.startsWith(prefix)) {
        return decodeURIComponent(cookie.slice(prefix.length));
      }
    }
    return null;
  }

  function getCsrfToken() {
    return getCookie(CSRF_COOKIE);
  }

  function safeNext() {
    const params = new URLSearchParams(window.location.search);
    const next = params.get('next') || '/';
    return next.startsWith('/') && !next.startsWith('//') ? next : '/';
  }

  function redirectToLogin() {
    if (window.location.pathname === '/login') return;
    const next = window.location.pathname + window.location.search;
    window.location.replace('/login?next=' + encodeURIComponent(next));
  }

  function buildHeaders(options, includeCsrf) {
    const headers = Object.assign({}, options.headers || {});
    const method = String(options.method || 'GET').toUpperCase();
    const hasContentType = Object.keys(headers).some(function (key) {
      return key.toLowerCase() === 'content-type';
    });
    if (options.body && !hasContentType) headers['Content-Type'] = 'application/json';
    if (includeCsrf && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const csrf = getCsrfToken();
      if (csrf) headers[CSRF_HEADER] = csrf;
    }
    return headers;
  }

  async function refreshSession() {
    const headers = { 'Content-Type': 'application/json' };
    const csrf = getCsrfToken();
    if (csrf) headers[CSRF_HEADER] = csrf;
    try {
      const response = await fetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'same-origin',
        headers: headers,
        body: '{}'
      });
      return response.ok;
    } catch (error) {
      console.warn('No se pudo renovar la sesión:', error);
      return false;
    }
  }

  async function authFetch(path, options) {
    const requestOptions = options || {};
    let response = await fetch(
      path,
      Object.assign({}, requestOptions, {
        credentials: 'same-origin',
        headers: buildHeaders(requestOptions, true)
      })
    );

    if (response.status === 401) {
      const refreshed = await refreshSession();
      if (!refreshed) {
        redirectToLogin();
        throw new Error('Sesión expirada');
      }
      response = await fetch(
        path,
        Object.assign({}, requestOptions, {
          credentials: 'same-origin',
          headers: buildHeaders(requestOptions, true)
        })
      );
      if (response.status === 401) {
        redirectToLogin();
        throw new Error('Sesión expirada');
      }
    }
    return response;
  }

  async function loadCurrentUser() {
    const response = await authFetch('/api/users/me');
    if (!response.ok) throw new Error(await readError(response, 'No se pudo cargar el usuario'));
    return response.json();
  }

  async function logout() {
    const headers = { 'Content-Type': 'application/json' };
    const csrf = getCsrfToken();
    if (csrf) headers[CSRF_HEADER] = csrf;
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
        headers: headers,
        body: '{}'
      });
    } catch (error) {
      // El cierre de sesión local debe continuar aunque falle la red.
      console.warn('No se pudo notificar el cierre de sesión:', error);
    }
    window.location.replace('/login');
  }

  function escapeHtml(value) {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDate(value) {
    if (!value) return '';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString('es');
  }

  async function readError(response, fallback) {
    try {
      const payload = await response.json();
      if (payload && payload.error) return payload.error;
    } catch (_error) {
      // Respuesta sin JSON.
    }
    return fallback;
  }

  function bindLogout() {
    const button = document.getElementById('logout-button');
    if (button) button.addEventListener('click', logout);
  }

  function showUser(user) {
    const target = document.getElementById('current-user');
    if (!target || !user) return;
    const company = user.company ? user.company.name : user.company_id;
    target.textContent = user.name + ' · ' + company + ' · ' + user.role;
  }

  window.SentinelAuth = {
    authFetch: authFetch,
    logout: logout,
    loadCurrentUser: loadCurrentUser,
    refreshSession: refreshSession,
    safeNext: safeNext,
    getCsrfToken: getCsrfToken,
    escapeHtml: escapeHtml,
    formatDate: formatDate,
    readError: readError,
    bindLogout: bindLogout,
    showUser: showUser
  };
})();
