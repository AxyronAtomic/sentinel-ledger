/* ------------------------------------------------------------------ */
/* HTML views and static assets                                       */
/* ------------------------------------------------------------------ */

pub fn commercial_page() -> &'static str {
    include_str!("commercial.html")
}

const LOGIN_PAGE: &str = r##"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Iniciar sesión — Sentinel Ledger</title>
<link rel="manifest" href="/static/manifest.webmanifest" />
<meta name="theme-color" content="#102723" />
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<a class="skip-link" href="#main-content">Saltar al contenido principal</a>
<div class="login-shell">
  <aside class="login-brand" aria-label="Sentinel Ledger">
    <a class="brand" href="/comercial"><span class="brand-mark" aria-hidden="true">S</span><span class="brand-text">Sentinel <span>Ledger</span></span></a>
    <div class="login-brand-copy">
      <p class="eyebrow">SecOps multiempresa con evidencia trazable</p>
      <h1>Detecta, contiene y documenta cada incidente.</h1>
      <p>Accede al panel operativo para revisar incidentes, evidencias, decisiones, respuesta autónoma, forense y auditoría de tu empresa.</p>
      <ul class="login-features">
        <li>Sesiones con cookies HttpOnly, CSRF y renovación automática.</li>
        <li>Roles, 2FA TOTP, SSO OIDC, SCIM 2.0 y claves API con scopes.</li>
        <li>Detección explicable, contención y trazabilidad aislada por empresa.</li>
      </ul>
    </div>
    <p class="login-brand-foot">Sentinel Ledger · Plataforma SecOps sobre PostgreSQL</p>
  </aside>
  <main class="login-panel" id="main-content" tabindex="-1">
    <div class="login-panel-inner">
      <div class="topbar login-nav"><nav aria-label="Navegación de acceso"><a href="/comercial">Producto</a></nav></div>
      <h2>Acceso al panel</h2>
      <p class="small">Inicia sesión con tu cuenta de Sentinel Ledger. La sesión usa cookies HttpOnly con protección CSRF y renovación automática.</p>

      <form id="login-form" class="card login-card">
        <h2>Iniciar sesión</h2>
        <label>Email
          <input type="email" id="login-email" name="email" autocomplete="email" required />
        </label>
        <label>Contraseña
          <input type="password" id="login-password" name="password" autocomplete="current-password" required />
        </label>
        <label>Código 2FA (si está activado)
          <input type="text" id="login-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code" placeholder="123456 o código de recuperación" />
        </label>
        <button type="submit" id="login-submit">Entrar</button>
        <p id="login-error" class="error" role="alert"></p>
        <p class="small" id="sso-login" hidden><a href="/api/auth/sso/start">Continuar con SSO (OIDC)</a></p>
      </form>

      <details class="card login-card">
        <summary>¿Olvidaste tu contraseña?</summary>
        <form id="forgot-form" class="form-spaced">
          <label>Email de tu cuenta
            <input type="email" id="forgot-email" name="email" autocomplete="email" required />
          </label>
          <button type="submit" id="forgot-submit">Enviar recuperación</button>
          <p id="forgot-message" class="small" role="status"></p>
          <p id="forgot-error" class="error" role="alert"></p>
        </form>
      </details>

      <details class="card login-card" id="reset-details" hidden>
        <summary>Restablecer contraseña</summary>
        <form id="reset-form" class="form-spaced">
          <label>Nueva contraseña (mínimo 8 caracteres)
            <input type="password" id="reset-password" name="password" autocomplete="new-password" minlength="8" required />
          </label>
          <button type="submit" id="reset-submit">Guardar nueva contraseña</button>
          <p id="reset-error" class="error" role="alert"></p>
          <p id="reset-message" class="success" role="status"></p>
        </form>
      </details>

      <details class="card login-card" id="invite-details" hidden>
        <summary>Aceptar invitación</summary>
        <form id="accept-invite-form" class="form-spaced">
          <label>Tu nombre
            <input type="text" id="invite-name" name="name" autocomplete="name" />
          </label>
          <label>Contraseña (mínimo 8 caracteres)
            <input type="password" id="invite-password" name="password" autocomplete="new-password" minlength="8" required />
          </label>
          <button type="submit" id="invite-submit">Crear mi cuenta</button>
          <p id="invite-error" class="error" role="alert"></p>
        </form>
      </details>

      <details class="card login-card">
        <summary>¿No tienes cuenta? Crear cuenta de empresa</summary>
        <form id="register-form" class="form-spaced">
          <label>Nombre
            <input type="text" id="register-name" name="name" autocomplete="name" />
          </label>
          <label>Email
            <input type="email" id="register-email" name="email" autocomplete="email" required />
          </label>
          <label>Empresa
            <input type="text" id="register-company" name="company_name" autocomplete="organization" placeholder="Nombre de tu empresa" />
          </label>
          <label>Contraseña (mínimo 8 caracteres)
            <input type="password" id="register-password" name="password" autocomplete="new-password" minlength="8" required />
          </label>
          <button type="submit" id="register-submit">Crear cuenta</button>
          <p id="register-error" class="error" role="alert"></p>
        </form>
      </details>
    </div>
  </main>
</div>
<script src="/static/auth.js"></script>
<script src="/static/i18n.js"></script>
<script src="/static/login.js"></script>
<script src="/static/pwa.js"></script>
</body>
</html>"##;

const INCIDENTS_PAGE: &str = r##"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel Ledger — Incidentes</title>
<link rel="manifest" href="/static/manifest.webmanifest" />
<meta name="theme-color" content="#102723" />
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<a class="skip-link" href="#main-content">Saltar al contenido principal</a>
<header class="app-header">
  <div class="topbar">
    <a class="brand" href="/"><span class="brand-mark" aria-hidden="true">S</span><span class="brand-text">Sentinel <span>Ledger</span></span></a>
    <nav aria-label="Navegación principal">
      <a href="/" aria-current="page">Incidentes</a>
      <a href="/portal">Portal</a>
      <a href="/comercial">Producto</a>
      <span id="current-user" class="user-chip"></span>
      <button id="logout-button" type="button">Salir</button>
    </nav>
  </div>
</header>
<main class="container" id="main-content" tabindex="-1">
  <div class="page-head">
    <div>
      <p class="eyebrow">Operación diaria</p>
      <h2>Incidentes</h2>
      <p>Revisa casos, evidencias y decisiones con trazabilidad completa por empresa.</p>
    </div>
  </div>
  <div id="onboarding-card" class="card onboarding-card">
    <strong>Primeros pasos</strong>
    <ul>
      <li>Revisa un incidente y su evidencia.</li>
      <li>Registra una decisión con motivo y evidencia citada.</li>
      <li>Agrega un comentario o adjunto al caso.</li>
      <li>Invita a tu equipo en el Portal y configura 2FA.</li>
      <li>Exporta decisiones en CSV/Excel o programa un reporte.</li>
    </ul>
    <button type="button" id="onboarding-dismiss" class="secondary">Entendido</button>
  </div>
  <form id="incident-search-form" class="card filter-bar" role="search">
    <input type="search" id="search-q" placeholder="Buscar título o resumen" aria-label="Buscar incidentes por título o resumen" />
    <select id="search-status" aria-label="Filtrar por estado">
      <option value="">Todos los estados</option>
      <option value="abierto">abierto</option>
      <option value="en_revision">en_revision</option>
      <option value="cerrado">cerrado</option>
    </select>
    <select id="search-severity" aria-label="Filtrar por severidad">
      <option value="">Toda severidad</option>
      <option value="alta">alta</option>
      <option value="media">media</option>
      <option value="baja">baja</option>
    </select>
    <input type="text" id="search-tag" placeholder="Etiqueta" aria-label="Filtrar por etiqueta" />
    <button type="submit" id="search-submit">Buscar</button>
    <button type="button" id="search-clear" class="secondary">Limpiar</button>
  </form>
  <div class="toolbar">
    <button id="export-csv" type="button" class="secondary">Exportar decisiones (CSV)</button>
    <button id="export-xlsx" type="button" class="secondary">Exportar decisiones (Excel)</button>
    <span id="export-message" class="small"></span>
  </div>
  <div id="incidents-list" class="card">Cargando incidentes...</div>
  <div class="card">
    <h2>API REST</h2>
    <p class="small">La API requiere sesión por cookie o <code>Authorization: Bearer &lt;token&gt;</code>. El panel obtiene los datos con tu sesión iniciada.</p>
  </div>
</main>
<script src="/static/auth.js"></script>
<script src="/static/i18n.js"></script>
<script src="/static/incidents.js"></script>
<script src="/static/onboarding.js"></script>
<script src="/static/pwa.js"></script>
</body>
</html>"##;

const INCIDENT_DETAIL_PAGE: &str = r##"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel Ledger — Detalle del incidente</title>
<link rel="manifest" href="/static/manifest.webmanifest" />
<meta name="theme-color" content="#102723" />
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<a class="skip-link" href="#main-content">Saltar al contenido principal</a>
<header class="app-header">
  <div class="topbar">
    <a class="brand" href="/"><span class="brand-mark" aria-hidden="true">S</span><span class="brand-text">Sentinel <span>Ledger</span></span></a>
    <nav aria-label="Navegación principal">
      <a href="/">← Incidentes</a>
      <a href="/portal">Portal</a>
      <a href="/comercial">Producto</a>
      <span id="current-user" class="user-chip"></span>
      <button id="logout-button" type="button">Salir</button>
    </nav>
  </div>
</header>
<main class="container" id="main-content" tabindex="-1">
  <div class="page-head">
    <div>
      <p class="eyebrow">Detalle del caso</p>
      <h2 id="detail-title">Cargando detalle...</h2>
    </div>
  </div>
  <div id="detail-body">Cargando...</div>
</main>
<script src="/static/auth.js"></script>
<script src="/static/i18n.js"></script>
<script src="/static/incident_detail.js"></script>
<script src="/static/pwa.js"></script>
</body>
</html>"##;

const CUSTOMER_PORTAL_PAGE: &str = r##"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Portal del cliente — Sentinel Ledger</title>
<link rel="manifest" href="/static/manifest.webmanifest" />
<meta name="theme-color" content='#0f172a' />
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<a class="skip-link" href='#main-content'>Saltar al contenido principal</a>
<header class="app-header">
  <div class="topbar">
    <a class="brand" href="/"><span class="brand-mark" aria-hidden="true">S</span><span class="brand-text">Sentinel <span>Ledger</span></span></a>
    <nav aria-label="Navegación principal">
      <a href="/">Incidentes</a>
      <a href="/portal" aria-current="page">Portal</a>
      <a href="/comercial">Producto</a>
      <span id="current-user" class="user-chip"></span>
      <button id="logout-button" type="button">Salir</button>
    </nav>
  </div>
</header>
<main class="container" id="main-content" tabindex="-1">
<div class="portal-layout">
  <aside class="portal-sidebar" aria-label="Secciones del portal">
    <p class="portal-nav-placeholder small">Cargando secciones…</p>
    <p class="portal-nav-title">Resumen</p>
    <ul class="portal-nav">
      <li><a href="#analytics-section">Panel de métricas</a></li>
      <li><a href="#api-keys-section">Claves API</a></li>
      <li><a href="#security-section">Seguridad de la cuenta</a></li>
      <li><a href="#ai-section">IA y modelo</a></li>
      <li><a href="#jobs-section">Salud de jobs</a></li>
    </ul>
    <p class="portal-nav-title">Operación SOC</p>
    <ul class="portal-nav">
      <li><a href="#soc-section">Centro SOC</a></li>
      <li><a href="#security-admin-section">Seguridad autónoma</a></li>
    </ul>
    <p class="portal-nav-title">Administración</p>
    <ul class="portal-nav">
      <li><a href="#users-section">Usuarios y roles</a></li>
      <li><a href="#billing-section">Plan y facturación</a></li>
      <li><a href="#webhooks-section">Webhooks salientes</a></li>
      <li><a href="#notifications-section">Canales de notificación</a></li>
      <li><a href="#reports-section">Reportes ejecutivos</a></li>
      <li><a href="#exports-section">Exportaciones</a></li>
      <li><a href="#rules-section">Reglas de ingesta</a></li>
      <li><a href="#templates-section">Plantillas de caso</a></li>
      <li><a href="#audit-section">Auditoría</a></li>
    </ul>
    <p class="portal-nav-title">Datos</p>
    <ul class="portal-nav">
      <li><a href="#gdpr-section">Datos y privacidad</a></li>
    </ul>
  </aside>
  <div class="portal-main">
    <div class="page-head">
      <div>
        <p class="eyebrow">Panel operativo</p>
        <h2>Portal del cliente</h2>
        <p>Gestiona usuarios, seguridad, SOC, integraciones, auditoría y facturación de tu empresa.</p>
      </div>
    </div>
    <div class="overview-grid">
      <div class="card"><span class="card-label">Empresa</span><div id="company">Cargando...</div></div>
      <div class="card"><span class="card-label">Usuario</span><div id="user">Cargando...</div></div>
      <div class="card"><span class="card-label">Plan y plazas</span><div id="subscriptions">Cargando...</div></div>
      <div class="card"><span class="card-label">Facturas</span><div id="invoices">Cargando...</div></div>
      <div class="card"><span class="card-label">Estado de acceso</span><div id="access">Cargando...</div></div>
    </div>
    <div id="api-keys-section" class="portal-section" hidden>
<h2>Claves API personales</h2>
<div class="card">
  <p class="small">Las claves API actúan como tu usuario y respetan tus permisos. El valor completo solo se muestra una vez.</p>
  <form id="api-key-form" class="form-spaced">
    <label>Nombre
      <input type="text" id="api-key-name" required maxlength="120" autocomplete="off" placeholder="Integración SIEM" />
    </label>
    <fieldset>
      <legend>Scopes (ninguno = permisos actuales del usuario)</legend>
      <label><input type="checkbox" name="api-key-scope" value="incidents.write" /> incidents.write</label>
      <label><input type="checkbox" name="api-key-scope" value="proposals.approve" /> proposals.approve</label>
      <label><input type="checkbox" name="api-key-scope" value="company.manage" /> company.manage</label>
      <label><input type="checkbox" name="api-key-scope" value="data.export" /> data.export</label>
      <label><input type="checkbox" name="api-key-scope" value="audit.read" /> audit.read</label>
    </fieldset>
    <label>Expiración en días (opcional)
      <input type="number" id="api-key-expires" min="1" max="3650" placeholder="90" />
    </label>
    <button type="submit" id="api-key-submit">Crear clave API</button>
  </form>
  <p id="api-key-message" class="small" role="status"></p>
  <div id="api-keys-list">Cargando...</div>
</div>
</div>
<div id="security-section" class="portal-section" hidden>
<h2>Seguridad de la cuenta</h2>
<div class="card">
  <p>Estado 2FA: <strong id="twofa-status">desactivado</strong></p>
  <div class="actions">
    <button type="button" id="twofa-setup">Configurar 2FA</button>
  </div>
  <div id="twofa-setup-box" hidden>
    <p class="small">Agrega este secreto en tu app TOTP (<code id="twofa-secret"></code>) o abre el enlace <a id="twofa-uri" target="_blank" rel="noopener">otpauth</a>.</p>
    <label>Código de 6 dígitos
      <input type="text" id="twofa-code" inputmode="numeric" />
    </label>
    <div class="actions">
      <button type="button" id="twofa-enable">Activar 2FA</button>
      <button type="button" id="twofa-disable" class="secondary">Desactivar 2FA</button>
    </div>
  </div>
  <p id="twofa-message" class="small" role="status"></p>
</div>
</div>
<h2>Plan y plazas</h2>
<div class="card" id="subscriptions">Cargando...</div>
<h2>Facturas</h2>
<div class="card" id="invoices">Cargando...</div>
<h2>Estado de acceso</h2>
<div class="card" id="access">Cargando...</div>
<div id="billing-section" class="portal-section" hidden>
<h2>Plan y facturación</h2>
<div class="card" id="plans-list">
  <p class="small">Elige un plan y ciclo para abrir Stripe Checkout. Sin configuración de Stripe el cobro no se realiza.</p>
  <div class="actions" id="billing-plans" aria-live="polite">Cargando planes...</div>
  <div class="actions">
    <button type="button" id="billing-portal" class="secondary">Portal de cliente Stripe</button>
  </div>
  <p id="billing-message" class="small" role="status"></p>
</div>
</div>
<div id="users-section" class="portal-section" hidden>
<h2>Usuarios y roles</h2>
<div class="card" id="users-list">Cargando...</div>
<h2>Invitaciones</h2>
<div class="card">
  <form id="invite-user-form" class="form-spaced">
    <label>Email
      <input type="email" id="invite-user-email" required />
    </label>
    <label>Rol
      <select id="invite-user-role">
        <option value="lector">lector</option>
        <option value="analista" selected>analista</option>
        <option value="aprobador">aprobador</option>
        <option value="administrador">administrador</option>
      </select>
    </label>
    <button type="submit" id="invite-user-submit">Crear invitación</button>
  </form>
  <p id="invite-user-message" class="small" role="status"></p>
  <div id="invitations-list">Cargando...</div>
  <h2>Roles personalizados</h2>
  <form id="custom-role-form" class="form-spaced">
    <label>Nombre
      <input type="text" id="custom-role-name" required maxlength="60" />
    </label>
    <label>Rol base
      <select id="custom-role-base">
        <option value="lector">lector</option>
        <option value="analista">analista</option>
        <option value="aprobador">aprobador</option>
        <option value="administrador">administrador</option>
      </select>
    </label>
    <fieldset>
      <legend>Permisos</legend>
      <label><input type="checkbox" name="role-perm" value="incidents.write" /> incidents.write</label>
      <label><input type="checkbox" name="role-perm" value="proposals.approve" /> proposals.approve</label>
      <label><input type="checkbox" name="role-perm" value="company.manage" /> company.manage</label>
      <label><input type="checkbox" name="role-perm" value="data.export" checked /> data.export</label>
      <label><input type="checkbox" name="role-perm" value="audit.read" /> audit.read</label>
    </fieldset>
    <button type="submit" id="custom-role-submit">Crear rol</button>
  </form>
  <p id="custom-role-message" class="small" role="status"></p>
  <div id="custom-roles-list">Cargando...</div>
</div>
<h2>Tokens SCIM 2.0</h2>
<div class="card">
  <p class="small">Usa <code>Authorization: Bearer &lt;token&gt;</code> en <code>/scim/v2/Users</code>. El token solo se muestra al crearlo.</p>
  <form id="scim-token-form" class="form-spaced">
    <label>Nombre
      <input type="text" id="scim-token-name" required maxlength="120" autocomplete="off" placeholder="Okta provisioning" />
    </label>
    <button type="submit" id="scim-token-submit">Crear token SCIM</button>
  </form>
  <p id="scim-token-message" class="small" role="status"></p>
  <div id="scim-tokens-list">Cargando...</div>
</div>
</div>
<div id="webhooks-section" class="portal-section" hidden>
<h2>Webhooks salientes</h2>
<div class="card">
  <p class="small">Recibe eventos firmados con HMAC-SHA256 en <code>X-Sentinel-Signature</code>.</p>
  <form id="webhook-form" class="form-spaced">
    <label>URL (https en producción)
      <input type="url" id="webhook-url" placeholder="https://tu-servicio/hook" required />
    </label>
    <label>Eventos separados por coma (vacío = todos)
      <input type="text" id="webhook-events" placeholder="decision.created, incident.created" />
    </label>
    <button type="submit" id="webhook-submit">Crear webhook</button>
  </form>
  <p id="webhook-message" class="small" role="status"></p>
  <div id="webhooks-list">Cargando...</div>
</div>
</div>
<div id="audit-section" class="portal-section" hidden>
<h2>Auditoría</h2>
<div class="card">
  <div class="actions">
    <button type="button" id="audit-export-csv" class="secondary">Exportar auditoría (CSV)</button>
  </div>
  <p id="audit-export-message" class="small" role="status"></p>
  <div id="audit-list">Cargando...</div>
</div>
</div>
<div id="jobs-section" class="portal-section" hidden>
<h2>Salud de jobs en segundo plano</h2>
<div class="card">
  <div class="actions">
    <button type="button" id="jobs-refresh" class="secondary">Actualizar jobs</button>
  </div>
  <p id="jobs-message" class="small" role="status"></p>
  <div id="jobs-summary">Cargando...</div>
  <h3>Jobs recientes</h3>
  <div id="jobs-list">Cargando...</div>
</div>
</div>
<div id="ai-section" class="portal-section" hidden>
<h2>IA y modelo</h2>
<div class="card" id="ai-usage">Cargando...</div>
<div class="card" id="ai-settings-card">
  <p class="small" id="ai-pricing"></p>
  <form id="ai-settings-form" class="form-spaced">
    <label>Modo de IA
      <select id="ai-mode">
        <option value="local">Local determinista (incluido)</option>
        <option value="byo">Modelo propio BYO (incluido en Empresa/Corporativo)</option>
        <option value="platform">Modelo gestionado plataforma (+USD 49/mes)</option>
      </select>
    </label>
    <label>Base URL compatible OpenAI
      <input type="text" id="ai-base-url" placeholder="https://api.tu-proveedor/v1" />
    </label>
    <label>Modelo
      <input type="text" id="ai-model" />
    </label>
    <label>Modelo de embeddings (opcional)
      <input type="text" id="ai-embedding-model" />
    </label>
    <label>API key (BYO; se guarda cifrada y no se vuelve a mostrar)
      <input type="password" id="ai-api-key" autocomplete="off" />
    </label>
    <label>Presupuesto mensual de tokens
      <input type="number" id="ai-budget" min="1" value="100000" />
    </label>
    <div class="actions">
      <button type="submit" id="ai-settings-submit">Guardar configuración IA</button>
      <button type="button" id="ai-addon-toggle" class="secondary">Activar/desactivar addon IA gestionada</button>
    </div>
  </form>
  <p id="ai-settings-message" class="small" role="status"></p>
</div>
</div>
<div id="soc-section" class="portal-section" hidden>
<h2>Centro de operaciones de seguridad (SOC)</h2>
<div class="card" id="soc-overview">Cargando...</div>
<div class="card">
  <h3>Activos y agentes</h3>
  <div id="soc-assets-list">Cargando...</div>
</div>
<div class="card">
  <h3>Hardening y protección</h3>
  <div id="soc-hardening">Cargando...</div>
  <div class="actions">
    <button type="button" id="soc-remediate-all" class="secondary" data-soc-perm="incidents.write">Solicitar remediación en activos con hallazgos</button>
  </div>
  <p id="soc-remediate-message" class="small" role="status"></p>
</div>
<div class="card">
  <h3>Descubrimiento de activos y métricas</h3>
  <form id="soc-discovery-form" class="form-spaced" data-soc-perm="incidents.write">
    <label>IP
      <input type="text" id="soc-discovery-ip" placeholder="10.0.0.15" required />
    </label>
    <label>Hostname
      <input type="text" id="soc-discovery-hostname" placeholder="switch-norte" />
    </label>
    <label>Fuente
      <select id="soc-discovery-source">
        <option value="manual">Manual</option>
        <option value="snmp">SNMP</option>
        <option value="netflow">NetFlow</option>
        <option value="agent">Agente</option>
      </select>
    </label>
    <button type="submit">Reportar activo descubierto</button>
  </form>
  <p id="soc-discovery-message" class="small" role="status"></p>
  <div id="soc-discovery-list">Cargando...</div>
  <h4>Muestras de métricas recientes (SNMP/NetFlow/agente)</h4>
  <div id="soc-metrics-list">Cargando...</div>
</div>
<div class="card">
  <h3>Colectores SNMP/NetFlow y escaneo de red</h3>
  <div id="soc-collectors-status" class="small">Cargando estado de colectores...</div>
  <form id="soc-scan-form" class="form-spaced" data-soc-perm="incidents.write">
    <label>Rango privado (CIDR, máx. /24)
      <input type="text" id="soc-scan-cidr" placeholder="192.168.1.0/24" required />
    </label>
    <label>Puertos (coma)
      <input type="text" id="soc-scan-ports" value="22,80,443,445,3389,161" />
    </label>
    <button type="submit">Lanzar escaneo controlado</button>
  </form>
  <p id="soc-scan-message" class="small" role="status"></p>
  <div class="actions">
    <button type="button" id="soc-scan-refresh" class="secondary">Actualizar escaneos</button>
  </div>
  <div id="soc-scans-list">Cargando...</div>
  <h4>Objetivos SNMP v2c (poller UDP/161)</h4>
  <form id="soc-snmp-form" class="form-spaced" data-soc-perm="company.manage">
    <label>Nombre
      <input type="text" id="soc-snmp-name" placeholder="Switch core" required />
    </label>
    <label>Host
      <input type="text" id="soc-snmp-host" placeholder="192.168.1.2" required />
    </label>
    <label>Puerto
      <input type="number" id="soc-snmp-port" min="1" max="65535" value="161" />
    </label>
    <label>Community (se guarda cifrada)
      <input type="password" id="soc-snmp-community" autocomplete="off" required />
    </label>
    <label>Intervalo (segundos)
      <input type="number" id="soc-snmp-interval" min="30" max="86400" value="300" />
    </label>
    <button type="submit">Añadir objetivo SNMP</button>
  </form>
  <p id="soc-snmp-message" class="small" role="status"></p>
  <div id="soc-snmp-list">Cargando...</div>
  <h4>Bindings NetFlow (IP exportadora por empresa)</h4>
  <form id="soc-netflow-form" class="form-spaced" data-soc-perm="company.manage">
    <label>Nombre
      <input type="text" id="soc-netflow-name" placeholder="Router borde" required />
    </label>
    <label>IP exportadora
      <input type="text" id="soc-netflow-ip" placeholder="192.168.1.1" required />
    </label>
    <button type="submit">Añadir binding NetFlow</button>
  </form>
  <p id="soc-netflow-message" class="small" role="status"></p>
  <div id="soc-netflow-list">Cargando...</div>
  <h4>Bindings Syslog (RFC3164/RFC5424 por IP exportadora)</h4>
  <form id="soc-syslog-form" class="form-spaced" data-soc-perm="company.manage">
    <label>Nombre
      <input type="text" id="soc-syslog-name" placeholder="Firewall perimetral" required />
    </label>
    <label>IP exportadora
      <input type="text" id="soc-syslog-ip" placeholder="192.168.1.10" required />
    </label>
    <button type="submit">Añadir binding Syslog</button>
  </form>
  <p id="soc-syslog-message" class="small" role="status"></p>
  <div id="soc-syslog-list">Cargando...</div>
</div>
<div class="card">
  <h3>Hunting programado</h3>
  <form id="soc-hunt-form" class="form-spaced" data-soc-perm="incidents.write">
    <label>Nombre
      <input type="text" id="soc-hunt-name" placeholder="Credential dumping" required />
    </label>
    <label>Hipótesis
      <input type="text" id="soc-hunt-hypothesis" placeholder="Uso de mimikatz en estaciones" />
    </label>
    <label>Proceso observado (opcional)
      <input type="text" id="soc-hunt-process" placeholder="mimikatz" />
    </label>
    <label>Frecuencia
      <select id="soc-hunt-frequency">
        <option value="">Manual</option>
        <option value="daily">Diaria</option>
        <option value="weekly">Semanal</option>
        <option value="monthly">Mensual</option>
      </select>
    </label>
    <button type="submit">Guardar hipótesis</button>
  </form>
  <p id="soc-hunt-message" class="small" role="status"></p>
  <div id="soc-hunts-list">Cargando...</div>
</div>
<div class="card">
  <h3>Feeds de inteligencia (STIX/MISP/CSV)</h3>
  <form id="soc-feed-form" class="form-spaced" data-soc-perm="incidents.write">
    <label>Nombre
      <input type="text" id="soc-feed-name" placeholder="Feeds C2" required />
    </label>
    <label>Tipo
      <select id="soc-feed-type">
        <option value="stix">STIX JSON</option>
        <option value="misp">MISP JSON</option>
        <option value="csv">CSV</option>
      </select>
    </label>
    <label>URL del feed
      <input type="url" id="soc-feed-url" placeholder="https://feeds.example/stix.json" required />
    </label>
    <button type="submit">Crear feed</button>
  </form>
  <p id="soc-feed-message" class="small" role="status"></p>
  <div id="soc-feeds-list">Cargando...</div>
</div>
<div class="card">
  <h3>Playbooks SOAR y aprobaciones</h3>
  <form id="soc-playbook-form" class="form-spaced" data-soc-perm="incidents.write">
    <label>Nombre
      <input type="text" id="soc-playbook-name" placeholder="Aislar activo comprometido" required />
    </label>
    <label>Disparador
      <select id="soc-playbook-trigger">
        <option value="ataque_confirmado">ataque_confirmado</option>
        <option value="sospechoso">sospechoso</option>
        <option value="any">any</option>
        <option value="incident.created">incident.created</option>
      </select>
    </label>
    <label>Severidad (vacío = cualquiera)
      <select id="soc-playbook-severity">
        <option value="">Cualquiera</option>
        <option value="critica">crítica</option>
        <option value="alta">alta</option>
        <option value="media">media</option>
        <option value="baja">baja</option>
      </select>
    </label>
    <div>
      <strong>Pasos del playbook</strong>
      <div id="soc-playbook-builder"></div>
      <div class="actions">
        <button type="button" id="soc-playbook-add-step" class="secondary">Añadir paso</button>
      </div>
      <p class="small">Editor visual: cada paso permite elegir acción, argumentos, reintentos (0-5) y una condición <code>when</code> opcional en JSON (por ejemplo <code>{"previous_status":"completed"}</code> o <code>{"severity":"alta"}</code>). Las acciones destructivas requieren aprobación humana; las ejecuciones se pueden revertir desde la lista de ejecuciones.</p>
    </div>
    <details>
      <summary>JSON avanzado de pasos</summary>
      <label>Pasos (JSON)
        <textarea id="soc-playbook-steps" rows="4">[{"action":"tag_incident","args":{"tags":["revisar"]}}]</textarea>
      </label>
      <p class="small">Si editas el JSON avanzado se vacía el editor visual y se usará este JSON al crear el playbook.</p>
    </details>
    <button type="submit">Crear playbook</button>
  </form>
  <p class="small">Acciones: <code>webhook</code>, <code>notify</code>, <code>tag_incident</code> (args.tags), <code>block_ip</code> (args.ip pública), <code>isolate_asset</code>/<code>restore_network</code>/<code>command</code> (args.asset_id, args.command_type), <code>kill_process</code> (args.asset_id, args.pid/name). Opcional: <code>retries</code> (0-5) y <code>when</code> (objeto JSON) por paso.</p>
  <p id="soc-playbook-message" class="small" role="status"></p>
  <div class="form-spaced">
    <label>ID de incidente para ejecutar o simular (opcional)
      <input type="text" id="soc-playbook-incident" placeholder="ID del incidente" />
    </label>
    <p class="small">La simulación (dry-run) calcula qué pasos se ejecutarían y cuáles requieren aprobación sin persistir cambios ni ejecutar acciones.</p>
  </div>
  <div id="soc-playbook-dryrun-result" class="small" role="status">Aún no se ha simulado ningún playbook.</div>
  <div id="soc-playbooks-list">Cargando...</div>
  <h4>Ejecuciones y aprobaciones pendientes</h4>
  <div id="soc-playbook-runs">Cargando...</div>
</div>
<div class="card">
  <h3>Detección Sigma y UEBA</h3>
  <form id="soc-sigma-form" class="form-spaced" data-soc-perm="incidents.write">
    <label>Regla Sigma (YAML)
      <textarea id="soc-sigma-yaml" rows="7" placeholder="title: PowerShell cifrado&#10;logsource:&#10;  category: process_creation&#10;detection:&#10;  selection:&#10;    CommandLine|contains: '-enc'&#10;  condition: selection&#10;level: high"></textarea>
    </label>
    <button type="submit">Importar regla Sigma</button>
  </form>
  <p id="soc-sigma-message" class="small" role="status"></p>
  <form id="soc-sigma-backtest-form" class="form-spaced" data-soc-perm="incidents.write">
    <h4>Backtest contra telemetría histórica</h4>
    <div class="actions">
      <label>Días hacia atrás
        <input type="number" id="soc-sigma-backtest-days" class="field-inline" min="1" max="90" value="30" />
      </label>
      <label>Límite de eventos
        <input type="number" id="soc-sigma-backtest-limit" class="field-inline" min="1" max="5000" value="1000" />
      </label>
    </div>
    <button type="submit" id="soc-sigma-backtest-submit" class="secondary">Probar regla actual contra historial</button>
  </form>
  <div id="soc-sigma-backtest-results" class="small" role="status"></div>
  <div class="actions">
    <button type="button" id="soc-ueba-refresh" class="secondary" data-soc-perm="incidents.write">Analizar anomalías UEBA</button>
    <button type="button" id="soc-ueba-incidents" class="secondary" data-soc-perm="incidents.write">Crear incidentes UEBA</button>
  </div>
  <p id="soc-ueba-message" class="small" role="status"></p>
  <form id="soc-ueba-settings-form" class="form-spaced" data-soc-perm="incidents.write">
    <label>Sensibilidad UEBA (0.5 - 5.0; mayor = más sensible)
      <input type="number" id="soc-ueba-sensitivity" min="0.5" max="5" step="0.1" value="1" />
    </label>
    <label>Días de línea base por tenant (1 - 30)
      <input type="number" id="soc-ueba-baseline-days" min="1" max="30" value="7" />
    </label>
    <button type="submit">Guardar configuración UEBA</button>
  </form>
  <p id="soc-ueba-settings-message" class="small" role="status"></p>
  <div id="soc-ueba-list">Cargando...</div>
  <h4>Supresiones UEBA (falsos positivos)</h4>
  <div id="soc-ueba-suppressions">Cargando...</div>
</div>
<div class="card">
  <h3>Forense y cadena de custodia</h3>
  <p class="small">La recolección se solicita desde el detalle de un incidente. Aquí se verifica la integridad SHA-256 y firma HMAC, la cadena de custodia encadenada, se sella el manifiesto (WORM en S3 si está configurado) y se exporta.</p>
  <p id="soc-forensics-message" class="small" role="status"></p>
  <div id="soc-forensics-list">Cargando...</div>
</div>
</div>
<div id="security-admin-section" class="portal-section" hidden>
<h2>Seguridad autónoma</h2>
<div class="card">
  <form id="security-policy-form" class="form-spaced">
    <label>Modo de contención
      <select id="security-mode">
        <option value="enforce">enforce (detectar, bloquear y aislar)</option>
        <option value="monitor">monitor (solo detectar y registrar)</option>
      </select>
    </label>
    <label><input type="checkbox" id="security-auto-block" checked /> Bloquear IPs automáticamente</label>
    <label><input type="checkbox" id="security-auto-block-private" /> Bloquear IPs privadas/ULA/link-local (opt-in)</label>
    <label><input type="checkbox" id="security-auto-disable" /> Desactivar usuarios automáticamente</label>
    <div class="actions">
      <button type="submit" id="security-policy-submit">Guardar política</button>
      <button type="button" id="security-detect-now" class="secondary">Ejecutar detección ahora</button>
    </div>
  </form>
  <p id="security-message" class="small" role="status"></p>
  <h3>Entidades bloqueadas</h3>
  <div id="security-blocked-list">Cargando...</div>
  <h3>Eventos de seguridad recientes</h3>
  <div id="security-events-list">Cargando...</div>
</div>
</div>
<div id="gdpr-section" class="portal-section" hidden>
<h2>Datos y privacidad</h2>
<div class="card">
  <div class="actions">
    <button type="button" id="export-company" class="secondary">Exportar todos los datos (JSON)</button>
  </div>
  <form id="delete-company-form" class="form-spaced">
    <label>Contraseña del administrador
      <input type="password" id="delete-company-password" required />
    </label>
    <label>Escribe ELIMINAR para confirmar el borrado total
      <input type="text" id="delete-company-confirm" required />
    </label>
    <button type="submit" class="danger">Eliminar empresa y todos sus datos</button>
  </form>
  <p id="gdpr-message" class="small" role="status"></p>
</div>
</div>
<div id="analytics-section" class="portal-section" hidden>
<h2>Panel de métricas</h2>
<div class="card" id="analytics-overview">Cargando...</div>
</div>
<div id="reports-section" class="portal-section" hidden>
<h2>Reportes ejecutivos programados</h2>
<div class="card">
  <form id="report-schedule-form" class="form-spaced">
    <label>Frecuencia
      <select id="report-frequency">
        <option value="daily">Diaria</option>
        <option value="weekly" selected>Semanal</option>
        <option value="monthly">Mensual</option>
      </select>
    </label>
    <label>Email destinatario
      <input type="email" id="report-email" required />
    </label>
    <button type="submit" id="report-schedule-submit">Programar reporte</button>
  </form>
  <p id="report-message" class="small" role="status"></p>
  <div id="report-schedules-list">Cargando...</div>
</div>
</div>
<div id="notifications-section" class="portal-section" hidden>
<h2>Canales de notificación</h2>
<div class="card">
  <form id="notification-form" class="form-spaced">
    <label>Canal
      <select id="notification-kind">
        <option value="slack">Slack</option>
        <option value="teams">Teams</option>
        <option value="email">Email</option>
      </select>
    </label>
    <label>Destino (URL o email)
      <input type="text" id="notification-destination" required />
    </label>
    <label>Eventos separados por coma (vacío = todos)
      <input type="text" id="notification-events" placeholder="decision.created, incident.created" />
    </label>
    <button type="submit" id="notification-submit">Crear canal</button>
  </form>
  <p id="notification-message" class="small" role="status"></p>
  <div id="notifications-list">Cargando...</div>
</div>
</div>
<div id="rules-section" class="portal-section" hidden>
<h2>Reglas de ingesta</h2>
<div class="card">
  <form id="ingest-rule-form" class="form-spaced">
    <label>Nombre<input type="text" id="rule-name" required /></label>
    <label>Fuente (vacío = cualquiera)<input type="text" id="rule-source" placeholder="wazuh, elastic..." /></label>
    <label>Título contiene<input type="text" id="rule-title" /></label>
    <label>Severidad override
      <select id="rule-severity"><option value="">Sin cambio</option><option value="alta">alta</option><option value="media">media</option><option value="baja">baja</option></select>
    </label>
    <label>Etiquetas separadas por coma<input type="text" id="rule-tags" /></label>
    <button type="submit" id="rule-submit">Crear regla</button>
  </form>
  <p id="rule-message" class="small" role="status"></p>
  <div id="rules-list">Cargando...</div>
</div>
</div>
<div id="templates-section" class="portal-section" hidden>
<h2>Plantillas de caso</h2>
<div class="card">
  <form id="template-form" class="form-spaced">
    <label>Nombre<input type="text" id="template-name" required /></label>
    <label>Prefijo de título<input type="text" id="template-prefix" /></label>
    <label>Severidad por defecto
      <select id="template-severity"><option value="alta">alta</option><option value="media" selected>media</option><option value="baja">baja</option></select>
    </label>
    <label>Etiquetas separadas por coma<input type="text" id="template-tags" /></label>
    <button type="submit" id="template-submit">Crear plantilla</button>
  </form>
  <p id="template-message" class="small" role="status"></p>
  <div id="templates-list">Cargando...</div>
</div>
</div>
<div id="exports-section" class="portal-section" hidden>
<h2>Exportaciones programadas</h2>
<div class="card">
  <p class="small">Disponible en plan Empresa o Corporativo. Se genera un archivo CSV o Excel descargable en cada ejecución.</p>
  <form id="export-schedule-form" class="form-spaced">
    <label>Formato
      <select id="export-format">
        <option value="csv">CSV</option>
        <option value="xlsx">Excel</option>
      </select>
    </label>
    <label>Frecuencia
      <select id="export-frequency">
        <option value="daily">Diaria</option>
        <option value="weekly">Semanal</option>
        <option value="monthly">Mensual</option>
      </select>
    </label>
    <button type="submit" id="export-schedule-submit">Programar exportación</button>
  </form>
  <p id="export-message" class="small" role="status"></p>
  <div id="export-schedules-list">Cargando...</div>
</div>
</div>
  </div>
</div>
</main>
<script src="/static/auth.js"></script>
<script src="/static/i18n.js"></script>
<script src="/static/portal.js"></script>
<script src="/static/pwa.js"></script>
</body>
</html>"##;

pub fn login_page() -> &'static str {
    LOGIN_PAGE
}

pub fn incidents_page() -> &'static str {
    INCIDENTS_PAGE
}

pub fn incident_detail_page() -> &'static str {
    INCIDENT_DETAIL_PAGE
}

pub fn customer_portal_page() -> &'static str {
    CUSTOMER_PORTAL_PAGE
}

pub fn static_asset(name: &str) -> Option<(&'static str, &'static str)> {
    match name {
        "styles.css" => Some((
            "text/css; charset=utf-8",
            include_str!("../static/styles.css"),
        )),
        "commercial.css" => Some((
            "text/css; charset=utf-8",
            include_str!("../static/commercial.css"),
        )),
        "commercial.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/commercial.js"),
        )),
        "auth.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("auth.js"),
        )),
        "login.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/login.js"),
        )),
        "incidents.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/incidents.js"),
        )),
        "incident_detail.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/incident_detail.js"),
        )),
        "portal.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/portal.js"),
        )),
        "i18n.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/i18n.js"),
        )),
        "onboarding.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/onboarding.js"),
        )),
        "pwa.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/pwa.js"),
        )),
        "sw.js" => Some((
            "application/javascript; charset=utf-8",
            include_str!("../static/sw.js"),
        )),
        "manifest.webmanifest" => Some((
            "application/manifest+json; charset=utf-8",
            include_str!("../static/manifest.webmanifest"),
        )),
        _ => None,
    }
}
