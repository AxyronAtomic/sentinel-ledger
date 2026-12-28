/* ------------------------------------------------------------------ */
/* HTML views and static assets                                       */
/* ------------------------------------------------------------------ */

pub fn commercial_page() -> &'static str {
    include_str!("commercial.html")
}

const LOGIN_PAGE: &str = r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Iniciar sesión — Sentinel Ledger</title>
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<header>
  <div class="topbar">
    <h1>Sentinel Ledger</h1>
    <nav><a href="/comercial">Producto y propuesta</a></nav>
  </div>
</header>
<div class="auth-wrap">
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
    <button type="submit" id="login-submit">Entrar</button>
    <p id="login-error" class="error" role="alert"></p>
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
<script src="/static/auth.js"></script>
<script src="/static/login.js"></script>
</body>
</html>"#;

const INCIDENTS_PAGE: &str = r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel Ledger — Incidentes</title>
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<header>
  <div class="topbar">
    <h1>Sentinel Ledger</h1>
    <nav>
      <a href="/">Incidentes</a>
      <a href="/portal">Portal</a>
      <a href="/comercial">Producto</a>
      <span id="current-user" class="user-chip"></span>
      <button id="logout-button" type="button">Salir</button>
    </nav>
  </div>
</header>
<div class="container">
<h2>Incidentes</h2>
<div class="actions">
  <button id="export-csv" type="button" class="secondary">Exportar decisiones (CSV)</button>
  <button id="export-xlsx" type="button" class="secondary">Exportar decisiones (Excel)</button>
  <span id="export-message" class="small"></span>
</div>
<div id="incidents-list" class="card mt-1">Cargando incidentes...</div>
<div class="card">
  <h2>API REST</h2>
  <p class="small">La API requiere sesión por cookie o <code>Authorization: Bearer &lt;token&gt;</code>. El panel obtiene los datos con tu sesión iniciada.</p>
</div>
</div>
<script src="/static/auth.js"></script>
<script src="/static/incidents.js"></script>
</body>
</html>"#;

const INCIDENT_DETAIL_PAGE: &str = r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel Ledger — Detalle del incidente</title>
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<header>
  <div class="topbar">
    <h1>Sentinel Ledger</h1>
    <nav>
      <a href="/">← Incidentes</a>
      <a href="/portal">Portal</a>
      <a href="/comercial">Producto</a>
      <span id="current-user" class="user-chip"></span>
      <button id="logout-button" type="button">Salir</button>
    </nav>
  </div>
</header>
<div class="container">
<h2 id="detail-title">Cargando detalle...</h2>
<div id="detail-body" class="card">Cargando...</div>
</div>
<script src="/static/auth.js"></script>
<script src="/static/incident_detail.js"></script>
</body>
</html>"#;

const CUSTOMER_PORTAL_PAGE: &str = r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Portal del cliente — Sentinel Ledger</title>
<link rel="stylesheet" href="/static/styles.css" />
</head>
<body>
<header>
  <div class="topbar">
    <h1>Sentinel Ledger</h1>
    <nav>
      <a href="/">Incidentes</a>
      <a href="/portal">Portal</a>
      <a href="/comercial">Producto</a>
      <span id="current-user" class="user-chip"></span>
      <button id="logout-button" type="button">Salir</button>
    </nav>
  </div>
</header>
<div class="container">
<h2>Portal del cliente</h2>
<h2>Empresa</h2>
<div class="card" id="company">Cargando...</div>
<h2>Usuario</h2>
<div class="card" id="user">Cargando...</div>
<h2>Plan y plazas</h2>
<div class="card" id="subscriptions">Cargando...</div>
<h2>Facturas</h2>
<div class="card" id="invoices">Cargando...</div>
<h2>Estado de acceso</h2>
<div class="card" id="access">Cargando...</div>
<div id="billing-section" hidden>
<h2>Plan y facturación</h2>
<div class="card" id="plans-list">
  <p class="small">Elige un plan y ciclo para abrir Stripe Checkout. Sin configuración de Stripe el cobro no se realiza.</p>
  <div class="actions">
    <button type="button" data-checkout-plan="equipo" data-checkout-cycle="monthly">Equipo mensual — USD 99</button>
    <button type="button" data-checkout-plan="equipo" data-checkout-cycle="annual">Equipo anual — USD 990</button>
    <button type="button" data-checkout-plan="empresa" data-checkout-cycle="monthly">Empresa mensual — USD 299</button>
    <button type="button" data-checkout-plan="empresa" data-checkout-cycle="annual">Empresa anual — USD 2.988</button>
    <button type="button" data-checkout-plan="corporativo" data-checkout-cycle="monthly">Corporativo mensual — USD 799</button>
    <button type="button" data-checkout-plan="corporativo" data-checkout-cycle="annual">Corporativo anual — USD 7.990</button>
  </div>
  <p id="billing-message" class="small" role="status"></p>
</div>
</div>
<div id="users-section" hidden>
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
</div>
</div>
<div id="exports-section" hidden>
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
<script src="/static/auth.js"></script>
<script src="/static/portal.js"></script>
</body>
</html>"#;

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
        _ => None,
    }
}
