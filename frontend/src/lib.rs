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
<div id="users-section" hidden>
<h2>Usuarios y roles</h2>
<div class="card" id="users-list">Cargando...</div>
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
