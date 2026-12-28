(function () {
  const dictionary = {
    'Iniciar sesión': 'Sign in',
    'Entrar': 'Sign in',
    'Contraseña': 'Password',
    'Código 2FA (si está activado)': '2FA code (if enabled)',
    '¿Olvidaste tu contraseña?': 'Forgot your password?',
    'Aceptar invitación': 'Accept invitation',
    '¿No tienes cuenta? Crear cuenta de empresa': 'No account? Create company account',
    'Crear cuenta': 'Create account',
    'Incidentes': 'Incidents',
    'Portal': 'Portal',
    'Producto': 'Product',
    'Salir': 'Sign out',
    'Buscar': 'Search',
    'Limpiar': 'Clear',
    'Exportar decisiones (CSV)': 'Export decisions (CSV)',
    'Exportar decisiones (Excel)': 'Export decisions (Excel)',
    'Portal del cliente': 'Customer portal',
    'Empresa': 'Company',
    'Usuario': 'User',
    'Plan y plazas': 'Plan and seats',
    'Facturas': 'Invoices',
    'Estado de acceso': 'Access status',
    'Seguridad de la cuenta': 'Account security',
    'Usuarios y roles': 'Users and roles',
    'Invitaciones': 'Invitations',
    'Roles personalizados': 'Custom roles',
    'Exportaciones programadas': 'Scheduled exports',
    'Webhooks salientes': 'Outbound webhooks',
    'Auditoría': 'Audit',
    'Consumo de IA': 'AI usage',
    'Datos y privacidad': 'Data and privacy',
    'Crear rol': 'Create role',
    'Crear invitación': 'Create invitation',
    'Crear webhook': 'Create webhook',
    'Guardar': 'Save',
    'Buscar título o resumen': 'Search title or summary',
    'Todos los estados': 'All statuses',
    'Toda severidad': 'All severities',
    'Etiqueta': 'Tag',
    'Cargando...': 'Loading...',
    'Cargando incidentes...': 'Loading incidents...',
    'Volver': 'Back'
  };
  const lang = localStorage.getItem('sentinel_lang') || 'es';
  function translate() {
    const active = localStorage.getItem('sentinel_lang') || 'es';
    if (active !== 'en') return;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode: function (node) {
        if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        const parent = node.parentElement;
        if (!parent || ['SCRIPT', 'STYLE', 'CODE', 'PRE'].includes(parent.tagName)) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach(function (node) {
      const text = node.nodeValue.trim();
      if (dictionary[text]) node.nodeValue = node.nodeValue.replace(text, dictionary[text]);
    });
  }
  function addToggle() {
    if (document.getElementById('language-toggle')) return;
    const nav = document.querySelector('.topbar nav');
    if (!nav) return;
    const button = document.createElement('button');
    button.type = 'button';
    button.id = 'language-toggle';
    button.className = 'secondary';
    button.textContent = lang === 'en' ? 'ES' : 'EN';
    button.addEventListener('click', function () {
      const next = (localStorage.getItem('sentinel_lang') || 'es') === 'es' ? 'en' : 'es';
      localStorage.setItem('sentinel_lang', next);
      window.location.reload();
    });
    nav.appendChild(button);
  }
  document.addEventListener('DOMContentLoaded', function () {
    addToggle();
    translate();
  });
  window.SentinelI18n = { translate: translate };
})();
