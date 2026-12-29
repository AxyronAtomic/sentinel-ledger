const { test, expect } = require('@playwright/test');

test('login, búsqueda de incidentes, detalle y portal admin', async ({ page }) => {
  await page.goto('/login');
  await page.fill('#login-email', 'admin@acme.test');
  await page.fill('#login-password', 'DemoPass123!');
  await page.click('#login-submit');
  await page.waitForURL('**/');
  await expect(page.locator('#incidents-list table')).toBeVisible();
  await page.fill('#search-q', 'facturación');
  await page.click('#search-submit');
  await expect(page.locator('#incidents-list')).toContainText('INC-001');
  await page.goto('/incident/INC-001');
  await expect(page.locator('#detail-title')).toContainText('Acceso');
  await expect(page.locator('#report-pdf')).toBeVisible();
  await expect(page.locator('#rag-load')).toBeVisible();
  await page.goto('/portal');
  await expect(page.locator('#analytics-overview')).toContainText('Decisiones');
  await expect(page.locator('#reports-section')).toBeVisible();
  await expect(page.locator('#soc-sigma-backtest-form')).toBeVisible();
  await page.fill('#soc-sigma-yaml', "title: Smoke\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains: smoke\n  condition: selection\nlevel: low");
  await page.click('#soc-sigma-backtest-submit');
  await expect(page.locator('#soc-sigma-backtest-results')).toContainText('Eventos analizados');
  await expect(page.locator('#jobs-section')).toBeVisible();
  await expect(page.locator('#jobs-summary')).toContainText('Total:');
  await expect(page.locator('#soc-playbook-incident')).toBeVisible();
  await expect(page.locator('#soc-playbook-dryrun-result')).toBeVisible();
});


test('portal admin: usuarios activos, CSV, API keys, SCIM y accesibilidad', async ({ page }) => {
  await page.goto('/comercial');
  await expect(page.locator('#plans-list article')).toHaveCount(3);
  await expect(page.locator('#plans-list')).toContainText('Equipo');
  await expect(page.locator('#plans-list')).toContainText('USD 99');
  await expect(page.locator('body')).not.toContainText('datos sintéticos');
  await expect(page.locator('body')).not.toContainText('propuesta en revisión');
  await page.goto('/login');
  await page.fill('#login-email', 'admin@acme.test');
  await page.fill('#login-password', 'DemoPass123!');
  await page.click('#login-submit');
  await page.waitForURL('**/');
  await page.goto('/portal');
  await expect(page.locator('#main-content')).toBeVisible();
  await expect(page.locator('#billing-plans button')).toHaveCount(6);

  // Activar/desactivar usuario desde la tabla.
  const analystRow = page.locator('#users-list tr', { hasText: 'analista@acme.test' });
  await expect(analystRow).toContainText('activo');
  await analystRow.locator('[data-toggle-user-active]').click();
  await expect(page.locator('#users-list tr', { hasText: 'analista@acme.test' })).toContainText('inactivo');
  await expect(page.locator('#users-message')).toContainText('desactivado');
  await page.locator('#users-list tr', { hasText: 'analista@acme.test' }).locator('[data-toggle-user-active]').click();
  await expect(page.locator('#users-list tr', { hasText: 'analista@acme.test' })).toContainText('activo');

  // Claves API personales: crear y revocar.
  await expect(page.locator('#api-keys-section')).toBeVisible();
  await page.fill('#api-key-name', 'E2E UI key');
  await page.click('#api-key-submit');
  await expect(page.locator('#api-key-message')).toContainText('sl_');
  const keyRow = page.locator('#api-keys-list tr', { hasText: 'E2E UI key' });
  await expect(keyRow).toBeVisible();
  await keyRow.locator('[data-revoke-api-key]').click();
  await expect(page.locator('#api-key-message')).toContainText('revocada');
  await expect(page.locator('#api-keys-list')).not.toContainText('E2E UI key');

  // Tokens SCIM: crear y revocar.
  await expect(page.locator('#scim-token-form')).toBeVisible();
  await page.fill('#scim-token-name', 'E2E SCIM token');
  await page.click('#scim-token-submit');
  await expect(page.locator('#scim-token-message')).toContainText('scim_');
  const scimRow = page.locator('#scim-tokens-list tr', { hasText: 'E2E SCIM token' });
  await expect(scimRow).toBeVisible();
  await scimRow.locator('[data-revoke-scim-token]').click();
  await expect(page.locator('#scim-token-message')).toContainText('revocado');
  await expect(page.locator('#scim-tokens-list tr', { hasText: 'E2E SCIM token' })).toContainText('revocado');

  // Exportación CSV de auditoría.
  await expect(page.locator('#audit-section')).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.click('#audit-export-csv')
  ]);
  expect(download.suggestedFilename()).toBe('sentinel-ledger-audit.csv');
  await expect(page.locator('#audit-export-message')).toContainText('exportada');

  // Auditoría básica de accesibilidad: controles con etiqueta y botones con nombre.
  const issues = await page.evaluate(() => {
    const problems = [];
    const visible = (el) => !el.closest('[hidden]');
    document.querySelectorAll('input, select, textarea').forEach((el) => {
      if (!visible(el) || el.type === 'hidden') return;
      const id = el.id;
      const labelled = (id && document.querySelector(`label[for="${CSS.escape(id)}"]`)) ||
        el.closest('label') || el.getAttribute('aria-label') || el.getAttribute('aria-labelledby');
      if (!labelled) problems.push('control sin etiqueta: ' + el.outerHTML.slice(0, 80));
    });
    document.querySelectorAll('button').forEach((btn) => {
      if (!visible(btn)) return;
      const name = (btn.innerText || '').trim() || btn.getAttribute('aria-label');
      if (!name) problems.push('botón sin nombre accesible');
    });
    return problems;
  });
  expect(issues).toEqual([]);
});


test('commercial tolera planes con precios nulos, condiciones inválidas y SKUs únicos', async ({ page }) => {
  await page.route('**/api/public/catalog', (route) => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify([
      {
        sku: 'PLAN-SIN-PRECIO', name: 'Plan sin precio', description: 'Plan de prueba',
        monthly_price_usd: null, annual_price_usd: null, contracted_seats: 5,
        trial_days: 30, conditions: 'no-es-un-array'
      },
      { sku: 'CRM-BASICO-ANUAL', name: 'Básico anual', monthly_price_usd: 10, annual_price_usd: 100, conditions: ['ok'] },
      { sku: 'CRM-PRO-ANUAL', name: 'Pro anual', monthly_price_usd: 20, annual_price_usd: 200, conditions: ['ok'] }
    ])
  }));
  await page.goto('/comercial');
  await expect(page.locator('#plans-list article')).toHaveCount(3);
  const first = page.locator('#plans-list article').first();
  await expect(first).toContainText('Sin precio público');
  await expect(first).not.toContainText('USD 0');
  const keys = await page.locator('#plans-list article').evaluateAll((items) => items.map((item) => item.dataset.plan));
  expect(new Set(keys).size).toBe(3);
  expect(keys).toContain('crm-basico-anual');
  expect(keys).toContain('crm-pro-anual');
});

test('commercial oculta errores técnicos de red o parseo', async ({ page }) => {
  await page.route('**/api/public/catalog', (route) => route.fulfill({
    status: 200, contentType: 'text/plain', body: 'respuesta no JSON'
  }));
  await page.goto('/comercial');
  await expect(page.locator('#plans-list .error')).toContainText('No se pudo cargar el catálogo de planes.');
  await expect(page.locator('#plans-list')).not.toContainText('Unexpected');
  await expect(page.locator('#plans-list')).not.toContainText('JSON');
});

test('portal envía SKUs completos y distintos al checkout', async ({ page }) => {
  await page.route('**/api/catalog', (route) => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify([
      { sku: 'STARTER-PRO', name: 'Starter Pro', monthly_price_usd: 10, annual_price_usd: 100 },
      { sku: 'TEAM-PRO', name: 'Team Pro', monthly_price_usd: 20, annual_price_usd: 200 }
    ])
  }));
  await page.goto('/login');
  await page.fill('#login-email', 'admin@acme.test');
  await page.fill('#login-password', 'DemoPass123!');
  await page.click('#login-submit');
  await page.waitForURL('**/');
  await page.goto('/portal');
  await expect(page.locator('#billing-plans button')).toHaveCount(4);
  const keys = await page.locator('#billing-plans button').evaluateAll((items) => items.map((item) => item.getAttribute('data-checkout-plan')));
  expect(Array.from(new Set(keys)).sort()).toEqual(['starter-pro', 'team-pro']);
});
