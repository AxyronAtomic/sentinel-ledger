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
});
