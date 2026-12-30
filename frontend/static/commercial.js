(function () {
  function formatUsd(value) {
    if (value === null || value === undefined) return 'Sin precio público';
    const number = Number(value);
    if (!Number.isFinite(number)) return 'Sin precio público';
    return number.toLocaleString('es-ES', { maximumFractionDigits: 2 });
  }

  function formatPlanPrices(monthly, annual) {
    const monthlyText = (monthly === null || monthly === undefined)
      ? 'Mensual: Sin precio público'
      : 'USD ' + formatUsd(monthly) + '/mes';
    const annualText = (annual === null || annual === undefined)
      ? 'Anual: Sin precio público'
      : 'anual USD ' + formatUsd(annual);
    return monthlyText + ' · ' + annualText;
  }

  function planKey(product) {
    const sku = product && product.sku ? String(product.sku).trim() : '';
    if (sku) return sku.toLowerCase();
    return product && product.name ? String(product.name).trim().toLowerCase() : '';
  }

  function renderPlans(plans, targetElement, documentRef) {
    const target = targetElement || document.getElementById('plans-list');
    const doc = documentRef || document;
    if (!target) return;
    target.innerHTML = '';
    if (!Array.isArray(plans) || !plans.length) {
      const empty = doc.createElement('p');
      empty.className = 'small';
      empty.textContent = 'El catálogo no devolvió planes activos.';
      target.appendChild(empty);
      return;
    }
    plans.forEach(function (plan) {
      if (!plan || typeof plan !== 'object') return;
      const article = doc.createElement('article');
      const mark = doc.createElement('span');
      mark.className = 'flow-mark';
      mark.textContent = formatPlanPrices(plan.monthly_price_usd, plan.annual_price_usd);
      const title = doc.createElement('h3');
      title.textContent = plan.name || plan.sku || '';
      const description = doc.createElement('p');
      description.textContent = plan.description || '';
      const list = doc.createElement('ul');
      const conditions = Array.isArray(plan.conditions) ? plan.conditions : [];
      conditions.forEach(function (condition) {
        const item = doc.createElement('li');
        item.textContent = String(condition);
        list.appendChild(item);
      });
      const meta = doc.createElement('p');
      meta.className = 'plan-meta';
      meta.textContent = 'Hasta ' + String(plan.contracted_seats || '') + ' usuarios · prueba ' + String(plan.trial_days || 0) + ' días · ' + String(plan.sku || '');
      article.appendChild(mark);
      article.appendChild(title);
      article.appendChild(description);
      article.appendChild(list);
      article.appendChild(meta);
      article.dataset.plan = planKey(plan);
      target.appendChild(article);
    });
  }

  function showCatalogError(target, messageNode) {
    if (!target) return;
    target.innerHTML = '<p class="error" role="alert"></p>';
    const errorNode = target.querySelector('.error');
    if (errorNode) errorNode.textContent = 'No se pudo cargar el catálogo de planes.';
    if (messageNode) messageNode.textContent = 'Intenta de nuevo en unos segundos.';
  }

  const api = { formatUsd: formatUsd, formatPlanPrices: formatPlanPrices, planKey: planKey, renderPlans: renderPlans };
  if (typeof window !== 'undefined') window.SentinelCommercial = api;
  if (typeof globalThis !== 'undefined') globalThis.SentinelCommercial = api;

  if (typeof document === 'undefined' || typeof fetch !== 'function') return;
  const target = document.getElementById('plans-list');
  const message = document.getElementById('plans-message');
  if (!target) return;

  fetch('/api/public/catalog', { credentials: 'same-origin' })
    .then(function (response) {
      if (!response.ok) throw new Error('catalog_unavailable');
      return response.json();
    })
    .then(function (plans) {
      renderPlans(plans, target, document);
      if (message) message.textContent = '';
    })
    .catch(function (error) {
      console.warn('No se pudo cargar el catálogo de planes:', error);
      showCatalogError(target, message);
    });
})();
