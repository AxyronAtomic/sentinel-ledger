(function () {
  const target = document.getElementById('plans-list');
  const message = document.getElementById('plans-message');
  if (!target) return;

  function formatUsd(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return String(value);
    return number.toLocaleString('es-ES', { maximumFractionDigits: 2 });
  }

  function planKey(product) {
    const sku = String(product.sku || '');
    const parts = sku.split('-');
    return (parts[parts.length - 1] || String(product.name || '')).trim().toLowerCase();
  }

  function renderPlans(plans) {
    target.innerHTML = '';
    if (!Array.isArray(plans) || !plans.length) {
      target.innerHTML = '<p class="small">El catálogo no devolvió planes activos.</p>';
      return;
    }
    plans.forEach(function (plan) {
      const article = document.createElement('article');
      const mark = document.createElement('span');
      mark.className = 'flow-mark';
      mark.textContent = 'USD ' + formatUsd(plan.monthly_price_usd) + '/mes · anual USD ' + formatUsd(plan.annual_price_usd);
      const title = document.createElement('h3');
      title.textContent = plan.name || plan.sku;
      const description = document.createElement('p');
      description.textContent = plan.description || '';
      const list = document.createElement('ul');
      (plan.conditions || []).forEach(function (condition) {
        const item = document.createElement('li');
        item.textContent = String(condition);
        list.appendChild(item);
      });
      const meta = document.createElement('p');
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

  fetch('/api/public/catalog', { credentials: 'same-origin' })
    .then(function (response) {
      if (!response.ok) throw new Error('No se pudo cargar el catálogo de planes.');
      return response.json();
    })
    .then(function (plans) {
      renderPlans(plans);
      if (message) message.textContent = '';
    })
    .catch(function (error) {
      target.innerHTML = '<p class="error" role="alert"></p>';
      const errorNode = target.querySelector('.error');
      if (errorNode) errorNode.textContent = String((error && error.message) || 'No se pudo cargar el catálogo.');
      if (message) message.textContent = 'Intenta de nuevo en unos segundos.';
    });
})();
