const CACHE = 'sentinel-ledger-v2';
const ASSETS = ['/', '/static/styles.css', '/static/auth.js', '/static/incidents.js', '/static/login.js', '/static/portal.js', '/static/i18n.js', '/static/onboarding.js'];
self.addEventListener('install', function (event) {
  event.waitUntil(caches.open(CACHE).then(function (cache) { return cache.addAll(ASSETS).catch(function (error) { console.warn('No se pudieron precachear activos:', error); }); }));
});
self.addEventListener('fetch', function (event) {
  if (event.request.method !== 'GET') return;
  event.respondWith(
    fetch(event.request).catch(function (error) {
      console.warn('Fetch sin conexión; se intenta la caché:', error);
      return caches.match(event.request).then(function (cached) {
        return cached || new Response('Sin conexión', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
      });
    })
  );
});
