const CACHE = 'sentinel-ledger-v1';
const ASSETS = ['/', '/static/styles.css', '/static/auth.js', '/static/incidents.js', '/static/login.js', '/static/portal.js', '/static/i18n.js', '/static/onboarding.js'];
self.addEventListener('install', function (event) {
  event.waitUntil(caches.open(CACHE).then(function (cache) { return cache.addAll(ASSETS).catch(function () {}); }));
});
self.addEventListener('fetch', function (event) {
  if (event.request.method !== 'GET') return;
  event.respondWith(
    fetch(event.request).catch(function () {
      return caches.match(event.request).then(function (cached) {
        return cached || new Response('Sin conexión', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
      });
    })
  );
});
