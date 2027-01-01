// Réseau d'abord (donc toujours la dernière version), copie locale si hors ligne.
const C = 'famille';
const F = ['./', 'index.html', 'manifest.webmanifest', 'icon-192.png', 'icon-512.png'];
self.addEventListener('install', e => e.waitUntil(caches.open(C).then(c => c.addAll(F)).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET' || new URL(e.request.url).origin !== location.origin) return;
  e.respondWith((async () => {
    const cache = await caches.open(C);
    const stop = new AbortController();
    const t = setTimeout(() => stop.abort(), 4000); // réseau faible en magasin
    try {
      const r = await fetch(e.request.url, { cache: 'no-cache', signal: stop.signal });
      if (r.ok) await cache.put(e.request, r.clone());
      return r;
    } catch {
      return (await cache.match(e.request, { ignoreSearch: true })) || (await cache.match('index.html')) || Response.error();
    } finally { clearTimeout(t); }
  })());
});
