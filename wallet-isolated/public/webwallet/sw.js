// QSC Wallet service worker: caches only the static app shell (same-origin GET). Never caches RPC or anything with secrets.
const CACHE = 'qsc-wallet-shell-v1';
const SHELL = ['/webwallet/', '/webwallet/index.html', '/webwallet/app.js', '/webwallet/app.css', '/webwallet/qrcode.js', '/webwallet/wasm_exec.js', '/webwallet/qsc-wallet.wasm', '/webwallet/manifest.webmanifest', '/webwallet/icon-192.png', '/webwallet/icon-512.png'];
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || !url.pathname.startsWith('/webwallet/')) return;
  // Network first so updated wallet code is picked up; fall back to cache when offline.
  e.respondWith(fetch(req).then((r) => { if (r && r.ok && !url.search) { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); } return r; })
    .catch(() => caches.match(req, { ignoreSearch: true }).then((m) => m || caches.match('/webwallet/'))));
});
