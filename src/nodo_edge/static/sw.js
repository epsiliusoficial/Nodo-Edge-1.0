/* NODO Edge PWA static-asset cache. Navigation HTML and authenticated data are never cached. */
'use strict';
const CACHE_NAME = 'nodo-edge-shell-v1.0.0';
const OFFLINE_FALLBACK_URL = '/static/offline.html?v=1.0.0';
const CORE_ASSETS = [
  '/static/offline.css?v=1.0.0',
  '/static/workspace-v216.bundle.css?v=1.0.0',
  '/static/interface.css?v=1.0.0',
  '/static/security-rendering.js?v=1.0.0',
  '/static/app.js?v=1.0.0',
  '/static/modules/visuals.js?v=1.0.0',
  '/static/modules/monitor.js?v=1.0.0',
  '/static/modules/integrations.js?v=1.0.0',
  '/static/modules/relay.js?v=1.0.0',
  '/static/modules/studio.js?v=1.0.0',
  '/static/modules/assistant.js?v=1.0.0',
  '/static/modules/superate.js?v=1.0.0',
  '/static/modules/devices.js?v=1.0.0',
  '/static/experience.js?v=1.0.0',
  '/static/office-viewcode.js?v=1.0.0',
  '/static/nodi-guide.js?v=1.0.0',
  '/static/icons.svg',
  '/static/favicon.svg?v=1.0.0',
  '/static/app.webmanifest?v=1.0.0',
  '/static/app-icon-192.png?v=1.0.0',
  '/static/app-icon-512.png?v=1.0.0',
  '/static/nodo-mark.svg?v=1.0.0',
  '/static/nodo-logo-horizontal.svg?v=1.0.0',
  '/static/openapi-connector-templates.json?v=1.0.0',
  OFFLINE_FALLBACK_URL
];

function cacheKey(requestOrUrl) {
  if (typeof requestOrUrl === 'string') return new URL(requestOrUrl, self.location.origin).href;
  return requestOrUrl && typeof requestOrUrl.url === 'string' ? requestOrUrl.url : '';
}

function isCacheableStaticAsset(request, url, response) {
  if (!response || !response.ok || response.type === 'opaque' || response.type === 'error') return false;
  if (url.origin !== self.location.origin || !url.pathname.startsWith('/static/')) return false;
  // Version-only query strings are safe cache keys. Never cache URLs carrying
  // arbitrary query data that could contain account or authorization context.
  for (const key of url.searchParams.keys()) {
    if (key !== 'v') return false;
  }
  const cacheControl = (response.headers.get('Cache-Control') || '').toLowerCase();
  if (/\b(private|no-store|no-cache)\b/.test(cacheControl)) return false;
  const vary = (response.headers.get('Vary') || '').toLowerCase().split(',').map(value => value.trim());
  if (vary.includes('cookie') || vary.includes('authorization') || vary.includes('*')) return false;
  return true;
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(CORE_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key.startsWith('nodo-edge-shell-') && key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (!request || request.method !== 'GET') return;
  let url;
  try {
    url = new URL(request.url);
  } catch (_error) {
    return;
  }
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/auth/') || url.pathname.startsWith('/mcp')) return;

  if (request.mode === 'navigate') {
    // Navigation responses may include user-specific HTML, cookies or account
    // state. Always use the network and show a generic fallback when offline.
    // Do not cache them under '/' or under their requested URL.
    event.respondWith(
      fetch(request).catch(async () => (await caches.match(OFFLINE_FALLBACK_URL)) || Response.error())
    );
    return;
  }

  if (url.pathname.startsWith('/static/')) {
    event.respondWith(
      caches.match(request).then((cached) => cached || fetch(request).then((response) => {
        if (isCacheableStaticAsset(request, url, response)) {
          const copy = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, copy)).catch(() => {});
        }
        return response;
      }))
    );
  }
});
