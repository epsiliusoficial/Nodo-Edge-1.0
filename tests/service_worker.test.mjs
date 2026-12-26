import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import vm from 'node:vm';

const ROOT = new URL('../', import.meta.url);
const workerSource = await readFile(new URL('src/nodo_edge/static/sw.js', ROOT), 'utf8');
const offlineSource = await readFile(new URL('src/nodo_edge/static/offline.html', ROOT), 'utf8');
const ORIGIN = 'https://nodo.test';

function keyOf(value) {
  if (typeof value === 'string') return new URL(value, ORIGIN).href;
  return value?.url || '';
}

function createHarness(fetchImpl) {
  const listeners = new Map();
  const cacheStores = new Map();
  const cacheNames = [];
  let skippedWaiting = false;
  let claimed = false;
  const caches = {
    async open(name) {
      if (!cacheStores.has(name)) {
        cacheStores.set(name, new Map());
        cacheNames.push(name);
      }
      const store = cacheStores.get(name);
      return {
        async addAll(paths) {
          for (const path of paths) {
            const url = keyOf(path);
            const body = url.includes('/offline.html') ? offlineSource : `precache:${url}`;
            store.set(url, new Response(body, { headers: { 'Cache-Control': 'public, max-age=300' } }));
          }
        },
        async put(request, response) { store.set(keyOf(request), response.clone()); },
        async match(request) {
          const response = store.get(keyOf(request));
          return response ? response.clone() : undefined;
        },
      };
    },
    async match(request) {
      const key = keyOf(request);
      for (const store of cacheStores.values()) {
        const response = store.get(key);
        if (response) return response.clone();
      }
      return undefined;
    },
    async keys() { return [...cacheStores.keys()]; },
    async delete(name) { return cacheStores.delete(name); },
  };
  const self = {
    location: { origin: ORIGIN },
    addEventListener(type, callback) { listeners.set(type, callback); },
    async skipWaiting() { skippedWaiting = true; },
    clients: { async claim() { claimed = true; } },
  };
  vm.runInNewContext(workerSource, {
    self, caches, fetch: fetchImpl, URL, Response, Promise,
  }, { filename: 'sw.js' });
  async function dispatch(type, eventData = {}) {
    const handler = listeners.get(type);
    assert.ok(handler, `service worker listener ${type} exists`);
    let pending;
    const event = {
      ...eventData,
      waitUntil(value) { pending = value; },
      respondWith(value) { pending = Promise.resolve(value); },
    };
    handler(event);
    if (pending) return await pending;
    return undefined;
  }
  return {
    caches, cacheStores, cacheNames, dispatch,
    get skippedWaiting() { return skippedWaiting; },
    get claimed() { return claimed; },
  };
}

test('install precaches static files and an offline page, never navigation HTML', async () => {
  const harness = createHarness(async () => new Response('network'));
  await harness.dispatch('install');
  const store = harness.cacheStores.get('nodo-edge-shell-v1.0.0');
  assert.ok(store);
  assert.equal([...store.keys()].some(key => new URL(key).pathname === '/'), false);
  assert.equal([...store.keys()].some(key => new URL(key).pathname === '/community'), false);
  assert.equal([...store.keys()].some(key => key.includes('/static/offline.html')), true);
  assert.equal(harness.skippedWaiting, true);
});

test('navigation responses are never cached, including personalized community HTML', async () => {
  const harness = createHarness(async () => new Response('private dashboard page', {
    headers: { 'Cache-Control': 'private, no-store', 'Vary': 'Cookie' },
  }));
  await harness.dispatch('install');
  const req = { method: 'GET', mode: 'navigate', url: `${ORIGIN}/community` };
  const response = await harness.dispatch('fetch', { request: req });
  assert.match(await response.text(), /private dashboard page/);
  assert.equal(await harness.caches.match('/'), undefined);
  assert.equal(await harness.caches.match('/community'), undefined);
});

test('offline navigation receives the generic fallback instead of another route response', async () => {
  const harness = createHarness(async () => { throw new TypeError('offline'); });
  await harness.dispatch('install');
  const req = { method: 'GET', mode: 'navigate', url: `${ORIGIN}/community` };
  const response = await harness.dispatch('fetch', { request: req });
  const body = await response.text();
  assert.match(body, /Sin conexión por ahora/);
  assert.doesNotMatch(body, /private dashboard page/);
});

test('cacheable public static assets are cached, private/no-store assets are not', async () => {
  let calls = 0;
  const harness = createHarness(async request => {
    calls += 1;
    if (request.url.includes('private')) {
      return new Response('private asset', { headers: { 'Cache-Control': 'private, no-store' } });
    }
    return new Response('public asset', { headers: { 'Cache-Control': 'public, max-age=300' } });
  });
  await harness.dispatch('install');
  const publicRequest = { method: 'GET', mode: 'same-origin', url: `${ORIGIN}/static/app.js?v=2.21.2` };
  await harness.dispatch('fetch', { request: publicRequest });
  const callsAfterFirst = calls;
  await harness.dispatch('fetch', { request: publicRequest });
  assert.equal(calls, callsAfterFirst);
  const privateRequest = { method: 'GET', mode: 'same-origin', url: `${ORIGIN}/static/private.js?v=2.21.2` };
  await harness.dispatch('fetch', { request: privateRequest });
  assert.equal(await harness.caches.match(privateRequest), undefined);
});

test('non-version query strings and API/auth routes are not cached or intercepted', async () => {
  let calls = 0;
  const harness = createHarness(async () => { calls += 1; return new Response('ok'); });
  await harness.dispatch('install');
  const privateQuery = { method: 'GET', mode: 'same-origin', url: `${ORIGIN}/static/app.js?token=secret` };
  await harness.dispatch('fetch', { request: privateQuery });
  assert.equal(await harness.caches.match(privateQuery), undefined);
  const apiRequest = { method: 'GET', mode: 'cors', url: `${ORIGIN}/api/private` };
  assert.equal(await harness.dispatch('fetch', { request: apiRequest }), undefined);
  assert.equal(calls, 1);
});
