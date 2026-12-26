import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const source = await readFile(path.join(root, 'src/nodo_edge/static/security-rendering.js'), 'utf8');

function helpers() {
  const window = {};
  vm.runInNewContext(source, { window });
  return window.NodoSecureRendering;
}

test('HTML text escaping neutralizes markup and attribute delimiters', () => {
  const { escapeHtmlText } = helpers();
  assert.equal(
    escapeHtmlText(`"><img src=x onerror=alert(1)> & '`),
    '&quot;&gt;&lt;img src=x onerror=alert(1)&gt; &amp; &#39;',
  );
  assert.equal(escapeHtmlText(null), '');
  assert.equal(escapeHtmlText(42), '42');
});

test('PNG data URL helper accepts only bounded PNG-signature base64', () => {
  const { safePngBase64 } = helpers();
  const good = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/vYQAAAAASUVORK5CYII=';
  assert.equal(safePngBase64(good), good);
  assert.equal(safePngBase64('<svg onload=alert(1)>'), '');
  assert.equal(safePngBase64('iVBORw0KGgo" onerror="alert(1)'), '');
  assert.equal(safePngBase64('iVBORw0KGgoAAAA'), '');
  assert.equal(safePngBase64('iVBORw0KGgo' + 'A'.repeat(4 * 1024 * 1024)), '');
  assert.equal(safePngBase64(null), '');
});

test('rendering helpers are exposed as immutable shared functions', () => {
  const { escapeHtmlText, safePngBase64 } = helpers();
  assert.equal(typeof escapeHtmlText, 'function');
  assert.equal(typeof safePngBase64, 'function');
  assert.throws(() => { helpers().escapeHtmlText = () => 'unsafe'; }, TypeError);
});

test('links and images accept only harmless schemes', () => {
  const { safeUrl } = helpers();
  for (const bad of ['javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'java\nscript:alert(1)', 'data:text/html,<script>', 'vbscript:x']) {
    assert.equal(safeUrl(bad), false, bad);
  }
  for (const good of ['https://example.com/a', '/static/x.png', '#panel', 'mailto:a@example.com']) assert.equal(safeUrl(good), true, good);
});
