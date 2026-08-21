import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const root = new URL('../', import.meta.url);
const login = await readFile(new URL('src/web/login.js', root), 'utf8');
const bundle = await readFile(new URL('lib/web/login.bundle.js', root), 'utf8');
const html = await readFile(new URL('src/web/login.html', root), 'utf8');

test('login page preserves manually entered token characters', () => {
  assert.match(login, /const token = tokenInput\.value;/);
  assert.doesNotMatch(login, /const token = tokenInput\.value\.trim\(\)/);
  assert.doesNotMatch(login, /URLSearchParams/);
  assert.doesNotMatch(bundle, /URLSearchParams/);
  assert.doesNotMatch(bundle, /\.trim\(\)/);
});

test('QR code login remains a planned feature', () => {
  assert.doesNotMatch(login, /getUserMedia/);
  assert.doesNotMatch(login, /BarcodeDetector/);
  assert.doesNotMatch(login, /jsQR/);
  assert.doesNotMatch(login, /tokenFromQrText/);
  assert.doesNotMatch(html, /id="scan"|id="scanner"|scan-video|scan-stop/);
  assert.match(html, /data-i18n="qrPlanned"/);
  assert.match(login, /qrPlanned:/);
  assert.doesNotMatch(bundle, /BarcodeDetector/);
});

test('login page deduplicates one-shot challenge loads', () => {
  assert.match(login, /let loadParamsInFlight = null/);
  assert.match(login, /if \(loadParamsInFlight\) return loadParamsInFlight/);
  assert.match(login, /loadParamsInFlight = \(async \(\) =>/);
  assert.match(login, /finally \{\s*loadParamsInFlight = null;/);
});

test('login page branding and security notice text are updated', () => {
  assert.match(html, /Remote My DSH/);
  assert.match(html, /令牌轮换周期内可以直接登录/);
  assert.doesNotMatch(html, /后果仅限骗取本次输入的令牌/);
});
