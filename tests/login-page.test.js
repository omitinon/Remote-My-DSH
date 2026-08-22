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

test('remembered-key storage failure uses localized copy and preserves kind', () => {
  assert.match(login, /errStorage: '记住此设备保存失败，请重试。'/);
  assert.match(login, /errStorage: 'Could not save this device\. Please try again\.'/);
  assert.match(login, /throw new LoginError\(t\.errStorage, 'storage'\)/);
  assert.doesNotMatch(login, /throw new LoginError\('记住此设备保存失败/);
  assert.doesNotMatch(login, /\bSeqState\b/);
});

test('HTTP 200 registration carrier records s2c seq 1 before reading the body', () => {
  const marker = "s2cConsumedByReg = true;";
  const read = "const registration = await readRegisterStatus(regRes, s2cKey);";
  const markerAt = login.indexOf(marker);
  const readAt = login.indexOf(read);
  assert.ok(markerAt >= 0, 'registration sequence bookkeeping marker is present');
  assert.ok(readAt > markerAt, 'sequence bookkeeping must precede body reading');
  assert.match(login, /HTTP 200 means the gateway handled the authenticated carrier/);
});

test('registration body and frame decode failures remain best-effort after seq bookkeeping', () => {
  const markerAt = login.indexOf('s2cConsumedByReg = true;');
  const readAt = login.indexOf('const registration = await readRegisterStatus(regRes, s2cKey);');
  assert.ok(markerAt >= 0 && readAt > markerAt, 'registration carrier block is present');
  assert.match(login, /raw\.length < 4\) throw new Error\('device registration response is truncated'\)/);
  assert.match(login, /decodeFrame\(s2cKey, raw\.subarray\(4\)\)/);
  assert.match(login, /device registration control frame failed/);
  assert.match(login, /seqS2cNext: s2cConsumedByReg \? seqS2cNext \+ 1 : seqS2cNext/);
});

test('login page uses a masked text input plus a clipboard paste button (no secure keyboard)', () => {
  // The token field must be a plain text input (visually masked via CSS) so
  // mobile platforms do not swap in the paste-blocking "secure keyboard".
  assert.match(html, /id="token"[^>]*type="text"/);
  assert.doesNotMatch(html, /id="token"[^>]*type="password"/);
  assert.match(html, /id="paste"[^>]*data-i18n="pasteToken"/);
  assert.match(login, /navigator\.clipboard\.readText/);
  assert.match(login, /pasteToken:/);
  assert.match(login, /errClipboard:/);
  assert.match(bundle, /navigator\.clipboard/);
});
