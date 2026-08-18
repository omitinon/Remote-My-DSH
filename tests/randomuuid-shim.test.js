// Tests for src/client/random-uuid-shim.ts — the module that restores
// crypto.randomUUID on plain-HTTP (non-Secure-Context) origins. The shim is
// bundled as the first import of the client entry (src/client/index.ts), so
// it must be evaluated before any DSH bundle mints message/RPC IDs.
//
// Same harness as tests/transport.test.js: esbuild to bundle + vm to execute
// in a fresh realm with a controllable `crypto` object.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

async function bundleShim() {
  const result = await build({
    entryPoints: [path.join(root, 'src', 'client', 'random-uuid-shim.ts')],
    bundle: true,
    format: 'cjs',
    platform: 'browser',
    target: ['es2020'],
    write: false,
    logLevel: 'silent',
  });
  return result.outputFiles[0].text;
}

// Execute the bundled shim inside a realm whose `crypto` is the given stub.
function runShim(cryptoStub) {
  const context = {
    console,
    Uint8Array,
    crypto: cryptoStub,
  };
  vm.runInNewContext(BUNDLED, context, { filename: 'random-uuid-shim.bundle.js' });
  return context;
}

const BUNDLED = await bundleShim();

test('installs crypto.randomUUID (UUID v4) when the native function is missing', () => {
  const bytes = new Uint8Array(16);
  const stub = {
    getRandomValues(b) {
      // deterministic pseudo-random source so we can check stability + format
      for (let i = 0; i < b.length; i++) b[i] = (i * 7 + 3) % 256;
      return b;
    },
  };
  const ctx = runShim(stub);
  assert.equal(typeof ctx.crypto.randomUUID, 'function');

  const first = ctx.crypto.randomUUID();
  const second = ctx.crypto.randomUUID();
  assert.match(first, uuidRe);
  assert.equal(first, second); // deterministic source ⇒ same value
  // version nibble (char at index 14) must be '4', variant (index 19) in [89ab]
  assert.equal(first[14], '4');
  assert.match(first[19], /[89ab]/);
});

test('is a no-op when crypto.randomUUID already exists (loopback/localhost)', () => {
  let nativeCalled = false;
  const nativeFn = function () {
    nativeCalled = true;
    return 'native-uuid';
  };
  const stub = {
    randomUUID: nativeFn,
    getRandomValues() {},
  };
  const ctx = runShim(stub);
  assert.equal(ctx.crypto.randomUUID, nativeFn, 'native function must not be replaced');
  assert.equal(ctx.crypto.randomUUID(), 'native-uuid');
  assert.ok(nativeCalled, 'native implementation still used');
});

test('does not install and does not throw when getRandomValues is missing', () => {
  const stub = {}; // no randomUUID, no getRandomValues
  const ctx = runShim(stub);
  assert.equal(typeof ctx.crypto.randomUUID, 'undefined');
});

test('bundled client places the shim before the react imports (evaluation order)', async () => {
  // The client entry imports the shim first, so esbuild must emit its code
  // before react's — otherwise DSH bundles could run before the shim installs.
  const result = await build({
    entryPoints: [path.join(root, 'src', 'client', 'index.ts')],
    bundle: true,
    format: 'cjs',
    platform: 'browser',
    target: ['es2020'],
    external: ['react', 'react/jsx-runtime', 'node:crypto'],
    loader: { '.css': 'text' },
    write: false,
    logLevel: 'silent',
  });
  const code = result.outputFiles[0].text;
  const shimMarker = code.indexOf('randomUUID');
  const reactMarker = code.indexOf('react/jsx-runtime');
  assert.ok(shimMarker !== -1, 'shim must be present in the bundled client');
  assert.ok(reactMarker !== -1, 'react/jsx-runtime must be present');
  assert.ok(shimMarker < reactMarker, 'shim code must precede react/jsx-runtime in the bundle');
});
