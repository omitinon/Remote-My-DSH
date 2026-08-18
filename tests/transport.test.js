import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

async function loadTransport() {
  const result = await build({
    entryPoints: [path.join(root, 'src', 'client', 'transport.ts')],
    bundle: true,
    format: 'cjs',
    platform: 'browser',
    target: ['es2020'],
    external: ['node:crypto'],
    write: false,
    logLevel: 'silent',
  });
  const session = new Map();
  let nativeCreated = 0;
  const nativeUrls = [];
  const pageListeners = [];
  class NativeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      nativeCreated++;
      nativeUrls.push(String(url));
      this.readyState = NativeWebSocket.CONNECTING;
    }
    addEventListener() {}
    removeEventListener() {}
    close() {}
    send() {}
  }
  const context = {
    console: { error() {}, warn() {}, log() {} },
    Promise,
    Uint8Array,
    ArrayBuffer,
    DataView,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    URL,
    Headers,
    Request,
    Response,
    ReadableStream,
    Blob,
    Event,
    CloseEvent,
    MessageEvent,
    setTimeout,
    clearTimeout,
    queueMicrotask: (fn) => Promise.resolve().then(fn),
    location: {
      href: 'http://gateway.test/',
      origin: 'http://gateway.test/',
      replace() {},
    },
    sessionStorage: {
      getItem(key) { return session.get(key) ?? null; },
      setItem(key, value) { session.set(key, value); },
      removeItem(key) { session.delete(key); },
    },
    fetch: async () => new Response(null, { status: 204 }),
    WebSocket: NativeWebSocket,
    crypto: {
      randomUUID: () => 'test-rpc-id',
      getRandomValues(bytes) {
        return globalThis.crypto.getRandomValues(bytes);
      },
    },
    __dshRemoteWrapped: false,
    consoleError: [],
  };
  context.globalThis = context;
  context.window = context;
  // One-shot page listeners installed by the bfcache guard (pageshow /
  // visibilitychange). The test fires the captured handlers directly.
  context.addEventListener = (type, fn) => {
    pageListeners.push({ type, fn });
  };
  // Mutable visibility state for the visibilitychange path; injected via the
  // global (the transport reads it through typeof-guarded document access).
  context.document = { visibilityState: 'visible' };
  const module = { exports: {} };
  context.module = module;
  context.exports = module.exports;
  context.require = () => { throw new Error('unexpected external require'); };
  vm.runInNewContext(result.outputFiles[0].text, context, { filename: 'transport.test.bundle.js' });
  return {
    context,
    transport: module.exports,
    getNativeCreated: () => nativeCreated,
    getNativeUrls: () => [...nativeUrls],
    getPageListeners: () => [...pageListeners],
  };
}

test('pending gated WebSocket close does not construct a native socket', async () => {
  const { context, transport, getNativeCreated } = await loadTransport();
  transport.installDataPlaneWrapper();
  const gated = new context.WebSocket('ws://gateway.test/api/events.mux');
  gated.close();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(getNativeCreated(), 0);
});

test('pending receive-only event WebSocket is handed to the encrypted carrier after session restore', async () => {
  const { context, transport, getNativeCreated, getNativeUrls } = await loadTransport();
  context.sessionStorage.setItem('dsh_remote_ks', JSON.stringify({
    v: 2,
    sessionId: Buffer.alloc(16, 7).toString('base64'),
    ks: Buffer.alloc(32, 9).toString('base64'),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: false,
  }));

  transport.installDataPlaneWrapper();
  // rc.6's WebApiClient opens mux/host sockets but never writes to them.
  // The gate must therefore self-install after boot rather than wait for send().
  const gated = new context.WebSocket('ws://gateway.test/api/events.mux');
  await new Promise((resolve) => setTimeout(resolve, 25));

  assert.equal(gated.readyState, 0);
  assert.equal(getNativeCreated(), 1);
  assert.deepEqual(getNativeUrls(), ['ws://gateway.test/api/rpc']);
});

test('streaming response consumes the header-only frame before exposing body bytes', async () => {
  const { context, transport } = await loadTransport();
  const ks = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const core = await import('../src/protocol/core.js');
  const dirs = await core.deriveDirectionKeys(ks);
  const wire = [];
  const add = async (payload, seq) => {
    const frame = await core.encodeFrame(
      dirs.s2c,
      sessionId,
      core.DIR_S2C,
      seq,
      core.jsonPayload(payload),
    );
    const prefix = new Uint8Array(4 + frame.length);
    new DataView(prefix.buffer).setUint32(0, frame.length, false);
    prefix.set(frame, 4);
    wire.push(prefix);
  };
  await add({ t: 'res', v: 1, rpcId: 'test-rpc-id', status: 200, headers: { 'content-type': 'text/plain' } }, 0);
  await add({ t: 'res', v: 1, rpcId: 'test-rpc-id', body: core.b64(new TextEncoder().encode('hello')) }, 1);
  await add({ t: 'close', v: 1 }, 2);

  context.sessionStorage.setItem('dsh_remote_ks', JSON.stringify({
    v: 2,
    sessionId: core.b64(sessionId),
    ks: core.b64(ks),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: false,
  }));
  context.fetch = async (input) => {
    if (String(input) === '/api/rpc') {
      return new Response(new ReadableStream({
        start(controller) {
          for (const chunk of wire) controller.enqueue(chunk);
          controller.close();
        },
      }), { status: 200, headers: { 'content-type': 'application/octet-stream' } });
    }
    return new Response(null, { status: 204 });
  };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 25));
  const response = await context.fetch('http://gateway.test/api/workspace.list', { method: 'POST', body: '{}' });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'hello');
});

test('a remembered session rejected by resume (401) clears the record and routes to /login instead of plaintext passthrough', async () => {
  const { context, transport } = await loadTransport();
  // No sessionStorage record → the wrapper falls back to the IndexedDB
  // remember-this-device handshake. Mock a stored remember record and a
  // gateway that answers /remote/resume with 401 (expired/rotated/restarted).
  const ks = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const core = await import('../src/protocol/core.js');
  const record = {
    v: 2,
    sessionId: core.b64(sessionId),
    ks: core.b64(ks),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: true,
  };
  // Minimal IndexedDB mock: open() returns a request whose `result` is a fake
  // DB; setting onsuccess fires on the next microtask (like a real request).
  context.indexedDB = {
    open() {
      const getReq = {
        onsuccess: null,
        onerror: null,
        result: record,
      };
      const openReq = {
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
        result: {
          objectStoreNames: { contains: () => true },
          transaction: () => ({
            objectStore: () => ({
              get: () => {
                queueMicrotask(() => { if (getReq.onsuccess) getReq.onsuccess(); });
                return getReq;
              },
              put() {},
            }),
            oncomplete: null,
          }),
          close() {},
        },
      };
      queueMicrotask(() => { if (openReq.onsuccess) openReq.onsuccess(); });
      return openReq;
    },
  };
  context.fetch = async (input) => {
    if (String(input).includes('/remote/resume')) {
      return new Response('{"ok":false,"error":"no-session"}', { status: 401 });
    }
    return new Response(null, { status: 204 });
  };
  const replacedCalls = [];
  let resolveReplaced;
  const replacedDone = new Promise((resolve) => { resolveReplaced = resolve; });
  context.location.replace = (url) => {
    replacedCalls.push(url);
    if (url === '/login') resolveReplaced();
  };

  transport.installDataPlaneWrapper();
  // Boot is async (IndexedDB read + resume fetch). Wait until the wrapper has
  // actually redirected to /login, with a generous ceiling; if it never does
  // (regression to passthrough), the test fails on timeout.
  await Promise.race([
    replacedDone,
    new Promise((_, reject) => setTimeout(() => reject(new Error('boot did not redirect to /login within 2s')), 2000)),
  ]);

  // The 401 must have routed the boot to /login (fail-closed), never left the
  // app on a plaintext passthrough.
  assert.ok(replacedCalls.includes('/login'), 'boot must redirect to /login on a rejected remembered session');
});

// --- bfcache dead-socket guard (Chromium 149+ / WHATWG #12085) --------------
// Chromium 149+ actively disconnects a WebSocket when the page enters the
// back/forward cache; some restore paths never fire a close/error event, so a
// wrapper whose raw socket has silently reached CLOSED is "page alive, socket
// dead, no event". The guard surfaces it as a synthetic 1006 close so the DSH
// app's exponential-backoff reconnect recovers.

async function installWrappedSession(context, transport) {
  // Session restored from sessionStorage alone → wrapper wraps WebSocket.
  context.sessionStorage.setItem('dsh_remote_ks', JSON.stringify({
    v: 2,
    sessionId: Buffer.alloc(16, 7).toString('base64'),
    ks: Buffer.alloc(32, 9).toString('base64'),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: false,
  }));
  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 25));
}

test('pageshow(persisted=true) reports a wrapped socket whose raw socket silently reached CLOSED', async () => {
  const { context, transport, getPageListeners } = await loadTransport();
  await installWrappedSession(context, transport);

  const listeners = getPageListeners();
  const pageshow = listeners.find((l) => l.type === 'pageshow').fn;
  assert.ok(typeof pageshow === 'function', 'guard must wire a pageshow handler');

  const ws = new context.WebSocket('ws://gateway.test/api/events.mux');
  const closed = [];
  ws.addEventListener('close', (ev) => closed.push(ev));
  // Simulate the bfcache socket kill: the raw carrier is CLOSED but the app
  // layer never saw a close/error event.
  ws._raw.readyState = 3;

  pageshow({ persisted: true });

  assert.equal(closed.length, 1);
  assert.equal(closed[0].code, 1006, 'abnormal close must surface for the DSH reconnect');
  assert.equal(closed[0].reason, 'bfcache-freeze');
  assert.equal(closed[0].wasClean, false);
  assert.equal(ws._closed, true);

  // Reporting is terminal: a second pageshow must not re-report.
  pageshow({ persisted: true });
  assert.equal(closed.length, 1, 'already-reported socket must not be re-reported');
  assert.equal(ws.readyState, 3);
});

test('pageshow leaves OPEN / CONNECTING wrapped sockets and passthrough sockets untouched', async () => {
  const { context, transport, getPageListeners } = await loadTransport();
  await installWrappedSession(context, transport);
  const pageshow = getPageListeners().find((l) => l.type === 'pageshow').fn;

  const openWs = new context.WebSocket('ws://gateway.test/api/events.mux');
  const openingWs = new context.WebSocket('ws://gateway.test/api/events.mux');
  const passthroughWs = new context.WebSocket('wss://gateway.test/api/other'); // raw passthrough branch
  const openClosed = [];
  const openingClosed = [];
  const passthroughClosed = [];
  openWs.addEventListener('close', (ev) => openClosed.push(ev));
  openingWs.addEventListener('close', (ev) => openingClosed.push(ev));
  passthroughWs.addEventListener('close', (ev) => passthroughClosed.push(ev));

  openWs._raw.readyState = 1; // OPEN — a live connection after a normal tab switch-back
  // openingWs stays CONNECTING (0); passthrough raw socket is CLOSED but the
  // socket was never registered in the live-socket registry.
  passthroughWs._raw.readyState = 3;

  pageshow({ persisted: true });

  assert.equal(openClosed.length, 0, 'OPEN socket must not be reported');
  assert.equal(openWs._closed, false);
  assert.equal(openingClosed.length, 0, 'CONNECTING socket must not be reported');
  assert.equal(openingWs._closed, false);
  assert.equal(passthroughClosed.length, 0, 'non-wrapped passthrough socket must not be reported');
  assert.equal(passthroughWs._closed, false);
});

test('pageshow without persisted=true does not trigger the guard', async () => {
  const { context, transport, getPageListeners } = await loadTransport();
  await installWrappedSession(context, transport);
  const pageshow = getPageListeners().find((l) => l.type === 'pageshow').fn;

  const ws = new context.WebSocket('ws://gateway.test/api/events.mux');
  const closed = [];
  ws.addEventListener('close', (ev) => closed.push(ev));
  ws._raw.readyState = 3;

  // A normal back/forward navigation fires pageshow with persisted=false (the
  // page was dropped from bfcache); that must not be treated as a freeze.
  pageshow({ persisted: false });
  pageshow({});

  assert.equal(closed.length, 0);
});

test('visibilitychange hidden->visible transition reports a dead wrapped socket', async () => {
  const { context, transport, getPageListeners } = await loadTransport();
  await installWrappedSession(context, transport);
  const visibilitychange = getPageListeners().find((l) => l.type === 'visibilitychange').fn;

  const ws = new context.WebSocket('ws://gateway.test/api/events.mux');
  const closed = [];
  ws.addEventListener('close', (ev) => closed.push(ev));
  ws._raw.readyState = 3;

  // Hidden while the browser froze the socket, then back to visible.
  context.document.visibilityState = 'hidden';
  visibilitychange();
  context.document.visibilityState = 'visible';
  visibilitychange();

  assert.equal(closed.length, 1);
  assert.equal(closed[0].code, 1006);
  assert.equal(closed[0].reason, 'bfcache-freeze');

  // A second visible cycle must not re-report (wasHidden resets + socket gone).
  visibilitychange();
  context.document.visibilityState = 'hidden';
  visibilitychange();
  context.document.visibilityState = 'visible';
  visibilitychange();
  assert.equal(closed.length, 1);

  // A live OPEN socket is not touched even by the hidden->visible transition.
  const openWs = new context.WebSocket('ws://gateway.test/api/events.mux');
  const openClosed = [];
  openWs.addEventListener('close', (ev) => openClosed.push(ev));
  openWs._raw.readyState = 1;
  context.document.visibilityState = 'hidden';
  visibilitychange();
  context.document.visibilityState = 'visible';
  visibilitychange();
  assert.equal(openClosed.length, 0);
});

test('bfcache dead-socket guard is installed exactly once per install', async () => {
  const { context, transport, getPageListeners } = await loadTransport();
  await installWrappedSession(context, transport);
  // A second install is a no-op (global __dshRemoteWrapped guard) — the
  // page listeners must not be duplicated.
  transport.installDataPlaneWrapper();
  const pageshowCount = getPageListeners().filter((l) => l.type === 'pageshow').length;
  const visibilityCount = getPageListeners().filter((l) => l.type === 'visibilitychange').length;
  assert.equal(pageshowCount, 1);
  assert.equal(visibilityCount, 1);
});
