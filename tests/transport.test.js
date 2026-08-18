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
