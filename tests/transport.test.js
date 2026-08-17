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
  class NativeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor() {
      nativeCreated++;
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
    location: { href: 'http://gateway.test/', origin: 'http://gateway.test/' },
    sessionStorage: {
      getItem(key) { return session.get(key) ?? null; },
      setItem(key, value) { session.set(key, value); },
      removeItem(key) { session.delete(key); },
    },
    fetch: async () => new Response(null, { status: 204 }),
    WebSocket: NativeWebSocket,
    crypto: { randomUUID: () => 'test-rpc-id' },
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
  return { context, transport: module.exports, getNativeCreated: () => nativeCreated };
}

test('pending gated WebSocket close does not construct a native socket', async () => {
  const { context, transport, getNativeCreated } = await loadTransport();
  transport.installDataPlaneWrapper();
  const gated = new context.WebSocket('ws://gateway.test/api/events.mux');
  gated.close();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(getNativeCreated(), 0);
});
