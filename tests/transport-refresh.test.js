// Client-side refresh-credential tests (REMOTE_AUTH_REFRESH_PLAN §3.3/§4).
// Covers:
//   - hasGatewaySession(): synchronous sessionStorage probe, exported.
//   - refreshHandshake(): /remote/refresh success path (conf frame verified
//     against the key derived from rid inside the R blob).
//   - restoreSession three-tier chain: sessionStorage → IDB resume → IDB
//     refresh, plus fail-closed paths (resume 401 falls through to refresh
//     instead of routing straight to /login; refresh 401 clears + /login).
//
// The transport module is bundled from src/client/transport.ts with esbuild
// into a vm sandbox, exactly like tests/transport.test.js. The IndexedDB mock
// below is a superset of that file's: it additionally supports put/delete and
// tracks the persisted record so tests can assert idbPutRecord/idbClear.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

/**
 * Build a fresh vm sandbox with a configurable sessionStorage + IndexedDB mock.
 * `idbStore` is the initial remembered record (or null for an empty store).
 * The mock records every IDB op (get/put/delete) and exposes the current
 * store contents through `getStore()`.
 */
async function loadTransport(idbStore = null, options = {}) {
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
  const idbOps = { get: 0, put: 0, delete: 0 };
  let store = idbStore === null ? null : { ...idbStore };

  const idb = {
    open() {
      if (options.idbError) throw options.idbError;
      const openReq = {
        onupgradeneeded: null,
        onsuccess: null,
        onerror: null,
        result: {
          objectStoreNames: { contains: () => true },
          transaction: () => {
            const tx = { oncomplete: null, onerror: null };
            tx.objectStore = () => ({
              get: () => {
                idbOps.get++;
                const req = { onsuccess: null, onerror: null, result: null };
                queueMicrotask(() => {
                  req.result = store ? { ...store } : null;
                  if (req.onsuccess) req.onsuccess();
                });
                return req;
              },
              put: (record) => {
                idbOps.put++;
                store = { ...record };
                queueMicrotask(() => {
                  if (tx.oncomplete) tx.oncomplete();
                });
                return { onsuccess: null, onerror: null };
              },
              delete: () => {
                idbOps.delete++;
                store = null;
                queueMicrotask(() => {
                  if (tx.oncomplete) tx.oncomplete();
                });
                return { onsuccess: null, onerror: null };
              },
            });
            return tx;
          },
          close() {},
        },
      };
      queueMicrotask(() => {
        if (openReq.onsuccess) openReq.onsuccess();
      });
      return openReq;
    },
  };

  class NativeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(url) {
      this.readyState = NativeWebSocket.CONNECTING;
      this.url = String(url);
    }
    addEventListener() {}
    removeEventListener() {}
    close() {}
    send() {}
  }

  const context = {
    console: { error() {}, warn() {}, log() {}, debug() {} },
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
      getItem(key) {
        if (options.sessionGetError) throw options.sessionGetError;
        return session.get(key) ?? null;
      },
      setItem(key, value) { session.set(key, value); },
      removeItem(key) { session.delete(key); },
    },
    indexedDB: idb,
    fetch: async () => new Response(null, { status: 204 }),
    WebSocket: NativeWebSocket,
    crypto: {
      randomUUID: () => 'test-rpc-id',
      getRandomValues(bytes) {
        return globalThis.crypto.getRandomValues(bytes);
      },
    },
    __dshRemoteWrapped: false,
  };
  context.globalThis = context;
  context.window = context;
  const module = { exports: {} };
  context.module = module;
  context.exports = module.exports;
  context.require = () => { throw new Error('unexpected external require'); };
  vm.runInNewContext(result.outputFiles[0].text, context, { filename: 'transport-refresh.test.bundle.js' });
  return {
    context,
    transport: module.exports,
    idbOps,
    getStore: () => store,
    getSession: (key) => session.get(key) ?? null,
  };
}

// R blob = b64( rid(32) ‖ fp(32) ‖ exp_be(8) ‖ tag(16) ) — 88 bytes, per the
// fixed contract. The client only ever reads the 32-byte rid prefix.
function makeRBlob(core, rid) {
  const blob = new Uint8Array(88);
  blob.set(rid, 0);
  // fp / exp / tag are for the server to verify; zeros are fine for a client
  // that only slices out rid.
  return core.b64(blob);
}

// Build a crypto:on refresh response body the way the server would, using the
// key both sides derive from (rid, serverRandom).
async function makeRefreshResponse(core, rid, sessionId, seq = 0) {
  const serverRandom = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const ksRefresh = await core.deriveRefreshKey(rid, serverRandom);
  const dirs = await core.deriveDirectionKeys(ksRefresh);
  const frame = await core.encodeFrame(
    dirs.s2c,
    sessionId,
    core.DIR_S2C,
    seq,
    core.jsonPayload({ t: 'conf', v: 1, sessionId: core.b64(sessionId) }),
  );
  return {
    serverRandom,
    ksRefresh,
    dirs,
    body: {
      ok: true,
      cryptoOff: false,
      sessionId: core.b64(sessionId),
      salt: core.b64(serverRandom),
      ttlMs: 12 * 3600 * 1000,
      frame: core.b64(frame),
      setCookie: true,
    },
  };
}

// Build a crypto:on resume response body the way the server would, using the
// key both sides derive from (remembered Ks, tabNonce, serverRandom). The mock
// fetch must parse the client's request body to learn the tabNonce.
async function makeResumeResponse(core, { tabNonce, sessionId }, ksB64) {
  const serverRandom = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const ksTab = await core.deriveTabKey(core.unb64(ksB64), core.unb64(tabNonce), serverRandom);
  const dirs = await core.deriveDirectionKeys(ksTab);
  const frame = await core.encodeFrame(
    dirs.s2c,
    sessionId,
    core.DIR_S2C,
    0,
    core.jsonPayload({ t: 'conf', v: 1, sessionId: core.b64(sessionId) }),
  );
  return {
    body: {
      tabSessionId: core.b64(sessionId),
      serverRandom: core.b64(serverRandom),
      frame: core.b64(frame),
    },
  };
}

// --- hasGatewaySession -------------------------------------------------------
test('hasGatewaySession reflects the sessionStorage Ks record', async () => {
  const { transport, context } = await loadTransport();
  assert.equal(transport.hasGatewaySession(), false);
  context.sessionStorage.setItem('dsh_remote_ks', JSON.stringify({
    v: 2,
    sessionId: 'AAAA',
    ks: 'AAAA',
    seqC2s: 0,
    seqS2cNext: 0,
    remember: false,
  }));
  assert.equal(transport.hasGatewaySession(), true);
  // v1 records qualify too (b64-byte shape).
  context.sessionStorage.setItem('dsh_remote_ks', JSON.stringify({ v: 1, sessionId: 'AAAA', ks: 'AAAA' }));
  assert.equal(transport.hasGatewaySession(), true);
  // A record without a string ks (e.g. a crypto:off R-only record) is not a
  // gateway session.
  context.sessionStorage.setItem('dsh_remote_ks', JSON.stringify({ v: 2, r: 'AAAA', remember: true }));
  assert.equal(transport.hasGatewaySession(), false);
  context.sessionStorage.removeItem('dsh_remote_ks');
  assert.equal(transport.hasGatewaySession(), false);
});

// --- refreshHandshake success path -------------------------------------------
test('refreshHandshake derives the refresh session and verifies the conf frame', async () => {
  const { transport } = await loadTransport();
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const rBlob = makeRBlob(core, rid);
  const { body, dirs, ksRefresh } = await makeRefreshResponse(core, rid, sessionId);

  const fetchCalls = [];
  const origFetch = async (input) => {
    fetchCalls.push(String(input));
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  const state = await transport.refreshHandshake(origFetch, rBlob);
  assert.deepEqual(fetchCalls, ['/remote/refresh']);
  assert.equal(state.sessionIdB64, core.b64(sessionId));
  assert.ok(state.ksKey, 'Ks bytes present');
  assert.deepEqual([...state.ksKey], [...ksRefresh]);
  assert.deepEqual([...state.c2sKey], [...(await core.aeadKeyFromBytes(dirs.c2s))]);
  assert.deepEqual([...state.s2cKey], [...(await core.aeadKeyFromBytes(dirs.s2c))]);
  assert.equal(state.c2sSeq.next, 0);
  assert.equal(state.s2cSeq.next, 1); // conf frame consumed s2c seq 0
  assert.equal(state.remember, true);
});

test('refreshHandshake rejects an incomplete response', async () => {
  const { transport } = await loadTransport();
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const origFetch = async () =>
    new Response(JSON.stringify({ ok: true, cryptoOff: false, sessionId: 'x' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  await assert.rejects(transport.refreshHandshake(origFetch, makeRBlob(core, rid)), /incomplete/);
});

// --- restoreSession three-tier chain ------------------------------------------
test('IDB record with only an R credential (no ks) refreshes into a session', async () => {
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const rBlob = makeRBlob(core, rid);
  const { body } = await makeRefreshResponse(core, rid, sessionId);
  // crypto:off remember record shape: no ks → tier ② (resume) is skipped and
  // the chain lands directly on tier ③ (refresh).
  const { context, transport, idbOps, getStore } = await loadTransport({
    v: 2,
    sessionId: null,
    remember: true,
    r: rBlob,
  });
  const calls = [];
  context.fetch = async (input) => {
    calls.push(String(input));
    if (String(input).includes('/remote/refresh')) {
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.ok(calls.includes('/remote/refresh'), 'refresh handshake must be attempted');
  assert.ok(!calls.some((u) => u.includes('/remote/resume')), 'no resume without a ks record');
  assert.deepEqual(replaced, [], 'refresh success must not route to /login');
  // A restored session installs the wrapped transport (__dshRemoteLogout is
  // only set by finalize(state)).
  assert.equal(typeof context.__dshRemoteLogout, 'function', 'data plane must be wrapped after refresh');
  // The refreshed session was written back, keeping r.
  assert.ok(idbOps.put >= 1, 'refreshed record must be persisted');
  const stored = getStore();
  assert.equal(stored.sessionId, core.b64(sessionId));
  assert.equal(stored.r, rBlob, 'r must be preserved after a successful refresh');
  assert.equal(stored.remember, true);
});

test('IDB record with ks: resume 401 falls through to a successful refresh (no /login)', async () => {
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const oldSessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const rBlob = makeRBlob(core, rid);
  const { body } = await makeRefreshResponse(core, rid, sessionId);
  const { context, transport, idbOps, getStore } = await loadTransport({
    v: 2,
    sessionId: core.b64(oldSessionId),
    ks: core.b64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: true,
    r: rBlob,
  });
  const calls = [];
  context.fetch = async (input) => {
    calls.push(String(input));
    if (String(input).includes('/remote/resume')) {
      return new Response('{"ok":false,"error":"no-session"}', { status: 401 });
    }
    if (String(input).includes('/remote/refresh')) {
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.ok(calls.some((u) => u.includes('/remote/resume')), 'resume must be attempted first');
  assert.ok(calls.includes('/remote/refresh'), 'a resume 401 must fall through to refresh');
  assert.deepEqual(replaced, [], 'boot must NOT route to /login when refresh succeeds');
  assert.equal(typeof context.__dshRemoteLogout, 'function', 'data plane must be wrapped after refresh');
  // The refreshed record carries the new session and preserves r.
  const stored = getStore();
  assert.equal(stored.sessionId, core.b64(sessionId), 'refreshed sessionId must be persisted');
  assert.equal(stored.r, rBlob, 'r must survive the resume-401 → refresh path');
});

test('corrupt sessionStorage record fails closed without installing wrappers', async () => {
  const { context, transport } = await loadTransport();
  const raw = '{not-json';
  context.sessionStorage.setItem('dsh_remote_ks', raw);
  const calls = [];
  context.fetch = async (input) => {
    calls.push(String(input));
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.deepEqual(calls, [], 'corrupt session must not attempt refresh');
  assert.equal(typeof context.__dshRemoteLogout, 'undefined', 'no wrapped transport after corruption');
  assert.deepEqual(replaced, ['/login'], 'corrupt session must route to login');
  assert.equal(context.sessionStorage.getItem('dsh_remote_ks'), raw, 'corrupt record remains available for diagnosis');
});

test('resume network failure fails closed without refresh and preserves the remembered record', async () => {
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const oldSessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const rBlob = makeRBlob(core, rid);
  const remembered = {
    v: 2, sessionId: core.b64(oldSessionId),
    ks: core.b64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    seqC2s: 0, seqS2cNext: 0, remember: true, r: rBlob,
  };
  const { context, transport, getStore } = await loadTransport(remembered);
  const calls = [];
  context.fetch = async (input) => {
    calls.push(String(input));
    throw new Error('network down');
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.deepEqual(calls, ['/remote/resume']);
  assert.equal(typeof context.__dshRemoteLogout, 'undefined');
  assert.deepEqual(replaced, ['/login']);
  assert.deepEqual(getStore(), remembered, 'network failure must not clear remembered record');
});

test('IndexedDB ordinary read failure fails closed without refresh or wrapper', async () => {
  const { context, transport } = await loadTransport(null, { idbError: new Error('idb unavailable') });
  const calls = [];
  context.fetch = async (input) => { calls.push(String(input)); return new Response(null, { status: 204 }); };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.deepEqual(calls, []);
  assert.equal(typeof context.__dshRemoteLogout, 'undefined');
  assert.deepEqual(replaced, ['/login']);
});

test('sessionStorage access exception is not corruption: IDB resume still recovers the session', async () => {
  const core = await import('../src/protocol/core.js');
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const remembered = {
    v: 2,
    sessionId: core.b64(sessionId),
    ks: core.b64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: true,
  };
  // getItem throws (privacy mode / policy): readSession must treat it as "no
  // record" and fall through to the IndexedDB remember-device resume tier.
  const { context, transport } = await loadTransport(remembered, {
    sessionGetError: new Error('storage blocked'),
  });
  let resumeBody = null;
  const calls = [];
  context.fetch = async (input, init) => {
    calls.push(String(input));
    if (String(input).includes('/remote/resume')) {
      const payload = JSON.parse(init.body);
      resumeBody = await makeResumeResponse(core, { tabNonce: payload.tabNonce, sessionId }, remembered.ks);
      return new Response(JSON.stringify(resumeBody.body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.ok(calls.some((u) => u.includes('/remote/resume')), 'resume must be attempted when storage is blocked');
  assert.ok(!calls.some((u) => u.includes('/remote/refresh')), 'no refresh on a successful resume');
  assert.deepEqual(replaced, [], 'a recovered session must not route to /login');
  // A recovered session installs the wrapped transport (finalize sets logout).
  assert.equal(typeof context.__dshRemoteLogout, 'function', 'data plane must be wrapped after IDB resume');
  assert.ok(resumeBody, 'resume request must have been answered');
});

test('IDB record with ks + r: resume 401 and refresh 401 clears the record and routes to /login', async () => {
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const oldSessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const rBlob = makeRBlob(core, rid);
  const { context, transport, idbOps, getStore } = await loadTransport({
    v: 2,
    sessionId: core.b64(oldSessionId),
    ks: core.b64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: true,
    r: rBlob,
  });
  const calls = [];
  context.fetch = async (input) => {
    calls.push(String(input));
    if (String(input).includes('/remote/resume')) return new Response('{"ok":false}', { status: 401 });
    if (String(input).includes('/remote/refresh')) return new Response('{"ok":false,"error":"rotated"}', { status: 401 });
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.ok(calls.includes('/remote/refresh'), 'refresh must be attempted after resume 401');
  assert.ok(replaced.includes('/login'), 'a rejected refresh must route to /login (fail closed)');
  assert.equal(getStore(), null, 'the record — R included — must be cleared after a rejected refresh');
  assert.ok(idbOps.delete >= 1, 'idbClear must run');
  // Fail-closed: a rejected refresh leaves the data plane gated, never wrapped
  // into a plaintext passthrough (finalize(state) is what installs the AEAD
  // wrappers + logout hook; it must not have run).
  assert.equal(typeof context.__dshRemoteLogout, 'undefined', 'no wrapped transport after a rejected refresh');
});
