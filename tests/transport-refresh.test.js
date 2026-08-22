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

// Node 20/22 do not expose a global CloseEvent (it landed as a global only in
// Node 24). The browser bundle references `new CloseEvent(...)` inside the vm
// sandbox, so provide a minimal Event-compatible stand-in on those versions.
const CloseEvent = globalThis.CloseEvent ?? class CloseEvent extends Event {
  constructor(type, init = {}) {
    super(type);
    this.code = init.code ?? 0;
    this.reason = init.reason ?? '';
    this.wasClean = init.wasClean ?? false;
  }
};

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
    __remoteMyDshWrapped: false,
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
async function makeResumeResponse(core, { tabNonce, sessionId }, ksB64, serverRandomB64) {
  const serverRandom = core.unb64(serverRandomB64);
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

/**
 * Two-phase /remote/resume mock fetch handler (REMOTE_PASSIVE_MITM_PLAN §6):
 * - a request WITHOUT `proof` is phase one → returns a fresh one-shot
 *   challenge + serverRandom, remembering the serverRandom per sessionId so
 *   the phase-two response echoes the SAME serverRandom (the client derives
 *   Ks_tab with it).
 * - a request WITH `proof`/`nonce`/`challenge` is phase two → returns the
 *   tabSessionId/serverRandom/frame like the real gateway.
 * `challenges` is a Map<sessionId, challenge> so tests can pre-seed or read
 * back the challenge the client received (useful to forge/verify proofs).
 */
function makeResumeMock(core, sessionId, ksB64, challenges = new Map()) {
  const serverRandoms = new Map();
  const calls = [];
  return {
    calls,
    async handler(input, init) {
      calls.push(String(input));
      const payload = JSON.parse(init.body);
      if (!payload.proof) {
        const challenge = globalThis.crypto.getRandomValues(new Uint8Array(32));
        const serverRandom = globalThis.crypto.getRandomValues(new Uint8Array(32));
        challenges.set(payload.sessionId, core.b64(challenge));
        serverRandoms.set(payload.sessionId, core.b64(serverRandom));
        return new Response(
          JSON.stringify({
            ok: true,
            challenge: core.b64(challenge),
            serverRandom: core.b64(serverRandom),
            challengeTtlMs: 60_000,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      const sr = serverRandoms.get(payload.sessionId);
      const resume = await makeResumeResponse(
        core,
        { tabNonce: payload.tabNonce, sessionId: core.unb64(payload.sessionId) },
        ksB64,
        sr,
      );
      return new Response(JSON.stringify(resume.body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  };
}

// --- hasGatewaySession -------------------------------------------------------
test('hasGatewaySession reflects the sessionStorage Ks record', async () => {
  const { transport, context } = await loadTransport();
  assert.equal(transport.hasGatewaySession(), false);
  context.sessionStorage.setItem('remote_my_dsh_ks', JSON.stringify({
    v: 2,
    sessionId: 'AAAA',
    ks: 'AAAA',
    seqC2s: 0,
    seqS2cNext: 0,
    remember: false,
  }));
  assert.equal(transport.hasGatewaySession(), true);
  // v1 records qualify too (b64-byte shape).
  context.sessionStorage.setItem('remote_my_dsh_ks', JSON.stringify({ v: 1, sessionId: 'AAAA', ks: 'AAAA' }));
  assert.equal(transport.hasGatewaySession(), true);
  // A record without a string ks (e.g. a crypto:off R-only record) is not a
  // gateway session.
  context.sessionStorage.setItem('remote_my_dsh_ks', JSON.stringify({ v: 2, r: 'AAAA', remember: true }));
  assert.equal(transport.hasGatewaySession(), false);
  context.sessionStorage.removeItem('remote_my_dsh_ks');
  assert.equal(transport.hasGatewaySession(), false);
});

// --- refreshHandshake fail-closed path ---------------------------------------
test('refreshHandshake rejects every naked-R caller before network I/O', async () => {
  const { transport } = await loadTransport();
  let calls = 0;
  const origFetch = async () => { calls++; return new Response(null, { status: 200 }); };
  await assert.rejects(transport.refreshHandshake(origFetch, 'opaque-r'), /device-proof-required/);
  assert.equal(calls, 0, 'legacy R must not reach HTTP');
});

// --- restoreSession three-tier chain ------------------------------------------
test('IDB record with only an R credential (no ks) fails closed without HTTP', async () => {
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const rBlob = makeRBlob(core, rid);
  const { context, transport, getStore } = await loadTransport({
    v: 2,
    sessionId: null,
    remember: true,
    r: rBlob,
  });
  const calls = [];
  context.fetch = async (input) => { calls.push(String(input)); return new Response(null, { status: 204 }); };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };
  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(calls, [], 'R-only records must not issue a legacy refresh request');
  assert.deepEqual(replaced, ['/login']);
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined');
  assert.equal(getStore(), null, 'deprecated R-only record is cleared');
});

test('C4: resume 401 on a crypto:on v2 record (ks + r, no device fields) refuses the bare R and routes to /login', async () => {
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const oldSessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const rBlob = makeRBlob(core, rid);
  const { body } = await makeRefreshResponse(core, rid, globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const { context, transport, getStore } = await loadTransport({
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
      // This handler must NEVER be reached — the bare R is not sent (C4).
      return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.ok(calls.some((u) => u.includes('/remote/resume')), 'resume must be attempted first');
  // C4 (REMOTE_PASSIVE_MITM_PLAN §2.2): a crypto:on record with no device
  // binding must NOT send the full R over HTTP once its Ks is dead — fail
  // closed to /login instead of minting from a bare R.
  assert.ok(!calls.some((u) => u.includes('/remote/refresh')), 'no legacy bare-R refresh for a no-device Ks record');
  assert.deepEqual(replaced, ['/login'], 'boot must route to /login (fail closed, no bare R)');
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined', 'no wrapped transport');
  // The Ks part is stripped (R removed) so the dead credential is not replayed.
  assert.equal(getStore(), null, 'the no-device Ks record is cleared');
});

test('corrupt sessionStorage record fails closed without installing wrappers', async () => {
  const { context, transport } = await loadTransport();
  const raw = '{not-json';
  context.sessionStorage.setItem('remote_my_dsh_ks', raw);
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
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined', 'no wrapped transport after corruption');
  assert.deepEqual(replaced, ['/login'], 'corrupt session must route to login');
  assert.equal(context.sessionStorage.getItem('remote_my_dsh_ks'), raw, 'corrupt record remains available for diagnosis');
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
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined');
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
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined');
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
  const challenges = new Map();
  const resume = makeResumeMock(core, sessionId, remembered.ks, challenges);
  const calls = [];
  context.fetch = async (input, init) => {
    calls.push(String(input));
    if (String(input).includes('/remote/resume')) {
      return resume.handler(input, init);
    }
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.ok(calls.some((u) => u.includes('/remote/resume')), 'resume must be attempted when storage is blocked');
  assert.equal(resume.calls.length, 2, 'two-phase resume: challenge request + proof submission');
  assert.ok(!calls.some((u) => u.includes('/remote/refresh')), 'no refresh on a successful resume');
  assert.deepEqual(replaced, [], 'a recovered session must not route to /login');
  // A recovered session installs the wrapped transport (finalize sets logout).
  assert.equal(typeof context.__remoteMyDshLogout, 'function', 'data plane must be wrapped after IDB resume');
  assert.ok(challenges.size >= 1, 'a resume challenge must have been issued');
});

test('resume-created tab session persists a complete sessionStorage record; same-tab refresh restores without /login', async () => {
  const core = await import('../src/protocol/core.js');
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const remembered = {
    v: 3,
    sessionId: core.b64(sessionId),
    ks: core.b64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    seqC2s: 1,
    seqS2cNext: 2,
    remember: true,
    ridHex: 'ab'.repeat(32),
    deviceId: 'dev-1',
    devicePriv: core.b64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
    devicePub: core.b64(globalThis.crypto.getRandomValues(new Uint8Array(33))),
  };
  const { context, transport, getSession } = await loadTransport(remembered);
  const challenges = new Map();
  const resume = makeResumeMock(core, sessionId, remembered.ks, challenges);
  const calls = [];
  context.fetch = async (input, init) => {
    calls.push(String(input));
    if (String(input).includes('/remote/resume')) return resume.handler(input, init);
    return new Response(null, { status: 204 }); // /api/rpc carrier: 204, no body
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  // Cycle 1 — fresh tab: IndexedDB resume mints a tab session, no sessionStorage yet.
  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.ok(calls.some((u) => u.includes('/remote/resume')), 'resume must run on a fresh tab');
  assert.equal(typeof context.__remoteMyDshLogout, 'function', 'data plane wrapped after resume');

  // The first business fetch calls commitC2s → persist(). The written record
  // MUST carry the tab session's Ks bytes (regression: it used to be written
  // without `ks`, and the same-tab refresh then judged it corrupt → /login).
  await context.fetch('http://gateway.test/api/workspace.list', { method: 'POST', body: '{}' });
  const persisted = JSON.parse(getSession('remote_my_dsh_ks'));
  assert.equal(persisted.v, 2, 'tab record is the documented v2 shape');
  assert.equal(typeof persisted.ks, 'string', 'persisted record must carry the tab Ks bytes');
  assert.equal(typeof persisted.sessionId, 'string', 'persisted record must carry the tab session id');
  assert.equal(typeof persisted.seqC2s, 'number', 'persisted record must carry the seq offset');

  // Cycle 2 — same-tab refresh: a fresh JS heap boots against that sessionStorage
  // record (no IndexedDB, no network). It must restore from the record alone and
  // NOT route to /login, exactly like a login-created record.
  const { context: ctx2, transport: t2 } = await loadTransport(null);
  ctx2.sessionStorage.setItem('remote_my_dsh_ks', getSession('remote_my_dsh_ks'));
  const calls2 = [];
  ctx2.fetch = async (input) => {
    calls2.push(String(input));
    return new Response(null, { status: 204 });
  };
  const replaced2 = [];
  ctx2.location.replace = (url) => { replaced2.push(url); };
  t2.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(calls2, [], 'refresh boot must restore from sessionStorage without any network');
  assert.deepEqual(replaced2, [], 'refresh must not route to /login');
  assert.equal(typeof ctx2.__remoteMyDshLogout, 'function', 'refresh boot must wrap the data plane');
});

test('crypto:off record (no ks): naked R is cleared and routes to /login without HTTP', async () => {
  const core = await import('../src/protocol/core.js');
  const rid = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const rBlob = makeRBlob(core, rid);
  const { context, transport, idbOps, getStore } = await loadTransport({
    v: 2,
    sessionId: null,
    remember: true,
    r: rBlob,
  });
  const calls = [];
  context.fetch = async (input) => { calls.push(String(input)); return new Response(null, { status: 204 }); };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };

  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));

  assert.equal(calls.length, 0, 'a crypto:off naked R record must not reach HTTP');
  assert.ok(replaced.includes('/login'), 'a rejected refresh must route to /login (fail closed)');
  assert.equal(getStore(), null, 'the record — R included — must be cleared after a rejected refresh');
  assert.ok(idbOps.delete >= 1, 'idbClear must run');
  // Fail-closed: a rejected refresh leaves the data plane gated, never wrapped
  // into a plaintext passthrough (finalize(state) is what installs the AEAD
  // wrappers + logout hook; it must not have run).
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined', 'no wrapped transport after a rejected refresh');
});

// --- two-phase resume error semantics (REMOTE_PASSIVE_MITM_PLAN §6.3) --------
// A 401 whose reason is `no-challenge` (one-shot challenge expired / consumed /
// binding mismatch) or `bad-proof` (the Ks-derived AEAD proof failed) is a
// transient one-shot failure, NOT evidence the session died. The restore chain
// must keep the remembered Ks and fail closed (no refresh fallback, no idb
// mutation) — only `no-session` may strip Ks and fall through to refresh.

async function loadResumeErrorScenario(errorBody) {
  const core = await import('../src/protocol/core.js');
  const sessionId = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const ks = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const remembered = {
    v: 2,
    sessionId: core.b64(sessionId),
    ks: core.b64(ks),
    seqC2s: 0,
    seqS2cNext: 0,
    remember: true,
    r: null,
  };
  const { context, transport, getStore } = await loadTransport(remembered);
  const calls = [];
  context.fetch = async (input) => {
    calls.push(String(input));
    if (String(input).includes('/remote/resume')) {
      return new Response(JSON.stringify(errorBody), { status: 401 });
    }
    return new Response(null, { status: 204 });
  };
  const replaced = [];
  context.location.replace = (url) => { replaced.push(url); };
  transport.installDataPlaneWrapper();
  await new Promise((resolve) => setTimeout(resolve, 50));
  return { core, context, getStore, calls, replaced };
}

test('resume no-challenge (401) fails closed: keeps Ks, no refresh fallback, no idb mutation', async () => {
  const { context, getStore, calls, replaced } = await loadResumeErrorScenario({ ok: false, error: 'no-challenge' });
  assert.equal(calls.length, 1, 'only the resume challenge request is attempted');
  assert.deepEqual(replaced, ['/login'], 'a rejected proof must route to /login (fail closed)');
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined', 'no wrapped transport after a rejected proof');
  const stored = getStore();
  assert.ok(stored && typeof stored.ks === 'string', 'remembered Ks must survive a no-challenge rejection');
});

test('resume bad-proof (401) fails closed: keeps Ks, no refresh fallback, no idb mutation', async () => {
  const { context, getStore, calls, replaced } = await loadResumeErrorScenario({ ok: false, error: 'bad-proof' });
  assert.equal(calls.length, 1, 'only the resume challenge request is attempted');
  assert.deepEqual(replaced, ['/login'], 'a bad proof must route to /login (fail closed)');
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined', 'no wrapped transport after a bad proof');
  const stored = getStore();
  assert.ok(stored && typeof stored.ks === 'string', 'remembered Ks must survive a bad-proof rejection');
});

test('resume 401 with no reason code fails closed: keeps Ks (never assumes the session died)', async () => {
  const { context, getStore, replaced } = await loadResumeErrorScenario({ ok: false });
  assert.deepEqual(replaced, ['/login'], 'an unclassified resume 401 must fail closed to /login');
  assert.equal(typeof context.__remoteMyDshLogout, 'undefined', 'no wrapped transport');
  const stored = getStore();
  assert.ok(stored && typeof stored.ks === 'string', 'remembered Ks must survive an unclassified 401');
});
