// Shared integration fixtures for tests/integration/*.test.js (extracted
// from tests/integration.test.js, A4).
//
// Runs against the BUILT plugin (../../lib/index.js) exactly as a DSH host
// would load it: a fake Cordis ctx supplies only the webServer service
// contract surface the seam probe requires (register/registerUpgrade/
// registerFallback/tapIndex/applyIndexTaps/port/host) plus effect()/
// logger(), and the inner "DSH webServer" is a real node:http server bound
// to 127.0.0.1 (registered /api/remote-my-dsh/* routes are served there,
// everything else answers as a tiny app). The profile lives in a temp
// `$DSH_HOME` so the first-run token + verifier bootstrap take real paths.
// All protocol crypto (login proof, AEAD frames, key confirmation) is
// driven through src/protocol/core.js — the same wire primitives the
// browser client uses.
//
// The suite asserts contract behaviour only (paths, status codes, frame
// shapes, Host rewriting, cookie semantics), never implementation details.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import yaml from 'js-yaml';
import * as core from '../../lib/protocol/core.js';

export const te = new TextEncoder();
export const td = new TextDecoder();
export const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
export const TEST_ITERATIONS = 300_000; // >= PBKDF2_ITERATIONS_MIN (v9 floor), fast enough for CI

// Test process hygiene: every socket this suite opens is tracked and force-
// destroyed once all tests ran, so `node --test` exits instead of hanging on
// keep-alive / half-open upgrade sockets. HTTP requests use a no-keep-alive
// agent for the same reason.
export const trackedSockets = new Set();
export const noKeepAgent = new http.Agent({ keepAlive: false });

export function trackSocket(socket) {
  trackedSockets.add(socket);
  const untrack = () => trackedSockets.delete(socket);
  socket.once('close', untrack);
  socket.once('error', () => {});
  return socket;
}

// ---------------------------------------------------------------------------
// small HTTP / port helpers
// ---------------------------------------------------------------------------

export function httpRequest(base, pathname, opts = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(pathname, base);
    const headers = { ...(opts.headers ?? {}) };
    let payload = null;
    if (opts.json !== undefined) {
      payload = Buffer.from(JSON.stringify(opts.json));
      headers['content-type'] = 'application/json';
    } else if (opts.body) {
      payload = Buffer.from(opts.body);
    }
    if (payload) headers['content-length'] = String(payload.length);
    const req = http.request(
      {
        host: u.hostname,
        port: Number(u.port),
        path: u.pathname + u.search,
        method: opts.method ?? 'GET',
        headers,
        agent: noKeepAgent,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }),
        );
      },
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

export async function httpJson(base, pathname, opts = {}) {
  const r = await httpRequest(base, pathname, opts);
  let json = null;
  try {
    json = JSON.parse(r.body.toString('utf8'));
  } catch {
    // non-JSON error body — keep null
  }
  return { ...r, json };
}

export function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
  });
}

export function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

export function raceTimeout(promise, ms) {
  return Promise.race([promise, sleep(ms).then(() => null)]);
}

export async function waitFor(fn, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch {
      // keep probing
    }
    if (Date.now() >= deadline) return null;
    await sleep(50);
  }
}

export function connectRejected(port) {
  return new Promise((resolve) => {
    const sock = trackSocket(net.connect(port, '127.0.0.1'));
    sock.once('connect', () => {
      sock.destroy();
      resolve(false);
    });
    sock.once('error', () => resolve(true));
  });
}

// ---------------------------------------------------------------------------
// test fixture: fake Cordis ctx + real inner DSH webServer
// ---------------------------------------------------------------------------

/** A real node:http server playing the role of the inner DSH webServer. */
export async function startInnerServer() {
  const routes = []; // filled by fakeCtx.webServer.register()
  const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-parity-fixture-'));
  const childRoot = path.join(fixtureRoot, 'workspace');
  fs.mkdirSync(childRoot, { recursive: true });
  fs.writeFileSync(path.join(fixtureRoot, 'root.txt'), 'fixture-root\n', 'utf8');
  fs.writeFileSync(path.join(childRoot, 'hello.txt'), 'hello from workspace\n', 'utf8');
  const apiState = {
    workspaces: [{ id: 'ws-seed', path: fixtureRoot, name: 'fixture-root' }],
    sessions: [],
  };
  const rec = {
    requests: [],
    wsPaths: [],
    wsHeaders: [],
    apiCalls: [],
    lastSessionCreate: null,
  };
  const json = (res, status, value) => {
    const body = Buffer.from(JSON.stringify(value), 'utf8');
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': String(body.length),
    });
    res.end(body);
  };
  const readJson = (req) => new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
  const listDirectory = (requestedPath) => {
    const resolved = path.resolve(String(requestedPath ?? ''));
    if (resolved !== fixtureRoot && !resolved.startsWith(`${fixtureRoot}${path.sep}`)) {
      return { status: 403, value: { ok: false, error: { code: 'workspace.forbidden', message: 'outside fixture root' } } };
    }
    const entries = fs.readdirSync(resolved, { withFileTypes: true })
      .map((entry) => ({ name: entry.name, kind: entry.isDirectory() ? 'directory' : 'file' }))
      .sort((a, b) => a.name.localeCompare(b.name));
    return { status: 200, value: { ok: true, data: { path: resolved, entries } } };
  };
  const handleDshApi = async (req, res, pathname) => {
    const body = await readJson(req);
    rec.apiCalls.push({ path: pathname, method: req.method, body });
    if (pathname === '/api/workspace.list') {
      json(res, 200, { ok: true, data: { workspaces: apiState.workspaces } });
      return true;
    }
    if (pathname === '/api/workspace.create') {
      const workspace = {
        id: `ws-${apiState.workspaces.length + 1}`,
        path: path.resolve(String(body.path ?? '')),
        name: String(body.name ?? path.basename(String(body.path ?? ''))),
      };
      apiState.workspaces.push(workspace);
      json(res, 200, { ok: true, data: { workspace } });
      return true;
    }
    if (pathname === '/api/host.listDirectory') {
      const result = listDirectory(body.path);
      json(res, result.status, result.value);
      return true;
    }
    if (pathname === '/api/settings.describe') {
      json(res, 200, {
        ok: true,
        data: { profile: 'web', version: 'rc.6', fields: ['theme', 'agentPreset'] },
      });
      return true;
    }
    if (pathname === '/api/settings.openDocument') {
      json(res, 200, {
        ok: true,
        data: { document: body.document, content: 'theme: system\nagentPreset: code\n' },
      });
      return true;
    }
    if (pathname === '/api/credentials.describe') {
      json(res, 200, {
        ok: true,
        data: { provider: body.provider ?? 'default', fields: ['apiKey'], secret: '[redacted]' },
      });
      return true;
    }
    if (pathname === '/api/session.create') {
      rec.lastSessionCreate = body;
      const session = { id: `session-${apiState.sessions.length + 1}`, cwd: body.cwd, workspaceId: body.workspaceId };
      apiState.sessions.push(session);
      json(res, 200, { ok: true, data: { session } });
      return true;
    }
    if (pathname === '/api/session.list') {
      json(res, 200, { ok: true, data: { sessions: apiState.sessions } });
      return true;
    }
    if (pathname === '/api/business-error') {
      json(res, 409, { ok: false, error: { code: 'workspace.conflict', message: 'already registered' } });
      return true;
    }
    return false;
  };
  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url ?? '/', 'http://x').pathname;
    rec.requests.push({
      path: req.url ?? '/',
      host: req.headers.host,
      origin: req.headers.origin,
      secFetchSite: req.headers['sec-fetch-site'],
      method: req.method,
    });
    if (pathname.startsWith('/api/remote-my-dsh/')) {
      for (const r of routes) {
        if (r.kind === 'prefix' && pathname.startsWith(r.path)) {
          try {
            r.handler(req, res);
          } catch (err) {
            if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain' });
            res.end(String((err && err.message) || err));
          }
          return;
        }
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'no-route' }));
      return;
    }
    if ([
      '/api/workspace.list',
      '/api/workspace.create',
      '/api/host.listDirectory',
      '/api/settings.describe',
      '/api/settings.openDocument',
      '/api/credentials.describe',
      '/api/session.create',
      '/api/session.list',
      '/api/business-error',
    ].includes(pathname)) {
      void handleDshApi(req, res, pathname).then((handled) => {
        if (!handled && !res.headersSent) json(res, 404, { ok: false, error: { code: 'not-found' } });
      }).catch((err) => {
        if (!res.headersSent) json(res, 400, { ok: false, error: { code: 'bad-json', message: String(err.message) } });
      });
      return;
    }
    if (pathname === '/') {
      const body = Buffer.from('<html><body>inner dsh</body></html>', 'utf8');
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-length': String(body.length) });
      res.end(body);
      return;
    }
    if (pathname === '/api/ping' || pathname.startsWith('/api/ping')) {
      const body = Buffer.from(
        JSON.stringify({
          ok: true,
          path: req.url ?? '/api/ping',
          host: req.headers.host ?? null,
          method: req.method ?? 'GET',
        }),
        'utf8',
      );
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'content-length': String(body.length) });
      res.end(body);
      return;
    }
    if (pathname === '/api/events.mux') {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.end('data: hello from inner\n\n');
      return;
    }
    if (pathname === '/api/proxy-abort') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write('partial');
      res.socket?.destroy();
      return;
    }
    if (pathname === '/api/proxy-error') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.destroy(new Error('inner secret failure detail'));
      return;
    }
    if (pathname === '/api/proxy-request-error') {
      // Destroy before sending headers so the gateway's ClientRequest emits an
      // error and exercises the framed 502 path.
      res.socket?.destroy(new Error('inner secret request detail'));
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('inner 404');
  });
  // Inner WS endpoint for /api/events.mux: answer the handshake, emit one
  // event in the same packet as the 101 response, and leave the socket open.
  // Real DSH can do this when its first event is ready immediately; the
  // gateway must drain the HTTP upgrade `head` instead of losing the event.
  server.on('upgrade', (req, socket) => {
    rec.wsPaths.push(new URL(req.url ?? '/', 'http://x').pathname);
    rec.wsHeaders.push({
      host: req.headers.host,
      origin: req.headers.origin,
      secFetchSite: req.headers['sec-fetch-site'],
    });
    const key = String(req.headers['sec-websocket-key'] ?? '');
    const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n` +
        '\r\n',
    );
    trackSocket(socket);
    const eventText = new URL(req.url ?? '/', 'http://x').pathname === '/api/events.host'
      ? 'host: workspace changed\n\n'
      : 'data: hello from inner\n\n';
    socket.write(encodeWsFrame(0x1, Buffer.from(eventText, 'utf8'), false));
    socket.write(encodeWsFrame(0x1, Buffer.from('data: incremental change\n\n', 'utf8'), false));
    socket.on('error', () => {});
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    server,
    port: server.address().port,
    fixtureRoot,
    childRoot,
    routes,
    rec,
    close: () =>
      new Promise((resolve) => {
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        server.close(() => {
          fs.rmSync(fixtureRoot, { recursive: true, force: true });
          resolve();
        });
      }),
  };
}

/** Fake Cordis ctx exposing only the webServer contract apply relies on. */
export function makeFakeCtx(inner) {
  const disposes = [];
  const ws = {
    host: '127.0.0.1',
    port: inner.port,
    register(route) {
      inner.routes.push(route);
      return () => {
        const i = inner.routes.indexOf(route);
        if (i >= 0) inner.routes.splice(i, 1);
      };
    },
    registerUpgrade() {
      return () => {};
    },
    registerFallback() {
      return () => {};
    },
    tapIndex() {
      return () => {};
    },
    applyIndexTaps() {
      return () => {};
    },
  };
  const ctx = {
    webServer: ws,
    logger: () => ({ info() {}, warn() {}, error() {}, debug() {}, trace() {} }),
    effect(fn) {
      const cleanup = fn();
      if (typeof cleanup === 'function') disposes.push(cleanup);
    },
  };
  ctx.dispose = async () => {
    for (const d of disposes.splice(0)) {
      try {
        await d();
      } catch {
        // best effort teardown
      }
    }
  };
  return ctx;
}

/**
 * Boot the built plugin against a fresh temp profile.
 * Pre-writes gateway.yml (so the token/verifier first-run bootstrap still runs
 * against real files but on a chosen random port and low-ish iterations),
 * starts the inner server, applies the plugin, and reads back the bound
 * gateway address + auto-generated token from /api/remote-my-dsh/state.
 */
export async function bootEnv({ crypto: cryptoMode = 'on', extra = {} } = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-gateway-'));
  const prevHome = process.env.DSH_HOME;
  process.env.DSH_HOME = home;

  const port = await freePort();
  const inner = await startInnerServer();
  const ctx = makeFakeCtx(inner);

  const cfg = {
    enabled: true,
    host: '127.0.0.1',
    port,
    tls: 'off',
    crypto: cryptoMode,
    token: 'auto',
    iterations: TEST_ITERATIONS,
    ...extra,
  };
  fs.mkdirSync(path.join(home, 'profiles', 'web'), { recursive: true });
  fs.writeFileSync(path.join(home, 'profiles', 'web', 'gateway.yml'), yaml.dump({ gateway: cfg }), 'utf8');

  const plugin = (await import('../../lib/index.js')).default;
  await plugin.apply(ctx);

  const state = await httpJson(`http://127.0.0.1:${inner.port}`, '/api/remote-my-dsh/state');
  assert.equal(state.status, 200, 'gateway state reachable on loopback right after apply');
  const gwPort = Number(String(state.json.listeningAddress ?? '').split(':').pop());
  assert.ok(Number.isFinite(gwPort) && gwPort > 0, `gateway listening (${state.json.listeningAddress})`);
  const token = String(state.json.token ?? '');
  assert.ok(token.length > 0, 'bootstrap token generated');

  return {
    home,
    prevHome,
    inner,
    ctx,
    gwPort,
    token,
    stateJson: state.json,
    close: async () => {
      // Bounded teardown: never let a stuck close callback hang the runner.
      try {
        await raceTimeout(ctx.dispose(), 3000);
      } catch {
        // best effort
      }
      await sleep(80);
      try {
        await raceTimeout(inner.close(), 3000);
      } catch {
        // best effort
      }
      for (const s of trackedSockets) {
        try {
          s.destroy();
        } catch {
          // already gone
        }
      }
      trackedSockets.clear();
      if (prevHome === undefined) delete process.env.DSH_HOME;
      else process.env.DSH_HOME = prevHome;
      fs.rmSync(home, { recursive: true, force: true });
    },
  };
}

// ---------------------------------------------------------------------------
// browser-side login + data-plane protocol (mirror of transport.ts login.js)
// ---------------------------------------------------------------------------

/** Full challenge-response login against the gateway. Pass `remember` to ask
 * for a refresh credential R (mirrors the client "记住我" flow). */
export async function login(gwBase, token, remember = false) {
  const paramsRes = await httpJson(gwBase, '/remote/login-params');
  assert.equal(paramsRes.status, 200, 'login-params reachable');
  const params = paramsRes.json;
  const k = await core.pbkdf2(te.encode(token), core.unb64(params.salt), params.iterations);
  const kp = await core.aeadKeyFromBytes(await core.deriveProofKey(k));
  const { publicKey: clientPub, privateKey: clientPriv } = await core.generateEcdhKeyPair();
  const challenge = core.unb64(params.challenge);
  const plain = new Uint8Array(challenge.length + clientPub.length);
  plain.set(challenge, 0);
  plain.set(clientPub, challenge.length);
  const nonce = core.randomBytes(core.NONCE_LEN);
  const proof = await core.aeadEncrypt(kp, nonce, plain);
  const res = await httpJson(gwBase, '/login', {
    method: 'POST',
    headers: { 'x-forwarded-for': '1.2.3.4' },
    json: { preSessionId: params.preSessionId, nonce: core.b64(nonce), proof: core.b64(proof), ...(remember ? { remember: true } : {}) },
  });
  return { params, res, clientPriv, k, nonce, proof };
}

export function setCookieValue(headers) {
  const raw = Array.isArray(headers['set-cookie']) ? headers['set-cookie'][0] : headers['set-cookie'];
  assert.ok(typeof raw === 'string', 'set-cookie present');
  return raw;
}

/** Derive the data-plane keys and verify the server conf/key-confirmation frame. */
export async function sessionFromLogin(lg) {
  const res = lg.res;
  const cookie = setCookieValue(res.headers);
  if (res.json.cryptoOff === true) {
    return {
      cryptoOff: true,
      cookieValue: cookie.split(';')[0].trim(),
      cookie,
      seq: { next: 0, take() { return this.next++; } },
    };
  }
  const derived = await deriveLoginSession(lg);
  return { ...derived, cookie, cookieValue: cookie.split(';')[0].trim() };
}

/** Derive a crypto:on login session and verify its s2c conf frame. */
export async function deriveLoginSession(lg) {
  const res = lg.res;
  assert.equal(res.status, 200, 'crypto:on login accepted');
  assert.equal(res.json.cryptoOff, false, 'login selected the encrypted data plane');
  const ss = await core.ecdhSecret(lg.clientPriv, core.unb64(lg.params.serverPub));
  const ks = await core.deriveSessionKey(lg.k, ss, core.unb64(res.json.salt));
  const dirs = await core.deriveDirectionKeys(ks);
  const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
  const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
  const conf = await core.decodeFrame(s2cKey, core.unb64(res.json.frame));
  assert.equal(conf.dir, core.DIR_S2C, 'conf frame is s2c');
  const p = core.parsePayload(conf.payload);
  assert.equal(p.t, 'conf');
  assert.equal(p.v, 1);
  assert.equal(p.sessionId, res.json.sessionId, 'conf frame carries the sessionId');
  return {
    cryptoOff: false,
    ks,
    sessionId: core.unb64(res.json.sessionId),
    sessionIdB64: res.json.sessionId,
    c2sKey,
    s2cKey,
    conf,
    seq: { next: 0, take() { return this.next++; } },
  };
}

/** Open the R-bearing login envelope. The HTTP JSON carries only ciphertext. */
export async function decryptLoginRefreshEnvelope(lg, sess = null) {
  const session = sess ?? await deriveLoginSession(lg);
  const encoded = lg.res.json.refreshEnvelope;
  assert.equal(typeof encoded, 'string', 'remember login returns refreshEnvelope ciphertext');
  const envelope = core.unb64(encoded);
  assert.ok(envelope.length > core.NONCE_LEN + 16, 'refreshEnvelope is nonce plus AEAD ciphertext');
  const key = await core.aeadKeyFromBytes(
    await core.deriveRefreshEnvelopeKey(session.ks, core.unb64(lg.res.json.salt)),
  );
  const plain = await core.aeadDecrypt(key, envelope.subarray(0, core.NONCE_LEN), envelope.subarray(core.NONCE_LEN));
  const decoded = core.decodeRefreshEnvelopePlain(plain);
  assert.equal(decoded.op, 'refresh-envelope');
  assert.equal(decoded.version, core.PROTOCOL_VERSION);
  assert.equal(decoded.deviceId, lg.res.json.deviceId);
  assert.equal(decoded.sessionId, lg.res.json.sessionId);
  assert.equal(decoded.challenge, lg.params.challenge);
  assert.equal(core.unb64(decoded.refresh).length, 88, 'decrypted R has the protocol length');
  return { ...decoded, encoded, session };
}

function ridBytes(ridHex) {
  assert.match(ridHex, /^[0-9a-f]{64}$/, 'ridHex is a 32-byte lowercase hex key');
  return new Uint8Array(ridHex.match(/../g).map((part) => Number.parseInt(part, 16)));
}

/** Build the rid-possession proof used by the register-device control frame. */
export async function buildRidProof(ridHex, deviceId) {
  const key = await core.aeadKeyFromBytes(await core.deriveRidProofKey(ridBytes(ridHex)));
  const nonce = core.randomBytes(core.NONCE_LEN);
  const ciphertext = await core.aeadEncrypt(
    key,
    nonce,
    core.encodeRidProofPlain({ op: 'rid-proof', version: core.PROTOCOL_VERSION, deviceId }),
  );
  const out = new Uint8Array(nonce.length + ciphertext.length);
  out.set(nonce, 0);
  out.set(ciphertext, nonce.length);
  return out;
}

/** Send the authenticated register-device control frame (c2s seq 0). */
export async function registerDevice(gwBase, lg, sess, envelope, devicePair = null) {
  const pair = devicePair ?? await core.generateEcdhKeyPair();
  const devicePub = core.b64(pair.publicKey);
  const ridProof = await buildRidProof(envelope.ridHex, envelope.deviceId);
  const body = {
    deviceId: envelope.deviceId,
    devicePub,
    ridProof: core.b64(ridProof),
  };
  const frame = await core.encodeFrame(
    sess.c2sKey,
    sess.sessionId,
    core.DIR_C2S,
    0,
    core.jsonPayload({
      t: 'req',
      v: 1,
      rpcId: 'reg-device',
      method: 'POST',
      path: core.CONTROL_PATH_REGISTER_DEVICE,
      headers: { 'content-type': 'application/json' },
      body: core.b64(te.encode(JSON.stringify(body))),
    }),
    0,
  );
  const response = await httpRequest(gwBase, '/api/rpc', {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: frame,
  });
  return { pair, body, frame, response };
}

/** Execute one real device-proof refresh, including phase one and proof phase. */
export async function deviceProofRefresh(gwBase, { deviceId, devicePriv, devicePubB64 }, ridHex) {
  const phaseOne = await httpJson(gwBase, '/remote/refresh', {
    method: 'POST',
    json: { deviceId },
  });
  if (phaseOne.status !== 200) return { phaseOne, response: phaseOne, envelope: null };
  assert.equal(phaseOne.json.deviceId, deviceId);
  const challenge = phaseOne.json.challenge;
  const serverEphemeralPublicKey = phaseOne.json.serverEphemeralPublicKey;
  const ss = await core.ecdhSecret(devicePriv, core.unb64(serverEphemeralPublicKey));
  const proofKey = await core.aeadKeyFromBytes(await core.deriveDeviceProofKey(ss));
  const nonce = core.randomBytes(core.NONCE_LEN);
  const proof = await core.aeadEncrypt(
    proofKey,
    nonce,
    core.encodeDeviceProofPlain({
      op: 'refresh',
      version: core.PROTOCOL_VERSION,
      deviceId,
      ridHex,
      challenge,
      serverEphemeralPublicKey,
      devicePublicKey: devicePubB64,
    }),
  );
  const response = await httpJson(gwBase, '/remote/refresh', {
    method: 'POST',
    json: { deviceId, challenge, nonce: core.b64(nonce), proof: core.b64(proof) },
  });
  if (response.status !== 200) return { phaseOne, response, envelope: null };

  const envelopeBytes = core.unb64(response.json.refreshEnvelope);
  const responseKey = await core.aeadKeyFromBytes(await core.deriveDeviceProofResponseKey(ss));
  const plain = await core.aeadDecrypt(
    responseKey,
    envelopeBytes.subarray(0, core.NONCE_LEN),
    envelopeBytes.subarray(core.NONCE_LEN),
  );
  const envelope = core.decodeRefreshEnvelopePlain(plain);
  assert.equal(envelope.op, 'device-proof-response');
  assert.equal(envelope.version, core.PROTOCOL_VERSION);
  assert.equal(envelope.deviceId, deviceId);
  assert.equal(envelope.challenge, challenge);
  assert.equal(envelope.sessionId, response.json.sessionId);
  assert.notEqual(envelope.ridHex, ridHex, 'successful refresh rotates rid');
  assert.equal(core.unb64(envelope.refresh).length, 88);
  return { phaseOne, response, envelope, ss, nonce, proof, serverEphemeralPublicKey };
}

/** Derive the newly minted refresh session and verify its conf frame. */
export async function sessionFromDeviceRefresh(result, oldRidHex) {
  const res = result.response;
  assert.equal(res.status, 200);
  const ks = await core.deriveRefreshKey(ridBytes(oldRidHex), core.unb64(res.json.salt));
  const dirs = await core.deriveDirectionKeys(ks);
  const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
  const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
  const conf = await core.decodeFrame(s2cKey, core.unb64(res.json.frame));
  const payload = core.parsePayload(conf.payload);
  assert.equal(conf.dir, core.DIR_S2C);
  assert.equal(conf.seq, 0);
  assert.equal(payload.t, 'conf');
  assert.equal(payload.sessionId, res.json.sessionId);
  return {
    cryptoOff: false,
    ks,
    sessionId: core.unb64(res.json.sessionId),
    sessionIdB64: res.json.sessionId,
    c2sKey,
    s2cKey,
    seq: { next: 0, take() { return this.next++; } },
  };
}

/** Perform the two-phase resume proof for one independent tabNonce. */
export async function resumeHandshake(gwBase, mainSession, tabNonce = core.randomBytes(32)) {
  const sessionId = mainSession.sessionIdB64;
  const tabNonceB64 = core.b64(tabNonce);
  const phaseOne = await httpJson(gwBase, '/remote/resume', {
    method: 'POST',
    json: { sessionId, tabNonce: tabNonceB64 },
  });
  assert.equal(phaseOne.status, 200, 'resume phase one accepted');
  const proofKey = await core.aeadKeyFromBytes(await core.deriveResumeProofKey(mainSession.ks));
  const nonce = core.randomBytes(core.NONCE_LEN);
  const proof = await core.aeadEncrypt(
    proofKey,
    nonce,
    core.encodeResumeProofPlain({
      op: 'resume',
      version: core.PROTOCOL_VERSION,
      sessionId,
      tabNonce: tabNonceB64,
      challenge: phaseOne.json.challenge,
      serverRandom: phaseOne.json.serverRandom,
    }),
  );
  const phaseTwo = await httpJson(gwBase, '/remote/resume', {
    method: 'POST',
    json: {
      sessionId,
      tabNonce: tabNonceB64,
      challenge: phaseOne.json.challenge,
      serverRandom: phaseOne.json.serverRandom,
      nonce: core.b64(nonce),
      proof: core.b64(proof),
    },
  });
  assert.equal(phaseTwo.status, 200, 'resume phase two accepted');
  assert.equal(phaseTwo.json.serverRandom, phaseOne.json.serverRandom);
  const ksTab = await core.deriveTabKey(mainSession.ks, tabNonce, core.unb64(phaseTwo.json.serverRandom));
  const dirs = await core.deriveDirectionKeys(ksTab);
  const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
  const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
  const conf = await core.decodeFrame(s2cKey, core.unb64(phaseTwo.json.frame));
  const payload = core.parsePayload(conf.payload);
  assert.equal(conf.dir, core.DIR_S2C);
  assert.equal(payload.t, 'conf');
  assert.equal(payload.sessionId, phaseTwo.json.tabSessionId);
  return {
    phaseOne,
    phaseTwo,
    tabNonce,
    ks: ksTab,
    sessionId: core.unb64(phaseTwo.json.tabSessionId),
    sessionIdB64: phaseTwo.json.tabSessionId,
    c2sKey,
    s2cKey,
    seq: { next: 0, take() { return this.next++; } },
  };
}

/** Encode + POST one c2s request frame to /api/rpc; returns the raw HTTP result. */
export async function rpcFrame(gwBase, sess, payload) {
  const seq = sess.seq.take();
  const frame = await core.encodeFrame(
    sess.c2sKey,
    sess.sessionId,
    core.DIR_C2S,
    seq,
    core.jsonPayload(payload),
    0,
  );
  return httpRequest(gwBase, '/api/rpc', {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: frame,
  });
}

/** Parse a u32 BE len ‖ frame stream into raw AEAD frames. */
export function parseStream(buf) {
  const out = [];
  let off = 0;
  while (off + 4 <= buf.length) {
    const len = buf.readUInt32BE(off);
    out.push(buf.subarray(off + 4, off + 4 + len));
    off += 4 + len;
  }
  return out;
}

/** Decode all s2c frames from a raw stream into parsed payloads. */
export async function decodeStream(sess, buf) {
  const out = [];
  for (const raw of parseStream(buf)) {
    const d = await core.decodeFrame(sess.s2cKey, raw);
    if (d.dir !== core.DIR_S2C) continue;
    out.push({ seq: d.seq, payload: core.parsePayload(d.payload) });
  }
  return out;
}

export async function rpcStatus(gwBase, sess, payload) {
  const res = await rpcFrame(gwBase, sess, payload);
  if (res.status !== 200) return { httpStatus: res.status, payloads: [] };
  const decoded = await decodeStream(sess, res.body);
  const first = decoded.find((x) => x.payload.t === 'res');
  return { httpStatus: 200, payloads: decoded, status: first ? first.payload.status : null };
}

export function pingReq(rpcId, path = '/api/ping') {
  return { t: 'req', v: 1, rpcId, method: 'GET', path, headers: {} };
}

export function apiReq(rpcId, path, body, headers = {}) {
  return {
    t: 'req',
    v: 1,
    rpcId,
    method: 'POST',
    path,
    headers: { 'content-type': 'application/json', ...headers },
    body: core.b64(Buffer.from(JSON.stringify(body), 'utf8')),
  };
}

export async function rpcJson(gwBase, sess, payload) {
  const res = await rpcFrame(gwBase, sess, payload);
  assert.equal(res.status, 200, 'AEAD carrier response is HTTP 200');
  const frames = await decodeStream(sess, res.body);
  const first = frames.find((frame) => frame.payload.t === 'res');
  assert.ok(first, 'AEAD response contains a res envelope');
  const body = first.payload.body ? JSON.parse(td.decode(core.unb64(first.payload.body))) : null;
  return { outerStatus: res.status, status: first.payload.status, headers: first.payload.headers, body, frames };
}

// ---------------------------------------------------------------------------
// WS framing helpers (test-side raw TCP client + inner-server encoder)
// ---------------------------------------------------------------------------

export function encodeWsFrame(opcode, payload, mask) {
  const len = payload.length;
  let header;
  if (len < 126) header = Buffer.alloc(2);
  else if (len < 65536) header = Buffer.alloc(4);
  else header = Buffer.alloc(10);
  header[0] = 0x80 | opcode;
  if (len < 126) header[1] = len;
  else if (len < 65536) {
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  let payloadOut = payload;
  if (mask) {
    header[1] |= 0x80;
    const key = crypto.randomBytes(4);
    payloadOut = Buffer.alloc(len);
    for (let i = 0; i < len; i++) payloadOut[i] = payload[i] ^ key[i & 3];
    return Buffer.concat([header, key, payloadOut]);
  }
  return Buffer.concat([header, payloadOut]);
}

export function tryParseWsFrame(buf) {
  if (buf.length < 2) return null;
  const fin = (buf[0] & 0x80) !== 0;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (buf.length < 4) return null;
    len = buf.readUInt16BE(2);
    offset = 4;
  } else if (len === 127) {
    if (buf.length < 10) return null;
    len = Number(buf.readBigUInt64BE(2));
    offset = 10;
  }
  let maskKey = null;
  if (masked) {
    if (buf.length < offset + 4) return null;
    maskKey = buf.subarray(offset, offset + 4);
    offset += 4;
  }
  if (buf.length < offset + len) return null;
  const payload = Buffer.from(buf.subarray(offset, offset + len));
  if (masked && maskKey) {
    for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
  }
  return { fin, opcode, payload, consumed: offset + len };
}

/** Raw TCP WebSocket client against the gateway's upgrade listener. */
export function connectWs(port, pathname, extraHeaders = {}) {
  let handshakeResolve;
  let handshakeReject;
  const handshake = new Promise((res, rej) => {
    handshakeResolve = res;
    handshakeReject = rej;
  });
  const socket = trackSocket(net.connect(port, '127.0.0.1'));
  const key = crypto.randomBytes(16).toString('base64');
  let buf = Buffer.alloc(0);
  let state = 'request';
  const queue = [];
  const waiters = [];
  const fill = () => {
    while (waiters.length && queue.length) waiters.shift()(queue.shift());
  };
  const messages = () => new Promise((resolve) => {
    waiters.push(resolve);
    fill();
  });
  socket.on('connect', () => {
    socket.write(
      `GET ${pathname} HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${port}\r\n` +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${key}\r\n` +
        'Sec-WebSocket-Version: 13\r\n' +
        Object.entries(extraHeaders).map(([name, value]) => `${name}: ${value}\r\n`).join('') +
        '\r\n',
    );
  });
  socket.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    if (state === 'request') {
      const idx = buf.indexOf('\r\n\r\n');
      if (idx === -1) return;
      const head = buf.slice(0, idx).toString('latin1');
      const status = head.split('\r\n')[0];
      buf = buf.slice(idx + 4);
      state = 'frames';
      handshakeResolve({ status, head });
    }
    for (;;) {
      const f = tryParseWsFrame(buf);
      if (!f) break;
      buf = buf.slice(f.consumed);
      if (f.opcode === 0x8) queue.push({ type: 'close', payload: f.payload });
      else if (f.opcode === 0x0) queue.push({ type: 'continuation', payload: f.payload });
      else if (f.opcode === 0x1 || f.opcode === 0x2) queue.push({ type: 'message', opcode: f.opcode, payload: f.payload });
      // ping/pong ignored
      fill();
    }
  });
  socket.on('error', (e) => {
    if (state === 'request') handshakeReject(e);
  });
  socket.on('close', () => {
    if (state === 'request') handshakeReject(new Error('socket closed during upgrade'));
    queue.push({ type: 'closed' });
    fill();
  });
  return {
    handshake,
    sendBinary(payload) {
      socket.write(encodeWsFrame(0x2, payload, true));
    },
    sendClose(code = 1000) {
      const p = Buffer.alloc(2);
      p.writeUInt16BE(code, 0);
      socket.write(encodeWsFrame(0x8, p, true));
    },
    messages,
    destroy() {
      socket.destroy();
    },
  };
}

/** Await the next s2c payload of type evt/close on the ws (rot skipped). */
export async function nextWsPayload(ws, sess, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return null;
    const m = await raceTimeout(ws.messages(), remaining);
    if (!m) return null;
    if (m.type !== 'message') continue;
    for (const raw of parseStream(m.payload)) {
      let d;
      try {
        d = await core.decodeFrame(sess.s2cKey, raw);
      } catch {
        continue;
      }
      if (d.dir !== core.DIR_S2C) continue;
      const p = core.parsePayload(d.payload);
      if (p.t === 'rot') continue;
      if (p.t === 'evt' || p.t === 'close') return p;
    }
  }
}
