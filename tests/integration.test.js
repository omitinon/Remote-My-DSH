// DSH remote gateway — end-to-end integration tests (PLAN.md §9 组2 登录 /
// 组4 会话与数据面 / 组5 crypto:off / 组6 设置面板 API / D23 热重载).
//
// Runs against the BUILT plugin (../lib/index.js) exactly as a DSH host would
// load it: a fake Cordis ctx supplies only the webServer service contract
// surface the seam probe requires (register/registerUpgrade/registerFallback/
// tapIndex/applyIndexTaps/port/host) plus effect()/logger(), and the inner
// "DSH webServer" is a real node:http server bound to 127.0.0.1 (registered
// /api/remote-gateway/* routes are served there, everything else answers as a
// tiny app). The profile lives in a temp `$DSH_HOME` so the first-run token +
// verifier bootstrap take real paths. All protocol crypto (login proof, AEAD
// frames, key confirmation) is driven through src/protocol/core.js — the same
// wire primitives the browser client uses.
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
import * as core from '../lib/protocol/core.js';

const te = new TextEncoder();
const td = new TextDecoder();
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const TEST_ITERATIONS = 300_000; // >= PBKDF2_ITERATIONS_MIN (v9 floor), fast enough for CI

// Test process hygiene: every socket this suite opens is tracked and force-
// destroyed once all tests ran, so `node --test` exits instead of hanging on
// keep-alive / half-open upgrade sockets. HTTP requests use a no-keep-alive
// agent for the same reason.
const trackedSockets = new Set();
const noKeepAgent = new http.Agent({ keepAlive: false });

function trackSocket(socket) {
  trackedSockets.add(socket);
  const untrack = () => trackedSockets.delete(socket);
  socket.once('close', untrack);
  socket.once('error', () => {});
  return socket;
}

// ---------------------------------------------------------------------------
// small HTTP / port helpers
// ---------------------------------------------------------------------------

function httpRequest(base, pathname, opts = {}) {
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

async function httpJson(base, pathname, opts = {}) {
  const r = await httpRequest(base, pathname, opts);
  let json = null;
  try {
    json = JSON.parse(r.body.toString('utf8'));
  } catch {
    // non-JSON error body — keep null
  }
  return { ...r, json };
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function raceTimeout(promise, ms) {
  return Promise.race([promise, sleep(ms).then(() => null)]);
}

async function waitFor(fn, timeoutMs = 4000) {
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

function connectRejected(port) {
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
async function startInnerServer() {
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
    if (pathname.startsWith('/api/remote-gateway/')) {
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
function makeFakeCtx(inner) {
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
 * gateway address + auto-generated token from /api/remote-gateway/state.
 */
async function bootEnv({ crypto: cryptoMode = 'on', extra = {} } = {}) {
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

  const plugin = (await import('../lib/index.js')).default;
  await plugin.apply(ctx);

  const state = await httpJson(`http://127.0.0.1:${inner.port}`, '/api/remote-gateway/state');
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
async function login(gwBase, token, remember = false) {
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

function setCookieValue(headers) {
  const raw = Array.isArray(headers['set-cookie']) ? headers['set-cookie'][0] : headers['set-cookie'];
  assert.ok(typeof raw === 'string', 'set-cookie present');
  return raw;
}

/** Derive the data-plane keys and verify the server conf/key-confirmation frame. */
async function sessionFromLogin(lg) {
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
  assert.equal(res.status, 200, 'crypto:on login accepted');
  const ss = await core.ecdhSecret(lg.clientPriv, core.unb64(lg.params.serverPub));
  const ks = await core.deriveSessionKey(lg.k, ss, core.unb64(res.json.salt));
  const dirs = await core.deriveDirectionKeys(ks);
  const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
  const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
  // The first s2c frame is encrypted under the fresh Ks — verify it.
  const conf = await core.decodeFrame(s2cKey, core.unb64(res.json.frame));
  assert.equal(conf.dir, core.DIR_S2C, 'conf frame is s2c');
  const p = core.parsePayload(conf.payload);
  assert.equal(p.t, 'conf');
  assert.equal(p.v, 1);
  assert.equal(p.sessionId, res.json.sessionId, 'conf frame carries the sessionId');
  return {
    cryptoOff: false,
    sessionId: core.unb64(res.json.sessionId),
    sessionIdB64: res.json.sessionId,
    c2sKey,
    s2cKey,
    seq: { next: 0, take() { return this.next++; } },
    cookie,
    cookieValue: cookie.split(';')[0].trim(),
  };
}

/** Encode + POST one c2s request frame to /api/rpc; returns the raw HTTP result. */
async function rpcFrame(gwBase, sess, payload) {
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
function parseStream(buf) {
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
async function decodeStream(sess, buf) {
  const out = [];
  for (const raw of parseStream(buf)) {
    const d = await core.decodeFrame(sess.s2cKey, raw);
    if (d.dir !== core.DIR_S2C) continue;
    out.push({ seq: d.seq, payload: core.parsePayload(d.payload) });
  }
  return out;
}

async function rpcStatus(gwBase, sess, payload) {
  const res = await rpcFrame(gwBase, sess, payload);
  if (res.status !== 200) return { httpStatus: res.status, payloads: [] };
  const decoded = await decodeStream(sess, res.body);
  const first = decoded.find((x) => x.payload.t === 'res');
  return { httpStatus: 200, payloads: decoded, status: first ? first.payload.status : null };
}

function pingReq(rpcId, path = '/api/ping') {
  return { t: 'req', v: 1, rpcId, method: 'GET', path, headers: {} };
}

function apiReq(rpcId, path, body, headers = {}) {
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

async function rpcJson(gwBase, sess, payload) {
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

function encodeWsFrame(opcode, payload, mask) {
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

function tryParseWsFrame(buf) {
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
function connectWs(port, pathname, extraHeaders = {}) {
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
async function nextWsPayload(ws, sess, timeoutMs = 6000) {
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

// ===========================================================================
// §9 组2/组4: crypto:on 登录闭环 + 数据面帧代理
// ===========================================================================

describe('crypto:on 登录闭环与数据面 (PLAN §9 组2/组4)', () => {
  let env;
  let gw; // http://127.0.0.1:<gatewayPort>
  let session;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('GET /login serves the page with a strict gateway-owned CSP', async () => {
    const r = await httpRequest(gw, '/login');
    assert.equal(r.status, 200);
    const csp = r.headers['content-security-policy'] ?? '';
    assert.ok(csp.includes("frame-ancestors 'none'"), `CSP frame-ancestors (${csp})`);
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.match(r.body.toString('utf8'), /访问令牌/);
  });

  test('GET /remote/login-params returns salt/challenge/ECDH/iterations', async () => {
    const r = await httpJson(gw, '/remote/login-params');
    assert.equal(r.status, 200);
    assert.ok(r.json.salt && r.json.challenge && r.json.preSessionId && r.json.serverPub);
    assert.equal(r.json.cryptoOff, false);
    // bootEnv boots token:'auto' -> the gateway bootstraps a random 32B token,
    // so the verifier is stretched at the TOKEN tier (v9 D25), not cfg.iterations.
    assert.equal(r.json.iterations, core.PBKDF2_ITERATIONS_TOKEN);
    assert.equal(core.unb64(r.json.challenge).length, 32);
    assert.equal(core.unb64(r.json.serverPub).length, 65);
  });

  test('custom-passphrase mode: params.iterations = cfg.iterations; login round-trip', async () => {
    const passphrase = 'a-strong-test-passphrase';
    const passEnv = await bootEnv({
      crypto: 'on',
      extra: { token: passphrase, iterations: 300_000 },
    });
    try {
      const passGw = `http://127.0.0.1:${passEnv.gwPort}`;
      const r = await httpJson(passGw, '/remote/login-params');
      assert.equal(r.status, 200);
      assert.equal(r.json.iterations, 300_000, 'passphrase mode advertises the configured iterations');
      // The client derives k with params.iterations; the gateway verifier was
      // written with the same tier — the full round-trip proves all three
      // (derive / verifier / params) agree.
      const lg = await login(passGw, passphrase);
      assert.equal(lg.res.status, 200);
      assert.equal(lg.res.json.ok, true);
    } finally {
      await passEnv.close();
    }
  });

  test('POST /login returns a verifiable Ks conf frame + HttpOnly cookie', async () => {
    const lg = await login(gw, env.token);
    assert.equal(lg.res.status, 200);
    assert.equal(lg.res.json.ok, true);
    assert.equal(lg.res.json.cryptoOff, false);
    session = await sessionFromLogin(lg);
    assert.equal(session.cryptoOff, false);
    assert.match(session.cookie, /HttpOnly/);
    assert.match(session.cookie, /SameSite=Strict/);
  });

  test('replaying the consumed challenge -> 401 (one-shot)', async () => {
    const lg = await login(gw, env.token); // consumes a fresh challenge
    const replay = await httpJson(gw, '/login', {
      method: 'POST',
      headers: { 'x-forwarded-for': '1.2.3.4' },
      json: {
        preSessionId: lg.params.preSessionId,
        nonce: core.b64(lg.nonce),
        proof: core.b64(lg.proof),
      },
    });
    assert.equal(replay.status, 401);
    assert.equal(replay.json.error, 'bad-token');
  });

  test('data-plane /api/rpc proxies an AEAD req frame; Host rewritten to loopback', async () => {
    assert.ok(session, 'session from previous test available');
    const before = env.inner.rec.requests.length;
    const res = await rpcFrame(gw, session, pingReq('it-1', '/api/ping?frame=1'));
    assert.equal(res.status, 200);
    assert.equal(res.headers['content-type'], 'application/octet-stream');
    const decoded = await decodeStream(session, res.body);
    const firstRes = decoded.find((x) => x.payload.t === 'res');
    assert.ok(firstRes, 'response carries a res frame');
    assert.equal(firstRes.payload.status, 200);
    assert.equal(firstRes.payload.done, true);
    const innerJson = JSON.parse(td.decode(core.unb64(firstRes.payload.body)));
    assert.equal(innerJson.ok, true);
    assert.equal(innerJson.path, '/api/ping?frame=1');
    // Host rewrite: the inner server saw the loopback host, not the gateway's.
    const seen = env.inner.rec.requests.slice(before).find((r) => r.path === '/api/ping?frame=1');
    assert.ok(seen, 'inner server received the ping');
    assert.equal(seen.host, `127.0.0.1:${env.inner.port}`);
  });

  test('raw DSH API paths stay closed and do not touch the inner server', async () => {
    const before = env.inner.rec.requests.length;
    const raw = await httpJson(gw, '/api/workspace.list', {
      method: 'POST',
      json: {},
    });
    assert.equal(raw.status, 401);
    assert.equal(env.inner.rec.requests.length, before, 'unauthenticated raw API was not forwarded');
  });

  test('workspace, host, settings, credentials and session APIs keep their DSH envelopes through AEAD', async () => {
    const direct = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/workspace.list', {
      method: 'POST',
      json: {},
    });
    const remoteList = await rpcJson(
      gw,
      session,
      apiReq('workspace-list-1', '/api/workspace.list', {}, {
        origin: 'https://remote.example',
        'sec-fetch-site': 'cross-site',
      }),
    );
    assert.equal(remoteList.status, 200);
    assert.deepEqual(remoteList.body, direct.json, 'remote and local workspace.list business fields match');

    const created = await rpcJson(
      gw,
      session,
      apiReq('workspace-create-1', '/api/workspace.create', {
        path: env.inner.childRoot,
        name: 'workspace-child',
      }),
    );
    assert.equal(created.status, 200);
    assert.equal(created.body.data.workspace.path, env.inner.childRoot);
    const listed = await rpcJson(gw, session, apiReq('workspace-list-2', '/api/workspace.list', {}));
    assert.ok(listed.body.data.workspaces.some((item) => item.path === env.inner.childRoot));
    const localListed = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/workspace.list', {
      method: 'POST',
      json: {},
    });
    assert.ok(localListed.json.data.workspaces.some((item) => item.path === env.inner.childRoot));

    const directory = await rpcJson(
      gw,
      session,
      apiReq('host-list-1', '/api/host.listDirectory', { path: env.inner.childRoot }),
    );
    assert.equal(directory.status, 200);
    assert.deepEqual(directory.body.data.entries, [{ name: 'hello.txt', kind: 'file' }]);
    const forbidden = await rpcJson(
      gw,
      session,
      apiReq('host-list-2', '/api/host.listDirectory', { path: path.dirname(env.inner.fixtureRoot) }),
    );
    assert.equal(forbidden.status, 403);
    assert.deepEqual(forbidden.body, {
      ok: false,
      error: { code: 'workspace.forbidden', message: 'outside fixture root' },
    });

    const settings = await rpcJson(gw, session, apiReq('settings-describe-1', '/api/settings.describe', {}));
    assert.equal(settings.body.data.profile, 'web');
    const document = await rpcJson(
      gw,
      session,
      apiReq('settings-open-1', '/api/settings.openDocument', { document: 'gateway.yml' }),
    );
    assert.equal(document.body.data.document, 'gateway.yml');

    const credentials = await rpcJson(
      gw,
      session,
      apiReq('credentials-describe-1', '/api/credentials.describe', {
        provider: 'default',
        marker: 'credential-secret-marker',
      }),
    );
    assert.equal(credentials.body.data.secret, '[redacted]');
    const audit = fs.readFileSync(path.join(env.home, 'profiles', 'web', 'remote-audit.log'), 'utf8');
    assert.equal(audit.includes('credential-secret-marker'), false, 'credentials request data was not audited');

    const createdSession = await rpcJson(
      gw,
      session,
      apiReq('session-create-1', '/api/session.create', {
        cwd: env.inner.childRoot,
        workspaceId: 'ws-2',
      }),
    );
    assert.deepEqual(createdSession.body.data.session, {
      id: 'session-1',
      cwd: env.inner.childRoot,
      workspaceId: 'ws-2',
    });
    assert.deepEqual(env.inner.rec.lastSessionCreate, {
      cwd: env.inner.childRoot,
      workspaceId: 'ws-2',
    });
    const sessions = await rpcJson(gw, session, apiReq('session-list-1', '/api/session.list', {}));
    assert.deepEqual(sessions.body.data.sessions, [createdSession.body.data.session]);
    const localSessions = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/session.list', {
      method: 'POST',
      json: {},
    });
    assert.deepEqual(localSessions.json.data.sessions, [createdSession.body.data.session]);

    const forwarded = env.inner.rec.requests
      .filter((item) => item.path === '/api/workspace.list' && item.origin === `http://127.0.0.1:${env.inner.port}`)
      .at(-1);
    assert.ok(forwarded, 'remote workspace.list was forwarded with the rewritten Origin');
    assert.equal(forwarded.host, `127.0.0.1:${env.inner.port}`);
    assert.equal(forwarded.origin, `http://127.0.0.1:${env.inner.port}`);
    assert.equal(forwarded.secFetchSite, 'cross-site');
  });

  test('inner non-2xx business errors remain structured inside the AEAD response', async () => {
    const result = await rpcJson(gw, session, apiReq('business-error-1', '/api/business-error', {}));
    assert.equal(result.outerStatus, 200);
    assert.equal(result.status, 409);
    assert.deepEqual(result.body, {
      ok: false,
      error: { code: 'workspace.conflict', message: 'already registered' },
    });
  });

  test('unknown sessionId -> 401; same-seq replay -> 409', async () => {
    // Unknown session (random 16B id): the session table misses -> 401.
    const bogus = await core.encodeFrame(
      session.c2sKey,
      core.randomSessionId(),
      core.DIR_C2S,
      7,
      core.jsonPayload(pingReq('bogus')),
    );
    const unknown = await httpRequest(gw, '/api/rpc', {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: bogus,
    });
    assert.equal(unknown.status, 401);
    assert.equal(unknown.body.toString('utf8'), 'unauthorized');

    // Live session: seq 0 accepted, the identical frame rejected as stale.
    const lg2 = await login(gw, env.token);
    const s2 = await sessionFromLogin(lg2);
    const payload = pingReq('replay-1');
    const f0 = await core.encodeFrame(s2.c2sKey, s2.sessionId, core.DIR_C2S, 0, core.jsonPayload(payload));
    const first = await httpRequest(gw, '/api/rpc', {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: f0,
    });
    assert.equal(first.status, 200);
    const replay = await httpRequest(gw, '/api/rpc', {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: f0,
    });
    assert.equal(replay.status, 409);
    assert.equal(replay.body.toString('utf8'), 'stale frame');
  });

  test('tampered MAC frame -> 400 and frame-error audit line', async () => {
    // A valid frame with one ciphertext byte flipped after the header: AEAD
    // authentication must fail (MAC), the request is dropped with 400 and the
    // gateway records a frame-error audit event (wired through ProxyContext.audit).
    const lg = await login(gw, env.token);
    const s = await sessionFromLogin(lg);
    const frame = await core.encodeFrame(
      s.c2sKey,
      s.sessionId,
      core.DIR_C2S,
      s.seq.take(),
      core.jsonPayload(pingReq('tampered')),
    );
    const tampered = Buffer.from(frame);
    tampered[core.HEADER_LEN + 3] ^= 0xff; // flip one ciphertext byte
    const res = await httpRequest(gw, '/api/rpc', {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: tampered,
    });
    assert.equal(res.status, 400);
    assert.equal(res.body.toString('utf8'), 'bad frame');

    // The audit log (temp DSH_HOME) now carries the frame-error event.
    const auditPath = path.join(env.home, 'profiles', 'web', 'remote-audit.log');
    const tail = fs.readFileSync(auditPath, 'utf8').trim().split('\n').slice(-10);
    const errors = tail.map((l) => JSON.parse(l)).filter((a) => a.event === 'frame-error');
    const err = errors[errors.length - 1]; // the latest frame-error is this tampered frame
    assert.ok(err, 'frame-error audit line present');
    assert.equal(err.level, 'warn');
    assert.equal(err.reason, 'mac');
  });

  test('WS /api/rpc upgrade with a connect frame -> 101 + evt frame', async () => {
    const lg = await login(gw, env.token);
    const s = await sessionFromLogin(lg);
    const ws = connectWs(env.gwPort, '/api/rpc');
    try {
      const hs = await raceTimeout(ws.handshake, 4000);
      assert.ok(hs && hs.status.startsWith('HTTP/1.1 101'), `upgrade accepted (${hs && hs.status})`);
      // First WS message = raw AEAD connect frame carrying the real inner path.
      const connect = await core.encodeFrame(
        s.c2sKey,
        s.sessionId,
        core.DIR_C2S,
        s.seq.take(),
        core.jsonPayload(pingReq('ws-1', '/api/events.mux')),
      );
      ws.sendBinary(Buffer.from(connect));
      const p = await nextWsPayload(ws, s);
      assert.ok(p, 'received an s2c business frame');
      assert.equal(p.t, 'evt');
      assert.equal(p.text, true);
      const text = td.decode(core.unb64(p.data));
      assert.match(text, /hello from inner/);
      const next = await nextWsPayload(ws, s);
      assert.ok(next && next.t === 'evt', 'incremental event arrives after the baseline');
      assert.match(td.decode(core.unb64(next.data)), /incremental change/);
      const innerWs = env.inner.rec.wsHeaders.at(-1);
      assert.equal(innerWs.host, `127.0.0.1:${env.inner.port}`);
    } finally {
      ws.destroy();
    }
  });

  test('WS events.host carries the inner event path and trust headers through the AEAD carrier', async () => {
    const lg = await login(gw, env.token);
    const s = await sessionFromLogin(lg);
    const ws = connectWs(env.gwPort, '/api/rpc', {
      Origin: 'https://remote.example',
      'Sec-Fetch-Site': 'cross-site',
    });
    try {
      const hs = await raceTimeout(ws.handshake, 4000);
      assert.ok(hs && hs.status.startsWith('HTTP/1.1 101'));
      const connect = await core.encodeFrame(
        s.c2sKey,
        s.sessionId,
        core.DIR_C2S,
        s.seq.take(),
        core.jsonPayload(pingReq('ws-host-1', '/api/events.host')),
      );
      ws.sendBinary(Buffer.from(connect));
      const first = await nextWsPayload(ws, s);
      assert.ok(first && first.t === 'evt');
      assert.match(td.decode(core.unb64(first.data)), /workspace changed/);
      const second = await nextWsPayload(ws, s);
      assert.ok(second && second.t === 'evt');
      assert.match(td.decode(core.unb64(second.data)), /incremental change/);
      assert.deepEqual(env.inner.rec.wsPaths.at(-1), '/api/events.host');
      const innerWs = env.inner.rec.wsHeaders.at(-1);
      assert.equal(innerWs.origin, `http://127.0.0.1:${env.inner.port}`);
      assert.equal(innerWs.secFetchSite, 'cross-site');
    } finally {
      ws.destroy();
    }
  });

  test('upgrade without any frame is torn down (pending-upgrade cap not needed)', async () => {
    const ws = connectWs(env.gwPort, '/api/rpc');
    try {
      const hs = await raceTimeout(ws.handshake, 4000);
      assert.ok(hs && hs.status.startsWith('HTTP/1.1 101'));
      ws.sendClose(1000); // friendly close — the gateway destroys unconfirmed sockets
      const closed = await raceTimeout(ws.messages(), 4000);
      assert.ok(closed, 'socket terminates after close');
    } finally {
      ws.destroy();
    }
  });
});

// ===========================================================================
// §9 组6 / §4.6: 设置面板 API
// ===========================================================================

describe('设置面板 API (PLAN §9 组6 / §4.6)', () => {
  let env;
  let gw;
  let innerBase;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
    innerBase = `http://127.0.0.1:${env.inner.port}`;
  });

  after(async () => {
    await env.close();
  });

  test('GET /api/remote-gateway/state is reachable directly on loopback (trusted)', async () => {
    const r = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.enabled, true);
    assert.equal(r.json.listening, true);
    assert.equal(r.json.token, env.token, 'token exposed on the loopback endpoint');
    assert.match(String(r.json.listeningAddress), /^127\.0\.0\.1:\d+$/);
  });

  test('GET/PUT /api/remote-gateway/config round-trips and persists', async () => {
    const g = await httpJson(innerBase, '/api/remote-gateway/config');
    assert.equal(g.status, 200);
    assert.equal(g.json.config.port, env.gwPort);
    const next = { ...g.json.config, session: 'fixed:4h' };
    const put = await httpJson(innerBase, '/api/remote-gateway/config', {
      method: 'PUT',
      json: next,
    });
    assert.equal(put.status, 200);
    assert.equal(put.json.ok, true);
    assert.equal(put.json.reloaded, false, 'session-only change needs no listener rebuild');
    const g2 = await httpJson(innerBase, '/api/remote-gateway/config');
    assert.equal(g2.json.config.session, 'fixed:4h');
  });

  test('PUT weak PBKDF2 iterations in custom-passphrase mode -> 400, config untouched on disk', async () => {
    // v9 D25/M2: the iteration floor applies to genuine custom passphrases
    // only — random-token mode (incl. a materialised b64 token, which is what
    // the shared env holds) has no dictionary attack surface and accepts any
    // cfg.iterations (TOKEN tier is used regardless). So the weak-iteration
    // 400 must be asserted in a hand-configured passphrase mode.
    const passphrase = 'a-strong-test-passphrase';
    const passEnv = await bootEnv({ crypto: 'on', extra: { token: passphrase, iterations: 300_000 } });
    try {
      const passBase = `http://127.0.0.1:${passEnv.inner.port}`;
      const g = await httpJson(passBase, '/api/remote-gateway/config');
      const cfg = g.json.config;
      const put = await httpJson(passBase, '/api/remote-gateway/config', {
        method: 'PUT',
        json: { ...cfg, iterations: 1000 },
      });
      assert.equal(put.status, 400);
      const g2 = await httpJson(passBase, '/api/remote-gateway/config');
      assert.equal(g2.json.config.iterations, 300_000, 'iterations untouched on disk');
    } finally {
      await passEnv.close();
    }
  });

  test('POST token/rotate -> session preserved; old token and pre-rotation R revoked', async () => {
    const oldToken = env.token;
    // Login with remember=true so an R is minted against the PRE-rotation
    // verifier fingerprint; rotation must revoke it via fp mismatch.
    const lg = await login(gw, env.token, true);
    const s = await sessionFromLogin(lg);
    const preRotateR = lg.res.json.r;
    assert.ok(typeof preRotateR === 'string' && preRotateR.length > 0, 'remember login minted an R');
    const beforeRes = await rpcStatus(gw, s, pingReq('pre-rotate'));
    assert.equal(beforeRes.status, 200);

    const rot = await httpJson(innerBase, '/api/remote-gateway/token/rotate', {
      method: 'POST',
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.ok, true);
    assert.ok(rot.json.token && rot.json.token !== env.token, 'new token issued');

    // audit tail carries the rotate event
    const st = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.ok(st.json.auditTail.some((a) => a.event === 'token-rotate'), 'token-rotate audit line');
    assert.equal(st.json.token, rot.json.token, 'state reflects rotated token');
    assert.equal(st.json.activeSessions, 1, 'rotation kills no sessions');

    // Rotation revokes old-token login + pre-rotation R, but the established
    // session keeps working — its Ks is independent of the token/verifier.
    const afterRes = await rpcStatus(gw, s, pingReq('post-rotate'));
    assert.equal(afterRes.status, 200, 'established session survives token rotation');

    const oldLogin = await login(gw, oldToken);
    assert.equal(oldLogin.res.status, 401, 'old token login rejected after rotation');

    const rf = await httpJson(gw, '/remote/refresh', { method: 'POST', json: { r: preRotateR } });
    assert.equal(rf.status, 401, 'pre-rotation R rejected after rotation');
    assert.equal(rf.json.error, 'rotated', 'R dies via verifier fingerprint mismatch');

    env.token = rot.json.token; // subsequent logins use the new token
  });

  test('POST logout-all kills sessions (old frames 401)', async () => {
    const lg = await login(gw, env.token);
    const s = await sessionFromLogin(lg);
    const lo = await httpJson(innerBase, '/api/remote-gateway/logout-all', {
      method: 'POST',
    });
    assert.equal(lo.status, 200);
    assert.equal(lo.json.ok, true);
    const dead = await rpcStatus(gw, s, pingReq('post-logout-all'));
    assert.equal(dead.httpStatus, 401);
  });

  test('POST token/disable -> verifier+pepper deleted, enabled:false, sessions killed', async () => {
    // Establish a live session first so "old sessions die" is observable.
    const lg = await login(gw, env.token);
    const s = await sessionFromLogin(lg);
    const beforeRes = await rpcStatus(gw, s, pingReq('pre-disable'));
    assert.equal(beforeRes.status, 200);

    const dis = await httpJson(innerBase, '/api/remote-gateway/token/disable', {
      method: 'POST',
    });
    assert.equal(dis.status, 200);
    assert.equal(dis.json.ok, true);

    // Verifier + pepper files are gone.
    const profile = path.join(env.home, 'profiles', 'web');
    assert.ok(!fs.existsSync(path.join(profile, 'remote-verifier.json')), 'verifier deleted');
    assert.ok(!fs.existsSync(path.join(profile, 'remote-pepper.key')), 'pepper deleted');

    // Gateway disabled, listener gone, sessions killed.
    const st = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.equal(st.json.enabled, false);
    assert.equal(st.json.listening, false);
    assert.equal(st.json.activeSessions, 0, 'all sessions killed on disable');
    assert.equal(st.json.token, 'auto', 'token reset to auto placeholder');

    // Old session can no longer reach the gateway (listener released).
    const released = await waitFor(() => connectRejected(env.gwPort), 5000);
    assert.equal(released, true, 'gateway port released after disable');
  });

  test('POST enable -> fresh token generated, listener back up, old token rejected', async () => {
    const en = await httpJson(innerBase, '/api/remote-gateway/enable', {
      method: 'POST',
    });
    assert.equal(en.status, 200);
    assert.equal(en.json.ok, true);
    const fresh = en.json.token;
    assert.ok(fresh && fresh.length > 0 && fresh !== env.token, 'new random token generated');

    const st = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.equal(st.json.enabled, true);
    assert.equal(st.json.listening, true);
    assert.equal(st.json.token, fresh, 'state reflects the fresh token');

    // Fresh token logs in; the pre-disable token is rejected.
    const lg = await login(gw, fresh);
    assert.equal(lg.res.status, 200);
    const bad = await login(gw, env.token);
    assert.equal(bad.res.status, 401, 'old token rejected after re-enable');

    env.token = fresh; // keep the rest of the suite consistent
  });

  test('enable regenerating a lost verifier over a live gateway does not kill the session', async () => {
    // A fresh random token is only minted by enable when the runtime token is
    // still the 'auto' placeholder — and that state is only reached through
    // token/disable, which stops the listener and kills every session. So the
    // enable-with-live-session state that exercises the removed enable killAll
    // is the verifier-regeneration branch (`!existing` in handleEnable): it
    // rewrites the verifier file while the gateway is still up and live
    // sessions exist — those must survive (§2.4).
    const sub = await bootEnv({ crypto: 'on' });
    try {
      const subGw = `http://127.0.0.1:${sub.gwPort}`;
      const subInner = `http://127.0.0.1:${sub.inner.port}`;
      const token = sub.token;
      const lg = await login(subGw, token);
      const s = await sessionFromLogin(lg);
      const beforeRes = await rpcStatus(subGw, s, pingReq('pre-enable'));
      assert.equal(beforeRes.status, 200);

      // Simulate verifier loss while the gateway is up.
      const profile = path.join(sub.home, 'profiles', 'web');
      const verifierPath = path.join(profile, 'remote-verifier.json');
      assert.ok(fs.existsSync(verifierPath), 'verifier exists before loss');
      fs.rmSync(verifierPath, { force: true });

      const en = await httpJson(subInner, '/api/remote-gateway/enable', { method: 'POST' });
      assert.equal(en.status, 200);
      assert.equal(en.json.ok, true);
      assert.equal(en.json.token, token, 'the materialised token is retained (no rotate)');
      assert.ok(fs.existsSync(verifierPath), 'enable regenerated the lost verifier');

      const afterRes = await rpcStatus(subGw, s, pingReq('post-enable'));
      assert.equal(afterRes.status, 200, 'session survives the enable verifier rewrite');

      // The unchanged token still logs in against the regenerated verifier.
      const ok = await login(subGw, token);
      assert.equal(ok.res.status, 200, 'token logs in against the regenerated verifier');
    } finally {
      await sub.close();
    }
  });
});

// ===========================================================================
// §1.2: tokenLifetime 'once' — the first successful login rotates the token
// (gateway.yml + verifier rewritten) without killing the session it created.
// ===========================================================================

describe("tokenLifetime: 'once' — first login rotates the token; session survives", () => {
  let env;
  let gw;
  let innerBase;

  before(async () => {
    env = await bootEnv({ crypto: 'on', extra: { tokenLifetime: 'once' } });
    gw = `http://127.0.0.1:${env.gwPort}`;
    innerBase = `http://127.0.0.1:${env.inner.port}`;
  });

  after(async () => {
    await env.close();
  });

  function gatewayFileToken() {
    const raw = fs.readFileSync(path.join(env.home, 'profiles', 'web', 'gateway.yml'), 'utf8');
    return yaml.load(raw).gateway.token;
  }

  function verifierSalt() {
    const raw = fs.readFileSync(path.join(env.home, 'profiles', 'web', 'remote-verifier.json'), 'utf8');
    return JSON.parse(raw).salt;
  }

  test('once: login succeeds, rotates gateway.yml token + verifier, and keeps the new session', async () => {
    const bootToken = env.token;
    assert.equal(gatewayFileToken(), bootToken, 'bootstrap token persisted to gateway.yml');
    const saltBefore = verifierSalt();
    assert.ok(typeof saltBefore === 'string' && saltBefore.length > 0);

    // Login with remember=true so an R is minted against the pre-rotation
    // verifier fp — the login-triggered rotation must void it immediately.
    const lg = await login(gw, bootToken, true);
    assert.equal(lg.res.status, 200, 'current token login accepted');
    const s = await sessionFromLogin(lg);
    const r = lg.res.json.r;
    assert.ok(typeof r === 'string' && r.length > 0, 'remember login minted an R');

    // The token was rotated BEFORE the login response arrived (§3.5).
    const rotatedToken = gatewayFileToken();
    assert.ok(rotatedToken !== bootToken, 'gateway.yml carries a rotated token after login');
    const saltAfter = verifierSalt();
    assert.ok(saltAfter !== saltBefore, 'verifier file salt (hence fingerprint) changed');
    const st = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.equal(st.json.token, rotatedToken, 'runtime config reflects the rotated token');

    // The session created by that login survives the rotation — no killAll.
    const res = await rpcStatus(gw, s, pingReq('once-post-login'));
    assert.equal(res.status, 200, 'session survives the login-triggered rotation');

    // The consumed token can no longer log in.
    const oldLogin = await login(gw, bootToken);
    assert.equal(oldLogin.res.status, 401, 'old (consumed) token rejected after rotation');

    // The just-minted R is already dead: the rotation rewrote the verifier fp
    // it was bound to. /remote/refresh has no cookie gate, so the 401 is
    // observable on status alone (§2.5).
    const rf = await httpJson(gw, '/remote/refresh', { method: 'POST', json: { r } });
    assert.equal(rf.status, 401, 'R minted under the consumed token is immediately void');
    assert.equal(rf.json.error, 'rotated', 'R dies via verifier fingerprint mismatch');
  });
});

// ===========================================================================
// §9 组5: crypto:'off' 会话
// ===========================================================================

describe('crypto:off 会话 (PLAN §9 组5)', () => {
  let env;
  let gw;
  let cookie;

  before(async () => {
    env = await bootEnv({ crypto: 'off' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('crypto:off login issues an HttpOnly session cookie (no conf frame)', async () => {
    const lg = await login(gw, env.token);
    assert.equal(lg.res.status, 200);
    assert.equal(lg.res.json.ok, true);
    assert.equal(lg.res.json.cryptoOff, true);
    const s = await sessionFromLogin(lg);
    assert.ok(s.cookie.includes('HttpOnly'));
    cookie = s.cookieValue;
  });

  test('cookie-authenticated plaintext /api/ping proxies to the inner server', async () => {
    const r = await httpRequest(gw, '/api/ping', { headers: { cookie } });
    assert.equal(r.status, 200);
    const j = JSON.parse(r.body.toString('utf8'));
    assert.equal(j.ok, true);
    assert.equal(j.host, `127.0.0.1:${env.inner.port}`, 'plaintext proxy rewrites Host too');
  });

  test('no cookie -> /api/ping 401 and / redirects to /login', async () => {
    const ping = await httpRequest(gw, '/api/ping');
    assert.equal(ping.status, 401);
    assert.match(ping.body.toString('utf8'), /unauthorized/);
    const root = await httpRequest(gw, '/');
    assert.equal(root.status, 302);
    assert.equal(root.headers.location, '/login');
  });

  test('cookie-authenticated SSE /api/events.mux streams through', async () => {
    const r = await httpRequest(gw, '/api/events.mux', { headers: { cookie } });
    assert.equal(r.status, 200);
    assert.match(String(r.headers['content-type'] ?? ''), /text\/event-stream/);
    assert.match(r.body.toString('utf8'), /data: hello from inner/);
  });
});

// ===========================================================================
// D23: 热重载
// ===========================================================================

describe('热重载 (v8 D23)', () => {
  let env;
  let innerBase;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    innerBase = `http://127.0.0.1:${env.inner.port}`;
  });

  after(async () => {
    await env.close();
  });

  test('PUT config with a new port -> reloaded:true, new port listens, old released', async () => {
    const oldPort = env.gwPort;
    const newPort = await freePort();
    const g = await httpJson(innerBase, '/api/remote-gateway/config');
    assert.equal(g.json.config.port, oldPort);
    const put = await httpJson(innerBase, '/api/remote-gateway/config', {
      method: 'PUT',
      json: { ...g.json.config, port: newPort },
    });
    assert.equal(put.status, 200);
    assert.equal(put.json.ok, true);
    assert.equal(put.json.reloaded, true);

    // state reflects the new listener
    const st = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.equal(Number(String(st.json.listeningAddress).split(':').pop()), newPort);

    // new port serves the login page
    const r = await httpRequest(`http://127.0.0.1:${newPort}`, '/login');
    assert.equal(r.status, 200);

    // old port is released (async close — allow a short window)
    const released = await waitFor(() => connectRejected(oldPort), 5000);
    assert.equal(released, true, 'old listener released its port');
    env.gwPort = newPort;
  });

  test('PUT config with an occupied port -> 409 and rollback (old listener stays)', async () => {
    const blocker = net.createServer();
    await new Promise((resolve) => blocker.listen(0, '127.0.0.1', resolve));
    const busyPort = blocker.address().port;
    try {
      const g = await httpJson(innerBase, '/api/remote-gateway/config');
      const oldPort = g.json.config.port;
      assert.equal(oldPort, env.gwPort);
      const put = await httpJson(innerBase, '/api/remote-gateway/config', {
        method: 'PUT',
        json: { ...g.json.config, port: busyPort },
      });
      assert.equal(put.status, 409);
      assert.equal(put.json.ok, false);
      assert.equal(put.json.reloaded, false);

      // config rolled back on disk + runtime
      const g2 = await httpJson(innerBase, '/api/remote-gateway/config');
      assert.equal(g2.json.config.port, oldPort);
      const st = await httpJson(innerBase, '/api/remote-gateway/state');
      assert.equal(Number(String(st.json.listeningAddress).split(':').pop()), oldPort);

      // the old listener is still serving (no silent degradation)
      const r = await httpRequest(`http://127.0.0.1:${oldPort}`, '/login');
      assert.equal(r.status, 200);
    } finally {
      await new Promise((resolve) => blocker.close(resolve));
    }
  });
});

// ===========================================================================
// M1/M2/M3 回归: token 档位物化、disable→enable 循环、毒配置二次启动
// ===========================================================================

describe('token 档位与毒配置 (M1/M2/M3 回归)', () => {
  let env;
  let gw;
  let innerBase;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
    innerBase = `http://127.0.0.1:${env.inner.port}`;
  });

  after(async () => {
    await env.close();
  });

  test('disable→enable cycle keeps login-params on the TOKEN tier (100k) and boots a fresh token', async () => {
    // Random-token mode always advertises the TOKEN tier, before and after a
    // full disable→enable round-trip. M1: the materialised/auto shape — not
    // cfg.iterations — decides the grade (the 600k fallback regressed this).
    const p1 = await httpJson(gw, '/remote/login-params');
    assert.equal(p1.status, 200);
    assert.equal(p1.json.iterations, core.PBKDF2_ITERATIONS_TOKEN, 'TOKEN tier before cycle');

    const dis = await httpJson(innerBase, '/api/remote-gateway/token/disable', { method: 'POST' });
    assert.equal(dis.status, 200);
    const en = await httpJson(innerBase, '/api/remote-gateway/enable', { method: 'POST' });
    assert.equal(en.status, 200);
    assert.ok(en.json.token && en.json.token !== env.token, 'fresh random token on re-enable');

    const p2 = await httpJson(gw, '/remote/login-params');
    assert.equal(p2.status, 200);
    assert.equal(p2.json.iterations, core.PBKDF2_ITERATIONS_TOKEN, 'TOKEN tier after disable→enable');
    const lg = await login(gw, en.json.token);
    assert.equal(lg.res.status, 200, 'fresh token logs in after the cycle');
    assert.equal(lg.res.json.ok, true);
    env.token = en.json.token;
  });

  test('panel disable (PUT enabled:false) → enable does NOT rewrite the verifier; sessions survive (M3)', async () => {
    // A PUT-config disable retains the materialised token AND the verifier
    // files. Re-enable must keep both untouched: a rewrite would change the
    // file fingerprint and the SessionManager watchdog would kill all sessions
    // 30s later. The old guard compared next.iterations (600k) against the
    // stored TOKEN tier (100k), so it misfired on every disable→enable cycle.
    // Uses its own env: the previous test's token/disable deletes the pepper
    // file (the in-memory store transparently reuses it — a pre-existing
    // quirk orthogonal to this regression), which would pollute a
    // byte-for-byte file compare.
    const cycleEnv = await bootEnv({ crypto: 'on' });
    try {
      const cycleGw = `http://127.0.0.1:${cycleEnv.gwPort}`;
      const cycleInner = `http://127.0.0.1:${cycleEnv.inner.port}`;
      const token = cycleEnv.token;
      const lg = await login(cycleGw, token);
      const s = await sessionFromLogin(lg);
      const beforeRes = await rpcStatus(cycleGw, s, pingReq('m3-pre'));
      assert.equal(beforeRes.httpStatus, 200, 'pre-disable session functional');

      const profile = path.join(cycleEnv.home, 'profiles', 'web');
      const verifierPath = path.join(profile, 'remote-verifier.json');
      const pepperPath = path.join(profile, 'remote-pepper.key');
      const vBefore = fs.readFileSync(verifierPath);
      const pBefore = fs.readFileSync(pepperPath);
      assert.ok(pBefore.length > 0, 'pepper file present in a fresh boot');

      const g = await httpJson(cycleInner, '/api/remote-gateway/config');
      const put = await httpJson(cycleInner, '/api/remote-gateway/config', {
        method: 'PUT',
        json: { ...g.json.config, enabled: false },
      });
      assert.equal(put.status, 200);
      const stOff = await httpJson(cycleInner, '/api/remote-gateway/state');
      assert.equal(stOff.json.enabled, false);
      assert.equal(stOff.json.listening, false);

      const en = await httpJson(cycleInner, '/api/remote-gateway/enable', { method: 'POST' });
      assert.equal(en.status, 200);

      // Same token retained (no rotation), verifier + pepper byte-identical.
      const stOn = await httpJson(cycleInner, '/api/remote-gateway/state');
      assert.equal(stOn.json.token, token, 'enable retains the materialised token (no rotate)');
      assert.deepEqual(fs.readFileSync(verifierPath), vBefore, 'verifier file unchanged by enable');
      assert.deepEqual(fs.readFileSync(pepperPath), pBefore, 'pepper file unchanged by enable');

      // TOKEN tier intact after the cycle.
      const params = await httpJson(cycleGw, '/remote/login-params');
      assert.equal(params.status, 200);
      assert.equal(params.json.iterations, core.PBKDF2_ITERATIONS_TOKEN);

      // The pre-disable session still decrypts frames — no verifier rewrite, no kill.
      const afterRes = await rpcStatus(cycleGw, s, pingReq('m3-post'));
      assert.equal(afterRes.httpStatus, 200, 'pre-disable session survives re-enable');
    } finally {
      await cycleEnv.close();
    }
  });

  test('random-token mode accepts a low iterations PUT (no dictionary surface; TOKEN tier unaffected)', async () => {
    // M2 corollary on the settings-panel path: cfg.iterations carries no
    // security meaning in random-token mode, so a low value persists without a
    // 400 — the verifier stays on the TOKEN tier regardless.
    const g = await httpJson(innerBase, '/api/remote-gateway/config');
    const put = await httpJson(innerBase, '/api/remote-gateway/config', {
      method: 'PUT',
      json: { ...g.json.config, iterations: 1 },
    });
    assert.equal(put.status, 200);
    assert.equal(put.json.ok, true);
    const params = await httpJson(gw, '/remote/login-params');
    assert.equal(params.json.iterations, core.PBKDF2_ITERATIONS_TOKEN, 'TOKEN tier regardless of cfg.iterations');
  });

  test('hand-written token:auto + low iterations: boots, materialises on disk, and re-starts cleanly (M2)', async () => {
    // The poison config is an enabled gateway.yml with token:auto and an
    // iterations value below the passphrase floor. First boot materialises a
    // random b64 token next to that low iterations — a restart through
    // loadGatewayConfigFile must not throw on the materialised shape (that
    // would refuse the gateway to start on the config it itself produced).
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-gateway-'));
    const prevHome = process.env.DSH_HOME;
    process.env.DSH_HOME = home;
    const port = await freePort();
    const profile = path.join(home, 'profiles', 'web');
    fs.mkdirSync(profile, { recursive: true });
    fs.writeFileSync(
      path.join(profile, 'gateway.yml'),
      yaml.dump({
        gateway: {
          enabled: true,
          host: '127.0.0.1',
          port,
          tls: 'off',
          crypto: 'on',
          token: 'auto',
          iterations: 100_000, // below PBKDF2_ITERATIONS_MIN — legal only in random-token mode
          session: 'browser+12h',
          padding: 'off',
          allowIps: [],
          knownProxy: [],
          audit: { maxBytes: 10 * 1024 * 1024, keep: 3 },
          maxBackoffMs: 300_000,
          controlPort: null,
        },
      }),
      'utf8',
    );
    const plugin = (await import('../lib/index.js')).default;
    let inner = null;
    let ctx = null;
    try {
      inner = await startInnerServer();
      ctx = makeFakeCtx(inner);
      await plugin.apply(ctx); // first boot: bootstrap materialises the random token

      const written = yaml.load(fs.readFileSync(path.join(profile, 'gateway.yml'), 'utf8')).gateway;
      assert.equal(typeof written.token, 'string');
      assert.match(written.token, /^[A-Za-z0-9+/]{43}=$/, 'bootstrap wrote a materialised b64-32B token');
      assert.equal(written.iterations, 100_000, 'low iterations retained next to the token');

      // "Restart" on the same profile: tear the first instance down, boot again.
      await ctx.dispose();
      ctx = null;
      await sleep(80);
      try {
        await raceTimeout(inner.close(), 3000);
      } catch {
        // best effort
      }
      inner = null;
      inner = await startInnerServer();
      ctx = makeFakeCtx(inner);
      await plugin.apply(ctx); // must not throw on the materialised poison config

      const st = await httpJson(`http://127.0.0.1:${inner.port}`, '/api/remote-gateway/state');
      assert.equal(st.status, 200);
      assert.equal(st.json.ok, true);
      assert.equal(st.json.enabled, true);
      assert.equal(st.json.listening, true);
      const params = await httpJson(`http://127.0.0.1:${port}`, '/remote/login-params');
      assert.equal(params.status, 200);
      assert.equal(params.json.iterations, core.PBKDF2_ITERATIONS_TOKEN, 'restarted gateway on TOKEN tier');
      const lg = await login(`http://127.0.0.1:${port}`, written.token);
      assert.equal(lg.res.status, 200, 'materialised token logs in after restart');
      assert.equal(lg.res.json.ok, true);
    } finally {
      if (ctx) {
        try {
          await raceTimeout(ctx.dispose(), 3000);
        } catch {
          // best effort
        }
      }
      if (inner) {
        try {
          await raceTimeout(inner.close(), 3000);
        } catch {
          // best effort
        }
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
    }
  });
});

// ===========================================================================
// 远程访问凭据刷新 (REMOTE_AUTH_REFRESH_PLAN §3.2/§3.3) — 服务端端到端
// ===========================================================================

describe('远程访问凭据刷新 (REMOTE_AUTH_REFRESH_PLAN §3)', () => {
  let env;
  let gw;
  let innerBase;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
    innerBase = `http://127.0.0.1:${env.inner.port}`;
  });

  after(async () => {
    await env.close();
  });

  test('login(remember=true) carries r; cookie Max-Age=7200; /remote/refresh mints a working session', async () => {
    // 1) login with remember=true -> r + Max-Age cookie.
    const paramsRes = await httpJson(gw, '/remote/login-params');
    const params = paramsRes.json;
    const k = await core.pbkdf2(te.encode(env.token), core.unb64(params.salt), params.iterations);
    const kp = await core.aeadKeyFromBytes(await core.deriveProofKey(k));
    const { publicKey: clientPub, privateKey: clientPriv } = await core.generateEcdhKeyPair();
    const challenge = core.unb64(params.challenge);
    const plain = new Uint8Array(challenge.length + clientPub.length);
    plain.set(challenge, 0);
    plain.set(clientPub, challenge.length);
    const nonce = core.randomBytes(core.NONCE_LEN);
    const proof = await core.aeadEncrypt(kp, nonce, plain);
    const lg = await httpJson(gw, '/login', {
      method: 'POST',
      json: {
        preSessionId: params.preSessionId,
        nonce: core.b64(nonce),
        proof: core.b64(proof),
        remember: true,
      },
    });
    assert.equal(lg.status, 200);
    assert.equal(lg.json.ok, true);
    assert.ok(typeof lg.json.r === 'string' && lg.json.r.length > 0, 'remember login carries r');
    const cookie = setCookieValue(lg.headers);
    assert.match(cookie, /Max-Age=7200/, 'cookie persists 2h');
    assert.match(cookie, /HttpOnly/);

    // 2) Kill every in-memory session (simulate gateway restart / expiry).
    const logoutAll = await httpJson(innerBase, '/api/remote-gateway/logout-all', { method: 'POST' });
    assert.equal(logoutAll.status, 200);

    // 3) POST /remote/refresh with the remembered r -> a brand-new main session
    // whose conf frame decrypts under Ks = deriveRefreshKey(rid, serverRandom).
    const rawR = core.unb64(lg.json.r);
    assert.equal(rawR.length, 88, 'R blob is 88 bytes');
    const rid = rawR.subarray(0, 32);
    const rf = await httpJson(gw, '/remote/refresh', { method: 'POST', json: { r: lg.json.r } });
    assert.equal(rf.status, 200);
    assert.equal(rf.json.ok, true);
    assert.equal(rf.json.cryptoOff, false);
    assert.ok(rf.json.sessionId && rf.json.salt && rf.json.frame, 'refresh response mirrors login shape');
    const ks = await core.deriveRefreshKey(rid, core.unb64(rf.json.salt));
    const dirs = await core.deriveDirectionKeys(ks);
    const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
    const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
    const conf = await core.decodeFrame(s2cKey, core.unb64(rf.json.frame));
    assert.equal(conf.dir, core.DIR_S2C);
    const cp = core.parsePayload(conf.payload);
    assert.equal(cp.t, 'conf');
    assert.equal(cp.sessionId, rf.json.sessionId, 'conf frame carries the new sessionId');
    const refreshCookie = setCookieValue(rf.headers);
    assert.match(refreshCookie, /Max-Age=7200/);

    // 4) The refreshed session drives the data plane.
    const sess = {
      sessionId: core.unb64(rf.json.sessionId),
      c2sKey,
      s2cKey,
      seq: { next: 0, take() { return this.next++; } },
    };
    const res = await rpcStatus(gw, sess, pingReq('refresh-rpc-1'));
    assert.equal(res.status, 200, 'refreshed session proxies business data');
  });

  test('remote gateway refuses settings-API mutations; read-only GET stays open', async () => {
    // The panel hides itself when remote, but the gateway must hard-refuse any
    // non-GET /api/remote-gateway/* from the remote path (double-guard).
    const put = await httpJson(gw, '/api/remote-gateway/config', {
      method: 'PUT',
      json: {},
    });
    assert.equal(put.status, 403);
    assert.equal(put.json.error, 'remote-mutations-disabled');

    const rot = await httpJson(gw, '/api/remote-gateway/token/rotate', { method: 'POST' });
    assert.equal(rot.status, 403);

    const disable = await httpJson(gw, '/api/remote-gateway/token/disable', { method: 'POST' });
    assert.equal(disable.status, 403);

    const logoutAll = await httpJson(gw, '/api/remote-gateway/logout-all', { method: 'POST' });
    assert.equal(logoutAll.status, 403);

    // read-only GETs still route through decideAuth (double-guard lets them
    // through; an unauthenticated remote client gets the normal 401, not 403).
    const st = await httpJson(gw, '/api/remote-gateway/state');
    assert.equal(st.status, 401, 'unauthenticated remote GET /state is denied by auth, not 403');
    const cfg = await httpJson(gw, '/api/remote-gateway/config');
    assert.equal(cfg.status, 401);
  });

  test('refresh failures: bad r -> 401; unknown verifier -> 401; POST-only route rejects GET', async () => {
    const bad = await httpJson(gw, '/remote/refresh', { method: 'POST', json: { r: 'garbage' } });
    assert.equal(bad.status, 401);
    assert.equal(bad.json.error, 'bad-refresh');
    const missing = await httpJson(gw, '/remote/refresh', { method: 'POST', json: {} });
    assert.equal(missing.status, 400);
    const get = await httpRequest(gw, '/remote/refresh');
    assert.equal(get.status, 404, 'GET /remote/refresh is not routed (asset 404)');
  });
});

// ---------------------------------------------------------------------------
// process-level hygiene: force-destroy any socket the suite left behind so the
// test runner can exit (upgrade sockets / half-open TCP are not covered by
// server.close()).
// ---------------------------------------------------------------------------
after(() => {
  for (const s of trackedSockets) {
    try {
      s.destroy();
    } catch {
      // already gone
    }
  }
  trackedSockets.clear();
  noKeepAgent.destroy();
});
