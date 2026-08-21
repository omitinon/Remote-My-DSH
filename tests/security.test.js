// DSH remote-my-dsh — security regression tests (B1/M1/M2/M3/M4 + m1).
//
// Runs against the BUILT plugin (../lib/index.js), exactly like
// tests/integration.test.js: a fake Cordis ctx + a real inner node:http server
// on 127.0.0.1, a temp $DSH_HOME profile, real ports, and tracked sockets that
// are force-destroyed after the suite so `node --test` can exit.
//
// Covered attacker surfaces:
//   B1  a remote anonymous WS client declares a huge frame length -> the socket
//       is closed with a protocol error and the process survives (no uncaught
//       exception escaping the data handler).
//   M1  an /api/rpc body for an unknown session is rejected with 401 from the
//       21-byte header WITHOUT draining the (potentially huge) ciphertext.
//   M2  /api/rpc/<suffix> is denied (never plaintext-forwarded to the inner
//       layer) in both crypto modes.
//   M3  /remote/resume throttling: an invalid sessionId floods get a 429 with
//       Retry-After; a valid session still resumes (happy path preserved).
//   M4  an inner multi Set-Cookie response reaches the client as separate
//       cookies through both the plaintext proxy and the AEAD frame path.
//   m1  GET /remote/login-params is capped by a per-IP window (429 + Retry-
//       After distinct from the challenge-table-full 429).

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
import { MAX_FRAME_BODY_BYTES } from '../lib/server/proxy-util.js';

const te = new TextEncoder();
const td = new TextDecoder();
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const TEST_ITERATIONS = 300_000; // >= PBKDF2_ITERATIONS_MIN (v9 floor), fast enough for CI

const trackedSockets = new Set();
const noKeepAgent = new http.Agent({ keepAlive: false });

function trackSocket(socket) {
  trackedSockets.add(socket);
  socket.once('close', () => trackedSockets.delete(socket));
  socket.once('error', () => {});
  return socket;
}

// --- small HTTP / port helpers ----------------------------------------------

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

/** Send `bytes` to /api/rpc while DECLARING a `declaredLen` content-length.
 * Resolves with the response status (errors after a response are tolerated —
 * the gateway tears such connections down). */
function rpcPartial(gw, declaredLen, bytes) {
  return new Promise((resolve) => {
    const u = new URL('/api/rpc', gw);
    let status = 0;
    const req = http.request(
      {
        host: u.hostname,
        port: Number(u.port),
        path: u.pathname,
        method: 'POST',
        headers: { 'content-length': String(declaredLen), 'content-type': 'application/octet-stream' },
        agent: noKeepAgent,
      },
      (res) => {
        status = res.statusCode ?? 0;
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status, body: Buffer.concat(chunks).toString('utf8') }));
      },
    );
    req.on('error', () => {
      // Connection reset after a (already-seen) response is expected for the
      // un-drained body the gateway refuses to read.
      if (status > 0) resolve({ status, body: '' });
    });
    req.write(bytes);
    req.end();
  });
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

// --- fixture: fake Cordis ctx + real inner webServer -------------------------

async function startInnerServer() {
  const routes = [];
  const rec = { requests: [] };
  const server = http.createServer((req, res) => {
    const pathname = new URL(req.url ?? '/', 'http://x').pathname;
    rec.requests.push({ path: req.url ?? '/', host: req.headers.host, method: req.method });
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
    if (pathname === '/multi-cookie') {
      // An inner endpoint answering with TWO Set-Cookie headers (M4).
      res.writeHead(200, {
        'content-type': 'text/plain; charset=utf-8',
        'set-cookie': ['gateway_a=1; Path=/; HttpOnly', 'gateway_b=2; Path=/; SameSite=Strict'],
      });
      res.end('multi-cookie ok');
      return;
    }
    if (pathname === '/' ) {
      const body = Buffer.from('<html><body>inner dsh</body></html>', 'utf8');
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-length': String(body.length) });
      res.end(body);
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('inner 404');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    server,
    port: server.address().port,
    routes,
    rec,
    close: () =>
      new Promise((resolve) => {
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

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

async function bootEnv({ crypto: cryptoMode = 'on', extra = {} } = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-gateway-sec-'));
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
    close: async () => {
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

// --- browser-side login + data-plane protocol (mirror of integration.test.js) -

async function login(gwBase, token) {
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
    json: { preSessionId: params.preSessionId, nonce: core.b64(nonce), proof: core.b64(proof) },
  });
  return { params, res, clientPriv, k, nonce, proof };
}

function setCookieValue(headers) {
  const raw = Array.isArray(headers['set-cookie']) ? headers['set-cookie'][0] : headers['set-cookie'];
  assert.ok(typeof raw === 'string', 'set-cookie present');
  return raw;
}

async function sessionFromLogin(lg) {
  const res = lg.res;
  const cookie = setCookieValue(res.headers);
  if (res.json.cryptoOff === true) {
    return {
      cryptoOff: true,
      cookieValue: cookie.split(';')[0].trim(),
      cookie,
    };
  }
  assert.equal(res.status, 200, 'crypto:on login accepted');
  const ss = await core.ecdhSecret(lg.clientPriv, core.unb64(lg.params.serverPub));
  const ks = await core.deriveSessionKey(lg.k, ss, core.unb64(res.json.salt));
  const dirs = await core.deriveDirectionKeys(ks);
  const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
  const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
  const conf = await core.decodeFrame(s2cKey, core.unb64(res.json.frame));
  assert.equal(conf.dir, core.DIR_S2C, 'conf frame is s2c');
  const p = core.parsePayload(conf.payload);
  assert.equal(p.t, 'conf');
  assert.equal(p.sessionId, res.json.sessionId, 'conf frame carries the sessionId');
  return {
    cryptoOff: false,
    sessionId: core.unb64(res.json.sessionId),
    sessionIdB64: res.json.sessionId,
    ks,
    c2sKey,
    s2cKey,
    seq: { next: 0, take() { return this.next++; } },
    cookieValue: cookie.split(';')[0].trim(),
  };
}

/**
 * Two-phase resume helper (REMOTE_PASSIVE_MITM_PLAN §6): phase one requests a
 * one-shot challenge bound to (sessionId, tabNonce); phase two submits an AEAD
 * proof under Kp_resume = HKDF(Ks, info='remote-my-dsh-resume-proof-v1') binding
 * op/version/sessionId/tabNonce/challenge/serverRandom. Returns both request
 * results plus the raw challenge so tests can forge replay/binding cases.
 *
 * opts:
 *   wrongProofKey        sign with the login proof key instead of Kp_resume (MAC fail)
 *   wrongOp              bind a different op-domain ('refresh') into the plaintext
 *   submitDifferentTabNonce  phase-two request carries a different tabNonce than the
 *                            challenge was minted for (binding mismatch -> no-challenge)
 *   proofDifferentTabNonce   phase-two proof plaintext binds a different tabNonce
 *                            than the challenge (plaintext mismatch -> bad-proof)
 */
async function resumeProof(gwBase, sess, opts = {}) {
  const tabNonce = core.randomBytes(32);
  const tabNonceB64 = core.b64(tabNonce);
  const ch = await httpJson(gwBase, '/remote/resume', {
    method: 'POST',
    json: { sessionId: sess.sessionIdB64, tabNonce: tabNonceB64 },
  });
  if (ch.status !== 200) return { challengeReq: ch };
  const challenge = ch.json.challenge;
  const serverRandom = ch.json.serverRandom;
  const submitTabNonceB64 = opts.submitDifferentTabNonce ? core.b64(core.randomBytes(32)) : tabNonceB64;
  const proofTabNonceB64 = opts.proofDifferentTabNonce ? core.b64(core.randomBytes(32)) : tabNonceB64;
  const proofOp = opts.wrongOp ? 'refresh' : 'resume';
  const kpRaw = opts.wrongProofKey
    ? await core.deriveProofKey(sess.ks)
    : await core.deriveResumeProofKey(sess.ks);
  const kp = await core.aeadKeyFromBytes(kpRaw);
  const proofNonce = core.randomBytes(core.NONCE_LEN);
  const plain = core.encodeResumeProofPlain({
    op: proofOp,
    version: core.PROTOCOL_VERSION,
    sessionId: sess.sessionIdB64,
    tabNonce: proofTabNonceB64,
    challenge,
    serverRandom,
  });
  const proof = await core.aeadEncrypt(kp, proofNonce, plain);
  const r = await httpJson(gwBase, '/remote/resume', {
    method: 'POST',
    json: {
      sessionId: sess.sessionIdB64,
      tabNonce: submitTabNonceB64,
      challenge,
      nonce: core.b64(proofNonce),
      proof: core.b64(proof),
    },
  });
  return { challengeReq: ch, proofReq: r, challenge, serverRandom };
}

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

async function decodeStream(sess, buf) {
  const out = [];
  for (const raw of parseStream(buf)) {
    const d = await core.decodeFrame(sess.s2cKey, raw);
    if (d.dir !== core.DIR_S2C) continue;
    out.push({ seq: d.seq, payload: core.parsePayload(d.payload) });
  }
  return out;
}

// --- WS framing + raw TCP WS client (B1 hostile frame test) ------------------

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
function connectWs(port, pathname) {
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
  const messages = () =>
    new Promise((resolve) => {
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
        'Sec-WebSocket-Version: 13\r\n\r\n',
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
    rawWrite(bytes) {
      socket.write(bytes);
    },
    messages,
    destroy() {
      socket.destroy();
    },
  };
}

// ===========================================================================
// B1: oversized WS frame length -> connection closed, process survives
// ===========================================================================

describe('B1 超长 WS 帧长度场 (wsutil)', () => {
  let env;
  let gw;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('a frame declaring a multi-GB length is closed with a protocol error; the gateway keeps serving', async () => {
    const ws = connectWs(env.gwPort, '/api/rpc');
    const hs = await raceTimeout(ws.handshake, 4000);
    assert.ok(hs && hs.status.startsWith('HTTP/1.1 101'), `upgrade accepted (${hs && hs.status})`);

    // Craft a masked binary frame header declaring a 4GiB payload. Exactly 10
    // header bytes go out — far more than the gateway's frame-size cap, and
    // more than the old 0x7fffffff overflow guard would tolerate.
    const header = Buffer.alloc(10);
    header[0] = 0x82; // FIN + binary
    header[1] = 0x80 | 0x7f; // masked + 64-bit length
    header.writeBigUInt64BE(BigInt('4294967296'), 2);
    ws.rawWrite(header);

    // The gateway must close with a protocol-error close frame / tear-down —
    // NOT crash the process with an uncaught exception in the data handler.
    const m = await raceTimeout(ws.messages(), 4000);
    assert.ok(m, 'connection is closed after the oversized frame');
    ws.destroy();

    // Process liveness: the same gateway still answers a fresh request.
    const probe = await httpJson(gw, '/remote/login-params');
    assert.equal(probe.status, 200, 'gateway survived the hostile frame');
  });
});

// ===========================================================================
// M1: /api/rpc authorisation happens on the 21-byte header, before the body
// ===========================================================================

describe('M1 /api/rpc 头先鉴权（不读大 body）', () => {
  let env;
  let gw;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('unknown session -> 401 from the header alone, without draining a declared 1GiB body', async () => {
    // 21 bytes of a plausible frame header for a NON-EXISTENT session, with an
    // HTTP content-length claiming 1GiB of ciphertext.
    const header = Buffer.alloc(core.HEADER_LEN);
    core.randomBytes(core.SESSION_ID_LEN).forEach((b, i) => (header[i] = b));
    header[core.SESSION_ID_LEN] = core.DIR_C2S;
    const r = await rpcPartial(gw, 1024 * 1024 * 1024, header);
    assert.equal(r.status, 401, 'unknown session rejected before the body is read');
    // The inner server saw nothing — the gateway never treated this as a
    // proxied request.
    assert.equal(
      env.inner.rec.requests.some((x) => String(x.path).startsWith('/api/rpc')),
      false,
      'no /api/rpc request reached the inner server',
    );
  });

  test('known session -> 413 when the header chunk already overflows the body cap', async () => {
    const lg = await login(gw, env.token);
    const sess = await sessionFromLogin(lg);
    const header = Buffer.alloc(core.HEADER_LEN);
    Buffer.from(sess.sessionId).copy(header, 0);
    header[core.SESSION_ID_LEN] = core.DIR_C2S;
    const overflow = Buffer.alloc(MAX_FRAME_BODY_BYTES - core.HEADER_LEN + 1);
    const r = await rpcPartial(gw, header.length + overflow.length, Buffer.concat([header, overflow]));
    assert.equal(r.status, 413, 'initial overflow is rejected before waiting for end');
    assert.equal(r.body, 'request body too large');
  });
});

// ===========================================================================
// M2: /api/rpc/<suffix> is never plaintext-proxied
// ===========================================================================

describe('M2 /api/rpc/* 前缀一律拒绝', () => {
  test('crypto:on — unauthenticated GET /api/rpc/anything -> 401, never proxied', async () => {
    const env = await bootEnv({ crypto: 'on' });
    try {
      const gw = `http://127.0.0.1:${env.gwPort}`;
      const r = await httpRequest(gw, '/api/rpc/whatever');
      assert.equal(r.status, 401);
      assert.deepEqual(JSON.parse(r.body.toString('utf8')), { ok: false, error: 'unauthorized' });
      assert.equal(
        env.inner.rec.requests.some((x) => String(x.path).startsWith('/api/rpc')),
        false,
        'inner server never saw the /api/rpc/* request',
      );
    } finally {
      await env.close();
    }
  });

  test('crypto:off — unauthenticated GET /api/rpc/foo -> 401, never proxied', async () => {
    const env = await bootEnv({ crypto: 'off' });
    try {
      const gw = `http://127.0.0.1:${env.gwPort}`;
      const r = await httpRequest(gw, '/api/rpc/foo');
      assert.equal(r.status, 401);
      assert.equal(
        env.inner.rec.requests.some((x) => String(x.path).startsWith('/api/rpc')),
        false,
        'inner server never saw the /api/rpc/* request',
      );
    } finally {
      await env.close();
    }
  });
});

// ===========================================================================
// H1: exact /api/rpc is never a plaintext proxy when crypto is off
// ===========================================================================

describe('H1 crypto:off 精确 /api/rpc 禁止明文代理', () => {
  test('GET/POST with no, forged, and valid cookies all deny before inner', async () => {
    const env = await bootEnv({ crypto: 'off' });
    try {
      const gw = `http://127.0.0.1:${env.gwPort}`;
      const loginResult = await login(gw, env.token);
      assert.equal(loginResult.res.status, 200);
      const validCookie = (await sessionFromLogin(loginResult)).cookieValue;
      const cases = [
        {},
        { headers: { cookie: 'remote_my_dsh_session=forged' } },
        { headers: { cookie: validCookie } },
      ];
      for (const method of ['GET', 'POST']) {
        for (const opts of cases) {
          const r = await httpRequest(gw, '/api/rpc', {
            method,
            ...opts,
            ...(method === 'POST' ? { body: 'plaintext rpc attempt' } : {}),
          });
          assert.equal(r.status, 401, `${method} /api/rpc must deny regardless of cookie`);
        }
      }
      assert.equal(
        env.inner.rec.requests.some((x) => new URL(x.path, 'http://inner').pathname === '/api/rpc'),
        false,
        'exact /api/rpc never reached the inner server',
      );
    } finally {
      await env.close();
    }
  });
});

// ===========================================================================
// M4: multi Set-Cookie survives both proxy paths
// ===========================================================================

describe('M4 多 Set-Cookie 透传', () => {
  test('crypto:off plaintext proxy keeps both cookies as separate header values', async () => {
    const env = await bootEnv({ crypto: 'off' });
    try {
      const gw = `http://127.0.0.1:${env.gwPort}`;
      const lg = await login(gw, env.token);
      assert.equal(lg.res.status, 200);
      const s = await sessionFromLogin(lg);
      const r = await httpRequest(gw, '/multi-cookie', { headers: { cookie: s.cookieValue } });
      assert.equal(r.status, 200);
      assert.ok(Array.isArray(r.headers['set-cookie']), 'set-cookie is a multi-value header');
      assert.equal(r.headers['set-cookie'].length, 2);
      assert.ok(r.headers['set-cookie'][0].startsWith('gateway_a='), `cookie #1 (${r.headers['set-cookie'][0]})`);
      assert.ok(r.headers['set-cookie'][1].startsWith('gateway_b='), `cookie #2 (${r.headers['set-cookie'][1]})`);
    } finally {
      await env.close();
    }
  });

  test('crypto:on AEAD path carries both cookies in the res-frame headers', async () => {
    const env = await bootEnv({ crypto: 'on' });
    try {
      const gw = `http://127.0.0.1:${env.gwPort}`;
      const lg = await login(gw, env.token);
      const s = await sessionFromLogin(lg);
      const res = await rpcFrame(gw, s, {
        t: 'req',
        v: 1,
        rpcId: 'sec-m4',
        method: 'GET',
        path: '/multi-cookie',
        headers: {},
      });
      assert.equal(res.status, 200);
      const decoded = await decodeStream(s, res.body);
      const first = decoded.find((x) => x.payload.t === 'res');
      assert.ok(first, 'response carries a res frame');
      const cookies = first.payload.headers?.['set-cookie'];
      assert.ok(Array.isArray(cookies) && cookies.length === 2, 'res frame carries 2 set-cookie entries');
      assert.ok(cookies[0].startsWith('gateway_a='), `cookie #1 (${cookies[0]})`);
      assert.ok(cookies[1].startsWith('gateway_b='), `cookie #2 (${cookies[1]})`);
      // What the browser-side transport rebuilds from the frame: an array
      // entry is ONE cookie per item (Node's undici joins array-valued
      // object-init, a known deviation from the WHATWG spec — browsers run
      // the spec algorithm and append each item, so both cookies survive).
      if (typeof Headers === 'function' && typeof Headers.prototype.getSetCookie === 'function') {
        const h = new Headers();
        for (const c of cookies) h.append('set-cookie', c);
        assert.equal(h.getSetCookie().length, 2);
      }
    } finally {
      await env.close();
    }
  });
});

// ===========================================================================
// M3: /remote/resume throttling + session-table capacity cap
// ===========================================================================

describe('M3 /remote/resume 限流', () => {
  let env;
  let gw;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('a valid session still resumes (happy path preserved, two-phase proof)', async () => {
    const lg = await login(gw, env.token);
    assert.equal(lg.res.status, 200);
    const sess = await sessionFromLogin(lg);
    assert.ok(sess.ks, 'crypto:on session has Ks to sign the resume proof');
    const { challengeReq, proofReq, challenge, serverRandom } = await resumeProof(gw, sess);
    assert.equal(challengeReq.status, 200);
    assert.equal(challengeReq.json.ok, true);
    assert.ok(challenge && serverRandom, 'phase one returns challenge + serverRandom');
    assert.equal(challengeReq.json.challengeTtlMs, 60_000, 'challenge TTL is the configured 60s');
    assert.equal(proofReq.status, 200);
    assert.equal(proofReq.json.ok, true);
    assert.ok(proofReq.json.tabSessionId && proofReq.json.frame && proofReq.json.serverRandom, 'resume response complete');
  });

  test('resume proof: no-session / no-challenge / bad-proof are distinct 401s', async () => {
    // 1) unknown session -> no-session (phase one). An unknown session carries
    //    a fresh random sessionId so its backoff key is never shared.
    const unknown = await httpJson(gw, '/remote/resume', {
      method: 'POST',
      json: { sessionId: core.b64(core.randomBytes(core.SESSION_ID_LEN)), tabNonce: core.b64(core.randomBytes(32)) },
    });
    assert.equal(unknown.status, 401);
    assert.equal(unknown.json.error, 'no-session');

    // 2) wrong proof key -> bad-proof. Each scenario uses its OWN login (its
    //    own sessionId -> its own backoff key) so a failed attempt on one
    //    scenario can never throttle the next one.
    const loginBadKey = await login(gw, env.token);
    const sessBadKey = await sessionFromLogin(loginBadKey);
    const wrongKey = await resumeProof(gw, sessBadKey, { wrongProofKey: true });
    assert.equal(wrongKey.proofReq.status, 401);
    assert.equal(wrongKey.proofReq.json.error, 'bad-proof');

    // 3) cross-op proof -> bad-proof (proof plaintext mismatch).
    const loginWrongOp = await login(gw, env.token);
    const sessWrongOp = await sessionFromLogin(loginWrongOp);
    const wrongOp = await resumeProof(gw, sessWrongOp, { wrongOp: true });
    assert.equal(wrongOp.proofReq.status, 401);
    assert.equal(wrongOp.proofReq.json.error, 'bad-proof');

    // 4) proof plaintext binds a different tabNonce than the challenge -> bad-proof.
    const loginWrongPlain = await login(gw, env.token);
    const sessWrongPlain = await sessionFromLogin(loginWrongPlain);
    const wrongPlainTab = await resumeProof(gw, sessWrongPlain, { proofDifferentTabNonce: true });
    assert.equal(wrongPlainTab.proofReq.status, 401);
    assert.equal(wrongPlainTab.proofReq.json.error, 'bad-proof');

    // 5) phase-two request carries a different tabNonce than the challenge was
    //    minted for -> the challenge binding mismatch reads as no-challenge.
    const loginWrongSubmit = await login(gw, env.token);
    const sessWrongSubmit = await sessionFromLogin(loginWrongSubmit);
    const wrongSubmitTab = await resumeProof(gw, sessWrongSubmit, { submitDifferentTabNonce: true });
    assert.equal(wrongSubmitTab.proofReq.status, 401);
    assert.equal(wrongSubmitTab.proofReq.json.error, 'no-challenge');

    // 6) a correct proof succeeds.
    const loginGood = await login(gw, env.token);
    const sessGood = await sessionFromLogin(loginGood);
    const good = await resumeProof(gw, sessGood);
    assert.equal(good.proofReq.status, 200);
    assert.ok(good.proofReq.json.tabSessionId, 'a correct Ks proof creates a tab session');
  });

  test('resume challenge is one-shot: a consumed challenge cannot mint a second tab session', async () => {
    const lg = await login(gw, env.token);
    assert.equal(lg.res.status, 200);
    const sess = await sessionFromLogin(lg);
    const tabNonce = core.randomBytes(32);
    const tabNonceB64 = core.b64(tabNonce);
    const ch = await httpJson(gw, '/remote/resume', {
      method: 'POST',
      json: { sessionId: sess.sessionIdB64, tabNonce: tabNonceB64 },
    });
    assert.equal(ch.status, 200);
    const { challenge, serverRandom } = ch.json;
    const kp = await core.aeadKeyFromBytes(await core.deriveResumeProofKey(sess.ks));
    const sign = async () => {
      const proofNonce = core.randomBytes(core.NONCE_LEN);
      const proof = await core.aeadEncrypt(
        kp,
        proofNonce,
        core.encodeResumeProofPlain({
          op: 'resume',
          version: core.PROTOCOL_VERSION,
          sessionId: sess.sessionIdB64,
          tabNonce: tabNonceB64,
          challenge,
          serverRandom,
        }),
      );
      return httpJson(gw, '/remote/resume', {
        method: 'POST',
        json: { sessionId: sess.sessionIdB64, tabNonce: tabNonceB64, challenge, nonce: core.b64(proofNonce), proof: core.b64(proof) },
      });
    };
    const first = await sign();
    assert.equal(first.status, 200, 'first use of the challenge succeeds');
    assert.ok(first.json.tabSessionId);
    // Replay the SAME challenge + proof — one-shot consumption must refuse it.
    const replay = await sign();
    assert.equal(replay.status, 401);
    assert.equal(replay.json.error, 'no-challenge', 'a replayed challenge reads as no-challenge');
  });

  test('repeated resume with an unknown sessionId is throttled to 429 + Retry-After', async () => {
    const badId = core.b64(core.randomBytes(core.SESSION_ID_LEN));
    let saw401 = false;
    let saw429 = false;
    for (let i = 0; i < 5; i++) {
      const r = await httpJson(gw, '/remote/resume', {
        method: 'POST',
        json: { sessionId: badId, tabNonce: core.b64(core.randomBytes(32)) },
      });
      if (r.status === 429) {
        saw429 = true;
        assert.equal(r.json.error, 'rate-limited');
        assert.ok(Number(r.headers['retry-after']) >= 1, 'retry-after header present');
        break;
      }
      if (r.status === 401) saw401 = true;
      await sleep(5);
    }
    assert.ok(saw401, 'first attempt against an unknown session is a 401');
    assert.ok(saw429, 'rapid repeat attempts hit the resume rate limit');
  });
});

// ===========================================================================
// m1: GET /remote/login-params per-IP quota
// ===========================================================================

describe('m1 /remote/login-params 每 IP 轻限流', () => {
  let env;
  let gw;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('bursts beyond the per-IP window get a 429 with Retry-After (distinct from challenge-table-full)', async () => {
    let saw200 = false;
    let saw429 = false;
    // 60 pulls are allowed per 60s window; 75 guaranteed to break past it.
    for (let i = 0; i < 75; i++) {
      const r = await httpJson(gw, '/remote/login-params');
      if (r.status === 200) saw200 = true;
      if (r.status === 429) {
        saw429 = true;
        assert.equal(r.json.error, 'rate-limited');
        assert.ok(Number(r.headers['retry-after']) >= 1, 'retry-after header present');
        break;
      }
    }
    assert.ok(saw200, 'the first pulls are served normally');
    assert.ok(saw429, 'the burst is eventually limited with 429');
  });
});

// --- process hygiene --------------------------------------------------------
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