// DSH remote-my-dsh — integration tests: crypto:on 登录闭环与数据面 (PLAN §9 组2/组4)
//
// Split from tests/integration.test.js (A4) — assertions unchanged.
// Shared fixtures (fake Cordis ctx, inner DSH webServer, login/data-plane
// helpers, WS framing) live in ./helpers.js; this file runs against the
// BUILT plugin (../../lib/index.js) exactly as a DSH host would load it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import * as core from '../../lib/protocol/core.js';
import fs from 'node:fs';
import path from 'node:path';
import { td, httpRequest, httpJson, raceTimeout, trackedSockets, noKeepAgent, bootEnv, login, sessionFromLogin, rpcFrame, decodeStream, pingReq, apiReq, rpcJson, connectWs, nextWsPayload } from './helpers.js';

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

  test('non-GET /remote/login-params returns 405 without consuming challenge quota', async () => {
    const r = await httpJson(gw, '/remote/login-params', { method: 'POST', json: {} });
    assert.equal(r.status, 405);
    assert.equal(r.headers.allow, 'GET');
    const get = await httpJson(gw, '/remote/login-params');
    assert.equal(get.status, 200);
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

  test('special-character token (+/=) completes login-params, PBKDF2/proof, and POST /login', async () => {
    const token = 'integration+token/with=markers';
    const specialEnv = await bootEnv({
      crypto: 'on',
      extra: { token, iterations: 300_000 },
    });
    try {
      const specialGw = `http://127.0.0.1:${specialEnv.gwPort}`;
      const params = await httpJson(specialGw, '/remote/login-params');
      assert.equal(params.status, 200);
      assert.equal(params.json.iterations, 300_000);

      // login() performs the browser-equivalent PBKDF2, proof-key derivation,
      // ECDH proof, and real POST /login against this isolated temp profile.
      const lg = await login(specialGw, token);
      assert.equal(lg.res.status, 200);
      assert.equal(lg.res.json.ok, true);
      assert.equal(lg.res.json.cryptoOff, false);
      await sessionFromLogin(lg);
    } finally {
      await specialEnv.close();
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

  test('framed inner transport errors use a stable public message and retain server diagnostics', async () => {
    const carrier = await rpcFrame(gw, session, pingReq('proxy-request-error-1', '/api/proxy-request-error'));
    assert.equal(carrier.status, 200);
    const frames = await decodeStream(session, carrier.body);
    const frame = frames.find((item) => item.payload.t === 'res');
    assert.ok(frame, 'framed error carries a response envelope');
    assert.equal(frame.payload.status, 502);
    assert.ok(frame.payload.body, 'framed error carries a response body');
    const publicBody = td.decode(core.unb64(frame.payload.body));
    assert.equal(publicBody, 'bad gateway');
    assert.equal(publicBody.includes('inner secret request detail'), false);

    const auditPath = path.join(env.home, 'profiles', 'web', 'remote-audit.log');
    const records = fs.readFileSync(auditPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    const diagnostic = records.find((entry) => entry.event === 'frame-error' && entry.reason === 'inner-request');
    assert.ok(diagnostic, 'inner request error was audited');
    assert.equal(typeof diagnostic.error, 'string');
    assert.ok(diagnostic.error.length > 0);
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
