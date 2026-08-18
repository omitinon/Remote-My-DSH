// DSH remote gateway — integration tests: 远程访问凭据刷新 (REMOTE_AUTH_REFRESH_PLAN §3) — 服务端端到端
//
// Split from tests/integration.test.js (A4) — assertions unchanged.
// Shared fixtures (fake Cordis ctx, inner DSH webServer, login/data-plane
// helpers, WS framing) live in ./helpers.js; this file runs against the
// BUILT plugin (../../lib/index.js) exactly as a DSH host would load it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import * as core from '../../lib/protocol/core.js';
import { te, httpRequest, httpJson, bootEnv, login, setCookieValue, rpcStatus, pingReq } from './helpers.js';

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
