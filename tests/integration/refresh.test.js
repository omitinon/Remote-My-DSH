// DSH remote gateway — integration tests: 远程访问凭据刷新 (REMOTE_AUTH_REFRESH_PLAN §3) — 服务端端到端
//
// Split from tests/integration.test.js (A4) — assertions unchanged.
// Shared fixtures (fake Cordis ctx, inner DSH webServer, login/data-plane
// helpers, WS framing) live in ./helpers.js; this file runs against the
// BUILT plugin (../../lib/index.js) exactly as a DSH host would load it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import * as core from '../../lib/protocol/core.js';
import { te, httpRequest, httpJson, bootEnv, login, setCookieValue, rpcStatus, pingReq, rpcJson, apiReq } from './helpers.js';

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
    assert.equal(lg.json.devicePub, '', 'login response carries an empty devicePub pending marker');
    const cookie = setCookieValue(lg.headers);
    assert.match(cookie, /Max-Age=7200/, 'cookie persists 2h');
    assert.match(cookie, /HttpOnly/);

    // 2) Bind the device public key through the authenticated control layer.
    //    The login session drives an /api/rpc register-device frame carrying a
    //    rid-possession proof (审查修复 F4) — mirroring src/web/login.js.
    const ss = await core.ecdhSecret(clientPriv, core.unb64(params.serverPub));
    const ks = await core.deriveSessionKey(k, ss, core.unb64(lg.json.salt));
    const dirs = await core.deriveDirectionKeys(ks);
    const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
    const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
    const conf = await core.decodeFrame(s2cKey, core.unb64(lg.json.frame));
    const sess = {
      sessionId: core.unb64(lg.json.sessionId),
      c2sKey,
      s2cKey,
      seq: { next: conf.seq + 1, take() { return this.next++; } },
    };
    const devPair = await core.generateEcdhKeyPair();
    const devicePubB64 = core.b64(devPair.publicKey);
    const rawR = core.unb64(lg.json.r);
    const rid = rawR.subarray(0, 32);
    const rpKp = await core.aeadKeyFromBytes(await core.deriveRidProofKey(rid));
    const rpNonce = core.randomBytes(core.NONCE_LEN);
    const rpCt = await core.aeadEncrypt(
      rpKp,
      rpNonce,
      core.encodeRidProofPlain({ op: 'rid-proof', version: core.PROTOCOL_VERSION, deviceId: lg.json.deviceId }),
    );
    const rpBody = new Uint8Array(rpNonce.length + rpCt.length);
    rpBody.set(rpNonce, 0);
    rpBody.set(rpCt, rpNonce.length);
    const reg = await rpcJson(gw, sess, apiReq(
      'reg-device',
      '/remote/register-device',
      { deviceId: lg.json.deviceId, devicePub: devicePubB64, ridProof: core.b64(rpBody) },
    ));
    assert.equal(reg.status, 200, 'register-device control frame accepted');
    assert.equal(reg.body.ok, true, 'registered ok');

    // 3) Kill every in-memory session (simulate gateway restart / expiry).
    const logoutAll = await httpJson(innerBase, '/api/remote-gateway/logout-all', { method: 'POST' });
    assert.equal(logoutAll.status, 200);

    // 4) POST /remote/refresh with the remembered r -> a brand-new main session
    // whose conf frame decrypts under Ks = deriveRefreshKey(rid, serverRandom).
    assert.equal(rawR.length, 88, 'R blob is 88 bytes');
    const rf = await httpJson(gw, '/remote/refresh', { method: 'POST', json: { r: lg.json.r } });
    assert.equal(rf.status, 200);
    assert.equal(rf.json.ok, true);
    assert.equal(rf.json.cryptoOff, false);
    assert.ok(rf.json.sessionId && rf.json.salt && rf.json.frame, 'refresh response mirrors login shape');
    const ksRefresh = await core.deriveRefreshKey(rid, core.unb64(rf.json.salt));
    const rfDirs = await core.deriveDirectionKeys(ksRefresh);
    const rfS2cKey = await core.aeadKeyFromBytes(rfDirs.s2c);
    const rfC2sKey = await core.aeadKeyFromBytes(rfDirs.c2s);
    const rfConf = await core.decodeFrame(rfS2cKey, core.unb64(rf.json.frame));
    assert.equal(rfConf.dir, core.DIR_S2C);
    const rfp = core.parsePayload(rfConf.payload);
    assert.equal(rfp.t, 'conf');
    assert.equal(rfp.sessionId, rf.json.sessionId, 'conf frame carries the new sessionId');
    const refreshCookie = setCookieValue(rf.headers);
    assert.match(refreshCookie, /Max-Age=7200/);

    // 5) The refreshed session drives the data plane.
    const rfsess = {
      sessionId: core.unb64(rf.json.sessionId),
      c2sKey: rfC2sKey,
      s2cKey: rfS2cKey,
      seq: { next: 0, take() { return this.next++; } },
    };
    const res = await rpcStatus(gw, rfsess, pingReq('refresh-rpc-1'));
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
    // The AEAD control-layer refresh shape (②) is removed — a bare anonymous
    // { deviceId, r, nonce, refreshProof } must NOT mint a session (审查修复 F2).
    const removed = await httpJson(gw, '/remote/refresh', {
      method: 'POST',
      json: { deviceId: 'any-device', r: 'AAAA', nonce: 'x'.repeat(16), refreshProof: 'y'.repeat(40) },
    });
    assert.notEqual(removed.status, 200, 'the ② shape never mints a session');
  });
});
