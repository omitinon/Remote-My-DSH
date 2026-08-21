// DSH remote gateway — integration tests: tokenLifetime: 'once' — first login rotates the token; session survives
//
// Split from tests/integration.test.js (A4) — assertions unchanged.
// Shared fixtures (fake Cordis ctx, inner DSH webServer, login/data-plane
// helpers, WS framing) live in ./helpers.js; this file runs against the
// BUILT plugin (../../lib/index.js) exactly as a DSH host would load it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import { httpJson, bootEnv, login, sessionFromLogin, decryptLoginRefreshEnvelope, rpcStatus, pingReq } from './helpers.js';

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
    const envelope = await decryptLoginRefreshEnvelope(lg, s);
    const r = envelope.refresh;
    assert.equal(Object.hasOwn(lg.res.json, 'r'), false, 'remember login JSON omits complete R');
    assert.ok(typeof r === 'string' && r.length > 0, 'remember envelope decrypted an R');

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
    assert.equal(rf.json.error, 'device-proof-required', 'complete R is rejected before any anonymous refresh lookup');
  });
});
