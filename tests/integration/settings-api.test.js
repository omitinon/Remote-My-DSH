// DSH remote-my-dsh — integration tests: 设置面板 API (PLAN §9 组6 / §4.6)
//
// Split from tests/integration.test.js (A4) — assertions unchanged.
// Shared fixtures (fake Cordis ctx, inner DSH webServer, login/data-plane
// helpers, WS framing) live in ./helpers.js; this file runs against the
// BUILT plugin (../../lib/index.js) exactly as a DSH host would load it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { X509Certificate } from 'node:crypto';
import {
  httpJson,
  httpRequest,
  waitFor,
  connectRejected,
  bootEnv,
  login,
  sessionFromLogin,
  decryptLoginRefreshEnvelope,
  registerDevice,
  deviceProofRefresh,
  rpcStatus,
  pingReq,
} from './helpers.js';
import { SettingsApi } from '../../lib/server/settings-api.js';

// §9 组6 / §4.6: 设置面板 API
// ===========================================================================

test('settings readBody rejects aborted requests and removes stream listeners', async () => {
  const api = new SettingsApi({});
  const req = new EventEmitter();
  req.complete = false;
  const pending = api.readBody(req, 1024);
  assert.equal(req.listenerCount('data'), 1);
  req.emit('aborted');
  await assert.rejects(pending, { message: 'request aborted' });
  assert.equal(req.listenerCount('data'), 0);
  assert.equal(req.listenerCount('end'), 0);
  assert.equal(req.listenerCount('error'), 0);
  assert.equal(req.listenerCount('aborted'), 0);
  assert.equal(req.listenerCount('close'), 0);
});

test('settings readBody treats an incomplete close as an aborted request', async () => {
  const api = new SettingsApi({});
  const req = new EventEmitter();
  req.complete = false;
  const pending = api.readBody(req, 1024);
  req.emit('close');
  await assert.rejects(pending, { message: 'request aborted' });
  assert.equal(req.listenerCount('close'), 0);
});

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

  test('GET /api/remote-my-dsh/state is reachable directly on loopback (trusted)', async () => {
    const r = await httpJson(innerBase, '/api/remote-my-dsh/state');
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.enabled, true);
    assert.equal(r.json.listening, true);
    assert.equal(r.json.token, env.token, 'token exposed on the loopback endpoint');
    assert.match(String(r.json.listeningAddress), /^127\.0\.0\.1:\d+$/);
  });

  test('GET /api/remote-my-dsh/tls/ca rejects non-auto TLS', async () => {
    const r = await httpRequest(innerBase, '/api/remote-my-dsh/tls/ca');
    assert.equal(r.status, 409);
    assert.match(r.body.toString('utf8'), /CA download requires tls:auto/);
  });

  test('GET /api/remote-my-dsh/tls/ca returns matching auto CA and repairs missing material', async () => {
    const sub = await bootEnv({ crypto: 'on', extra: { tls: 'auto' } });
    try {
      const profile = path.join(sub.home, 'profiles', 'web');
      const tls = path.join(profile, 'tls');
      const first = await httpRequest(`http://127.0.0.1:${sub.inner.port}`, '/api/remote-my-dsh/tls/ca');
      assert.equal(first.status, 200);
      assert.equal(first.headers['content-type'], 'application/x-pem-file');
      assert.match(String(first.headers['content-disposition']), /attachment; filename="remote-my-dsh-root-ca\.pem"/);
      assert.equal(first.headers['cache-control'], 'no-store');
      const caPem = first.body.toString('utf8');
      assert.match(caPem, /-----BEGIN CERTIFICATE-----/);
      assert.match(caPem, /-----END CERTIFICATE-----/);

      // Removing only the root exercises the normal ensure/reload path without
      // duplicating the TLS parser or generation policy in this test.
      fs.rmSync(path.join(tls, 'root-ca.pem'), { force: true });
      const repaired = await httpRequest(`http://127.0.0.1:${sub.inner.port}`, '/api/remote-my-dsh/tls/ca');
      assert.equal(repaired.status, 200);
      const repairedCa = new X509Certificate(repaired.body.toString('utf8'));
      const certText = fs.readFileSync(path.join(tls, 'server-cert.pem'), 'utf8');
      const leafPem = certText.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)?.[0];
      assert.ok(leafPem, 'server leaf certificate exists after repair');
      const leaf = new X509Certificate(leafPem);
      assert.equal(leaf.issuer, repairedCa.subject, 'downloaded CA issued the served leaf');
      assert.equal(repaired.body.toString('utf8'), fs.readFileSync(path.join(tls, 'root-ca.pem'), 'utf8'));
    } finally {
      await sub.close();
    }
  });

  test('GET/PUT /api/remote-my-dsh/config round-trips and persists', async () => {
    const g = await httpJson(innerBase, '/api/remote-my-dsh/config');
    assert.equal(g.status, 200);
    assert.equal(g.json.config.port, env.gwPort);
    const next = { ...g.json.config, session: 'fixed:4h' };
    const put = await httpJson(innerBase, '/api/remote-my-dsh/config', {
      method: 'PUT',
      json: next,
    });
    assert.equal(put.status, 200);
    assert.equal(put.json.ok, true);
    assert.equal(put.json.reloaded, false, 'session-only change needs no listener rebuild');
    const g2 = await httpJson(innerBase, '/api/remote-my-dsh/config');
    assert.equal(g2.json.config.session, 'fixed:4h');
  });

  test('concurrent PUT config requests are serialized in enqueue order', async () => {
    const g = await httpJson(innerBase, '/api/remote-my-dsh/config');
    const requests = [
      { session: '60s', config: { ...g.json.config, session: '60s' } },
      { session: '30m', config: { ...g.json.config, session: '30m' } },
    ];
    let completion = 0;
    const results = await Promise.all(requests.map(async ({ session, config }) => {
      const response = await httpJson(innerBase, '/api/remote-my-dsh/config', { method: 'PUT', json: config });
      return { session, response, completedAt: ++completion };
    }));
    for (const result of results) assert.equal(result.response.status, 200);
    // serializeMutation promises only to serialize requests after they enter
    // the queue; Promise.all does not establish which request entered first.
    // The final response is the mutation that completed last in that queue.
    const last = results.reduce((a, b) => (a.completedAt > b.completedAt ? a : b));
    const final = await httpJson(innerBase, '/api/remote-my-dsh/config');
    assert.equal(final.json.config.session, last.session, 'final config matches the last queued mutation');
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
      const g = await httpJson(passBase, '/api/remote-my-dsh/config');
      const cfg = g.json.config;
      const put = await httpJson(passBase, '/api/remote-my-dsh/config', {
        method: 'PUT',
        json: { ...cfg, iterations: 1000 },
      });
      assert.equal(put.status, 400);
      const g2 = await httpJson(passBase, '/api/remote-my-dsh/config');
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
    // The remembered credential is carried only inside the authenticated
    // refreshEnvelope; ordinary login JSON must never expose a bare R.
    assert.equal(Object.hasOwn(lg.res.json, 'r'), false, 'remember login JSON has no bare R');
    const loginEnvelope = await decryptLoginRefreshEnvelope(lg, s);
    const registration = await registerDevice(gw, lg, s, loginEnvelope);
    assert.equal(registration.response.status, 200, 'remembered device is bound before rotation');
    const device = {
      deviceId: loginEnvelope.deviceId,
      devicePriv: registration.pair.privateKey,
      devicePubB64: registration.body.devicePub,
    };
    // registerDevice consumes c2s sequence 0; the next business frame starts at 1.
    s.seq.next = 1;
    const beforeRes = await rpcStatus(gw, s, pingReq('pre-rotate'));
    assert.equal(beforeRes.status, 200);

    const rot = await httpJson(innerBase, '/api/remote-my-dsh/token/rotate', {
      method: 'POST',
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.ok, true);
    assert.ok(rot.json.token && rot.json.token !== env.token, 'new token issued');

    // audit tail carries the rotate event
    const st = await httpJson(innerBase, '/api/remote-my-dsh/state');
    assert.ok(st.json.auditTail.some((a) => a.event === 'token-rotate'), 'token-rotate audit line');
    assert.equal(st.json.token, rot.json.token, 'state reflects rotated token');
    assert.equal(st.json.activeSessions, 1, 'rotation kills no sessions');

    // Rotation revokes old-token login + pre-rotation R, but the established
    // session keeps working — its Ks is independent of the token/verifier.
    const afterRes = await rpcStatus(gw, s, pingReq('post-rotate'));
    assert.equal(afterRes.status, 200, 'established session survives token rotation');

    const oldLogin = await login(gw, oldToken);
    assert.equal(oldLogin.res.status, 401, 'old token login rejected after rotation');
    assert.equal(oldLogin.res.json.error, 'bad-token', 'old token receives an explicit failure response');

    // The token returned by rotation is the exact credential persisted in
    // gateway.yml and used to rewrite the verifier. Exercise the complete
    // browser challenge-response path with the fresh Base64 token; checking
    // only the old-token rejection would miss a config/verifier desync.
    const freshLogin = await login(gw, rot.json.token);
    assert.equal(freshLogin.res.status, 200, 'rotated token logs in immediately');
    assert.equal(freshLogin.res.json.ok, true);

    // The current refresh contract never accepts a bare R. Use the device-proof
    // flow so the pre-rotation credential is actually checked after rotation.
    const staleRefresh = await deviceProofRefresh(gw, device, loginEnvelope.ridHex);
    assert.equal(staleRefresh.phaseOne.status, 200, 'device challenge remains reachable');
    assert.equal(staleRefresh.response.status, 401, 'pre-rotation R rejected after rotation');
    assert.equal(staleRefresh.response.json.error, 'rotated', 'R dies via verifier fingerprint mismatch');
    assert.equal(Object.hasOwn(staleRefresh.response.json, 'refreshEnvelope'), false);

    env.token = rot.json.token; // subsequent logins use the new token
  });

  test('POST logout-all kills sessions (old frames 401)', async () => {
    const lg = await login(gw, env.token);
    const s = await sessionFromLogin(lg);
    const lo = await httpJson(innerBase, '/api/remote-my-dsh/logout-all', {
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

    const dis = await httpJson(innerBase, '/api/remote-my-dsh/token/disable', {
      method: 'POST',
    });
    assert.equal(dis.status, 200);
    assert.equal(dis.json.ok, true);

    // Verifier + pepper files are gone.
    const profile = path.join(env.home, 'profiles', 'web');
    assert.ok(!fs.existsSync(path.join(profile, 'remote-verifier.json')), 'verifier deleted');
    assert.ok(!fs.existsSync(path.join(profile, 'remote-pepper.key')), 'pepper deleted');

    // Gateway disabled, listener gone, sessions killed.
    const st = await httpJson(innerBase, '/api/remote-my-dsh/state');
    assert.equal(st.json.enabled, false);
    assert.equal(st.json.listening, false);
    assert.equal(st.json.activeSessions, 0, 'all sessions killed on disable');
    assert.equal(st.json.token, 'auto', 'token reset to auto placeholder');

    // Old session can no longer reach the gateway (listener released).
    const released = await waitFor(() => connectRejected(env.gwPort), 5000);
    assert.equal(released, true, 'gateway port released after disable');
  });

  test('POST enable -> fresh token generated, listener back up, old token rejected', async () => {
    const en = await httpJson(innerBase, '/api/remote-my-dsh/enable', {
      method: 'POST',
    });
    assert.equal(en.status, 200);
    assert.equal(en.json.ok, true);
    const fresh = en.json.token;
    assert.ok(fresh && fresh.length > 0 && fresh !== env.token, 'new random token generated');

    const st = await httpJson(innerBase, '/api/remote-my-dsh/state');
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

      const en = await httpJson(subInner, '/api/remote-my-dsh/enable', { method: 'POST' });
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
