// DSH remote-my-dsh — integration tests: crypto:off 会话 (PLAN §9 组5)
//
// Split from tests/integration.test.js (A4) — assertions unchanged.
// Shared fixtures (fake Cordis ctx, inner DSH webServer, login/data-plane
// helpers, WS framing) live in ./helpers.js; this file runs against the
// BUILT plugin (../../lib/index.js) exactly as a DSH host would load it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { httpRequest, httpJson, bootEnv, login, sessionFromLogin } from './helpers.js';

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

  test('crypto:off remember=true returns remember-requires-crypto without pending slot/R', async () => {
    const before = fs.existsSync(path.join(env.home, 'profiles', 'web', 'remote-refresh-registry.json'))
      ? fs.readFileSync(path.join(env.home, 'profiles', 'web', 'remote-refresh-registry.json'), 'utf8')
      : null;
    const lg = await login(gw, env.token, true);
    assert.equal(lg.res.status, 400);
    assert.equal(lg.res.json.ok, false);
    assert.equal(lg.res.json.error, 'remember-requires-crypto');
    assert.equal(Object.hasOwn(lg.res.json, 'r'), false);
    assert.equal(Object.hasOwn(lg.res.json, 'refreshEnvelope'), false);
    const registry = path.join(env.home, 'profiles', 'web', 'remote-refresh-registry.json');
    assert.equal(fs.existsSync(registry), before !== null, 'remember rejection does not create a registry file');
    if (before !== null) assert.equal(fs.readFileSync(registry, 'utf8'), before);
    const state = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/remote-my-dsh/state');
    assert.equal(state.json.activeSessions, 0, 'remember rejection creates no session');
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

  test('inner response abort closes the outer response instead of hanging', async () => {
    const r = await Promise.race([
      httpRequest(gw, '/api/proxy-abort', { headers: { cookie } }),
      new Promise((_, reject) => setTimeout(() => reject(new Error('proxy response hung')), 1000)),
    ]);
    assert.equal(r.status, 502);
    assert.equal(r.body.toString('utf8'), 'bad gateway');
  });

  test('plaintext proxy errors use a stable public message', async () => {
    const r = await httpRequest(gw, '/api/proxy-error', { headers: { cookie } });
    assert.equal(r.status, 502);
    assert.equal(r.body.toString('utf8'), 'bad gateway');
    assert.doesNotMatch(r.body.toString('utf8'), /inner secret failure detail/);
  });
});
