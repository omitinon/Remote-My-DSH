// DSH remote gateway — integration tests: token 档位与毒配置 (M1/M2/M3 回归)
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
import os from 'node:os';
import yaml from 'js-yaml';
import { trackedSockets, httpJson, freePort, sleep, raceTimeout, startInnerServer, makeFakeCtx, bootEnv, login, sessionFromLogin, rpcStatus, pingReq } from './helpers.js';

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
    const plugin = (await import('../../lib/index.js')).default;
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
