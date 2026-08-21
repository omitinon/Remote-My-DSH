// DSH remote gateway — integration tests: 非 loopback HTTP + crypto:off 约束
// (REMOTE_PASSIVE_MITM_PLAN §2.1/§9 服务端 + §12「第一批」)
//
// Runs against the BUILT plugin (../../lib/index.js) via the shared fixtures.
// The plugin is started with a NON-loopback host (127.0.0.1 on a distro-hosted
// VM is still loopback, so a LAN-reachable address is simulated with 0.0.0.0):
// - crypto:off + 0.0.0.0 (non-loopback) + no allowInsecureRemote -> start fails
//   and the just-bound listener is released (nothing left listening).
// - crypto:off + 0.0.0.0 + allowInsecureRemote:true -> starts (explicit opt-in).
// - crypto:auto + 0.0.0.0 -> starts (encrypted data plane, never rejected).
// - crypto:off + 127.0.0.1 (loopback) -> still starts (dev/test unaffected).
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import yaml from 'js-yaml';
import {
  httpRequest,
  httpJson,
  freePort,
  startInnerServer,
  makeFakeCtx,
  connectRejected,
  login,
  sessionFromLogin,
  rpcStatus,
  pingReq,
} from './helpers.js';

// ---------------------------------------------------------------------------
// helper: boot the built plugin directly (bypassing bootEnv) so we can assert
// on a startup rejection and on the listener being released after rejection.
// ---------------------------------------------------------------------------

async function applyPluginRaw({ crypto, host, allowInsecureRemote, extra = {} }) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-insecure-'));
  const prevHome = process.env.DSH_HOME;
  process.env.DSH_HOME = home;
  const port = await freePort();
  const inner = await startInnerServer();
  const ctx = makeFakeCtx(inner);

  const cfg = {
    enabled: true,
    host,
    port,
    tls: 'off',
    crypto,
    token: 'auto',
    iterations: 300_000,
    ...(allowInsecureRemote !== undefined ? { allowInsecureRemote } : {}),
    ...extra,
  };
  fs.mkdirSync(path.join(home, 'profiles', 'web'), { recursive: true });
  fs.writeFileSync(path.join(home, 'profiles', 'web', 'gateway.yml'), yaml.dump({ gateway: cfg }), 'utf8');

  const plugin = (await import('../../lib/index.js')).default;
  return {
    home,
    prevHome,
    inner,
    ctx,
    gwPort: port,
    plugin,
    close: async () => {
      try {
        await ctx.dispose();
      } catch {
        // best effort
      }
      try {
        await inner.close();
      } catch {
        // best effort
      }
      if (prevHome === undefined) delete process.env.DSH_HOME;
      else process.env.DSH_HOME = prevHome;
      fs.rmSync(home, { recursive: true, force: true });
    },
  };
}

function assertNoGatewayListening(port, afterClose) {
  return new Promise((resolve) => {
    const sock = net.connect(port, '127.0.0.1');
    sock.once('connect', () => {
      sock.destroy();
      resolve({ listening: true, afterClose });
    });
    sock.once('error', () => resolve({ listening: false, afterClose }));
    sock.once('timeout', () => {
      sock.destroy();
      resolve({ listening: false, afterClose });
    });
    sock.setTimeout(1500);
  });
}

// ---------------------------------------------------------------------------

describe('非 loopback HTTP + crypto:off 约束 (REMOTE_PASSIVE_MITM_PLAN §2.1)', () => {
  test('crypto:off + 0.0.0.0 (non-loopback) + default -> apply() throws', async () => {
    const env = await applyPluginRaw({ crypto: 'off', host: '0.0.0.0' });
    try {
      await assert.rejects(() => env.plugin.apply(env.ctx), /refusing to run a plaintext/);
      // the just-bound listener must be released — nothing listens on the port
      const probe = await assertNoGatewayListening(env.gwPort);
      assert.equal(probe.listening, false, 'no listener left bound after rejection');
    } finally {
      await env.close();
    }
  });

  test('crypto:off + 0.0.0.0 + allowInsecureRemote:true -> cookie data plane stays available', async () => {
    const env = await applyPluginRaw({ crypto: 'off', host: '0.0.0.0', allowInsecureRemote: true });
    try {
      await env.plugin.apply(env.ctx);
      const state = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/remote-gateway/state');
      assert.equal(state.status, 200);
      assert.equal(state.json.enabled, true);
      assert.match(String(state.json.listeningAddress ?? ''), new RegExp(`:${env.gwPort}$`));
      const gw = `http://127.0.0.1:${env.gwPort}`;
      const lg = await login(gw, state.json.token, false);
      assert.equal(lg.res.status, 200);
      const sess = await sessionFromLogin(lg);
      const ping = await httpRequest(gw, '/api/ping', { headers: { cookie: sess.cookieValue } });
      assert.equal(ping.status, 200);
      const pingJson = JSON.parse(ping.body.toString('utf8'));
      assert.equal(pingJson.ok, true);
      const sse = await httpRequest(gw, '/api/events.mux', { headers: { cookie: sess.cookieValue } });
      assert.equal(sse.status, 200);
      assert.match(sse.body.toString('utf8'), /data: hello from inner/);
    } finally {
      await env.close();
    }
  });

  test('allowInsecureRemote false on a live non-loopback plaintext listener -> 409 and full rollback', async () => {
    const env = await applyPluginRaw({ crypto: 'off', host: '0.0.0.0', allowInsecureRemote: true });
    try {
      await env.plugin.apply(env.ctx);
      const base = `http://127.0.0.1:${env.inner.port}`;
      const before = await httpJson(base, '/api/remote-gateway/config');
      const put = await httpJson(base, '/api/remote-gateway/config', {
        method: 'PUT',
        json: { ...before.json.config, allowInsecureRemote: false },
      });
      assert.equal(put.status, 409);
      assert.equal(put.json.ok, false);
      const after = await httpJson(base, '/api/remote-gateway/config');
      assert.equal(after.json.config.allowInsecureRemote, true);
      const state = await httpJson(base, '/api/remote-gateway/state');
      assert.equal(state.json.enabled, true);
      assert.match(String(state.json.listeningAddress), new RegExp(`:${env.gwPort}$`));
      assert.equal(await connectRejected(env.gwPort), false, 'old listener remains available after rollback');
    } finally {
      await env.close();
    }
  });

  test('crypto:on + 0.0.0.0 -> real login and AEAD RPC work through the non-loopback listener', async () => {
    const env = await applyPluginRaw({ crypto: 'on', host: '0.0.0.0' });
    try {
      await env.plugin.apply(env.ctx);
      const state = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/remote-gateway/state');
      assert.equal(state.status, 200);
      assert.equal(state.json.cryptoEnabled, true);
      const gw = `http://127.0.0.1:${env.gwPort}`;
      const lg = await login(gw, state.json.token, false);
      assert.equal(lg.res.status, 200);
      const sess = await sessionFromLogin(lg);
      const rpc = await rpcStatus(gw, sess, pingReq('non-loopback-rpc'));
      assert.equal(rpc.status, 200);
    } finally {
      await env.close();
    }
  });

  test('crypto:auto + 0.0.0.0 -> starts (encrypted data plane never rejected)', async () => {
    const env = await applyPluginRaw({ crypto: 'auto', host: '0.0.0.0' });
    try {
      await env.plugin.apply(env.ctx);
      const state = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/remote-gateway/state');
      assert.equal(state.status, 200);
      assert.equal(state.json.cryptoEnabled, true);
    } finally {
      await env.close();
    }
  });

  test('crypto:off + 127.0.0.1 (loopback) -> still starts (dev/test unaffected)', async () => {
    const env = await applyPluginRaw({ crypto: 'off', host: '127.0.0.1' });
    try {
      await env.plugin.apply(env.ctx);
      const state = await httpJson(`http://127.0.0.1:${env.inner.port}`, '/api/remote-gateway/state');
      assert.equal(state.status, 200);
      assert.equal(state.json.cryptoEnabled, false);
    } finally {
      await env.close();
    }
  });
});
