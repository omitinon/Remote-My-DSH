// DSH remote gateway — integration tests: 热重载 (v8 D23)
//
// Split from tests/integration.test.js (A4) — assertions unchanged.
// Shared fixtures (fake Cordis ctx, inner DSH webServer, login/data-plane
// helpers, WS framing) live in ./helpers.js; this file runs against the
// BUILT plugin (../../lib/index.js) exactly as a DSH host would load it.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { httpRequest, httpJson, freePort, waitFor, connectRejected, bootEnv, login } from './helpers.js';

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

  test('PUT host only -> reloaded:true, same port moves to the new host', async () => {
    const g = await httpJson(innerBase, '/api/remote-gateway/config');
    const port = g.json.config.port;
    const put = await httpJson(innerBase, '/api/remote-gateway/config', {
      method: 'PUT',
      json: { ...g.json.config, host: '0.0.0.0' },
    });
    assert.equal(put.status, 200);
    assert.equal(put.json.reloaded, true);
    const st = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.equal(st.json.listeningAddress, `0.0.0.0:${port}`);
    assert.equal((await httpRequest(`http://127.0.0.1:${port}`, '/login')).status, 200);

    const back = await httpJson(innerBase, '/api/remote-gateway/config');
    const restore = await httpJson(innerBase, '/api/remote-gateway/config', {
      method: 'PUT',
      json: { ...back.json.config, host: '127.0.0.1' },
    });
    assert.equal(restore.status, 200);
    assert.equal(restore.json.reloaded, true);
    env.gwPort = port;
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

    // The failed replacement must be fully released, not merely rejected.
    // Rebinding the formerly occupied port makes that resource guarantee
    // observable while the original listener remains available.
    const probe = net.createServer();
    await new Promise((resolve, reject) => {
      probe.once('error', reject);
      probe.listen(busyPort, '127.0.0.1', resolve);
    });
    await new Promise((resolve) => probe.close(resolve));

    const stillServing = await httpRequest(`http://127.0.0.1:${env.gwPort}`, '/login');
    assert.equal(stillServing.status, 200, 'old listener still serves after replacement cleanup');
  });
});
