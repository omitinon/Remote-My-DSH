import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { GatewayListener } from '../lib/server/listener.js';

function cfg(port, extra = {}) {
  return {
    enabled: true,
    audit: { maxBytes: 1024 * 1024, keep: 1 },
    maxBackoffMs: 300_000,
    host: '127.0.0.1',
    port,
    tls: 'off',
    crypto: 'on',
    token: 'test-token',
    session: '60s',
    padding: 'off',
    mobileAdapt: 'auto',
    allowIps: [],
    iterations: 300_000,
    knownProxy: [],
    refresh: '12h',
    tokenLifetime: 'permanent',
    controlPort: null,
    allowInsecureRemote: false,
    ...extra,
  };
}

function deps() {
  return {
    resolveTlsOptions: () => ({ https: false }),
    logger: { info() {}, warn() {}, error() {} },
  };
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const port = s.address().port;
      s.close(() => resolve(port));
    });
  });
}

function hooks() {
  return { onSwap() {}, onRollback() {} };
}

test('GatewayListener validates actual bound address before start commit', async () => {
  const port = await freePort();
  const listener = new GatewayListener(deps(), {
    validateBound: (_cfg, bound) => {
      if (bound.host !== '127.0.0.1') throw new Error('unsafe bound address');
    },
  });
  await listener.start(cfg(port));
  assert.equal(listener.isListening, true);
  assert.equal(listener.currentBound.port, port);
  await listener.stop();
  assert.equal(listener.isListening, false);
  assert.equal(listener.currentBound, null);
  assert.equal(listener.listeningAddress, null);
});

test('GatewayListener closes rejected start candidate and can immediately restart', async () => {
  const port = await freePort();
  const listener = new GatewayListener(deps(), {
    validateBound: () => {
      throw new Error('candidate rejected');
    },
  });
  await assert.rejects(listener.start(cfg(port)), /candidate rejected/);
  assert.equal(listener.currentBound, null);

  const restarted = new GatewayListener(deps());
  await restarted.start(cfg(port));
  assert.equal(restarted.currentBound.port, port);
  await restarted.stop();
});

test('different-port rebuild keeps old listener on validation failure', async () => {
  const oldPort = await freePort();
  const newPort = await freePort();
  let rejectNext = false;
  const listener = new GatewayListener(deps(), {
    validateBound: () => {
      if (rejectNext) throw new Error('unsafe candidate');
    },
  });
  await listener.start(cfg(oldPort));
  rejectNext = true;
  await assert.rejects(listener.rebuild(cfg(newPort), true, hooks()), /unsafe candidate/);
  assert.equal(listener.currentBound.port, oldPort);
  await listener.stop();
});

test('different-port onSwap failure restores old pointer and releases candidate', async () => {
  const oldPort = await freePort();
  const newPort = await freePort();
  const listener = new GatewayListener(deps());
  await listener.start(cfg(oldPort));
  await assert.rejects(
    listener.rebuild(cfg(newPort), true, {
      onSwap() {
        throw new Error('sync failed');
      },
      onRollback() {},
    }),
    /sync failed/,
  );
  assert.equal(listener.currentBound.port, oldPort);
  const probe = net.createServer();
  await new Promise((resolve, reject) => {
    probe.once('error', reject);
    probe.listen(newPort, '127.0.0.1', resolve);
  });
  await new Promise((resolve) => probe.close(resolve));
  await listener.stop();
});

test('stop waits for release and same-port rebuild restores on failure', async () => {
  const port = await freePort();
  const listener = new GatewayListener(deps());
  await listener.start(cfg(port));
  const failing = {
    ...hooks(),
    onSwap() {
      throw new Error('sync failed');
    },
  };
  await assert.rejects(listener.rebuild(cfg(port), true, failing), /sync failed/);
  assert.equal(listener.currentBound.port, port);
  await listener.stop();

  const restarted = new GatewayListener(deps());
  await restarted.start(cfg(port));
  await restarted.stop();
});
