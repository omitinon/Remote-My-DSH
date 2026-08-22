// SessionManager Browser-online lifecycle tests.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SessionManager } from '../src/session/manager.ts';
import * as core from '../src/protocol/core.js';
import { DIR_S2C } from '../src/protocol/core.js';

const DURATION_MS = 43_200_000;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function makeAudit() {
  const lines = [];
  return {
    lines,
    audit(level, event, fields = {}) {
      lines.push({ level, event, ...fields });
    },
  };
}

const fakeVerifier = {
  verifyFileFingerprint: async () => 'fp-unchanged',
};

function makeManager(policy = { fixed: false, durationMs: DURATION_MS }) {
  const audit = makeAudit();
  const m = new SessionManager({ policy, audit, verifier: fakeVerifier, padding: 0 });
  return { m, audit };
}

test('concurrent s2c carriers all receive one identical rot before new-key business frames', async () => {
  const { m } = makeManager();
  try {
    const ks = core.randomBytes(32);
    const s = await m.create(core.randomSessionId(), ks);
    s.rotateAt = Date.now() - 1;
    const oldId = s.idB64;
    const calls = Array.from({ length: 8 }, (_, i) => m.sendFrameParts(s, DIR_S2C, { t: 'evt', i }));
    const results = await Promise.all(calls);
    assert.equal(results.every((parts) => parts.length === 2), true);
    const rotFrames = results.map((parts) => parts[0]);
    assert.equal(rotFrames.every((frame) => Buffer.from(frame).equals(Buffer.from(rotFrames[0]))), true);
    assert.equal(new Set(rotFrames.map((frame) => Buffer.from(frame).toString('base64'))).size, 1);
    assert.notEqual(s.idB64, oldId, 'rotation assigns a new session id');
    const decodedRot = await core.decodeFrame((await core.deriveDirectionKeys(ks)).s2c, rotFrames[0]);
    const rot = JSON.parse(new TextDecoder().decode(decodedRot.payload));
    assert.equal(rot.t, 'rot');
    assert.equal(decodedRot.seq, 0);
    const nextKeys = await core.deriveDirectionKeys(s.ksBytes);
    const businessKey = await core.aeadKeyFromBytes(nextKeys.s2c);
    const businessFrames = await Promise.all(results.map((parts) => core.decodeFrame(businessKey, parts[1])));
    assert.deepEqual(businessFrames.map((frame) => frame.seq).sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert.equal(JSON.parse(new TextDecoder().decode(businessFrames[3].payload)).i, 3);
  } finally {
    m.dispose();
  }
});

test('browser mode: create starts with configured disconnect grace', async () => {
  const { m } = makeManager();
  try {
    const s = await m.create(core.randomSessionId(), null);
    assert.equal(s.expiresAt, s.createdAt + DURATION_MS);
    assert.equal(s.connectionCount, 0);
    assert.equal(m.activeCount, 1);
  } finally {
    m.dispose();
  }
});

test('browser mode: attached connection keeps session online and touch does not drive expiry', async () => {
  const { m } = makeManager();
  try {
    const s = await m.create(core.randomSessionId(), null);
    const connectionId = 'ws-test-1';
    assert.equal(m.attachConnection(s.idB64, connectionId), true);
    assert.equal(m.attachConnection(s.idB64, connectionId), true, 'duplicate attach is idempotent');
    assert.equal(s.connectionCount, 1);
    s.expiresAt = Date.now() - 1;
    assert.equal(m.get(s.idB64), s, 'an online session remains live after its stale deadline');
    assert.equal(m.touch(s.idB64), true);
    assert.equal(s.expiresAt, Date.now() - 1, 'touch does not rewrite online expiry');
    m['sweep']();
    assert.equal(m.activeCount, 1, 'sweep protects an attached session');
    assert.equal(m.detachConnection(s.idB64, connectionId), true);
    assert.equal(m.detachConnection(s.idB64, connectionId), false, 'duplicate detach is idempotent');
    assert.equal(s.connectionCount, 0);
    assert.ok(s.expiresAt > Date.now(), 'final detach starts a new grace window');
  } finally {
    m.dispose();
  }
});

test('browser mode: multiple connections require the final detach', async () => {
  const { m } = makeManager();
  try {
    const s = await m.create(core.randomSessionId(), null);
    assert.equal(m.attachConnection(s.idB64, 'ws-a'), true);
    assert.equal(m.attachConnection(s.idB64, 'ws-b'), true);
    assert.equal(s.connectionCount, 2);
    assert.equal(m.detachConnection(s.idB64, 'ws-a'), true);
    assert.equal(s.connectionCount, 1);
    assert.equal(m.get(s.idB64), s);
    assert.equal(m.detachConnection(s.idB64, 'ws-b'), true);
    assert.equal(s.connectionCount, 0);
  } finally {
    m.dispose();
  }
});

test('resumed child connection keeps its parent online', async () => {
  const { m } = makeManager();
  try {
    const parent = await m.create(core.randomSessionId(), null);
    const child = await m.create(core.randomSessionId(), null, { parentId: parent.idB64 });
    assert.equal(m.attachConnection(child.idB64, 'ws-child'), true);
    assert.equal(parent.connectionCount, 1);
    assert.equal(child.connectionCount, 1);
    parent.expiresAt = Date.now() - 1;
    m['sweep']();
    assert.equal(m.get(parent.idB64), parent);
    assert.equal(m.get(child.idB64), child);
    assert.equal(m.detachConnection(child.idB64, 'ws-child'), true);
    assert.equal(parent.connectionCount, 0);
    assert.equal(child.connectionCount, 0);
  } finally {
    m.dispose();
  }
});

test('fixed mode: touch returns false and does not extend expiresAt', async () => {
  const { m } = makeManager({ fixed: true, durationMs: DURATION_MS });
  try {
    const s = await m.create(core.randomSessionId(), null);
    const before = s.expiresAt;
    await sleep(10);
    assert.equal(m.touch(s.idB64), false);
    assert.equal(s.expiresAt, before);
  } finally {
    m.dispose();
  }
});

test('touch on an already-expired unattached session returns false and does not resurrect', async () => {
  const { m } = makeManager();
  try {
    const s = await m.create(core.randomSessionId(), null);
    s.expiresAt = Date.now() - 1;
    assert.equal(m.touch(s.idB64), false);
    assert.ok(s.expiresAt <= Date.now());
    assert.equal(m.activeCount, 1);
  } finally {
    m.dispose();
  }
});

test('touch on an unknown id returns false', async () => {
  const { m } = makeManager();
  try {
    assert.equal(m.touch('definitely-not-a-session'), false);
  } finally {
    m.dispose();
  }
});

test('zero duration uses the 30-second fallback while positive short values stay exact', async () => {
  const { m } = makeManager({ fixed: false, durationMs: 0 });
  try {
    const s = await m.create(core.randomSessionId(), null);
    assert.ok(s.expiresAt - s.createdAt >= 29_900);
    assert.ok(s.expiresAt - s.createdAt <= 30_000);
    assert.equal(m.attachConnection(s.idB64, 'ws-zero'), true);
    assert.equal(m.detachConnection(s.idB64, 'ws-zero'), true);
    assert.ok(s.expiresAt - Date.now() > 29_900);
  } finally {
    m.dispose();
  }
});

test('sweep reclaims expired unattached sessions and audits session-close/expired', async () => {
  const { m, audit } = makeManager({ fixed: false, durationMs: 1 });
  try {
    const s = await m.create(core.randomSessionId(), null);
    s.expiresAt = Date.now() - 1;
    m['sweep']();
    assert.equal(m.activeCount, 0);
    assert.ok(audit.lines.some((l) => l.event === 'session-close' && l.reason === 'expired'));
    assert.equal(m.get(s.idB64), undefined);
  } finally {
    m.dispose();
  }
});
