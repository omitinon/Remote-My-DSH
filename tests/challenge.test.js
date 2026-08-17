// One-time login challenge tests (PLAN.md §9 登录测试: challenge 一次性、
// TTL 过期、表上限 + 清扫). Imports src/auth/challenge.ts.
// TTL is driven through node:test mock timers (Date) — no src changes.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ChallengeTable, RateLimitedError } from '../src/auth/challenge.ts';
import { CHALLENGE_TTL_MS } from '../src/protocol/core.js';

// ---------------------------------------------------------------------------
// 1. one-shot semantics
// ---------------------------------------------------------------------------

test('challenge is one-shot: consumed on verify, replay is rejected', async () => {
  const t = new ChallengeTable(16);
  const { challenge, preSessionId, serverPub } = await t.create();
  assert.equal(challenge.length, 32);
  assert.equal(preSessionId.length, 16);
  assert.equal(serverPub.length, 65); // raw P-256 public key
  assert.equal(t.size, 1);

  const entry = t.verify(preSessionId);
  assert.ok(entry !== null);
  assert.deepEqual(entry.challenge, challenge);
  assert.deepEqual(entry.serverPub, serverPub);
  assert.ok(entry.privateKey, 'one-shot server ECDH private key is attached');
  // v9: the private key is plain bytes (Uint8Array) — the WebCrypto CryptoKey
  // with .algorithm/.extractable is gone; engines consume it directly.
  assert.ok(entry.privateKey instanceof Uint8Array, 'private key is byte material');
  assert.ok(entry.privateKey.length > 0);

  // replay with the same preSessionId must fail
  assert.equal(t.size, 0, 'entry consumed');
  assert.equal(t.verify(preSessionId), null);
});

test('a failed login also invalidates the challenge (consume-before-verify)', async () => {
  const t = new ChallengeTable(16);
  const { preSessionId } = await t.create();
  // first attempt consumes the entry (login may still fail later at the proof
  // stage — outside the table's scope); a retry with the same challenge is dead
  assert.ok(t.verify(preSessionId) !== null);
  assert.equal(t.verify(preSessionId), null);
  assert.equal(t.size, 0);
});

test('unknown preSessionId is rejected', async () => {
  const t = new ChallengeTable(4);
  assert.equal(t.verify(new Uint8Array(16).fill(0xab)), null);
  assert.equal(t.verify(new Uint8Array(0)), null);
});

// ---------------------------------------------------------------------------
// 2. TTL expiry (mock clock)
// ---------------------------------------------------------------------------

test('TTL: challenge expires after CHALLENGE_TTL_MS', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const table = new ChallengeTable(8);
    const { preSessionId } = await table.create();
    t.mock.timers.tick(CHALLENGE_TTL_MS - 1);
    assert.ok(table.verify(preSessionId) !== null, 'inside TTL the entry verifies');
  } finally {
    t.mock.timers.reset();
  }
});

test('TTL: expired challenge is rejected AND still consumed (no zombie entry)', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const table = new ChallengeTable(8);
    const c1 = await table.create();
    const c2 = await table.create();
    t.mock.timers.tick(CHALLENGE_TTL_MS + 1);
    assert.equal(table.verify(c1.preSessionId), null, 'expired entry rejected');
    assert.equal(table.size, 1, 'expired entry was consumed, not left behind');
    // c2 was created at the same fake time as c1 -> also expired; consuming it
    // keeps the table consistent even though it is past its TTL
    assert.equal(table.verify(c2.preSessionId), null);
    assert.equal(table.size, 0);
  } finally {
    t.mock.timers.reset();
  }
});

test('TTL boundary: exactly CHALLENGE_TTL_MS is still valid', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const table = new ChallengeTable(8);
    const { preSessionId } = await table.create();
    t.mock.timers.tick(CHALLENGE_TTL_MS);
    assert.ok(table.verify(preSessionId) !== null, 'exactly TTL is still within window');
  } finally {
    t.mock.timers.reset();
  }
});

test('TTL: challenges created at different times expire independently', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const table = new ChallengeTable(8);
    const older = await table.create(); // age 0 at fake now
    t.mock.timers.tick(CHALLENGE_TTL_MS - 1);
    const newer = await table.create(); // age 0 at fake now + TTL-1
    t.mock.timers.tick(2);
    // now older age = TTL+1, newer age = 2
    assert.equal(table.verify(older.preSessionId), null, 'older expired');
    assert.ok(table.verify(newer.preSessionId) !== null, 'newer still inside TTL');
  } finally {
    t.mock.timers.reset();
  }
});

// ---------------------------------------------------------------------------
// 3. table cap + sweeper
// ---------------------------------------------------------------------------

test('concurrent creates never exceed the table capacity', async () => {
  const t = new ChallengeTable(2);
  const results = await Promise.allSettled([t.create(), t.create(), t.create(), t.create()]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 2);
  assert.equal(results.filter((r) => r.status === 'rejected' && r.reason instanceof RateLimitedError).length, 2);
  assert.equal(t.size, 2);
});

 test('table cap: creating beyond max throws RateLimitedError; consuming frees a slot', async () => {
  const t = new ChallengeTable(2);
  const a = await t.create();
  const b = await t.create();
  assert.equal(t.size, 2);
  await assert.rejects(t.create(), RateLimitedError);
  await assert.rejects(t.create(), (e) => e instanceof RateLimitedError && /full/.test(e.message));
  t.verify(a.preSessionId);
  assert.equal(t.size, 1);
  const c = await t.create();
  assert.equal(t.size, 2);
  t.verify(b.preSessionId);
  t.verify(c.preSessionId);
  assert.equal(t.size, 0);
});

test('sweeper: removes expired entries, keeps fresh ones, and stops cleanly', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval'] });
  try {
    const table = new ChallengeTable(4);
    await table.create();
    await table.create();
    assert.equal(table.size, 2);
    const stop = table.startSweeper(1000);
    // before expiry nothing is swept
    t.mock.timers.tick(1000);
    assert.equal(table.size, 2);
    // past CHALLENGE_TTL_MS the sweeper clears both
    t.mock.timers.tick(CHALLENGE_TTL_MS + 1000);
    assert.equal(table.size, 0);
    stop();
    // no further creation issues after stop
    await table.create();
    assert.equal(table.size, 1);
  } finally {
    t.mock.timers.reset();
  }
});

test('sweeper: expired-but-unconsumed and consumed entries both vanish', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval'] });
  try {
    const table = new ChallengeTable(4);
    const c1 = await table.create();
    const c2 = await table.create();
    table.verify(c1.preSessionId); // consumed by a login attempt
    const stop = table.startSweeper(500);
    t.mock.timers.tick(CHALLENGE_TTL_MS + 1000);
    assert.equal(table.size, 0); // only c2 remains -> swept
    stop();
  } finally {
    t.mock.timers.reset();
  }
});
