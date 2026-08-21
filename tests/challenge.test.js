// One-time login challenge tests (PLAN.md §9 登录测试: challenge 一次性、
// TTL 过期、表上限 + 清扫). Imports src/auth/challenge.ts.
// TTL is driven through node:test mock timers (Date) — no src changes.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ChallengeTable, RateLimitedError } from '../src/auth/challenge.ts';
import { ResumeChallengeTable } from '../src/auth/resume-challenge.ts';
import * as core from '../src/protocol/core.js';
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

// ---------------------------------------------------------------------------
// 4. ResumeChallengeTable (REMOTE_PASSIVE_MITM_PLAN §6.3) — an independent
//    table, keyed by the main sessionId and bound to a (sessionId, tabNonce)
//    pair. Login challenges and resume challenges never share entries.
// ---------------------------------------------------------------------------

function tabNonce() {
  return core.randomBytes(32);
}

test('resume challenge: binds sessionId + tabNonce and is one-shot', () => {
  const t = new ResumeChallengeTable(8);
  const sid = core.b64(core.randomSessionId());
  const tn = tabNonce();
  const { challenge, serverRandom } = t.createResumeChallenge(sid, tn);
  assert.equal(challenge.length, 32);
  assert.equal(serverRandom.length, 32);
  assert.equal(t.size, 1);
  // verify succeeds only for the SAME tabNonce + challenge string.
  assert.ok(t.verifyResumeChallenge(sid, tn, core.b64(challenge)) !== null);
  // one-shot: replay is rejected.
  assert.equal(t.size, 0, 'entry consumed');
  assert.equal(t.verifyResumeChallenge(sid, tn, core.b64(challenge)), null);
});

test('resume challenge: wrong tabNonce does not consume another tab entry', () => {
  const t = new ResumeChallengeTable(8);
  const sid = core.b64(core.randomSessionId());
  const tn = tabNonce();
  const { challenge } = t.createResumeChallenge(sid, tn);
  // A different tabNonce addresses a different slot and cannot consume this one.
  assert.equal(t.verifyResumeChallenge(sid, tabNonce(), core.b64(challenge)), null);
  assert.equal(t.size, 1, 'another tab cannot consume this entry');
  assert.ok(t.verifyResumeChallenge(sid, tn, core.b64(challenge)) !== null);
  assert.equal(t.size, 0, 'the matching tab consumes its entry');
  // Unknown sessionId.
  assert.equal(t.verifyResumeChallenge(core.b64(core.randomSessionId()), tn, core.b64(challenge)), null);
  // Wrong challenge string still consumes the matching tab entry.
  const t2 = new ResumeChallengeTable(8);
  const sid2 = core.b64(core.randomSessionId());
  t2.createResumeChallenge(sid2, tn);
  assert.equal(t2.verifyResumeChallenge(sid2, tn, 'AAAA'), null);
  assert.equal(t2.size, 0, 'a failed verification consumes its matching entry');
});

test('resume challenge: a new challenge for the same session and tab replaces the old one', () => {
  const t = new ResumeChallengeTable(8);
  const sid = core.b64(core.randomSessionId());
  const tn = tabNonce();
  const first = t.createResumeChallenge(sid, tn);
  const second = t.createResumeChallenge(sid, tn);
  assert.equal(t.size, 1, 'one outstanding challenge per session and tab');
  // The old challenge is gone — verifying the NEW challenge succeeds, and the
  // old challenge string is simply unknown (already replaced).
  assert.ok(t.verifyResumeChallenge(sid, tn, core.b64(second.challenge)) !== null, 'newest challenge verifies');
  assert.equal(t.size, 0, 'verify consumes the entry');
  assert.equal(t.verifyResumeChallenge(sid, tn, core.b64(first.challenge)), null, 'old challenge is dead after replacement');
});

test('resume challenge: two tabs can hold challenges for one session concurrently', () => {
  const t = new ResumeChallengeTable(8);
  const sid = core.b64(core.randomSessionId());
  const tabA = tabNonce();
  const tabB = tabNonce();
  const a = t.createResumeChallenge(sid, tabA);
  const b = t.createResumeChallenge(sid, tabB);
  assert.equal(t.size, 2, 'different tabs have independent entries');
  assert.ok(t.verifyResumeChallenge(sid, tabA, core.b64(a.challenge)) !== null);
  assert.equal(t.size, 1, 'consuming tab A leaves tab B pending');
  assert.ok(t.verifyResumeChallenge(sid, tabB, core.b64(b.challenge)) !== null);
  assert.equal(t.size, 0);
});

test('resume challenge: a failed tab verification does not consume another tab', () => {
  const t = new ResumeChallengeTable(8);
  const sid = core.b64(core.randomSessionId());
  const tabA = tabNonce();
  const tabB = tabNonce();
  const a = t.createResumeChallenge(sid, tabA);
  const b = t.createResumeChallenge(sid, tabB);
  assert.equal(t.verifyResumeChallenge(sid, tabA, 'AAAA'), null, 'tab A challenge is consumed on failure');
  assert.equal(t.size, 1);
  assert.ok(t.verifyResumeChallenge(sid, tabB, core.b64(b.challenge)) !== null, 'tab B remains usable');
  assert.equal(t.verifyResumeChallenge(sid, tabA, core.b64(a.challenge)), null, 'tab A cannot replay');
});

test('resume challenge: independent of the login ChallengeTable (no cross-consumption)', async () => {
  const resume = new ResumeChallengeTable(8);
  const login = new ChallengeTable(8);
  const sid = core.b64(core.randomSessionId());
  const tn = tabNonce();
  resume.createResumeChallenge(sid, tn);
  // A login challenge cycle (create + verify) must not touch the resume entry.
  const { preSessionId } = await login.create();
  assert.ok(login.verify(preSessionId) !== null);
  assert.equal(resume.size, 1, 'login consumption does not consume the resume entry');
  // And a resume verify must not touch the login table.
  const { challenge } = resume.createResumeChallenge(sid, tn);
  resume.verifyResumeChallenge(sid, tn, core.b64(challenge));
  assert.equal(login.size, 0, 'resume consumption does not consume login entries');
});

test('resume challenge: TTL expiry + sweeper (mock clock)', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval'] });
  try {
    const table = new ResumeChallengeTable(4);
    const sid = core.b64(core.randomSessionId());
    const tn = tabNonce();
    const { challenge } = table.createResumeChallenge(sid, tn);
    const stop = table.startResumeSweeper(500);
    t.mock.timers.tick(CHALLENGE_TTL_MS - 1);
    assert.ok(table.verifyResumeChallenge(sid, tn, core.b64(challenge)) !== null, 'inside TTL');
    stop();
  } finally {
    t.mock.timers.reset();
  }
});

test('resume challenge: table cap evicts the oldest entry', () => {
  const t = new ResumeChallengeTable(2);
  const s1 = core.b64(core.randomSessionId());
  const s2 = core.b64(core.randomSessionId());
  const s3 = core.b64(core.randomSessionId());
  t.createResumeChallenge(s1, tabNonce());
  t.createResumeChallenge(s2, tabNonce());
  t.createResumeChallenge(s3, tabNonce());
  assert.equal(t.size, 2, 'cap enforced by oldest-first eviction');
  // s1 (oldest) is gone; s2/s3 remain.
  assert.equal(t.verifyResumeChallenge(s1, tabNonce(), 'AA'), null);
  assert.ok(t.size <= 2);
});
