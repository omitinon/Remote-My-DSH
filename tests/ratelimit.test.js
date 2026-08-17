// Login rate-limiter tests (PLAN.md §9 限流测试 v5/v6): exponential backoff
// 1s->2s->4s capped, reset on success, XFF trust (knownProxy only). Imports
// src/auth/ratelimit.ts only. Backoff uses the default maxBackoffMs unless a
// smaller value is given explicitly.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RateLimiter, rateKeyFor } from '../src/auth/ratelimit.ts';

// ---------------------------------------------------------------------------
// 1. exponential backoff + cap
// ---------------------------------------------------------------------------

test('backoff sequence 1s -> 2s -> 4s (exponential)', (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const rl = new RateLimiter({ baseBackoffMs: 1000 });
    assert.equal(rl.check('k'), 0, 'no record -> allowed');
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 1000);
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 2000);
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 4000);
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 8000);
  } finally {
    t.mock.timers.reset();
  }
});

test('backoff caps at maxBackoffMs', (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const rl = new RateLimiter({ baseBackoffMs: 1000, maxBackoffMs: 2500 });
    rl.recordFailure('k'); // 1000
    rl.recordFailure('k'); // 2000
    rl.recordFailure('k'); // min(4000, 2500) = 2500
    rl.recordFailure('k'); // 2500 (capped)
    assert.equal(rl.check('k'), 2500);
    // keep hammering — never exceeds the cap
    for (let i = 0; i < 10; i++) rl.recordFailure('k');
    assert.equal(rl.check('k'), 2500);
  } finally {
    t.mock.timers.reset();
  }
});

test('default options: base 1000ms, max 300_000ms', (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const rl = new RateLimiter();
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 1000);
    // drive to the ceiling: level 9 would be 256s -> capped at 300s
    for (let i = 0; i < 9; i++) rl.recordFailure('k');
    assert.equal(rl.check('k'), 300_000);
  } finally {
    t.mock.timers.reset();
  }
});

test('backoff expires after the wait elapses', (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const rl = new RateLimiter({ baseBackoffMs: 1000 });
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 1000);
    t.mock.timers.tick(999);
    assert.equal(rl.check('k'), 1, 'still blocked for the remainder');
    t.mock.timers.tick(2);
    assert.equal(rl.check('k'), 0, 'block released and state cleaned');
  } finally {
    t.mock.timers.reset();
  }
});

// ---------------------------------------------------------------------------
// 2. reset on successful login
// ---------------------------------------------------------------------------

test('successful login resets the backoff to zero; next failure restarts at level 1', (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const rl = new RateLimiter({ baseBackoffMs: 1000 });
    rl.recordFailure('k');
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 2000);
    rl.reset('k');
    assert.equal(rl.check('k'), 0);
    rl.recordFailure('k');
    assert.equal(rl.check('k'), 1000, 'a fresh failure starts the ramp over');
  } finally {
    t.mock.timers.reset();
  }
});

test('keys are independent — one source cannot lock out another (shared IP / no global lock)', (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const rl = new RateLimiter({ baseBackoffMs: 1000 });
    rl.recordFailure('a');
    assert.equal(rl.check('a'), 1000);
    assert.equal(rl.check('b'), 0, 'other sources unaffected');
    assert.equal(rl.check('pre:user-x'), 0);
  } finally {
    t.mock.timers.reset();
  }
});

// ---------------------------------------------------------------------------
// 3. XFF trust — only knownProxy XFF is honoured
// ---------------------------------------------------------------------------

test('rateKeyFor: trusts XFF only when the direct peer is a known proxy', () => {
  const pre = new Uint8Array(16).fill(7);
  const proxyReq = { socket: { remoteAddress: '127.0.0.1' }, headers: { 'x-forwarded-for': '203.0.113.9' } };

  // peer is a known proxy -> key on the real XFF first hop
  assert.equal(rateKeyFor(proxyReq, pre, ['127.0.0.1']), 'ip:203.0.113.9');

  // attacker forges XFF but is NOT a known proxy -> XFF ignored, key on peer
  const attacker = { socket: { remoteAddress: '198.51.100.77' }, headers: { 'x-forwarded-for': '203.0.113.9' } };
  assert.equal(rateKeyFor(attacker, pre, ['127.0.0.1']), 'ip:198.51.100.77');
  assert.equal(rateKeyFor(attacker, pre, ['10.0.0.9', '127.0.0.1']), 'ip:198.51.100.77');
});

test('rateKeyFor: multi-hop XFF keeps only the first (client) hop', () => {
  const pre = new Uint8Array(16).fill(7);
  const multi = {
    socket: { remoteAddress: '127.0.0.1' },
    headers: { 'x-forwarded-for': '198.51.100.4, 10.0.0.2, 127.0.0.1' },
  };
  assert.equal(rateKeyFor(multi, pre, ['127.0.0.1']), 'ip:198.51.100.4');
});

test('rateKeyFor: no knownProxy + XFF present -> per-attempt key', () => {
  const pre = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const req = { socket: { remoteAddress: '203.0.113.9' }, headers: { 'x-forwarded-for': '203.0.113.9' } };
  assert.equal(rateKeyFor(req, pre, []), 'pre:' + Buffer.from(pre).toString('hex'));
  const pre2 = new Uint8Array(16).fill(9);
  assert.notEqual(rateKeyFor(req, pre2, []), rateKeyFor(req, pre, []));
});

test('untrusted XFF uses bounded per-attempt buckets', () => {
  const req = { socket: { remoteAddress: '198.51.100.77' }, headers: { 'x-forwarded-for': '203.0.113.9' } };
  assert.equal(rateKeyFor(req, new Uint8Array(16).fill(1), []), 'pre:' + Buffer.from(new Uint8Array(16).fill(1)).toString('hex'));
  assert.equal(rateKeyFor(req, new Uint8Array(16).fill(1), []), rateKeyFor(req, new Uint8Array(16).fill(1), []));
});

test('rate limiter evicts old keys and expires stale entries', (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const rl = new RateLimiter({ maxEntries: 2, entryTtlMs: 1000 });
    rl.recordFailure('a'); rl.recordFailure('b'); rl.recordFailure('c');
    assert.equal(rl.check('a'), 0);
    assert.ok(rl.check('b') > 0 || rl.check('c') > 0);
    t.mock.timers.tick(1001);
    assert.equal(rl.check('b'), 0);
    assert.equal(rl.check('c'), 0);
  } finally { t.mock.timers.reset(); }
});
test('rateKeyFor: no XFF -> socket peer address', () => {
  const pre = new Uint8Array(16).fill(7);
  const req = { socket: { remoteAddress: '10.1.1.1' }, headers: {} };
  assert.equal(rateKeyFor(req, pre, ['127.0.0.1']), 'ip:10.1.1.1');
  assert.equal(rateKeyFor(req, pre, []), 'ip:10.1.1.1');
});

test('rateKeyFor: XFF given as an array uses its first element', () => {
  const pre = new Uint8Array(16).fill(7);
  const req = {
    socket: { remoteAddress: '127.0.0.1' },
    headers: { 'x-forwarded-for': ['10.9.9.9', '10.0.0.1'] },
  };
  assert.equal(rateKeyFor(req, pre, ['127.0.0.1']), 'ip:10.9.9.9');
});
