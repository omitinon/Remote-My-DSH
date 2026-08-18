// SessionManager sliding-renewal unit tests (REMOTE_SESSION_TOKEN_POLICY_PLAN
// §3.2/§4.2).
//
// Covers the server-side session lifecycle semantics introduced by the sliding
// renewal model:
//   - browser mode: create sets expiresAt = createdAt + durationMs; touch()
//     slides the expiry forward by durationMs without touching rotateAt (the
//     24h key-rotation timeline is independent).
//   - fixed mode: touch() is a no-op (fixed sessions never slide).
//   - expired-but-not-yet-swept sessions: touch() returns false and must NOT
//     resurrect them (the ">2h disconnect clears the session" semantics).
//   - unknown ids: touch() returns false.
//   - the sweep path still reclaims expired sessions — verified by invoking the
//     manager's sweep routine directly rather than waiting out the production
//     30s sweeper interval (the interval cadence itself is a timer concern, not
//     a behaviour contract; making it observable in a unit test would need a
//     production change, which is out of scope).
//
// Each manager is constructed with the real 30s sweeper / verifier-watcher
// intervals (unref'd, so the runner never hangs) and disposed explicitly.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SessionManager } from '../lib/session/manager.js';
import * as core from '../lib/protocol/core.js';

const DURATION_MS = 43_200_000; // Explicit 12h duration used by these session semantics tests

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/** In-memory audit stub recording every audit() call (same shape as the real
 * Audit: audit(level, event, fields)). */
function makeAudit() {
  const lines = [];
  return {
    lines,
    audit(level, event, fields = {}) {
      lines.push({ level, event, ...fields });
    },
  };
}

/** Minimal VerifierStore stand-in; the verifier-watcher only reads the file
 * fingerprint and never writes, so a constant promise is enough. */
const fakeVerifier = {
  verifyFileFingerprint: async () => 'fp-unchanged',
};

function makeManager(policy = { fixed: false, durationMs: DURATION_MS }) {
  const audit = makeAudit();
  const m = new SessionManager({ policy, audit, verifier: fakeVerifier, padding: 0 });
  return { m, audit };
}

// ---------------------------------------------------------------------------
// browser mode (sliding)
// ---------------------------------------------------------------------------

test('browser mode: create sets expiresAt = createdAt + durationMs', async () => {
  const { m } = makeManager();
  try {
    const s = await m.create(core.randomSessionId(), null);
    assert.equal(s.expiresAt, s.createdAt + DURATION_MS);
    assert.equal(m.activeCount, 1);
  } finally {
    m.dispose();
  }
});

test('browser mode: touch slides expiresAt forward and leaves rotateAt alone', async () => {
  const { m } = makeManager();
  try {
    const s = await m.create(core.randomSessionId(), null);
    const expiresAtBefore = s.expiresAt;
    const rotateAtBefore = s.rotateAt;
    // Let real time pass so the pushed-forward deadline is strictly later.
    await sleep(10);
    assert.equal(m.touch(s.idB64), true, 'touch returns true for a live browser session');
    assert.equal(s.rotateAt, rotateAtBefore, 'touch never touches the 24h rotation deadline');
    // New expiry = touch-time + durationMs (clock granularity tolerant).
    const remaining = s.expiresAt - Date.now();
    assert.ok(remaining > DURATION_MS - 50 && remaining <= DURATION_MS, `expiry window reset (remaining ${remaining})`);
    assert.ok(s.expiresAt > expiresAtBefore, 'expiry moved strictly forward');
    // A second touch extends again — sliding, not pinning.
    const afterFirst = s.expiresAt;
    await sleep(10);
    assert.equal(m.touch(s.idB64), true);
    assert.ok(s.expiresAt > afterFirst, 'repeated touch keeps sliding');
  } finally {
    m.dispose();
  }
});

// ---------------------------------------------------------------------------
// fixed mode
// ---------------------------------------------------------------------------

test('fixed mode: touch returns false and does not extend expiresAt', async () => {
  const { m } = makeManager({ fixed: true, durationMs: DURATION_MS });
  try {
    const s = await m.create(core.randomSessionId(), null);
    const before = s.expiresAt;
    await sleep(10);
    assert.equal(m.touch(s.idB64), false, 'fixed sessions never slide');
    assert.equal(s.expiresAt, before, 'fixed session expiry untouched');
  } finally {
    m.dispose();
  }
});

// ---------------------------------------------------------------------------
// expiry / unknown-id semantics
// ---------------------------------------------------------------------------

test('touch on an already-expired (not yet swept) session returns false and does not resurrect', async () => {
  const { m } = makeManager();
  try {
    const s = await m.create(core.randomSessionId(), null);
    s.expiresAt = Date.now() - 1; // expired, but the 30s sweeper has not run yet
    assert.equal(m.touch(s.idB64), false, 'expired session is not touchable');
    assert.ok(s.expiresAt <= Date.now(), 'expired session not resurrected');
    assert.equal(m.activeCount, 1, 'session stays until the sweep actually runs');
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

// ---------------------------------------------------------------------------
// sweep path (no regression)
// ---------------------------------------------------------------------------

test('sweep still reclaims expired sessions and audits session-close/expired', async () => {
  const SHORT_MS = 30;
  const { m, audit } = makeManager({ fixed: false, durationMs: SHORT_MS });
  try {
    const s = await m.create(core.randomSessionId(), null);
    assert.equal(m.activeCount, 1);
    await sleep(60); // safely past SHORT_MS; way below the 30s production interval
    // Drive the same sweep routine the 30s interval calls — the timer cadence
    // itself is not a contract and waiting 30s is not viable for a unit test.
    m['sweep']();
    assert.equal(m.activeCount, 0, 'expired session swept');
    assert.ok(
      audit.lines.some((l) => l.event === 'session-close' && l.reason === 'expired'),
      'sweep audits session-close with reason expired',
    );
    assert.equal(m.get(s.idB64), undefined, 'swept session no longer resolvable');
  } finally {
    m.dispose();
  }
});