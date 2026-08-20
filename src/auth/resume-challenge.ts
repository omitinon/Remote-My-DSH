// One-time resume challenges (REMOTE_PASSIVE_MITM_PLAN §2.3/§6). Fully
// independent from the login ChallengeTable (src/auth/challenge.ts): the login
// table is keyed by preSessionId and carries a disposable ECDH key pair; this
// table is keyed by the main sessionId (b64) and carries a 32B CSPRNG challenge
// bound to a specific (sessionId, tabNonce) pair. Consuming one table must
// never consume entries of the other, so a login flood cannot eat a pending
// resume challenge or vice versa.
//
// Semantics (mirrors the login table's one-shot discipline, v7):
//   - createResumeChallenge binds the challenge to sessionId + tabNonce and
//     gives it the same 60s TTL (CHALLENGE_TTL_MS).
//   - verifyResumeChallenge consumes the entry unconditionally on the first
//     call (success or failure), so a challenge is never used twice — a replayed
//     proof or a mismatched binding both kill the challenge for good.
//   - verifyResumeChallenge ALSO deletes every other outstanding challenge of
//     the same sessionId: a resumed tab only ever needs one active challenge,
//     and an attacker who recorded the latest proof must not be able to replay
//     it against an older unconsumed challenge. A fresh sessionId always derives
//     a fresh 32B challenge, so even a lost challenge simply triggers one extra
//     retry through the normal two-phase handshake.
//   - startResumeSweeper prunes expired entries periodically; entries are also
//     capped (MAX_RESUME_CHALLENGES, oldest evicted first) so a flood of
//     challenge requests can never grow the map unboundedly.
import * as core from '../protocol/core.js';
import { CHALLENGE_TTL_MS } from '../protocol/core.js';

const MAX_RESUME_CHALLENGES = 256;
const CHALLENGE_LEN = 32;
const RESUME_SWEEP_INTERVAL_MS = 30_000;

export interface ResumeChallengeEntry {
  challenge: Uint8Array;
  /** Proof-binding random (32B): returned to the client at challenge time,
   * carried inside the AEAD proof, and reused verbatim as the Ks_tab
   * server_random (so the tab-derivation logic is byte-identical to the old
   * single-roundtrip resume — REMOTE_PASSIVE_MITM_PLAN §6). */
  serverRandom: Uint8Array;
  tabNonce: Uint8Array;
  createdAt: number;
}

export class ResumeChallengeTable {
  private map = new Map<string, ResumeChallengeEntry>();
  private max: number;

  constructor(max = MAX_RESUME_CHALLENGES) {
    this.max = max;
  }

  /** Create a fresh one-time challenge bound to (sessionId, tabNonce). */
  createResumeChallenge(sessionIdB64: string, tabNonce: Uint8Array): {
    challenge: Uint8Array;
    serverRandom: Uint8Array;
  } {
    // Evict the oldest entry at the cap (a resumed tab keeps at most one
    // outstanding challenge, so a challenge-request flood is the only way the
    // map could grow — cap it).
    if (this.map.size >= this.max) {
      let oldestKey: string | null = null;
      let oldestAt = Infinity;
      for (const [k, v] of this.map) {
        if (v.createdAt < oldestAt) {
          oldestAt = v.createdAt;
          oldestKey = k;
        }
      }
      if (oldestKey !== null) this.map.delete(oldestKey);
    }
    const challenge = core.randomBytes(CHALLENGE_LEN);
    const serverRandom = core.randomBytes(32);
    this.map.set(sessionIdB64, { challenge, serverRandom, tabNonce, createdAt: Date.now() });
    return { challenge, serverRandom };
  }

  /**
   * One-shot consume, keyed by the sessionId (a resumed tab needs at most one
   * live challenge at a time). Returns the entry only when it exists, is inside
   * its TTL and was minted for the exact same tabNonce; the entry is deleted
   * first in every case (including a binding mismatch and expiry), so a
   * challenge can never be used twice.
   */
  verifyResumeChallenge(
    sessionIdB64: string,
    tabNonce: Uint8Array,
    challengeB64: string,
  ): ResumeChallengeEntry | null {
    const rec = this.map.get(sessionIdB64);
    if (!rec) return null;
    // Consume unconditionally first, then validate — one-shot semantics.
    this.map.delete(sessionIdB64);
    if (Date.now() - rec.createdAt > CHALLENGE_TTL_MS) return null;
    if (!core.bytesEqual(rec.tabNonce, tabNonce)) return null;
    const expected = core.b64(rec.challenge);
    // A base64 charset/structure mismatch on the client side is a failed
    // challenge, never a new one — compare with a length pre-check so a
    // malformed challenge string still fails cleanly.
    if (challengeB64.length !== expected.length || challengeB64 !== expected) return null;
    return rec;
  }

  get size(): number {
    return this.map.size;
  }

  /** Periodic sweep of expired challenges (unconsumed entries from dead tabs). */
  startResumeSweeper(intervalMs: number = RESUME_SWEEP_INTERVAL_MS): () => void {
    const timer = setInterval(() => {
      const cutoff = Date.now() - CHALLENGE_TTL_MS;
      for (const [id, rec] of this.map) {
        if (rec.createdAt < cutoff) this.map.delete(id);
      }
    }, intervalMs);
    if (typeof timer.unref === 'function') timer.unref();
    return () => clearInterval(timer);
  }
}
