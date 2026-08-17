// One-time login challenges (PLAN.md §5.1): 32B CSPRNG challenge + 16B
// preSessionId + a one-shot server ECDH key pair (D17). verify() consumes the
// entry on success or failure and drops the server ECDH private key reference
// (v7: a consumed challenge can never be replayed, and its private key is
// destroyed together with the entry).
import * as core from '../protocol/core.js';
import { CHALLENGE_TTL_MS } from '../protocol/core.js';

const MAX_CHALLENGES = 256;
const PRE_SESSION_LEN = 16;
const CHALLENGE_LEN = 32;

export class RateLimitedError extends Error {
  constructor(message = 'too many outstanding challenges') {
    super(message);
    this.name = 'RateLimitedError';
  }
}

export interface ChallengeEntry {
  challenge: Uint8Array;
  serverPub: Uint8Array;
  /** One-shot ECDH private key (Uint8Array, engine format — discarded with
   * the consumed challenge, v7). */
  privateKey: Uint8Array;
}

export class ChallengeTable {
  private map = new Map<string, { entry: ChallengeEntry; createdAt: number }>();
  private max: number;
  /** Reservations made before async ECDH generation completes. */
  private pendingCreates = 0;

  constructor(max = MAX_CHALLENGES) {
    this.max = max;
  }

  /** Create a fresh one-time challenge with a disposable ECDH key pair. */
  async create(): Promise<{
    challenge: Uint8Array;
    preSessionId: Uint8Array;
    serverPub: Uint8Array;
  }> {
    if (this.map.size + this.pendingCreates >= this.max) {
      throw new RateLimitedError('challenge table full');
    }
    this.pendingCreates++;
    try {
      const preSessionId = core.randomBytes(PRE_SESSION_LEN);
      const challenge = core.randomBytes(CHALLENGE_LEN);
      const { publicKey, privateKey } = await core.generateEcdhKeyPair();
      this.map.set(core.b64(preSessionId), {
        entry: { challenge, serverPub: publicKey, privateKey },
        createdAt: Date.now(),
      });
      return { challenge, preSessionId, serverPub: publicKey };
    } finally {
      this.pendingCreates--;
    }
  }

  /**
   * One-shot consume. Returns the entry only when it exists and is inside its
   * TTL; the entry is deleted first in every case so a challenge is never used
   * twice (success or failure — v7).
   */
  verify(preSessionId: Uint8Array): ChallengeEntry | null {
    const id = core.b64(preSessionId);
    const rec = this.map.get(id);
    if (!rec) return null;
    this.map.delete(id); // consume first, unconditionally
    if (Date.now() - rec.createdAt > CHALLENGE_TTL_MS) return null;
    return rec.entry;
  }

  get size(): number {
    return this.map.size;
  }

  /** Periodic sweep of expired challenges (unconsumed entries from dead clients). */
  startSweeper(intervalMs = 30_000): () => void {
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
