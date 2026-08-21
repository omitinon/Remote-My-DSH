// One-time device/refresh challenges (REMOTE_PASSIVE_MITM_PLAN §2.2/§5.3 +
// §6.3). Fully independent from the login ChallengeTable (src/auth/challenge.ts)
// and the resume table (src/auth/resume-challenge.ts): the login table is keyed
// by preSessionId with a disposable ECDH pair, the resume table by sessionId
// with a 32B challenge, and this table is keyed by deviceId with a 32B
// challenge + a disposable server ECDH ephemeral key pair (device-proof
// refresh). Consuming one table must never consume entries of another, so a
// login flood cannot eat a pending device challenge or vice versa.
//
// Semantics (mirrors the login table's one-shot discipline, v7):
//   - createDeviceChallenge binds the challenge to a deviceId and gives it the
//     same 60s TTL (CHALLENGE_TTL_MS). It also generates a one-shot server
//     ephemeral ECDH pair — the client derives Kp_device from
//     ECDH(devicePriv, serverEphemeralPub) — and returns the public half.
//   - verifyDeviceChallenge consumes the entry unconditionally on the first
//     call (success or failure), so a challenge is never used twice — a
//     replayed proof, a wrong devicePub or a cross-op proof all kill the
//     challenge for good.
//   - startSweeper prunes expired entries periodically; entries are also
//     capped (MAX_DEVICE_CHALLENGES, oldest evicted first).
import * as core from '../protocol/core.js';
import { CHALLENGE_TTL_MS } from '../protocol/core.js';

const MAX_DEVICE_CHALLENGES = 256;
const CHALLENGE_LEN = 32;
const SWEEP_INTERVAL_MS = 30_000;

export interface DeviceChallengeEntry {
  challenge: Uint8Array;
  /** Current registry rid bound when the challenge was created. */
  ridHex: string;
  /** One-shot server ECDH ephemeral public key (raw 65B). The client derives
   * Kp_device = HKDF(ECDH(devicePriv, serverEphemeralPub), info=deviceProof)
   * with it; the matching private key is discarded with the consumed entry
   * (v7 discipline). */
  serverEphemeralPub: Uint8Array;
  serverEphemeralPriv: Uint8Array;
  createdAt: number;
}

export class DeviceChallengeTable {
  private map = new Map<string, DeviceChallengeEntry>();
  private max: number;

  constructor(max = MAX_DEVICE_CHALLENGES) {
    this.max = max;
  }

  /** Create a fresh one-time challenge + ephemeral server ECDH pair for a
   * device (device-proof refresh). */
  async createDeviceChallenge(deviceId: string, ridHex: string): Promise<{
    challenge: Uint8Array;
    serverEphemeralPub: Uint8Array;
  }> {
    // Evict the oldest entry at the cap (a device needs at most one live
    // challenge — a challenge-request flood is the only growth path).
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
    const pair = await core.generateEcdhKeyPair();
    this.map.set(deviceId, {
      challenge,
      ridHex,
      serverEphemeralPub: pair.publicKey,
      serverEphemeralPriv: pair.privateKey,
      createdAt: Date.now(),
    });
    return { challenge, serverEphemeralPub: pair.publicKey };
  }

  /**
   * One-shot consume, keyed by the deviceId (a device needs at most one live
   * challenge at a time). Returns the entry only when it exists and is inside
   * its TTL; the entry is deleted first in every case (including expiry), so a
   * challenge can never be used twice. The server ECDH private key is dropped
   * together with the entry.
   */
  verifyDeviceChallenge(deviceId: string, challengeB64: string): DeviceChallengeEntry | null {
    const rec = this.map.get(deviceId);
    if (!rec) return null;
    // Consume unconditionally first, then validate — one-shot semantics.
    this.map.delete(deviceId);
    if (Date.now() - rec.createdAt > CHALLENGE_TTL_MS) return null;
    const expected = core.b64(rec.challenge);
    // A base64 charset/structure mismatch on the client side is a failed
    // challenge, never a new one.
    if (challengeB64.length !== expected.length || challengeB64 !== expected) return null;
    return rec;
  }

  get size(): number {
    return this.map.size;
  }

  /** Periodic sweep of expired challenges (unconsumed entries from dead tabs). */
  startSweeper(intervalMs: number = SWEEP_INTERVAL_MS): () => void {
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
