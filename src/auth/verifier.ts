// VerifierStore (PLAN.md §5.1, D2/D7): V = AEAD-Encrypt(pepper, k) under the
// v9 ChaCha20-Poly1305 engine with k = PBKDF2(token, salt). The pepper and the
// verifier live in separate files so that leaking the verifier alone (no
// pepper) yields no login capability.
// All protocol crypto goes through src/protocol/core.js.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import * as core from '../protocol/core.js';

const PEPPER_LEN = 32;
const VERIFIER_FILE = 'remote-verifier.json';
const PEPPER_FILE = 'remote-pepper.key';
const VERIFIER_NONCE_INFO = 'remote-my-dsh-verifier';
// Refresh credential layout (REMOTE_AUTH_REFRESH_PLAN §3.2): the 88-byte blob
// b64( rid(32) ‖ fp(32) ‖ exp_be(8) ‖ tag(16) ) is verified on the server only.
const RID_LEN = 32;
const FP_LEN = 32;
const EXP_LEN = 8;
const TAG_LEN = 16;
const R_LEN = RID_LEN + FP_LEN + EXP_LEN + TAG_LEN;

/**
 * Absolute expiry (ms since epoch) for a refresh credential minted at `now`.
 * This mirrors config.ts parseRefreshExp exactly, kept local so this module
 * stays importable from type-stripped test entry points (no runtime dependency
 * on the .ts-only config module — the two must stay in lockstep).
 * 'once'/'permanent' carry exp=0 (never time-expire; 'once' is enforced by the
 * single-use consumed set, 'permanent' by token-rotation fp matching only).
 */
export function refreshExpMs(refresh: string, now: number): number {
  const mult: Record<string, number> = {
    '10m': 600_000,
    '30m': 1_800_000,
    '1h': 3_600_000,
    '3h': 10_800_000,
    '6h': 21_600_000,
    '12h': 43_200_000,
    '1d': 86_400_000,
  };
  const ms = mult[refresh];
  if (ms === undefined) return 0; // 'once' | 'permanent' (or unknown -> never time-expire)
  return now + ms;
}

export interface VerifierRecord {
  salt: Uint8Array;
  V: Uint8Array;
  iterations: number;
}

/**
 * Deterministic AEAD nonce derived from the salt (v9 ChaCha20-Poly1305). The
 * nonce is not stored in the verifier file; deriving it from the (per-token
 * random) salt keeps the (pepper, nonce) pair unique across re-encryptions
 * after token rotation.
 */
export async function verifierNonce(salt: Uint8Array): Promise<Uint8Array> {
  const h = await core.hkdf(salt, new TextEncoder().encode(VERIFIER_NONCE_INFO));
  return h.slice(0, core.NONCE_LEN);
}

/** Recover k by decrypting V with the pepper (throws on MAC failure). */
export async function recoverK(
  verifier: VerifierStore,
  rec: VerifierRecord,
): Promise<Uint8Array> {
  const pepper = await verifier.getPepper();
  const nonce = await verifierNonce(rec.salt);
  const key = await core.aeadKeyFromBytes(pepper);
  return core.aeadDecrypt(key, nonce, rec.V);
}

export class VerifierStore {
  private dir: string;
  private pepperCreated = false;
  private pepper: Uint8Array | null = null;

  constructor(dir: string) {
    this.dir = dir;
  }

  async load(): Promise<VerifierRecord | null> {
    const p = this.verifierPath();
    if (!fs.existsSync(p)) return null;
    let raw: Record<string, unknown>;
    try {
      raw = JSON.parse(fs.readFileSync(p, 'utf8')) as Record<string, unknown>;
    } catch {
      return null;
    }
    if (typeof raw.salt !== 'string' || typeof raw.V !== 'string' || typeof raw.iterations !== 'number') {
      return null;
    }
    return {
      salt: core.unb64(raw.salt),
      V: core.unb64(raw.V),
      iterations: raw.iterations,
    };
  }

  async save(salt: Uint8Array, V: Uint8Array, iterations: number): Promise<void> {
    fs.mkdirSync(this.dir, { recursive: true });
    const data = {
      salt: core.b64(salt),
      V: core.b64(V),
      iterations,
    };
    fs.writeFileSync(this.verifierPath(), JSON.stringify(data), { encoding: 'utf8', mode: 0o600 });
  }

  /** Load or create the 32-byte pepper. Posix chmod 0600; Windows best-effort. */
  async getPepper(): Promise<Uint8Array> {
    if (this.pepper) return this.pepper;
    const p = this.pepperPath();
    if (fs.existsSync(p)) {
      const b = fs.readFileSync(p);
      if (b.length !== PEPPER_LEN) throw new Error('gateway: remote-pepper.key has the wrong size; reset the token');
      this.pepper = new Uint8Array(b);
      return this.pepper;
    }
    const pepper = core.randomBytes(PEPPER_LEN);
    fs.mkdirSync(this.dir, { recursive: true });
    fs.writeFileSync(p, Buffer.from(pepper), { mode: 0o600 });
    this.lockdown(p);
    this.pepper = pepper;
    this.pepperCreated = true;
    return pepper;
  }

  /** Whether getPepper() created a new pepper on this run (for startup hints). */
  wasPepperCreated(): boolean {
    return this.pepperCreated;
  }

  /**
   * File fingerprint for token-rotation detection (PLAN.md §6). Any change to
   * the verifier file — i.e. a token rotation re-encrypting V — changes the
   * digest, and the session manager kills all sessions on change.
   */
  async verifyFileFingerprint(): Promise<string> {
    const p = this.verifierPath();
    const data = fs.existsSync(p) ? fs.readFileSync(p) : Buffer.alloc(0);
    return createHash('sha256').update(data).digest('hex');
  }

  private verifierPath(): string {
    return path.join(this.dir, VERIFIER_FILE);
  }

  private pepperPath(): string {
    return path.join(this.dir, PEPPER_FILE);
  }

  /** Restrict ACLs as best as the platform allows; Windows is best-effort. */
  private lockdown(p: string): void {
    try {
      fs.chmodSync(p, 0o600);
    } catch {
      // On Windows chmod is often a no-op; the startup path logs an ACL hint.
    }
  }
}

// --- refresh credentials (REMOTE_AUTH_REFRESH_PLAN §3.2) ---------------------
// R = b64( rid(32) ‖ fp(32) ‖ exp_be(8) ‖ tag(16) ); tag = HMAC-SHA256(pepper,
// rid ‖ fp ‖ exp_be)[0:16]. The server mints R at login (remember=true) and
// verifies it on /remote/refresh, where it mints a brand-new main session from
// Ks = HKDF(rid, 'refresh' ‖ serverRandom) — no verifier PBKDF2, no persisted
// session, works across a gateway restart. fp pins R to the current verifier
// file, so a token rotation revokes every outstanding R.

/** Current verifier file fingerprint as raw 32 bytes (fp field of R). */
async function currentFingerprint(verifier: VerifierStore): Promise<Uint8Array> {
  const fpHex = await verifier.verifyFileFingerprint();
  return new Uint8Array(Buffer.from(fpHex, 'hex'));
}

/** 8-byte big-endian expiry timestamp (ms since epoch; 0 = never expires). */
function expToBytes(exp: number): Uint8Array {
  const out = new Uint8Array(EXP_LEN);
  new DataView(out.buffer).setBigInt64(0, BigInt(exp), false);
  return out;
}

/**
 * Mint a refresh credential for the current verifier + refresh policy.
 * Returns the base64 R blob handed to the client on login (remember=true).
 */
export async function issueRefresh(verifier: VerifierStore, refreshCfg: string): Promise<string> {
  const rid = core.randomBytes(RID_LEN);
  const fp = await currentFingerprint(verifier);
  const exp = expToBytes(refreshExpMs(refreshCfg, Date.now()));
  const pepper = await verifier.getPepper();
  const mac = createHmac('sha256', Buffer.from(pepper))
    .update(Buffer.from(rid))
    .update(Buffer.from(fp))
    .update(Buffer.from(exp))
    .digest()
    .subarray(0, TAG_LEN);
  const blob = new Uint8Array(R_LEN);
  blob.set(rid, 0);
  blob.set(fp, RID_LEN);
  blob.set(exp, RID_LEN + FP_LEN);
  blob.set(mac, RID_LEN + FP_LEN + EXP_LEN);
  return core.b64(blob);
}

export type RefreshVerifyResult =
  | { ok: true; rid: Uint8Array }
  | { ok: false; reason: 'bad-refresh' | 'expired' | 'rotated' };

/**
 * Verify an R blob: length, HMAC tag (pepper), time expiry and verifier
 * fingerprint binding. Returns the embedded rid on success so the caller can
 * derive Ks = HKDF(rid, 'refresh' ‖ serverRandom) without touching the token.
 */
export async function verifyRefresh(
  verifier: VerifierStore,
  blob: string,
): Promise<RefreshVerifyResult> {
  let raw: Uint8Array;
  try {
    raw = core.unb64(blob);
  } catch {
    return { ok: false, reason: 'bad-refresh' };
  }
  if (raw.length !== R_LEN) return { ok: false, reason: 'bad-refresh' };
  const rid = raw.slice(0, RID_LEN);
  const fp = raw.slice(RID_LEN, RID_LEN + FP_LEN);
  const exp = raw.slice(RID_LEN + FP_LEN, RID_LEN + FP_LEN + EXP_LEN);
  const tag = raw.slice(RID_LEN + FP_LEN + EXP_LEN);
  // Constant-time tag compare; a length mismatch is already bad-refresh.
  const pepper = await verifier.getPepper();
  const expect = createHmac('sha256', Buffer.from(pepper))
    .update(Buffer.from(rid))
    .update(Buffer.from(fp))
    .update(Buffer.from(exp))
    .digest()
    .subarray(0, TAG_LEN);
  if (!timingSafeEqual(Buffer.from(tag), Buffer.from(expect))) {
    return { ok: false, reason: 'bad-refresh' };
  }
  const expMs = Number(new DataView(exp.buffer, exp.byteOffset, EXP_LEN).getBigInt64(0, false));
  if (expMs !== 0 && Date.now() > expMs) return { ok: false, reason: 'expired' };
  const nowFp = await currentFingerprint(verifier);
  if (!timingSafeEqual(Buffer.from(fp), Buffer.from(nowFp))) {
    return { ok: false, reason: 'rotated' };
  }
  return { ok: true, rid };
}
