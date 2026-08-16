// VerifierStore (PLAN.md §5.1, D2/D7): V = AEAD-Encrypt(pepper, k) under the
// v9 ChaCha20-Poly1305 engine with k = PBKDF2(token, salt). The pepper and the
// verifier live in separate files so that leaking the verifier alone (no
// pepper) yields no login capability.
// All protocol crypto goes through src/protocol/core.js.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import * as core from '../protocol/core.js';

const PEPPER_LEN = 32;
const VERIFIER_FILE = 'remote-verifier.json';
const PEPPER_FILE = 'remote-pepper.key';
const VERIFIER_NONCE_INFO = 'dsh-remote-verifier';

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
