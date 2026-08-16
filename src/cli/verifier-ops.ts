// Verifier operations for the CLI (PLAN.md §5.1, decisions D2/D7).
// Delegates storage to the server-side VerifierStore (src/auth/verifier.ts) and
// mirrors its record layout exactly:
//   k     = PBKDF2-SHA256(token, salt, iterations)            (32B)
//   nonce = HKDF(salt, info="dsh-remote-verifier")[0:12]      (deterministic, NOT stored)
//   V     = AES-GCM(pepper, k)                                (48B = 32B + tag)
//   salt  = random 16B
// The pepper is kept in a separate file so that a leaked verifier record alone
// is NOT usable as a login credential (D7).
//
// Files in the profile dir:
//   remote-pepper.key     — server-side pepper (0600 / NTFS ACL best-effort)
//   remote-verifier.json  — { salt: b64, V: b64, iterations }
import path from 'node:path';
import { promises as fs } from 'node:fs';
import * as core from '../protocol/core.js';
import { VerifierStore, verifierNonce } from '../auth/verifier.js';
import { profileDir } from '../config.js';

export const PEPPER_FILE = 'remote-pepper.key';
export const VERIFIER_FILE = 'remote-verifier.json';

const SALT_LEN = 16;
const te = new TextEncoder();

/**
 * Derive k from the token and store the pepper-wrapped verifier record.
 * Rotation is the same operation: a fresh k yields a fresh V that overwrites
 * the previous record. Old sessions die with the next request because the
 * server's verifier-fingerprint monitor kills all active sessions on change
 * (server contract, PLAN.md §5.2 / §6).
 */
export async function generateVerifier(token: string, iterations: number): Promise<void> {
  const store = new VerifierStore(profileDir());
  const salt = core.randomBytes(SALT_LEN);
  const k = await core.pbkdf2(te.encode(token), salt, iterations);
  const pepper = await store.getPepper();
  const key = await core.aesKeyFromBytes(pepper);
  const nonce = await verifierNonce(salt); // deterministic; matches the server
  const v = await core.aesGcmEncrypt(key, nonce, k);
  await store.save(salt, v, iterations);
}

/** Delete verifier + pepper files (`dsh-remote token --disable`). Idempotent. */
export async function removeVerifier(): Promise<void> {
  const dir = profileDir();
  await fs.rm(path.join(dir, VERIFIER_FILE), { force: true });
  await fs.rm(path.join(dir, PEPPER_FILE), { force: true });
}
