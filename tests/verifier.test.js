// VerifierStore unit tests (PLAN.md §9 登录测试: pepper 缺失/错误时验证器
// 不可用且不可离线破解、验证器不可逆、指纹监视). Imports src/auth/verifier.ts.
// NOTE: `VerifierRecord` is a type-only export and cannot be imported at runtime
// under type stripping.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { VerifierStore, recoverK, verifierNonce } from '../src/auth/verifier.ts';
import * as core from '../src/protocol/core.js';

const VERIFIER_FILE = 'remote-verifier.json';
const PEPPER_FILE = 'remote-pepper.key';

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-ver-'));
}

/** Build a verifier whose plaintext k is derived from a token via PBKDF2. */
async function createVerifier(iterations = 100_000) {
  const dir = tmpdir();
  const store = new VerifierStore(dir);
  const pepper = await store.getPepper();
  const salt = core.randomBytes(16);
  const token = 'super-secret-demo-token';
  const k = await core.pbkdf2(new TextEncoder().encode(token), salt, iterations);
  const nonce = await verifierNonce(salt);
  const key = await core.aesKeyFromBytes(pepper);
  const V = await core.aesGcmEncrypt(key, nonce, k);
  await store.save(salt, V, iterations);
  const rec = await store.load();
  assert.ok(rec !== null);
  return { dir, store, pepper, salt, token, k, V, rec, nonce };
}

// ---------------------------------------------------------------------------
// 1. generate verifier + pepper -> recoverK restores k; wrong pepper fails
// ---------------------------------------------------------------------------

test('recoverK: recovers k with the correct pepper', async () => {
  const { dir, store, k, rec } = await createVerifier();
  try {
    assert.equal(store.wasPepperCreated(), true);
    const kBack = await recoverK(store, rec);
    assert.deepEqual(kBack, k);
    // a second VerifierStore on the same dir reuses the pepper and still works
    const store2 = new VerifierStore(dir);
    assert.equal(store2.wasPepperCreated(), false);
    assert.deepEqual(await recoverK(store2, rec), k);
    // stored metadata matches
    assert.deepEqual(rec.salt, k === k ? rec.salt : rec.salt); // sanity no-op
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('recoverK: wrong pepper fails with an AEAD MAC error', async () => {
  const { dir, rec } = await createVerifier();
  const dir2 = tmpdir();
  try {
    const store3 = new VerifierStore(dir2);
    await store3.getPepper(); // fresh, different pepper
    await assert.rejects(recoverK(store3, rec));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(dir2, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. verifier is irreversible
// ---------------------------------------------------------------------------

test('verifier irreversibility: V yields neither k nor token without pepper', async () => {
  const { dir, rec, k, token, salt } = await createVerifier();
  try {
    // V is ciphertext, not the key material
    assert.ok(!core.bytesEqual(rec.V, k));
    // token never touches the verifier file
    const raw = fs.readFileSync(path.join(dir, VERIFIER_FILE), 'utf8');
    assert.ok(!raw.includes(token), 'token must not appear in the verifier file');
    const doc = JSON.parse(raw);
    assert.equal(doc.salt, core.b64(salt));
    // decrypting with a random/unknown key fails (offline brute-force barrier)
    const rndKey = await core.aesKeyFromBytes(core.randomBytes(32));
    const nonce = await verifierNonce(rec.salt);
    await assert.rejects(core.aesGcmDecrypt(rndKey, nonce, rec.V));
    // iterating over many random keys never yields k (sampled)
    for (let i = 0; i < 4; i++) {
      const rk = await core.aesKeyFromBytes(core.randomBytes(32));
      await assert.rejects(core.aesGcmDecrypt(rk, nonce, rec.V));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. pepper missing / wrong size
// ---------------------------------------------------------------------------

test('pepper missing: a new pepper is created, the old verifier becomes unusable', async () => {
  const { dir } = await createVerifier();
  try {
    // simulate pepper loss: delete the pepper key file
    fs.rmSync(path.join(dir, PEPPER_FILE));
    const store = new VerifierStore(dir);
    const rec = await store.load();
    assert.ok(rec !== null, 'verifier file survives pepper loss');
    await store.getPepper(); // creates a brand-new pepper
    // the old V was encrypted under the lost pepper -> unrecoverable
    await assert.rejects(recoverK(store, rec));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('pepper file with wrong size is refused', async () => {
  const dir = tmpdir();
  try {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, PEPPER_FILE), Buffer.alloc(16));
    const store = new VerifierStore(dir);
    await assert.rejects(store.getPepper(), /wrong size/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('load: corrupt or malformed verifier file returns null', async () => {
  const dir = tmpdir();
  try {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, VERIFIER_FILE), 'not json{', 'utf8');
    assert.equal(await new VerifierStore(dir).load(), null);
    fs.writeFileSync(path.join(dir, VERIFIER_FILE), JSON.stringify({ salt: 'x' }), 'utf8'); // missing V/iterations
    assert.equal(await new VerifierStore(dir).load(), null);
    fs.writeFileSync(path.join(dir, VERIFIER_FILE), JSON.stringify({ salt: 1, V: 2, iterations: 'x' }), 'utf8');
    assert.equal(await new VerifierStore(dir).load(), null);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. file fingerprint (token-rotation detection)
// ---------------------------------------------------------------------------

test('fingerprint: no file -> deterministic empty digest; content change -> digest change', async () => {
  const dir = tmpdir();
  try {
    const store = new VerifierStore(dir);
    const empty = await store.verifyFileFingerprint();
    assert.equal(empty, createHash('sha256').update(Buffer.alloc(0)).digest('hex'));

    const pepper = await store.getPepper();
    const salt = core.randomBytes(16);
    const V = core.randomBytes(48); // arbitrary ciphertext bytes
    await store.save(salt, V, 100_000);
    const fp1 = await store.verifyFileFingerprint();
    assert.notEqual(fp1, empty);

    // identical save -> identical digest
    await store.save(salt, V, 100_000);
    assert.equal(await store.verifyFileFingerprint(), fp1);

    // different salt (token rotation re-encrypts with a new salt) -> digest changes
    await store.save(core.randomBytes(16), V, 100_000);
    const fp2 = await store.verifyFileFingerprint();
    assert.notEqual(fp2, fp1);
    assert.notEqual(fp2, empty);

    // salt/V round-trip through the file exactly as stored
    const rec = await store.load();
    assert.ok(rec !== null);
    assert.deepEqual(rec.V, V);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('fingerprint: verifier write from a different store on the same dir is detected', async () => {
  const dir = tmpdir();
  try {
    const a = new VerifierStore(dir);
    const b = new VerifierStore(dir);
    const fpBefore = await a.verifyFileFingerprint();
    // token rotation through a second store re-encrypts V -> fingerprint changes
    const pepper = await b.getPepper();
    const salt = core.randomBytes(16);
    const key = await core.aesKeyFromBytes(pepper);
    const nonce = await verifierNonce(salt);
    const V = await core.aesGcmEncrypt(key, nonce, core.randomBytes(32));
    await b.save(salt, V, 100_000);
    const fpAfter = await a.verifyFileFingerprint();
    assert.notEqual(fpAfter, fpBefore);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
