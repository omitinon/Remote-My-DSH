// Engine consistency tests (PLAN.md v9, wave 1): the browser engine (noble)
// and the node engine (node:crypto) must produce byte-identical output for the
// same inputs — same AEAD ciphertext+tag, same PBKDF2, same HKDF — plus
// cross-engine ECDH interop and MAC-failure behavior.
//
// Runs under node; the noble modules are importable there too.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';

const nodeEngine = await import('../src/protocol/engines/node-engine.js');
const browserEngine = await import('../src/protocol/engines/browser-engine.js');

const te = new TextEncoder();

// ---------------------------------------------------------------------------
// 1. dual-engine AEAD byte-identity (RFC 8439 determinism)
// ---------------------------------------------------------------------------

test('engine: chacha20-poly1305 output is byte-identical across node & noble', async () => {
  for (let i = 0; i < 3; i++) {
    const key = crypto.getRandomValues(new Uint8Array(32));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const plain = crypto.getRandomValues(new Uint8Array(1 + Math.floor(Math.random() * 200)));

    const a = await nodeEngine.aeadEncrypt(key, nonce, plain);
    const b = await browserEngine.aeadEncrypt(key, nonce, plain);
    assert.deepEqual(a, b, `AEAD encrypt mismatch on sample ${i}`);

    const ptNode = await nodeEngine.aeadDecrypt(key, nonce, a);
    const ptNoble = await browserEngine.aeadDecrypt(key, nonce, b);
    assert.deepEqual(ptNode, plain);
    assert.deepEqual(ptNoble, plain);
  }
});

test('engine: node chacha output matches RFC 8439 test vector', async () => {
  // RFC 8439 §2.8.2 test vector — the canonical ChaCha20-Poly1305 case.
  const key = new Uint8Array([
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
  ]);
  const nonce = new Uint8Array([
    0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
  ]);
  const plain = te.encode(
    "Ladies and Gentlemen of the class of '99: If I could offer you " +
      'only one tip for the future, sunscreen would be it.',
  );
  const expectedCiphertextHex =
    'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
    '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
    '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
    '3ff4def08e4b7a9de576d26586cec64b6116';
  // ct ‖ tag — ciphertext followed by the 16B tag from RFC 8439 A.5.
  const expectedTagHex = '6a23a4681fd59456aea1d29f82477216';

  for (const engine of [nodeEngine, browserEngine]) {
    const out = await engine.aeadEncrypt(key, nonce, plain);
    const hex = Buffer.from(out).toString('hex');
    assert.equal(hex, expectedCiphertextHex + expectedTagHex, `RFC 8439 vector failed for ${engine === nodeEngine ? 'node' : 'noble'}`);
    const back = await engine.aeadDecrypt(key, nonce, out);
    assert.deepEqual(back, plain);
  }
});

// ---------------------------------------------------------------------------
// 2. dual-engine PBKDF2 / HKDF identity
// ---------------------------------------------------------------------------

test('engine: pbkdf2 output is byte-identical across node & noble (100k)', async () => {
  const password = te.encode('demo-passphrase-你好');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  for (const iterations of [1000, 100_000]) {
    const a = await nodeEngine.pbkdf2(password, salt, iterations);
    const b = await browserEngine.pbkdf2(password, salt, iterations);
    assert.equal(a.length, 32);
    assert.deepEqual(a, b, `pbkdf2 mismatch at ${iterations}`);
  }
});

test('engine: hkdf output is byte-identical across node & noble', async () => {
  const ikm = crypto.getRandomValues(new Uint8Array(32));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const info = te.encode('remote-my-dsh-session');
  const a = await nodeEngine.hkdf(ikm, info, salt, 48);
  const b = await browserEngine.hkdf(ikm, info, salt, 48);
  assert.deepEqual(a, b);
  // null salt path too
  const a2 = await nodeEngine.hkdf(ikm, info, null, 32);
  const b2 = await browserEngine.hkdf(ikm, info, null, 32);
  assert.deepEqual(a2, b2);
});

// ---------------------------------------------------------------------------
// 3. cross-engine ECDH interop (noble key ↔ webcrypto key, both directions)
// ---------------------------------------------------------------------------

test('engine: ECDH shared secret agrees between noble and webcrypto (both directions)', async () => {
  const noblePair = await browserEngine.generateEcdhKeyPair();
  const wcPair = await nodeEngine.generateEcdhKeyPair();
  assert.equal(noblePair.publicKey.length, 65);
  assert.equal(wcPair.publicKey.length, 65);

  // noble computes with the noble private key against the webcrypto public key,
  // and vice versa — both must derive the same 32-byte secret.
  const s1 = await browserEngine.ecdhSecret(noblePair.privateKey, wcPair.publicKey);
  const s2 = await nodeEngine.ecdhSecret(wcPair.privateKey, noblePair.publicKey);
  assert.equal(s1.length, 32);
  assert.deepEqual(s1, s2);

  // self-consistent within each engine too
  const sNode = await nodeEngine.ecdhSecret(wcPair.privateKey, wcPair.publicKey);
  const sNoble = await browserEngine.ecdhSecret(noblePair.privateKey, noblePair.publicKey);
  assert.equal(sNode.length, 32);
  assert.equal(sNoble.length, 32);
});

// ---------------------------------------------------------------------------
// 4. MAC failure behavior
// ---------------------------------------------------------------------------

test('engine: tampered ciphertext/tag fails with a MAC error in both engines', async () => {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const plain = te.encode('authenticated payload');

  for (const engine of [nodeEngine, browserEngine]) {
    const good = await engine.aeadEncrypt(key, nonce, plain);
    // flip a byte inside the tag tail
    const badTag = good.slice();
    badTag[badTag.length - 1] ^= 0x01;
    await assert.rejects(
      () => engine.aeadDecrypt(key, nonce, badTag),
      /MAC|auth/i,
      `${engine === nodeEngine ? 'node' : 'noble'} must reject a bad tag with a MAC/auth error`,
    );
    // flip a byte in the ciphertext body
    const badCt = good.slice();
    badCt[Math.floor(badCt.length / 2)] ^= 0x01;
    await assert.rejects(
      () => engine.aeadDecrypt(key, nonce, badCt),
      /MAC|auth/i,
      `${engine === nodeEngine ? 'node' : 'noble'} must reject tampered ciphertext`,
    );
  }
});

// ---------------------------------------------------------------------------
// 5. protocol-level: engine selection under node resolves to the node engine
// ---------------------------------------------------------------------------

test('engine: core.js resolves to the node engine under node (window undefined)', async () => {
  const core = await import('../src/protocol/core.js');
  const key = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const plain = te.encode('core-level AEAD');
  const out = await core.aeadEncrypt(key, nonce, plain);
  const nodeOut = await nodeEngine.aeadEncrypt(key, nonce, plain);
  assert.deepEqual(out, nodeOut);
});

// ---------------------------------------------------------------------------
// 6. Ed25519 login-params signature fallback (noble) matches node WebCrypto
// ---------------------------------------------------------------------------

test('engine: noble ed25519Verify accepts a node Ed25519 signature on the raw SPKI-tail key', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spkiDer = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }));
  // The login page slices the raw 32B Edwards key from the end of the SPKI DER
  // (the same scalar WebCrypto imports) — assert the tail is exactly 32B.
  assert.equal(spkiDer.length, 44, 'SPKI Ed25519 DER should be 44 bytes total');
  const raw = spkiDer.slice(spkiDer.length - 32);
  assert.equal(raw.length, 32);

  const msg = te.encode('remote-my-dsh ed25519 verify interop');
  const sig = new Uint8Array(cryptoSign(null, msg, privateKey));

  // correct signature/key -> true (also cross-checked against node verify)
  assert.equal(cryptoVerify(null, msg, publicKey, sig), true);
  assert.equal(await browserEngine.ed25519Verify(sig, msg, raw), true);

  // tampered signature -> false
  const badSig = sig.slice();
  badSig[0] ^= 0x01;
  assert.equal(await browserEngine.ed25519Verify(badSig, msg, raw), false);

  // signature from a different key -> false
  const other = generateKeyPairSync('ed25519');
  const otherDer = new Uint8Array(other.publicKey.export({ type: 'spki', format: 'der' }));
  const otherRaw = otherDer.slice(otherDer.length - 32);
  assert.equal(await browserEngine.ed25519Verify(sig, msg, otherRaw), false);

  // message tampering -> false
  const badMsg = te.encode('remote-my-dsh ed25519 verify interOP');
  assert.equal(await browserEngine.ed25519Verify(sig, badMsg, raw), false);
});
