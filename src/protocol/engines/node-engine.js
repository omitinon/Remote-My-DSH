// DSH remote gateway — node crypto engine (node:crypto native).
//
// Server-side half of the v9 unified engine contract (PLAN.md v9, D24/D25):
// AEAD ChaCha20-Poly1305 via node:crypto's OpenSSL binding, PBKDF2/HKDF/ECDH
// via the WebCrypto implementation bundled into node. The browser half is
// browser-engine.js (noble) with a byte-identical wire contract — verified in
// tests/engine.test.js.
//
// This module is never loaded by a browser bundle at runtime: core.js selects
// it only when `typeof window === 'undefined'`, and the dynamic
// import('node:crypto') below is marked external in the esbuild config so the
// browser bundle keeps the branch inert instead of failing to resolve it.
//
// Interface (identical to browser-engine.js):
//   pbkdf2(password, salt, iterations) -> Promise<Uint8Array(32)>
//   hkdf(ikm, info, salt|null, len)    -> Promise<Uint8Array>
//   aeadEncrypt(key, nonce, data)      -> Promise<Uint8Array>  (ct ‖ 16B tag)
//   aeadDecrypt(key, nonce, data)      -> Promise<Uint8Array>  (MAC failure throws, message contains 'MAC')
//   generateEcdhKeyPair()              -> Promise<{ publicKey: Uint8Array(65), privateKey: Uint8Array }>
//   ecdhSecret(privateKey, peerRaw)    -> Promise<Uint8Array(32)>
//
// Notes:
//  - ECDH private keys are exported as PKCS#8 DER bytes (WebCrypto has no raw
//    private-key import for ECDH); the noble side uses a 32B raw scalar. Both
//    are Uint8Array — the two formats never cross engines (only public keys
//    are exchanged on the wire, always 65B raw uncompressed).
//  - node:crypto functions are synchronous; everything is wrapped in a
//    Promise for the async core.js interface.

const KEY_LEN = 32;
const TAG_LEN = 16;

// Lazy cache for the dynamic node:crypto import (esbuild `external`).
let cryptoPromise = null;

function getCrypto() {
  if (!cryptoPromise) {
    cryptoPromise = import('node:crypto');
  }
  return cryptoPromise;
}

/** PBKDF2-SHA256 (32B) through the WebCrypto-backed subtle API. */
export async function pbkdf2(password, salt, iterations) {
  const { webcrypto } = await getCrypto();
  const subtle = webcrypto.subtle;
  const key = await subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    key,
    KEY_LEN * 8,
  );
  return new Uint8Array(bits);
}

/** HKDF-SHA256. ikm is raw bytes only (the v9 CryptoKey branch was removed). */
export async function hkdf(ikm, info, salt = null, len = KEY_LEN) {
  const { webcrypto } = await getCrypto();
  const subtle = webcrypto.subtle;
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt ?? new Uint8Array(0), info },
    key,
    len * 8,
  );
  return new Uint8Array(bits);
}

/** ChaCha20-Poly1305 encrypt (RFC 8439): output = ct ‖ 16B tag. */
export async function aeadEncrypt(key, nonce, data) {
  const { createCipheriv } = await getCrypto();
  const cipher = createCipheriv('chacha20-poly1305', key, nonce);
  const ct = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();
  const out = new Uint8Array(ct.length + TAG_LEN);
  out.set(new Uint8Array(ct), 0);
  out.set(new Uint8Array(tag), ct.length);
  return out;
}

/**
 * ChaCha20-Poly1305 decrypt. `data` is ct ‖ 16B tag. OpenSSL throws
 * "Unsupported state or unable to authenticate data" on a bad tag — catch and
 * re-throw with 'MAC' in the message so the protocol layer and tests can
 * recognize authentication failure.
 */
export async function aeadDecrypt(key, nonce, data) {
  const { createDecipheriv } = await getCrypto();
  const ct = data.subarray(0, data.length - TAG_LEN);
  const tag = data.subarray(data.length - TAG_LEN);
  const decipher = createDecipheriv('chacha20-poly1305', key, nonce);
  decipher.setAuthTag(tag);
  try {
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    return new Uint8Array(pt);
  } catch (err) {
    throw new Error(`MAC verification failed: ${String(err && err.message ? err.message : err)}`);
  }
}

/** One-shot P-256 ECDH pair (D17). Public key 65B raw uncompressed; private
 * key PKCS#8 DER bytes (WebCrypto's only exportable ECDH private format). */
export async function generateEcdhKeyPair() {
  const { webcrypto } = await getCrypto();
  const subtle = webcrypto.subtle;
  const pair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const publicKey = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  const privateKey = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey));
  return { publicKey, privateKey };
}

/** ECDH shared secret (32B X coordinate, identical to noble/WebCrypto). */
export async function ecdhSecret(privateKey, peerRaw) {
  const { webcrypto } = await getCrypto();
  const subtle = webcrypto.subtle;
  const self = await subtle.importKey(
    'pkcs8',
    privateKey,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const peer = await subtle.importKey(
    'raw',
    peerRaw,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const bits = await subtle.deriveBits({ name: 'ECDH', public: peer }, self, 256);
  return new Uint8Array(bits);
}
