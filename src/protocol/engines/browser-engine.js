// DSH remote-my-dsh — browser crypto engine (noble 2.3.0).
//
// Unified encryption engine for the browser side (PLAN.md v9, D24/D25). The
// gateway keeps node:crypto (node-engine.js); the browser uses this module so
// that plaintext LAN/remote HTTP (non-secure contexts where WebCrypto is
// disabled) can run the login handshake and the data plane. Only audited noble
// primitives are used — this project never rolls its own crypto (原则 5).
//
// Interface (identical to node-engine.js, all async-wrapped by core.js):
//   pbkdf2(password, salt, iterations) -> Promise<Uint8Array(32)>
//   hkdf(ikm, info, salt|null, len)    -> Promise<Uint8Array>
//   aeadEncrypt(key, nonce, data)      -> Promise<Uint8Array>  (ct ‖ 16B tag)
//   aeadDecrypt(key, nonce, data)      -> Promise<Uint8Array>  (MAC failure throws, message contains 'MAC')
//   generateEcdhKeyPair()              -> Promise<{ publicKey: Uint8Array(65), privateKey: Uint8Array }>
//   ecdhSecret(privateKey, peerRaw)    -> Promise<Uint8Array(32)>
//
// Keys are plain JS bytes (Uint8Array) — the v9 contract replaced the
// non-extractable WebCrypto CryptoKey model (XSS residual risk documented in
// PLAN §5.3). Module scope holds no key material; keys pass in/out via
// arguments only.

import { pbkdf2 as noblePbkdf2 } from '@noble/hashes/pbkdf2.js';
import { hkdf as nobleHkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { p256 } from '@noble/curves/nist.js';
import { ed25519 } from '@noble/curves/ed25519.js';

const KEY_LEN = 32;
const TAG_LEN = 16;

/** PBKDF2-SHA256 (32B). noble is synchronous — wrap in an async function so a
 * synchronous throw (e.g. invalid arguments) surfaces as a rejected promise,
 * keeping the "errors always travel via Promise rejection" contract (same
 * shape as the node engine and core.js's async wrapper). */
export async function pbkdf2(password, salt, iterations) {
  return noblePbkdf2(sha256, password, salt, { c: iterations, dkLen: KEY_LEN });
}

/** HKDF-SHA256. ikm is raw bytes only (the v9 CryptoKey branch was removed). */
export function hkdf(ikm, info, salt = null, len = KEY_LEN) {
  return Promise.resolve(nobleHkdf(sha256, ikm, salt ?? new Uint8Array(0), info, len));
}

/**
 * ChaCha20-Poly1305 (RFC 8439). noble returns ct ‖ 16B tag (same as
 * node:crypto's ciphertext + getAuthTag() concatenation — verified byte-for-
 * byte in tests/engine.test.js). AAD is not used by the protocol (undefined).
 */
export function aeadEncrypt(key, nonce, data) {
  const aead = chacha20poly1305(key, nonce);
  const ct = aead.encrypt(data);
  return Promise.resolve(ct instanceof Uint8Array ? ct : new Uint8Array(ct));
}

/**
 * ChaCha20-Poly1305 decrypt. `data` is ct ‖ 16B tag. noble throws on a bad
 * tag; re-throw with an error message containing 'MAC' so the protocol layer
 * and tests can recognize authentication failure. async so a failure surfaces
 * as a rejected promise (same shape as the node engine).
 */
export async function aeadDecrypt(key, nonce, data) {
  const aead = chacha20poly1305(key, nonce);
  try {
    const pt = aead.decrypt(data);
    return pt instanceof Uint8Array ? pt : new Uint8Array(pt);
  } catch (err) {
    throw new Error(`MAC verification failed: ${String(err && err.message ? err.message : err)}`);
  }
}

/** One-shot P-256 ECDH pair (D17). Public key 65B raw uncompressed, private
 * key 32B raw scalar — both Uint8Array, both meant to be discarded right after
 * use (ECDH private keys never survive the login handshake). */
export function generateEcdhKeyPair() {
  const privateKey = p256.utils.randomSecretKey();
  const publicKey = p256.getPublicKey(privateKey, false); // 65B uncompressed
  return Promise.resolve({ publicKey, privateKey });
}

/** ECDH shared secret (32B X coordinate, identical to WebCrypto deriveBits).
 * noble returns the shared point encoding (default: 33B compressed, prefix
 * byte 0x02/0x03 ‖ X); slice off the parity prefix to get the X coordinate —
 * byte-identical to node webcrypto's deriveBits output (engine.test.js). */
export function ecdhSecret(privateKey, peerRaw) {
  const shared = p256.getSharedSecret(privateKey, peerRaw);
  const x = shared.subarray(1); // 32B X coordinate
  return Promise.resolve(x);
}

/**
 * Ed25519 signature verification (noble pure-JS fallback). Added for browsers
 * on a SECURE CONTEXT that lack native Ed25519 WebCrypto (Safari < 17,
 * Firefox < 128, …): the login page's login-params signature check falls back
 * to this when crypto.subtle exists but rejects the 'Ed25519' algorithm.
 * `publicKey` is the 32B raw Edwards key — the raw form is the native wire
 * form, and the SPKI DER (what WebCrypto imports) carries the same scalar at
 * its tail (login.js derives it by slicing the DER). Deliberately NOT used to
 * re-enable login on non-secure contexts (plaintext HTTP): the plugin refuses
 * to verify credentials on a page an on-path attacker could replace (see
 * login.js verifyLoginParams / the httpsRequired message).
 * Promise<boolean> for engine parity with the async node engine.
 */
export function ed25519Verify(signature, message, publicKey32) {
  return Promise.resolve(ed25519.verify(signature, message, publicKey32));
}
