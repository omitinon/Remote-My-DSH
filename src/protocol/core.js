// DSH remote gateway — protocol core.
// Single source of the wire protocol, shared verbatim by the node gateway
// (import), the browser bootstrap/login scripts (`<script type="module">`),
// and the test suite. Uses only the Web Crypto API (available in node >= 20
// and every modern browser) plus TextEncoder/DataView — no platform-specific
// imports.
//
// Wire format (data plane, PLAN.md §5.2):
//   frame      = header(21B) ‖ AES-GCM ciphertext
//   header     = sessionId(16B) ‖ dir(1B: 0x63='c' c2s | 0x73='s' s2c) ‖ seq(u32 BE)
//   nonce      = 96-bit big-endian integer equal to seq (per-direction keys
//                make (key, nonce) pairs unique; see direction subkeys below)
//   plaintext  = u32 payloadLen ‖ payload ‖ random padding (only in padding mode)
//   payload    = UTF-8 JSON: { t: 'req'|'res'|'evt'|'conf'|'rot'|'close', v: 1, ... }
//
// Direction subkeys (PLAN.md §5.2 / v7): Ks_c2s / Ks_s2c = HKDF(Ks, info).
// Both peers count seq from 0 in their own direction; sharing one key across
// directions would repeat (key, nonce) pairs — this is the v7 spec fix.

export const PROTOCOL_VERSION = 1;

// --- constants -----------------------------------------------------------
export const KEY_LEN = 32; // 256-bit
export const SESSION_ID_LEN = 16; // 128-bit session id
export const NONCE_LEN = 12; // AES-GCM nonce
export const CHALLENGE_TTL_MS = 60_000;
export const PBKDF2_ITERATIONS_DEFAULT = 600_000;
export const PBKDF2_ITERATIONS_MIN = 100_000;
export const RPC_PATH = '/api/rpc'; // D18 generic path
export const SEQ_WINDOW_DEFAULT = 128; // max(2 × concurrency, 128)
export const HEADER_LEN = 21;
export const DIR_C2S = 0x63; // 'c'
export const DIR_S2C = 0x73; // 's'

export const INFO = {
  proof: 'dsh-remote-login-proof', // kp, separates login proof from Ks
  session: 'dsh-remote-session', // Ks = HKDF(k ‖ ss, info=session, salt=server-salt)
  c2s: 'dsh-remote-c2s', // Ks_c2s
  s2c: 'dsh-remote-s2c', // Ks_s2c
  tab: 'dsh-remote-tab', // Ks_tab = HKDF(Ks, info=tab ‖ tab_nonce ‖ server_random)
  rotate: 'dsh-remote-rotate', // Ks' = HKDF(Ks, salt=server_random) chained, never back to k
};

const te = new TextEncoder();
const td = new TextDecoder();

// --- small helpers -------------------------------------------------------
export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

export function randomSessionId() {
  return randomBytes(SESSION_ID_LEN);
}

export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function b64(buf) {
  let s = '';
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  for (let i = 0; i < b.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function unb64(s) {
  const bin = atob(s);
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b;
}

export function u8len(n) {
  return new Uint8Array(n);
}

export class ProtocolError extends Error {
  constructor(msg, code = 'PROTOCOL') {
    super(msg);
    this.code = code;
  }
}

// --- crypto primitives (Web Crypto) --------------------------------------
export async function pbkdf2(password, salt, iterations) {
  const key = await globalThis.crypto.subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    key,
    KEY_LEN * 8,
  );
  return new Uint8Array(bits);
}

/** HKDF-SHA256. ikm may be raw bytes or an existing CryptoKey (non-extractable). */
export async function hkdf(ikm, info, salt = null, len = KEY_LEN) {
  const key = ikm instanceof Uint8Array
    ? await globalThis.crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])
    : ikm;
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt ?? new Uint8Array(0), info },
    key,
    len * 8,
  );
  return new Uint8Array(bits);
}

/** Import raw key bytes as a non-extractable AES-GCM CryptoKey. */
export async function aesKeyFromBytes(bytes) {
  return globalThis.crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

export async function aesGcmEncrypt(key, nonce, data) {
  return new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, data));
}

/** Throws OperationError on MAC failure. */
export async function aesGcmDecrypt(key, nonce, data) {
  return new Uint8Array(await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, data));
}

/** One-shot P-256 ECDH pair. Public key exported as raw 65B; private key kept
 * non-extractable and meant to be destroyed right after use (D17). */
export async function generateEcdhKeyPair() {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const publicKey = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', pair.publicKey));
  // Re-import the private key non-extractable so nothing can ever extract it.
  const jwk = await globalThis.crypto.subtle.exportKey('jwk', pair.privateKey);
  const privateKey = await globalThis.crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  return { publicKey, privateKey };
}

export async function importEcdhPublicKey(raw) {
  return globalThis.crypto.subtle.importKey(
    'raw',
    raw,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
}

export async function ecdhSecret(privateKey, peerRaw) {
  const peer = await importEcdhPublicKey(peerRaw);
  const bits = await globalThis.crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256);
  return new Uint8Array(bits);
}

// --- key derivation (PLAN.md §5.1/§5.2, v6/v7) ----------------------------
/** kp = HKDF(k, info=proof) — k itself never participates in AEAD. */
export function deriveProofKey(k) {
  return hkdf(k, te.encode(INFO.proof));
}

/** Ks = HKDF(k ‖ ss, info=session, salt=server-salt).
 * k and ss are both fixed 256-bit, concatenation is unambiguous (v7 note).
 * salt is server-random per login (v6: prevents GCM nonce reuse across
 * sessions of the same token). */
export function deriveSessionKey(k, ss, salt) {
  const ikm = new Uint8Array(k.length + ss.length);
  ikm.set(k, 0);
  ikm.set(ss, k.length);
  return hkdf(ikm, te.encode(INFO.session), salt);
}

/** Direction subkeys (v7): Ks_c2s / Ks_s2c = HKDF(Ks, info=dir). */
export function deriveDirectionKeys(ks) {
  return Promise.all([
    hkdf(ks, te.encode(INFO.c2s)),
    hkdf(ks, te.encode(INFO.s2c)),
  ]).then(([c2s, s2c]) => ({ c2s, s2c }));
}

/** Chained rotation (v6): Ks' = HKDF(Ks, salt=server_random). Never returns to k. */
export function deriveRotatedKey(ks, serverRandom) {
  return hkdf(ks, te.encode(INFO.rotate), serverRandom);
}

/** Remember-this-device resume (v7, D19): Ks_tab = HKDF(Ks, info=tab ‖ tab_nonce ‖ server_random).
 * ikm may be the non-extractable Ks CryptoKey from IndexedDB. */
export function deriveTabKey(ks, tabNonce, serverRandom) {
  const info = new Uint8Array(te.encode(INFO.tab).length + tabNonce.length + serverRandom.length);
  info.set(te.encode(INFO.tab), 0);
  info.set(tabNonce, te.encode(INFO.tab).length);
  info.set(serverRandom, te.encode(INFO.tab).length + tabNonce.length);
  return hkdf(ks, info);
}

// --- frames --------------------------------------------------------------
export function seqNonce(seq) {
  const n = new Uint8Array(NONCE_LEN);
  new DataView(n.buffer).setUint32(NONCE_LEN - 4, seq >>> 0, false);
  return n;
}

/**
 * Encode one AEAD frame.
 * @param key AES-GCM CryptoKey for this direction
 * @param sessionId 16B
 * @param dir DIR_C2S | DIR_S2C
 * @param seq monotonically increasing per direction per session
 * @param payload raw bytes (JSON-encoded for typed payloads)
 * @param paddingBytes 0 (off) | 4096 | 16384 — ciphertext length aligned to block
 */
export async function encodeFrame(key, sessionId, dir, seq, payload, paddingBytes = 0) {
  const header = new Uint8Array(HEADER_LEN);
  header.set(sessionId, 0);
  header[16] = dir;
  new DataView(header.buffer).setUint32(17, seq >>> 0, false);
  let plainLen = 4 + payload.length;
  if (paddingBytes > 0) {
    // ciphertext = plaintext + 16B tag; align ciphertext to the block size.
    plainLen = Math.ceil((plainLen + 16) / paddingBytes) * paddingBytes - 16;
  }
  const plain = new Uint8Array(plainLen);
  new DataView(plain.buffer).setUint32(0, payload.length, false);
  plain.set(payload, 4);
  if (plainLen > 4 + payload.length) globalThis.crypto.getRandomValues(plain.subarray(4 + payload.length));
  const ct = await aesGcmEncrypt(key, seqNonce(seq), plain);
  const out = new Uint8Array(HEADER_LEN + ct.length);
  out.set(header, 0);
  out.set(ct, HEADER_LEN);
  return out;
}

/**
 * Decode one AEAD frame. Throws ProtocolError('mac') on authentication failure.
 * Returns { seq, dir, payload }.
 */
export async function decodeFrame(key, frame) {
  if (frame.length <= HEADER_LEN) throw new ProtocolError('frame too short', 'short');
  const sessionId = frame.slice(0, SESSION_ID_LEN);
  const dir = frame[SESSION_ID_LEN];
  const seq = new DataView(frame.buffer, frame.byteOffset + 17, 4).getUint32(0, false);
  let plain;
  try {
    plain = await aesGcmDecrypt(key, seqNonce(seq), frame.slice(HEADER_LEN));
  } catch {
    throw new ProtocolError('MAC failure', 'mac');
  }
  const len = new DataView(plain.buffer, plain.byteOffset, 4).getUint32(0, false);
  if (len > plain.length - 4) throw new ProtocolError('bad payload length', 'len');
  return { seq, dir, sessionId, payload: plain.slice(4, 4 + len) };
}

export function jsonPayload(obj) {
  return te.encode(JSON.stringify(obj));
}

export function parsePayload(bytes) {
  return JSON.parse(td.decode(bytes));
}

// --- per-direction seq state ---------------------------------------------
/**
 * Session-scoped, direction-independent (v5): the sender owns a monotonic
 * counter surviving reconnects; the receiver keeps a window that tolerates
 * reordering across concurrent connections and rejects replays/stale frames.
 */
export class SeqState {
  constructor(windowSize = SEQ_WINDOW_DEFAULT) {
    this.next = 0; // next seq to send / to expect
    this.size = windowSize;
    this.outOfOrder = new Set();
  }

  /** Sender side: take the next seq (call once per frame sent). */
  take() {
    return this.next++;
  }

  /** Receiver side: check a seq; 'ok' | 'dup' | 'stale' | 'ahead'.
   * Anything below `next` is consumed (or a rollback) — always rejected, so a
   * recorded frame can never be replayed across reconnects. */
  check(seq) {
    if (seq < this.next) return 'stale';
    if (this.outOfOrder.has(seq)) return 'dup';
    if (seq >= this.next + this.size) return 'ahead';
    return 'ok';
  }

  /** Receiver side: accept an 'ok' seq (after check). Advances next when contiguous. */
  accept(seq) {
    if (seq === this.next) {
      this.next++;
      while (this.outOfOrder.has(this.next)) {
        this.outOfOrder.delete(this.next);
        this.next++;
      }
    } else if (seq > this.next) {
      this.outOfOrder.add(seq);
    }
  }
}
