// DSH remote-my-dsh — protocol core.
// Single source of the wire protocol, shared verbatim by the node gateway
// (import), the browser bootstrap/login scripts, and the test suite.
//
// v9 engine contract (PLAN.md v9, implemented wave 1): the browser runs the
// noble engine (browser-engine.js) and the node gateway runs node:crypto
// (node-engine.js) — two engines, one byte-identical wire contract. Keys are
// plain Uint8Array(32) everywhere (the WebCrypto CryptoKey concept was
// removed); AEAD is ChaCha20-Poly1305 (RFC 8439) on both sides.
//
// Wire format (data plane, PLAN.md §5.2):
//   frame      = header(21B) ‖ ChaCha20-Poly1305 ciphertext (ct ‖ 16B tag)
//   header     = sessionId(16B) ‖ dir(1B: 0x63='c' c2s | 0x73='s' s2c) ‖ seq(u32 BE)
//   nonce      = 96-bit big-endian integer equal to seq (per-direction keys
//                make (key, nonce) pairs unique; see direction subkeys below)
//   plaintext  = u32 payloadLen ‖ payload ‖ random padding (only in padding mode)
//   payload    = UTF-8 JSON: { t: 'req'|'res'|'evt'|'conf'|'rot'|'close', v: 1, ... }
//
// Direction subkeys (PLAN.md §5.2 / v7): Ks_c2s / Ks_s2c = HKDF(Ks, info).
// Both peers count seq from 0 in their own direction; sharing one key across
// directions would repeat (key, nonce) pairs — this is the v7 spec fix.
//
// 纪律 (non-exported semantics): key material (Ks, direction subkeys, ECDH
// secrets) only ever lives as local variables / call arguments inside this
// module and its callers. No key is ever attached to the module scope or
// exported to the global object; the browser bundles keep every cipher key in
// a closure scoped to the session state object.

export const PROTOCOL_VERSION = 2;

// --- constants -----------------------------------------------------------
export const KEY_LEN = 32; // 256-bit
export const SESSION_ID_LEN = 16; // 128-bit session id
export const NONCE_LEN = 12; // ChaCha20-Poly1305 nonce (RFC 8439, 96-bit)
export const CHALLENGE_TTL_MS = 60_000;
// PBKDF2 iteration tiers (v9, D26):
//  - MIN is the hard-config floor for custom-passphrase mode (was 100k, v9
//    raised to 300k so a pure-JS PBKDF2 cannot be configured down to a
//    dictionary-unsafe stretch).
//  - TOKEN is the default tier for random-token mode (32B random has no
//    dictionary attack surface; 600k -> 100k keeps pure-JS PBKDF2 fast).
//  - DEFAULT stays 600_000 (passphrase-mode default). config.ts keeps
//    reading DEFAULT; the token-mode wiring to TOKEN lands in wave 2.
export const PBKDF2_ITERATIONS_DEFAULT = 600_000;
export const PBKDF2_ITERATIONS_MIN = 300_000;
export const PBKDF2_ITERATIONS_TOKEN = 100_000;
export const RPC_PATH = '/api/rpc'; // D18 generic path
export const SEQ_WINDOW_DEFAULT = 128; // max(2 × concurrency, 128)
// Control-plane paths carried INSIDE AEAD /api/rpc frame payloads
// (REMOTE_PASSIVE_MITM_PLAN §5.2 + 审查修复 F2/F4). The rpc-proxy intercepts
// these BEFORE any inner forward — they never reach the inner DSH webServer and
// are never part of a business request. The plaintext /remote/refresh control
// route is served by the gateway itself for the anonymous device-proof flow
// (see src/index.ts). CONTROL_PATH_REFRESH (the AEAD control-layer refresh) was
// REMOVED (审查修复 F2): a bare recorded R must never mint a session without
// device-private-key proof — only the device-public-key registration remains a
// frame-payload control path.
export const CONTROL_PATH_REGISTER_DEVICE = '/remote/register-device';
export const HEADER_LEN = 21;
export const DIR_C2S = 0x63; // 'c'
export const DIR_S2C = 0x73; // 's'

export const INFO = {
  proof: 'remote-my-dsh-login-proof', // kp, separates login proof from Ks
  session: 'remote-my-dsh-session', // Ks = HKDF(k ‖ ss, info=session, salt=server-salt)
  c2s: 'remote-my-dsh-c2s', // Ks_c2s
  s2c: 'remote-my-dsh-s2c', // Ks_s2c
  tab: 'remote-my-dsh-tab', // Ks_tab = HKDF(Ks, info=tab ‖ tab_nonce ‖ server_random)
  refresh: 'remote-my-dsh-refresh', // Ks = HKDF(rid, info='refresh' ‖ server_random)
  rotate: 'remote-my-dsh-rotate', // Ks' = HKDF(Ks, salt=server_random) chained, never back to k
  resumeProof: 'remote-my-dsh-resume-proof-v1', // Kp_resume = HKDF(Ks, info=resumeProof)
  deviceProof: 'remote-my-dsh-device-proof-v1', // Kp_device = HKDF(ECDH(devicePriv, serverEphemeralPub), info=deviceProof)
  deviceProofResponse: 'remote-my-dsh-device-proof-response-v1', // refreshEnvelope response key; separate from the request proof key
  refreshEnvelope: 'remote-my-dsh-refresh-envelope-v1', // login refreshEnvelope key; separate from Ks/data-plane keys
  refreshProof: 'remote-my-dsh-refresh-proof-v1', // (client-compat only, F2) Kp_refresh = HKDF(rid, info=refreshProof) — the AEAD control-layer refresh was REMOVED from the server; the in-repo client migrated to the device-proof flow (session-state.ts no longer references it), the export survives only for already-shipped browser bundles. Don't revive the control-layer refresh.
  ridProof: 'remote-my-dsh-rid-proof-v1', // Kp_rid = HKDF(rid, info=ridProof) (register-device possession proof, 审查修复 F4)
};

const te = new TextEncoder();
const td = new TextDecoder();

// --- engine selection (v9): browser -> noble, node -> node:crypto ----------
// The engine module is loaded lazily once and cached. In a browser bundle the
// `typeof window !== 'undefined'` branch picks browser-engine.js (noble, no
// node:crypto reference ever runs); under node it picks node-engine.js (which
// itself dynamic-imports node:crypto and is esbuild-external).
let enginePromise = null;

function engine() {
  if (!enginePromise) {
    enginePromise =
      typeof window !== 'undefined'
        ? import('./engines/browser-engine.js')
        : import('./engines/node-engine.js');
  }
  return enginePromise;
}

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
  // Node fast path: Buffer's native base64 is ~7× faster than the btoa loop
  // (bench 16 MB: 113 ms → ~15 ms). Browser bundle has no Buffer, falls back.
  if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
    const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    // Buffer.from shares the same underlying memory when given ArrayBuffer
    return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('base64');
  }
  let s = '';
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  for (let i = 0; i < b.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function unb64(s) {
  if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
    const buf = Buffer.from(s, 'base64');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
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

// --- crypto primitives (engine-backed, v9) --------------------------------
export function pbkdf2(password, salt, iterations) {
  return engine().then((m) => m.pbkdf2(password, salt, iterations));
}

/** HKDF-SHA256. ikm is raw bytes only (Uint8Array) — the v9 CryptoKey branch
 * was removed together with the CryptoKey key representation. */
export function hkdf(ikm, info, salt = null, len = KEY_LEN) {
  return engine().then((m) => m.hkdf(ikm, info, salt, len));
}

/** AEAD key material is plain 32-byte Uint8Array in the v9 engine model —
 * "importing" is a no-op kept so callers read clearly; returns the same bytes.
 * (Formerly aesKeyFromBytes -> WebCrypto AES-GCM CryptoKey import.) */
export async function aeadKeyFromBytes(bytes) {
  return bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
}

export function aeadEncrypt(key, nonce, data) {
  return engine().then((m) => m.aeadEncrypt(key, nonce, data));
}

/** Throws on MAC failure (error message contains 'MAC'; decoded by callers). */
export function aeadDecrypt(key, nonce, data) {
  return engine().then((m) => m.aeadDecrypt(key, nonce, data));
}

/** One-shot P-256 ECDH pair. Public key raw 65B uncompressed; private key
 * 32B (noble) / PKCS#8 (node webcrypto) Uint8Array — discarded right after
 * use (D17). */
export function generateEcdhKeyPair() {
  return engine().then((m) => m.generateEcdhKeyPair());
}

/** No-op passthrough kept for caller compatibility: engines consume the raw
 * 65B public key directly (noble getSharedSecret / node importKey inside
 * node-engine). Returns the same bytes. */
export async function importEcdhPublicKey(raw) {
  return raw instanceof Uint8Array ? raw : new Uint8Array(raw);
}

export function ecdhSecret(privateKey, peerRaw) {
  return engine().then((m) => m.ecdhSecret(privateKey, peerRaw));
}

// --- key derivation (PLAN.md §5.1/§5.2, v6/v7) ----------------------------
/** kp = HKDF(k, info=proof) — k itself never participates in AEAD. */
export function deriveProofKey(k) {
  return hkdf(k, te.encode(INFO.proof));
}

/** Resume-proof key (REMOTE_PASSIVE_MITM_PLAN §2.3/§6): Kp_resume =
 * HKDF(Ks, info=resumeProof), domain-separated from every data-plane key and
 * from the login proof. Derived from the main session's Ks only; the tab Ks
 * (Ks_tab) never signs a resume proof. */
export function deriveResumeProofKey(ks) {
  return hkdf(ks, te.encode(INFO.resumeProof));
}

/** Canonical resume-proof plaintext (REMOTE_PASSIVE_MITM_PLAN §6.2). A
 * NUL-joined UTF-8 string binding the operation, protocol version, sessionId,
 * tabNonce, challenge and serverRandom. Returning the encoded bytes keeps the
 * comparison unambiguous (no JSON whitespace) and constant-time-friendly
 * (bytesEqual). All dynamic fields are fixed-length base64, so the NUL
 * separator cannot collide with the payload. Used verbatim by the node
 * gateway (verification), the browser client (encryption) and the tests. */
export function encodeResumeProofPlain({ op, version, sessionId, tabNonce, challenge, serverRandom }) {
  const s = `${op}\u0000${version}\u0000${sessionId}\u0000${tabNonce}\u0000${challenge}\u0000${serverRandom}`;
  return te.encode(s);
}

/** Canonical device-proof plaintext (REMOTE_PASSIVE_MITM_PLAN §5.3). A
 * NUL-joined UTF-8 string binding the operation, protocol version, deviceId,
 * CURRENT rid, challenge, the server's ephemeral public key and the device
 * public key. The rid is encrypted inside the proof and never appears in the
 * HTTP body. */
export function encodeDeviceProofPlain({ op, version, deviceId, ridHex, challenge, serverEphemeralPublicKey, devicePublicKey }) {
  const s = `${op}\u0000${version}\u0000${deviceId}\u0000${ridHex}\u0000${challenge}\u0000${serverEphemeralPublicKey}\u0000${devicePublicKey}`;
  return te.encode(s);
}

/** Canonical rid-proof plaintext for the register-device possession proof
 * (审查修复 F4): Kp_rid = HKDF(rid, info=ridProof) protects a NUL-joined
 * plaintext binding the operation, protocol version and deviceId. The rid is
 * never in the request — the server derives Kp from the registry record's
 * current rid, so a valid proof proves the caller holds that rid. The op field
 * is the constant 'rid-proof', domain-separated from every other proof op so a
 * recorded login/resume/device proof can never open the register-device slot. */
export function encodeRidProofPlain({ op, version, deviceId }) {
  const s = `${op}\u0000${version}\u0000${deviceId}`;
  return te.encode(s);
}

/** Canonical refresh-proof plaintext for the AEAD control-layer refresh
 * (REMOTE_PASSIVE_MITM_PLAN §5.2). CLIENT-COMPAT ONLY (审查修复 F2): the
 * server removed the AEAD control-layer refresh — a bare recorded R must never
 * mint a session without device-private-key proof. The plaintext primitive
 * survives so ALREADY-SHIPPED browser bundles keep compiling; the in-repo
 * client migrated to the device-proof flow (session-state.ts no longer
 * references it); the server no longer verifies it. Don't revive the
 * control-layer refresh. */
export function encodeRefreshProofPlain({ op, version, deviceId, ridHex }) {
  const s = `${op}\u0000${version}\u0000${deviceId}\u0000${ridHex}`;
  return te.encode(s);
}

/** Ks = HKDF(k ‖ ss, info=session, salt=server-salt).
 * k and ss are both fixed 256-bit, concatenation is unambiguous (v7 note).
 * salt is server-random per login (v6: prevents nonce reuse across
 * sessions of the same token). */
export function deriveSessionKey(k, ss, salt) {
  const ikm = new Uint8Array(k.length + ss.length);
  ikm.set(k, 0);
  ikm.set(ss, k.length);
  return hkdf(ikm, te.encode(INFO.session), salt);
}

/** Device-proof key (REMOTE_PASSIVE_MITM_PLAN §5.3): Kp_device =
 * HKDF(ECDH(devicePriv, serverEphemeralPub), info=deviceProof). Domain-
 * separated from every data-plane key, the login proof and the resume proof,
 * so a recorded proof can never be replayed across operations. Both sides
 * derive it from the same one-shot ECDH shared secret; the server discards
 * its ephemeral private key when the challenge is consumed. */
export function deriveDeviceProofKey(ikm) {
  return hkdf(ikm, te.encode(INFO.deviceProof));
}

/** Key used only to encrypt the device-proof refresh response envelope. It is
 * deliberately distinct from the request proof key so a request ciphertext
 * cannot be repurposed as a response, even when both use the same ECDH secret. */
export function deriveDeviceProofResponseKey(ikm) {
  return hkdf(ikm, te.encode(INFO.deviceProofResponse));
}

/** Key used only for the login refreshEnvelope. The complete login Ks is
 * fed as IKM and the session salt is bound as HKDF salt, so the envelope is
 * coupled to the authenticated login session and domain-separated from all
 * data-plane/proof keys. */
export function deriveRefreshEnvelopeKey(ikm, salt) {
  return hkdf(ikm, te.encode(INFO.refreshEnvelope), salt);
}

/** Canonical refreshEnvelope plaintext. The field order and NUL separators are
 * part of the wire contract; all values are fixed-format base64/ASCII strings.
 * `r` is encrypted inside this envelope and never appears in ordinary JSON. */
export function encodeRefreshEnvelopePlain({ op, version, deviceId, sessionId = '', challenge = '', ridHex, refresh }) {
  const s = `${op}\u0000${version}\u0000${deviceId}\u0000${sessionId}\u0000${challenge}\u0000${ridHex}\u0000${refresh}`;
  return te.encode(s);
}

/** Device-proof response envelope key/plaintext helpers use the same canonical
 * field binding but a distinct HKDF domain and response nonce. */
export function encodeDeviceProofResponsePlain({ op, version, deviceId, challenge, sessionId = '', ridHex, refresh }) {
  return encodeRefreshEnvelopePlain({ op, version, deviceId, sessionId, challenge, ridHex, refresh });
}

/** Strictly parse the canonical refresh envelope plaintext. Callers must still
 * compare the returned fields to their request/response context and re-encode
 * them before accepting the envelope. */
export function decodeRefreshEnvelopePlain(bytes) {
  let s;
  try {
    s = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new ProtocolError('refresh envelope is not UTF-8', 'envelope');
  }
  const fields = s.split('\u0000');
  if (fields.length !== 7) throw new ProtocolError('malformed refresh envelope', 'envelope');
  const [op, versionText, deviceId, sessionId, challenge, ridHex, refresh] = fields;
  if (!op || !/^\d+$/.test(versionText) || String(Number(versionText)) !== versionText || !deviceId || !sessionId || !challenge) {
    throw new ProtocolError('malformed refresh envelope fields', 'envelope');
  }
  if (!/^[0-9a-f]{64}$/.test(ridHex) || !/^[A-Za-z0-9+/]+={0,2}$/.test(refresh)) {
    throw new ProtocolError('malformed refresh envelope fields', 'envelope');
  }
  // Every dynamic field is canonical base64. Buffer.atob implementations can
  // otherwise accept ignored characters or non-zero trailing bits, allowing a
  // field to compare differently from the bytes it is meant to represent.
  const decodedValues = [];
  for (const value of [deviceId, sessionId, challenge, refresh]) {
    let bytesValue;
    try {
      bytesValue = unb64(value);
    } catch {
      throw new ProtocolError('malformed refresh envelope base64', 'envelope');
    }
    if (b64(bytesValue) !== value) throw new ProtocolError('non-canonical refresh envelope base64', 'envelope');
    decodedValues.push(bytesValue);
  }
  if (decodedValues[0].length !== 32 || decodedValues[1].length !== SESSION_ID_LEN ||
      decodedValues[2].length !== 32 || decodedValues[3].length !== 88) {
    throw new ProtocolError('malformed refresh envelope lengths', 'envelope');
  }
  return { op, version: Number(versionText), deviceId, sessionId, challenge, ridHex, refresh };
}

/** Rid-proof key for the register-device possession proof (审查修复 F4):
 * Kp_rid = HKDF(rid, info=ridProof). The rid is the 32-byte random device key
 * embedded in the R blob (never the access token), so only the rid holder can
 * mint the key. Domain-separated from the data-plane refresh Ks (INFO.refresh)
 * and from every other proof key, so a recorded proof can never be replayed
 * across operations. */
export function deriveRidProofKey(ikm) {
  return hkdf(ikm, te.encode(INFO.ridProof));
}

/** Refresh-proof key for the AEAD control-layer refresh (REMOTE_PASSIVE_MITM_PLAN
 * §5.2). CLIENT-COMPAT ONLY (审查修复 F2): the server removed the AEAD
 * control-layer refresh; the primitive survives so ALREADY-SHIPPED browser
 * bundles keep compiling — the in-repo client migrated to the device-proof flow
 * (session-state.ts no longer references it). The server no longer derives or
 * verifies it. Don't revive the control-layer refresh. */
export function deriveRefreshProofKey(ikm) {
  return hkdf(ikm, te.encode(INFO.refreshProof));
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
 * ikm is the raw Ks bytes (Uint8Array) in the v9 engine model. */
export function deriveTabKey(ks, tabNonce, serverRandom) {
  const info = new Uint8Array(te.encode(INFO.tab).length + tabNonce.length + serverRandom.length);
  info.set(te.encode(INFO.tab), 0);
  info.set(tabNonce, te.encode(INFO.tab).length);
  info.set(serverRandom, te.encode(INFO.tab).length + tabNonce.length);
  return hkdf(ks, info);
}

/** Refresh-credential (R) session key: Ks = HKDF(rid, info='refresh' ‖ server_random).
 * Same structure as deriveTabKey — the symmetric ikm is the device key rid
 * (32B random, minted at login and carried inside the R blob) instead of a
 * persisted Ks, so refresh works even after the server's in-memory main
 * session is gone (gateway restart / 12h expiry). rid is a random device key,
 * never the access token. */
export function deriveRefreshKey(rid, serverRandom) {
  const info = new Uint8Array(te.encode(INFO.refresh).length + serverRandom.length);
  info.set(te.encode(INFO.refresh), 0);
  info.set(serverRandom, te.encode(INFO.refresh).length);
  return hkdf(rid, info);
}

// --- frames --------------------------------------------------------------
export function seqNonce(seq) {
  const n = new Uint8Array(NONCE_LEN);
  new DataView(n.buffer).setUint32(NONCE_LEN - 4, seq >>> 0, false);
  return n;
}

/**
 * Encode one AEAD frame.
 * @param key 32-byte direction subkey (Uint8Array) for this direction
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
  const ct = await aeadEncrypt(key, seqNonce(seq), plain);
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
    plain = await aeadDecrypt(key, seqNonce(seq), frame.slice(HEADER_LEN));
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
