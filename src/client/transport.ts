// @ts-nocheck
// DSH remote gateway — client data-plane wrapper (browser, v8 dsh.client module).
//
// Ported from src/web/bootstrap.js (the v7 contract baseline) with the v8
// changes required by PLAN.md §4.3/§5.2/§4.6:
//
//  1. Session detection is purely local: a sessionStorage Ks record (same key
//     and shape as login.js writes) means "this tab was logged in through the
//     gateway" → install AEAD wrappers on fetch/WebSocket. No record (direct
//     loopback or crypto:off, which never stores one) → leave the globals
//     untouched. Origin-scoped sessionStorage makes the two paths disjoint.
//  2. D18 generic path: every data-plane request goes out as an AEAD frame to
//     POST /api/rpc; the real method/path/headers live inside the frame body.
//     WS upgrades rewire /api/events.mux|host to the same generic endpoint
//     (v8 decision — WS carries the real target path in its first frame).
//  3. v9 engine model: key material is plain Uint8Array bytes (noble crypto in
//     the browser, node:crypto on the gateway) — the WebCrypto CryptoKey
//     concept was removed project-wide. Ks bytes are held per-session in this
//     module's closure scope; the storage record is the documented
//     tab-lifetime residual risk (PLAN §5.3), unchanged from login.js.
//  4. Server-initiated key rotation (`rot` frame, PLAN §5.2) is handled:
//     Ks' = HKDF(Ks, server_random) chained derivation + fresh sessionId; the
//     old s2c key stays in a 5-minute grace window for in-flight frames.
//  5. Known bootstrap.js bugs fixed: the "new Request(request, initWithBody)"
//     TypeError, and the SSE hang caused by silently skipping unknown frame
//     types (we fail loud instead).
//  6. Fail-loud policy (risk 18): a session that stops authenticating routes
//     to /login — never a silent plaintext fallback.
//
import {
  randomBytes,
  deriveDirectionKeys,
  deriveTabKey,
  deriveRotatedKey,
  deriveRefreshKey,
  aeadKeyFromBytes,
  encodeFrame,
  decodeFrame,
  jsonPayload,
  parsePayload,
  unb64,
  b64,
  DIR_C2S,
  DIR_S2C,
  SeqState,
} from '../protocol/core.js';

const SESSION_KEY = 'dsh_remote_ks';
const IDB_NAME = 'dsh-remote';
const IDB_STORE = 'ks';
const IDB_KEY = 'persist';
const MAX_BODY_BYTES = 160 * 1024 * 1024; // aligns with the inner webServer cap
// v8 (D18): one generic carrier path for both the fetch data plane and the WS
// event stream. The v7 bootstrap used '/api/ws' for the socket; the v8 server
// registers the upgrade handler on the same generic path as the fetch frames.
const RPC_ENDPOINT = '/api/rpc';
const WS_ENDPOINT = '/api/rpc';
// CARRIER_PATHS keeps the legacy '/api/ws' only so this wrapper never re-wraps
// a hypothetical v7 gateway still serving it — the current v8/v9 gateway
// DENIES '/api/ws' outright (M2: it was a plaintext forward), so the entry is
// belt-and-braces, not an active carrier.
const CARRIER_PATHS = new Set([RPC_ENDPOINT, '/api/ws']);
// Rotation grace for s2c frames already in flight (PLAN §5.2, mirrors the
// server's KEY_GRACE_MS).
const KEY_GRACE_MS = 5 * 60 * 1000;
// Bootstrap is deliberately bounded: a wedged IndexedDB or resume request must
// never leave the gates installed forever (which would hang every fetch/WS).
const BOOT_TIMEOUT_MS = 15 * 1000;
const MAX_WS_PENDING_MESSAGES = 256;
const MAX_WS_PENDING_BYTES = 8 * 1024 * 1024;

function withTimeout(promise, ms, label, onTimeout) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      if (onTimeout) onTimeout();
      const err = new Error(`${label} timed out`);
      err.code = 'DSH_BOOT_TIMEOUT';
      reject(err);
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// hop-by-hop + authority headers never travel inside the AEAD body (PLAN §5.2).
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
]);

// Frame padding (off|4k|16k). The client reads it from an injected
// window.__DSH_REMOTE__ (gateway/transition era), defaults to off, and the
// settings panel updates it after reading /api/remote-gateway/state. Padding is
// length-masking only — decode is padding-agnostic, so a temporary mismatch is
// never a correctness or security boundary violation.
let currentPadding = 0;

function normalizePadding(p) {
  if (p === 'off' || p === undefined || p === null || p === 0) return 0;
  const n = Number(p);
  return n === 4096 || n === 16384 ? n : 0;
}

/** Update the frame padding block size (called by the settings panel). */
export function setPadding(p) {
  currentPadding = normalizePadding(p);
}

function injectedConfig() {
  return globalThis.__DSH_REMOTE__ && typeof globalThis.__DSH_REMOTE__ === 'object'
    ? globalThis.__DSH_REMOTE__
    : {};
}

function genRpcId() {
  const c = globalThis.crypto;
  return c && typeof c.randomUUID === 'function'
    ? c.randomUUID()
    : `r-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/** Paths the fetch wrapper leaves alone. /api/remote-gateway/* MUST be wrapped. */
function isExemptPath(pathname) {
  if (CARRIER_PATHS.has(pathname)) return true;
  return !pathname.startsWith('/api/');
}

function readSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * Is this origin currently running a gateway session? A sessionStorage Ks
 * record (v1 or v2 — same record shape, b64 Ks bytes) proves the tab was
 * logged in through the gateway; a session also stored in IndexedDB is
 * detected asynchronously by installDataPlaneWrapper, so callers that need a
 * synchronous answer (the settings panel hiding its own section while the
 * gateway is accessed remotely) use this probe.
 */
export function hasGatewaySession() {
  const rec = readSession();
  return !!(
    rec &&
    (rec.v === 1 || rec.v === 2) &&
    typeof rec.sessionId === 'string' &&
    typeof rec.ks === 'string'
  );
}

async function readBody(req) {
  if (req.body === null || req.body === undefined) return null;
  try {
    return new Uint8Array(await req.arrayBuffer());
  } catch {
    return null;
  }
}

function pickHeaders(headers) {
  const out = {};
  try {
    const h = headers instanceof Headers ? headers : new Headers(headers || {});
    for (const [key, value] of h.entries()) {
      if (!HOP_BY_HOP.has(key.toLowerCase())) out[key] = value;
    }
  } catch {
    // detached headers / malformed init — empty is fine
  }
  return out;
}

function toNonNeg(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
}

/**
 * Read the effective method/headers/signal/body of a fetch call without ever
 * constructing `new Request(requestObject, initWithBody)` — browsers throw a
 * TypeError for that combination (bootstrap.js bug, fixed). A Request input
 * with a body-bearing init is rebuilt from the init parts instead.
 */
async function readRequestMeta(input, init) {
  if (input instanceof Request) {
    if (init && typeof init.body !== 'undefined' && init.body !== null) {
      const req = new Request(input.url, {
        method: init.method ?? input.method,
        headers: init.headers ?? input.headers,
        signal: init.signal ?? input.signal,
        body: init.body,
      });
      return {
        method: req.method,
        headers: pickHeaders(req.headers),
        signal: req.signal,
        bodyBytes: await readBody(req),
      };
    }
    const req = new Request(input, init); // allowed: init carries no body
    return {
      method: req.method,
      headers: pickHeaders(req.headers),
      signal: req.signal,
      bodyBytes: await readBody(req),
    };
  }
  const req = new Request(input, init);
  return {
    method: req.method,
    headers: pickHeaders(req.headers),
    signal: req.signal,
    bodyBytes: await readBody(req),
  };
}

// --- IndexedDB (remember-this-device persistent Ks) -------------------------
function openIdb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(IDB_STORE)) {
        req.result.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IndexedDB open failed'));
  });
}

async function idbGet() {
  const db = await openIdb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(IDB_KEY);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

async function idbClear() {
  const db = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(IDB_KEY);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

/** Overwrite the whole remembered record (put with the fixed key). */
async function idbPutRecord(record) {
  const db = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(record, IDB_KEY);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

/**
 * Drop only the Ks part of the remembered record (sessionId + ks + seq),
 * keeping the refresh credential `r` so a later refresh can still mint a new
 * session. Called after a resume 401: the remembered Ks is dead weight, but R
 * (the refresh credential) is independent of the dead in-memory session.
 */
async function idbRemoveKs() {
  const db = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      const store = tx.objectStore(IDB_STORE);
      const req = store.get(IDB_KEY);
      req.onsuccess = () => {
        const rec = req.result;
        if (!rec) {
          tx.oncomplete = resolve;
          return;
        }
        delete rec.sessionId;
        delete rec.ks;
        delete rec.seqC2s;
        delete rec.seqS2cNext;
        store.put(rec, IDB_KEY);
        tx.oncomplete = resolve;
      };
      req.onerror = () => reject(req.error);
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------
// Session state (seq counters + storage back-write + rotation)
// ---------------------------------------------------------------------------
class SessionState {
  constructor({ sessionId, sessionIdB64, ksKey, c2sKey, s2cKey, c2sNext, s2cNext, remember }) {
    this.sessionId = sessionId; // Uint8Array(16)
    this.sessionIdB64 = sessionIdB64; // string — used for the storage record
    this.ksKey = ksKey; // Uint8Array(32) Ks bytes (v9: plain bytes, no CryptoKey)
    this.c2sKey = c2sKey; // Uint8Array(32) direction subkey bytes
    this.s2cKey = s2cKey; // Uint8Array(32) direction subkey bytes
    this.oldS2cKey = null; // { key, until } — s2c frames already in flight at rotation
    this.c2sSeq = new SeqState();
    this.c2sSeq.next = c2sNext;
    this.s2cSeq = new SeqState();
    this.s2cSeq.next = s2cNext;
    this.remember = remember;
  }

  /** Sender side: reserve the next c2s seq. */
  takeC2s() {
    return this.c2sSeq.take();
  }

  /** Persist only after the caller has handed the frame to the transport. */
  commitC2s() {
    this.persist();
  }

  /** Receiver side: SeqState check+accept for one s2c seq. 'ok'|'dup'|'stale'|'ahead'. */
  acceptS2c(seq) {
    const verdict = this.s2cSeq.check(seq);
    if (verdict === 'ok') {
      this.s2cSeq.accept(seq);
      this.persist();
    }
    return verdict;
  }

  /**
   * Back-write the sessionStorage record. `rotated` carries the post-rotation
   * session id and the new Ks bytes (transient, tab-lifetime residual risk —
   * same class as the existing record).
   */
  persist(rotated) {
    try {
      const rec = readSession() || { v: 2, remember: this.remember === true };
      if (rotated) {
        if (rotated.sessionIdB64) rec.sessionId = rotated.sessionIdB64;
        if (rotated.ksB64) rec.ks = rotated.ksB64;
      } else {
        rec.sessionId = this.sessionIdB64;
      }
      rec.seqC2s = this.c2sSeq.next;
      rec.seqS2cNext = this.s2cSeq.next;
      rec.remember = this.remember === true;
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(rec));
    } catch {
      // storage unavailable — keep the in-memory counters
    }
  }

  /** Drop the tab-scoped session only; keep the remembered (IndexedDB) key. */
  dropTab() {
    try {
      sessionStorage.removeItem(SESSION_KEY);
    } catch {
      // ignore
    }
  }

  /** Explicit 401 (server has no such session): drop everything. */
  invalidate() {
    this.dropTab();
    if (this.remember) {
      idbClear().catch(() => {});
    }
  }
}

// ---------------------------------------------------------------------------
// Session restore: a) sessionStorage  b) IndexedDB resume handshake
// ---------------------------------------------------------------------------
async function restoreFromRecord(rec) {
  // v9: the stored record carries Ks bytes (b64); hkdf/aead take plain bytes.
  const ksBytes = unb64(rec.ks);
  const ksKey = ksBytes;
  const dirs = await deriveDirectionKeys(ksKey);
  const c2sKey = await aeadKeyFromBytes(dirs.c2s);
  const s2cKey = await aeadKeyFromBytes(dirs.s2c);
  return new SessionState({
    sessionId: unb64(rec.sessionId),
    sessionIdB64: rec.sessionId,
    ksKey,
    c2sKey,
    s2cKey,
    c2sNext: toNonNeg(rec.seqC2s),
    s2cNext: toNonNeg(rec.seqS2cNext),
    remember: rec.remember === true,
  });
}

async function resumeHandshake(origFetch, idb) {
  const tabNonce = randomBytes(32);
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const request = origFetch('/remote/resume', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sessionId: idb.sessionId, tabNonce: b64(tabNonce) }),
    ...(controller ? { signal: controller.signal } : {}),
  });
  const res = await withTimeout(request, BOOT_TIMEOUT_MS, 'remote resume', () => {
    try {
      if (controller) controller.abort();
    } catch {
      // ignore
    }
  });
  if (!res.ok) {
    const err = new Error(`resume failed: HTTP ${res.status}`);
    err.httpStatus = res.status;
    throw err;
  }
  const data = await withTimeout(res.json(), BOOT_TIMEOUT_MS, 'remote resume response', () => {
    try {
      if (controller) controller.abort();
    } catch {
      // ignore
    }
  });
  if (
    !data ||
    typeof data.tabSessionId !== 'string' ||
    typeof data.serverRandom !== 'string' ||
    typeof data.frame !== 'string'
  ) {
    throw new Error('resume response incomplete');
  }
  // Ks_tab = HKDF(Ks, info='tab' ‖ tab_nonce ‖ server_random); the IndexedDB
  // ikm is the persisted Ks bytes (v9: idb stores b64 bytes, no CryptoKey).
  const ksTab = await deriveTabKey(unb64(idb.ks), tabNonce, unb64(data.serverRandom));
  const dirs = await deriveDirectionKeys(ksTab);
  const s2cKey = await aeadKeyFromBytes(dirs.s2c);
  let decoded;
  try {
    decoded = await decodeFrame(s2cKey, unb64(data.frame));
  } catch {
    throw new Error('resume conf frame MAC failure');
  }
  const conf = parsePayload(decoded.payload);
  if (decoded.dir !== DIR_S2C || conf.t !== 'conf' || conf.v !== 1 || conf.sessionId !== data.tabSessionId) {
    throw new Error('resume conf mismatch');
  }
  const c2sKey = await aeadKeyFromBytes(dirs.c2s);
  return new SessionState({
    sessionId: unb64(data.tabSessionId),
    sessionIdB64: data.tabSessionId,
    ksKey: ksTab,
    c2sKey,
    s2cKey,
    c2sNext: 0,
    s2cNext: decoded.seq + 1,
    remember: true,
  });
}

/**
 * Refresh handshake (R credential, PLAN §3.2): the remembered main session is
 * gone (gateway restart / 12h expiry / token rotation) but the R blob — an
 * unforgeable, pepper-bound refresh credential minted at login — can still
 * mint a brand-new main session. Both sides derive Ks from the symmetric
 * device key rid embedded in R:
 *
 *   rid = unb64(rBlob)[0..32)   (client only reads the rid prefix)
 *   Ks  = deriveRefreshKey(rid, serverRandom)   (= HKDF(rid, 'refresh' ‖ serverRandom))
 *
 * The response shape mirrors /login (crypto:on): { ok, sessionId, salt,
 * ttlMs, frame, setCookie }. `salt` IS the serverRandom — the server names the
 * field salt to stay symmetric with login. R is multi-use unless the gateway
 * is configured with refresh==='once' (the server enforces single-use).
 */
export async function refreshHandshake(origFetch, rBlob) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const request = origFetch('/remote/refresh', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ r: rBlob }),
    ...(controller ? { signal: controller.signal } : {}),
  });
  const res = await withTimeout(request, BOOT_TIMEOUT_MS, 'remote refresh', () => {
    try {
      if (controller) controller.abort();
    } catch {
      // ignore
    }
  });
  if (!res.ok) {
    const err = new Error(`refresh failed: HTTP ${res.status}`);
    err.httpStatus = res.status;
    throw err;
  }
  const data = await withTimeout(res.json(), BOOT_TIMEOUT_MS, 'remote refresh response', () => {
    try {
      if (controller) controller.abort();
    } catch {
      // ignore
    }
  });
  if (
    !data ||
    typeof data.sessionId !== 'string' ||
    typeof data.salt !== 'string' ||
    typeof data.frame !== 'string'
  ) {
    throw new Error('refresh response incomplete');
  }
  // The rid prefix is all the client needs from the R blob — the tag and the
  // rest of the envelope are for the server to verify.
  const rid = unb64(rBlob).subarray(0, 32);
  const ksRefresh = await deriveRefreshKey(rid, unb64(data.salt));
  const dirs = await deriveDirectionKeys(ksRefresh);
  const s2cKey = await aeadKeyFromBytes(dirs.s2c);
  let decoded;
  try {
    decoded = await decodeFrame(s2cKey, unb64(data.frame));
  } catch {
    throw new Error('refresh conf frame MAC failure');
  }
  const conf = parsePayload(decoded.payload);
  if (decoded.dir !== DIR_S2C || conf.t !== 'conf' || conf.v !== 1 || conf.sessionId !== data.sessionId) {
    throw new Error('refresh conf mismatch');
  }
  const c2sKey = await aeadKeyFromBytes(dirs.c2s);
  return new SessionState({
    sessionId: unb64(data.sessionId),
    sessionIdB64: data.sessionId,
    ksKey: ksRefresh,
    c2sKey,
    s2cKey,
    c2sNext: 0,
    s2cNext: decoded.seq + 1,
    remember: true,
  });
}

async function restoreSession(origFetch) {
  const rec = readSession();
  // v9: sessionStorage records v1 (b64 Ks bytes) and v2 both restore cleanly —
  // the record shape never carried a CryptoKey. Only IndexedDB v1 records do
  // (handled below).
  if (rec && (rec.v === 1 || rec.v === 2) && typeof rec.sessionId === 'string' && typeof rec.ks === 'string') {
    try {
      return await restoreFromRecord(rec);
    } catch (err) {
      console.error('[dsh-remote] corrupt session record:', err);
      try {
        sessionStorage.removeItem(SESSION_KEY);
      } catch {
        // ignore
      }
      return null;
    }
  }
  // No sessionStorage record → try the remember-this-device resume handshake.
  let idb = null;
  try {
    idb = await withTimeout(idbGet(), BOOT_TIMEOUT_MS, 'IndexedDB read');
  } catch (err) {
    console.error('[dsh-remote] IndexedDB read failed:', err);
    // A timeout is not equivalent to "no remembered session": allowing the
    // passthrough path here would downgrade a crypto-on tab to plaintext.
    if (err && err.code === 'DSH_BOOT_TIMEOUT') throw err;
  }
  // Three-tier recovery chain (REMOTE_AUTH_REFRESH_PLAN §3.3):
  //   1. sessionStorage Ks record (handled above, zero network round-trips)
  //   2. IndexedDB Ks record → resume handshake (the in-memory main session
  //      may still be alive)
  //   3. IndexedDB refresh credential R → refresh handshake (the main session
  //      is gone but R can mint a brand-new one without the token)
  // A resume 401 is no longer terminal: the remembered Ks is dead, but R is
  // independent of the dead in-memory session, so we strip the Ks (keep R) and
  // fall through to the refresh tier instead of routing straight to /login.
  if (idb && idb.v === 2 && idb.remember === true && typeof idb.ks === 'string') {
    try {
      return await resumeHandshake(origFetch, idb);
    } catch (err) {
      console.error('[dsh-remote] resume handshake failed:', err);
      // A wedged resume is a boot failure, not an absent session: do not
      // release the gates into plaintext passthrough.
      if (err && err.code === 'DSH_BOOT_TIMEOUT') throw err;
      if (err && err.httpStatus === 401) {
        // The gateway no longer knows this remembered session (expired /
        // rotated / gateway restarted). The Ks part of the record is dead
        // weight; the refresh credential `r` — when present — can still mint a
        // new session without the token, so strip Ks, keep R and fall through
        // to the refresh tier. Without R there is nothing left to restore:
        // clear the record and fail closed to /login (never a plaintext
        // passthrough).
        if (idb && typeof idb.r === 'string') {
          try {
            await idbRemoveKs();
          } catch {
            // best-effort
          }
          // fall through to the refresh tier below (uses the in-memory `idb`
          // snapshot we already hold)
        } else {
          try {
            await idbClear();
          } catch {
            // ignore
          }
          throw err;
        }
      } else {
        return null;
      }
    }
  }
  // ③ Refresh tier: the record carries an R blob (the only data we need).
  // Crypto-off records have no ks (so tier ② is skipped above) and land here
  // directly with just { v:2, remember:true, r } — the cookie is the identity
  // and R is the cross-cookie-expiry backup.
  if (idb && typeof idb.r === 'string') {
    try {
      const refreshed = await refreshHandshake(origFetch, idb.r);
      // Persist the new session back to IndexedDB (keep `r` — a refresh does
      // not consume R unless the gateway is configured with refresh==='once',
      // and the server re-verifies exp on every use, so the same R stays
      // valid for the next restore).
      try {
        await idbPutRecord({
          v: 2,
          sessionId: refreshed.sessionIdB64,
          ks: b64(refreshed.ksKey),
          seqC2s: refreshed.c2sSeq.next,
          seqS2cNext: refreshed.s2cSeq.next,
          remember: true,
          r: idb.r,
        });
      } catch (writeErr) {
        // Best-effort: a failed write only loses the next-restore convenience.
        console.error('[dsh-remote] failed to persist refreshed session:', writeErr);
      }
      return refreshed;
    } catch (err) {
      console.error('[dsh-remote] refresh handshake failed:', err);
      // A wedged refresh is a boot failure, not an absent session.
      if (err && err.code === 'DSH_BOOT_TIMEOUT') throw err;
      if (err && err.httpStatus === 401) {
        // The R blob itself was rejected (expired / token-rotated / once-used):
        // it can no longer mint a session. Clear the record — R included — and
        // fail closed to the login page.
        try {
          await idbClear();
        } catch {
          // ignore
        }
        throw err;
      }
      throw err;
    }
  }
  // v1 IndexedDB records (CryptoKey-shaped) are unusable in the v9 engine
  // model — clear them so a stale record never blocks a fresh login.
  if (idb && (idb.v !== 2 || !(typeof idb.ks === 'string'))) {
    try {
      await idbClear();
    } catch {
      // ignore
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Rotation (PLAN §5.2): a `rot` frame decrypted under the current s2c key is
// verified by definition — switch to Ks' = HKDF(Ks, server_random) + new
// sessionId, keep the old s2c key for the in-flight grace window.
// ---------------------------------------------------------------------------
async function handleRot(state, p) {
  if (typeof p.serverRandom !== 'string' || typeof p.newSessionId !== 'string') {
    throw new Error('dsh-remote: malformed rot frame');
  }
  const serverRandom = unb64(p.serverRandom);
  const newId = unb64(p.newSessionId);
  if (serverRandom.length !== 32 || newId.length !== 16) {
    throw new Error('dsh-remote: rot frame carries the wrong payload sizes');
  }
  // Chained derivation (v6): never returns to k. v9: bytes in, bytes out —
  // the derived Ks' is held directly (no CryptoKey import).
  const newKsKey = await deriveRotatedKey(state.ksKey, serverRandom);
  const dirs = await deriveDirectionKeys(newKsKey);
  const newC2s = await aeadKeyFromBytes(dirs.c2s);
  const newS2c = await aeadKeyFromBytes(dirs.s2c);
  const newIdB64 = b64(newId);
  state.oldS2cKey = { key: state.s2cKey, until: Date.now() + KEY_GRACE_MS };
  state.sessionId = newId;
  state.sessionIdB64 = newIdB64;
  state.ksKey = newKsKey;
  state.c2sKey = newC2s;
  state.s2cKey = newS2c;
  state.persist({ sessionIdB64: newIdB64, ksB64: b64(newKsKey) });
}

/**
 * Decode one s2c frame with MAC verification, seq acceptance and automatic
 * rotation. Returns the parsed payload (a `rot` frame is applied and reported
 * as { t: 'rot' }), or null for dup/stale/ahead/other-direction frames. Throws
 * only on authentication failure (MAC) — the connection is dead but the
 * session survives (PLAN §5.2).
 */
async function decodeS2c(state, raw) {
  let decoded;
  try {
    decoded = await decodeFrame(state.s2cKey, raw);
  } catch (err) {
    const old = state.oldS2cKey;
    if (old && old.until > Date.now()) {
      try {
        decoded = await decodeFrame(old.key, raw);
      } catch {
        throw err;
      }
    } else {
      throw err;
    }
  }
  if (decoded.dir !== DIR_S2C) return null;
  const verdict = state.acceptS2c(decoded.seq);
  if (verdict !== 'ok') return null;
  const p = parsePayload(decoded.payload);
  if (p.t === 'rot') {
    await handleRot(state, p);
    return { t: 'rot' };
  }
  return p;
}

// ---------------------------------------------------------------------------
// Frame stream reader: consumes u32 BE len ‖ frame messages from a fetch body.
// ---------------------------------------------------------------------------
class AsyncFrameReader {
  constructor(reader) {
    this.reader = reader;
    this.buffer = new Uint8Array(0);
  }

  append(chunk) {
    const out = new Uint8Array(this.buffer.length + chunk.length);
    out.set(this.buffer, 0);
    out.set(chunk, this.buffer.length);
    this.buffer = out;
  }

  /** Pull the next wire frame, or {done:true} at end of stream. */
  async next() {
    while (this.buffer.length < 4) {
      const { done, value } = await this.reader.read();
      if (done) {
        if (this.buffer.length > 0) throw new Error('truncated frame stream');
        return { done: true, value: undefined };
      }
      this.append(value);
    }
    const len = new DataView(this.buffer.buffer, this.buffer.byteOffset, 4).getUint32(0, false);
    while (this.buffer.length < 4 + len) {
      const { done, value } = await this.reader.read();
      if (done) throw new Error('truncated frame stream');
      this.append(value);
    }
    const frame = this.buffer.slice(4, 4 + len);
    this.buffer = this.buffer.slice(4 + len);
    return { done: false, value: frame };
  }

  [Symbol.asyncIterator]() {
    return { next: () => this.next() };
  }
}

// ---------------------------------------------------------------------------
// Fetch wrapper (data plane only)
// ---------------------------------------------------------------------------
function wrapFetch(origFetch, state, paddingBytes) {
  return async function dshFetch(input, init) {
    let url;
    try {
      const src = typeof input === 'string' ? input : input instanceof Request ? input.url : input;
      url = new URL(src, location.href);
    } catch {
      return origFetch(input, init); // non-parseable → passthrough
    }
    if (isExemptPath(url.pathname)) return origFetch(input, init);

    try {
      const meta = await readRequestMeta(input, init);
      if (meta.bodyBytes !== null && meta.bodyBytes.length > MAX_BODY_BYTES) {
        return new Response('request body too large', { status: 413 });
      }

      const rpcId = genRpcId();
      const payload = {
        t: 'req',
        v: 1,
        rpcId,
        method: meta.method,
        path: url.pathname + url.search,
        headers: meta.headers,
      };
      if (meta.bodyBytes !== null && meta.bodyBytes.length > 0) payload.body = b64(meta.bodyBytes);

      const seq = state.takeC2s();
      const frame = await encodeFrame(state.c2sKey, state.sessionId, DIR_C2S, seq, jsonPayload(payload), paddingBytes);

      const rpcRes = await origFetch(RPC_ENDPOINT, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream' },
        body: frame,
        signal: meta.signal,
      });
      state.commitC2s();

      if (rpcRes.status === 401) {
        // Explicit "no such session" — only this clears the session (PLAN §5.2).
        state.invalidate();
        location.replace('/login');
        return rpcRes;
      }
      if (rpcRes.status === 409) {
        // A persisted sender counter can be ahead of the gateway after a tab
        // was killed between reservation and delivery. This session cannot
        // resynchronise safely at the application layer, so fail closed.
        state.invalidate();
        location.replace('/login');
        return rpcRes;
      }
      if (!rpcRes.ok || rpcRes.body === null) return rpcRes; // plaintext error
      return rebuildResponse(rpcRes, state, rpcId);
    } catch (err) {
      // Data-plane failure: the tab session is unusable (gateway restart wipes
      // all sessions) → route to login. Non-401 → keep the remembered
      // IndexedDB key for a future resume.
      console.error('[dsh-remote] data-plane fetch failed:', err);
      state.dropTab();
      location.replace('/login');
      throw err;
    }
  };
}

/** Decode and re-frame a /api/rpc response body into a browser Response. */
async function rebuildResponse(rpcRes, state, expectedRpcId) {
  const reader = rpcRes.body.getReader();
  const frames = new AsyncFrameReader(reader);

  // --- read until the first 'res' payload (rot head frames are applied) -----
  let firstP = null;
  let firstErr = null;
  {
    let candidate = await frames.next();
    for (;;) {
      if (candidate.done) return new Response(null, { status: 204 });
      let p;
      try {
        p = await decodeS2c(state, candidate.value);
      } catch (err) {
        firstErr = err;
        break;
      }
      if (!p) {
        candidate = await frames.next();
        continue;
      }
      if (p.t === 'rot') {
        candidate = await frames.next();
        continue;
      }
      if (p.t === 'close') return new Response(null, { status: 204 });
      if (p.t !== 'res') {
        // Unknown frame type: fail loud instead of silently skipping — a skip
        // here was the SSE-hang bug (bootstrap.js, fixed).
        firstErr = new Error(`dsh-remote: unknown frame type "${p.t}"`);
        break;
      }
      if (expectedRpcId && p.rpcId && p.rpcId !== expectedRpcId) {
        candidate = await frames.next();
        continue;
      }
      firstP = p;
      break;
    }
  }

  if (firstErr) {
    // MAC failure (or unknown frame): the socket died but the session survives
    // (PLAN §5.2). Surface a 502 so the app can retry; never clear the session.
    console.error('[dsh-remote] response frame decode failed:', firstErr);
    return new Response('dsh-remote: response frame failed authentication', {
      status: 502,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  }

  const status = typeof firstP.status === 'number' ? firstP.status : 200;
  const headers = new Headers(firstP.headers || {});

  // Single-frame (non-streaming) response.
  if (firstP.done === true) {
    if (firstP.body) {
      const chunk = unb64(firstP.body);
      return new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(chunk);
            controller.close();
          },
        }),
        { status, headers },
      );
    }
    return new Response(null, { status, headers });
  }

  // Streaming response: let ReadableStream.pull drive the upstream reader so
  // a slow application cannot make the gateway response queue grow forever.
  let pending = firstP;
  let finished = false;
  let pulling = null;
  const stream = new ReadableStream({
    async pull(controller) {
      if (finished) return;
      if (pulling) return pulling;
      pulling = (async () => {
        try {
          for (;;) {
            let p = pending;
            pending = null;
            if (!p) {
              const next = await frames.next();
              if (next.done) {
                finished = true;
                controller.close();
                return;
              }
              p = await decodeS2c(state, next.value);
            }
            if (!p) continue; // dup/stale/ahead — skip
            if (p.t === 'rot') continue; // applied inside decodeS2c
            if (p.t === 'res') {
              if (expectedRpcId && p.rpcId && p.rpcId !== expectedRpcId) continue;
              if (p.body) controller.enqueue(unb64(p.body));
              if (p.done === true) {
                finished = true;
                controller.close();
                return;
              }
              // A streaming response begins with a header-only `res` frame.
              // Do not return from pull without enqueueing data: the browser
              // ReadableStream algorithm does not necessarily invoke pull
              // again while the same read request remains pending, which made
              // response.json()/text() hang forever on every chunked DSH API.
              // Continue pulling until a body frame or the terminal close.
              if (p.body) {
                return;
              }
              continue;
            }
            if (p.t === 'close') {
              finished = true;
              controller.close();
              return;
            }
            // Unknown frame type mid-stream: fail loud, never silently skip.
            throw new Error(`dsh-remote: unknown streaming frame type "${p.t}"`);
          }
        } catch (err) {
          finished = true;
          try {
            controller.error(err);
          } catch {
            // controller already closed
          }
        } finally {
          pulling = null;
        }
      })();
      return pulling;
    },
    async cancel() {
      finished = true;
      try {
        await reader.cancel();
      } catch {
        // already done
      }
    },
  });
  return new Response(stream, { status, headers });
}

// ---------------------------------------------------------------------------
// WebSocket wrapper: /api/events.mux|host rewired to the generic WS endpoint
// (v8 D18), downlink only (client→server sends nothing but close).
// ---------------------------------------------------------------------------
function wrapWebSocket(state, paddingBytes, OrigWebSocket) {

  class DshWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(url, protocols) {
      this._listeners = new Map();
      this._onopen = null;
      this._onmessage = null;
      this._onclose = null;
      this._onerror = null;
      this._binaryType = 'blob';
      this._closed = false;
      this._msgChain = Promise.resolve();
      this._msgPending = 0;
      this._msgPendingBytes = 0;

      let parsed = null;
      try {
        parsed = new URL(typeof url === 'string' ? url : String(url), location.href);
      } catch {
        // keep null
      }
      this._targetUrl = parsed ? parsed.href : String(url);

      if (!parsed || !isEventPath(parsed.pathname)) {
        // Non-data-plane WebSocket: raw passthrough (still behind our unified API).
        this._wrapped = false;
        this._raw = new OrigWebSocket(url, protocols);
        for (const type of ['open', 'message', 'close', 'error']) {
          this._raw.addEventListener(type, (ev) => {
            if (!this._closed) this._emit(type, ev);
          });
        }
        return;
      }

      // Data-plane event stream: connect to the generic WS endpoint and carry
      // the real target path inside the first AEAD frame.
      this._wrapped = true;
      this._targetPath = parsed.pathname + parsed.search;
      // Track this wrapper in the live-socket registry (bfcache dead-socket
      // guard, Chromium 149+ / WHATWG #12085). Only wrapped sockets join —
      // the raw-passthrough branch above never does.
      liveSockets.add(this);
      const wsUrl = new URL(WS_ENDPOINT, location.origin);
      wsUrl.protocol = wsUrl.protocol === 'https:' ? 'wss:' : 'ws:';
      this._raw = new OrigWebSocket(wsUrl.href);
      try {
        // The carrier is internal; use ArrayBuffer to avoid Blob ->
        // ArrayBuffer copies before frame authentication.
        this._raw.binaryType = 'arraybuffer';
      } catch {
        // ignore non-browser test doubles
      }
      this._raw.addEventListener('open', () => {
        this._handleRawOpen();
      });
      this._raw.addEventListener('message', (ev) => {
        const size = messageByteLength(ev.data);
        if (
          this._msgPending >= MAX_WS_PENDING_MESSAGES ||
          this._msgPendingBytes + size > MAX_WS_PENDING_BYTES
        ) {
          this._failRawSocket('inbound WebSocket queue limit exceeded');
          return;
        }
        this._msgPending++;
        this._msgPendingBytes += size;
        this._msgChain = this._msgChain
          .then(() => (this._closed ? undefined : this._handleRawMessage(ev)))
          .catch((err) => {
            console.error('[dsh-remote] ws frame processing failed:', err);
            if (!this._closed) {
              this._failRawSocket('frame processing failed');
            }
          })
          .finally(() => {
            this._msgPending--;
            this._msgPendingBytes -= size;
          });
      });
      this._raw.addEventListener('close', (ev) => {
        this._handleRawClose(ev);
      });
      this._raw.addEventListener('error', () => {
        if (!this._closed) this._emit('error', new Event('error'));
      });
    }

    // ---- getters/setters mirroring the native WebSocket ----
    get url() {
      return this._targetUrl;
    }
    get readyState() {
      return this._raw.readyState;
    }
    get bufferedAmount() {
      return this._raw.bufferedAmount;
    }
    get extensions() {
      return this._raw.extensions;
    }
    get protocol() {
      return this._raw.protocol;
    }
    get binaryType() {
      return this._binaryType;
    }
    set binaryType(v) {
      this._binaryType = v;
      if (!this._wrapped) {
        try {
          this._raw.binaryType = v;
        } catch {
          // ignore
        }
      }
    }

    send(data) {
      if (this._wrapped) {
        // Downlink-only carrier: upstream traffic stays on HTTP (host enforces
        // the same rule with close(1008)). Applications never call this.
        console.warn('[dsh-remote] downstream WebSocket is receive-only; send() ignored');
        return;
      }
      this._raw.send(data);
    }

    close(code = 1000, reason = '') {
      try {
        this._raw.close(code, reason);
      } catch {
        // already closed
      }
    }

    addEventListener(type, fn, _opts) {
      let set = this._listeners.get(type);
      if (!set) {
        set = new Set();
        this._listeners.set(type, set);
      }
      set.add(fn);
    }

    removeEventListener(type, fn, _opts) {
      const set = this._listeners.get(type);
      if (set) set.delete(fn);
    }

    dispatchEvent(ev) {
      this._emit(ev.type, ev);
      return true;
    }

    // ---- internals ----
    _emit(type, ev) {
      const cb = this['_on' + type];
      if (typeof cb === 'function') {
        try {
          cb.call(this, ev);
        } catch (err) {
          setTimeout(() => {
            throw err;
          }, 0);
        }
      }
      const set = this._listeners.get(type);
      if (set) {
        for (const fn of [...set]) {
          try {
            fn.call(this, ev);
          } catch (err) {
            setTimeout(() => {
              throw err;
            }, 0);
          }
        }
      }
    }

    /** Deregister from the bfcache live-socket registry. Idempotent — called
     *  from every terminal path (close frame, fail, raw close); the dead-socket
     *  guard also deletes sockets it reports, so a second call is harmless. */
    _teardown() {
      liveSockets.delete(this);
    }

    /** Raw socket opened → send the encrypted connect frame, then emit open. */
    async _handleRawOpen() {
      try {
        const seq = state.takeC2s();
        const payload = {
          t: 'req',
          v: 1,
          rpcId: 'ws-1',
          method: 'GET',
          path: this._targetPath,
          headers: {},
        };
        const frame = await encodeFrame(state.c2sKey, state.sessionId, DIR_C2S, seq, jsonPayload(payload), paddingBytes);
        this._raw.send(frame);
        state.commitC2s();
        if (!this._closed) this._emit('open', new Event('open'));
      } catch (err) {
        console.error('[dsh-remote] ws connect frame failed:', err);
        if (!this._closed) {
          this._closed = true;
          this._teardown();
          this._emit('error', new Event('error'));
          try {
            this._raw.close();
          } catch {
            // ignore
          }
        }
      }
    }

    async _handleRawMessage(ev) {
      const data = ev.data;
      let bytes;
      if (typeof data === 'string') {
        // Plaintext error from the gateway (e.g. 403/401 body). Treat as fatal
        // for this socket but keep the session.
        if (!this._closed) {
          this._closed = true;
          this._teardown();
          this._emit('error', new Event('error'));
          this._emit('close', new CloseEvent('close', { code: 1006, reason: data, wasClean: false }));
        }
        try {
          this._raw.close();
        } catch {
          // ignore
        }
        return;
      }
      if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
      else bytes = new Uint8Array(await data.arrayBuffer());

      for (const raw of splitFrames(bytes)) {
        if (this._closed) return;
        let p;
        try {
          p = await decodeS2c(state, raw); // includes dir check, seq, rot
        } catch {
          // MAC failure: the server dropped this connection but the session
          // survives (PLAN §5.2). Close the socket, keep the session.
          this._closed = true;
          this._teardown();
          this._emit('close', new CloseEvent('close', { code: 1006, reason: 'authentication failure', wasClean: false }));
          try {
            this._raw.close();
          } catch {
            // ignore
          }
          return;
        }
        if (!p) continue; // replay / stale / ahead — drop
        if (p.t === 'rot') continue; // applied inside decodeS2c
        if (p.t === 'evt') {
          if (p.close === true) {
            this._closed = true;
            this._teardown();
            this._emit('close', new CloseEvent('close', { code: 1000, reason: '', wasClean: true }));
            try {
              this._raw.close();
            } catch {
              // ignore
            }
            return;
          }
          if (typeof p.data === 'string') {
            const rawBytes = unb64(p.data);
            let out;
            if (p.text === true) {
              out = new TextDecoder().decode(rawBytes);
            } else if (this._binaryType === 'arraybuffer') {
              out = rawBytes.buffer;
            } else {
              out = new Blob([rawBytes]);
            }
            this._emit('message', new MessageEvent('message', {
              data: out,
              origin: location.origin,
              lastEventId: '',
              source: null,
              ports: [],
            }));
          }
        } else if (p.t === 'close') {
          this._closed = true;
          this._teardown();
          this._emit('close', new CloseEvent('close', { code: 1000, reason: '', wasClean: true }));
          try {
            this._raw.close();
          } catch {
            // ignore
          }
          return;
        }
      }
    }

    _failRawSocket(reason) {
      if (this._closed) return;
      this._closed = true;
      this._teardown();
      this._emit('error', new Event('error'));
      this._emit('close', new CloseEvent('close', { code: 1013, reason, wasClean: false }));
      try {
        this._raw.close(1013, reason.slice(0, 123));
      } catch {
        // ignore
      }
    }

    _handleRawClose(ev) {
      // Deregister first — even if `this._closed` was already set by another
      // path (its own teardown may be pending or the raw socket died silently
      // first), the registry must not keep a stale entry.
      this._teardown();
      if (this._closed) return;
      this._closed = true;
      this._emit('close', ev instanceof CloseEvent
        ? ev
        : new CloseEvent('close', {
            code: (ev && ev.code) || 1000,
            reason: (ev && ev.reason) || '',
            wasClean: !!(ev && ev.wasClean),
          }));
    }
  }

  for (const t of ['open', 'message', 'close', 'error']) {
    Object.defineProperty(DshWebSocket.prototype, 'on' + t, {
      get() {
        return this['_on' + t];
      },
      set(v) {
        this['_on' + t] = typeof v === 'function' ? v : null;
      },
      configurable: true,
    });
  }

  return DshWebSocket;
}

function isEventPath(pathname) {
  return pathname === '/api/events.mux' || pathname === '/api/events.host';
}

function messageByteLength(data) {
  if (typeof data === 'string') return data.length * 2;
  if (data && typeof data.byteLength === 'number') return data.byteLength;
  if (data && typeof data.size === 'number') return data.size;
  return 0;
}

/** Split one binary WS message (u32 BE len ‖ frame per frame). */
function* splitFrames(bytes) {
  let off = 0;
  while (off < bytes.length) {
    if (off + 4 > bytes.length) throw new Error('truncated frame wire');
    const len = new DataView(bytes.buffer, bytes.byteOffset + off, 4).getUint32(0, false);
    if (off + 4 + len > bytes.length) throw new Error('truncated frame wire');
    yield bytes.slice(off + 4, off + 4 + len);
    off += 4 + len;
  }
}

// ---------------------------------------------------------------------------
// bfcache dead-socket guard (Chromium 149+ / WHATWG #12085)
// ---------------------------------------------------------------------------
// Chromium 149+ actively disconnects the WebSocket when a page with an active
// socket enters the back/forward cache. The JS heap survives cache restore,
// but the socket is dead — and some restore paths (mobile app-switch in
// particular) never fire pagehide/pageshow, let alone close/error. A close-/
// error-only listener would see the classic silent stall: "page alive, socket
// dead, no event". We cannot fix the browser; this guard only *surfaces* the
// dead socket as a synthetic abnormal close (1006, wasClean:false) so the
// DSH app's own exponential-backoff reconnect recovers the data plane. It
// never invents heartbeat frames and never rebuilds the session — Ks survives
// bfcache, and reconnection is the app's job
// (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.8 / §5.2 note 2).
const liveSockets = new Set();

/**
 * Report wrapped data-plane sockets whose underlying raw WebSocket has already
 * reached CLOSED (readyState 3) without a close/error ever reaching the app
 * layer — the bfcache silent-kill signature. Only a genuinely CLOSED raw
 * socket is reported; sockets still CONNECTING/OPEN are real connections and
 * are never touched, so an ordinary tab switch-back cannot misfire. Already
 * reported sockets (`_closed`) are skipped and deregistered by their own
 * teardown paths.
 */
export function checkDeadSockets() {
  const snapshot = [...liveSockets];
  for (const sock of snapshot) {
    if (sock._closed || !sock._raw) continue; // handled elsewhere / no raw
    let raw;
    try {
      raw = sock._raw;
    } catch {
      continue;
    }
    if (!raw || raw.readyState !== 3) continue; // 3 = CLOSED; OPEN kept
    sock._closed = true;
    liveSockets.delete(sock);
    try {
      sock._emit('close', new CloseEvent('close', { code: 1006, reason: 'bfcache-freeze', wasClean: false }));
    } catch (err) {
      console.error('[dsh-remote] bfcache close report failed:', err);
    }
    try {
      raw.close();
    } catch {
      // the raw socket is already closed
    }
  }
}

// ---------------------------------------------------------------------------
// Logout (documented interface; DSH apps do not call it)
// ---------------------------------------------------------------------------
async function logout(origFetch, state) {
  const rec = readSession();
  try {
    await origFetch('/remote/logout', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sessionId: rec ? rec.sessionId : null }),
    });
  } catch {
    // best-effort
  }
  state.invalidate();
  location.href = '/login';
}

// ---------------------------------------------------------------------------
// Install (called from the plugin apply): session probe + gated install.
// ---------------------------------------------------------------------------
export function installDataPlaneWrapper() {
  // Re-entrancy guard: this module is the only fetch/WebSocket wrapper today
  // (v8 ships no injected bootstrap script), so a second install means the
  // bundle was re-evaluated — returning here prevents double-wrapping.
  if (globalThis.__dshRemoteWrapped === true) return;

  // Session probe (v8): sessionStorage Ks record = gateway session present.
  // Absent → direct loopback / crypto:off → leave fetch/WebSocket untouched.
  // v9: records v1 (b64 bytes) and v2 both qualify — same record shape. No
  // secure-context gate: the noble engine runs on any origin (plaintext LAN
  // HTTP included), so a stored session is usable wherever this page loads.
  const hasPotentialSession = hasGatewaySession();
  const origFetch = globalThis.fetch.bind(globalThis);
  const OrigWebSocket = globalThis.WebSocket;
  let bootResolve;
  let bootReject;
  const bootReady = new Promise((resolve, reject) => {
    bootResolve = resolve;
    bootReject = reject;
  });
  // Boot failure redirects the tab to /login and rejects bootReady; awaiting
  // sites (gatedFetch, GatedWebSocket._ready) each handle their own error, and
  // a tab that never issues a request must not surface an unhandled rejection.
  bootReady.catch(() => {});
  let finalFetch = null;
  // WebSockets created while the session probe is still running must be
  // handed to the final constructor after boot. This is deliberately an
  // explicit reference rather than globalThis.WebSocket: at that point the
  // global is the DshWebSocket wrapper, while its carrier must remain native.
  let finalWebSocketCtor = null;

  // --- gated fetch ----------------------------------------------------------
  const gatedFetch = async function gatedFetch(input, init) {
    await bootReady;
    return (finalFetch || origFetch)(input, init);
  };

  // --- gated WebSocket (deferred construction until boot completes) ---------
  // Use a real constructable class for the gate. A Proxy-backed object can
  // satisfy basic event calls but is not a faithful WebSocket instance for
  // runtimes that inspect the constructor, prototype, or static constants.
  class GatedWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(...args) {
      this._args = args;
      this._listeners = [];
      this._raw = null;
      this._closed = false;
      this._url = String(args[0]);
      this._binaryType = 'blob';
      this._onopen = null;
      this._onmessage = null;
      this._onclose = null;
      this._onerror = null;
      // DSH opens receive-only event streams during module startup. Those
      // sockets never call send(), so waiting for send() would leave them in
      // CONNECTING forever after a session restore.
      void this._ready().catch(() => {});
    }

    _install() {
      if (this._raw) return this._raw;
      if (this._closed) return null;
      if (typeof finalWebSocketCtor !== 'function') throw new Error('WebSocket unavailable');
      const raw = new finalWebSocketCtor(...this._args);
      this._raw = raw;
      try {
        raw.binaryType = this._binaryType;
      } catch {
        // ignore
      }
      for (const l of this._listeners) raw.addEventListener(l.type, l.fn, l.opts);
      for (const prop of ['open', 'message', 'close', 'error']) {
        const fn = this['_on' + prop];
        if (typeof fn === 'function') raw['on' + prop] = fn;
      }
      return raw;
    }

    _ready() {
      return bootReady.then(() => this._install());
    }

    get url() {
      return this._raw ? this._raw.url : this._url;
    }

    get readyState() {
      return this._raw ? this._raw.readyState : (this._closed ? GatedWebSocket.CLOSED : GatedWebSocket.CONNECTING);
    }

    get bufferedAmount() {
      return this._raw ? this._raw.bufferedAmount : 0;
    }

    get extensions() {
      return this._raw ? this._raw.extensions : '';
    }

    get protocol() {
      return this._raw ? this._raw.protocol : '';
    }

    get binaryType() {
      return this._binaryType;
    }

    set binaryType(value) {
      this._binaryType = value;
      if (this._raw) this._raw.binaryType = value;
    }

    get onopen() {
      return this._onopen;
    }

    set onopen(value) {
      this._onopen = typeof value === 'function' ? value : null;
      if (this._raw) this._raw.onopen = this._onopen;
    }

    get onmessage() {
      return this._onmessage;
    }

    set onmessage(value) {
      this._onmessage = typeof value === 'function' ? value : null;
      if (this._raw) this._raw.onmessage = this._onmessage;
    }

    get onclose() {
      return this._onclose;
    }

    set onclose(value) {
      this._onclose = typeof value === 'function' ? value : null;
      if (this._raw) this._raw.onclose = this._onclose;
    }

    get onerror() {
      return this._onerror;
    }

    set onerror(value) {
      this._onerror = typeof value === 'function' ? value : null;
      if (this._raw) this._raw.onerror = this._onerror;
    }

    addEventListener(type, fn, opts) {
      this._listeners.push({ type, fn, opts });
      if (this._raw) this._raw.addEventListener(type, fn, opts);
    }

    removeEventListener(type, fn, opts) {
      this._listeners = this._listeners.filter((l) => !(l.type === type && l.fn === fn));
      if (this._raw) this._raw.removeEventListener(type, fn, opts);
    }

    dispatchEvent(event) {
      return this._raw ? this._raw.dispatchEvent(event) : false;
    }

    send(data) {
      this._ready().then((raw) => {
        if (raw && !this._closed) raw.send(data);
      }).catch(() => {});
    }

    close(code, reason) {
      if (this._closed) return;
      this._closed = true;
      if (this._raw) {
        try {
          this._raw.close(code, reason);
        } catch {
          // ignore
        }
      }
    }
  }

  const gatedWebSocket = GatedWebSocket;

  // Install the gates immediately so no data-plane byte can escape while the
  // async session restore is running.
  globalThis.fetch = gatedFetch;
  globalThis.WebSocket = gatedWebSocket;
  globalThis.__dshRemoteWrapped = true;

  const paddingBytes = normalizePadding(
    injectedConfig().padding ?? injectedConfig().paddingBytes ?? 0,
  );

  const finalize = (state) => {
    if (state) {
      finalFetch = wrapFetch(origFetch, state, paddingBytes);
      globalThis.fetch = finalFetch;
      finalWebSocketCtor = wrapWebSocket(state, paddingBytes, OrigWebSocket);
      globalThis.WebSocket = finalWebSocketCtor;
      globalThis.__dshRemoteLogout = () => logout(origFetch, state);
    } else {
      // No gateway session on this origin: pure passthrough (direct loopback).
      finalFetch = origFetch;
      globalThis.fetch = origFetch;
      finalWebSocketCtor = OrigWebSocket;
      globalThis.WebSocket = OrigWebSocket;
    }
  };

  // --- bfcache dead-socket guard wiring (Chromium 149+ / WHATWG #12085) -----
  // When a page with an active WebSocket enters the back/forward cache,
  // Chromium 149+ disconnects the socket while keeping the JS heap; some
  // restore paths never fire close/error — a silent stall a close/error-only
  // listener cannot see. These one-shot page listeners run checkDeadSockets() so
  // any socket that silently reached CLOSED is surfaced as a synthetic 1006
  // close (code 1006 triggers the DSH app's official exponential-backoff
  // reconnect). They only *report*; they never invent heartbeats or rebuild
  // the session — Ks survives bfcache (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.8 /
  // §5.2 note 2). Idempotent per install; the outer __dshRemoteWrapped guard
  // already makes the whole install one-shot.
  let guardInstalled = false;
  const installResumeGuard = () => {
    if (guardInstalled) return;
    guardInstalled = true;
    const onEvent =
      typeof globalThis.addEventListener === 'function'
        ? (type, fn) => globalThis.addEventListener(type, fn)
        : () => {};
    // persisted === true is the precise bfcache-restore signal.
    onEvent('pageshow', (ev) => {
      if (ev && ev.persisted === true) checkDeadSockets();
    });
    // paired hidden->visible transition: covers restore paths that skip
    // pageshow(persisted) (mobile app-switch). checkDeadSockets touches only
    // sockets already at readyState CLOSED, so a plain tab switch-back (sockets
    // still OPEN/CONNECTING) never misfires.
    let wasHidden = false;
    const readVisibilityState = () => {
      try {
        const d = typeof document !== 'undefined' ? document : globalThis.document;
        return d && typeof d.visibilityState === 'string' ? d.visibilityState : null;
      } catch {
        return null;
      }
    };
    onEvent('visibilitychange', () => {
      const vis = readVisibilityState();
      if (vis === 'hidden') {
        wasHidden = true;
      } else if (vis === 'visible' && wasHidden) {
        wasHidden = false;
        checkDeadSockets();
      }
    });
  };
  installResumeGuard();

  const boot = async () => {
    if (hasPotentialSession) {
      try {
        return await restoreSession(origFetch);
      } catch (err) {
        console.error('[dsh-remote] session restore failed:', err);
        // A recognized crypto session must never become plaintext because
        // restoration stalled or failed unexpectedly.
        throw err;
      }
    }
    return restoreSession(origFetch); // IDB resume path (async probe)
  };

  withTimeout(boot(), BOOT_TIMEOUT_MS, 'data-plane boot')
    .then((state) => {
      if (state) {
        finalize(state);
      } else {
        // No session anywhere on this origin → passthrough. If we probed the
        // gateway path but the session is gone (server restart), the gateway's
        // own cookie gate redirects the app to /login; never silently wrap.
        finalize(null);
      }
      bootResolve();
    })
    .catch((err) => {
      console.error('[dsh-remote] data-plane boot failed:', err);
      // Fail closed: keep the gates installed so fetch/WebSocket cannot fall
      // back to native plaintext while the application is redirected.
      try {
        sessionStorage.removeItem(SESSION_KEY);
      } catch {
        // ignore
      }
      bootReject(err);
      if (typeof location !== 'undefined') {
        location.replace('/login');
      }
    });
}
