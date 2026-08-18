// @ts-nocheck
// Session state + three-tier restore chain for the DSH remote gateway client
// data-plane wrapper. Extracted from src/client/transport.ts in the A1 split
// (拆分方案.md §3 A1) — verbatim move of SessionState / restoreFromRecord /
// resumeHandshake / refreshHandshake / restoreSession / handleRot / decodeS2c
// (plus the SESSION_KEY / KEY_GRACE_MS / BOOT_TIMEOUT_MS constants and the
// withTimeout / readSession / toNonNeg helpers they need), no behavior change.
// decodeS2c and handleRot live here because they depend on SessionState.persist
// (rotation back-writes the storage record).
//
// Depends on: idb.ts (storage), protocol/core.js (KDF/AEAD). Consumed by:
// transport.ts (restoreSession / withTimeout / readSession), fetch-wrapper.ts
// (decodeS2c), ws-wrapper.ts (decodeS2c). Dependency direction:
// idb ← session-state ← fetch-wrapper/ws-wrapper ← transport, no cycles.

import {
  randomBytes,
  deriveDirectionKeys,
  deriveTabKey,
  deriveRotatedKey,
  deriveRefreshKey,
  aeadKeyFromBytes,
  decodeFrame,
  parsePayload,
  unb64,
  b64,
  DIR_S2C,
  SeqState,
} from '../protocol/core.js';
import { idbGet, idbClear, idbPutRecord, idbRemoveKs } from './idb.js';

const SESSION_KEY = 'dsh_remote_ks';
// Rotation grace for s2c frames already in flight (PLAN §5.2, mirrors the
// server's KEY_GRACE_MS).
const KEY_GRACE_MS = 5 * 60 * 1000;
// Bootstrap is deliberately bounded: a wedged IndexedDB or resume request must
// never leave the gates installed forever (which would hang every fetch/WS).
const BOOT_TIMEOUT_MS = 15 * 1000;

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

function readSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function toNonNeg(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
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
async function refreshHandshake(origFetch, rBlob) {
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

export { SessionState, restoreSession, refreshHandshake, decodeS2c, readSession, withTimeout, SESSION_KEY, BOOT_TIMEOUT_MS };
