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
//  3. Ks material is held in memory only as non-extractable CryptoKeys (D19):
//     the raw bytes from the sessionStorage record are imported with
//     extractable:false and discarded. The storage record itself is the
//     documented tab-lifetime residual risk, unchanged from login.js.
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
  aesKeyFromBytes,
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
// Transition safety: if a v7 gateway is still serving, '/api/ws' is also a
// carrier — never wrap it.
const CARRIER_PATHS = new Set([RPC_ENDPOINT, '/api/ws']);
// Rotation grace for s2c frames already in flight (PLAN §5.2, mirrors the
// server's KEY_GRACE_MS).
const KEY_GRACE_MS = 5 * 60 * 1000;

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

/** Import raw bytes as a non-extractable HKDF CryptoKey (D19). */
function importHkdfKey(bytes) {
  return globalThis.crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits']);
}

// ---------------------------------------------------------------------------
// Session state (seq counters + storage back-write + rotation)
// ---------------------------------------------------------------------------
class SessionState {
  constructor({ sessionId, sessionIdB64, ksKey, c2sKey, s2cKey, c2sNext, s2cNext, remember }) {
    this.sessionId = sessionId; // Uint8Array(16)
    this.sessionIdB64 = sessionIdB64; // string — used for the storage record
    this.ksKey = ksKey; // HKDF CryptoKey, extractable:false (D19)
    this.c2sKey = c2sKey; // AES-GCM CryptoKey (non-extractable)
    this.s2cKey = s2cKey; // AES-GCM CryptoKey (non-extractable)
    this.oldS2cKey = null; // { key, until } — s2c frames already in flight at rotation
    this.c2sSeq = new SeqState();
    this.c2sSeq.next = c2sNext;
    this.s2cSeq = new SeqState();
    this.s2cSeq.next = s2cNext;
    this.remember = remember;
  }

  /** Sender side: reserve the next c2s seq and persist it. */
  takeC2s() {
    const seq = this.c2sSeq.take();
    this.persist();
    return seq;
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
      const rec = readSession() || { v: 1, remember: this.remember === true };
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
  // D19: import the stored raw bytes as a non-extractable HKDF key; the raw
  // bytes are no longer referenced afterwards.
  const ksBytes = unb64(rec.ks);
  const ksKey = await importHkdfKey(ksBytes);
  const dirs = await deriveDirectionKeys(ksKey);
  const c2sKey = await aesKeyFromBytes(dirs.c2s);
  const s2cKey = await aesKeyFromBytes(dirs.s2c);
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
  const res = await origFetch('/remote/resume', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sessionId: idb.sessionId, tabNonce: b64(tabNonce) }),
  });
  if (!res.ok) {
    const err = new Error(`resume failed: HTTP ${res.status}`);
    err.httpStatus = res.status;
    throw err;
  }
  const data = await res.json();
  if (
    !data ||
    typeof data.tabSessionId !== 'string' ||
    typeof data.serverRandom !== 'string' ||
    typeof data.frame !== 'string'
  ) {
    throw new Error('resume response incomplete');
  }
  // Ks_tab = HKDF(Ks, info='tab' ‖ tab_nonce ‖ server_random); the IndexedDB
  // ikm is the non-extractable HKDF CryptoKey itself (core.hkdf handles it).
  const ksTab = await deriveTabKey(idb.ks, tabNonce, unb64(data.serverRandom));
  const dirs = await deriveDirectionKeys(ksTab);
  const s2cKey = await aesKeyFromBytes(dirs.s2c);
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
  const c2sKey = await aesKeyFromBytes(dirs.c2s);
  return new SessionState({
    sessionId: unb64(data.tabSessionId),
    sessionIdB64: data.tabSessionId,
    ksKey: await importHkdfKey(ksTab),
    c2sKey,
    s2cKey,
    c2sNext: 0,
    s2cNext: decoded.seq + 1,
    remember: true,
  });
}

async function restoreSession(origFetch) {
  const rec = readSession();
  if (rec && rec.v === 1 && typeof rec.sessionId === 'string' && typeof rec.ks === 'string') {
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
    idb = await idbGet();
  } catch (err) {
    console.error('[dsh-remote] IndexedDB read failed:', err);
  }
  if (idb && idb.remember === true && idb.ks instanceof CryptoKey) {
    try {
      return await resumeHandshake(origFetch, idb);
    } catch (err) {
      console.error('[dsh-remote] resume handshake failed:', err);
      if (err && err.httpStatus === 401) {
        idbClear().catch(() => {});
      }
      return null;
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
  // Chained derivation (v6): never returns to k.
  const newKsBytes = await deriveRotatedKey(state.ksKey, serverRandom);
  const newKsKey = await importHkdfKey(newKsBytes);
  const dirs = await deriveDirectionKeys(newKsKey);
  const newC2s = await aesKeyFromBytes(dirs.c2s);
  const newS2c = await aesKeyFromBytes(dirs.s2c);
  const newIdB64 = b64(newId);
  state.oldS2cKey = { key: state.s2cKey, until: Date.now() + KEY_GRACE_MS };
  state.sessionId = newId;
  state.sessionIdB64 = newIdB64;
  state.ksKey = newKsKey;
  state.c2sKey = newC2s;
  state.s2cKey = newS2c;
  state.persist({ sessionIdB64: newIdB64, ksB64: b64(newKsBytes) });
  newKsBytes.fill(0); // do not keep transient raw material around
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

      if (rpcRes.status === 401) {
        // Explicit "no such session" — only this clears the session (PLAN §5.2).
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

  // Streaming response: keep the underlying reader open and push frames into a
  // fresh ReadableStream (critical for SSE-style long-lived bodies).
  const stream = new ReadableStream({
    async start(controller) {
      try {
        const emit = (p) => {
          if (p.body) controller.enqueue(unb64(p.body));
        };
        emit(firstP);
        for await (const raw of frames) {
          let p;
          try {
            p = await decodeS2c(state, raw);
          } catch (err) {
            controller.error(err);
            return;
          }
          if (!p) continue; // dup/stale/ahead — skip
          if (p.t === 'rot') continue; // applied inside decodeS2c
          if (p.t === 'res') {
            if (expectedRpcId && p.rpcId && p.rpcId !== expectedRpcId) continue;
            emit(p);
            if (p.done === true) {
              controller.close();
              return;
            }
            continue;
          }
          if (p.t === 'close') {
            controller.close();
            return;
          }
          // Unknown frame type mid-stream: fail loud, never silently skip.
          controller.error(new Error(`dsh-remote: unknown streaming frame type "${p.t}"`));
          return;
        }
        controller.close();
      } catch (err) {
        try {
          controller.error(err);
        } catch {
          // controller already closed
        }
      }
    },
    async cancel() {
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
function wrapWebSocket(state, paddingBytes) {
  const OrigWebSocket = globalThis.WebSocket;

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
      const wsUrl = new URL(WS_ENDPOINT, location.origin);
      wsUrl.protocol = wsUrl.protocol === 'https:' ? 'wss:' : 'ws:';
      this._raw = new OrigWebSocket(wsUrl.href);
      this._raw.addEventListener('open', () => {
        this._handleRawOpen();
      });
      this._raw.addEventListener('message', (ev) => {
        this._msgChain = this._msgChain
          .then(() => this._handleRawMessage(ev))
          .catch((err) => {
            console.error('[dsh-remote] ws frame processing failed:', err);
            if (!this._closed) {
              this._closed = true;
              this._emit('error', new Event('error'));
              try {
                this._raw.close();
              } catch {
                // ignore
              }
            }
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
        if (!this._closed) this._emit('open', new Event('open'));
      } catch (err) {
        console.error('[dsh-remote] ws connect frame failed:', err);
        if (!this._closed) {
          this._closed = true;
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

    _handleRawClose(ev) {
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
// Secure Contexts gate (P0) — fail-loud, no plaintext fallback
// ---------------------------------------------------------------------------
// A plaintext non-loopback origin (http://<LAN-IP>:<port>) is not a secure
// context: window.crypto.subtle is unavailable, so a stored gateway session
// cannot be resumed or used here (restore, rotate, encode/decode all run on
// WebCrypto). Decisions:
//   - clear the dead session records (sessionStorage Ks + remembered IDB key);
//   - fail loud via console.error + a visible hint bar and the tab title;
//   - do NOT install any wrapper (nothing could encrypt anyway) and do NOT
//     location.replace('/login') — the login page cannot boot in this context
//     either, that would just loop (risk 18: never silent plaintext, never a
//     redirect loop). The DSH app still loads; its data-plane requests simply
//     401, which is the correct "sign in elsewhere" signal.
// Locale: plain string branch on navigator.language (transport module has no
// i18n dictionary by design; login.js owns the full bilingual copy).
function clientLocaleIsZh() {
  try {
    const lang = typeof navigator !== 'undefined' && navigator.language ? navigator.language : '';
    return String(lang).toLowerCase().startsWith('zh');
  } catch {
    return false;
  }
}

const NO_CRYPTO_HINT = clientLocaleIsZh()
  ? 'DSH 远程网关：此页面无法启用加密（非安全上下文）。本机请用 http://localhost；局域网/远程请开启 TLS（tls: auto）后经 https://<IP> 访问。'
  : 'DSH remote gateway: encryption is unavailable on this page (not a secure context). On this machine use http://localhost; for LAN/remote access enable TLS (tls: auto) and open https://<IP>.';

function injectCryptoHintBar(msg) {
  const mount = () => {
    if (!document.body) return;
    const bar = document.createElement('div');
    bar.textContent = msg;
    bar.style.position = 'fixed';
    bar.style.top = '0';
    bar.style.left = '0';
    bar.style.right = '0';
    bar.style.zIndex = '2147483647';
    bar.style.padding = '10px 16px';
    bar.style.background = '#8b1e1e';
    bar.style.color = '#ffffff';
    bar.style.font = '14px/1.5 sans-serif';
    bar.style.boxShadow = '0 2px 8px rgba(0,0,0,0.35)';
    document.body.prepend(bar);
  };
  try {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', mount, { once: true });
    } else {
      mount();
    }
  } catch (err) {
    console.error('[dsh-remote] failed to show crypto-unavailable hint:', err);
  }
}

function failLoudNoCrypto() {
  console.error(
    '[dsh-remote] WebCrypto (window.crypto.subtle) is unavailable on this origin — not a secure context. ' +
      'The stored gateway session is unusable here and was cleared. On this machine use http://localhost; ' +
      'for LAN/remote access enable TLS and open https://<IP>.',
  );
  try {
    sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // ignore
  }
  idbClear().catch(() => {});
  if (typeof document !== 'undefined') {
    try {
      document.title = '[DSH 加密不可用] ' + document.title;
    } catch {
      // ignore
    }
    injectCryptoHintBar(NO_CRYPTO_HINT);
  }
}

// ---------------------------------------------------------------------------
// Install (called from the plugin apply): session probe + gated install.
// ---------------------------------------------------------------------------
export function installDataPlaneWrapper() {
  // Re-entrancy guard: this module is the only fetch/WebSocket wrapper today
  // (v8 ships no injected bootstrap script), so a second install means the
  // bundle was re-evaluated — returning here prevents double-wrapping.
  if (globalThis.__dshRemoteWrapped === true) return;

  // P0 probe before any crypto use: no crypto.subtle → no wrapper, no plaintext
  // fallback, no /login loop — clear the dead session and fail loud instead.
  if (!(globalThis.crypto && globalThis.crypto.subtle)) {
    failLoudNoCrypto();
    return;
  }

  // Session probe (v8): sessionStorage Ks record = gateway session present.
  // Absent → direct loopback / crypto:off → leave fetch/WebSocket untouched.
  const rec = readSession();
  const hasPotentialSession = !!(rec && rec.v === 1 && typeof rec.sessionId === 'string' && typeof rec.ks === 'string');
  // IndexedDB "remember this device" also implies a gateway session.
  if (!hasPotentialSession) {
    // The presence probe is sync; the IDB read is async. If there is no
    // sessionStorage record we still need to check IDB, which is async — so
    // treat this tab as needing a boot, and only skip the boot when we know
    // neither source has a key. We cannot know synchronously for IDB, so a
    // lightweight async probe decides. To keep the gate correct either way,
    // install the gated wrappers only when a record exists; the IDB path runs
    // a silent async boot that installs real wrappers if a key is found.
  }

  const origFetch = globalThis.fetch.bind(globalThis);
  const OrigWebSocket = globalThis.WebSocket;
  let bootResolve;
  const bootReady = new Promise((resolve) => {
    bootResolve = resolve;
  });
  let finalFetch = null;

  // --- gated fetch ----------------------------------------------------------
  const gatedFetch = async function gatedFetch(input, init) {
    await bootReady;
    return (finalFetch || origFetch)(input, init);
  };

  // --- gated WebSocket (deferred construction until boot completes) ---------
  const gatedWebSocket = new Proxy(function GatedWebSocket() {}, {
    construct(_target, args) {
      const stateObj = {
        listeners: [],
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        binaryType: 'blob',
        raw: null,
        url: String(args[0]),
      };
      const install = () => {
        if (stateObj.raw) return stateObj.raw;
        const Ctor = globalThis.WebSocket;
        // If boot never finished, the global is still us — fall back to native.
        const ctor = Ctor === gatedWebSocket ? OrigWebSocket : Ctor;
        const raw = new ctor(...args);
        stateObj.raw = raw;
        try {
          raw.binaryType = stateObj.binaryType;
        } catch {
          // ignore
        }
        for (const l of stateObj.listeners) raw.addEventListener(l.type, l.fn, l.opts);
        for (const prop of ['open', 'message', 'close', 'error']) {
          const fn = stateObj['on' + prop];
          if (typeof fn === 'function') raw['on' + prop] = fn;
        }
        return raw;
      };
      bootReady.then(install).catch(() => {});
      const proxy = {
        addEventListener(type, fn, opts) {
          stateObj.listeners.push({ type, fn, opts });
          if (stateObj.raw) stateObj.raw.addEventListener(type, fn, opts);
        },
        removeEventListener(type, fn, opts) {
          stateObj.listeners = stateObj.listeners.filter((l) => !(l.type === type && l.fn === fn));
          if (stateObj.raw) stateObj.raw.removeEventListener(type, fn, opts);
        },
        send(data) {
          bootReady.then(install).then((raw) => raw.send(data)).catch(() => {});
        },
        close(code, reason) {
          bootReady.then(install).then((raw) => raw.close(code, reason)).catch(() => {});
        },
      };
      return new Proxy(proxy, {
        get(t, prop) {
          if (prop in t) return t[prop];
          if (stateObj.raw && prop in stateObj.raw) {
            const v = stateObj.raw[prop];
            return typeof v === 'function' ? v.bind(stateObj.raw) : v;
          }
          if (prop === 'readyState') return 0;
          if (prop === 'url') return stateObj.url;
          if (prop === 'binaryType') return stateObj.binaryType;
          return undefined;
        },
        set(t, prop, value) {
          if (prop === 'binaryType') {
            stateObj.binaryType = value;
            if (stateObj.raw) stateObj.raw.binaryType = value;
            return true;
          }
          if (prop === 'onopen' || prop === 'onmessage' || prop === 'onclose' || prop === 'onerror') {
            stateObj[prop] = value;
            if (stateObj.raw) stateObj.raw[prop] = value;
            return true;
          }
          t[prop] = value;
          return true;
        },
      });
    },
  });
  gatedWebSocket.CONNECTING = 0;
  gatedWebSocket.OPEN = 1;
  gatedWebSocket.CLOSING = 2;
  gatedWebSocket.CLOSED = 3;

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
      globalThis.WebSocket = wrapWebSocket(state, paddingBytes);
      globalThis.__dshRemoteLogout = () => logout(origFetch, state);
    } else {
      // No gateway session on this origin: pure passthrough (direct loopback).
      finalFetch = origFetch;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = OrigWebSocket;
    }
  };

  const boot = async () => {
    if (hasPotentialSession) {
      try {
        return await restoreSession(origFetch);
      } catch (err) {
        console.error('[dsh-remote] session restore failed:', err);
        return null;
      }
    }
    return restoreSession(origFetch); // IDB resume path (async probe)
  };

  boot()
    .then((state) => {
      if (state) {
        finalize(state);
      } else {
        // No session anywhere on this origin → passthrough. If we probed the
        // gateway path but the session is gone (server restart), the gateway's
        // own cookie gate redirects the app to /login; never silently wrap.
        finalize(null);
      }
    })
    .catch((err) => {
      console.error('[dsh-remote] data-plane boot failed:', err);
      // Fail loud (risk 18): an unusable gateway session must not degrade to a
      // silent plaintext fallback. Restore the native globals and re-login.
      try {
        sessionStorage.removeItem(SESSION_KEY);
      } catch {
        // ignore
      }
      finalize(null);
      if (typeof location !== 'undefined') {
        location.replace('/login');
      }
    })
    .finally(() => {
      bootResolve();
    });
}
