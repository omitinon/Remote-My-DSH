// DSH remote gateway — bootstrap (browser, ES module). Injected by the gateway
// into the app's index.html (plaintext, public code, no user data). Restores
// the session and installs transparent AEAD wrappers around window.fetch and
// window.WebSocket for the data plane (/api/*). All wire-format primitives
// come from the read-only protocol core (../protocol/core.js).
//
// Carriers (wire format per frame): each binary message on /api/rpc and
// /api/ws is u32 BE length ‖ AEAD frame (a "wire frame"). A fetch response is
// one or more 'res' frames; the last frame carries done:true (or t:'close').
// A WebSocket message is one or more 'evt' frames; {close:true} ends it.
//
// Boot race: ES modules load in parallel, so the async boot (probe + session
// restore) can be racing the app. We install a *gated* fetch/WebSocket
// immediately — app requests wait on the boot promise before reaching the real
// implementation — so no data-plane byte can ever escape unencrypted.
//
// Padding mode comes from the injected window.__DSH_REMOTE__.padding
// (off/4096/16384) or defaults to off.
import {
  randomBytes,
  deriveDirectionKeys,
  deriveTabKey,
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
const RPC_ENDPOINT = '/api/rpc';
const WS_ENDPOINT = '/api/ws';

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

// ---------------------------------------------------------------------------
// Self-recursion guard: never wrap the login page or our own plaintext assets.
// ---------------------------------------------------------------------------
function shouldBootstrap(pathname) {
  if (pathname === '/login' || pathname === '/logout') return false;
  if (pathname.startsWith('/remote/')) return false;
  if (pathname === RPC_ENDPOINT || pathname === WS_ENDPOINT) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
function normalizePadding(p) {
  if (p === 'off' || p === undefined || p === null || p === 0) return 0;
  const n = Number(p);
  return n === 4096 || n === 16384 ? n : 0;
}

function genRpcId() {
  const c = globalThis.crypto;
  return c && typeof c.randomUUID === 'function'
    ? c.randomUUID()
    : `r-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

function isDataPath(pathname) {
  return pathname.startsWith('/api/') && pathname !== RPC_ENDPOINT && pathname !== WS_ENDPOINT;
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
    for (const [key, value] of headers.entries()) {
      if (!HOP_BY_HOP.has(key.toLowerCase())) out[key] = value;
    }
  } catch { /* detached headers etc. — empty is fine */ }
  return out;
}

function toNonNeg(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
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

// ---------------------------------------------------------------------------
// Session state (seq counters + storage back-write)
// ---------------------------------------------------------------------------
class SessionState {
  constructor({ sessionId, ksBytes, c2sKey, s2cKey, c2sNext, s2cNext, remember }) {
    this.sessionId = sessionId; // Uint8Array(16)
    this.ksBytes = ksBytes; // Uint8Array(32) — used for the storage record only
    this.c2sKey = c2sKey; // AES-GCM CryptoKey (non-extractable)
    this.s2cKey = s2cKey; // AES-GCM CryptoKey (non-extractable)
    this.c2sSeq = new SeqState();
    this.c2sSeq.next = c2sNext;
    this.s2cSeq = new SeqState();
    this.s2cSeq.next = s2cNext;
    this.remember = remember;
    this.record = {
      v: 1,
      sessionId: b64(sessionId),
      ks: b64(ksBytes),
      seqC2s: c2sNext,
      seqS2cNext: s2cNext,
      remember,
    };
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

  persist() {
    try {
      this.record.seqC2s = this.c2sSeq.next;
      this.record.seqS2cNext = this.s2cSeq.next;
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(this.record));
    } catch { /* storage unavailable — keep the in-memory counters */ }
  }

  /** Drop the tab-scoped session only; keep the remembered (IndexedDB) key.
   * Used on non-401 failures — the persistent key may still be valid. */
  dropTab() {
    try {
      sessionStorage.removeItem(SESSION_KEY);
    } catch { /* ignore */ }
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
async function restoreSession(origFetch) {
  const rec = readSession();
  if (rec && rec.v === 1 && typeof rec.sessionId === 'string' && typeof rec.ks === 'string') {
    try {
      const ks = unb64(rec.ks);
      const dirs = await deriveDirectionKeys(ks);
      const c2sKey = await aesKeyFromBytes(dirs.c2s);
      const s2cKey = await aesKeyFromBytes(dirs.s2c);
      return new SessionState({
        sessionId: unb64(rec.sessionId),
        ksBytes: ks,
        c2sKey,
        s2cKey,
        c2sNext: toNonNeg(rec.seqC2s),
        s2cNext: toNonNeg(rec.seqS2cNext),
        remember: rec.remember === true,
      });
    } catch (err) {
      console.error('[dsh-remote] corrupt session record:', err);
      try {
        sessionStorage.removeItem(SESSION_KEY);
      } catch { /* ignore */ }
      return null;
    }
  }

  // No sessionStorage → try the remember-this-device resume handshake (D19/v7).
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
        // The server no longer knows this session → the persisted Ks is dead.
        idbClear().catch(() => {});
      }
      return null;
    }
  }
  return null;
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
  // ikm may be the non-extractable HKDF CryptoKey itself (core.hkdf handles it).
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

  // The sub-session is fully independent: fresh sessionId, fresh seq from 0.
  // The conf frame consumed s2c seq `decoded.seq`; the receiving side resumes
  // at seq+1. The sub-session only ever enters sessionStorage — the IndexedDB
  // persistent Ks stays untouched.
  const c2sKey = await aesKeyFromBytes(dirs.c2s);
  return new SessionState({
    sessionId: unb64(data.tabSessionId),
    ksBytes: ksTab,
    c2sKey,
    s2cKey,
    c2sNext: 0,
    s2cNext: decoded.seq + 1,
    remember: true,
  });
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
    if (!isDataPath(url.pathname)) return origFetch(input, init); // non-data-plane → passthrough

    try {
      const req = new Request(input, init);
      const bodyBytes = await readBody(req);
      if (bodyBytes !== null && bodyBytes.length > MAX_BODY_BYTES) {
        return new Response('request body too large', { status: 413 });
      }

      const rpcId = genRpcId();
      const payload = {
        t: 'req',
        v: 1,
        rpcId,
        method: req.method,
        path: url.pathname + url.search,
        headers: pickHeaders(req.headers),
      };
      if (bodyBytes !== null && bodyBytes.length > 0) payload.body = b64(bodyBytes);

      const seq = state.takeC2s();
      const frame = await encodeFrame(state.c2sKey, state.sessionId, DIR_C2S, seq, jsonPayload(payload), paddingBytes);

      const rpcRes = await origFetch(RPC_ENDPOINT, {
        method: 'POST',
        headers: { 'content-type': 'application/octet-stream' },
        body: frame,
        signal: req.signal,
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
      // all sessions, PLAN §5.2) → route to login. Non-401 → keep the
      // remembered IndexedDB key for a future resume.
      console.error('[dsh-remote] data-plane fetch failed:', err);
      state.dropTab();
      location.replace('/login');
      throw err;
    }
  };
}

/** Decode one s2c 'res' frame with seq verification; null for dup/stale/ahead. */
async function decodeResFrame(raw, state, expectedRpcId) {
  const decoded = await decodeFrame(state.s2cKey, raw); // throws on MAC failure
  if (decoded.dir !== DIR_S2C) return null;
  const verdict = state.acceptS2c(decoded.seq);
  if (verdict !== 'ok') return null;
  const p = parsePayload(decoded.payload);
  if (p.t === 'close') return { t: 'close' };
  if (p.t !== 'res') return null;
  if (expectedRpcId && p.rpcId && p.rpcId !== expectedRpcId) return null;
  return p;
}

async function rebuildResponse(rpcRes, state, expectedRpcId) {
  const reader = rpcRes.body.getReader();
  const frames = new AsyncFrameReader(reader);

  const first = await frames.next();
  if (first.done) return new Response(null, { status: 204 });
  let firstPayload;
  try {
    firstPayload = await decodeResFrame(first.value, state, expectedRpcId);
  } catch (err) {
    // MAC failure → the socket died but the session survives (PLAN §5.2):
    // surface a 502 so the app can retry; do not clear the session.
    console.error('[dsh-remote] response frame decode failed:', err);
    return new Response('dsh-remote: response frame failed authentication', {
      status: 502,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  }
  if (!firstPayload) return new Response(null, { status: 204 });

  const status = typeof firstPayload.status === 'number' ? firstPayload.status : 200;
  const headers = new Headers(firstPayload.headers || {});

  // Single-frame (non-streaming) response.
  if (firstPayload.done === true || firstPayload.t === 'close') {
    if (firstPayload.body) {
      const chunk = unb64(firstPayload.body);
      return new Response(new ReadableStream({
        start(controller) {
          controller.enqueue(chunk);
          controller.close();
        },
      }), { status, headers });
    }
    return new Response(null, { status, headers });
  }

  // Streaming response: keep the underlying reader open and push frames into a
  // fresh ReadableStream (critical for SSE-style long-lived bodies).
  const stream = new ReadableStream({
    async start(controller) {
      try {
        const emitBody = (p) => {
          if (p.body) controller.enqueue(unb64(p.body));
        };
        emitBody(firstPayload);
        for await (const raw of frames) {
          let p;
          try {
            p = await decodeResFrame(raw, state, expectedRpcId);
          } catch (err) {
            controller.error(err);
            return;
          }
          if (!p) continue; // dup/stale/ahead — skip
          emitBody(p);
          if (p.done === true || p.t === 'close') {
            controller.close();
            return;
          }
        }
        controller.close();
      } catch (err) {
        try {
          controller.error(err);
        } catch { /* controller already closed */ }
      }
    },
    async cancel() {
      try {
        await reader.cancel();
      } catch { /* already done */ }
    },
  });
  return new Response(stream, { status, headers });
}

// ---------------------------------------------------------------------------
// WebSocket wrapper (data plane only)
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
      } catch { /* keep null */ }
      this._targetUrl = parsed ? parsed.href : String(url);

      if (!parsed || !isDataPath(parsed.pathname)) {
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

      // Data-plane WebSocket: connect to the generic gateway endpoint.
      this._wrapped = true;
      this._targetPath = parsed.pathname + parsed.search;
      const wsUrl = new URL(WS_ENDPOINT, location.origin);
      wsUrl.protocol = wsUrl.protocol === 'https:' ? 'wss:' : 'ws:';
      this._raw = new OrigWebSocket(wsUrl.href);
      this._raw.addEventListener('open', () => {
        this._handleRawOpen();
      });
      this._raw.addEventListener('message', (ev) => {
        this._msgChain = this._msgChain.then(() => this._handleRawMessage(ev)).catch((err) => {
          console.error('[dsh-remote] ws frame processing failed:', err);
          if (!this._closed) {
            this._closed = true;
            this._emit('error', new Event('error'));
            try {
              this._raw.close();
            } catch { /* ignore */ }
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
      } catch { /* already closed */ }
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

    /** Raw socket opened → send the encrypted connect frame, then emit open.
     * No events are produced before the connect frame is on the wire. */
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
          } catch { /* ignore */ }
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
        } catch { /* ignore */ }
        return;
      }
      if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
      else bytes = new Uint8Array(await data.arrayBuffer());

      for (const raw of splitFrames(bytes)) {
        if (this._closed) return;
        let decoded;
        try {
          decoded = await decodeFrame(state.s2cKey, raw);
        } catch {
          // MAC failure: the server dropped this connection but the session
          // survives (PLAN §5.2). Close the socket, keep the session.
          this._closed = true;
          this._emit('close', new CloseEvent('close', { code: 1006, reason: 'authentication failure', wasClean: false }));
          try {
            this._raw.close();
          } catch { /* ignore */ }
          return;
        }
        if (decoded.dir !== DIR_S2C) continue;
        const verdict = state.acceptS2c(decoded.seq);
        if (verdict !== 'ok') continue; // replay / stale / ahead — drop

        const p = parsePayload(decoded.payload);
        if (p.t === 'evt') {
          if (p.close === true) {
            this._closed = true;
            this._emit('close', new CloseEvent('close', { code: 1000, reason: '', wasClean: true }));
            try {
              this._raw.close();
            } catch { /* ignore */ }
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
          } catch { /* ignore */ }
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
  } catch { /* best-effort */ }
  state.invalidate();
  location.href = '/login';
}

// ---------------------------------------------------------------------------
// Boot: probe crypto mode + restore session + install the real wrappers.
// ---------------------------------------------------------------------------
async function bootstrap(origFetch, finalize) {
  const injected =
    globalThis.__DSH_REMOTE__ && typeof globalThis.__DSH_REMOTE__ === 'object'
      ? globalThis.__DSH_REMOTE__
      : {};
  const paddingBytes = normalizePadding(injected.padding ?? injected.paddingBytes);

  // Probe the control endpoint for the crypto mode. The endpoint is anonymous
  // and plaintext; on failure we default to crypto-on and let the login flow
  // decide (PLAN §4.3 bootstrap contract).
  let params = null;
  try {
    const res = await origFetch('/remote/login-params', { cache: 'no-store' });
    if (res.ok) params = await res.json();
  } catch { /* params stays null */ }

  if (params && params.cryptoOff === true) {
    // Explicit downgrade: cookie-authenticated passthrough, no wrapping.
    globalThis.__DSH_REMOTE__ = { cryptoOn: false, cryptoOff: true, paddingBytes: 0 };
    finalize(origFetch, null);
    return;
  }

  let state = null;
  try {
    state = await restoreSession(origFetch);
  } catch (err) {
    console.error('[dsh-remote] session restore failed:', err);
    state = null;
  }
  if (!state) {
    globalThis.__DSH_REMOTE__ = { cryptoOn: true, cryptoOff: false, paddingBytes };
    finalize(origFetch, null);
    location.replace('/login');
    return;
  }

  globalThis.__DSH_REMOTE__ = { cryptoOn: true, cryptoOff: false, paddingBytes };
  finalize(origFetch, state);
}

// ---------------------------------------------------------------------------
// Gated install: replace fetch/WebSocket immediately so app modules that load
// in parallel cannot race the async boot and leak plaintext data-plane bytes.
// ---------------------------------------------------------------------------
if (shouldBootstrap(location.pathname)) {
  const origFetch = globalThis.fetch.bind(globalThis);
  const OrigWebSocket = globalThis.WebSocket;
  let bootResolve;
  const bootReady = new Promise((resolve) => {
    bootResolve = resolve;
  });

  // --- gated fetch ----------------------------------------------------------
  let finalFetch = null;
  const gatedFetch = async function gatedFetch(input, init) {
    await bootReady;
    return (finalFetch || origFetch)(input, init);
  };

  // --- gated WebSocket (deferred construction until boot completes) ---------
  const gatedWebSocket = new Proxy(function GatedWebSocket() {}, {
    construct(_target, args) {
      const state = {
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
        if (state.raw) return state.raw;
        const Ctor = globalThis.WebSocket;
        // If boot never finished, the global is still us — fall back to native.
        const ctor = Ctor === gatedWebSocket ? OrigWebSocket : Ctor;
        const raw = new ctor(...args);
        state.raw = raw;
        try {
          raw.binaryType = state.binaryType;
        } catch { /* ignore */ }
        for (const l of state.listeners) raw.addEventListener(l.type, l.fn, l.opts);
        for (const prop of ['open', 'message', 'close', 'error']) {
          const fn = state['on' + prop];
          if (typeof fn === 'function') raw['on' + prop] = fn;
        }
        return raw;
      };
      bootReady.then(install).catch(() => {});
      const proxy = {
        addEventListener(type, fn, opts) {
          state.listeners.push({ type, fn, opts });
          if (state.raw) state.raw.addEventListener(type, fn, opts);
        },
        removeEventListener(type, fn, opts) {
          state.listeners = state.listeners.filter((l) => !(l.type === type && l.fn === fn));
          if (state.raw) state.raw.removeEventListener(type, fn, opts);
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
          if (state.raw && prop in state.raw) {
            const v = state.raw[prop];
            return typeof v === 'function' ? v.bind(state.raw) : v;
          }
          if (prop === 'readyState') return 0;
          if (prop === 'url') return state.url;
          if (prop === 'binaryType') return state.binaryType;
          return undefined;
        },
        set(t, prop, value) {
          if (prop === 'binaryType') {
            state.binaryType = value;
            if (state.raw) state.raw.binaryType = value;
            return true;
          }
          if (prop === 'onopen' || prop === 'onmessage' || prop === 'onclose' || prop === 'onerror') {
            state[prop] = value;
            if (state.raw) state.raw[prop] = value;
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

  // Install the gates first.
  globalThis.__origFetch = origFetch;
  globalThis.__origWebSocket = OrigWebSocket;
  globalThis.fetch = gatedFetch;
  globalThis.WebSocket = gatedWebSocket;
  globalThis.__DSH_REMOTE__ = { cryptoOn: true, cryptoOff: false, paddingBytes: 0 };

  // Then run the real boot; finalize swaps in the real (or passthrough) impls.
  const finalize = (fetchImpl, state) => {
    if (state) {
      finalFetch = wrapFetch(origFetch, state, normalizePadding(globalThis.__DSH_REMOTE__.paddingBytes));
      globalThis.fetch = finalFetch;
      globalThis.WebSocket = wrapWebSocket(state, normalizePadding(globalThis.__DSH_REMOTE__.paddingBytes));
      globalThis.__dshRemoteLogout = () => logout(origFetch, state);
    } else {
      // crypto-off or no session: passthrough (native fetch/WebSocket).
      finalFetch = origFetch;
      globalThis.fetch = origFetch;
      globalThis.WebSocket = OrigWebSocket;
    }
  };

  bootstrap(origFetch, finalize)
    .catch((err) => {
      console.error('[dsh-remote] bootstrap failed:', err);
      try {
        sessionStorage.removeItem(SESSION_KEY);
      } catch { /* ignore */ }
      finalize(origFetch, null);
      location.replace('/login');
    })
    .finally(() => {
      bootResolve();
    });
}
