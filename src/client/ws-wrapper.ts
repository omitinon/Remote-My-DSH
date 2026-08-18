// @ts-nocheck
// WebSocket data-plane wrapper for the DSH remote gateway client — DshWebSocket
// (downlink-only encrypted event stream) + the live-socket registry used by the
// bfcache dead-socket guard. Extracted from src/client/transport.ts in the A1
// split (拆分方案.md §3 A1) — verbatim move of wrapWebSocket / DshWebSocket /
// isEventPath / liveSockets / checkDeadSockets, no behavior change. liveSockets
// and checkDeadSockets live here with the wrapper they inspect.
//
// Depends on: frame-io.ts (splitFrames / messageByteLength), session-state.ts
// (decodeS2c), protocol/core.js. Consumed by: transport.ts (wrapWebSocket,
// re-exports checkDeadSockets). Dependency direction:
// session-state/frame-io ← ws-wrapper ← transport, no cycles.

import {
  encodeFrame,
  jsonPayload,
  unb64,
  DIR_C2S,
} from '../protocol/core.js';
import { splitFrames, messageByteLength } from './frame-io.js';
import { decodeS2c } from './session-state.js';

// v8 (D18): the WS event stream rides the same generic carrier endpoint as the
// fetch data plane; the real target path travels inside the first AEAD frame.
const WS_ENDPOINT = '/api/rpc';
const MAX_WS_PENDING_MESSAGES = 256;
const MAX_WS_PENDING_BYTES = 8 * 1024 * 1024;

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

export { wrapWebSocket, liveSockets };
