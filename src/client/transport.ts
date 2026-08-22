// @ts-nocheck
// DSH remote-my-dsh — client data-plane wrapper (browser, v8 dsh.client module).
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
// Structure (A1 split, 拆分方案.md §3 A1): this file is now the thin shell
// keeping the install/boot flow + session probe + padding config + logout; the
// implementation moved to sibling modules, verbatim:
//   idb.ts             IndexedDB storage (openIdb/idbGet/idbClear/...)
//   session-state.ts   SessionState + restore chain + rotation
//   frame-io.ts        frame-stream primitives (AsyncFrameReader/...)
//   fetch-wrapper.ts   fetch data-plane wrapper (wrapFetch/rebuildResponse)
//   ws-wrapper.ts      WebSocket wrapper + liveSockets + checkDeadSockets
// The public export surface (installDataPlaneWrapper / hasGatewaySession /
// refreshHandshake / checkDeadSockets / setPadding) is unchanged;
// refreshHandshake and checkDeadSockets are re-exported from their new homes.
//
import { withTimeout, restoreSession, readSession, SESSION_KEY, refreshHandshake, BOOT_TIMEOUT_MS } from './session-state.js';
import { wrapFetch } from './fetch-wrapper.js';
import { wrapWebSocket, checkDeadSockets } from './ws-wrapper.js';

export { refreshHandshake, checkDeadSockets };

let dataPlaneReady = Promise.resolve(null);
export function whenDataPlaneReady() {
  return dataPlaneReady;
}

// Frame padding (off|4k|16k). The client reads it from an injected
// window.__REMOTE_MY_DSH__ (gateway/transition era), defaults to off, and the
// settings panel updates it after reading /api/remote-my-dsh/state. Padding is
// length-masking only — decode is padding-agnostic, so a temporary mismatch is
// never a correctness or security boundary violation.
let currentPadding = 0;

function normalizePadding(p) {
  if (p === 'off' || p === undefined || p === null || p === 0) return 0;
  // The settings API and injected bootstrap config use the schema labels, not
  // byte counts. Number('4k')/Number('16k') is NaN, which silently disabled
  // c2s padding even though the server already accepts these labels.
  if (p === '4k') return 4096;
  if (p === '16k') return 16384;
  const n = Number(p);
  return n === 4096 || n === 16384 ? n : 0;
}

/** Update the frame padding block size (called by the settings panel). */
export function setPadding(p) {
  currentPadding = normalizePadding(p);
}

function injectedConfig() {
  return globalThis.__REMOTE_MY_DSH__ && typeof globalThis.__REMOTE_MY_DSH__ === 'object'
    ? globalThis.__REMOTE_MY_DSH__
    : {};
}

/**
 * Is this origin currently running a gateway session? A sessionStorage Ks
 * record (v1 / v2 / v3 — same record shape, b64 Ks bytes) proves the tab was
 * logged in through the gateway; a session also stored in IndexedDB is
 * detected asynchronously by installDataPlaneWrapper, so callers that need a
 * synchronous answer (the settings panel hiding its own section while the
 * gateway is accessed remotely) use this probe.
 */
export function hasGatewaySession() {
  const rec = readSession();
  return !!(
    rec &&
    (rec.v === 1 || rec.v === 2 || rec.v === 3) &&
    typeof rec.sessionId === 'string' &&
    typeof rec.ks === 'string'
  );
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
  if (globalThis.__remoteMyDshWrapped === true) return;

  // Session probe (v8): sessionStorage Ks record = gateway session present.
  // Absent → direct loopback / crypto:off → leave fetch/WebSocket untouched.
  // v9: records v1 / v2 / v3 (b64 bytes) all qualify — same record shape. No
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
  dataPlaneReady = bootReady;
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
  globalThis.__remoteMyDshWrapped = true;

  const config = injectedConfig();
  const paddingBytes = normalizePadding(
    config.padding ?? config.paddingBytes ?? 0,
  );

  const finalize = (state) => {
    if (state) {
      finalFetch = wrapFetch(origFetch, state, paddingBytes);
      globalThis.fetch = finalFetch;
      finalWebSocketCtor = wrapWebSocket(state, paddingBytes, OrigWebSocket);
      globalThis.WebSocket = finalWebSocketCtor;
      globalThis.__remoteMyDshLogout = () => logout(origFetch, state);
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
  // §5.2 note 2). Idempotent per install; the outer __remoteMyDshWrapped guard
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
        console.error('[remote-my-dsh] session restore failed:', err);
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
      console.error('[remote-my-dsh] data-plane boot failed:', err);
      // Fail closed: keep the gates installed so fetch/WebSocket cannot fall
      // back to native plaintext while the application is redirected. Keep
      // the sessionStorage record: transient network/bootstrap failures must
      // not destroy the remembered recovery state.
      bootReject(err);
      if (typeof location !== 'undefined') {
        location.replace('/login');
      }
    });
}
