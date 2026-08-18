// @ts-nocheck
// Fetch data-plane wrapper for the DSH remote gateway client. Extracted from
// src/client/transport.ts in the A1 split (拆分方案.md §3 A1) — verbatim move
// of wrapFetch / rebuildResponse / readRequestMeta / pickHeaders / HOP_BY_HOP /
// isExemptPath / MAX_BODY_BYTES (plus the RPC_ENDPOINT / CARRIER_PATHS
// constants and genRpcId / readBody helpers they need), no behavior change.
//
// Depends on: frame-io.ts (AsyncFrameReader), session-state.ts (decodeS2c),
// protocol/core.js. Consumed by: transport.ts (wrapFetch). Dependency
// direction: session-state/frame-io ← fetch-wrapper ← transport, no cycles.

import {
  encodeFrame,
  jsonPayload,
  b64,
  unb64,
  DIR_C2S,
} from '../protocol/core.js';
import { AsyncFrameReader } from './frame-io.js';
import { decodeS2c } from './session-state.js';

const MAX_BODY_BYTES = 160 * 1024 * 1024; // aligns with the inner webServer cap
// v8 (D18): one generic carrier path for both the fetch data plane and the WS
// event stream. The v7 bootstrap used '/api/ws' for the socket; the v8 server
// registers the upgrade handler on the same generic path as the fetch frames.
const RPC_ENDPOINT = '/api/rpc';
// CARRIER_PATHS keeps the legacy '/api/ws' only so this wrapper never re-wraps
// a hypothetical v7 gateway still serving it — the current v8/v9 gateway
// DENIES '/api/ws' outright (M2: it was a plaintext forward), so the entry is
// belt-and-braces, not an active carrier.
const CARRIER_PATHS = new Set([RPC_ENDPOINT, '/api/ws']);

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

export { wrapFetch };
