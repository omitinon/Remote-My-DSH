// Reverse proxy to the inner DSH webServer (PLAN.md §4.2/§4.3) + entry dispatch
// for the v8 AEAD data plane (PLAN.md §5.2 / D18).
//
// Plaintext side: Host/Origin are rewritten to `127.0.0.1:<innerPort>` because
// the inner /api trust fence requires the Host to be loopback (and Origin to
// match); without the rewrite every /api request would be 403. Bodies are
// capped at 160MB and responses stream (SSE/chunked stay alive). Static
// assets are cookie gated: no remote_my_dsh_session cookie -> 302 /login (public
// code, leak-free). Proxied responses keep their own headers — a CSP header
// is NEVER added to passthrough (the DSH app carries its own policy).
//
// Split layout (拆分方案.md §4 B1): shared helpers/types live in proxy-util.ts;
// the AEAD frame proxy lives in rpc-proxy.ts (handleRpcFrame); the WS upgrade
// machinery lives in ws-proxy.ts (confirmConnectFrame / startEventPump).
// `proxyUpgrade` stays here — its reject/tunnel helpers (rejectUpgrade /
// tunnelUpgrade) also live in this module, and ws-proxy.ts must not depend
// back on proxy.ts. secureResponseHeaders is re-exported because index.ts
// imports it from ./server/proxy.js.
import http from 'node:http';
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import * as core from '../protocol/core.js';
import {
  CSP,
  getCookie,
  MAX_BODY_BYTES,
  passthroughHeaders,
  secureResponseHeaders,
  SESSION_COOKIE,
  type AuthDecision,
  type ProxyContext,
} from './proxy-util.js';
import { handleRpcFrame } from './rpc-proxy.js';
import { confirmConnectFrame, startEventPump } from './ws-proxy.js';
import {
  acceptWebSocket,
  MAX_WS_CONNECT_BODY_BYTES,
  MAX_WS_FRAME_BODY_BYTES,
  PENDING_UPGRADE_TIMEOUT_MS,
  readFirstWsMessage,
  tryExtractFirstWsMessage,
  WsEndpoint,
} from './wsutil.js';

export { secureResponseHeaders };

export interface ProxyRequestOptions {
  // Reserved for future use (v8 dropped the v7 injectIndex option, D20).
  /** Server-side diagnostic hook; never expose the error to the client. */
  onError?: (scope: string, err: unknown) => void;
}

/**
 * Cookie authorization for proxied (non-AEAD) requests (v8):
 *  - exemption table (/login, /remote/*, exact /api/rpc) never participates in
 *    the cookie gate;
 *  - crypto:on: static assets (public code) need only the bootstrap cookie
 *    (else 302 /login); a raw /api/* path is always denied — real /api paths
 *    only exist inside AEAD frames (D18);
 *  - crypto:off: /api/* and static assets both authenticate with the session
 *    cookie (identity), missing/mismatched -> deny/redirect.
 *
 * The data-plane exemption is EXACTLY `/api/rpc` (M2): the AEAD frame path is
 * dispatched on that precise path in proxyRequest, so a `/api/rpc/<suffix>`
 * request has no business being plaintext-proxied to the inner server — it is
 * denied in both modes (never leave the raw-/api hole open for unauthenticated
 * forwards).
 */
export function decideAuth(req: IncomingMessage, ctx: ProxyContext, pathname: string): AuthDecision {
  const cookie = getCookie(req, SESSION_COOKIE);
  const isApi = pathname === '/api' || pathname.startsWith('/api/');
  // Exact carrier only; every /api/rpc/<suffix> is denied below.
  const isRpc = pathname === core.RPC_PATH;
  if (pathname.startsWith(core.RPC_PATH + '/')) return 'deny';
  // The exact carrier is only meaningful in crypto:on mode. In crypto:off,
  // never fall through to the plaintext inner proxy, even with a valid cookie.
  if (isRpc) return ctx.crypto ? 'ok' : 'deny';
  if (pathname === '/login' || pathname.startsWith('/remote/')) return 'ok';
  if (ctx.crypto) {
    if (isApi) return 'deny';
    if (cookie) return 'ok';
    return 'redirect';
  }
  if (cookie && ctx.sessions.findByCookie(cookie)) return 'ok';
  return isApi ? 'deny' : 'redirect';
}

/**
 * Entry dispatch for regular HTTP requests. When crypto is on and the request
 * targets the generic /api/rpc path it becomes the AEAD frame-decryption proxy;
 * everything else goes through the cookie gate + plaintext reverse proxy.
 */
export async function proxyRequest(
  innerCtx: ProxyContext,
  req: IncomingMessage,
  res: ServerResponse,
  _opts: ProxyRequestOptions = {},
): Promise<void> {
  const pathname = new URL(req.url ?? '/', 'http://x').pathname;
  if (innerCtx.crypto && pathname === core.RPC_PATH) {
    await handleRpcFrame(innerCtx, req, res);
    return;
  }
  const decision = decideAuth(req, innerCtx, pathname);
  if (decision !== 'ok') {
    if (decision === 'redirect') {
      res.writeHead(302, secureResponseHeaders({ location: '/login', connection: 'close' }));
      res.end();
    } else {
      res.writeHead(401, secureResponseHeaders({ 'content-type': 'application/json' }));
      res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
    }
    return;
  }
  await proxyToInner(innerCtx.innerPort, req, res, _opts);
}

/**
 * WS upgrade handling.
 *  - crypto:off: session cookie is the data-plane identity; valid -> raw tunnel
 *    to the inner targetPath, anything else destroys the socket (v7 §5.2).
 *  - crypto:on: the upgrade lands on the generic /api/rpc path (v8 carrier; the
 *    v7 /api/ws alias is no longer accepted — decideAuth denies it, M2); the
 *    first WS message is the AEAD connect frame. The gateway decrypts it
 *    (header sessionId must resolve to a live session) and only then opens the
 *    inner upgrade to the real decrypted path (v7 WS timing: unauthenticated or
 *    undecryptable upgrades never touch the inner server). The event stream is
 *    re-encrypted as u32 BE len ‖ AEAD 'evt' frames (downlink-only carrier).
 */
export async function proxyUpgrade(
  innerCtx: ProxyContext,
  req: IncomingMessage,
  socket: Duplex,
  head: Buffer,
  targetPath: string,
): Promise<void> {
  try {
    if (!innerCtx.crypto) {
      const cookie = getCookie(req, SESSION_COOKIE);
      const session = cookie ? innerCtx.sessions.findByCookie(cookie) : undefined;
      if (!session) {
        innerCtx.audit?.audit('warn', 'upgrade-reject', { path: req.url ?? targetPath, reason: 'unauthorized' });
        rejectUpgrade(socket, 403, 'unauthorized');
        return;
      }
      const connectionId = `ws-off-${Date.now().toString(36)}-${core.b64(core.randomBytes(16))}`;
      if (!innerCtx.sessions.attachConnection(session.idB64, connectionId)) {
        rejectUpgrade(socket, 403, 'session expired');
        return;
      }
      tunnelUpgrade(innerCtx.innerPort, req, socket, head, targetPath, () => {
        innerCtx.sessions.detachConnection(session.idB64, connectionId);
      });
      return;
    }

    // --- crypto:on first-frame key confirmation ---------------------------
    // `head` is already owned by Node's HTTP upgrade parser. Do not hand an
    // oversized early packet to WsEndpoint: its constructor copies the head
    // synchronously before the WS frame cap can reject it. A head beyond the
    // unauthenticated connect cap is closed through the normal WS 1009 path.
    if (head && head.length > MAX_WS_CONNECT_BODY_BYTES) {
      acceptWebSocket(req, socket);
      const outer = new WsEndpoint(socket, false, undefined, { maxMessageBodyBytes: MAX_WS_CONNECT_BODY_BYTES });
      outer.close(1009);
      return;
    }
    // bootstrap.js sends the connect frame from _handleRawOpen, which fires only
    // AFTER the outer socket opens — so the 101 must go out before the frame can
    // arrive. Two cases:
    //   a) the frame is already in `head` (early data): confirm before the 101
    //      so a bad frame can still be rejected with a plaintext 403 (v7);
    //   b) real client: 101 first, then confirm the first WS message within the
    //      pending-upgrade cap. Never touch the inner server on failure.
    let early: ReturnType<typeof tryExtractFirstWsMessage>;
    try {
      early = head && head.length > 0 ? tryExtractFirstWsMessage(head) : null;
    } catch {
      // Complete/declared oversized early data is still a WS protocol close,
      // not an HTTP auth decision. Accept first, then let the capped endpoint
      // emit 1009 without buffering the declared body.
      acceptWebSocket(req, socket);
      const outer = new WsEndpoint(socket, false, head, { maxMessageBodyBytes: MAX_WS_CONNECT_BODY_BYTES });
      return;
    }
    if (early) {
      const conf = await confirmConnectFrame(innerCtx, early.data);
      if (!conf.ok) {
        innerCtx.audit?.audit('warn', 'upgrade-reject', { path: req.url ?? targetPath, reason: conf.reason });
        rejectUpgrade(socket, 403, conf.reason);
        return;
      }
      acceptWebSocket(req, socket);
      const outer = new WsEndpoint(socket, false, head.subarray(early.consumed), {
        maxMessageBodyBytes: MAX_WS_CONNECT_BODY_BYTES,
      });
      outer.setMessageBodyLimit(MAX_WS_FRAME_BODY_BYTES);
      void startEventPump(innerCtx, outer, req, conf.session, conf.realPath);
      return;
    }

    acceptWebSocket(req, socket);
    const outer = new WsEndpoint(socket, false, head, { maxMessageBodyBytes: MAX_WS_CONNECT_BODY_BYTES });
    let connect;
    try {
      connect = await readFirstWsMessage(outer, PENDING_UPGRADE_TIMEOUT_MS);
    } catch {
      innerCtx.audit?.audit('warn', 'upgrade-reject', { path: req.url ?? targetPath, reason: 'connect-frame-timeout' });
      outer.close(1008);
      return;
    }
    const conf = await confirmConnectFrame(innerCtx, connect.data);
    if (!conf.ok) {
      innerCtx.audit?.audit('warn', 'upgrade-reject', { path: req.url ?? targetPath, reason: conf.reason });
      outer.close(1008);
      return;
    }
    outer.setMessageBodyLimit(MAX_WS_FRAME_BODY_BYTES);
    void startEventPump(innerCtx, outer, req, conf.session, conf.realPath);
  } catch {
    try {
      socket.destroy();
    } catch {
      /* already gone */
    }
  }
}

// ---------------------------------------------------------------------------
// Plaintext reverse proxy
// ---------------------------------------------------------------------------

async function proxyToInner(
  innerPort: number,
  req: IncomingMessage,
  res: ServerResponse,
  opts: ProxyRequestOptions,
): Promise<void> {
  const out = http.request({
    host: '127.0.0.1',
    port: innerPort,
    path: req.url ?? '/',
    method: req.method ?? 'GET',
    headers: rewriteHeaders(req.headers, innerPort),
  });
  out.on('error', (err) => {
    opts.onError?.('inner-request', err);
    finishProxyError(res);
  });
  out.on('response', (innerRes) => handleInnerResponse(innerRes, res, opts));
  try {
    await pipeBody(req, out, MAX_BODY_BYTES);
  } catch (err) {
    opts.onError?.('request-body', err);
    if (!res.headersSent) {
      res.writeHead(413, secureResponseHeaders());
      res.end();
    } else {
      finishProxyError(res);
    }
  }
}

function rewriteHeaders(headers: IncomingHttpHeaders, innerPort: number): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lk = k.toLowerCase();
    if (lk === 'cookie') {
      // The gateway's own session cookie never travels to the inner server —
      // data-plane cookies belong inside the AEAD body (§5.2). Other cookies
      // pass through unchanged.
      const stripped = stripGatewayCookie(Array.isArray(v) ? v.join('; ') : String(v));
      if (stripped !== undefined) out.cookie = stripped;
      continue;
    }
    out[k] = Array.isArray(v) ? v.join(', ') : v;
  }
  out.host = `127.0.0.1:${innerPort}`;
  if (out.origin !== undefined && typeof out.origin === 'string') {
    out.origin = `http://127.0.0.1:${innerPort}`;
  }
  return out;
}

/** Remove the gateway's own session cookie from a cookie header before it is
 * forwarded to the inner server; every other cookie is kept. Returns undefined
 * when nothing is left to forward. */
function stripGatewayCookie(header: string): string | undefined {
  const kept = header
    .split(';')
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && !p.toLowerCase().startsWith(`${SESSION_COOKIE}=`));
  return kept.length > 0 ? kept.join('; ') : undefined;
}

function handleInnerResponse(innerRes: IncomingMessage, res: ServerResponse, opts: ProxyRequestOptions): void {
  let ended = false;
  const endOnce = (): void => {
    if (ended) return;
    ended = true;
    if (!res.writableEnded && !res.destroyed) res.end();
  };
  const fail = (err: unknown): void => {
    opts.onError?.('inner-response', err);
    if (ended || res.writableEnded || res.destroyed) return;
    ended = true;
    if (!res.headersSent) {
      res.writeHead(502, secureResponseHeaders({ 'content-type': 'text/plain; charset=utf-8' }));
      res.end('bad gateway');
    } else {
      res.end();
    }
  };
  innerRes.once('error', fail);
  innerRes.once('aborted', () => fail(new Error('inner response aborted')));
  innerRes.once('end', endOnce);
  innerRes.once('close', () => {
    if (!innerRes.complete) fail(new Error('inner response closed before completion'));
    else endOnce();
  });
  res.once('error', () => {
    ended = true;
    innerRes.destroy();
  });
  const headers = passthroughSecurityHeaders(innerRes.headers);
  res.writeHead(innerRes.statusCode ?? 200, headers);
  innerRes.pipe(res);
}

function finishProxyError(res: ServerResponse): void {
  if (res.writableEnded || res.destroyed) return;
  if (!res.headersSent) {
    res.writeHead(502, secureResponseHeaders({ 'content-type': 'text/plain; charset=utf-8' }));
    res.end('bad gateway');
  } else {
    res.end();
  }
}

/** Proxied responses keep the inner headers (+nosniff/no-referrer) and NEVER
 * get a CSP header — the DSH app carries its own policy (PLAN §5.4/§6). */
function passthroughSecurityHeaders(headers: IncomingHttpHeaders): Record<string, string | string[]> {
  return {
    ...passthroughHeaders(headers),
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  };
}

function pipeBody(req: IncomingMessage, out: http.ClientRequest, limit: number): Promise<void> {
  return new Promise((resolve, reject) => {
    let size = 0;
    let overLimit = false;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        overLimit = true;
        out.destroy(new Error('request body too large'));
        reject(new Error('request body too large'));
      }
    });
    req.pipe(out);
    out.on('finish', () => {
      if (!overLimit) resolve();
    });
    out.on('error', reject);
    req.on('error', reject);
  });
}

// ---------------------------------------------------------------------------
// WS helpers
// ---------------------------------------------------------------------------

/** Plaintext WS tunnel to the inner server (crypto:off path). */
function tunnelUpgrade(
  innerPort: number,
  req: IncomingMessage,
  socket: Duplex,
  head: Buffer,
  targetPath: string,
  onClose: () => void,
): void {
  let released = false;
  const release = (): void => {
    if (released) return;
    released = true;
    onClose();
  };
  socket.once('close', release);
  const headers = rewriteHeaders(req.headers, innerPort);
  headers.connection = 'Upgrade';
  headers.upgrade = (req.headers.upgrade as string) ?? 'websocket';
  const out = http.request({
    host: '127.0.0.1',
    port: innerPort,
    path: targetPath,
    method: req.method ?? 'GET',
    headers,
  });
  out.on('upgrade', (_res, innerSocket, innerHead) => {
    if (innerHead && innerHead.length) innerSocket.write(innerHead);
    socket.pipe(innerSocket);
    innerSocket.pipe(socket);
    innerSocket.once('close', release);
    socket.on('error', () => innerSocket.destroy());
    innerSocket.on('error', () => {
      release();
      socket.destroy();
    });
  });
  out.on('response', (res) => {
    res.resume();
    release();
    socket.destroy();
  });
  out.on('error', () => {
    release();
    socket.destroy();
  });
  if (head && head.length) out.write(head);
  out.end();
}

/** Reject an upgrade request with a plaintext HTTP error, then tear down. */
function rejectUpgrade(socket: Duplex, status: number, message: string): void {
  const text = http.STATUS_CODES[status] ?? 'Error';
  const body = `${status} ${text} — ${message}\n`;
  try {
    socket.end(
      `HTTP/1.1 ${status} ${text}\r\n` +
        'Connection: close\r\n' +
        'Content-Type: text/plain; charset=utf-8\r\n' +
        'X-Content-Type-Options: nosniff\r\n' +
        `Content-Security-Policy: ${CSP}\r\n` +
        `Content-Length: ${Buffer.byteLength(body)}\r\n` +
        '\r\n' +
        body,
    );
  } catch {
    /* socket already destroyed */
  }
  const timer = setTimeout(() => {
    try {
      socket.destroy();
    } catch {
      /* ignore */
    }
  }, 1000);
  if (typeof timer.unref === 'function') timer.unref();
  socket.once('close', () => clearTimeout(timer));
}
