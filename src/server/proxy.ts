// Reverse proxy to the inner DSH webServer (PLAN.md §4.2/§4.3) + the v8 data
// plane (PLAN.md §5.2 / D18).
//
// Plaintext side: Host/Origin are rewritten to `127.0.0.1:<innerPort>` because
// the inner /api trust fence requires the Host to be loopback (and Origin to
// match); without the rewrite every /api request would be 403. Bodies are
// capped at 160MB and responses stream (SSE/chunked stay alive). Static
// assets are cookie gated: no dsh_remote_session cookie -> 302 /login (public
// code, leak-free). Proxied responses keep their own headers — a CSP header
// is NEVER added to passthrough (the DSH app carries its own policy).
//
// Data plane (crypto:on): /api/rpc requests are a single raw AEAD frame (D18,
// byte-for-byte per src/web/bootstrap.js). The gateway decrypts the frame
// (sessionId in the header -> Ks), verifies the c2s seq window, reconstructs
// the real method/path/headers, forwards to the inner server with loopback
// Host/Origin, and streams the response back as u32 BE len ‖ AEAD 'res' frames
// (single frame with done:true for small responses, chunked 'res' frames + a
// 'close' frame for SSE/large bodies). WS upgrades land on the generic /api/rpc
// path (the client's WS_ENDPOINT; the v7 /api/ws alias is no longer accepted —
// it was a plaintext forward and is denied, M2): the first (connect) frame is
// decrypted to learn the real inner path BEFORE the inner upgrade is attempted
// (v7 WS timing); the event stream is re-emitted as u32 BE len ‖ AEAD 'evt'
// frames.
import http from 'node:http';
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import * as core from '../protocol/core.js';
import { DIR_C2S, DIR_S2C, HEADER_LEN } from '../protocol/core.js';
import type { Session, SessionManager } from '../session/manager.js';
import type { Audit } from '../auth/audit.js';
import {
  acceptWebSocket,
  openClientWebSocket,
  PENDING_UPGRADE_TIMEOUT_MS,
  readFirstWsMessage,
  tryExtractFirstWsMessage,
  WsEndpoint,
  WS_OP_TEXT,
} from './wsutil.js';

const MAX_BODY_BYTES = 160 * 1024 * 1024; // inner webServer cap
// The RPC carrier wraps the inner body as base64 inside the AEAD payload, so
// the outer request cap must cover the base64 expansion (+ frame overhead).
const MAX_FRAME_BODY_BYTES = Math.ceil((MAX_BODY_BYTES * 4) / 3) + 8192;
const SESSION_COOKIE = 'dsh_remote_session';
const STREAM_CHUNK_BYTES = 64 * 1024;
/** Responses up to this size are buffered into a single frame. */
const BUFFERED_FRAME_MAX = 256 * 1024;
const EVENT_QUEUE_MAX_FRAMES = 128;
const EVENT_QUEUE_MAX_BYTES = 8 * 1024 * 1024;
const EVENT_QUEUE_PAUSE_FRAMES = 32;
const EVENT_QUEUE_RESUME_FRAMES = 8;
/** Strict CSP for gateway-owned responses only (PLAN.md §5.4/§6). */
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
  "connect-src 'self'; form-action 'self'; frame-ancestors 'none'";
/** Hop-by-hop + authority headers never travel inside the AEAD body (§5.2). */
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

export interface ProxyContext {
  innerPort: number;
  crypto: boolean;
  sessions: SessionManager;
  /**
   * Audit sink for §6 frame-error / upgrade-reject events. Optional so the
   * proxy stays a pure seam when absent; index.ts wires the real Audit
   * instance into both request and upgrade contexts. Every emit site guards
   * with `?.` for the absent case.
   */
  audit?: Audit;
}

export type AuthDecision = 'ok' | 'redirect' | 'deny';

export interface ProxyRequestOptions {
  // Reserved for future use (v8 dropped the v7 injectIndex option, D20).
}

/** Base security headers for every GATEWAY-OWNED response (PLAN.md §6/v7):
 * nosniff + no-referrer + strict CSP (frame-ancestors 'none'). Never apply
 * this to proxied passthrough responses — see passthroughSecurityHeaders. */
export function secureResponseHeaders(extra: Record<string, string | string[]> = {}): Record<string, string | string[]> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': CSP,
    ...extra,
  };
}

export function getCookie(req: IncomingMessage, name: string): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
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
  if (pathname === '/login' || pathname.startsWith('/remote/') || isRpc) return 'ok';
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
  await proxyToInner(innerCtx.innerPort, req, res);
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
      if (!cookie || !innerCtx.sessions.findByCookie(cookie)) {
        innerCtx.audit?.audit('warn', 'upgrade-reject', { path: req.url ?? targetPath, reason: 'unauthorized' });
        rejectUpgrade(socket, 403, 'unauthorized');
        return;
      }
      tunnelUpgrade(innerCtx.innerPort, req, socket, head, targetPath);
      return;
    }

    // --- crypto:on first-frame key confirmation ---------------------------
    // bootstrap.js sends the connect frame from _handleRawOpen, which fires only
    // AFTER the outer socket opens — so the 101 must go out before the frame can
    // arrive. Two cases:
    //   a) the frame is already in `head` (early data): confirm before the 101
    //      so a bad frame can still be rejected with a plaintext 403 (v7);
    //   b) real client: 101 first, then confirm the first WS message within the
    //      pending-upgrade cap. Never touch the inner server on failure.
    const early = head && head.length > 0 ? tryExtractFirstWsMessage(head) : null;
    if (early) {
      const conf = await confirmConnectFrame(innerCtx, early.data);
      if (!conf.ok) {
        innerCtx.audit?.audit('warn', 'upgrade-reject', { path: req.url ?? targetPath, reason: conf.reason });
        rejectUpgrade(socket, 403, conf.reason);
        return;
      }
      acceptWebSocket(req, socket);
      const outer = new WsEndpoint(socket, false, head.subarray(early.consumed));
      void startEventPump(innerCtx, outer, req, conf.session, conf.realPath);
      return;
    }

    acceptWebSocket(req, socket);
    const outer = new WsEndpoint(socket, false, head);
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
    void startEventPump(innerCtx, outer, req, conf.session, conf.realPath);
  } catch {
    try {
      socket.destroy();
    } catch {
      /* already gone */
    }
  }
}

/** Decrypt one connect frame and extract the real inner target path. */
async function confirmConnectFrame(
  innerCtx: ProxyContext,
  frame: Uint8Array,
): Promise<{ ok: true; session: Session; realPath: string } | { ok: false; reason: string }> {
  const session = innerCtx.sessions.sessionForFrame(frame);
  if (!session) return { ok: false, reason: 'unauthorized' };
  const decoded = await innerCtx.sessions.tryDecryptC2s(session, frame);
  if (!decoded || decoded.dir !== DIR_C2S) return { ok: false, reason: 'authentication failed' };
  const verdict = innerCtx.sessions.checkFrame(session, decoded.seq);
  if (verdict !== 'ok') return { ok: false, reason: 'replay' };
  innerCtx.sessions.acceptFrame(session, decoded.seq);
  // Data-frame-driven sliding renewal: a live WS connection keeps the session
  // alive (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.4; browser mode only).
  innerCtx.sessions.touch(session.idB64);
  let p: Record<string, unknown>;
  try {
    p = core.parsePayload(decoded.payload);
  } catch {
    return { ok: false, reason: 'bad frame' };
  }
  if (!p || p.t !== 'req' || typeof p.path !== 'string' || (p.method !== undefined && p.method !== 'GET')) {
    return { ok: false, reason: 'bad connect frame' };
  }
  return { ok: true, session, realPath: p.path };
}

/** After confirmation, open the inner upgrade and pump evt frames down. */
async function startEventPump(
  innerCtx: ProxyContext,
  outer: WsEndpoint,
  req: IncomingMessage,
  session: Session,
  realPath: string,
): Promise<void> {
  let inner;
  try {
    inner = await openClientWebSocket({
      port: innerCtx.innerPort,
      path: realPath,
      headers: innerUpgradeHeaders(req, innerCtx.innerPort),
    });
  } catch {
    innerCtx.audit?.audit('warn', 'upgrade-reject', { path: realPath, reason: 'inner-upgrade' });
    outer.close(1008);
    return;
  }
  const innerEp = new WsEndpoint(inner.socket, true, inner.head);
  const eventQueue: { data: Buffer; opcode: number }[] = [];
  let eventQueueBytes = 0;
  let pumping = false;
  let innerEnded = false;
  let stopped = false;

  const stopForBackpressure = (): void => {
    if (stopped) return;
    stopped = true;
    eventQueue.length = 0;
    eventQueueBytes = 0;
    innerCtx.audit?.audit('warn', 'upgrade-reject', {
      path: realPath,
      reason: 'event-backpressure',
    });
    innerEp.destroy();
    outer.close(1013);
  };

  const pumpEvents = async (): Promise<void> => {
    if (pumping) return;
    pumping = true;
    try {
      while (!stopped && !outer.isClosed && eventQueue.length > 0) {
        const msg = eventQueue.shift()!;
        eventQueueBytes -= msg.data.length;
        if (eventQueue.length <= EVENT_QUEUE_RESUME_FRAMES) innerEp.resumeInput();
        await sendWsEvent(innerCtx, outer, session, msg);
      }
    } finally {
      pumping = false;
      if (innerEnded && eventQueue.length === 0 && !stopped && !outer.isClosed) {
        stopped = true;
        await sendWsClose(innerCtx, outer, session);
        outer.close(1000);
      }
    }
  };

  // Downlink-only carrier (matches the host's close(1008) rule).
  outer.onMessage(() => {
    stopped = true;
    eventQueue.length = 0;
    outer.close(1008);
  });
  outer.onClose(() => {
    stopped = true;
    eventQueue.length = 0;
    inner.socket.destroy();
  });
  innerEp.onMessage((msg) => {
    if (stopped || outer.isClosed) return;
    const nextBytes = eventQueueBytes + msg.data.length;
    if (eventQueue.length >= EVENT_QUEUE_MAX_FRAMES || nextBytes > EVENT_QUEUE_MAX_BYTES) {
      stopForBackpressure();
      return;
    }
    eventQueue.push(msg);
    eventQueueBytes = nextBytes;
    if (eventQueue.length >= EVENT_QUEUE_PAUSE_FRAMES) innerEp.pauseInput();
    void pumpEvents();
  });
  innerEp.onClose(() => {
    innerEnded = true;
    void pumpEvents();
  });
}

// ---------------------------------------------------------------------------
// Data plane: AEAD frame proxy (D18)
// ---------------------------------------------------------------------------

/**
 * POST /api/rpc — decode one c2s request frame, forward to the inner server and
 * stream the response back as s2c frames. Frame semantics are byte-for-byte
 * aligned with src/web/bootstrap.js: the request body is a single raw AEAD
 * frame (no length prefix); the response is a stream of `u32 BE len ‖ AEAD
 * frame` messages where the first 'res' frame carries status+headers, body
 * frames follow, and the stream ends with a 'close' frame (or a single 'res'
 * frame with done:true).
 */
async function handleRpcFrame(innerCtx: ProxyContext, req: IncomingMessage, res: ServerResponse): Promise<void> {
  // M1: authorise on the 21-byte frame header (sessionId‖dir‖seq) BEFORE
  // reading the ciphertext. `sessionForFrame` only needs the sessionId, so an
  // unknown/missing session is rejected with 401 without buffering the (up to
  // ~223MB) body — a handful of anonymous connections can no longer pin the
  // gateway's memory waiting for authorisation.
  let head: Buffer;
  let overflow: Buffer;
  try {
    const p = await readPrefix(req, HEADER_LEN);
    head = p.head;
    overflow = p.overflow;
  } catch {
    rejectRpc(res, 400, 'bad frame');
    return;
  }
  const session = innerCtx.sessions.sessionForFrame(head);
  if (!session) {
    // Unknown session — the client's only "clear the session" signal (PLAN §5.2).
    rejectRpc(res, 401, 'unauthorized');
    return;
  }

  // Session known: consume the remaining ciphertext, still capped. The cap
  // covers the base64-expanded inner body (160MB) + framing overhead + padding.
  // `overflow` is whatever arrived together with the header in the first chunk
  // — it was already pulled out of the stream by readPrefix and must be counted
  // as part of the ciphertext.
  let rest: Buffer;
  try {
    rest = await readBodyLimited(req, MAX_FRAME_BODY_BYTES - HEADER_LEN, overflow);
  } catch {
    rejectRpc(res, 413, 'request body too large');
    return;
  }
  const body = Buffer.concat([head, rest]);
  if (body.length <= HEADER_LEN) {
    rejectRpc(res, 400, 'bad frame');
    return;
  }
  const decoded = await innerCtx.sessions.tryDecryptC2s(session, body);
  if (!decoded || decoded.dir !== DIR_C2S) {
    // MAC failure: connection-level only, the session survives (v6).
    innerCtx.audit?.audit('warn', 'frame-error', { sessionId: session.idB64, reason: 'mac' });
    rejectRpc(res, 400, 'bad frame');
    return;
  }
  const verdict = innerCtx.sessions.checkFrame(session, decoded.seq);
  if (verdict !== 'ok') {
    // Replay / out-of-order / cross-reconnect replay — drop this request.
    innerCtx.audit?.audit('warn', 'frame-error', {
      sessionId: session.idB64,
      reason: 'seq',
      verdict, // 'dup' | 'stale' | 'ahead' — the seq gate's specific answer
      seq: decoded.seq,
    });
    rejectRpc(res, 409, 'stale frame');
    return;
  }
  innerCtx.sessions.acceptFrame(session, decoded.seq);

  // Data-frame-driven sliding renewal: every accepted c2s frame nudges the
  // session's expiry forward (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.4). An active
  // browser therefore never times out without a heartbeat timer — the real
  // traffic IS the heartbeat.
  innerCtx.sessions.touch(session.idB64);

  let p: Record<string, unknown>;
  try {
    p = core.parsePayload(decoded.payload);
  } catch {
    rejectRpc(res, 400, 'bad payload');
    return;
  }
  if (!p || p.t !== 'req' || typeof p.path !== 'string' || typeof p.method !== 'string') {
    rejectRpc(res, 400, 'bad request');
    return;
  }
  const rpcId = typeof p.rpcId === 'string' ? p.rpcId : '';
  let bodyBytes: Uint8Array | null = null;
  if (typeof p.body === 'string' && p.body) {
    try {
      bodyBytes = core.unb64(p.body);
    } catch {
      rejectRpc(res, 400, 'bad body');
      return;
    }
  }

  const out = http.request({
    host: '127.0.0.1',
    port: innerCtx.innerPort,
    path: p.path,
    method: p.method,
    headers: innerRequestHeaders(p.headers, innerCtx.innerPort, bodyBytes ? bodyBytes.length : 0),
  });
  res.on('close', () => out.destroy());
  out.on('error', (err) => {
    void sendFramedError(innerCtx, res, session, rpcId, 502, String(err.message));
  });
  out.on('response', (innerRes) => {
    void streamInnerResponse(innerCtx, res, session, rpcId, innerRes);
  });
  try {
    if (bodyBytes) out.end(Buffer.from(bodyBytes));
    else out.end();
  } catch {
    out.destroy();
  }
}

/** Write one s2c frame (as `u32 BE len ‖ AEAD frame`) onto the outer response. */
class FrameWriter {
  private queue: Promise<void> = Promise.resolve();

  constructor(
    private innerCtx: ProxyContext,
    private res: ServerResponse,
    private session: Session,
    private rpcId: string,
  ) {}

  writeFrame(payload: unknown): Promise<void> {
    const p = this.queue.then(async () => {
      const parts = await this.innerCtx.sessions.sendFrameParts(this.session, DIR_S2C, payload);
      for (const part of parts) {
        await drainWrite(this.res, prefixLen(part));
      }
    });
    this.queue = p.catch(() => {
      /* failure surfaces through the returned promise; stop the chain */
    });
    return p;
  }
}

async function streamInnerResponse(
  innerCtx: ProxyContext,
  res: ServerResponse,
  session: Session,
  rpcId: string,
  innerRes: IncomingMessage,
): Promise<void> {
  const status = innerRes.statusCode ?? 200;
  const headers = semanticHeaders(innerRes.headers);
  const writer = new FrameWriter(innerCtx, res, session, rpcId);

  // Null-body statuses cannot carry a body stream — the client's
  // `new Response(stream, {status})` would throw for 204/205/304.
  if (status === 204 || status === 205 || status === 304) {
    res.writeHead(200, rpcOuterHeaders());
    try {
      await writer.writeFrame({ t: 'res', v: 1, rpcId, status, headers, done: true });
      res.end();
    } catch {
      try {
        res.destroy();
      } catch {
        /* already gone */
      }
    }
    innerRes.resume();
    return;
  }

  const length = contentLength(innerRes.headers);
  const streamable = innerRes.headers['transfer-encoding'] !== undefined || length === null || length > BUFFERED_FRAME_MAX;

  if (!streamable) {
    // Small, content-length'd response -> single frame with done:true.
    try {
      const buf = await collectBody(innerRes, length as number);
      res.writeHead(200, rpcOuterHeaders());
      await writer.writeFrame({
        t: 'res',
        v: 1,
        rpcId,
        status,
        headers,
        body: buf.length > 0 ? core.b64(buf) : undefined,
        done: true,
      });
      res.end();
    } catch {
      if (!res.headersSent) rejectRpc(res, 502, 'inner error');
      else {
        try {
          res.destroy();
        } catch {
          /* ignore */
        }
      }
    }
    return;
  }

  // Streaming (SSE / chunked / large): status+headers frame, body frames, close.
  res.writeHead(200, rpcOuterHeaders());
  try {
    await writer.writeFrame({ t: 'res', v: 1, rpcId, status, headers });
    await pipeFrames(innerRes, writer, rpcId);
    await writer.writeFrame({ t: 'close', v: 1 });
    res.end();
  } catch {
    try {
      res.destroy();
    } catch {
      /* already gone */
    }
  }
}

async function pipeFrames(innerRes: IncomingMessage, writer: FrameWriter, rpcId: string): Promise<void> {
  for await (const chunk of innerRes) {
    const buf = chunk as Buffer;
    for (let off = 0; off < buf.length; off += STREAM_CHUNK_BYTES) {
      const part = buf.subarray(off, off + STREAM_CHUNK_BYTES);
      await writer.writeFrame({ t: 'res', v: 1, rpcId, body: core.b64(part) });
    }
  }
}

async function collectBody(innerRes: IncomingMessage, length: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    innerRes.on('data', (c: Buffer) => {
      chunks.push(c);
      size += c.length;
      if (size > length) {
        reject(new Error('inner response larger than declared content-length'));
        innerRes.destroy();
      }
    });
    innerRes.on('end', () => resolve(Buffer.concat(chunks)));
    innerRes.on('error', reject);
  });
}

async function sendFramedError(
  innerCtx: ProxyContext,
  res: ServerResponse,
  session: Session,
  rpcId: string,
  status: number,
  message: string,
): Promise<void> {
  if (res.headersSent || res.destroyed) {
    try {
      res.destroy();
    } catch {
      /* ignore */
    }
    return;
  }
  try {
    res.writeHead(200, rpcOuterHeaders());
    const writer = new FrameWriter(innerCtx, res, session, rpcId);
    await writer.writeFrame({
      t: 'res',
      v: 1,
      rpcId,
      status,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
      body: core.b64(Buffer.from(message, 'utf8')),
      done: true,
    });
    res.end();
  } catch {
    try {
      res.destroy();
    } catch {
      /* ignore */
    }
  }
}

/** Headers for the outer /api/rpc response (framing channel; CSP harmless). */
function rpcOuterHeaders(): Record<string, string | string[]> {
  return {
    ...secureResponseHeaders(),
    'content-type': 'application/octet-stream',
    'cache-control': 'no-store',
  };
}

/** Semantic response headers that travel inside the AEAD frame (§5.2). */
function semanticHeaders(headers: IncomingHttpHeaders): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lk = k.toLowerCase();
    if (HOP_BY_HOP.has(lk)) continue;
    if (lk === 'set-cookie' && Array.isArray(v)) {
      // M4: multiple Set-Cookie must stay a list in the frame payload — the
      // client reconstructs a Headers object from it (array values are kept as
      // separate cookie entries). Joining them would collapse everything but
      // the first cookie for the browser.
      out[k] = v;
      continue;
    }
    out[k] = Array.isArray(v) ? v.join(', ') : v;
  }
  return out;
}

/** Outbound request headers for the inner server: semantic headers from the
 * frame payload + loopback Host/Origin + content-length from the body. */
function innerRequestHeaders(payloadHeaders: unknown, innerPort: number, bodyLength: number): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  if (payloadHeaders && typeof payloadHeaders === 'object') {
    for (const [k, v] of Object.entries(payloadHeaders as Record<string, unknown>)) {
      if (v === undefined || v === null) continue;
      if (HOP_BY_HOP.has(k.toLowerCase())) continue;
      out[k] = typeof v === 'string' ? v : String(v);
    }
  }
  out.host = `127.0.0.1:${innerPort}`;
  if (typeof out.origin === 'string') out.origin = `http://127.0.0.1:${innerPort}`;
  out['content-length'] = bodyLength;
  return out;
}

function rejectRpc(res: ServerResponse, status: number, message: string): void {
  if (res.headersSent || res.destroyed) {
    try {
      res.destroy();
    } catch {
      /* ignore */
    }
    return;
  }
  res.writeHead(status, secureResponseHeaders({ 'content-type': 'text/plain; charset=utf-8', connection: 'close' }));
  res.end(message);
}

// ---------------------------------------------------------------------------
// Plaintext reverse proxy
// ---------------------------------------------------------------------------

function contentLength(headers: IncomingHttpHeaders): number | null {
  const v = headers['content-length'];
  if (v === undefined) return null;
  const n = Number(Array.isArray(v) ? v[0] : v);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null;
}

async function proxyToInner(innerPort: number, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const out = http.request({
    host: '127.0.0.1',
    port: innerPort,
    path: req.url ?? '/',
    method: req.method ?? 'GET',
    headers: rewriteHeaders(req.headers, innerPort),
  });
  out.on('error', (err) => {
    if (!res.headersSent) {
      res.writeHead(502, secureResponseHeaders());
      res.end(String(err.message));
    } else {
      res.destroy();
    }
  });
  out.on('response', (innerRes) => handleInnerResponse(innerRes, res));
  try {
    await pipeBody(req, out, MAX_BODY_BYTES);
  } catch {
    if (!res.headersSent) {
      res.writeHead(413, secureResponseHeaders());
      res.end();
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

function handleInnerResponse(innerRes: IncomingMessage, res: ServerResponse): void {
  const headers = passthroughSecurityHeaders(innerRes.headers);
  res.writeHead(innerRes.statusCode ?? 200, headers);
  innerRes.pipe(res);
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

/** Forward response headers minus hop-by-hop fields node manages itself. */
function passthroughHeaders(headers: IncomingHttpHeaders): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lk = k.toLowerCase();
    if (lk === 'transfer-encoding' || lk === 'connection') continue;
    if (lk === 'set-cookie' && Array.isArray(v)) {
      // M4: node writeHead flushes an array value as one Set-Cookie header per
      // entry; a ", "-joined single header would make browsers drop all but
      // the first cookie.
      out[k] = v;
      continue;
    }
    out[k] = Array.isArray(v) ? v.join(', ') : v;
  }
  return out;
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

/**
 * Read the first `n` bytes of a request body. Bytes already delivered together
 * with the prefix in the same chunk are returned as `overflow` — they were
 * pulled out of the stream by this data handler and must be passed into the
 * next reader or they would be lost. Rejects when the request ends (or is
 * aborted) before n bytes arrive.
 */
function readPrefix(req: IncomingMessage, n: number): Promise<{ head: Buffer; overflow: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    const fail = (err: Error): void => {
      if (done) return;
      done = true;
      req.removeListener('data', onData);
      reject(err);
    };
    const onData = (c: Buffer): void => {
      if (done) return;
      if (size + c.length < n) {
        chunks.push(c);
        size += c.length;
        return;
      }
      done = true;
      req.removeListener('data', onData);
      const all = Buffer.concat([...chunks, c]);
      resolve({ head: Buffer.from(all.subarray(0, n)), overflow: Buffer.from(all.subarray(n)) });
    };
    req.on('data', onData);
    req.on('end', () => fail(new Error('truncated request body')));
    req.on('error', fail);
    req.on('aborted', () => fail(new Error('request aborted')));
  });
}

function readBodyLimited(req: IncomingMessage, limit: number, initial: Buffer | null = null): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = initial && initial.length > 0 ? [initial] : [];
    let size = initial ? initial.length : 0;
    let done = false;
    const fail = (err: Error): void => {
      if (done) return;
      done = true;
      reject(err);
    };
    req.on('data', (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > limit) {
        fail(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', fail);
    req.on('aborted', () => fail(new Error('request aborted')));
  });
}

// ---------------------------------------------------------------------------
// WS helpers
// ---------------------------------------------------------------------------

/** Write `u32 BE len ‖ frame` and resolve when the buffer is accepted. */
function drainWrite(res: ServerResponse, buf: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    let ok = false;
    try {
      ok = res.write(buf);
    } catch (err) {
      reject(err);
      return;
    }
    if (ok) {
      resolve();
      return;
    }
    const onError = (err: Error): void => {
      cleanup();
      reject(err);
    };
    const onDrain = (): void => {
      cleanup();
      resolve();
    };
    const cleanup = (): void => {
      res.removeListener('error', onError);
      res.removeListener('drain', onDrain);
    };
    res.once('error', onError);
    res.once('drain', onDrain);
  });
}

/** Prefix a wire frame with its u32 BE length (bootstrap.js carrier format). */
function prefixLen(frame: Uint8Array): Buffer {
  const buf = Buffer.allocUnsafe(4 + frame.length);
  buf.writeUInt32BE(frame.length, 0);
  Buffer.from(frame).copy(buf, 4);
  return buf;
}

/** Re-encrypt one inner WS message as an 'evt' frame on the outer socket. */
async function sendWsEvent(
  innerCtx: ProxyContext,
  outer: WsEndpoint,
  session: Session,
  msg: { data: Buffer; opcode: number },
): Promise<void> {
  try {
    const payload: Record<string, unknown> =
      msg.opcode === WS_OP_TEXT
        ? { t: 'evt', v: 1, data: core.b64(msg.data), text: true }
        : { t: 'evt', v: 1, data: core.b64(msg.data) };
    const parts = await innerCtx.sessions.sendFrameParts(session, DIR_S2C, payload);
    for (const part of parts) await outer.sendBinary(prefixLen(part));
  } catch {
    // Encryption failure (e.g. session killed mid-stream) — drop this event.
  }
}

/** Tell the client the event stream ended (bootstrap closes on t:'close'). */
async function sendWsClose(innerCtx: ProxyContext, outer: WsEndpoint, session: Session): Promise<void> {
  try {
    const parts = await innerCtx.sessions.sendFrameParts(session, DIR_S2C, { t: 'close', v: 1 });
    for (const part of parts) await outer.sendBinary(prefixLen(part));
  } catch {
    /* outer teardown below still happens */
  }
}

/** Inner WS upgrade headers: Host/Origin rewritten to loopback (fence §4.2),
 * no compression extensions (WsEndpoint does not decompress). */
function innerUpgradeHeaders(req: IncomingMessage, innerPort: number): Record<string, string> {
  const out: Record<string, string> = {
    origin: `http://127.0.0.1:${innerPort}`,
  };
  if (req.headers['sec-fetch-site']) out['sec-fetch-site'] = String(req.headers['sec-fetch-site']);
  return out;
}

/** Plaintext WS tunnel to the inner server (crypto:off path). */
function tunnelUpgrade(innerPort: number, req: IncomingMessage, socket: Duplex, head: Buffer, targetPath: string): void {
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
    socket.on('error', () => innerSocket.destroy());
    innerSocket.on('error', () => socket.destroy());
  });
  out.on('response', (res) => {
    res.resume();
    socket.destroy();
  });
  out.on('error', () => socket.destroy());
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
