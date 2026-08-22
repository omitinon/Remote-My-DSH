// AEAD frame proxy for the v8 data plane (PLAN.md §5.2 / D18) — POST /api/rpc.
//
// The request body is a single raw AEAD frame (no length prefix, byte-for-byte
// per the archived v7 bootstrap.js contract). The gateway decrypts the frame (sessionId in the
// header -> Ks), verifies the c2s seq window, reconstructs the real
// method/path/headers, forwards to the inner server with loopback
// Host/Origin, and streams the response back as u32 BE len ‖ AEAD 'res' frames
// (single frame with done:true for small responses, chunked 'res' frames + a
// 'close' frame for SSE/large bodies).
//
// Entry is handleRpcFrame, dispatched from proxyRequest in proxy.ts
// (拆分方案.md §4 B1). Only handleRpcFrame is exported; the rest stays
// module-private.
import http from 'node:http';
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import * as core from '../protocol/core.js';
import { DIR_C2S, DIR_S2C, HEADER_LEN } from '../protocol/core.js';
import type { Session } from '../session/manager.js';
import {
  drainWrite,
  HOP_BY_HOP,
  MAX_FRAME_BODY_BYTES,
  prefixLen,
  readReqBody,
  secureResponseHeaders,
  type ProxyContext,
} from './proxy-util.js';

const STREAM_CHUNK_BYTES = 64 * 1024;
/** Responses up to this size are buffered into a single frame. */
const BUFFERED_FRAME_MAX = 256 * 1024;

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
export async function handleRpcFrame(innerCtx: ProxyContext, req: IncomingMessage, res: ServerResponse): Promise<void> {
  // M1: authorise on the 21-byte frame header (sessionId‖dir‖seq) BEFORE
  // reading the ciphertext. `sessionForFrame` only needs the sessionId, so an
  // unknown/missing session is rejected with 401 without buffering the (up to
  // ~223MB) body — a handful of anonymous connections can no longer pin the
  // gateway's memory waiting for authorisation.
  let head: Buffer;
  let overflow: Buffer;
  try {
    const chunks = await readReqBody(req, { prefix: HEADER_LEN });
    // All bytes up to the prefix are the header; the rest of that same first
    // chunk is the ciphertext that follows (must be handed to the next read).
    const prefixBuf = Buffer.concat(chunks);
    head = prefixBuf.subarray(0, HEADER_LEN);
    overflow = prefixBuf.subarray(HEADER_LEN);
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
  // — it was already pulled out of the stream by the prefix read and must be
  // counted as part of the ciphertext.
  let rest: Buffer;
  try {
    rest = Buffer.concat(
      await readReqBody(req, {
        limit: MAX_FRAME_BODY_BYTES - HEADER_LEN,
        initial: overflow,
      }),
    );
  } catch {
    rejectRpc(res, 413, 'request body too large');
    // Expose the bounded response before tearing down the oversized upload.
    if (!req.destroyed) {
      res.once('finish', () => req.destroy());
      res.once('close', () => {
        if (!res.writableFinished && !req.destroyed) req.destroy();
      });
    }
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

  // AEAD control-plane interception (REMOTE_PASSIVE_MITM_PLAN §5.2): control
  // paths carried inside the frame — currently ONLY the device-public-key
  // registration — are handled by the injected controlHandler INSTEAD of being
  // forwarded to the inner DSH webServer. They are already key-authenticated +
  // seq-replay-protected by the outer AEAD frame, and the device public key
  // never travels as an HTTP JSON body. The AEAD control-layer refresh
  // (CONTROL_PATH_REFRESH) was REMOVED (审查修复 F2): its rid rode in the R
  // prefix in plaintext, so an anonymous replay could mint a session with no
  // device private key — the device-proof refresh (③) is the only refresh now.
  // A control path with no handler configured is refused — never forwarded,
  // never silently proxied to the inner layer.
  if (p.path === core.CONTROL_PATH_REGISTER_DEVICE) {
    if (!innerCtx.controlHandler) {
      innerCtx.audit?.audit('warn', 'control-reject', { path: p.path, sessionId: session.idB64, reason: 'no-handler' });
      sendFramedControlError(innerCtx, res, session, rpcId, 503, 'control handler unavailable');
      return;
    }
    let out: { status: number; json: Record<string, unknown>; setCookie?: string };
    try {
      const text = bodyBytes ? Buffer.from(bodyBytes).toString('utf8') : '';
      out = await innerCtx.controlHandler(req, p.path, text);
    } catch (err) {
      innerCtx.audit?.audit('warn', 'control-error', { path: p.path, sessionId: session.idB64, error: String((err as Error).message) });
      sendFramedControlError(innerCtx, res, session, rpcId, 502, String((err as Error).message));
      return;
    }
    res.writeHead(200, rpcOuterHeaders());
    const writer = new FrameWriter(innerCtx, res, session, rpcId);
    try {
      const headers: Record<string, string | string[]> = { 'content-type': 'application/json; charset=utf-8' };
      if (out.setCookie) headers['set-cookie'] = [out.setCookie];
      const payload: Record<string, unknown> = {
        t: 'res',
        v: 1,
        rpcId,
        status: out.status,
        headers,
        body: core.b64(Buffer.from(JSON.stringify(out.json), 'utf8')),
        done: true,
      };
      await writer.writeFrame(payload);
      res.end();
    } catch {
      try {
        res.destroy();
      } catch {
        /* already gone */
      }
    }
    return;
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
    // Keep the diagnostic detail in the server-side audit trail, but never
    // reflect it through the authenticated RPC carrier. Inner-server errors
    // can contain paths, provider details, or other deployment-specific data.
    innerCtx.audit?.audit('warn', 'frame-error', {
      sessionId: session.idB64,
      reason: 'inner-request',
      path: p.path,
      status: 502,
      error: String((err as Error).message),
    });
    void sendFramedError(innerCtx, res, session, rpcId, 502, 'bad gateway');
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
  extraHeaders: Record<string, string> = { 'content-type': 'text/plain; charset=utf-8' },
): Promise<void> {
  const isJson = extraHeaders['content-type']?.includes('application/json');
  const body = isJson
    ? core.b64(Buffer.from(JSON.stringify({ ok: false, error: message }), 'utf8'))
    : core.b64(Buffer.from(message, 'utf8'));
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
      headers: extraHeaders,
      body,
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

/** Framed JSON error for a control-plane interception failure (no handler /
 * handler threw). Same shape as sendFramedError but carries JSON so the client
 * can read the machine-readable `error` field (used by the restore chain). */
async function sendFramedControlError(
  innerCtx: ProxyContext,
  res: ServerResponse,
  session: Session,
  rpcId: string,
  status: number,
  message: string,
): Promise<void> {
  return sendFramedError(innerCtx, res, session, rpcId, status, message, {
    'content-type': 'application/json; charset=utf-8',
  });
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

function contentLength(headers: IncomingHttpHeaders): number | null {
  const v = headers['content-length'];
  if (v === undefined) return null;
  const n = Number(Array.isArray(v) ? v[0] : v);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null;
}
