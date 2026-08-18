// Shared constants, types and low-level helpers for the reverse proxy
// (PLAN.md §4.2/§4.3) and the v8 AEAD data plane (PLAN.md §5.2 / D18).
//
// Leaf module of the proxy split (拆分方案.md §4 B1): proxy.ts / rpc-proxy.ts /
// ws-proxy.ts all import from here; this module imports none of them, so the
// dependency direction stays acyclic (proxy-util <- proxy / rpc-proxy / ws-proxy).

import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import type { SessionManager } from '../session/manager.js';
import type { Audit } from '../auth/audit.js';

export const SESSION_COOKIE = 'dsh_remote_session';

export const MAX_BODY_BYTES = 160 * 1024 * 1024; // inner webServer cap
// The RPC carrier wraps the inner body as base64 inside the AEAD payload, so
// the outer request cap must cover the base64 expansion (+ frame overhead).
export const MAX_FRAME_BODY_BYTES = Math.ceil((MAX_BODY_BYTES * 4) / 3) + 8192;

/** Strict CSP for gateway-owned responses only (PLAN.md §5.4/§6). */
export const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
  "connect-src 'self'; form-action 'self'; frame-ancestors 'none'";
/** Hop-by-hop + authority headers never travel inside the AEAD body (§5.2). */
export const HOP_BY_HOP = new Set([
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

/** Forward response headers minus hop-by-hop fields node manages itself. */
export function passthroughHeaders(headers: IncomingHttpHeaders): Record<string, string | string[]> {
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

/** Write `u32 BE len ‖ frame` and resolve when the buffer is accepted. */
export function drainWrite(res: ServerResponse, buf: Buffer): Promise<void> {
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
export function prefixLen(frame: Uint8Array): Buffer {
  const buf = Buffer.allocUnsafe(4 + frame.length);
  buf.writeUInt32BE(frame.length, 0);
  Buffer.from(frame).copy(buf, 4);
  return buf;
}
