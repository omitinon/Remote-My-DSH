// Login rate limiting (PLAN.md §5.1, D14): exponential backoff per source key
// (1s -> 2s -> 4s ..., capped), never a hard lock that would take down every
// user behind a shared egress IP. Backoff resets on a successful login.
//
// Key policy (v6): with a configured knownProxy whose IP matches the direct
// peer, key on the real X-Forwarded-For first hop; with an untrusted XFF, key
// degrades to the per-attempt preSessionId (session dimension); without XFF,
// key on the socket peer address.
import type { IncomingMessage } from 'node:http';

export interface RateLimiterOptions {
  /** Backoff ceiling in ms. */
  maxBackoffMs?: number;
  /** Initial (level-1) backoff in ms. */
  baseBackoffMs?: number;
  /** Maximum retained keys. */
  maxEntries?: number;
  /** Maximum retention for inactive backoff records. */
  entryTtlMs?: number;
}

export class RateLimiter {
  private state = new Map<string, { level: number; until: number; touched: number }>();
  private baseBackoffMs: number;
  private maxBackoffMs: number;
  private maxEntries: number;
  private entryTtlMs: number;

  constructor(opts: RateLimiterOptions = {}) {
    this.baseBackoffMs = opts.baseBackoffMs ?? 1000;
    this.maxBackoffMs = opts.maxBackoffMs ?? 300_000;
    this.maxEntries = opts.maxEntries ?? 4096;
    this.entryTtlMs = opts.entryTtlMs ?? this.maxBackoffMs;
  }

  /** Update the backoff ceiling at runtime (settings-panel config writes). */
  setMaxBackoffMs(ms: number): void {
    if (Number.isFinite(ms) && ms > 0) this.maxBackoffMs = ms;
  }

  /** Remaining backoff wait for a key in ms (0 = allowed). */
  check(key: string): number {
    const st = this.state.get(key);
    if (!st) return 0;
    const now = Date.now();
    if (now - st.touched > this.entryTtlMs) {
      this.state.delete(key);
      return 0;
    }
    const wait = st.until - now;
    if (wait <= 0) {
      this.state.delete(key);
      return 0;
    }
    return wait;
  }

  /** Record a failed attempt: double the backoff for this key. */
  recordFailure(key: string): void {
    const now = Date.now();
    const prev = this.state.get(key);
    const level = prev && now - prev.touched <= this.entryTtlMs ? prev.level + 1 : 1;
    const backoffMs = Math.min(this.baseBackoffMs * 2 ** (level - 1), this.maxBackoffMs);
    this.state.delete(key);
    this.state.set(key, { level, until: now + backoffMs, touched: now });
    while (this.state.size > this.maxEntries) {
      const oldest = this.state.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.state.delete(oldest);
    }
  }

  /** Reset after a successful login. */
  reset(key: string): void {
    this.state.delete(key);
  }
}

/** Build the backoff key for one login request (see module doc). */
export function rateKeyFor(
  req: IncomingMessage,
  preSessionId: Uint8Array,
  knownProxy: string[],
): string {
  // Normalize the IPv4-mapped IPv6 form (`::ffff:x.x.x.x`) so it compares
  // equal to the plain dotted-quad form (PLAN.md v8 knownProxy quality item).
  const peer = normalizeIp(req.socket.remoteAddress ?? 'unknown');
  const xff = firstHop(req.headers['x-forwarded-for']);
  if (knownProxy.length > 0) {
    if (knownProxy.some((p) => normalizeIp(p) === peer) && xff) return `ip:${xff}`;
    return `ip:${peer}`;
  }
  if (xff) return `pre:${Buffer.from(preSessionId).toString('hex')}`;
  return `ip:${peer}`;
}

/** Strip the IPv4-mapped IPv6 prefix; leave everything else untouched. */
function normalizeIp(ip: string): string {
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

/** First (client-side) hop of an X-Forwarded-For header, trimmed. */
function firstHop(value: string | string[] | undefined): string | null {
  if (!value) return null;
  const first = Array.isArray(value) ? value[0] : value.split(',')[0];
  const trimmed = (first ?? '').trim();
  return trimmed.length > 0 ? trimmed : null;
}
