// allowIps matching (v8 D-grade: exact IP + CIDR, IPv4-mapped aware).
//
// Extracted from src/index.ts (A3): pure functions, no apply() closure state.
// The listen host is '::' dual-stack, so an IPv4 peer's socket address arrives
// as `::ffff:x.x.x.x`. normalizeIp strips the mapped prefix so the configured
// dotted-quad / CIDR entries match. X-Forwarded-For is never consulted here:
// allowIps applies to the direct socket peer only (knownProxy is unrelated).
import net from 'node:net';

export function normalizeIp(ip: string): string {
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

/** IPv4 dotted-quad -> 4 bytes; null on malformed input. */
export function ipv4Bytes(ip: string): Uint8Array | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!/^\d{1,3}$/.test(parts[i]) || !Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

/** IPv6 text (with optional trailing embedded IPv4, no zone id) -> 16 bytes. */
export function ipv6Bytes(ip: string): Uint8Array | null {
  const addr = ip.split('%')[0];
  if (addr.includes('.')) {
    // Last group may be embedded IPv4 (e.g. ::ffff:192.0.2.1); expand it to
    // two 16-bit groups only in the tail position.
    const dot = addr.lastIndexOf(':');
    const head = addr.slice(0, dot + 1);
    const v4 = ipv4Bytes(addr.slice(dot + 1));
    if (!v4) return null;
    const tail = ((v4[0] << 8) | v4[1]) + ':' + (((v4[2] << 8) | v4[3]).toString(16));
    return ipv6Bytes(head + tail);
  }
  const dbl = addr.indexOf('::');
  let head = dbl >= 0 ? addr.slice(0, dbl) : addr;
  let tail = dbl >= 0 ? addr.slice(dbl + 2) : '';
  const parse = (seg: string): number[] | null => {
    if (!seg) return [];
    const parts = seg.split(':');
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
      out.push(parseInt(p, 16));
    }
    return out;
  };
  const h = parse(head);
  const t = parse(tail);
  if (!h || !t) return null;
  if (dbl < 0) {
    if (h.length !== 8) return null;
  } else if (h.length + t.length > 8) {
    return null;
  }
  while (h.length + t.length < 8) h.push(0); // fill the :: gap with zeros
  const groups = [...h, ...t];
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[i * 2] = (groups[i] >> 8) & 0xff;
    out[i * 2 + 1] = groups[i] & 0xff;
  }
  return out;
}

export function ipBytes(ip: string): Uint8Array | null {
  const fam = net.isIP(ip);
  if (fam === 4) return ipv4Bytes(ip);
  if (fam === 6) return ipv6Bytes(ip);
  return null;
}

export interface AllowEntry {
  bytes: Uint8Array;
  prefix: number;
}

/** Parse the allowIps list once; throws (fail-loud) on any invalid entry. */
export function compileAllowIps(entries: string[]): AllowEntry[] {
  const out: AllowEntry[] = [];
  for (const raw of entries) {
    const entry = raw.trim();
    if (!entry) continue;
    const slash = entry.lastIndexOf('/');
    if (slash < 0) {
      const ip = normalizeIp(entry);
      const bytes = ipBytes(ip);
      if (!bytes) throw new Error(`gateway: allowIps 含非 IP 条目 "${entry}"`);
      out.push({ bytes, prefix: bytes.length === 4 ? 32 : 128 });
      continue;
    }
    const addr = normalizeIp(entry.slice(0, slash).trim());
    const prefixStr = entry.slice(slash + 1).trim();
    const fam = net.isIP(addr);
    const bytes = ipBytes(addr);
    if (!bytes || fam === 0) {
      throw new Error(`gateway: allowIps CIDR "${entry}" 地址无效`);
    }
    const prefix = Number(prefixStr);
    const maxBits = fam === 4 ? 32 : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) {
      throw new Error(`gateway: allowIps CIDR "${entry}" 前缀长度无效（IPv${fam === 4 ? 4 : 6} 范围为 0..${maxBits}）`);
    }
    out.push({ bytes, prefix });
  }
  return out;
}

/** Compare a prefix-worth of mask bytes between network and candidate. */
export function prefixMatch(net: Uint8Array, prefix: number, ip: Uint8Array): boolean {
  if (net.length !== ip.length) return false;
  const full = prefix >> 3;
  for (let i = 0; i < full; i++) if (net[i] !== ip[i]) return false;
  const rem = prefix & 7;
  if (rem === 0) return true;
  const mask = (0xff << (8 - rem)) & 0xff;
  return (net[full] & mask) === (ip[full] & mask);
}

/**
 * Compiled allowIps cache (m3): compileAllowIps is pure for a given entries
 * array, and every request/hot-reload path builds the config object anew —
 * compile once per config object instead of per request. The cache is keyed on
 * the array reference; any applyConfig/PUT replaces it with a fresh array, so
 * the cache can never serve a stale decision set after a config change.
 */
export let allowCompileCache: { source: string[]; compiled: AllowEntry[] } | null = null;

export function compiledAllowIps(entries: string[]): AllowEntry[] {
  if (!allowCompileCache || allowCompileCache.source !== entries) {
    allowCompileCache = { source: entries, compiled: compileAllowIps(entries) };
  }
  return allowCompileCache.compiled;
}

/** Does the (already raw-socket) IP satisfy the allowIps list? Empty list = allow all. */
export function allowIpAllowed(entries: string[], ip: string): boolean {
  if (entries.length === 0) return true;
  // normalizeIp is idempotent; clientIp() already normalized, this keeps
  // direct callers (tests / future reuse) safe against the mapped form.
  const bytes = ipBytes(normalizeIp(ip));
  if (!bytes) return false; // unparseable peer (e.g. 'unknown') -> deny
  const compiled = compiledAllowIps(entries); // fail-loud on broken config
  for (const e of compiled) {
    if (prefixMatch(e.bytes, e.prefix, bytes)) return true;
  }
  return false;
}
