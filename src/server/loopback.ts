// Loopback-host detection (REMOTE_PASSIVE_MITM_PLAN §2.1/§9 服务端).
//
// A pure function over the configured/bound listen address string, used by
// src/index.ts to decide whether a plaintext (crypto:off) data plane is
// acceptable: loopback hosts (127.x / ::1 / IPv4-mapped ::ffff:127.x /
// localhost) are dev/test-only and stay legal; any other host is reachable
// from the LAN/WAN and must not run a cleartext data plane unless the user
// explicitly opted in via `allowInsecureRemote: true`.
//
// Deliberately not an IP-parsing library: the gateway listens with a small set
// of strings (host config, the '::' -> '0.0.0.0' fallback, and a concrete
// dotted-quad / literal IPv6 from the config), so plain string matching keeps
// this dependency-free and predictable. Node builtins only.
/**
 * True when `host` is a loopback address. '::' (dual-stack wildcard) and
 * '0.0.0.0' (any-address) are NOT loopback — they make the listener reachable
 * beyond loopback and must never pass this check.
 */
export function isLoopbackHost(host: string): boolean {
  if (typeof host !== 'string' || host.length === 0) return false;
  const isLoopbackIpv4 = (value: string): boolean => {
    const octets = value.split('.');
    if (octets.length !== 4 || octets[0] !== '127') return false;
    return octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) >= 0 && Number(octet) <= 255);
  };
  // IPv4-mapped IPv6 loopback, e.g. ::ffff:127.0.0.1 (lower-case like
  // node's address() output for a 127.0.0.1-bound dual-stack socket).
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(host);
  if (mapped) return isLoopbackIpv4(mapped[1]);
  if (isLoopbackIpv4(host)) return true;
  if (host === '::1') return true;
  if (host.toLowerCase() === 'localhost') return true;
  return false;
}
