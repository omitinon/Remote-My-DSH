// allowIps matching unit tests (v8 D-grade: exact IP + CIDR, IPv4-mapped
// aware). Imports src/server/allowips.ts only — extracted from src/index.ts
// (A3). Covers: normalizeIp mapped-prefix stripping, exact/CIDR compile,
// prefix matching, the compiled-entries cache (m3), and fail-loud errors on
// invalid entries (same messages the integration paths rely on).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  allowCompileCache,
  allowIpAllowed,
  compileAllowIps,
  compiledAllowIps,
  ipBytes,
  ipv4Bytes,
  ipv6Bytes,
  normalizeIp,
  prefixMatch,
} from '../src/server/allowips.ts';

// ---------------------------------------------------------------------------
// normalizeIp: IPv4-mapped prefix stripping (idempotent)
// ---------------------------------------------------------------------------

test('normalizeIp strips ::ffff: mapped prefix and is idempotent', () => {
  assert.equal(normalizeIp('::ffff:192.168.1.5'), '192.168.1.5');
  assert.equal(normalizeIp('192.168.1.5'), '192.168.1.5');
  assert.equal(normalizeIp('::ffff:10.0.0.1'), '10.0.0.1');
  // not a mapped address -> untouched
  assert.equal(normalizeIp('2001:db8::1'), '2001:db8::1');
  assert.equal(normalizeIp('::ffff:192.168.1.5').slice(0, 3), '192');
});

// ---------------------------------------------------------------------------
// byte converters
// ---------------------------------------------------------------------------

test('ipv4Bytes parses dotted quad and rejects malformed input', () => {
  assert.deepEqual([...ipv4Bytes('192.168.1.5')], [192, 168, 1, 5]);
  assert.equal(ipv4Bytes('192.168.1'), null);
  assert.equal(ipv4Bytes('192.168.1.256'), null);
  assert.equal(ipv4Bytes('192.168.1.a'), null);
  assert.equal(ipv4Bytes('192.168.1.5.6'), null);
});

test('ipv6Bytes parses text form with trailing embedded IPv4', () => {
  assert.equal(ipv6Bytes('::1').length, 16);
  assert.deepEqual([...ipv6Bytes('::1').slice(14, 16)], [0, 1]);
  // trailing embedded IPv4 (e.g. 2001:db8::1.2.3.4) expands in the tail
  const embedded = ipv6Bytes('2001:db8::1.2.3.4');
  assert.equal(embedded.length, 16);
  assert.deepEqual([...embedded.slice(0, 4)], [32, 1, 13, 184]);
  assert.deepEqual([...embedded.slice(12, 16)], [2, 88, 3, 4]);
  assert.equal(ipv6Bytes('2001:db8::1').length, 16);
  assert.equal(ipv6Bytes('garbage'), null);
  // ::ffff:x.x.x.x mapped form is NOT an ipv6Bytes input — normalizeIp strips
  // the prefix first (compile/allow paths), so direct call stays null.
  assert.equal(ipv6Bytes('::ffff:192.0.2.1'), null);
});

test('ipBytes dispatches by family and rejects unknown input', () => {
  assert.equal(ipBytes('127.0.0.1').length, 4);
  assert.equal(ipBytes('::1').length, 16);
  assert.equal(ipBytes('not-an-ip'), null);
  assert.equal(ipBytes('unknown'), null);
});

// ---------------------------------------------------------------------------
// compileAllowIps: exact entries + CIDR, fail-loud on invalid input
// ---------------------------------------------------------------------------

test('compileAllowIps accepts exact IPv4/IPv6 and CIDR entries', () => {
  const out = compileAllowIps(['192.168.1.5', '10.0.0.0/8', '::1', '2001:db8::/32']);
  assert.equal(out.length, 4);
  assert.deepEqual(out[0], { bytes: ipv4Bytes('192.168.1.5'), prefix: 32 });
  assert.equal(out[1].prefix, 8);
  assert.equal(out[2].prefix, 128);
  assert.equal(out[3].prefix, 32);
  // IPv4-mapped entries are normalized before compile
  const mapped = compileAllowIps(['::ffff:192.168.1.5']);
  assert.deepEqual(mapped[0], { bytes: ipv4Bytes('192.168.1.5'), prefix: 32 });
});

test('compileAllowIps trims whitespace and skips empty entries', () => {
  const out = compileAllowIps([' 192.168.1.5 ', '', '  ', '10.0.0.0/8']);
  assert.equal(out.length, 2);
});

test('compileAllowIps throws fail-loud on non-IP entries', () => {
  assert.throws(() => compileAllowIps(['nonsense']), /含非 IP 条目/);
  assert.throws(() => compileAllowIps(['192.168.1']), /含非 IP 条目/);
});

test('compileAllowIps throws fail-loud on invalid CIDR address or prefix', () => {
  assert.throws(() => compileAllowIps(['10.0.0.0/33']), /前缀长度无效/);
  assert.throws(() => compileAllowIps(['::/129']), /前缀长度无效/);
  assert.throws(() => compileAllowIps(['10.0.0.0/abc']), /前缀长度无效/);
  assert.throws(() => compileAllowIps(['999.1.2.3/8']), /地址无效/);
  assert.throws(() => compileAllowIps(['10.0.0.0/-1']), /前缀长度无效/);
});

// ---------------------------------------------------------------------------
// prefixMatch + allowIpAllowed: matching semantics
// ---------------------------------------------------------------------------

test('prefixMatch compares prefix bits, rejects length mismatch', () => {
  assert.equal(prefixMatch(ipv4Bytes('10.0.0.0'), 8, ipv4Bytes('10.1.2.3')), true);
  assert.equal(prefixMatch(ipv4Bytes('10.0.0.0'), 8, ipv4Bytes('11.1.2.3')), false);
  // /32 exact
  assert.equal(prefixMatch(ipv4Bytes('192.168.1.5'), 32, ipv4Bytes('192.168.1.5')), true);
  assert.equal(prefixMatch(ipv4Bytes('192.168.1.5'), 32, ipv4Bytes('192.168.1.6')), false);
  // non-byte-aligned prefix (/1 on v4: 0x80 mask)
  assert.equal(prefixMatch(ipv4Bytes('128.0.0.0'), 1, ipv4Bytes('192.0.0.1')), true);
  assert.equal(prefixMatch(ipv4Bytes('128.0.0.0'), 1, ipv4Bytes('64.0.0.1')), false);
  // family mismatch
  assert.equal(prefixMatch(ipv4Bytes('10.0.0.0'), 8, ipv6Bytes('::1')), false);
});

test('allowIpAllowed: empty list allows all; exact + CIDR entries match', () => {
  assert.equal(allowIpAllowed([], '192.168.1.5'), true);
  assert.equal(allowIpAllowed([], 'unknown'), true);
  assert.equal(allowIpAllowed(['192.168.1.5'], '192.168.1.5'), true);
  assert.equal(allowIpAllowed(['192.168.1.5'], '192.168.1.6'), false);
  assert.equal(allowIpAllowed(['10.0.0.0/8'], '10.20.30.40'), true);
  assert.equal(allowIpAllowed(['10.0.0.0/8'], '11.0.0.1'), false);
  assert.equal(allowIpAllowed(['2001:db8::/32'], '2001:db8:1::2'), true);
  assert.equal(allowIpAllowed(['2001:db8::/32'], '2001:db9::1'), false);
});

test('allowIpAllowed handles IPv4-mapped peer addresses', () => {
  assert.equal(allowIpAllowed(['192.168.1.5'], '::ffff:192.168.1.5'), true);
  assert.equal(allowIpAllowed(['192.168.1.0/24'], '::ffff:192.168.1.77'), true);
  assert.equal(allowIpAllowed(['192.168.1.0/24'], '::ffff:192.168.2.1'), false);
  assert.equal(allowIpAllowed(['::ffff:192.168.1.5'], '192.168.1.5'), true, 'mapped entries compile as v4');
});

test('allowIpAllowed denies unparseable peers and rethrows broken config', () => {
  assert.equal(allowIpAllowed(['10.0.0.0/8'], 'unknown'), false);
  assert.throws(() => allowIpAllowed(['10.0.0.0/33'], '10.1.2.3'), /前缀长度无效/);
});

// ---------------------------------------------------------------------------
// compiled cache (m3): keyed on the entries array reference
// ---------------------------------------------------------------------------

test('compiledAllowIps caches per-array-reference and recompiles on change', () => {
  const a = ['10.0.0.0/8'];
  const b = ['192.168.1.5'];
  const first = compiledAllowIps(a);
  assert.equal(allowCompileCache.source, a, 'cache keyed on the entries array');
  assert.equal(compiledAllowIps(a), first, 'same array -> same compiled result');
  const second = compiledAllowIps(b);
  assert.equal(allowCompileCache.source, b, 'cache switches to the new array');
  assert.equal(compiledAllowIps(b), second);
  assert.notEqual(first, second);
});

test('allowIpAllowed uses the cache and stays correct across entry swaps', () => {
  assert.equal(allowIpAllowed(['192.168.1.5'], '192.168.1.5'), true);
  assert.equal(allowIpAllowed(['10.0.0.0/8'], '192.168.1.5'), false, 'fresh array -> fresh decision set');
  assert.equal(allowIpAllowed(['10.0.0.0/8'], '10.0.0.1'), true);
});
