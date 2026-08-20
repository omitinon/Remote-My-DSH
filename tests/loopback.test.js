// Loopback-host detection unit tests (REMOTE_PASSIVE_MITM_PLAN §2.1/§9 服务端).
// Imports src/server/loopback.ts only — a dependency-free pure function.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isLoopbackHost } from '../src/server/loopback.ts';
import { defaultConfig, parseConfig } from '../src/config.ts';

// ---------------------------------------------------------------------------
// isLoopbackHost: pure string classification
// ---------------------------------------------------------------------------

test('isLoopbackHost: loopback addresses return true', () => {
  for (const host of [
    '127.0.0.1',
    '127.0.0.2',
    '127.255.255.254',
    '::1',
    '::ffff:127.0.0.1', // IPv4-mapped IPv6 loopback
    '::FFFF:127.0.0.1', // mapped form is case-agnostic
    'localhost',
    'LOCALHOST',
  ]) {
    assert.equal(isLoopbackHost(host), true, `expected loopback for "${host}"`);
  }
});

test('isLoopbackHost: non-loopback addresses return false', () => {
  for (const host of [
    '::', // dual-stack wildcard — reachable beyond loopback
    '0.0.0.0', // any-address wildcard
    '192.168.1.5',
    '10.0.0.1',
    '8.8.8.8',
    '2001:db8::1',
    'fe80::1',
    '', // empty string
    '127.0.0.1 ', // trailing space — not a bare loopback literal
    ' 127.0.0.1',
    '127.0.0.1:8080', // host:port is not a bare host
    'localhost.example',
    'not-an-ip',
    '::ffff:192.168.1.5', // IPv4-mapped non-loopback stays non-loopback
    null,
    undefined,
  ]) {
    assert.equal(isLoopbackHost(host), false, `expected non-loopback for "${host}"`);
  }
});

// ---------------------------------------------------------------------------
// allowInsecureRemote config default (REMOTE_PASSIVE_MITM_PLAN §2.1)
// ---------------------------------------------------------------------------

test('allowInsecureRemote: defaults to false and round-trips through parseConfig', () => {
  assert.equal(defaultConfig().allowInsecureRemote, false);
  assert.equal(parseConfig({}).allowInsecureRemote, false);
  assert.equal(parseConfig({ allowInsecureRemote: true }).allowInsecureRemote, true);
  assert.equal(parseConfig({ allowInsecureRemote: false }).allowInsecureRemote, false);
});
