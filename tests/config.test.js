// Gateway config unit tests (PLAN.md §9). Imports src/config.ts only.
// NOTE: config.ts may gain fields (enabled/audit/maxBackoffMs) from a parallel
// agent; these tests assert behaviour against defaultConfig() rather than a
// hard-coded field set.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  defaultConfig,
  parseConfig,
  validateConfig,
  cryptoEnabled,
  paddingBytes,
  parseSessionPolicy,
  parseSessionDuration,
  SESSION_ZERO_DURATION_MS,
  parseRefreshExp,
  parseTokenLifetimeExp,
  REFRESH_POLICIES,
  profileDir,
  gatewayConfigPath,
  loadGatewayConfigFile,
  saveGatewayConfigFile,
  effectiveIterations,
  isRandomToken,
} from '../src/config.ts';
import {
  PBKDF2_ITERATIONS_DEFAULT,
  PBKDF2_ITERATIONS_MIN,
  PBKDF2_ITERATIONS_TOKEN,
} from '../src/protocol/core.js';

// ---------------------------------------------------------------------------
// 1. defaults
// ---------------------------------------------------------------------------

test('defaultConfig: all documented fields present with sane defaults', () => {
  const d = defaultConfig();
  for (const k of [
    'host', 'port', 'tls', 'crypto', 'token', 'session',
    'padding', 'allowIps', 'iterations', 'knownProxy', 'refresh', 'tokenLifetime', 'controlPort',
  ]) {
    assert.ok(k in d, `defaultConfig missing field "${k}"`);
  }
  assert.equal(d.controlPort, null);
  assert.equal(d.port, 3443);
  assert.equal(d.iterations, PBKDF2_ITERATIONS_DEFAULT);
  assert.equal(d.crypto, 'auto');
  assert.equal(d.tls, 'off');
  assert.equal(d.refresh, '12h');
  assert.equal(d.session, 'browser+2h');
});

test('parseConfig({}) returns the defaults, including controlPort:null', () => {
  assert.deepEqual(parseConfig({}), defaultConfig());
  assert.equal(parseConfig({}).session, 'browser+2h');
  const viaNull = parseConfig({ controlPort: null });
  assert.equal(viaNull.controlPort, null);
  assert.deepEqual(viaNull, defaultConfig());
});

test('parseConfig merges overrides and keeps controlPort optional', () => {
  const c = parseConfig({ port: 8080, controlPort: 4000 });
  assert.equal(c.port, 8080);
  assert.equal(c.controlPort, 4000);
  assert.equal(c.host, '::'); // untouched default
});

// ---------------------------------------------------------------------------
// 2. session policy
// ---------------------------------------------------------------------------

test('session policy parser: concise values and legacy prefixes use Browser online semantics', () => {
  assert.deepEqual(parseSessionPolicy('60s'), { fixed: false, durationMs: 60_000 });
  assert.deepEqual(parseSessionPolicy('30m'), { fixed: false, durationMs: 1_800_000 });
  assert.deepEqual(parseSessionPolicy('1h'), { fixed: false, durationMs: 3_600_000 });
  assert.deepEqual(parseSessionPolicy('browser+2h'), { fixed: false, durationMs: 7_200_000 });
  assert.deepEqual(parseSessionPolicy('browser+12h'), { fixed: false, durationMs: 43_200_000 });
  assert.deepEqual(parseSessionPolicy('fixed:8h'), { fixed: false, durationMs: 28_800_000 });
  assert.deepEqual(parseSessionPolicy('fixed:30m'), { fixed: false, durationMs: 1_800_000 });
  assert.deepEqual(parseSessionPolicy('fixed:45s'), { fixed: false, durationMs: 45_000 });
});

test('session duration: only s/m/h are accepted and zero maps to 30s', () => {
  assert.equal(parseSessionDuration('0'), SESSION_ZERO_DURATION_MS);
  assert.equal(parseSessionDuration('0s'), SESSION_ZERO_DURATION_MS);
  assert.equal(parseSessionDuration('1s'), 1_000, 'positive short durations are not clamped');
  assert.equal(parseSessionDuration('2s'), 2_000, 'positive short durations are not clamped');
  assert.equal(parseSessionDuration('0m'), SESSION_ZERO_DURATION_MS);
  assert.equal(parseSessionDuration('0h'), SESSION_ZERO_DURATION_MS);
  for (const bad of ['', 'browser', 'fixed', '5x', '12', '1d', '1ms', '1w']) {
    assert.throws(() => parseSessionDuration(bad), /session duration/);
  }
});

test('session policy: malformed strings throw', () => {
  for (const bad of ['', 'browser', 'fixed', 'fixed:5x', 'browser+', 'fixed:+5h', 'browser+12', 'x:8h']) {
    assert.throws(() => parseSessionPolicy(bad), undefined, `should throw for "${bad}"`);
  }
  assert.throws(() => parseConfig({ session: 'bogus' }), /session/);
  assert.throws(() => parseConfig({ session: 'browser+12x' }), /session/);
  assert.doesNotThrow(() => parseConfig({ session: 'browser+1h' }));
  assert.doesNotThrow(() => parseConfig({ session: 'fixed:1h' }));
  assert.doesNotThrow(() => parseConfig({ session: '30m' }));
});

// ---------------------------------------------------------------------------
// 2b. refresh policy (REMOTE_AUTH_REFRESH_PLAN §3.2)
// ---------------------------------------------------------------------------

test('parseConfig merges refresh overrides; default is 12h', () => {
  assert.equal(defaultConfig().refresh, '12h');
  assert.equal(parseConfig({}).refresh, '12h');
  assert.equal(parseConfig({ refresh: 'once' }).refresh, 'once');
  assert.equal(parseConfig({ refresh: 'permanent' }).refresh, 'permanent');
  assert.equal(parseConfig({ refresh: '1h' }).refresh, '1h');
  // a config carrying every other field keeps refresh
  const c = parseConfig({ port: 8080, session: 'fixed:4h', refresh: '1d' });
  assert.equal(c.refresh, '1d');
});

test('refresh: every 9-tuple value is accepted; anything else throws with a refresh message', () => {
  for (const v of REFRESH_POLICIES) {
    assert.doesNotThrow(() => parseConfig({ refresh: v }), `should accept "${v}"`);
  }
  assert.throws(() => parseConfig({ refresh: 'bogus' }), /refresh/);
  assert.throws(() => parseConfig({ refresh: '2h' }), /refresh/);
  assert.throws(() => parseConfig({ refresh: '' }), /refresh/);
  assert.throws(() => validateConfig({ ...defaultConfig(), refresh: '1w' }), /refresh/);
  assert.doesNotThrow(() => validateConfig({ ...defaultConfig(), refresh: '10m' }));
});

test('parseRefreshExp maps the 9 policies to expiry timestamps', () => {
  const now = 1_700_000_000_000;
  assert.equal(parseRefreshExp('once', now), 0, 'once never time-expires');
  assert.equal(parseRefreshExp('permanent', now), 0, 'permanent never time-expires');
  assert.equal(parseRefreshExp('10m', now), now + 600_000);
  assert.equal(parseRefreshExp('30m', now), now + 1_800_000);
  assert.equal(parseRefreshExp('1h', now), now + 3_600_000);
  assert.equal(parseRefreshExp('3h', now), now + 10_800_000);
  assert.equal(parseRefreshExp('6h', now), now + 21_600_000);
  assert.equal(parseRefreshExp('12h', now), now + 43_200_000);
  assert.equal(parseRefreshExp('1d', now), now + 86_400_000);
});

// ---------------------------------------------------------------------------
// 2c. tokenLifetime policy (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.1)
// ---------------------------------------------------------------------------

test('tokenLifetime: default is permanent during the testing phase (plan §6)', () => {
  assert.equal(defaultConfig().tokenLifetime, 'permanent');
  assert.equal(parseConfig({}).tokenLifetime, 'permanent');
  assert.equal(parseConfig({ tokenLifetime: 'once' }).tokenLifetime, 'once');
  assert.equal(parseConfig({ tokenLifetime: '12h' }).tokenLifetime, '12h');
});

test('tokenLifetime: every REFRESH_POLICIES value is accepted; anything else throws', () => {
  for (const v of REFRESH_POLICIES) {
    assert.doesNotThrow(() => parseConfig({ tokenLifetime: v }), `should accept "${v}"`);
  }
  assert.throws(() => parseConfig({ tokenLifetime: '1w' }), /tokenLifetime/);
  assert.throws(() => parseConfig({ tokenLifetime: '2h' }), /tokenLifetime/);
  assert.throws(() => validateConfig({ ...defaultConfig(), tokenLifetime: '3w' }), /tokenLifetime/);
  // legal duration-tier values do not throw
  assert.doesNotThrow(() => validateConfig({ ...defaultConfig(), tokenLifetime: '10m' }));
  assert.doesNotThrow(() => validateConfig({ ...defaultConfig(), tokenLifetime: '1d' }));
});

test('parseTokenLifetimeExp maps duration tiers to absolute expiry; once/permanent -> 0', () => {
  const t = 1_700_000_000_000;
  assert.equal(parseTokenLifetimeExp('10m', t), t + 600_000);
  assert.equal(parseTokenLifetimeExp('30m', t), t + 1_800_000);
  assert.equal(parseTokenLifetimeExp('1h', t), t + 3_600_000);
  assert.equal(parseTokenLifetimeExp('12h', t), t + 43_200_000);
  assert.equal(parseTokenLifetimeExp('1d', t), t + 86_400_000);
  assert.equal(parseTokenLifetimeExp('permanent', t), 0, 'permanent never auto-rotates');
  assert.equal(parseTokenLifetimeExp('once', t), 0, 'once rotates only on first login');
  // unknown value -> 0 (no scheduled rotation), mirroring parseRefreshExp
  assert.equal(parseTokenLifetimeExp('bogus', t), 0);
});

test('gateway.yml: refresh field round-trips through save/load', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-cfg-'));
  const oldHome = process.env.DSH_HOME;
  try {
    process.env.DSH_HOME = d;
    const cfg = parseConfig({ refresh: '1d' });
    saveGatewayConfigFile(cfg);
    const loaded = loadGatewayConfigFile();
    assert.ok(loaded !== null);
    assert.equal(loaded.refresh, '1d');
  } finally {
    if (oldHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = oldHome;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. weak-iteration rejection (v7 acceptance)
// ---------------------------------------------------------------------------

test('weak iterations: custom passphrase below PBKDF2_ITERATIONS_MIN is refused', () => {
  assert.throws(() => parseConfig({ token: 'mypass', iterations: 99_999 }), /iterations/);
  assert.throws(() => validateConfig({ ...defaultConfig(), token: 'mypass', iterations: 99_999 }), /iterations/);
  assert.throws(() => parseConfig({ token: 'mypass', iterations: 0 }), /iterations/);
});

test('weak iterations: token:"auto" may use low iterations; boundary PBKDF2_ITERATIONS_MIN is legal', () => {
  assert.doesNotThrow(() => parseConfig({ token: 'auto', iterations: 1000 }));
  assert.doesNotThrow(() => validateConfig({ ...defaultConfig(), token: 'auto', iterations: 1 }));
  assert.doesNotThrow(() => parseConfig({ token: 'auto', iterations: 0 }));
  // >= PBKDF2_ITERATIONS_MIN with a custom token is legal (v9: MIN raised to 300k)
  assert.doesNotThrow(() => parseConfig({ token: 'mypass', iterations: PBKDF2_ITERATIONS_MIN }));
  assert.doesNotThrow(() => parseConfig({ token: 'mypass', iterations: 300_000 }));
  assert.doesNotThrow(() => parseConfig({ token: 'mypass', iterations: 1_000_000 }));
  // default token 'auto' always passes regardless of provided iterations
  assert.doesNotThrow(() => parseConfig({ token: 'auto', iterations: 500 }));
});

// ---------------------------------------------------------------------------
// 3b. effectiveIterations (v9 D25: random-token mode -> TOKEN tier)
// ---------------------------------------------------------------------------

test('effectiveIterations: random-token mode (token:"auto") -> TOKEN tier (100k)', () => {
  assert.equal(effectiveIterations(defaultConfig()), PBKDF2_ITERATIONS_TOKEN);
  assert.equal(effectiveIterations(parseConfig({})), PBKDF2_ITERATIONS_TOKEN);
  // even an explicitly configured high iterations value is ignored in
  // random-token mode — the 32B random token has no dictionary attack surface
  assert.equal(effectiveIterations(parseConfig({ token: 'auto', iterations: 1_000_000 })), PBKDF2_ITERATIONS_TOKEN);
  assert.equal(effectiveIterations(parseConfig({ token: 'auto', iterations: 0 })), PBKDF2_ITERATIONS_TOKEN);
});

test('effectiveIterations: custom passphrase -> configured cfg.iterations', () => {
  assert.equal(effectiveIterations({ ...defaultConfig(), token: 'mypass' }), PBKDF2_ITERATIONS_DEFAULT);
  assert.equal(effectiveIterations(parseConfig({ token: 'mypass', iterations: 400_000 })), 400_000);
  assert.equal(
    effectiveIterations(parseConfig({ token: 'mypass', iterations: PBKDF2_ITERATIONS_MIN })),
    PBKDF2_ITERATIONS_MIN,
  );
  assert.equal(effectiveIterations(parseConfig({ token: 'mypass', iterations: 1_000_000 })), 1_000_000);
});

test('isRandomToken: auto and materialised b64-32B shapes are random-token mode; passphrases are not', () => {
  const b64Token = 'A'.repeat(43) + '='; // the exact shape b64(randomBytes(32)) produces on disk
  assert.equal(isRandomToken('auto'), true);
  assert.equal(isRandomToken(b64Token), true);
  // genuine custom passphrases stay custom-passphrase mode
  assert.equal(isRandomToken('mypass'), false);
  assert.equal(isRandomToken(''), false);
  assert.equal(isRandomToken('123456'), false);
  // near-misses of the materialised shape: content length, padding, tail char
  assert.equal(isRandomToken('A'.repeat(43)), false, 'missing trailing = padding');
  assert.equal(isRandomToken('A'.repeat(44) + '='), false, '44 content chars is not a b64-32B token');
  assert.equal(isRandomToken('A'.repeat(42) + '=='), false, '== padding is not the b64-32B form');
  assert.equal(isRandomToken('A'.repeat(43) + '/'), false, 'padding must be the = char');
});

test('effectiveIterations: materialised b64-32B token -> TOKEN tier, ignoring cfg.iterations (M1)', () => {
  const b64Token = 'A'.repeat(43) + '=';
  assert.equal(
    effectiveIterations({ ...defaultConfig(), token: b64Token, iterations: PBKDF2_ITERATIONS_DEFAULT }),
    PBKDF2_ITERATIONS_TOKEN,
  );
  assert.equal(
    effectiveIterations({ ...defaultConfig(), token: b64Token, iterations: 100_000 }),
    PBKDF2_ITERATIONS_TOKEN,
  );
  assert.equal(
    effectiveIterations({ ...defaultConfig(), token: b64Token, iterations: 0 }),
    PBKDF2_ITERATIONS_TOKEN,
  );
});

test('validateConfig: poison config (materialised token + low iterations) is legal; passphrase floor intact (M2)', () => {
  const b64Token = 'A'.repeat(43) + '='; // gates the toxic restart path
  // a hand-written token:auto config that bootstrap materialised keeps its low
  // iterations value next to the b64 token — a restart must not refuse it
  assert.doesNotThrow(() => validateConfig({ ...defaultConfig(), token: b64Token, iterations: 100_000 }));
  assert.doesNotThrow(() => validateConfig({ ...defaultConfig(), token: b64Token, iterations: 1 }));
  assert.doesNotThrow(() => parseConfig({ token: b64Token, iterations: 100_000 }));
  assert.doesNotThrow(() => parseConfig({ token: b64Token, iterations: 1 }));
  // genuine custom passphrases below PBKDF2_ITERATIONS_MIN are still refused
  assert.throws(() => parseConfig({ token: 'mypass', iterations: 100_000 }), /iterations/);
  assert.throws(() => validateConfig({ ...defaultConfig(), token: 'mypass', iterations: 0 }), /iterations/);
  assert.throws(() => parseConfig({ token: 'mypass', iterations: PBKDF2_ITERATIONS_MIN - 1 }), /iterations/);
  assert.doesNotThrow(() => parseConfig({ token: 'mypass', iterations: PBKDF2_ITERATIONS_MIN }));
});

// ---------------------------------------------------------------------------
// 4. crypto decision matrix (v7 D1)
// ---------------------------------------------------------------------------

test('crypto decision matrix: auto yields only to a real tls:path', () => {
  const cases = [
    [{ crypto: 'off' }, false],
    [{ crypto: 'on' }, true],
    [{ crypto: 'auto', tls: 'off' }, true],
    [{ crypto: 'auto', tls: 'auto' }, true],
    [{ crypto: 'auto', tls: '/etc/ssl/gateway.pem' }, false],
    [{ crypto: 'off', tls: 'off' }, false],
    [{ crypto: 'off', tls: 'auto' }, false],
    [{ crypto: 'on', tls: '/etc/ssl/gateway.pem' }, true],
  ];
  for (const [raw, expected] of cases) {
    assert.equal(cryptoEnabled(parseConfig(raw)), expected, JSON.stringify(raw));
  }
  // default (auto + tls off) keeps self-encryption on
  assert.equal(cryptoEnabled(defaultConfig()), true);
});

// ---------------------------------------------------------------------------
// 5. redundant double-layer rejection
// ---------------------------------------------------------------------------

test('crypto:off with a real tls:<path> is rejected as redundant', () => {
  assert.throws(() => parseConfig({ crypto: 'off', tls: '/etc/ssl/cert.pem' }), /redundant/);
  assert.throws(
    () => validateConfig({ ...defaultConfig(), crypto: 'off', tls: '/etc/ssl/cert.pem' }),
    /redundant/,
  );
  // crypto:on with a real cert is fine (explicit double-layer opt-in)
  assert.doesNotThrow(() => parseConfig({ crypto: 'on', tls: '/etc/ssl/cert.pem' }));
  // crypto:off with tls:auto is allowed (explicit downgrade, no double layer)
  assert.doesNotThrow(() => parseConfig({ crypto: 'off', tls: 'auto' }));
});

test('tls value must be off|auto|non-empty path', () => {
  assert.throws(() => parseConfig({ tls: '' }), /tls/);
  assert.throws(() => validateConfig({ ...defaultConfig(), tls: '   ' }), /tls/);
  assert.doesNotThrow(() => parseConfig({ tls: 'auto' }));
  assert.doesNotThrow(() => parseConfig({ tls: 'C:\\certs\\bundle.pem' }));
});

// ---------------------------------------------------------------------------
// 6. paddingBytes
// ---------------------------------------------------------------------------

test('paddingBytes: off -> 0, 4k -> 4096, 16k -> 16384', () => {
  assert.equal(paddingBytes(parseConfig({ padding: 'off' })), 0);
  assert.equal(paddingBytes(parseConfig({ padding: '4k' })), 4096);
  assert.equal(paddingBytes(parseConfig({ padding: '16k' })), 16384);
  assert.equal(paddingBytes(defaultConfig()), 0);
  assert.throws(() => parseConfig({ padding: '8k' }), /padding/);
  assert.throws(() => parseConfig({ padding: '4096' }), /padding/);
});

// ---------------------------------------------------------------------------
// 7. gateway.yml read/write round-trip (DSH_HOME)
// ---------------------------------------------------------------------------

test('profileDir/gatewayConfigPath honour DSH_HOME', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-cfg-'));
  const oldHome = process.env.DSH_HOME;
  try {
    process.env.DSH_HOME = d;
    assert.equal(profileDir(), path.join(d, 'profiles', 'web'));
    assert.equal(gatewayConfigPath(), path.join(d, 'profiles', 'web', 'gateway.yml'));
  } finally {
    if (oldHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = oldHome;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

test('gateway.yml: no file -> null', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-cfg-'));
  const oldHome = process.env.DSH_HOME;
  try {
    process.env.DSH_HOME = d;
    assert.equal(loadGatewayConfigFile(), null);
  } finally {
    if (oldHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = oldHome;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

test('gateway.yml: save -> load round-trips every field of defaultConfig()', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-cfg-'));
  const oldHome = process.env.DSH_HOME;
  try {
    process.env.DSH_HOME = d;
    const cfg = defaultConfig();
    saveGatewayConfigFile(cfg);
    const loaded = loadGatewayConfigFile();
    assert.ok(loaded !== null, 'load returned null');
    // behaviour assertion over the fields defaultConfig() currently has
    for (const [k, v] of Object.entries(cfg)) {
      assert.deepEqual(loaded[k], v, `field "${k}" did not round-trip`);
    }
    // and the loaded file parses cleanly again
    assert.doesNotThrow(() => validateConfig(loaded));
  } finally {
    if (oldHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = oldHome;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

test('gateway.yml: modified config (incl. controlPort, crypto:off, padding) round-trips', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-cfg-'));
  const oldHome = process.env.DSH_HOME;
  try {
    process.env.DSH_HOME = d;
    const cfg = parseConfig({
      port: 4567,
      crypto: 'off',
      tls: 'off',
      padding: '4k',
      session: 'fixed:2h',
      token: 'mypass',
      iterations: 600_000,
      controlPort: 4000,
      allowIps: ['127.0.0.1'],
      knownProxy: ['10.0.0.1'],
    });
    saveGatewayConfigFile(cfg);
    const loaded = loadGatewayConfigFile();
    assert.ok(loaded !== null);
    assert.equal(loaded.port, 4567);
    assert.equal(loaded.crypto, 'off');
    assert.equal(loaded.padding, '4k');
    assert.equal(loaded.session, 'fixed:2h');
    assert.equal(loaded.controlPort, 4000);
    assert.deepEqual(loaded.allowIps, ['127.0.0.1']);
    assert.deepEqual(loaded.knownProxy, ['10.0.0.1']);
    assert.equal(cryptoEnabled(loaded), false);
  } finally {
    if (oldHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = oldHome;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

test('gateway.yml: file with no gateway section -> null; invalid YAML -> throws', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-cfg-'));
  const oldHome = process.env.DSH_HOME;
  try {
    process.env.DSH_HOME = d;
    fs.mkdirSync(profileDir(), { recursive: true });
    fs.writeFileSync(gatewayConfigPath(), 'other: 1\nlist: [a, b]\n', 'utf8');
    assert.equal(loadGatewayConfigFile(), null);

    fs.writeFileSync(gatewayConfigPath(), 'gateway: [unclosed\n  : yaml', 'utf8');
    assert.throws(() => loadGatewayConfigFile());
  } finally {
    if (oldHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = oldHome;
    fs.rmSync(d, { recursive: true, force: true });
  }
});
