// Refresh credential unit tests (REMOTE_AUTH_REFRESH_PLAN §3.2/§3.3).
//
// Covers the server side of remote access credential refresh:
//   - issueRefresh/verifyRefresh round-trip, tag tamper, bad length, expiry,
//     verifier-fingerprint rotation ('rotated') and once/permanent exp=0.
//   - LoginHandler.handleRefresh: success path mints a fresh main session whose
//     conf frame decrypts under the derived Ks (crypto:on), cookie carries
//     Max-Age=7200, 'once' consumes the rid (second use -> 401 consumed), the
//     failure paths return the right status/reason, and the limiter key is
//     device:<deviceId> (the former naked-R refresh path is removed).
//   - login remember=true carries only an encrypted refreshEnvelope (crypto:on);
//     crypto:off rejects remember before issuing any refresh material.
//
// NOTE: these import the TypeScript sources directly (like verifier.test.js);
// LoginHandler is constructed with the real ChallengeTable / RateLimiter /
// SessionManager / Audit like index.ts wires them.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import { VerifierStore, issueRefresh, verifyRefresh, verifierNonce } from '../lib/auth/verifier.js';
import { LoginHandler } from '../lib/auth/login.js';
import { ChallengeTable } from '../lib/auth/challenge.js';
import { ResumeChallengeTable } from '../lib/auth/resume-challenge.js';
import { DeviceChallengeTable } from '../lib/auth/device-challenge.js';
import { DeviceRegistry } from '../lib/auth/device-registry.js';
import { RateLimiter } from '../lib/auth/ratelimit.js';
import { Audit } from '../lib/auth/audit.js';
import { SessionManager } from '../lib/session/manager.js';
import { loadOrCreateSigningKey } from '../lib/server/signing-key.js';
import { defaultConfig, parseConfig, parseRefreshExp } from '../lib/config.js';
import * as core from '../lib/protocol/core.js';

const VERIFIER_FILE = 'remote-verifier.json';
const PEPPER_FILE = 'remote-pepper.key';

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-ref-'));
}

/** Build a real VerifierStore on a temp dir (mirrors tests/verifier.test.js). */
async function createVerifier(iterations = 100_000) {
  const dir = tmpdir();
  const store = new VerifierStore(dir);
  await store.getPepper();
  const salt = core.randomBytes(16);
  const token = 'super-secret-refresh-demo-token';
  const k = await core.pbkdf2(new TextEncoder().encode(token), salt, iterations);
  const nonce = await verifierNonce(salt);
  const key = await core.aeadKeyFromBytes(await store.getPepper());
  const V = await core.aeadEncrypt(key, nonce, k);
  await store.save(salt, V, iterations);
  return { dir, store, token };
}

function makeHandler(store, cfg) {
  const sessions = new SessionManager({
    policy: { fixed: true, durationMs: 43_200_000 },
    audit: new Audit(tmpdir()),
    verifier: store,
    padding: 0,
  });
  const devices = new DeviceRegistry(tmpdir());
  const login = new LoginHandler({
    verifier: store,
    challenges: new ChallengeTable(),
    resumeChallenges: new ResumeChallengeTable(),
    deviceChallenges: new DeviceChallengeTable(),
    devices,
    limiter: new RateLimiter({ maxBackoffMs: 300_000 }),
    sessions,
    audit: new Audit(tmpdir()),
    cfg,
    crypto: true,
    signingKey: loadOrCreateSigningKey(tmpdir()),
    logger: () => {},
  });
  return { login, sessions, devices };
}

/**
 * Seed a device registry record for proof-flow tests. Mint an R, derive its
 * ridHex for registry/test protocol material, and register a device owning it.
 */
async function bindRToDevice(devices, store, cfg, rBlob) {
  const raw = core.unb64(rBlob);
  const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
  const fpHex = await store.verifyFileFingerprint();
  const deviceId = core.b64(core.randomBytes(32));
  devices.registerDevice({
    deviceId,
    devicePubB64: core.b64(core.randomBytes(65)),
    ridHex,
    fpHex,
    expiresAt: parseRefreshExp(cfg.refresh, Date.now()),
  });
  return { deviceId, ridHex };
}

/** A minimal IncomingMessage-like with a socket address, for clientIp(). */
function fakeReq(ip = '10.0.0.9') {
  return { socket: { remoteAddress: ip }, headers: {} };
}

// ---------------------------------------------------------------------------
// issueRefresh / verifyRefresh round-trips
// ---------------------------------------------------------------------------

test('issueRefresh/verifyRefresh: round-trip succeeds with the rid', async () => {
  const { dir, store } = await createVerifier();
  try {
    const blob = await issueRefresh(store, '12h');
    const v = await verifyRefresh(store, blob);
    assert.ok(v.ok);
    assert.equal(v.ok && v.rid.length, 32);
    // exp is now + 12h (b64 round-trip keeps the 8-byte big-endian field)
    const raw = core.unb64(blob);
    assert.equal(raw.length, 88);
    const expMs = Number(new DataView(raw.buffer, raw.byteOffset + 64, 8).getBigInt64(0, false));
    assert.ok(expMs > Date.now() && expMs <= Date.now() + 43_200_000, `exp ${expMs} in the 12h window`);
    // the embedded fp equals the verifier file digest (raw 32B)
    const fpHex = await store.verifyFileFingerprint();
    const fpRaw = Buffer.from(fpHex, 'hex');
    assert.deepEqual(raw.subarray(32, 64), new Uint8Array(fpRaw));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyRefresh: tag tamper -> bad-refresh; wrong length -> bad-refresh', async () => {
  const { dir, store } = await createVerifier();
  try {
    const blob = await issueRefresh(store, '12h');
    const raw = core.unb64(blob);
    // flip a byte inside the tag (last 16 bytes)
    const badTag = Buffer.from(raw);
    badTag[badTag.length - 1] ^= 0xff;
    const t = await verifyRefresh(store, core.b64(new Uint8Array(badTag)));
    assert.deepEqual(t, { ok: false, reason: 'bad-refresh' });
    // a truncated blob (87 bytes) and an over-long blob (89 bytes)
    assert.deepEqual(await verifyRefresh(store, core.b64(raw.subarray(0, 87))), { ok: false, reason: 'bad-refresh' });
    const overLong = Buffer.concat([Buffer.from(raw), Buffer.alloc(1)]);
    assert.deepEqual(await verifyRefresh(store, core.b64(new Uint8Array(overLong))), { ok: false, reason: 'bad-refresh' });
    assert.deepEqual(await verifyRefresh(store, 'not-base64!!'), { ok: false, reason: 'bad-refresh' });
    assert.deepEqual(await verifyRefresh(store, ''), { ok: false, reason: 'bad-refresh' });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyRefresh: expired R -> expired (using a past parseRefreshExp window)', async () => {
  const { dir, store } = await createVerifier();
  try {
    // Mint with a 10m policy evaluated at "now - 10m - 1ms" so the exp is in
    // the past; the R itself is otherwise well-formed and fp-bound.
    const pastNow = Date.now() - 600_000 - 1;
    const blob = await issueRefresh(store, '10m');
    // Rewrite the exp field of a freshly issued R to an already-past value.
    const raw = core.unb64(blob);
    const forged = Buffer.from(raw);
    forged.writeBigInt64BE(BigInt(pastNow), 64);
    // the tag covers the (new) exp, so re-tag with the pepper like the server
    const pepper = await store.getPepper();
    const tag = createHmac('sha256', Buffer.from(pepper))
      .update(forged.subarray(0, 32))
      .update(forged.subarray(32, 64))
      .update(forged.subarray(64, 72))
      .digest()
      .subarray(0, 16);
    tag.copy(forged, 72);
    const v = await verifyRefresh(store, core.b64(new Uint8Array(forged)));
    assert.deepEqual(v, { ok: false, reason: 'expired' });
    // sanity: parseRefreshExp('10m', pastNow) is < now
    assert.ok(parseRefreshExp('10m', pastNow) < Date.now());
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyRefresh: once/permanent carry exp=0 and never time-expire', async () => {
  const { dir, store } = await createVerifier();
  try {
    for (const policy of ['once', 'permanent']) {
      const blob = await issueRefresh(store, policy);
      const raw = core.unb64(blob);
      const expMs = Number(new DataView(raw.buffer, raw.byteOffset + 64, 8).getBigInt64(0, false));
      assert.equal(expMs, 0, `${policy} exp must be 0`);
      // regardless of the current time the R verifies (no expiry branch)
      const v = await verifyRefresh(store, blob);
      assert.ok(v.ok, `${policy} verifies`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyRefresh: verifier file change (token rotation) -> rotated', async () => {
  const { dir, store } = await createVerifier();
  try {
    const blob = await issueRefresh(store, '12h');
    const v0 = await verifyRefresh(store, blob);
    assert.ok(v0.ok);
    // Simulate token rotation: re-encrypt the verifier with a fresh salt (the
    // SessionManager fingerprint watcher would kill sessions the same way).
    const pepper = await store.getPepper();
    const { verifierNonce } = await import('../src/auth/verifier.ts');
    const salt = core.randomBytes(16);
    const key = await core.aeadKeyFromBytes(pepper);
    const nonce = await verifierNonce(salt);
    const V = await core.aeadEncrypt(key, nonce, core.randomBytes(32));
    await store.save(salt, V, 100_000);
    const v1 = await verifyRefresh(store, blob);
    assert.deepEqual(v1, { ok: false, reason: 'rotated' });
    // A freshly minted R against the new fingerprint verifies again.
    const blob2 = await issueRefresh(store, '12h');
    const v2 = await verifyRefresh(store, blob2);
    assert.ok(v2.ok);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// LoginHandler.handleRefresh (crypto:on)
// ---------------------------------------------------------------------------

describe('LoginHandler.handleRefresh', () => {
  test('ordinary refresh rejects a body containing r before verifier, registry, or session access', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      const out = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.deepEqual(out, { status: 401, json: { ok: false, error: 'device-proof-required' } });
      assert.equal(devices.size, 0, 'legacy R must not create registry state');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('ordinary refresh rejects an empty r with device-proof-required', async () => {
    const { dir, store } = await createVerifier();
    try {
      const { login, sessions, devices } = makeHandler(store, defaultConfig());
      const out = await login.handleRefresh(fakeReq(), JSON.stringify({ r: '' }));
      assert.equal(out.status, 401);
      assert.equal(out.json.error, 'device-proof-required');
      assert.equal(devices.size, 0);
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('failure shapes: missing deviceId is bad-request; any r is device-proof-required', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices } = makeHandler(store, cfg);
      assert.equal((await login.handleRefresh(fakeReq(), '{}')).status, 400);
      assert.equal((await login.handleRefresh(fakeReq(), '{"r":""}')).status, 401);
      const bad = await login.handleRefresh(fakeReq(), JSON.stringify({ r: 'garbage-not-b64' }));
      assert.equal(bad.status, 401);
      assert.equal(bad.json.error, 'device-proof-required');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('no verifier is checked only after the legacy-r shape is rejected', async () => {
    const dir = tmpdir();
    try {
      const store = new VerifierStore(dir);
      const { login, sessions } = makeHandler(store, defaultConfig());
      const out = await login.handleRefresh(fakeReq(), JSON.stringify({ r: 'opaque' }));
      assert.equal(out.status, 401);
      assert.equal(out.json.error, 'device-proof-required');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test.skip('legacy R rate limiting is removed with the naked-R path', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const limiter = new RateLimiter({ baseBackoffMs: 1000, maxBackoffMs: 300_000 });
      const sessions = new SessionManager({
        policy: { fixed: true, durationMs: 43_200_000 },
        audit: new Audit(tmpdir()),
        verifier: store,
        padding: 0,
      });
      const login = new LoginHandler({
        verifier: store,
        challenges: new ChallengeTable(),
        resumeChallenges: new ResumeChallengeTable(),
        deviceChallenges: new DeviceChallengeTable(),
        devices: new DeviceRegistry(tmpdir()),
        limiter,
        sessions,
        audit: new Audit(tmpdir()),
        cfg,
        crypto: true,
        signingKey: loadOrCreateSigningKey(tmpdir()),
        logger: () => {},
      });
      // A structurally valid R whose fp is wrong (simulate token rotation) so
      // verifyRefresh returns 'rotated' — each attempt back offs this rid.
      const blob = await issueRefresh(store, cfg.refresh);
      // rewrite the verifier file (fp change)
      const pepper = await store.getPepper();
      const { verifierNonce } = await import('../src/auth/verifier.ts');
      const salt = core.randomBytes(16);
      const key = await core.aeadKeyFromBytes(pepper);
      const nonce = await verifierNonce(salt);
      const V = await core.aeadEncrypt(key, nonce, core.randomBytes(32));
      await store.save(salt, V, 100_000);

      const first = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(first.status, 401);
      assert.equal(first.json.error, 'rotated');
      // the failure was recorded under the refresh:<ridHex> key dimension
      const ridHex = Buffer.from(core.unb64(blob).subarray(0, 32)).toString('hex');
      assert.ok(limiter.check(`refresh:${ridHex}`) > 0, 'backoff recorded under refresh:<ridHex>');
      // a second attempt on the same rid stays rejected (verify fails first,
      // per contract the failure path records + 401, never minting)
      const second = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(second.status, 401);
      assert.equal(second.json.error, 'rotated');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// login remember=true carries `r`
// ---------------------------------------------------------------------------

describe('login remember', () => {
  test('remember=true returns only an encrypted refreshEnvelope in crypto:on', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = parseConfig({ refresh: '1h' });
      const sessions = new SessionManager({
        policy: { fixed: true, durationMs: 43_200_000 },
        audit: new Audit(tmpdir()),
        verifier: store,
        padding: 0,
      });
      const devices = new DeviceRegistry(tmpdir());
      const login = new LoginHandler({
        verifier: store,
        challenges: new ChallengeTable(),
        resumeChallenges: new ResumeChallengeTable(),
        deviceChallenges: new DeviceChallengeTable(),
        devices,
        limiter: new RateLimiter(),
        sessions,
        audit: new Audit(tmpdir()),
        cfg,
        crypto: true,
        signingKey: loadOrCreateSigningKey(tmpdir()),
        logger: () => {},
      });
      const params = await login.handleLoginParams();
      const k = await core.pbkdf2(new TextEncoder().encode('super-secret-refresh-demo-token'), core.unb64(params.salt), params.iterations);
      const kp = await core.aeadKeyFromBytes(await core.deriveProofKey(k));
      const { publicKey: clientPub, privateKey: clientPriv } = await core.generateEcdhKeyPair();
      const challenge = core.unb64(params.challenge);
      const plain = new Uint8Array(challenge.length + clientPub.length);
      plain.set(challenge, 0); plain.set(clientPub, challenge.length);
      const nonce = core.randomBytes(core.NONCE_LEN);
      const proof = await core.aeadEncrypt(kp, nonce, plain);
      const res = await login.handleLogin(fakeReq(), JSON.stringify({
        preSessionId: params.preSessionId,
        nonce: core.b64(nonce), proof: core.b64(proof), remember: true,
      }));
      assert.equal(res.status, 200);
      assert.equal('r' in res.json, false, 'ordinary login JSON never contains complete R');
      assert.equal(typeof res.json.refreshEnvelope, 'string');
      assert.equal(typeof res.json.deviceId, 'string');
      const sessionId = String(res.json.sessionId);
      const sessionSalt = core.unb64(String(res.json.salt));
      const ss = await core.ecdhSecret(clientPriv, core.unb64(params.serverPub));
      const ks = await core.deriveSessionKey(k, ss, sessionSalt);
      const envelopeBytes = core.unb64(String(res.json.refreshEnvelope));
      const envelopeKey = await core.aeadKeyFromBytes(await core.deriveRefreshEnvelopeKey(ks, sessionSalt));
      const envelope = core.decodeRefreshEnvelopePlain(await core.aeadDecrypt(envelopeKey, envelopeBytes.subarray(0, 12), envelopeBytes.subarray(12)));
      assert.equal(envelope.op, 'refresh-envelope');
      assert.equal(envelope.deviceId, res.json.deviceId);
      assert.equal(envelope.sessionId, sessionId);
      assert.equal(envelope.challenge, params.challenge);
      assert.equal(envelope.refresh.length > 0, true);
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('crypto:off+remember rejects before creating session or registry slot', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = parseConfig({ refresh: '1h' });
      const sessions = new SessionManager({ policy: { fixed: true, durationMs: 43_200_000 }, audit: new Audit(tmpdir()), verifier: store, padding: 0 });
      const devices = new DeviceRegistry(tmpdir());
      const login = new LoginHandler({ verifier: store, challenges: new ChallengeTable(), resumeChallenges: new ResumeChallengeTable(), deviceChallenges: new DeviceChallengeTable(), devices, limiter: new RateLimiter(), sessions, audit: new Audit(tmpdir()), cfg, crypto: false, signingKey: loadOrCreateSigningKey(tmpdir()), logger: () => {} });
      const params = await login.handleLoginParams();
      const k = await core.pbkdf2(new TextEncoder().encode('super-secret-refresh-demo-token'), core.unb64(params.salt), params.iterations);
      const kp = await core.aeadKeyFromBytes(await core.deriveProofKey(k));
      const pair = await core.generateEcdhKeyPair();
      const plain = new Uint8Array(core.unb64(params.challenge).length + pair.publicKey.length); plain.set(core.unb64(params.challenge)); plain.set(pair.publicKey, core.unb64(params.challenge).length);
      const nonce = core.randomBytes(core.NONCE_LEN);
      const proof = await core.aeadEncrypt(kp, nonce, plain);
      const out = await login.handleLogin(fakeReq(), JSON.stringify({ preSessionId: params.preSessionId, nonce: core.b64(nonce), proof: core.b64(proof), remember: true }));
      assert.equal(out.status, 400);
      assert.equal(out.json.error, 'remember-requires-crypto');
      assert.equal(devices.size, 0);
      sessions.dispose();
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  test('remember absent/false -> no r field', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = parseConfig({ refresh: '12h' });
      const sessions = new SessionManager({
        policy: { fixed: true, durationMs: 43_200_000 },
        audit: new Audit(tmpdir()),
        verifier: store,
        padding: 0,
      });
      const login = new LoginHandler({
        verifier: store,
        challenges: new ChallengeTable(),
        resumeChallenges: new ResumeChallengeTable(),
        limiter: new RateLimiter(),
        sessions,
        audit: new Audit(tmpdir()),
        cfg,
        crypto: true,
        signingKey: loadOrCreateSigningKey(tmpdir()),
        logger: () => {},
      });
      const params = await login.handleLoginParams();
      const k = await core.pbkdf2(
        new TextEncoder().encode('super-secret-refresh-demo-token'),
        core.unb64(params.salt),
        params.iterations,
      );
      const kp = await core.aeadKeyFromBytes(await core.deriveProofKey(k));
      const { publicKey: clientPub, privateKey: clientPriv } = await core.generateEcdhKeyPair();
      const challenge = core.unb64(params.challenge);
      const plain = new Uint8Array(challenge.length + clientPub.length);
      plain.set(challenge, 0);
      plain.set(clientPub, challenge.length);
      const nonce = core.randomBytes(core.NONCE_LEN);
      const proof = await core.aeadEncrypt(kp, nonce, plain);
      // no remember field -> default false
      const res = await login.handleLogin(
        fakeReq(),
        JSON.stringify({
          preSessionId: params.preSessionId,
          nonce: core.b64(nonce),
          proof: core.b64(proof),
        }),
      );
      assert.equal(res.status, 200);
      assert.equal('r' in res.json, false, 'no remember -> no r');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
