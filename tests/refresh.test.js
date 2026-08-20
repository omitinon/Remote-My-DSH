// Refresh credential unit tests (REMOTE_AUTH_REFRESH_PLAN §3.2/§3.3).
//
// Covers the server side of remote access credential refresh:
//   - issueRefresh/verifyRefresh round-trip, tag tamper, bad length, expiry,
//     verifier-fingerprint rotation ('rotated') and once/permanent exp=0.
//   - LoginHandler.handleRefresh: success path mints a fresh main session whose
//     conf frame decrypts under the derived Ks (crypto:on), cookie carries
//     Max-Age=7200, 'once' consumes the rid (second use -> 401 consumed), the
//     failure paths return the right status/reason, and the limiter key is
//     refresh:<ridHex>.
//   - login remember=true carries `r` in the response (crypto:on and off).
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
    logger: () => {},
  });
  return { login, sessions, devices };
}

/**
 * Device-bind an R so the legacy/anonymous refresh path (①) can pass the
 * device gate. Mint an R, derive its ridHex, and register a device owning it.
 */
async function bindRToDevice(devices, store, cfg, rBlob) {
  const raw = core.unb64(rBlob);
  const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
  const fpHex = await store.verifyFileFingerprint();
  const deviceId = core.b64(core.randomBytes(16)).replace(/[^a-zA-Z0-9]/g, '').slice(0, 24);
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
  test('success: mints a fresh main session; conf frame decrypts under derived Ks; cookie Max-Age=7200', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig(); // refresh: '12h'
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      await bindRToDevice(devices, store, cfg, blob);
      const out = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(out.status, 200);
      assert.equal(out.json.ok, true);
      assert.equal(out.json.cryptoOff, false);
      assert.ok(typeof out.json.sessionId === 'string' && out.json.sessionId.length > 0);
      // salt = serverRandom; Ks = deriveRefreshKey(rid, serverRandom)
      const rid = core.unb64(blob).subarray(0, 32);
      const ks = await core.deriveRefreshKey(rid, core.unb64(String(out.json.salt)));
      const dirs = await core.deriveDirectionKeys(ks);
      const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
      const conf = await core.decodeFrame(s2cKey, core.unb64(String(out.json.frame)));
      assert.equal(conf.dir, core.DIR_S2C);
      const p = core.parsePayload(conf.payload);
      assert.equal(p.t, 'conf');
      assert.equal(p.sessionId, out.json.sessionId);
      // the new session is a main session (parentId null) registered in the manager
      const sess = sessions.get(String(out.json.sessionId));
      assert.ok(sess, 'refreshed session registered');
      assert.equal(sess.parentId, null, 'refresh mints a main session, not a child');
      // cookie carries Max-Age=7200 like login/resume
      assert.ok(out.setCookie, 'setCookie present');
      assert.match(out.setCookie, /Max-Age=7200/);
      assert.match(out.setCookie, /HttpOnly/);
      // ttlMs is positive and bounded by the session policy
      assert.ok(Number(out.json.ttlMs) > 0 && Number(out.json.ttlMs) <= 43_200_000);
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refresh 'once': first use mints a session, second use -> 401 consumed", async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = parseConfig({ refresh: 'once' });
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      await bindRToDevice(devices, store, cfg, blob);
      const first = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(first.status, 200);
      const second = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(second.status, 401);
      assert.equal(second.json.error, 'consumed');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refresh 'permanent': a refresh rotates the R — the old R dies, the returned NEW R keeps working", async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = parseConfig({ refresh: 'permanent' });
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      await bindRToDevice(devices, store, cfg, blob);
      // First use succeeds and returns a NEW R (rotation, REMOTE_PASSIVE_MITM_PLAN §5.4).
      const first = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(first.status, 200);
      assert.ok(typeof first.json.r === 'string' && first.json.r.length > 0, 'response carries the rotated R');
      assert.notEqual(first.json.r, blob, 'the R is rotated, not echoed');
      // The old R is consumed/revoked — a replay of it is refused.
      const replay = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(replay.status, 401);
      assert.ok(
        replay.json.error === 'consumed' || replay.json.error === 'R_NO_DEVICE',
        `old R refused after rotation (got ${replay.json.error})`,
      );
      // The NEW R (same device) keeps working — device-bound rotation.
      const newR = String(first.json.r);
      await bindRToDevice(devices, store, cfg, newR);
      const again = await login.handleRefresh(fakeReq(), JSON.stringify({ r: newR }));
      assert.equal(again.status, 200, 'rotated R works on the same device');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('failures: missing/empty r -> 400; tampered R -> 401 bad-refresh', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions } = makeHandler(store, cfg);
      assert.equal((await login.handleRefresh(fakeReq(), '{}')).status, 400);
      assert.equal((await login.handleRefresh(fakeReq(), '{"r":""}')).status, 400);
      const bad = await login.handleRefresh(fakeReq(), JSON.stringify({ r: 'garbage-not-b64' }));
      assert.equal(bad.status, 401);
      assert.equal(bad.json.error, 'bad-refresh');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('no verifier -> 401 no-verifier (never mints)', async () => {
    const dir = tmpdir();
    try {
      const store = new VerifierStore(dir); // empty dir: no verifier file
      const cfg = defaultConfig();
      const { login, sessions } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh); // pepper-only mint works
      const out = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(out.status, 401);
      assert.equal(out.json.error, 'no-verifier');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('repeated failures on one R back off under the refresh:<ridHex> key', async () => {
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
  test('remember=true adds r to the login body (crypto:on and off)', async () => {
    for (const crypto of [true, false]) {
      const { dir, store } = await createVerifier();
      try {
        const cfg = parseConfig({ refresh: '1h' });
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
          limiter: new RateLimiter(),
          sessions,
          audit: new Audit(tmpdir()),
          cfg,
          crypto,
          logger: () => {},
        });
        // Drive a real login: params -> proof -> POST (mirrors transport.ts).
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
        const res = await login.handleLogin(
          fakeReq(),
          JSON.stringify({
            preSessionId: params.preSessionId,
            nonce: core.b64(nonce),
            proof: core.b64(proof),
            remember: true,
          }),
        );
        assert.equal(res.status, 200, `crypto:${crypto} login ok`);
        assert.equal(res.json.ok, true);
        assert.ok(typeof res.json.r === 'string' && res.json.r.length > 0, 'login response carries r');
        // and the R verifies against the same verifier
        const v = await verifyRefresh(store, String(res.json.r));
        assert.ok(v.ok);
        assert.equal(res.json.cryptoOff, !crypto, 'cryptoOff reflects the mode');
        sessions.dispose();
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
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
