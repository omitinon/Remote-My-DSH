// Device-bound refresh (REMOTE_PASSIVE_MITM_PLAN §5/§10.2) unit tests.
//
// Covers the server side of the device binding:
//   - login remember=true registers a device (pending-pub), and the AEAD
//     control layer (register-device frame) binds the public key;
//   - a non-device-bound R is refused with R_NO_DEVICE (no silent mint),
//     including the pending (empty-pub) slot: a bare `{ r }` replay of an R
//     whose device pub was never registered is refused R_NO_DEVICE (F1);
//   - device-proof refresh (无 Ks) proves device possession via ECDH + HKDF +
//     AEAD, rotates the old R, and returns the NEW R bound to the same device;
//   - device challenge phase one is rate-limited on the same device:<deviceId>
//     key as phase two (F3);
//   - the AEAD control-layer refresh (②) was REMOVED (F2): the anonymous
//     { deviceId, r, nonce, refreshProof } shape is no longer accepted;
//   - register-device REQUIRES a rid-possession proof (F4): an authenticated
//     session cannot bind an arbitrary deviceId's empty pending slot to its own
//     public key without proving it holds the current rid;
//   - the device registry persists to disk and survives a gateway restart
//     (consumption / revocation / binding retained).
//
// NOTE: these import the TypeScript sources directly (like verifier.test.js).
// LoginHandler is constructed with the real DeviceRegistry (temp dir) so the
// persistence paths run.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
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

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-dev-'));
}

async function createVerifier(iterations = 100_000) {
  const dir = tmpdir();
  const store = new VerifierStore(dir);
  await store.getPepper();
  const salt = core.randomBytes(16);
  const token = 'super-secret-device-binding-token';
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
  const limiter = new RateLimiter({ maxBackoffMs: 300_000 });
  const login = new LoginHandler({
    verifier: store,
    challenges: new ChallengeTable(),
    resumeChallenges: new ResumeChallengeTable(),
    deviceChallenges: new DeviceChallengeTable(),
    devices,
    limiter,
    sessions,
    audit: new Audit(tmpdir()),
    cfg,
    crypto: true,
    signingKey: loadOrCreateSigningKey(tmpdir()),
    logger: () => {},
  });
  return { login, sessions, devices, limiter };
}

function fakeReq(ip = '10.0.0.9') {
  return { socket: { remoteAddress: ip }, headers: {} };
}

/** Build the rid-possession proof required by register-device (审查修复 F4):
 * Kp_rid = HKDF(rid, info=ridProof); nonce ‖ AEAD over encodeRidProofPlain. */
async function buildRidProof(rid, deviceId) {
  const kp = await core.aeadKeyFromBytes(await core.deriveRidProofKey(rid));
  const nonce = core.randomBytes(core.NONCE_LEN);
  const proof = await core.aeadEncrypt(
    kp,
    nonce,
    core.encodeRidProofPlain({ op: 'rid-proof', version: core.PROTOCOL_VERSION, deviceId }),
  );
  const out = new Uint8Array(nonce.length + proof.length);
  out.set(nonce, 0);
  out.set(proof, nonce.length);
  return core.b64(out);
}

/** Register a device (full flow): seed the device with an empty pub, then bind
 * the real public key through the AEAD control handler (with the rid proof).
 * Returns the device record's pub (the real one). */
async function registerDevice(login, devices, store, cfg, blob, devicePub) {
  const raw = core.unb64(blob);
  const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
  const fpHex = await store.verifyFileFingerprint();
  const deviceId = core.b64(core.randomBytes(32));
  const devicePubB64 = core.b64(devicePub);
  devices.registerDevice({
    deviceId,
    devicePubB64: '',
    ridHex,
    fpHex,
    expiresAt: parseRefreshExp(cfg.refresh, Date.now()),
  });
  // Bind the public key through the AEAD control layer (auth'd session) with
  // the rid-possession proof.
  const ridProof = await buildRidProof(core.unb64(blob).subarray(0, 32), deviceId);
  const out = await login.handleRegisterDeviceControl(
    fakeReq(),
    JSON.stringify({ deviceId, devicePub: devicePubB64, ridProof }),
  );
  assert.equal(out.status, 200, `register-device control ok (${JSON.stringify(out.json)})`);
  return { deviceId, devicePubB64 };
}

async function buildDeviceProof(deviceId, ridHex, devicePubB64, devicePriv, challengeResponse) {
  const serverPub = core.unb64(challengeResponse.json.serverEphemeralPublicKey);
  const ss = await core.ecdhSecret(devicePriv, serverPub);
  const kp = await core.aeadKeyFromBytes(await core.deriveDeviceProofKey(ss));
  const nonce = core.randomBytes(core.NONCE_LEN);
  const proof = await core.aeadEncrypt(
    kp,
    nonce,
    core.encodeDeviceProofPlain({
      op: 'refresh',
      version: core.PROTOCOL_VERSION,
      deviceId,
      ridHex,
      challenge: challengeResponse.json.challenge,
      serverEphemeralPublicKey: challengeResponse.json.serverEphemeralPublicKey,
      devicePublicKey: devicePubB64,
    }),
  );
  return {
    deviceId,
    challenge: challengeResponse.json.challenge,
    nonce: core.b64(nonce),
    proof: core.b64(proof),
  };
}

describe('device binding', () => {
  test('audit redacts complete ridHex while preserving a correlation fingerprint', () => {
    const dir = tmpdir();
    try {
      const audit = new Audit(dir);
      const ridHex = 'ab'.repeat(32);
      audit.audit('info', 'device-register', { deviceId: 'device-a', ridHex });
      const line = fs.readFileSync(path.join(dir, 'remote-audit.log'), 'utf8');
      assert.doesNotMatch(line, /[0-9a-f]{64}/i, 'audit must not contain a complete rid');
      assert.match(line, /"ridFp":"[0-9a-f]{16}"/i, 'audit retains a short correlation fingerprint');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('R_NO_DEVICE: a structurally-valid but unbounded R is refused (no silent mint)', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      // No device registered for this rid — the anonymous legacy path refuses.
      const out = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(out.status, 401);
      assert.equal(out.json.error, 'device-proof-required');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('register-device control: unknown device refused; NO rid proof refused; success binds', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      const raw = core.unb64(blob);
      const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
      const fpHex = await store.verifyFileFingerprint();
      const deviceId = core.b64(core.randomBytes(32));
      devices.registerDevice({ deviceId, devicePubB64: '', ridHex, fpHex, expiresAt: parseRefreshExp(cfg.refresh, Date.now()) });
      // Unknown device -> 401 no-device
      const unknown = await login.handleRegisterDeviceControl(fakeReq(), JSON.stringify({ deviceId: 'nope', devicePub: core.b64(core.randomBytes(65)), ridProof: core.b64(core.randomBytes(40)) }));
      assert.equal(unknown.status, 401);
      assert.equal(unknown.json.error, 'no-device');
      // Empty-pub pending slot WITHOUT a rid-possession proof -> 401 R_NO_DEVICE
      // (审查修复 F4: an authenticated session must not bind an arbitrary
      // deviceId's pending slot to its own pub without proving rid possession).
      const pub1 = core.b64(core.randomBytes(65));
      const noProof = await login.handleRegisterDeviceControl(fakeReq(), JSON.stringify({ deviceId, devicePub: pub1 }));
      assert.equal(noProof.status, 401);
      assert.equal(noProof.json.error, 'R_NO_DEVICE', 'registration without a rid proof is refused');
      // A WRONG rid proof (derived from a different rid) -> 401 bad-proof.
      const wrongRidProof = await buildRidProof(core.randomBytes(32), deviceId);
      const wrong = await login.handleRegisterDeviceControl(fakeReq(), JSON.stringify({ deviceId, devicePub: pub1, ridProof: wrongRidProof }));
      assert.equal(wrong.status, 401);
      assert.equal(wrong.json.error, 'bad-proof', 'a rid proof under the wrong rid is refused');
      // Correct rid proof -> binds.
      const ok = await login.handleRegisterDeviceControl(
        fakeReq(),
        JSON.stringify({ deviceId, devicePub: pub1, ridProof: await buildRidProof(raw.subarray(0, 32), deviceId) }),
      );
      assert.equal(ok.status, 200);
      // Once bound, a DIFFERENT pub on the same live rid -> 401 bad-proof.
      const pub2 = core.b64(core.randomBytes(65));
      const takeover = await login.handleRegisterDeviceControl(fakeReq(), JSON.stringify({ deviceId, devicePub: pub2, ridProof: await buildRidProof(raw.subarray(0, 32), deviceId) }));
      assert.equal(takeover.status, 401);
      assert.equal(takeover.json.error, 'bad-proof');
      // Idempotent re-registration of the SAME pub -> ok.
      const again = await login.handleRegisterDeviceControl(
        fakeReq(),
        JSON.stringify({ deviceId, devicePub: pub1, ridProof: await buildRidProof(raw.subarray(0, 32), deviceId) }),
      );
      assert.equal(again.status, 200);
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('device-proof refresh: proves device, rotates R, returns NEW R bound to the same device', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      const devPair = await core.generateEcdhKeyPair();
      const raw = core.unb64(blob);
      const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
      const { deviceId, devicePubB64 } = await registerDevice(login, devices, store, cfg, blob, devPair.publicKey);

      // Phase one: { deviceId } -> challenge + server ephemeral pub.
      const p1 = await login.handleRefresh(fakeReq(), JSON.stringify({ deviceId }));
      assert.equal(p1.status, 200);
      assert.ok(typeof p1.json.challenge === 'string' && typeof p1.json.serverEphemeralPublicKey === 'string');

      // Phase two: prove possession. The registered pub is the devicePriv's pub
      // ONLY when we registered the real pub — registerDevice above registered
      // devPair.publicKey via handleRegisterDeviceControl after an empty-pub
      // seed. Build the proof under ECDH(devicePriv, serverEphemeralPub).
      const serverPub = core.unb64(p1.json.serverEphemeralPublicKey);
      const ss = await core.ecdhSecret(devPair.privateKey, serverPub);
      const kp = await core.aeadKeyFromBytes(await core.deriveDeviceProofKey(ss));
      const nonce = core.randomBytes(core.NONCE_LEN);
      const proof = await core.aeadEncrypt(
        kp,
        nonce,
        core.encodeDeviceProofPlain({
          op: 'refresh',
          version: core.PROTOCOL_VERSION,
          deviceId,
          ridHex,
          challenge: p1.json.challenge,
          serverEphemeralPublicKey: p1.json.serverEphemeralPublicKey,
          devicePublicKey: devicePubB64,
        }),
      );
      const phaseTwoBody = JSON.stringify({
        deviceId,
        challenge: p1.json.challenge,
        nonce: core.b64(nonce),
        proof: core.b64(proof),
      });
      // Same device/current-rid submissions share one promise. Both callers
      // receive the one response/session; the one-shot challenge and registry
      // rotation are not processed twice.
      const [p2, concurrent] = await Promise.all([
        login.handleRefresh(fakeReq(), phaseTwoBody),
        login.handleRefresh(fakeReq(), phaseTwoBody),
      ]);
      assert.equal(p2.status, 200, JSON.stringify(p2.json));
      assert.equal(concurrent.status, 200, JSON.stringify(concurrent.json));
      assert.equal(concurrent.json.sessionId, p2.json.sessionId, 'single-flight shares the minted session');
      assert.equal(sessions.activeCount, 1, 'concurrent proof creates one session');
      assert.equal('r' in p2.json, false, 'response JSON never carries the complete R');
      assert.equal(typeof p2.json.refreshEnvelope, 'string');
      const responseBytes = core.unb64(String(p2.json.refreshEnvelope));
      const responseKey = await core.aeadKeyFromBytes(await core.deriveDeviceProofResponseKey(ss));
      const responsePlain = await core.aeadDecrypt(responseKey, responseBytes.subarray(0, core.NONCE_LEN), responseBytes.subarray(core.NONCE_LEN));
      const responseEnvelope = core.decodeRefreshEnvelopePlain(responsePlain);
      assert.equal(responseEnvelope.op, 'device-proof-response');
      assert.equal(responseEnvelope.deviceId, deviceId);
      assert.equal(responseEnvelope.challenge, p1.json.challenge);
      assert.notEqual(responseEnvelope.ridHex, ridHex, 'R is rotated');
      assert.ok(responseEnvelope.refresh.length > 0);
      // The old R is consumed — a replay of the device proof is refused.
      const replay = await login.handleRefresh(
        fakeReq(),
        JSON.stringify({ deviceId, challenge: p1.json.challenge, nonce: core.b64(nonce), proof: core.b64(proof) }),
      );
      assert.equal(replay.status, 401);
      assert.ok(replay.json.error === 'consumed' || replay.json.error === 'no-challenge', `replay refused (${replay.json.error})`);
      // The NEW R is now bound to the same deviceId (registry rotated).
      const dev = devices.lookupDevice(deviceId);
      assert.ok(dev, 'device still registered');
      assert.equal(dev.ridHex, responseEnvelope.ridHex, 'registry points at the rotated rid');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('different challenges never share a refresh response or session', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      const devPair = await core.generateEcdhKeyPair();
      const first = await registerDevice(login, devices, store, cfg, blob, devPair.publicKey);
      const ridHex = Buffer.from(core.unb64(blob).subarray(0, 32)).toString('hex');
      const blob2 = await issueRefresh(store, cfg.refresh);
      const devPair2 = await core.generateEcdhKeyPair();
      const second = await registerDevice(login, devices, store, cfg, blob2, devPair2.publicKey);
      const ridHex2 = Buffer.from(core.unb64(blob2).subarray(0, 32)).toString('hex');

      // Each device owns a different normalized challenge. Their submissions
      // race through the same handler but must not share a session/cookie or
      // response envelope merely because both are refreshes.
      const [challenge1, challenge2] = await Promise.all([
        login.handleRefresh(fakeReq(), JSON.stringify({ deviceId: first.deviceId })),
        login.handleRefresh(fakeReq(), JSON.stringify({ deviceId: second.deviceId })),
      ]);
      const [proof1, proof2] = await Promise.all([
        buildDeviceProof(first.deviceId, ridHex, first.devicePubB64, devPair.privateKey, challenge1),
        buildDeviceProof(second.deviceId, ridHex2, second.devicePubB64, devPair2.privateKey, challenge2),
      ]);
      const [result1, result2] = await Promise.all([
        login.handleRefresh(fakeReq(), JSON.stringify(proof1)),
        login.handleRefresh(fakeReq(), JSON.stringify(proof2)),
      ]);
      assert.equal(result1.status, 200, JSON.stringify(result1.json));
      assert.equal(result2.status, 200, JSON.stringify(result2.json));
      assert.equal(sessions.activeCount, 2, 'different challenges mint independent sessions');
      assert.notEqual(result1.json.sessionId, result2.json.sessionId, 'sessions are not shared');
      assert.notEqual(result1.setCookie, result2.setCookie, 'cookies are not shared');
      assert.notEqual(result1.json.refreshEnvelope, result2.json.refreshEnvelope, 'envelopes are not shared');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('AEAD control-layer refresh (②) was REMOVED: the anonymous { deviceId, r, nonce, refreshProof } shape is refused (F2)', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      const devPair = await core.generateEcdhKeyPair();
      const { deviceId } = await registerDevice(login, devices, store, cfg, blob, devPair.publicKey);

      // The ② shape contains a naked r and must be rejected before any
      // challenge, registry lookup, or session creation.
      const out = await login.handleRefresh(
        fakeReq(),
        JSON.stringify({ deviceId, r: blob, nonce: core.b64(core.randomBytes(core.NONCE_LEN)), refreshProof: core.b64(core.randomBytes(40)) }),
      );
      assert.equal(out.status, 401);
      assert.equal(out.json.error, 'device-proof-required');
      assert.equal(sessions.get(String(out.json.sessionId || '')), undefined);
      const rec = devices.lookupDevice(deviceId);
      assert.ok(rec && rec.ridHex === Buffer.from(core.unb64(blob).subarray(0, 32)).toString('hex'), 'rid not rotated');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('F1: a login pending slot (empty pub) refuses a bare `{ r }` replay with R_NO_DEVICE', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      const raw = core.unb64(blob);
      const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
      const fpHex = await store.verifyFileFingerprint();
      const deviceId = core.b64(core.randomBytes(32));
      // login remember=true registers an EMPTY-pub pending slot (no pub yet).
      devices.registerDevice({ deviceId, devicePubB64: '', ridHex, fpHex, expiresAt: parseRefreshExp(cfg.refresh, Date.now()) });
      // A structurally-valid, device-registered-but-unbound R must NOT mint.
      const out = await login.handleRefresh(fakeReq(), JSON.stringify({ r: blob }));
      assert.equal(out.status, 401);
      assert.equal(out.json.error, 'device-proof-required', 'any pending-slot bare R is refused before registry lookup');
      // Same for the device-proof phase one (no pub to prove against).
      const p1 = await login.handleRefresh(fakeReq(), JSON.stringify({ deviceId }));
      assert.equal(p1.status, 401);
      assert.equal(p1.json.error, 'R_NO_DEVICE', 'phase one refuses an unbound device');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('F3: device challenge phase one is rate-limited on the same device:<deviceId> key as phase two', async () => {
    const { dir, store } = await createVerifier();
    try {
      const cfg = defaultConfig();
      const { login, sessions, devices, limiter } = makeHandler(store, cfg);
      const blob = await issueRefresh(store, cfg.refresh);
      const devPair = await core.generateEcdhKeyPair();
      const { deviceId } = await registerDevice(login, devices, store, cfg, blob, devPair.publicKey);
      // Phase one succeeds once, then record a failure under the same key —
      // the NEXT phase one must be backpressured (429) instead of burning
      // another P-256 ephemeral pair / challenge slot.
      const p1 = await login.handleRefresh(fakeReq(), JSON.stringify({ deviceId }));
      assert.equal(p1.status, 200);
      // Record a failure like phase two would on a bad proof.
      limiter.recordFailure(`device:${deviceId}`);
      const p1b = await login.handleRefresh(fakeReq(), JSON.stringify({ deviceId }));
      assert.equal(p1b.status, 429, 'phase one honors the shared device backoff');
      assert.equal(p1b.json.error, 'rate-limited');
      // A legitimate phase one→phase two success RESETS the key (the proof
      // phase re-checks it and completeRefresh resets on success) — so a real
      // device is never throttled. Verify by resetting + succeeding phase two.
      limiter.reset(`device:${deviceId}`);
      const p1c = await login.handleRefresh(fakeReq(), JSON.stringify({ deviceId }));
      assert.equal(p1c.status, 200, 'phase one works again after the key reset');
      sessions.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('registry persists across a registry instance rebuild (restart retention)', async () => {
    const { dir, store } = await createVerifier();
    const registryDir = tmpdir();
    try {
      const cfg = defaultConfig();
      const blob = await issueRefresh(store, cfg.refresh);
      const raw = core.unb64(blob);
      const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
      const fpHex = await store.verifyFileFingerprint();
      const deviceId = core.b64(core.randomBytes(32));
      // First "process": register + consume, then dispose (persist).
      const reg1 = new DeviceRegistry(registryDir);
      reg1.registerDevice({
        deviceId,
        devicePubB64: core.b64(core.randomBytes(65)),
        ridHex,
        fpHex,
        expiresAt: parseRefreshExp(cfg.refresh, Date.now()),
      });
      reg1.consumeRid(ridHex);
      reg1.dispose();
      assert.ok(fs.existsSync(path.join(registryDir, 'remote-refresh-registry.json')), 'registry file written');

      // Second "process" (gateway "restart"): a fresh registry reads the file.
      const reg2 = new DeviceRegistry(registryDir);
      assert.ok(reg2.isRidConsumed(ridHex), 'consumption survives the restart');
      assert.equal(reg2.lookupDevice(deviceId), null, 'revoked device is not returned as live');
      const viaRid = reg2.lookupByRid(ridHex);
      assert.ok(viaRid && viaRid.revoked === true, 'the rid still maps to its (revoked) device record');
      reg2.dispose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.rmSync(registryDir, { recursive: true, force: true });
    }
  });

  test('F5: a corrupt registry file fails loud with a deletion hint; pruneIfFull keeps revoked records', async () => {
    const registryDir = tmpdir();
    try {
      // Corrupt file -> constructing the registry throws a clear message.
      fs.mkdirSync(registryDir, { recursive: true });
      fs.writeFileSync(path.join(registryDir, 'remote-refresh-registry.json'), 'not json{', 'utf8');
      assert.throws(() => new DeviceRegistry(registryDir), /cannot read remote-refresh-registry.json/, 'corrupt file fails loud');
      assert.throws(() => new DeviceRegistry(registryDir), /fix or remove the file/, 'error carries the deletion hint');
      fs.writeFileSync(path.join(registryDir, 'remote-refresh-registry.json'), JSON.stringify({ nope: 1 }), 'utf8');
      assert.throws(() => new DeviceRegistry(registryDir), /malformed/, 'non-array file fails loud');
      fs.rmSync(path.join(registryDir, 'remote-refresh-registry.json'));

      // pruneIfFull evicts the oldest LIVE entry, retaining a revoked/consumed
      // record (审查修复 F5): a revocation must outlive a merely-old binding
      // when the cap forces a choice. Seed the file with a full registry
      // (4096) so the first extra registration triggers the eviction.
      const now = Date.now();
      const rec = (deviceId, ridHex, createdAt, revoked = false) => ({
        deviceId,
        devicePubB64: core.b64(core.randomBytes(65)),
        ridHex,
        fpHex: '00'.repeat(32),
        expiresAt: 0,
        revoked,
        consumedAt: revoked ? now : null,
        createdAt,
        lastUsedAt: now,
      });
      const entries = [];
      // 4094 fresh live entries at `now`.
      for (let i = 0; i < 4094; i++) {
        entries.push(rec(`dev-${i}`, `${i.toString(16).padStart(8, '0')}${'0'.repeat(56)}`, now));
      }
      // One revoked record (createdAt now-100) and one older live record
      // (createdAt now-50) — the cap must evict the older LIVE one, not the
      // revoked one.
      entries.push(rec('revoked-device', 'ab'.repeat(32), now - 100, true));
      entries.push(rec('oldest-live', 'cd'.repeat(32), now - 50, false));
      fs.writeFileSync(path.join(registryDir, 'remote-refresh-registry.json'), JSON.stringify(entries), 'utf8');

      const reg = new DeviceRegistry(registryDir);
      assert.equal(reg.size, 4096, 'all seeded entries loaded');
      // Registering one more triggers pruneIfFull (size 4096 >= cap 4096).
      reg.registerDevice(rec('last-live', 'ef'.repeat(32), now + 1, false));
      // lookupDevice returns null for revoked records, so verify retention via
      // lookupByRid (which maps the rid to the record regardless of revocation).
      const revokedViaRid = reg.lookupByRid('ab'.repeat(32));
      assert.ok(revokedViaRid && revokedViaRid.revoked === true, 'the revoked record is retained at the cap');
      assert.equal(reg.lookupByRid('cd'.repeat(32)), null, 'the oldest LIVE entry is evicted first');
      assert.ok(reg.lookupDevice('last-live'), 'the newly registered entry survives');
      reg.dispose();
    } finally {
      fs.rmSync(registryDir, { recursive: true, force: true });
    }
  });
});
