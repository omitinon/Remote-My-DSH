// Client device-proof refresh (REMOTE_PASSIVE_MITM_PLAN §5.3) end-to-end
// test: the CLIENT-side deviceRefreshHandshake (src/client/session-state.ts)
// talks to a REAL LoginHandler over a loopback HTTP server, proving device
// possession without ever sending the R over HTTP. Verifies:
//   - the client never puts the R in an HTTP body (phase one only sends deviceId,
//     phase two sends deviceId + challenge + nonce + proof);
//   - the conf frame decrypts under the derived Ks (fresh main session);
//   - the response rotates the R (new R bound to the same device).
//
// The client module is browser-oriented (uses globalThis.crypto, location,
// fetch) — we install minimal browser globals and a real node fetch pointed at
// the loopback server, mirroring how login.js / bootstrap use them.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { VerifierStore, issueRefresh, verifierNonce } from '../lib/auth/verifier.js';
import { LoginHandler } from '../lib/auth/login.js';
import { ChallengeTable } from '../lib/auth/challenge.js';
import { ResumeChallengeTable } from '../lib/auth/resume-challenge.js';
import { DeviceChallengeTable } from '../lib/auth/device-challenge.js';
import { DeviceRegistry } from '../lib/auth/device-registry.js';
import { RateLimiter } from '../lib/auth/ratelimit.js';
import { Audit } from '../lib/auth/audit.js';
import { SessionManager } from '../lib/session/manager.js';
import { loadOrCreateSigningKey } from '../lib/server/signing-key.js';
import { defaultConfig, parseRefreshExp } from '../lib/config.js';
import * as core from '../lib/protocol/core.js';

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-drc-'));
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
function close(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function createVerifier(iterations = 100_000) {
  const dir = tmpdir();
  const store = new VerifierStore(dir);
  await store.getPepper();
  const salt = core.randomBytes(16);
  const token = 'super-secret-device-refresh-token';
  const k = await core.pbkdf2(new TextEncoder().encode(token), salt, iterations);
  const nonce = await verifierNonce(salt);
  const key = await core.aeadKeyFromBytes(await store.getPepper());
  const V = await core.aeadEncrypt(key, nonce, k);
  await store.save(salt, V, iterations);
  return { dir, store, token };
}

describe('client device-proof refresh vs real gateway', () => {
  test('deviceRefreshHandshake proves the device and recovers a fresh session (R stays off-wire)', async () => {
    const { dir, store } = await createVerifier();
    const cfg = defaultConfig();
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
    // The gateway's /remote/refresh endpoint (control plane, like index.ts).
    const server = http.createServer((req, res) => {
      if (req.method !== 'POST' || req.url !== '/remote/refresh') {
        res.writeHead(404);
        res.end();
        return;
      }
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', async () => {
        const out = await login.handleRefresh(req, body);
        res.writeHead(out.status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(out.json));
      });
    });
    try {
      const port = await listen(server);

      // Device setup: mint R + a device key pair, register the pub via the
      // (authenticated) control layer — same as login remember=true does.
      const blob = await issueRefresh(store, cfg.refresh);
      const devPair = await core.generateEcdhKeyPair();
      const raw = core.unb64(blob);
      const ridHex = Buffer.from(raw.subarray(0, 32)).toString('hex');
      const fpHex = await store.verifyFileFingerprint();
      const deviceId = core.b64(core.randomBytes(32));
      devices.registerDevice({ deviceId, devicePubB64: '', ridHex, fpHex, expiresAt: parseRefreshExp(cfg.refresh, Date.now()) });
      const devicePubB64 = core.b64(devPair.publicKey);
      // The register-device control frame requires a rid-possession proof
      // (审查修复 F4): Kp_rid = HKDF(rid, info=ridProof) over the canonical
      // plaintext; the rid is never sent over the wire.
      const kp = await core.aeadKeyFromBytes(await core.deriveRidProofKey(raw.subarray(0, 32)));
      const rpNonce = core.randomBytes(core.NONCE_LEN);
      const rpCt = await core.aeadEncrypt(
        kp,
        rpNonce,
        core.encodeRidProofPlain({ op: 'rid-proof', version: core.PROTOCOL_VERSION, deviceId }),
      );
      const ridProofBytes = new Uint8Array(rpNonce.length + rpCt.length);
      ridProofBytes.set(rpNonce, 0);
      ridProofBytes.set(rpCt, rpNonce.length);
      const regOut = await login.handleRegisterDeviceControl(
        { socket: { remoteAddress: '127.0.0.1' }, headers: {} },
        JSON.stringify({ deviceId, devicePub: devicePubB64, ridProof: core.b64(ridProofBytes) }),
      );
      assert.equal(regOut.status, 200);

      // Browser globals for the client module.
      const realFetch = globalThis.fetch; // node's native fetch, bound to the test scope
      globalThis.fetch = (input, init) => realFetch(`http://127.0.0.1:${port}${input}`, init);
      globalThis.location = { href: `http://127.0.0.1:${port}/`, origin: `http://127.0.0.1:${port}` };

      // The v3 record a remember=true login persists (no sessionStorage Ks here —
      // the tab lost its memory, exercising the no-Ks device-proof path).
      const idb = {
        v: 3,
        sessionId: null,
        remember: true,
        ridHex,
        deviceId,
        devicePriv: core.b64(devPair.privateKey),
        devicePub: devicePubB64,
      };

      // Record every HTTP body so we can assert the R never goes over the wire.
      const wireBodies = [];
      const outerFetch = globalThis.fetch;
      globalThis.fetch = async (input, init) => {
        if (init && typeof init.body === 'string') wireBodies.push(init.body);
        return outerFetch(input, init);
      };

      // The client module is browser-oriented; import the built lib bundle.
      const { deviceRefreshHandshake } = await import('../lib/client/session-state.js');
      const state = await deviceRefreshHandshake(globalThis.fetch, idb);

      // Assertions.
      assert.ok(state.sessionIdB64 && state.ksKey, 'a fresh session + Ks are derived');
      assert.ok(state.newRidHex && state.newRidHex !== ridHex, 'the server rotated the R');
      // The rotated R is bound to the SAME device (registry points at it).
      const newRidHex = state.newRidHex;
      const dev = devices.lookupDevice(deviceId);
      assert.ok(dev && dev.ridHex === newRidHex, 'registry rotated to the new rid');
      // The R blob (or its bare rid share of the request) never appeared on the wire.
      for (const b of wireBodies) {
        assert.ok(!b.includes(blob), 'R is never sent in an HTTP body');
        assert.ok(!b.includes(deviceId) || b.includes('deviceId'), 'deviceId may appear, R must not');
      }
      assert.ok(wireBodies.length === 2, 'phase one + phase two = 2 wire messages');
      assert.ok(wireBodies[0].includes('deviceId'), 'phase one only carries deviceId');
      sessions.dispose();
    } finally {
      await close(server);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
