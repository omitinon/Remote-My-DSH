// DSH remote gateway — real device-proof refresh integration coverage.
// The current contract deliberately has no anonymous `{ r }` refresh path:
// complete R values stay inside encrypted login/refresh envelopes.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import * as core from '../../lib/protocol/core.js';
import {
  httpJson,
  bootEnv,
  login,
  deriveLoginSession,
  decryptLoginRefreshEnvelope,
  registerDevice,
  deviceProofRefresh,
  sessionFromDeviceRefresh,
  resumeHandshake,
  rpcStatus,
  pingReq,
  apiReq,
  rpcJson,
} from './helpers.js';

describe('remote refresh device-proof integration', () => {
  let env;
  let gw;
  let innerBase;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
    innerBase = `http://127.0.0.1:${env.inner.port}`;
  });

  after(async () => {
    await env.close();
  });

  async function rememberedDevice() {
    const lg = await login(gw, env.token, true);
    assert.equal(lg.res.status, 200);
    const sess = await deriveLoginSession(lg);
    const envelope = await decryptLoginRefreshEnvelope(lg, sess);
    const registration = await registerDevice(gw, lg, sess, envelope);
    assert.equal(registration.response.status, 200);
    return {
      lg,
      sess,
      envelope,
      device: {
        deviceId: envelope.deviceId,
        devicePriv: registration.pair.privateKey,
        devicePubB64: registration.body.devicePub,
      },
    };
  }

  test('ordinary login and refresh JSON never expose complete R; naked R is rejected', async () => {
    const plain = await login(gw, env.token, false);
    assert.equal(plain.res.status, 200);
    assert.equal(Object.hasOwn(plain.res.json, 'r'), false);

    const remembered = await login(gw, env.token, true);
    const envelope = await decryptLoginRefreshEnvelope(remembered);
    const r = envelope.refresh;
    assert.equal(Object.hasOwn(remembered.res.json, 'r'), false);
    assert.equal(JSON.stringify(remembered.res.json).includes(r), false);

    const naked = await httpJson(gw, '/remote/refresh', {
      method: 'POST',
      json: { r },
    });
    assert.equal(naked.status, 401);
    assert.equal(naked.json.error, 'device-proof-required');
    assert.equal(JSON.stringify(naked.json).includes(r), false);

    const extra = await httpJson(gw, '/remote/refresh', {
      method: 'POST',
      json: { deviceId: remembered.res.json.deviceId, r, nonce: 'x', proof: 'y', challenge: 'z' },
    });
    assert.equal(extra.status, 401);
    assert.equal(extra.json.error, 'device-proof-required');
    assert.equal(JSON.stringify(extra.json).includes(r), false);
  });

  test('device-proof phase one/two decrypts response envelope, rotates rid, and mints AEAD session', async () => {
    const { device, envelope: loginEnvelope } = await rememberedDevice();
    const oldRidHex = loginEnvelope.ridHex;
    const refreshed = await deviceProofRefresh(gw, device, oldRidHex);
    assert.equal(refreshed.phaseOne.status, 200);
    assert.equal(refreshed.response.status, 200);
    assert.equal(Object.hasOwn(refreshed.response.json, 'r'), false);
    assert.equal(JSON.stringify(refreshed.response.json).includes(refreshed.envelope.refresh), false);
    assert.equal(refreshed.envelope.ridHex.length, 64);
    assert.notEqual(refreshed.envelope.ridHex, oldRidHex);

    const session = await sessionFromDeviceRefresh(refreshed, oldRidHex);
    const rpc = await rpcStatus(gw, session, pingReq('device-refresh-rpc'));
    assert.equal(rpc.status, 200);
    const business = await rpcJson(gw, session, apiReq('device-refresh-api', '/api/ping', {}));
    assert.equal(business.status, 200);
    assert.equal(business.body.ok, true);
  });

  test('old rid proof cannot refresh after rotation; current rid can rotate again', async () => {
    const { device, envelope: loginEnvelope } = await rememberedDevice();
    const first = await deviceProofRefresh(gw, device, loginEnvelope.ridHex);
    assert.equal(first.response.status, 200);
    const firstRidHex = first.envelope.ridHex;

    const replayedR = await httpJson(gw, '/remote/refresh', {
      method: 'POST',
      json: { r: loginEnvelope.refresh },
    });
    assert.equal(replayedR.status, 401);
    assert.equal(replayedR.json.error, 'device-proof-required', 'replayed complete R never enters refresh verification');
    assert.equal(Object.hasOwn(replayedR.json, 'refreshEnvelope'), false);

    // Rotate once more before trying the stale proof. This avoids the deliberate
    // per-device failure backoff affecting the valid current-rid rotation below.
    const second = await deviceProofRefresh(gw, device, firstRidHex);
    assert.equal(second.response.status, 200);
    assert.notEqual(second.envelope.ridHex, firstRidHex);
    assert.notEqual(second.envelope.ridHex, loginEnvelope.ridHex);

    // A fresh phase-one challenge is valid, but proof plaintext binds the old
    // rid. The server must reject it without exposing a new session/envelope.
    const stale = await deviceProofRefresh(gw, device, loginEnvelope.ridHex);
    assert.equal(stale.phaseOne.status, 200);
    assert.equal(stale.response.status, 401);
    assert.equal(stale.response.json.error, 'bad-proof', 'proof bound to an old rid is rejected');
    assert.equal(Object.hasOwn(stale.response.json, 'refreshEnvelope'), false);

    const session = await sessionFromDeviceRefresh(second, firstRidHex);
    const result = await rpcStatus(gw, session, pingReq('second-rotation-rpc'));
    assert.equal(result.status, 200);
  });

  test('two independent tabNonce resume challenges can coexist and mint separate tab sessions', async () => {
    const lg = await login(gw, env.token, true);
    const main = await deriveLoginSession(lg);
    const [tabA, tabB] = await Promise.all([
      resumeHandshake(gw, main),
      resumeHandshake(gw, main),
    ]);
    assert.notEqual(tabA.phaseOne.json.challenge, tabB.phaseOne.json.challenge);
    assert.notEqual(tabA.phaseOne.json.serverRandom, tabB.phaseOne.json.serverRandom);
    assert.notEqual(tabA.phaseTwo.json.tabSessionId, tabB.phaseTwo.json.tabSessionId);
    assert.equal((await rpcStatus(gw, tabA, pingReq('resume-tab-a'))).status, 200);
    assert.equal((await rpcStatus(gw, tabB, pingReq('resume-tab-b'))).status, 200);
  });

  test('concurrent identical device proofs share one rotation result', async () => {
    const { device, envelope: loginEnvelope } = await rememberedDevice();
    const phaseOne = await httpJson(gw, '/remote/refresh', {
      method: 'POST',
      json: { deviceId: device.deviceId },
    });
    assert.equal(phaseOne.status, 200);
    const challenge = phaseOne.json.challenge;
    const serverEphemeralPublicKey = phaseOne.json.serverEphemeralPublicKey;
    const ss = await core.ecdhSecret(device.devicePriv, core.unb64(serverEphemeralPublicKey));
    const proofKey = await core.aeadKeyFromBytes(await core.deriveDeviceProofKey(ss));
    const nonce = core.randomBytes(core.NONCE_LEN);
    const proof = await core.aeadEncrypt(
      proofKey,
      nonce,
      core.encodeDeviceProofPlain({
        op: 'refresh',
        version: core.PROTOCOL_VERSION,
        deviceId: device.deviceId,
        ridHex: loginEnvelope.ridHex,
        challenge,
        serverEphemeralPublicKey,
        devicePublicKey: device.devicePubB64,
      }),
    );
    const body = {
      deviceId: device.deviceId,
      challenge,
      nonce: core.b64(nonce),
      proof: core.b64(proof),
    };
    const [one, two] = await Promise.all([
      httpJson(gw, '/remote/refresh', { method: 'POST', json: body }),
      httpJson(gw, '/remote/refresh', { method: 'POST', json: body }),
    ]);
    assert.equal(one.status, 200);
    assert.equal(two.status, 200);
    assert.equal(one.json.sessionId, two.json.sessionId, 'concurrent requests share one minted session');
    assert.equal(one.json.refreshEnvelope, two.json.refreshEnvelope, 'concurrent requests share one rotated envelope');
  });

  test('unknown device, malformed requests and crypto-on settings remain fail-closed', async () => {
    const unknown = await httpJson(gw, '/remote/refresh', {
      method: 'POST',
      json: { deviceId: 'not-a-real-device' },
    });
    assert.equal(unknown.status, 401);
    assert.equal(unknown.json.error, 'no-device');

    const missing = await httpJson(gw, '/remote/refresh', {
      method: 'POST',
      json: {},
    });
    assert.equal(missing.status, 400);
    assert.equal(missing.json.error, 'bad-request');

    const state = await httpJson(innerBase, '/api/remote-gateway/state');
    assert.equal(state.status, 200);
    assert.equal(state.json.cryptoEnabled, true);
  });
});
