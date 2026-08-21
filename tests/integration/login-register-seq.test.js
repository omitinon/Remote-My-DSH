// DSH remote-my-dsh — remember-login envelope, device registration and sequence ordering.
// Wave 2 integration coverage: the complete R is never ordinary HTTP JSON; it is
// recovered only by decrypting the Ks-bound login refreshEnvelope.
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
  rpcStatus,
  pingReq,
  decodeStream,
} from './helpers.js';

describe('remember-login envelope and register-device sequence contract', () => {
  let env;
  let gw;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('ordinary login JSON has no R; only the Ks-encrypted refreshEnvelope opens it', async () => {
    const plainLogin = await login(gw, env.token, false);
    assert.equal(plainLogin.res.status, 200);
    assert.equal(Object.hasOwn(plainLogin.res.json, 'r'), false);
    assert.equal(Object.hasOwn(plainLogin.res.json, 'refreshEnvelope'), false);

    const remembered = await login(gw, env.token, true);
    assert.equal(remembered.res.status, 200);
    assert.equal(Object.hasOwn(remembered.res.json, 'r'), false, 'login JSON never carries complete R');
    assert.equal(typeof remembered.res.json.refreshEnvelope, 'string');
    assert.equal(typeof remembered.res.json.deviceId, 'string');
    assert.equal(JSON.stringify(remembered.res.json).includes('"r"'), false);

    const envelope = await decryptLoginRefreshEnvelope(remembered);
    assert.equal(envelope.refresh.length > 0, true);
    assert.equal(Object.hasOwn(envelope, 'r'), false);
    assert.equal(core.unb64(envelope.refresh).length, 88);
  });

  test('register control frame carries no R and preserves conf s2c0 -> register s2c1 -> business seq1', async () => {
    const lg = await login(gw, env.token, true);
    const sess = await deriveLoginSession(lg);
    const envelope = await decryptLoginRefreshEnvelope(lg, sess);
    const registration = await registerDevice(gw, lg, sess, envelope);

    assert.equal(Object.hasOwn(registration.body, 'r'), false);
    assert.equal(Object.hasOwn(registration.body, 'refresh'), false);
    assert.equal(JSON.stringify(registration.body).includes(envelope.refresh), false);
    assert.equal(registration.response.status, 200);
    const responseFrames = await decodeStream(sess, registration.response.body);
    const response = responseFrames.find((frame) => frame.payload.t === 'res');
    assert.ok(response, 'register response is an AEAD response frame');
    assert.equal(response.seq, 1, 'login conf consumed s2c sequence 0');
    assert.equal(response.payload.status, 200);
    assert.equal(response.payload.body !== undefined, true);
    const responseBody = JSON.parse(Buffer.from(core.unb64(response.payload.body)).toString('utf8'));
    assert.deepEqual(responseBody, { ok: true, deviceId: envelope.deviceId });

    const replay = await rpcStatus(gw, {
      ...sess,
      seq: { next: 0, take() { return this.next++; } },
    }, pingReq('register-seq-replay'));
    assert.equal(replay.httpStatus, 409, 'register frame consumed c2s sequence 0');

    const business = await rpcStatus(gw, {
      ...sess,
      seq: { next: 1, take() { return this.next++; } },
    }, pingReq('register-seq-business'));
    assert.equal(business.status, 200, 'business starts at c2s sequence 1');
    const second = await rpcStatus(gw, {
      ...sess,
      seq: { next: 2, take() { return this.next++; } },
    }, pingReq('register-seq-business-2'));
    assert.equal(second.status, 200);
  });

  test('register response HTTP JSON carrier does not expose a refresh credential', async () => {
    const lg = await login(gw, env.token, true);
    const sess = await deriveLoginSession(lg);
    const envelope = await decryptLoginRefreshEnvelope(lg, sess);
    const registration = await registerDevice(gw, lg, sess, envelope);
    const bodyText = registration.response.body.toString('utf8');
    assert.equal(bodyText.includes(envelope.refresh), false);
    assert.equal(bodyText.includes(envelope.ridHex), false);
  });

  test('control business errors stay inside the framed carrier', async () => {
    const lg = await login(gw, env.token, true);
    const sess = await deriveLoginSession(lg);
    const envelope = await decryptLoginRefreshEnvelope(lg, sess);
    const registration = await registerDevice(gw, lg, sess, {
      ...envelope,
      deviceId: core.b64(core.randomBytes(32)),
    });
    assert.equal(registration.response.status, 200, 'RPC carrier remains HTTP 200');
    const frames = await decodeStream(sess, registration.response.body);
    const response = frames.find((frame) => frame.payload.t === 'res');
    assert.ok(response);
    assert.equal(response.payload.status, 401, 'business error must remain inside the AEAD frame');
  });
});
