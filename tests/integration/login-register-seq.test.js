// DSH remote gateway — integration tests: remember-login 注册帧与业务 seq 的关系
// (REMOTE_PASSIVE_MITM_PLAN 审查修复 C1)。
//
// C1 的背景: login.js 的 remember 登录会通过 ALREADY-AUTHENTICATED 会话发一个
// register-device 控制帧（AEAD c2s 帧, /api/rpc）绑定设备公钥。旧实现用它做
// 首个 c2s 帧时 seq 取 0, 持久化的业务 seqC2s 也是 0 —— 恢复后首个业务帧又取
// seq 0, 造成 (key, nonce) 复用（AEAD nonce 复用）+ 服务端窗口重复 accept 同一
// seq 0, 首个业务帧被判 stale。
//
// 修复后的契约（真实 nonce 机制，本次核对确认）:
//   - core 的 encodeFrame/decodeFrame 一律用 seqNonce(seq) 派生 AEAD nonce, 没有
//     自定义 nonce 通道 (上一个实现注释声称「独立一次性 nonce + 不进窗口」与事实
//     不符, 已修正)。注册帧即会话首个 c2s 帧: seq 0 + seqNonce(0) 加密。
//   - rpc-proxy 的 register-device 拦截发生在会话帧门 (tryDecryptC2s +
//     checkFrame/acceptFrame) 之后, 所以该帧**占用** c2s 窗口 seq 0; 业务帧因此
//     必须从 seq 1 开始 (持久化 seqC2s = 1), 否则与恢复后首个业务帧的 seq 0 撞车。
//   - 注册响应是 s2c 帧, 消耗服务端 s2c seq 1 (登录 conf 是 seq 0), 客户端
//     seqS2cNext = 2。
//
// 本测试用真实插件验证这条链: remember 登录 → seq0/seqNonce(0) 注册帧 (窗口
// 消费 seq 0) → 重发 seq 0 判 stale (409) → 业务帧 seq 1 被服务端窗口接受 →
// 注册响应 s2c seq 1 (conf 0 + reg 1) → 双向序号正确。
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import * as core from '../../lib/protocol/core.js';
import { te, httpJson, bootEnv, login, rpcFrame, rpcStatus, pingReq, decodeStream } from './helpers.js';

describe('remember-login register frame consumes c2s seq 0; business starts at seq 1 (C1)', () => {
  let env;
  let gw;

  before(async () => {
    env = await bootEnv({ crypto: 'on' });
    gw = `http://127.0.0.1:${env.gwPort}`;
  });

  after(async () => {
    await env.close();
  });

  test('register frame (seq 0, seqNonce(0), window-consumed) + business seq 1 accepted; s2c aligned at 2', async () => {
    // 1) remember=true login → R + deviceId + empty devicePub marker.
    const lg = await login(gw, env.token, true);
    assert.equal(lg.res.status, 200);
    assert.ok(typeof lg.res.json.r === 'string' && lg.res.json.r.length > 0, 'remember login carries r');
    assert.equal(lg.res.json.devicePub, '', 'login response carries the empty devicePub pending marker');
    assert.ok(typeof lg.res.json.deviceId === 'string' && lg.res.json.deviceId.length > 0, 'login response carries deviceId');

    // Derive the data-plane keys + verify the login conf frame (s2c seq 0).
    const ss = await core.ecdhSecret(lg.clientPriv, core.unb64(lg.params.serverPub));
    const ks = await core.deriveSessionKey(lg.k, ss, core.unb64(lg.res.json.salt));
    const dirs = await core.deriveDirectionKeys(ks);
    const c2sKey = await core.aeadKeyFromBytes(dirs.c2s);
    const s2cKey = await core.aeadKeyFromBytes(dirs.s2c);
    const conf = await core.decodeFrame(s2cKey, core.unb64(lg.res.json.frame));
    assert.equal(conf.seq, 0, 'login conf frame is s2c seq 0');

    // 2) Register frame exactly like login.js: c2s seq 0 under seqNonce(0)
    //    (encodeFrame has no custom-nonce path — the frame gate consumes seq 0),
    //    carrying a rid-possession proof (审查修复 F4).
    const devPair = await core.generateEcdhKeyPair();
    const devicePubB64 = core.b64(devPair.publicKey);
    const rid = core.unb64(lg.res.json.r).subarray(0, 32);
    const rpKp = await core.aeadKeyFromBytes(await core.deriveRidProofKey(rid));
    const rpNonce = core.randomBytes(core.NONCE_LEN);
    const rpCt = await core.aeadEncrypt(
      rpKp,
      rpNonce,
      core.encodeRidProofPlain({ op: 'rid-proof', version: core.PROTOCOL_VERSION, deviceId: lg.res.json.deviceId }),
    );
    const ridProofBody = new Uint8Array(rpNonce.length + rpCt.length);
    ridProofBody.set(rpNonce, 0);
    ridProofBody.set(rpCt, rpNonce.length);
    const regFrame = await core.encodeFrame(
      c2sKey,
      core.unb64(lg.res.json.sessionId),
      core.DIR_C2S,
      0, // seq 0 — first c2s frame; encrypted under seqNonce(0), consumed by the frame gate
      core.jsonPayload({
        t: 'req',
        v: 1,
        rpcId: 'reg-device',
        method: 'POST',
        path: core.CONTROL_PATH_REGISTER_DEVICE,
        headers: { 'content-type': 'application/json' },
        body: core.b64(te.encode(JSON.stringify({
          deviceId: lg.res.json.deviceId,
          devicePub: devicePubB64,
          ridProof: core.b64(ridProofBody),
        }))),
      }),
      0,
    );
    const regRes = await httpJson(gw, '/api/rpc', {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: regFrame,
    });
    assert.equal(regRes.status, 200, 'register-device control frame accepted');

    // 2.5) A REPLAY of seq 0 must be rejected stale — proving the register frame
    //   really consumed seq 0 through the frame gate (C1). Under the previously
    //   claimed (false) "independent nonce, never enters the window" model this
    //   409 would NOT happen — it is the discriminating assertion for the real
    //   mechanism.
    const sess0 = {
      sessionId: core.unb64(lg.res.json.sessionId),
      c2sKey,
      s2cKey,
      seq: { next: 0, take() { return this.next++; } },
    };
    const replay0 = await rpcStatus(gw, sess0, pingReq('c1-replay-seq-0'));
    assert.equal(replay0.httpStatus, 409, 'replayed seq 0 is stale — the register frame consumed seq 0');

    // 3) Business frame at seq 1 — the server's c2s window advanced past the
    //    register frame's seq 0 and accepts seq 1.
    const sess = {
      sessionId: core.unb64(lg.res.json.sessionId),
      c2sKey,
      s2cKey,
      seq: { next: 1, take() { return this.next++; } }, // C1: business starts at 1
    };
    const res = await rpcStatus(gw, sess, pingReq('c1-biz-seq-1'));
    assert.equal(res.status, 200, 'business frame seq 1 proxies through (window consumed seq 0 at register)');

    // 4) The register response frame is s2c — verify its seq is 1 (conf was 0),
    //    so the client's persisted seqS2cNext = 2 keeps the restored stream
    //    in order.
    const regFrames = await decodeStream(sess, regRes.body);
    const regS2c = regFrames.find((f) => f.payload.t === 'res');
    assert.ok(regS2c, 'register response is a framed res payload');
    assert.equal(regS2c.seq, 1, 'register response consumed s2c seq 1 (conf was 0) → client seqS2cNext = 2');

    // 5) A SECOND business frame at seq 2 is still accepted (window advances
    //    contiguously from 1).
    const res2 = await rpcStatus(gw, sess, pingReq('c1-biz-seq-2'));
    assert.equal(res2.status, 200, 'business frame seq 2 also proxies through');
  });
});
