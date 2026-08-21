// @ts-nocheck
// Session state + three-tier restore chain for the DSH remote-my-dsh client
// data-plane wrapper. Extracted from src/client/transport.ts in the A1 split
// (拆分方案.md §3 A1) — verbatim move of SessionState / restoreFromRecord /
// resumeHandshake / refreshHandshake / restoreSession / handleRot / decodeS2c
// (plus the SESSION_KEY / KEY_GRACE_MS / BOOT_TIMEOUT_MS constants and the
// withTimeout / readSession / toNonNeg helpers they need), no behavior change.
// decodeS2c and handleRot live here because they depend on SessionState.persist
// (rotation back-writes the storage record).
//
// Depends on: idb.ts (storage), protocol/core.js (KDF/AEAD). Consumed by:
// transport.ts (restoreSession / withTimeout / readSession), fetch-wrapper.ts
// (decodeS2c), ws-wrapper.ts (decodeS2c). Dependency direction:
// idb ← session-state ← fetch-wrapper/ws-wrapper ← transport, no cycles.

import {
  randomBytes,
  deriveDirectionKeys,
  deriveTabKey,
  deriveRotatedKey,
  deriveRefreshKey,
  deriveResumeProofKey,
  encodeResumeProofPlain,
  deriveDeviceProofKey,
  deriveDeviceProofResponseKey,
  encodeDeviceProofPlain,
  encodeDeviceProofResponsePlain,
  decodeRefreshEnvelopePlain,
  PROTOCOL_VERSION,
  aeadKeyFromBytes,
  aeadEncrypt,
  aeadDecrypt,
  ecdhSecret,
  decodeFrame,
  parsePayload,
  unb64,
  b64,
  DIR_S2C,
  SeqState,
} from '../protocol/core.js';
import { idbGet, idbClear, idbPutRecord, idbRemoveKs } from './idb.js';

const SESSION_KEY = 'remote_my_dsh_ks';
// Rotation grace for s2c frames already in flight (PLAN §5.2, mirrors the
// server's KEY_GRACE_MS).
const KEY_GRACE_MS = 5 * 60 * 1000;
// Bootstrap is deliberately bounded: a wedged IndexedDB or resume request must
// never leave the gates installed forever (which would hang every fetch/WS).
const BOOT_TIMEOUT_MS = 15 * 1000;

function withTimeout(promise, ms, label, onTimeout) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      if (onTimeout) onTimeout();
      const err = new Error(`${label} timed out`);
      err.code = 'DSH_BOOT_TIMEOUT';
      reject(err);
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function readSession({ strict = false } = {}) {
  // Storage unavailability (private mode / policy blocking getItem) is "no
  // record", never corruption: the IndexedDB remember-device resume tier must
  // stay reachable (mirrors hasGatewaySession/persist's lenient semantics).
  let raw;
  try {
    raw = sessionStorage.getItem(SESSION_KEY);
  } catch {
    return null;
  }
  if (!raw) return null;
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return strict ? corruptSessionError() : null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return strict ? corruptSessionError() : null;
  }
  return parsed;
}

function corruptSessionError() {
  const failure = new Error('corrupt session record');
  failure.code = 'DSH_CORRUPT_SESSION';
  return failure;
}

function toNonNeg(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
}

/**
 * Execute one bootstrap JSON request with the same bounded request/JSON parse
 * windows used by both recovery handshakes. The controller is shared so either
 * timeout can cancel the underlying fetch, while HTTP errors retain the
 * handshake-specific status and message consumed by restoreSession. A JSON
 * error body's machine-readable `error` field (e.g. no-session / no-challenge
 * / bad-proof) is attached as `err.reason` so the restore chain can tell "the
 * session is dead" from "the one-shot challenge/proof was rejected — retry".
 */
async function fetchHandshakeJson(origFetch, path, body, label, responseLabel) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const request = origFetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    ...(controller ? { signal: controller.signal } : {}),
  });
  const abort = () => {
    try {
      if (controller) controller.abort();
    } catch {
      // ignore
    }
  };
  const res = await withTimeout(request, BOOT_TIMEOUT_MS, label, abort);
  if (!res.ok) {
    const err = new Error(`${label.replace('remote ', '')} failed: HTTP ${res.status}`);
    err.httpStatus = res.status;
    try {
      const payload = await res.json();
      if (payload && typeof payload.error === 'string') err.reason = payload.error;
    } catch {
      // non-JSON error body — status only
    }
    throw err;
  }
  return withTimeout(res.json(), BOOT_TIMEOUT_MS, responseLabel, abort);
}

function validateHandshakeResponse(data, fields, label) {
  if (!data || fields.some((field) => typeof data[field] !== 'string')) {
    throw new Error(`${label} response incomplete`);
  }
  return data;
}

async function decodeHandshakeConf(s2cKey, frame, sessionId, label) {
  let decoded;
  try {
    decoded = await decodeFrame(s2cKey, unb64(frame));
  } catch {
    throw new Error(`${label} conf frame MAC failure`);
  }
  const conf = parsePayload(decoded.payload);
  if (decoded.dir !== DIR_S2C || conf.t !== 'conf' || conf.v !== 1 || conf.sessionId !== sessionId) {
    throw new Error(`${label} conf mismatch`);
  }
  return decoded.seq;
}

// ---------------------------------------------------------------------------
// Session state (seq counters + storage back-write + rotation)
// ---------------------------------------------------------------------------
class SessionState {
  constructor({ sessionId, sessionIdB64, ksKey, c2sKey, s2cKey, c2sNext, s2cNext, remember, deviceId, devicePriv, devicePub, newR, newRidHex }) {
    this.sessionId = sessionId; // Uint8Array(16)
    this.sessionIdB64 = sessionIdB64; // string — used for the storage record
    this.ksKey = ksKey; // Uint8Array(32) Ks bytes (v9: plain bytes, no CryptoKey)
    this.c2sKey = c2sKey; // Uint8Array(32) direction subkey bytes
    this.s2cKey = s2cKey; // Uint8Array(32) direction subkey bytes
    this.oldS2cKey = null; // { key, until } — s2c frames already in flight at rotation
    this.c2sSeq = new SeqState();
    this.c2sSeq.next = c2sNext;
    this.s2cSeq = new SeqState();
    this.s2cSeq.next = s2cNext;
    // Device-bound refresh material (v3, REMOTE_PASSIVE_MITM_PLAN §5/§10.1).
    this.deviceId = deviceId || null;
    this.devicePriv = devicePriv || null;
    this.devicePub = devicePub || null;
    // Rotated credential metadata. The full R is never persisted or sent over
    // HTTP. Keep the historical property for already-built callers, but never
    // retain a supplied R; only the rotated rid prefix binds the next proof.
    this.newR = null;
    this.newRidHex = newRidHex || null;
    this.remember = remember;
  }

  /** Sender side: reserve the next c2s seq. */
  takeC2s() {
    return this.c2sSeq.take();
  }

  /** Persist only after the caller has handed the frame to the transport. */
  commitC2s() {
    this.persist();
  }

  /** Receiver side: SeqState check+accept for one s2c seq. 'ok'|'dup'|'stale'|'ahead'. */
  acceptS2c(seq) {
    const verdict = this.s2cSeq.check(seq);
    if (verdict === 'ok') {
      this.s2cSeq.accept(seq);
      this.persist();
    }
    return verdict;
  }

  /**
   * Back-write the sessionStorage record. `rotated` carries the post-rotation
   * session id and the new Ks bytes (transient, tab-lifetime residual risk —
   * same class as the existing record).
   */
  persist(rotated) {
    try {
      const rec = readSession() || { v: 2, remember: this.remember === true };
      if (rotated) {
        if (rotated.sessionIdB64) rec.sessionId = rotated.sessionIdB64;
        if (rotated.ksB64) rec.ks = rotated.ksB64;
      } else {
        rec.sessionId = this.sessionIdB64;
        // Always back-write the tab session's Ks bytes. A session minted by
        // the resume/refresh restore chain starts with no sessionStorage
        // record; without this, the first commitC2s/persist would create a
        // ks-less record that the next same-tab refresh judges corrupt and
        // routes to /login (the tab died, while a fresh tab still recovers).
        // Same documented tab-lifetime residual risk as login.js's record
        // (PLAN §5.3) — stored Ks is readable by same-origin XSS.
        if (this.ksKey && this.ksKey.length > 0) rec.ks = b64(this.ksKey);
      }
      rec.seqC2s = this.c2sSeq.next;
      rec.seqS2cNext = this.s2cSeq.next;
      rec.remember = this.remember === true;
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(rec));
    } catch {
      // storage unavailable — keep the in-memory counters
    }
  }

  /** Drop the tab-scoped session only; keep the remembered (IndexedDB) key. */
  dropTab() {
    try {
      sessionStorage.removeItem(SESSION_KEY);
    } catch {
      // ignore
    }
  }

  /** Drop the unusable tab session; keep remembered device recovery material. */
  invalidate() {
    this.dropTab();
  }
}

// ---------------------------------------------------------------------------
// Session restore: a) sessionStorage  b) IndexedDB resume handshake
// ---------------------------------------------------------------------------
async function restoreFromRecord(rec) {
  // v9: the stored record carries Ks bytes (b64); hkdf/aead take plain bytes.
  const ksBytes = unb64(rec.ks);
  const ksKey = ksBytes;
  const dirs = await deriveDirectionKeys(ksKey);
  const c2sKey = await aeadKeyFromBytes(dirs.c2s);
  const s2cKey = await aeadKeyFromBytes(dirs.s2c);
  return new SessionState({
    sessionId: unb64(rec.sessionId),
    sessionIdB64: rec.sessionId,
    ksKey,
    c2sKey,
    s2cKey,
    c2sNext: toNonNeg(rec.seqC2s),
    s2cNext: toNonNeg(rec.seqS2cNext),
    remember: rec.remember === true,
  });
}

async function resumeHandshake(origFetch, idb) {
  const tabNonce = randomBytes(32);
  // Phase one: request a one-shot challenge bound to (sessionId, tabNonce).
  // No tab session, conf frame or cookie is issued at this stage.
  const challengeData = validateHandshakeResponse(
    await fetchHandshakeJson(
      origFetch,
      '/remote/resume',
      { sessionId: idb.sessionId, tabNonce: b64(tabNonce) },
      'remote resume',
      'remote resume response',
    ),
    ['challenge', 'serverRandom'],
    'resume',
  );
  // Phase two: prove possession of the remembered main Ks by AEAD-encrypting a
  // canonical plaintext that binds op + version + sessionId + tabNonce +
  // challenge + serverRandom (REMOTE_PASSIVE_MITM_PLAN §6.2) under
  // Kp_resume = HKDF(Ks, info='remote-my-dsh-resume-proof-v1'). The one-shot
  // AEAD nonce is submitted alongside; the server verifies before it creates
  // any tab session.
  const kp = await aeadKeyFromBytes(await deriveResumeProofKey(unb64(idb.ks)));
  const nonce = randomBytes(12);
  const proof = await aeadEncrypt(
    kp,
    nonce,
    encodeResumeProofPlain({
      op: 'resume',
      version: PROTOCOL_VERSION,
      sessionId: idb.sessionId,
      tabNonce: b64(tabNonce),
      challenge: challengeData.challenge,
      serverRandom: challengeData.serverRandom,
    }),
  );
  const data = validateHandshakeResponse(
    await fetchHandshakeJson(
      origFetch,
      '/remote/resume',
      {
        sessionId: idb.sessionId,
        tabNonce: b64(tabNonce),
        challenge: challengeData.challenge,
        nonce: b64(nonce),
        proof: b64(proof),
      },
      'remote resume',
      'remote resume response',
    ),
    ['tabSessionId', 'serverRandom', 'frame'],
    'resume',
  );
  // Ks_tab = HKDF(Ks, info='tab' ‖ tab_nonce ‖ server_random); the IndexedDB
  // ikm is the persisted Ks bytes (v9: idb stores b64 bytes, no CryptoKey).
  // The serverRandom is the challenge-bound one returned in phase one (and
  // echoed back in phase two) — the derivation is byte-identical to the old
  // single-roundtrip resume.
  const ksTab = await deriveTabKey(unb64(idb.ks), tabNonce, unb64(data.serverRandom));
  const dirs = await deriveDirectionKeys(ksTab);
  const s2cKey = await aeadKeyFromBytes(dirs.s2c);
  const confSeq = await decodeHandshakeConf(s2cKey, data.frame, data.tabSessionId, 'resume');
  const c2sKey = await aeadKeyFromBytes(dirs.c2s);
  return new SessionState({
    sessionId: unb64(data.tabSessionId),
    sessionIdB64: data.tabSessionId,
    ksKey: ksTab,
    c2sKey,
    s2cKey,
    c2sNext: 0,
    s2cNext: confSeq + 1,
    remember: true,
  });
}

/**
 * Device-proof refresh (无 Ks 时, REMOTE_PASSIVE_MITM_PLAN §5.3): the full R is
 * NEVER sent over HTTP — the client sends its deviceId, the server issues a
 * one-shot challenge + a one-shot server ephemeral ECDH public key, and the
 * client proves possession of the device private key by AEAD-encrypting a
 * canonical plaintext under Kp_device = HKDF(ECDH(devicePriv,
 * serverEphemeralPub), info=deviceProof). On success the server rotates the R
 * and returns the NEW R (bound to the same device) + a fresh main session.
 */
async function deviceRefreshHandshake(origFetch, idb) {
  const deviceId = idb.deviceId;
  const devicePriv = unb64(idb.devicePriv);
  const oldRidHex = typeof idb.ridHex === 'string' ? idb.ridHex : '';
  if (!/^[0-9a-f]{64}$/.test(oldRidHex)) {
    throw new Error('device-refresh requires a device-bound ridHex');
  }
  const oldRid = new Uint8Array(oldRidHex.match(/../g).map((x) => Number.parseInt(x, 16)));
  // Phase one: request a one-shot challenge + server ephemeral public key.
  const ch = validateHandshakeResponse(
    await fetchHandshakeJson(
      origFetch,
      '/remote/refresh',
      { deviceId },
      'remote device refresh',
      'remote device refresh response',
    ),
    ['deviceId', 'challenge', 'serverEphemeralPublicKey'],
    'device-refresh',
  );
  if (ch.deviceId !== deviceId) throw new Error('remote device refresh: deviceId mismatch');
  // Kp_device = HKDF(ECDH(devicePriv, serverEphemeralPub), info=deviceProof).
  const ss = await ecdhSecret(devicePriv, unb64(ch.serverEphemeralPublicKey));
  const kp = await aeadKeyFromBytes(await deriveDeviceProofKey(ss));
  const nonce = randomBytes(12);
  const proof = await aeadEncrypt(
    kp,
    nonce,
    encodeDeviceProofPlain({
      op: 'refresh',
      version: PROTOCOL_VERSION,
      deviceId,
      ridHex: oldRidHex,
      challenge: ch.challenge,
      serverEphemeralPublicKey: ch.serverEphemeralPublicKey,
      devicePublicKey: idb.devicePub,
    }),
  );
  const data = validateHandshakeResponse(
    await fetchHandshakeJson(
      origFetch,
      '/remote/refresh',
      { deviceId, challenge: ch.challenge, nonce: b64(nonce), proof: b64(proof) },
      'remote device refresh',
      'remote device refresh response',
    ),
    ['sessionId', 'salt', 'frame', 'refreshEnvelope', 'deviceId'],
    'device-refresh',
  );
  if (data.deviceId !== deviceId) throw new Error('device-refresh response deviceId mismatch');
  // The response R is encrypted under a response-only HKDF domain derived from
  // the same ECDH secret. Validate every canonical field before accepting it;
  // the HTTP JSON itself never carries the R.
  const responseBytes = unb64(data.refreshEnvelope);
  if (responseBytes.length <= 12 + 16) throw new Error('device-refresh response envelope is too short');
  const responseNonce = responseBytes.subarray(0, 12);
  const responseCiphertext = responseBytes.subarray(12);
  const responseKey = await aeadKeyFromBytes(await deriveDeviceProofResponseKey(ss));
  let envelope;
  try {
    envelope = decodeRefreshEnvelopePlain(await aeadDecrypt(responseKey, responseNonce, responseCiphertext));
  } catch {
    throw new Error('device-refresh response envelope MAC failure');
  }
  if (
    envelope.op !== 'device-proof-response' ||
    envelope.version !== PROTOCOL_VERSION ||
    envelope.deviceId !== deviceId ||
    envelope.challenge !== ch.challenge ||
    envelope.sessionId !== data.sessionId ||
    envelope.ridHex === oldRidHex ||
    envelope.refresh.length === 0
  ) throw new Error('device-refresh response envelope mismatch');
  // The envelope carries the rotated R only as encrypted response material.
  // Validate its fixed server format and retain only its rid prefix; the full R
  // is never persisted or sent in a later request.
  let returnedR;
  try {
    returnedR = unb64(envelope.refresh);
  } catch {
    throw new Error('device-refresh response envelope carries malformed refresh');
  }
  if (returnedR.length !== 88) throw new Error('device-refresh response envelope carries malformed refresh');
  const returnedRidHex = Array.from(returnedR.subarray(0, 32), (v) => v.toString(16).padStart(2, '0')).join('');
  if (returnedRidHex !== envelope.ridHex) throw new Error('device-refresh response envelope rid mismatch');
  // The session is minted under the OLD rid's refresh key (completeRefresh uses
  // the verified old rid), so Ks = deriveRefreshKey(oldRid, serverRandom).
  const rid = oldRid;
  const ksRefresh = await deriveRefreshKey(rid, unb64(data.salt));
  const dirs = await deriveDirectionKeys(ksRefresh);
  const s2cKey = await aeadKeyFromBytes(dirs.s2c);
  const confSeq = await decodeHandshakeConf(s2cKey, data.frame, data.sessionId, 'device-refresh');
  const c2sKey = await aeadKeyFromBytes(dirs.c2s);
  return new SessionState({
    sessionId: unb64(data.sessionId),
    sessionIdB64: data.sessionId,
    ksKey: ksRefresh,
    c2sKey,
    s2cKey,
    c2sNext: 0,
    s2cNext: confSeq + 1,
    remember: true,
    deviceId,
    devicePriv: idb.devicePriv,
    devicePub: idb.devicePub,
    newRidHex: returnedRidHex,
  });
}

/**
 * Deprecated naked-R refresh compatibility export. The gateway no longer
 * accepts a complete R in an ordinary HTTP body, and the browser must not
 * reconstruct or forward one. The function remains exported for already-built
 * callers only; it fails closed before any network request. Device-bound
 * recovery is implemented by deviceRefreshHandshake below.
 */
async function refreshHandshake(_origFetch, _rBlob) {
  // A complete R is never accepted by the browser recovery layer. Older
  // callers may still invoke this exported compatibility function, but the
  // only safe outcome is fail-closed before constructing an HTTP request.
  const err = new Error('device-proof-required');
  err.httpStatus = 401;
  err.reason = 'device-proof-required';
  throw err;
}

// C5 (v2→v3 设备补绑) —— 本批次客户端契约内**不提供** (REMOTE_PASSIVE_MITM_PLAN
// §10.1 原计划的补绑路径在此核对后收敛删除).
//
// 核对结论 (审查修复-客户端, 2026-08-20): 服务端 DeviceRegistry 的槽位
// (deviceId) 只在登录 (remember=true) 时刻铸造; handleRegisterDeviceControl
// 对未知 deviceId 返回 401 no-device, 且 ridProof 必须由 registry **当前
// ridHex** 派生 Kp_rid 验证. 而 v2 / crypto:off 旧记录不带 deviceId —— 客户端
// 无法自造一个服务端存在槽位的 id (自造必然 no-device), 也无法在无服务端配合
// 下为新 R 铸造槽位. 因此「旧无设备字段记录补绑升级到 v3」在本批次无服务端
// 配合时必然失败; 上一版实现 (maybeUpgradeToV3 + sendRegisterDeviceControl
// 用 state.ksKey 派生 ridProof, 且自造 randomUUID deviceId) 是「声称支持但
// 实际永远失败」的死代码, 已删除.
//
// 无设备字段记录真实可用的恢复能力保持为: ① sessionStorage/IndexedDB 的 Ks →
// resume; ② Ks 失效且 R 服务端 device-bound → legacy 裸 `{ r }` refresh
// (restoreSession else 分支, 见下); ③ 无 R 或 R 无绑定 → C4/R_NO_DEVICE 拒绝
// 落登录. 要获得 device-proof 离线恢复 (无 Ks 无 R 明文) 需用户重新登录
// (remember=true) 重新绑定设备. 若主 Agent 后续裁决服务端新增「为现存 R 铸造
// deviceId」控制端点, 再在本文件恢复补绑路径.

async function restoreSession(origFetch) {
  const rec = readSession({ strict: true });
  // v9: sessionStorage records v1 (b64 Ks bytes) and v2 both restore cleanly —
  // the record shape never carried a CryptoKey. Only IndexedDB v1 records do
  // (handled below). Any non-empty record that is not a usable Ks record is
  // corrupt; do not silently fall through to a weaker recovery path.
  if (rec) {
    if (!((rec.v === 1 || rec.v === 2 || rec.v === 3) && typeof rec.sessionId === 'string' && typeof rec.ks === 'string')) {
      const failure = new Error('corrupt session record');
      failure.code = 'DSH_CORRUPT_SESSION';
      throw failure;
    }
    try {
      return await restoreFromRecord(rec);
    } catch (err) {
      console.error('[remote-my-dsh] corrupt session record:', err);
      throw err;
    }
  }
  // No sessionStorage record → try the remember-this-device resume handshake.
  let idb = null;
  try {
    idb = await withTimeout(idbGet(), BOOT_TIMEOUT_MS, 'IndexedDB read');
  } catch (err) {
    console.error('[remote-my-dsh] IndexedDB read failed:', err);
    // Any ordinary IndexedDB failure is a bootstrap failure, not an empty
    // store. Falling through would downgrade a crypto-on tab to plaintext.
    throw err;
  }
  // Recovery chain (REMOTE_AUTH_REFRESH_PLAN §3.3):
  //   1. sessionStorage Ks record (handled above, zero network round-trips)
  //   2. IndexedDB Ks record → resume handshake (the in-memory main session
  //      may still be alive)
  //   3. IndexedDB v3 device metadata → device-proof refresh
  // A resume 401 with no-session may strip only the dead Ks fields from a
  // device-bound v3 record. No complete R is retained or sent by this client.
  if (idb && (idb.v === 2 || idb.v === 3) && idb.remember === true && typeof idb.ks === 'string') {
    try {
      return await resumeHandshake(origFetch, idb);
    } catch (err) {
      console.error('[remote-my-dsh] resume handshake failed:', err);
      // A wedged resume is a boot failure, not an absent session: do not
      // release the gates into plaintext passthrough.
      if (err && err.code === 'DSH_BOOT_TIMEOUT') throw err;
      // Only a resume 401 whose reason is "no-session" means the gateway no
      // longer knows this remembered session (expired / rotated / restarted).
      // A v3 device-bound record may then strip only its dead Ks fields and
      // fall through to device-proof refresh. A legacy record has no safe
      // recovery path and must fail closed to /login.
      //
      // REMOTE_PASSIVE_MITM_PLAN §6.3: `no-challenge` (one-shot challenge
      // expired / already consumed / binding mismatch) and `bad-proof` (the
      // Ks-derived AEAD proof failed) are NOT evidence the session died — they
      // are transient one-shot failures a healthy session hits under network
      // jitter or a replayed handshake. Degrading to refresh (and destroying
      // the remembered Ks) on those would be a real-user regression: the
      // session is alive but the restore chain would nuke it. So they (and any
      // 401 whose reason is not no-session) keep the remembered Ks and fail
      // closed — the tab is gated and sent to /login to retry.
      if (err && err.httpStatus === 401 && err.reason === 'no-session') {
        // The gateway no longer knows this remembered session (expired /
        // rotated / gateway restarted). Only a device-bound v3 record can
        // continue: strip the dead Ks fields and use its device proof below.
        // Without device metadata there is nothing safe to restore; clear the
        // record and fail closed to /login.
        if (idb && typeof idb.ridHex === 'string') {
          try {
            await idbRemoveKs();
          } catch {
            // best-effort
          }
          // fall through to device-proof refresh below (uses the in-memory
          // `idb` snapshot we already hold)
        } else {
          try {
            await idbClear();
          } catch {
            // ignore
          }
          throw err;
        }
      } else {
        // Only resume HTTP 401 is recoverable via the refresh tier. Network,
        // malformed, MAC and conf-mismatch failures must reject so the
        // transport remains gated and the tab is sent to /login.
        throw err;
      }
    }
  }
  // ③ Device-proof refresh tier: only a v3 remembered record with ridHex and
  // the device key pair can recover after the main Ks is gone. The complete R
  // is never stored in this client record and is never sent in HTTP. Legacy
  // v2/R-only records are deliberately rejected locally and routed to /login.
  if (idb && idb.v === 3 && idb.remember === true && typeof idb.ridHex === 'string') {
    try {
      const hasDeviceFields = typeof idb.deviceId === 'string' &&
        typeof idb.devicePriv === 'string' && typeof idb.devicePub === 'string';
      if (!hasDeviceFields) {
        const failure = new Error('refresh credential is not device-bound');
        failure.httpStatus = 401;
        failure.reason = 'R_NO_DEVICE';
        throw failure;
      }
      const refreshed = await deviceRefreshHandshake(origFetch, idb);
      // Persist only the new ridHex and the device key pair. The encrypted R
      // response is consumed in memory and is never written to IndexedDB.
      try {
        await idbPutRecord({
          v: 3,
          sessionId: refreshed.sessionIdB64,
          ks: b64(refreshed.ksKey),
          seqC2s: refreshed.c2sSeq.next,
          seqS2cNext: refreshed.s2cSeq.next,
          remember: true,
          ridHex: refreshed.newRidHex,
          deviceId: idb.deviceId,
          devicePriv: idb.devicePriv,
          devicePub: idb.devicePub,
        });
      } catch (writeErr) {
        // Best-effort: a failed write only loses the next-restore convenience.
        console.error('[remote-my-dsh] failed to persist device-refreshed session:', writeErr);
      }
      return refreshed;
    } catch (err) {
      console.error('[remote-my-dsh] refresh handshake failed:', err);
      // A wedged refresh is a boot failure, not an absent session.
      if (err && err.code === 'DSH_BOOT_TIMEOUT') throw err;
      if (err && err.httpStatus === 401 && err.reason === 'R_NO_DEVICE') {
        // No safe recovery exists for a legacy or malformed record: clear it
        // and fail closed to /login so the user re-logs in and re-binds a device.
        console.warn('[remote-my-dsh] refresh credential is not device-bound; re-login to bind the device');
        try {
          await idbClear();
        } catch {
          // ignore
        }
        throw err;
      }
      if (err && err.httpStatus === 401) {
        try {
          await idbClear();
        } catch {
          // ignore
        }
        throw err;
      }
      throw err;
    }
  }
  // Legacy v1/v2 records and R-only records are not safe recovery material.
  // Keep a usable Ks-only record for resume; clear every other malformed or
  // deprecated shape so a naked R can never be sent by this client.
  if (
    idb &&
    !((idb.v === 2 || idb.v === 3) && typeof idb.ks === 'string' &&
      (idb.ridHex === undefined || typeof idb.ridHex === 'string'))
  ) {
    try {
      await idbClear();
    } catch {
      // ignore
    }
    const failure = new Error('device-proof-required');
    failure.httpStatus = 401;
    failure.reason = 'device-proof-required';
    throw failure;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Rotation (PLAN §5.2): a `rot` frame decrypted under the current s2c key is
// verified by definition — switch to Ks' = HKDF(Ks, server_random) + new
// sessionId, keep the old s2c key for the in-flight grace window.
// ---------------------------------------------------------------------------
async function handleRot(state, p) {
  if (typeof p.serverRandom !== 'string' || typeof p.newSessionId !== 'string') {
    throw new Error('remote-my-dsh: malformed rot frame');
  }
  const serverRandom = unb64(p.serverRandom);
  const newId = unb64(p.newSessionId);
  if (serverRandom.length !== 32 || newId.length !== 16) {
    throw new Error('remote-my-dsh: rot frame carries the wrong payload sizes');
  }
  // Chained derivation (v6): never returns to k. v9: bytes in, bytes out —
  // the derived Ks' is held directly (no CryptoKey import).
  const newKsKey = await deriveRotatedKey(state.ksKey, serverRandom);
  const dirs = await deriveDirectionKeys(newKsKey);
  const newC2s = await aeadKeyFromBytes(dirs.c2s);
  const newS2c = await aeadKeyFromBytes(dirs.s2c);
  const newIdB64 = b64(newId);
  state.oldS2cKey = { key: state.s2cKey, until: Date.now() + KEY_GRACE_MS };
  state.sessionId = newId;
  state.sessionIdB64 = newIdB64;
  state.ksKey = newKsKey;
  state.c2sKey = newC2s;
  state.s2cKey = newS2c;
  state.persist({ sessionIdB64: newIdB64, ksB64: b64(newKsKey) });
}

/**
 * Decode one s2c frame with MAC verification, seq acceptance and automatic
 * rotation. Returns the parsed payload (a `rot` frame is applied and reported
 * as { t: 'rot' }), or null for dup/stale/ahead/other-direction frames. Throws
 * only on authentication failure (MAC) — the connection is dead but the
 * session survives (PLAN §5.2).
 */
async function decodeS2c(state, raw) {
  let decoded;
  try {
    decoded = await decodeFrame(state.s2cKey, raw);
  } catch (err) {
    const old = state.oldS2cKey;
    if (old && old.until > Date.now()) {
      try {
        decoded = await decodeFrame(old.key, raw);
      } catch {
        throw err;
      }
    } else {
      throw err;
    }
  }
  if (decoded.dir !== DIR_S2C) return null;
  const verdict = state.acceptS2c(decoded.seq);
  if (verdict !== 'ok') return null;
  const p = parsePayload(decoded.payload);
  if (p.t === 'rot') {
    await handleRot(state, p);
    return { t: 'rot' };
  }
  return p;
}

export {
  SessionState,
  restoreSession,
  refreshHandshake,
  decodeS2c,
  readSession,
  withTimeout,
  SESSION_KEY,
  BOOT_TIMEOUT_MS,
  deviceRefreshHandshake,
};
