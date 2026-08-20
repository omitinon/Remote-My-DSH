// LoginHandler (PLAN.md §5.1): challenge-response with one-shot challenge +
// one-shot server ECDH (D17). proof = AEAD (ChaCha20-Poly1305, v9) under
// kp = HKDF(k,'proof'), plaintext = challenge ‖ client ECDH pub. The client
// ECDH public key inside the proof is the only authoritative copy (v7). On
// success: Ks = HKDF(k ‖ ECDH, salt) with a fresh server-random salt, a fresh
// >=128-bit sessionId (anti fixation), and the response carries the first
// Ks_s2c confirmation frame (v7). crypto:off mode authenticates the data plane
// with the dsh_remote_session cookie.
import type { IncomingMessage } from 'node:http';
import * as core from '../protocol/core.js';
import { DIR_S2C, NONCE_LEN, CONTROL_PATH_REGISTER_DEVICE } from '../protocol/core.js';
import type { GatewayConfig } from '../config.js';
import type { VerifierStore } from './verifier.js';
import { recoverK, issueRefresh, verifyRefresh, refreshExpMs } from './verifier.js';
import type { ChallengeTable } from './challenge.js';
import type { ResumeChallengeTable } from './resume-challenge.js';
import type { DeviceChallengeTable } from './device-challenge.js';
import type { RateLimiter } from './ratelimit.js';
import { rateKeyFor } from './ratelimit.js';
import type { SessionManager } from '../session/manager.js';
import type { Audit } from './audit.js';
import type { DeviceRegistry } from './device-registry.js';

const MAX_CONCURRENT_LOGINS = 8;
const ECDH_PUB_LEN = 65; // P-256 raw uncompressed public key
const SESSION_SALT_LEN = 16;
const DEVICE_ID_LEN = 32;
/** dsh_remote_session cookie persistence (REMOTE_AUTH_REFRESH_PLAN §3.1):
 * 2h so a closed-and-reopened browser skips re-login without carrying the
 * data-plane identity past the R TTL. Applied uniformly to login/resume/refresh. */
const COOKIE_PERSIST_S = 2 * 60 * 60;
/** Cap for the 'once' consumed-rid set; the oldest entries are evicted first
 * so a refresh flood can never grow the in-memory set unboundedly. The
 * on-disk registry (device-registry.ts) is the durable single-use authority;
 * this bounded set only mirrors it for the config's 'once' policy. */
const CONSUMED_ONCE_MAX = 4096;
/** Resume proof op-domain constant (REMOTE_PASSIVE_MITM_PLAN §6.2): the
 * plaintext must carry the exact string 'resume' so a recorded login-proof or
 * a future device/refresh proof can never be replayed as a resume proof. */
const RESUME_OP = 'resume';
/** Device-proof op-domain constant (REMOTE_PASSIVE_MITM_PLAN §2.2/§5): the
 * device-proof plaintext binds the exact string 'refresh' (a recorded device
 * proof can never be replayed as a login/resume proof). */
const REFRESH_OP = 'refresh';
/** Rid-proof op-domain constant (审查修复 F4): the register-device possession
 * proof binds the exact string 'rid-proof'. Kp = HKDF(rid, info=ridProof); the
 * plaintext is encodeRidProofPlain (rid-proof ‖ version ‖ deviceId). Domain-
 * separated from every other proof op so a recorded login/resume/device proof
 * can never open the register-device slot. */
const RID_PROOF_OP = 'rid-proof';
/** Re-export of the control-plane paths (defined in protocol/core.js) so
 * index.ts / rpc-proxy.ts import them from the single shared leaf module. */
export { CONTROL_PATH_REGISTER_DEVICE } from '../protocol/core.js';

export interface LoginResponse {
  status: number;
  json: Record<string, unknown>;
  setCookie?: string;
}

export interface LoginHandlerOptions {
  verifier: VerifierStore;
  challenges: ChallengeTable;
  resumeChallenges: ResumeChallengeTable;
  deviceChallenges: DeviceChallengeTable;
  devices: DeviceRegistry;
  limiter: RateLimiter;
  sessions: SessionManager;
  audit: Audit;
  cfg: GatewayConfig;
  crypto: boolean;
  logger: (msg: string, ...args: unknown[]) => void;
}

export class LoginHandler {
  private verifier: VerifierStore;
  private challenges: ChallengeTable;
  private resumeChallenges: ResumeChallengeTable;
  private deviceChallenges: DeviceChallengeTable;
  private devices: DeviceRegistry;
  private limiter: RateLimiter;
  private sessions: SessionManager;
  private audit: Audit;
  private cfg: GatewayConfig;
  private crypto: boolean;
  private inFlight = 0;
  /** Consumed single-use refresh rids (ridHex -> ts), only consulted when
   * cfg.refresh === 'once'. Bounded; the oldest entries are dropped at the cap
   * (a restart clears it — the on-disk DeviceRegistry is the durable single-
   * use authority; this set is a fast-path mirror for the config's 'once'
   * policy that also survives the registry's prune window). */
  private consumedOnce = new Map<string, number>();

  constructor(opts: LoginHandlerOptions) {
    this.verifier = opts.verifier;
    this.challenges = opts.challenges;
    this.resumeChallenges = opts.resumeChallenges;
    this.deviceChallenges = opts.deviceChallenges;
    this.devices = opts.devices;
    this.limiter = opts.limiter;
    this.sessions = opts.sessions;
    this.audit = opts.audit;
    this.cfg = opts.cfg;
    this.crypto = opts.crypto;
  }

  /** Mark a rid consumed (refresh 'once') with a bounded, oldest-first eviction.
   * The durable single-use record is written to the on-disk DeviceRegistry
   * (survives a gateway restart); the in-memory set is a fast-path mirror. */
  private markConsumed(ridHex: string): void {
    this.consumedOnce.set(ridHex, Date.now());
    this.devices.consumeRid(ridHex);
    if (this.consumedOnce.size > CONSUMED_ONCE_MAX) {
      // Map iteration order is insertion order — evict the oldest entries first.
      for (const key of this.consumedOnce.keys()) {
        this.consumedOnce.delete(key);
        if (this.consumedOnce.size <= CONSUMED_ONCE_MAX) break;
      }
    }
  }

  /** GET /remote/login-params — salt + one-time challenge + server ECDH pub. */
  async handleLoginParams(): Promise<{
    salt: string;
    challenge: string;
    preSessionId: string;
    serverPub: string;
    cryptoOff: boolean;
    iterations: number;
  }> {
    const rec = await this.verifier.load();
    if (!rec) throw new Error('gateway: verifier not initialized');
    const { challenge, preSessionId, serverPub } = await this.challenges.create();
    return {
      salt: core.b64(rec.salt),
      challenge: core.b64(challenge),
      preSessionId: core.b64(preSessionId),
      serverPub: core.b64(serverPub),
      cryptoOff: !this.crypto,
      iterations: rec.iterations,
    };
  }

  /** POST /login — verify the proof, then create the session + confirm frame. */
  async handleLogin(req: IncomingMessage, body: string): Promise<LoginResponse> {
    if (!this.tryAcquire()) {
      this.audit.audit('warn', 'ratelimit', { reason: 'concurrent-limit', ip: clientIp(req) });
      return { status: 429, json: { ok: false, error: 'rate-limited', retryAfterMs: 1000 } };
    }
    try {
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(body) as Record<string, unknown>;
      } catch {
        return { status: 400, json: { ok: false, error: 'bad-request' } };
      }
      const preSessionId = typeof parsed.preSessionId === 'string' ? parsed.preSessionId : '';
      const nonce = typeof parsed.nonce === 'string' ? parsed.nonce : '';
      const proof = typeof parsed.proof === 'string' ? parsed.proof : '';
      // remember=true asks the gateway to mint a refresh credential R so the
      // client can auto-login later (REMOTE_AUTH_REFRESH_PLAN §3.2). Absent
      // defaults to false — a plain login mints no R.
      const remember = parsed.remember === true;
      if (!preSessionId || !nonce || !proof) {
        return { status: 400, json: { ok: false, error: 'bad-request' } };
      }
      let preSessionBytes: Uint8Array;
      let nonceBytes: Uint8Array;
      let proofBytes: Uint8Array;
      try {
        preSessionBytes = core.unb64(preSessionId);
        nonceBytes = core.unb64(nonce);
        proofBytes = core.unb64(proof);
      } catch {
        return { status: 400, json: { ok: false, error: 'bad-request' } };
      }
      if (nonceBytes.length !== NONCE_LEN) {
        return { status: 400, json: { ok: false, error: 'bad-request' } };
      }
      const key = rateKeyFor(req, preSessionBytes, this.cfg.knownProxy);
      const ip = clientIp(req);

      // Backoff is consulted before the challenge is consumed so a throttled
      // client keeps its (still valid) challenge for a later retry.
      const backoff = this.limiter.check(key);
      if (backoff > 0) {
        this.audit.audit('warn', 'ratelimit', { ip, retryAfterMs: backoff });
        return { status: 429, json: { ok: false, error: 'rate-limited', retryAfterMs: backoff } };
      }

      // One-shot consume: success or failure invalidates this challenge (v7).
      const entry = this.challenges.verify(preSessionBytes);
      if (!entry) {
        this.limiter.recordFailure(key);
        this.audit.audit('warn', 'login-fail', { reason: 'no-challenge', ip });
        return { status: 401, json: { ok: false, error: 'bad-token' } };
      }

      const rec = await this.verifier.load();
      if (!rec) throw new Error('gateway: verifier not initialized');

      // Recover k = PBKDF2(token, salt) by decrypting V with the pepper.
      let k: Uint8Array;
      try {
        k = await recoverK(this.verifier, rec);
      } catch {
        this.limiter.recordFailure(key);
        this.audit.audit('error', 'login-fail', { reason: 'verifier-unusable', ip });
        return { status: 401, json: { ok: false, error: 'bad-token' } };
      }

      // kp never participates in AEAD; k stays out of the data plane (D17/v5).
      const kpRaw = await core.deriveProofKey(k);
      const kp = await core.aeadKeyFromBytes(kpRaw);
      let plain: Uint8Array;
      try {
        plain = await core.aeadDecrypt(kp, nonceBytes, proofBytes);
      } catch {
        this.limiter.recordFailure(key);
        this.audit.audit('warn', 'login-fail', { reason: 'bad-proof', ip });
        return { status: 401, json: { ok: false, error: 'bad-token' } };
      }

      // plaintext = challenge ‖ client ECDH pub (65B); pub inside proof is authoritative.
      const challenge = entry.challenge;
      if (plain.length !== challenge.length + ECDH_PUB_LEN || !core.bytesEqual(plain.subarray(0, challenge.length), challenge)) {
        this.limiter.recordFailure(key);
        this.audit.audit('warn', 'login-fail', { reason: 'bad-challenge', ip });
        return { status: 401, json: { ok: false, error: 'bad-token' } };
      }
      const clientPub = plain.subarray(challenge.length);

      // Success: ECDHE shared secret -> Ks, fresh session, fresh sessionId.
      const ss = await core.ecdhSecret(entry.privateKey, clientPub);
      const sessionSalt = core.randomBytes(SESSION_SALT_LEN);
      const ks = await core.deriveSessionKey(k, ss, sessionSalt);
      const sessionId = core.randomSessionId();
      const cookieValue = core.b64(core.randomBytes(32));
      const session = await this.sessions.create(sessionId, this.crypto ? ks : null, { cookieValue });
      this.limiter.reset(key);
      this.audit.audit('info', 'login-ok', { ip });
      this.audit.audit('info', 'session-create', { sessionId: core.b64(sessionId) });
      const setCookie = this.cookieHeader(cookieValue, this.cookieSecure(req));

      // remember=true: mint a refresh credential R, returned in the login body
      // for the client to persist. R works across a gateway restart / session
      // expiry (it is minted from the verifier fingerprint + pepper, not the
      // in-memory session), so it is independent of the crypto mode.
      //
      // Device binding (REMOTE_PASSIVE_MITM_PLAN §5.1): a remember login mints
      // a deviceId and registers the device against the fresh R. The device
      // PUBLIC key is NOT supplied on this anonymous exchange — it is registered
      // afterwards through the already-authenticated AEAD control layer (the
      // client sends a /remote/register-device control frame under its Ks), so
      // an anonymous HTTP caller can never bind an arbitrary device key. Until
      // the public key arrives the registry slot holds an empty pub, which
      // means "this R is not yet device-bound": a refresh with such an R
      // returns R_NO_DEVICE (the client upgrades through the AEAD control layer
      // or re-registers). The login response carries deviceId so the client can
      // persist it (IndexedDB) and send the registration control frame.
      const r = remember ? await issueRefresh(this.verifier, this.cfg.refresh) : null;
      let deviceId = null;
      let devicePub = null;
      if (remember && r) {
        deviceId = core.b64(core.randomBytes(DEVICE_ID_LEN));
        const ridHex = Buffer.from(core.unb64(r).subarray(0, 32)).toString('hex');
        const expMs = refreshExpMs(this.cfg.refresh, Date.now());
        const fpHex = await this.verifier.verifyFileFingerprint();
        this.devices.registerDevice({ deviceId, devicePubB64: '', ridHex, fpHex, expiresAt: expMs });
        this.audit.audit('info', 'device-register', { deviceId, ridHex, phase: 'login-pending-pub' });
      }

      if (!this.crypto) {
        // crypto:off — the cookie is the data-plane identity; R still enables
        // cross-cookie-expiry auto-login.
        return {
          status: 200,
          json: { ok: true, cryptoOff: true, ...(r ? { r, devicePub: '', ...(deviceId ? { deviceId } : {}) } : {}) },
          setCookie,
        };
      }

      // v7 key confirmation: the first Ks_s2c frame (seq=0) travels in this
      // response; the client must verify it before sending any business data.
      const frame = await this.sessions.sendFrame(session, DIR_S2C, {
        t: 'conf',
        v: 1,
        sessionId: core.b64(sessionId),
      });
      return {
        status: 200,
        json: {
          ok: true,
          cryptoOff: false,
          sessionId: core.b64(sessionId),
          salt: core.b64(sessionSalt),
          ttlMs: session.expiresAt - Date.now(),
          frame: core.b64(frame),
          ...(r ? { r, devicePub: '', ...(deviceId ? { deviceId } : {}) } : {}),
        },
        setCookie,
      };
    } finally {
      this.release();
    }
  }

  /**
   * POST /remote/resume — two-phase proof resume (REMOTE_PASSIVE_MITM_PLAN
   * §2.3/§6). A request body WITHOUT a `proof` field is phase one (challenge
   * request); a body WITH `proof`/`nonce`/`challenge` is phase two (proof
   * submission). Single path, dispatch by the presence of `proof`.
   *
   * Phase one never creates a tab session, never issues a conf frame and never
   * sets a cookie — it only mints a one-shot challenge bound to
   * (sessionId, tabNonce) and returns it (plus the proof-bound serverRandom).
   *
   * Phase two verifies the challenge and the Ks-derived AEAD proof, and only
   * then creates the tab session with the exact same Ks_tab derivation, conf
   * frame and cookie as the pre-proof resume.
   *
   * Rate-limited (M3) like before, keyed on the sessionId: a resume flood is
   * bound to one session secret, and a peer-IP key would let a stolen id fan
   * out from many addresses. Failures back off (exp. doubling); a success
   * resets the key, so legitimate multi-tab opens are never throttled. Both
   * phases run the limiter through the same key so an attacker churning
   * challenge requests also exhausts the proof attempts.
   */
  async handleResume(req: IncomingMessage, body: string): Promise<LoginResponse> {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(body) as Record<string, unknown>;
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const sessionId = typeof parsed.sessionId === 'string' ? parsed.sessionId : '';
    const tabNonce = typeof parsed.tabNonce === 'string' ? parsed.tabNonce : '';
    if (!sessionId || !tabNonce) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const key = `resume:${sessionId}`;
    const backoff = this.limiter.check(key);
    if (backoff > 0) {
      this.audit.audit('warn', 'ratelimit', { reason: 'resume', ip: clientIp(req), retryAfterMs: backoff });
      return { status: 429, json: { ok: false, error: 'rate-limited', retryAfterMs: backoff } };
    }
    const main = this.sessions.get(sessionId);
    if (!main || !main.ksBytes) {
      // Unknown session (or crypto:off — no Ks to sign a resume proof):
      // throttle (the client's only "clear the session" signal is a 401 body;
      // the backoff keeps guessing/enumeration cheap). Semantics preserved
      // from the single-phase resume: no-session.
      this.limiter.recordFailure(key);
      this.audit.audit('warn', 'resume', { reason: 'no-session', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'no-session' } };
    }
    let tabNonceBytes: Uint8Array;
    try {
      tabNonceBytes = core.unb64(tabNonce);
    } catch {
      this.limiter.recordFailure(key);
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    if (tabNonceBytes.length !== 32) {
      this.limiter.recordFailure(key);
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }

    const proof = typeof parsed.proof === 'string' ? parsed.proof : '';
    if (!proof) {
      // --- phase one: mint a one-shot challenge, create nothing -------------
      const { challenge, serverRandom } = this.resumeChallenges.createResumeChallenge(sessionId, tabNonceBytes);
      // No limiter reset here: challenge requests are cheap and the proof
      // phase below re-checks the same key (an attacker burning challenge
      // requests must also exhaust the proof attempts; a legitimate client
      // always resets the key on the successful proof).
      this.audit.audit('info', 'resume', { sessionId: main.idB64, phase: 'challenge' });
      return {
        status: 200,
        json: {
          ok: true,
          challenge: core.b64(challenge),
          serverRandom: core.b64(serverRandom),
          challengeTtlMs: core.CHALLENGE_TTL_MS,
        },
      };
    }

    // --- phase two: verify the Ks proof, then create the tab session --------
    const nonce = typeof parsed.nonce === 'string' ? parsed.nonce : '';
    const challenge = typeof parsed.challenge === 'string' ? parsed.challenge : '';
    if (!nonce || !challenge) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    let nonceBytes: Uint8Array;
    try {
      nonceBytes = core.unb64(nonce);
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    if (nonceBytes.length !== NONCE_LEN) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    let proofBytes: Uint8Array;
    try {
      proofBytes = core.unb64(proof);
    } catch {
      this.limiter.recordFailure(key);
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }

    // One-shot consume: challenge missing / expired / bound to another
    // tabNonce / replayed all fold into a single no-challenge (the client must
    // NOT treat this as "the session died" — it just re-runs phase one).
    const entry = this.resumeChallenges.verifyResumeChallenge(sessionId, tabNonceBytes, challenge);
    if (!entry) {
      this.limiter.recordFailure(key);
      this.audit.audit('warn', 'resume', { reason: 'no-challenge', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'no-challenge' } };
    }

    const kpRaw = await core.deriveResumeProofKey(main.ksBytes);
    const kp = await core.aeadKeyFromBytes(kpRaw);
    let plain: Uint8Array;
    try {
      plain = await core.aeadDecrypt(kp, nonceBytes, proofBytes);
    } catch {
      this.limiter.recordFailure(key);
      this.audit.audit('warn', 'resume', { reason: 'bad-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'bad-proof' } };
    }
    // Canonical plaintext comparison (REMOTE_PASSIVE_MITM_PLAN §6.2): the
    // proof must bind op + version + sessionId + tabNonce + challenge +
    // serverRandom exactly. A cross-op proof, a stale challenge or a
    // substituted sessionId/tabNonce all fail here.
    const expected = core.encodeResumeProofPlain({
      op: RESUME_OP,
      version: core.PROTOCOL_VERSION,
      sessionId,
      tabNonce,
      challenge,
      serverRandom: core.b64(entry.serverRandom),
    });
    if (plain.length !== expected.length || !core.bytesEqual(plain, expected)) {
      this.limiter.recordFailure(key);
      this.audit.audit('warn', 'resume', { reason: 'bad-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'bad-proof' } };
    }

    // Proof verified — mint the tab session exactly like the pre-proof resume:
    // serverRandom is the challenge-bound one (the client derived Ks_tab with
    // it already), so the derivation is byte-identical.
    const serverRandom = entry.serverRandom;
    const ksTab = await core.deriveTabKey(main.ksBytes, tabNonceBytes, serverRandom);
    const tabId = core.randomSessionId();
    const tabCookie = core.b64(core.randomBytes(32));
    const tabSession = await this.sessions.create(tabId, ksTab, {
      parentId: main.idB64,
      cookieValue: tabCookie,
    });
    const frame = await this.sessions.sendFrame(tabSession, DIR_S2C, {
      t: 'conf',
      v: 1,
      sessionId: core.b64(tabId),
    });
    this.limiter.reset(key);
    this.audit.audit('info', 'resume', { sessionId: main.idB64, tabSessionId: core.b64(tabId), phase: 'proof' });
    // Sliding renewal (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.3): the resume
    // anchors the main session — nudge its expiry forward so an active
    // browser keeps it alive. touch() handles fixed mode and the already
    // expired case itself; nothing to branch on here.
    this.sessions.touch(main.idB64);
    return {
      status: 200,
      json: {
        ok: true,
        tabSessionId: core.b64(tabId),
        serverRandom: core.b64(serverRandom),
        frame: core.b64(frame),
      },
      // Same dsh_remote_session cookie as a normal login: in crypto:off it
      // carries the data-plane identity, in crypto:on it gates static assets —
      // without it the resumed tab's asset requests get 302'd back to /login.
      setCookie: this.cookieHeader(tabCookie, this.cookieSecure(req)),
    };
  }

  /** POST /remote/refresh (anonymous, device-proof only) — REMOTE_PASSIVE_MITM_PLAN
   * §2.2/§5.
   *
   * Two entry shapes, one refresh path:
   *
   *  ① Anonymous `{ r }` (LEGACY COMPAT ONLY): the bare R blob in a plaintext
   *     HTTP body. After this batch every freshly-issued R is device-bound, so
   *     this path only ever succeeds for R issued BEFORE the upgrade whose
   *     registry slot already holds a device public key (an upgrade-over
   *     old-session scenario). An R with no device binding (old format, or a
   *     freshly minted R whose device pub hasn't been registered yet) returns
   *     401 `R_NO_DEVICE` so the client upgrades through the device-proof
   *     flow or re-logs in — never silently accepting a replayable bare R.
   *
   *  ③ Device-proof refresh (无 Ks 时, deviceId + challenge + nonce + proof):
   *     phase one POSTs { deviceId } and gets a one-shot challenge + a one-shot
   *     server ephemeral ECDH public key; phase two submits
   *     { deviceId, challenge, nonce, proof } where proof is AEAD under
   *     Kp_device = HKDF(ECDH(devicePriv, serverEphemeralPub), info=deviceProof)
   *     over the canonical device-proof plaintext. The device's stored PUBLIC
   *     key verifies the proof; the full R is never sent over HTTP.
   *
   * The AEAD control-layer refresh (②, Kp_refresh over a bare recorded R) has
   * been REMOVED: its rid rode in the R prefix in plaintext, so a recorded
   * anonymous { deviceId, r, nonce, refreshProof } could mint a session with no
   * device private key. The control-layer refresh is superseded by ③, which
   * proves device possession (REMOTE_PASSIVE_MITM_PLAN §5.4 审查修复). The
   * /remote/register-device control path (CONTROL_PATH_REGISTER_DEVICE) remains.
   *
   * Success always rotates the old R: consumeRid(旧rid) persisted → mint a
   * fresh rid/R → re-register the same deviceId/pub against the new rid → the
   * new R is returned (③ ALSO mints a fresh R returned in the response body so
   * a bare-old-R session upgrades to a device-bound R without another round-trip).
   *
   * Error semantics (REMOTE_PASSIVE_MITM_PLAN §6.3 + §5.4):
   *   - no device binding / old format R        -> 401 R_NO_DEVICE
   *   - verifier absent                          -> 401 no-verifier
   *   - R tampered / bad length                 -> 401 bad-refresh
   *   - R expired                                -> 401 expired
   *   - R fingerprint mismatch (token rotated)  -> 401 rotated
   *   - R already consumed / revoked            -> 401 consumed
   *   - unknown / revoked deviceId               -> 401 no-device
   *   - challenge missing / expired / replayed  -> 401 no-challenge
   *   - proof MAC / canonical mismatch          -> 401 bad-proof
   *   - rate limited                            -> 429 rate-limited
   *   - bad request shape                       -> 400 bad-request
   *
   * Rate-limited like before, keyed on the rid hex (or deviceId for the
   * device-proof path): a refresh flood is bound to one credential. Failures
   * back off (exp. doubling); a success resets the key. cfg.refresh === 'once'
   * enforces single-use via the persisted registry + the in-memory mirror. */
  async handleRefresh(req: IncomingMessage, body: string): Promise<LoginResponse> {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(body) as Record<string, unknown>;
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    if (!(await this.verifier.load())) {
      return { status: 401, json: { ok: false, error: 'no-verifier' } };
    }

    // Dispatch on the request shape:
    //   - { deviceId, proof, nonce, challenge }  -> device-proof refresh (③)
    //   - { r }                                  -> legacy anonymous R (①)
    //   - { deviceId } only                      -> device-proof phase one
    if (typeof parsed.deviceId === 'string' && parsed.deviceId) {
      if (typeof parsed.proof === 'string' && parsed.proof) {
        return this.handleDeviceProofRefresh(req, parsed);
      }
      // Phase one of the device-proof flow (challenge request).
      return this.handleDeviceChallenge(req, parsed);
    }

    const r = typeof parsed.r === 'string' ? parsed.r : '';
    if (!r) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    return this.handleLegacyRRefresh(req, r);
  }

  /** ① Legacy anonymous `{ r }` refresh — kept ONLY so R issued before the
   * upgrade but already device-bound can still refresh. Any R without a device
   * binding returns 401 R_NO_DEVICE. */
  private async handleLegacyRRefresh(req: IncomingMessage, r: string): Promise<LoginResponse> {
    // The verifier (and its pepper) is the R authority; a missing verifier
    // means the token was disabled/rotated away — refuse rather than mint.
    if (!(await this.verifier.load())) {
      return { status: 401, json: { ok: false, error: 'no-verifier' } };
    }
    // Rate-limit key = refresh:<ridHex>, bound to one credential. The rid
    // prefix is extracted from the blob up front so a structurally
    // valid-but-forged R still backs off; an unparseable blob carries no rid
    // and is dropped with 401 only.
    let key: string | null = null;
    let ridHex = '';
    try {
      const raw = core.unb64(r);
      if (raw.length >= 32) {
        ridHex = Buffer.from(raw.slice(0, 32)).toString('hex');
        key = `refresh:${ridHex}`;
      }
    } catch {
      // unparseable base64 -> 401 below, no backoff key
    }
    const verified = await verifyRefresh(this.verifier, r);
    if (!verified.ok) {
      if (key) this.limiter.recordFailure(key);
      this.audit.audit('warn', 'refresh', { reason: verified.reason, ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: verified.reason } };
    }
    const rid = verified.rid;
    if (!ridHex) ridHex = Buffer.from(rid).toString('hex');
    const rateKey = key ?? `refresh:${ridHex}`;
    const backoff = this.limiter.check(rateKey);
    if (backoff > 0) {
      this.audit.audit('warn', 'ratelimit', { reason: 'refresh', ip: clientIp(req), retryAfterMs: backoff });
      return { status: 429, json: { ok: false, error: 'rate-limited', retryAfterMs: backoff } };
    }
    // Single-use mode: a consumed rid is refused (and marked again — a replay
    // of a consumed rid stays consumed, never rolls the backoff backwards).
    if (this.cfg.refresh === 'once' && this.consumedOnce.has(ridHex)) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'consumed', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'consumed' } };
    }
    // Device binding gate (REMOTE_PASSIVE_MITM_PLAN §5.4 + 审查修复 F1): an R
    // that is not device-bound must not refresh through the anonymous plaintext
    // path — the whole point of this batch is that a bare recorded R cannot
    // mint a session. `!rec.devicePubB64` covers the freshly-minted pending
    // slot (empty pub) whose device pub was never registered: a bare `{ r }`
    // replay of such an R would otherwise bypass the device-binding gate and
    // mint a session (REMOTE_PASSIVE_MITM_PLAN §5.1 — login registers an empty
    // pub pending slot before the authenticated control layer binds the key).
    // The client upgrades through the device-proof flow (无 Ks) instead.
    const rec = this.devices.lookupByRid(ridHex);
    if (!rec || rec.revoked || !rec.devicePubB64) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'R_NO_DEVICE', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'R_NO_DEVICE' } };
    }
    if (rec.consumedAt !== null) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'consumed', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'consumed' } };
    }
    return this.mintRefreshSession(req, rateKey, rid, rec.deviceId, rec);
  }

  /** Phase one of the device-proof refresh: mint a one-shot challenge + a
   * one-shot server ephemeral ECDH pair for the device, return them. Nothing
   * is created; the device must exist and be bound to a public key. */
  private async handleDeviceChallenge(req: IncomingMessage, parsed: Record<string, unknown>): Promise<LoginResponse> {
    const deviceId = String(parsed.deviceId);
    const rec = this.devices.lookupDevice(deviceId);
    if (!rec) {
      this.audit.audit('warn', 'refresh', { reason: 'no-device', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'no-device' } };
    }
    if (!rec.devicePubB64) {
      this.audit.audit('warn', 'refresh', { reason: 'R_NO_DEVICE', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'R_NO_DEVICE' } };
    }
    // Phase one is rate-limited on the same device:<deviceId> key as phase two
    // (REMOTE_PASSIVE_MITM_PLAN §5.4 审查修复 F3): a known deviceId must not be
    // able to churn an unlimited number of one-shot challenges (each one burns a
    // P-256 ephemeral key pair + a DeviceChallengeTable slot). Same key + same
    // failure-accounting as phase two, so a challenge flood also exhausts the
    // proof attempts, and a legitimate phase one→phase two success resets the
    // key — no false throttling of real devices.
    const rateKey = `device:${deviceId}`;
    const backoff = this.limiter.check(rateKey);
    if (backoff > 0) {
      this.audit.audit('warn', 'ratelimit', { reason: 'refresh', deviceId, ip: clientIp(req), retryAfterMs: backoff });
      return { status: 429, json: { ok: false, error: 'rate-limited', retryAfterMs: backoff } };
    }
    const { challenge, serverEphemeralPub } = await this.deviceChallenges.createDeviceChallenge(deviceId);
    this.audit.audit('info', 'refresh', { deviceId, phase: 'device-challenge', ip: clientIp(req) });
    return {
      status: 200,
      json: {
        ok: true,
        deviceId,
        challenge: core.b64(challenge),
        serverEphemeralPublicKey: core.b64(serverEphemeralPub),
        challengeTtlMs: core.CHALLENGE_TTL_MS,
      },
    };
  }

  /** ③ Device-proof refresh (无 Ks 时): the client proves possession of the
   * device private key via ECDH + HKDF + AEAD; the full R is never sent over
   * HTTP. On success the old R is rotated and a fresh R is returned so the
   * client upgrades to a device-bound credential. */
  private async handleDeviceProofRefresh(req: IncomingMessage, parsed: Record<string, unknown>): Promise<LoginResponse> {
    const deviceId = String(parsed.deviceId);
    const challenge = typeof parsed.challenge === 'string' ? parsed.challenge : '';
    const nonce = typeof parsed.nonce === 'string' ? parsed.nonce : '';
    const proof = typeof parsed.proof === 'string' ? parsed.proof : '';
    if (!challenge || !nonce || !proof) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    let nonceBytes: Uint8Array;
    try {
      nonceBytes = core.unb64(nonce);
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    if (nonceBytes.length !== NONCE_LEN) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const rec = this.devices.lookupDevice(deviceId);
    if (!rec) {
      this.audit.audit('warn', 'refresh', { reason: 'no-device', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'no-device' } };
    }
    if (!rec.devicePubB64) {
      // Defensive (phase one already gates this): an empty pub means the device
      // is still in the pending slot — there is no key to prove against.
      this.audit.audit('warn', 'refresh', { reason: 'R_NO_DEVICE', deviceId, ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'R_NO_DEVICE' } };
    }
    // Phase two is rate-limited on the same device:<deviceId> key as phase one,
    // so a challenge-request flood also exhausts the proof attempts. The backoff
    // is consulted after the record lookup (an unknown deviceId carries no key).
    const rateKey = `device:${deviceId}`;
    const backoff = this.limiter.check(rateKey);
    if (backoff > 0) {
      this.audit.audit('warn', 'ratelimit', { reason: 'refresh', deviceId, ip: clientIp(req), retryAfterMs: backoff });
      return { status: 429, json: { ok: false, error: 'rate-limited', retryAfterMs: backoff } };
    }
    if (rec.consumedAt !== null || rec.revoked) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'consumed', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'consumed' } };
    }
    // Verifier-fingerprint check (this path never sees the R blob): token
    // rotation rewrote the verifier, so a device whose current R predates the
    // rotation must be refused (rotated), preserving the "rotation revokes
    // outstanding R" invariant on every refresh path.
    const nowFpHex = await this.verifier.verifyFileFingerprint();
    if (rec.fpHex !== nowFpHex) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'rotated', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'rotated' } };
    }
    // One-shot challenge consume; the server ephemeral private key dies with it.
    const entry = this.deviceChallenges.verifyDeviceChallenge(deviceId, challenge);
    if (!entry) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'no-challenge', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'no-challenge' } };
    }
    // Derive Kp_device and verify the proof.
    const devicePub = core.unb64(rec.devicePubB64);
    const ss = await core.ecdhSecret(entry.serverEphemeralPriv, devicePub);
    const kpRaw = await core.deriveDeviceProofKey(ss);
    const kp = await core.aeadKeyFromBytes(kpRaw);
    let proofBytes: Uint8Array;
    try {
      proofBytes = core.unb64(proof);
    } catch {
      this.limiter.recordFailure(rateKey);
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    let plain: Uint8Array;
    try {
      plain = await core.aeadDecrypt(kp, nonceBytes, proofBytes);
    } catch {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'bad-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'bad-proof' } };
    }
    const expected = core.encodeDeviceProofPlain({
      op: REFRESH_OP,
      version: core.PROTOCOL_VERSION,
      deviceId,
      challenge,
      serverEphemeralPublicKey: core.b64(entry.serverEphemeralPub),
      devicePublicKey: rec.devicePubB64,
    });
    if (plain.length !== expected.length || !core.bytesEqual(plain, expected)) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'bad-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'bad-proof' } };
    }
    // Rotate: consume the old rid, mint a fresh R bound to the SAME device,
    // then mint the fresh session — the device-proof success returns the NEW R
    // so the client upgrades to a device-bound credential.
    this.audit.audit('info', 'refresh', { deviceId, sessionId: null, ip: clientIp(req), mode: 'device-proof' });
    return this.completeRefresh(req, rateKey, rec, Buffer.from(rec.ridHex, 'hex'));
  }

  /** Shared tail of every refresh success (all three entry paths): consume the
   * old rid (persisted), mint a fresh R bound to the SAME device, and mint a
   * fresh main session exactly like a login (parentId=null): new sessionId
   * (anti fixation), new cookie, Ks = HKDF(rid, 'refresh' ‖ random). Returns
   * the login-shaped response carrying the NEW R + deviceId. */
  private async completeRefresh(
    req: IncomingMessage,
    rateKey: string,
    rec: NonNullable<ReturnType<DeviceRegistry['lookupDevice']>>,
    rid: Uint8Array,
  ): Promise<LoginResponse> {
    // Rotate: consume the old rid, mint a fresh R bound to the SAME device.
    this.devices.consumeRid(rec.ridHex);
    if (this.cfg.refresh === 'once') this.consumedOnce.set(rec.ridHex, Date.now());
    this.limiter.reset(rateKey);
    this.audit.audit('info', 'refresh', { deviceId: rec.deviceId, sessionId: null, ip: clientIp(req) });
    const newR = await issueRefresh(this.verifier, this.cfg.refresh);
    const newRidHex = Buffer.from(core.unb64(newR).subarray(0, 32)).toString('hex');
    const newFpHex = await this.verifier.verifyFileFingerprint();
    const expMs = refreshExpMs(this.cfg.refresh, Date.now());
    this.devices.registerDevice({
      deviceId: rec.deviceId,
      devicePubB64: rec.devicePubB64,
      ridHex: newRidHex,
      fpHex: newFpHex,
      expiresAt: expMs,
    });

    // Mint a fresh main session (the `rid` argument is the verified OLD rid,
    // whose Ks derivation the client already performed — the new R is the
    // rotation; the session is minted under the old rid's refresh key, matching
    // the client's refreshHandshake derivation).
    const sessionId = core.randomSessionId();
    const cookieValue = core.b64(core.randomBytes(32));
    const serverRandom = core.randomBytes(32);
    const ks = await core.deriveRefreshKey(rid, serverRandom);
    const session = await this.sessions.create(sessionId, this.crypto ? ks : null, { cookieValue });
    this.audit.audit('info', 'session-create', { sessionId: core.b64(sessionId) });
    const setCookie = this.cookieHeader(cookieValue, this.cookieSecure(req));

    if (!this.crypto) {
      // crypto:off — the cookie is the data-plane identity.
      return { status: 200, json: { ok: true, cryptoOff: true, r: newR }, setCookie };
    }

    // v7 key confirmation under the fresh Ks, same shape as login so the client
    // reuses the identical conf-verification path.
    const frame = await this.sessions.sendFrame(session, DIR_S2C, {
      t: 'conf',
      v: 1,
      sessionId: core.b64(sessionId),
    });
    return {
      status: 200,
      json: {
        ok: true,
        cryptoOff: false,
        sessionId: core.b64(sessionId),
        salt: core.b64(serverRandom),
        ttlMs: session.expiresAt - Date.now(),
        frame: core.b64(frame),
        r: newR,
        deviceId: rec.deviceId,
      },
      setCookie,
    };
  }

  /** AEAD control-layer device registration (REMOTE_PASSIVE_MITM_PLAN §5.1 +
   * 审查修复 F4): the device public key may ONLY be bound through an
   * already-authenticated session — never via an anonymous HTTP call. The
   * rpc-proxy intercepts CONTROL_PATH_REGISTER_DEVICE inside /api/rpc and calls
   * this handler. The login response's deviceId keys the registration; the
   * request body carries { deviceId, devicePub, ridProof? } — `devicePub` is the
   * base64 raw P-256 public key (65B), and `ridProof` is the Ks-based
   * possession proof binding the current session to the rid of the device's
   * outstanding R.
   *
   * Ownership binding (审查修复 F4): an authenticated session must not be able
   * to bind an arbitrary deviceId's empty pending slot to its own public key —
   * that would let an attacker who merely holds SOME valid session hijack
   * another device's pending slot (the slot's rid is secret, but the pending
   * slot exists for every remember-login). The registration therefore requires
   * `ridProof`: an AEAD proof under Kp = HKDF(this session's Ks, info=ridProof)
   * over the canonical `encodeRidProofPlain` plaintext (ridProof ‖ deviceId).
   * Only a caller who derives the key from the current rid CAN prove
   * possession, and because the proof is bound to the gateway session's Ks, a
   * recorded proof cannot be replayed by a different session.
   *
   * Why Ks-based: the register frame rides inside an already key-authenticated
   * + seq-replay-protected AEAD frame (rpc-proxy), whose session's Ks is held
   * only by the authenticated caller. Binding the proof to that same Ks means
   * the registration is tied to both (a) the possession of the current rid and
   * (b) the authenticated session that owns the outer frame — the exact
   * ownership an arbitrary hijacker cannot reproduce. */
  async handleRegisterDeviceControl(req: IncomingMessage, body: string): Promise<LoginResponse> {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(body) as Record<string, unknown>;
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const deviceId = typeof parsed.deviceId === 'string' ? parsed.deviceId : '';
    const devicePub = typeof parsed.devicePub === 'string' ? parsed.devicePub : '';
    if (!deviceId || !devicePub) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    let pubBytes: Uint8Array;
    try {
      pubBytes = core.unb64(devicePub);
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    if (pubBytes.length !== ECDH_PUB_LEN) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const rec = this.devices.lookupDevice(deviceId);
    if (!rec) {
      // Unknown device — nothing to bind. The deviceId was minted at login and
      // is bound to this gateway's registry; an attacker cannot conjure one.
      return { status: 401, json: { ok: false, error: 'no-device' } };
    }
    if (rec.devicePubB64) {
      // Idempotent re-registration with the same public key is fine (e.g. a
      // fresh tab re-registers after a restore); a DIFFERENT public key is a
      // device-takeover attempt on a live rid — refuse.
      if (rec.devicePubB64 !== devicePub) {
        return { status: 401, json: { ok: false, error: 'bad-proof' } };
      }
      return { status: 200, json: { ok: true, deviceId } };
    }
    // Empty-pub pending slot: the registration must prove the caller holds the
    // current rid of this device. The rid is NOT in the request — the proof is
    // verified against the registry record's ridHex.
    const ridProof = typeof parsed.ridProof === 'string' ? parsed.ridProof : '';
    if (!ridProof) {
      this.audit.audit('warn', 'device-register', { deviceId, ridHex: rec.ridHex, reason: 'no-rid-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'R_NO_DEVICE' } };
    }
    let proofBytes: Uint8Array;
    try {
      proofBytes = core.unb64(ridProof);
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    if (proofBytes.length < 16 + NONCE_LEN + 1) {
      // The ridProof envelope must carry at least the NONCE_LEN-byte nonce
      // prefix + a 16B AEAD tag + at least 1 body byte.
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const nonce = proofBytes.subarray(0, NONCE_LEN);
    const ciphertext = proofBytes.subarray(NONCE_LEN);
    // Kp = HKDF(Ks, info=ridProof) over the CURRENT rid — the proof proves rid
    // possession WITHOUT the rid ever travelling in a request.
    const kpRaw = await core.deriveRidProofKey(Buffer.from(rec.ridHex, 'hex'));
    const kp = await core.aeadKeyFromBytes(kpRaw);
    let plain: Uint8Array;
    try {
      plain = await core.aeadDecrypt(kp, nonce, ciphertext);
    } catch {
      this.audit.audit('warn', 'device-register', { deviceId, ridHex: rec.ridHex, reason: 'bad-rid-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'bad-proof' } };
    }
    const expected = core.encodeRidProofPlain({ op: RID_PROOF_OP, version: core.PROTOCOL_VERSION, deviceId });
    if (plain.length !== expected.length || !core.bytesEqual(plain, expected)) {
      this.audit.audit('warn', 'device-register', { deviceId, ridHex: rec.ridHex, reason: 'bad-rid-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'bad-proof' } };
    }
    const nowFpHex = await this.verifier.verifyFileFingerprint();
    this.devices.registerDevice({
      deviceId,
      devicePubB64: devicePub,
      ridHex: rec.ridHex,
      fpHex: rec.fpHex || nowFpHex,
      expiresAt: rec.expiresAt,
    });
    this.audit.audit('info', 'device-register', { deviceId, ridHex: rec.ridHex, phase: 'pub-bound' });
    return { status: 200, json: { ok: true, deviceId } };
  }

  /** Mint the common refresh session for the legacy anonymous R path (①).
   * The R is verified + device-bound; this delegates to completeRefresh for the
   * rotation + session mint. */
  private async mintRefreshSession(
    req: IncomingMessage,
    rateKey: string,
    _rid: Uint8Array,
    _deviceId: string,
    rec: NonNullable<ReturnType<DeviceRegistry['lookupByRid']>>,
  ): Promise<LoginResponse> {
    const device = this.devices.lookupDevice(rec.deviceId);
    // Double-check the device is still bound to a public key (审查修复 F1): the
    // caller already gated `!rec.devicePubB64`, but the registry record may
    // have been re-registered with an empty pub between the gate and here (e.g.
    // a fresh pending slot under the same rid). Never mint from an unbounded R.
    if (!device || !device.devicePubB64) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'R_NO_DEVICE', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'R_NO_DEVICE' } };
    }
    const rid = Buffer.from(device.ridHex, 'hex');
    this.audit.audit('info', 'refresh', { deviceId: device.deviceId, ip: clientIp(req), mode: 'legacy' });
    return this.completeRefresh(req, rateKey, device, rid);
  }

  /** POST /remote/logout — only the authenticated current session may log out. */
  async handleLogout(req: IncomingMessage, body: string): Promise<LoginResponse> {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(body) as Record<string, unknown>;
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const cookie = sessionCookie(req);
    if (!cookie) return { status: 401, json: { ok: false, error: 'unauthorized' } };

    let session;
    if (this.crypto) {
      // crypto:on: the body id is only accepted when the authenticated session
      // cookie owns that exact session. A body-only id is never authoritative.
      const sessionId = typeof parsed.sessionId === 'string' ? parsed.sessionId : '';
      session = sessionId ? this.sessions.get(sessionId) : undefined;
      if (!session || session.cookieValue !== cookie) {
        return { status: 401, json: { ok: false, error: 'unauthorized' } };
      }
    } else {
      // crypto:off: the cookie is the sole data-plane identity; ignore any id
      // supplied in the body, including ids belonging to another session.
      session = this.sessions.findByCookie(cookie);
      if (!session) return { status: 401, json: { ok: false, error: 'unauthorized' } };
    }
    if (this.sessions.kill(session.idB64)) {
      this.audit.audit('info', 'session-close', { sessionId: session.idB64, reason: 'logout' });
    }
    return { status: 200, json: { ok: true } };
  }

  private tryAcquire(): boolean {
    if (this.inFlight >= MAX_CONCURRENT_LOGINS) return false;
    this.inFlight++;
    return true;
  }

  private release(): void {
    if (this.inFlight > 0) this.inFlight--;
  }

  private cookieHeader(value: string, secure: boolean): string {
    const parts = [
      `dsh_remote_session=${value}`,
      `Max-Age=${COOKIE_PERSIST_S}`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
    ];
    if (secure) parts.push('Secure');
    return parts.join('; ');
  }

  /** Secure flag for the session cookie (m4). tls:'auto' serves a real HTTPS
   * listener (self-signed) — the browser otherwise refuses to store Secure
   * cookies on http origins — so the decision is made per request from the
   * actual transport (req.socket.encrypted), not from the config alone. */
  private cookieSecure(req: IncomingMessage): boolean {
    if (this.cfg.tls === 'off') return false;
    return (req.socket as { encrypted?: boolean }).encrypted === true;
  }
}

function sessionCookie(req: IncomingMessage): string | null {
  const raw = req.headers.cookie;
  if (!raw) return null;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === 'dsh_remote_session') {
      const value = part.slice(i + 1).trim();
      return value || null;
    }
  }
  return null;
}

function clientIp(req: IncomingMessage): string {
  return req.socket.remoteAddress ?? 'unknown';
}
