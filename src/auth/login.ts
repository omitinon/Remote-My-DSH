// LoginHandler (PLAN.md §5.1): challenge-response with one-shot challenge +
// one-shot server ECDH (D17). proof = AEAD (ChaCha20-Poly1305, v9) under
// kp = HKDF(k,'proof'), plaintext = challenge ‖ client ECDH pub. The client
// ECDH public key inside the proof is the only authoritative copy (v7). On
// success: Ks = HKDF(k ‖ ECDH, salt) with a fresh server-random salt, a fresh
// >=128-bit sessionId (anti fixation), and the response carries the first
// Ks_s2c confirmation frame (v7). crypto:off mode authenticates the data plane
// with the remote_my_dsh_session cookie.
import type { IncomingMessage } from 'node:http';
import * as core from '../protocol/core.js';
import { DIR_S2C, NONCE_LEN } from '../protocol/core.js';
import type { GatewayConfig } from '../config.js';
import type { VerifierStore } from './verifier.js';
import { recoverK, issueRefresh, refreshExpMs } from './verifier.js';
import type { ChallengeTable } from './challenge.js';
import type { ResumeChallengeTable } from './resume-challenge.js';
import type { DeviceChallengeTable } from './device-challenge.js';
import type { RateLimiter } from './ratelimit.js';
import { rateKeyFor } from './ratelimit.js';
import type { SessionManager } from '../session/manager.js';
import type { Audit } from './audit.js';
import type { DeviceRegistry } from './device-registry.js';
import type { SigningKey } from '../server/signing-key.js';
import { canonicalLoginParams } from '../server/signing-key.js';

const MAX_CONCURRENT_LOGINS = 8;
const ECDH_PUB_LEN = 65; // P-256 raw uncompressed public key
const SESSION_SALT_LEN = 16;
const DEVICE_ID_LEN = 32;
/** remote_my_dsh_session cookie persistence (REMOTE_AUTH_REFRESH_PLAN §3.1):
 * 2h so a closed-and-reopened browser skips re-login without carrying the
 * data-plane identity past the R TTL. Applied uniformly to login/resume/refresh. */
const COOKIE_PERSIST_S = 2 * 60 * 60;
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
const REFRESH_ENVELOPE_OP = 'refresh-envelope';
const DEVICE_PROOF_RESPONSE_OP = 'device-proof-response';
const DEVICE_PROOF_REQUIRED = 'device-proof-required';

/** Return one stable key representation for equivalent base64 spellings.
 * Invalid input remains distinct; validation still happens in the proof path. */
function normalizeRefreshB64(value: string): string {
  if (!value) return '';
  try {
    return core.b64(core.unb64(value));
  } catch {
    return `invalid:${value}`;
  }
}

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
  signingKey: SigningKey;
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
  private signingKey: SigningKey;
  private inFlight = 0;
  /** Identical device-proof submissions share one rotation promise. The key
   * includes every proof input, not merely device/rid: otherwise two distinct
   * one-shot challenges (or nonce/proof submissions) could receive the same
   * session, cookie, and response envelope. */
  private refreshFlights = new Map<string, Promise<LoginResponse>>();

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
    this.signingKey = opts.signingKey;
  }

  /** GET /remote/login-params — salt + one-time challenge + server ECDH pub. */
  async handleLoginParams(): Promise<{
    salt: string;
    challenge: string;
    preSessionId: string;
    serverPub: string;
    cryptoOff: boolean;
    iterations: number;
    sig: string;
    sigAlg: 'ed25519';
    pubId: string;
  }> {
    const rec = await this.verifier.load();
    if (!rec) throw new Error('gateway: verifier not initialized');
    const { challenge, preSessionId, serverPub } = await this.challenges.create();
    const params = {
      salt: core.b64(rec.salt),
      challenge: core.b64(challenge),
      preSessionId: core.b64(preSessionId),
      serverPub: core.b64(serverPub),
      cryptoOff: !this.crypto,
      iterations: rec.iterations,
    };
    return {
      ...params,
      sig: core.b64(this.signingKey.sign(canonicalLoginParams(params))),
      sigAlg: 'ed25519',
      pubId: this.signingKey.pubId,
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

      // crypto:off has no authenticated carrier for a remembered R. Refuse
      // before creating a session, issuing R, or creating a pending registry
      // slot; never fall back to a bare HTTP refresh credential.
      if (!this.crypto && remember) {
        this.audit.audit('warn', 'login-fail', { reason: 'remember-requires-crypto', ip });
        return { status: 400, json: { ok: false, error: 'remember-requires-crypto' } };
      }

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

      // remember=true mints a device-bound R, but ordinary HTTP JSON never
      // carries the R. The client decrypts `refreshEnvelope` after deriving the
      // login ECDH secret, then continues the authenticated register-device
      // control flow. crypto:off + remember was rejected above because it has no
      // authenticated carrier for this envelope.
      const r = remember ? await issueRefresh(this.verifier, this.cfg.refresh) : null;
      let deviceId: string | null = null;
      let refreshEnvelope: string | null = null;
      let ridHex: string | null = null;
      if (remember && r) {
        deviceId = core.b64(core.randomBytes(DEVICE_ID_LEN));
        ridHex = Buffer.from(core.unb64(r).subarray(0, 32)).toString('hex');
        const expMs = refreshExpMs(this.cfg.refresh, Date.now());
        const fpHex = await this.verifier.verifyFileFingerprint();
        this.devices.registerDevice({ deviceId, devicePubB64: '', ridHex, fpHex, expiresAt: expMs });
        // The envelope is bound to this login's freshly derived Ks, not merely
        // to the raw ECDH secret. A party that can replay login ECDH material
        // still cannot open the remembered credential without the complete
        // login key derivation (k + ss + sessionSalt).
        const envelopeKey = await core.aeadKeyFromBytes(await core.deriveRefreshEnvelopeKey(ks, sessionSalt));
        const envelopeNonce = core.randomBytes(NONCE_LEN);
        const envelopePlain = core.encodeRefreshEnvelopePlain({
          op: REFRESH_ENVELOPE_OP,
          version: core.PROTOCOL_VERSION,
          deviceId,
          sessionId: core.b64(sessionId),
          challenge: core.b64(challenge),
          ridHex,
          refresh: r,
        });
        const envelopeCiphertext = await core.aeadEncrypt(envelopeKey, envelopeNonce, envelopePlain);
        const envelope = new Uint8Array(envelopeNonce.length + envelopeCiphertext.length);
        envelope.set(envelopeNonce, 0);
        envelope.set(envelopeCiphertext, envelopeNonce.length);
        refreshEnvelope = core.b64(envelope);
        this.audit.audit('info', 'device-register', { deviceId, ridHex, phase: 'login-pending-pub' });
      }

      if (!this.crypto) {
        return { status: 200, json: { ok: true, cryptoOff: true }, setCookie };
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
          ...(refreshEnvelope && deviceId ? { refreshEnvelope, deviceId } : {}),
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
      // Same remote_my_dsh_session cookie as a normal login: in crypto:off it
      // carries the data-plane identity, in crypto:on it gates static assets —
      // without it the resumed tab's asset requests get 302'd back to /login.
      setCookie: this.cookieHeader(tabCookie, this.cookieSecure(req)),
    };
  }

  /** POST /remote/refresh — device-proof only (REMOTE_PASSIVE_MITM_PLAN §2.2/§5).
   *
   * Any request containing `r` is rejected immediately with
   * `device-proof-required`, before verifier, registry, or session access. The
   * only accepted shapes are phase one `{ deviceId }` and phase two
   * `{ deviceId, challenge, nonce, proof }`. Phase one returns a one-shot
   * challenge plus server ephemeral ECDH public key; phase two proves possession
   * of the stored device private key under Kp_device and binds the proof to the
   * registry's current ridHex. The complete R never appears in HTTP JSON.
   *
   * Success atomically rotates the old rid into a durable consumed tombstone,
   * installs a fresh unconsumed rid, and returns the new R only inside the
   * response envelope. Concurrent submissions for the same device/current rid
   * share one in-flight result, so one challenge cannot mint multiple sessions.
   * The former AEAD control-layer refresh is intentionally not accepted.
   *
   * Errors: no device / missing binding -> 401; consumed or stale challenge ->
   * 401; bad proof -> 401; rate limited -> 429; malformed shape -> 400. */
  async handleRefresh(req: IncomingMessage, body: string): Promise<LoginResponse> {
    let parsed: Record<string, unknown>;
    try {
      const value: unknown = JSON.parse(body);
      if (!value || typeof value !== 'object' || Array.isArray(value)) {
        return { status: 400, json: { ok: false, error: 'bad-request' } };
      }
      parsed = value as Record<string, unknown>;
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    // A refresh credential is never accepted in an ordinary HTTP body. This
    // check deliberately precedes verifier.load(), registry lookup and all
    // session minting so a recorded `{ r }` cannot even enter the old path.
    if (Object.prototype.hasOwnProperty.call(parsed, 'r')) {
      this.audit.audit('warn', 'refresh', { reason: DEVICE_PROOF_REQUIRED, ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: DEVICE_PROOF_REQUIRED } };
    }
    if (!this.crypto) {
      return { status: 401, json: { ok: false, error: 'remember-requires-crypto' } };
    }
    if (!(await this.verifier.load())) {
      return { status: 401, json: { ok: false, error: 'no-verifier' } };
    }

    // Dispatch only on the device-proof flow:
    //   - { deviceId, proof, nonce, challenge } -> proof submission
    //   - { deviceId }                           -> challenge request
    if (typeof parsed.deviceId !== 'string' || !parsed.deviceId) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    if (typeof parsed.proof === 'string' && parsed.proof) {
      return this.handleDeviceProofRefresh(req, parsed);
    }
    return this.handleDeviceChallenge(req, parsed);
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
    const { challenge, serverEphemeralPub } = await this.deviceChallenges.createDeviceChallenge(deviceId, rec.ridHex);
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
    const current = this.devices.lookupDevice(deviceId);
    if (current) {
      // Keep idempotency for the exact same submission, but never share a
      // response across distinct one-shot challenges or proof submissions.
      // Canonicalizing the encoded fields makes equivalent base64 spellings
      // share, while nonce/proof remain part of the binding as well.
      const challenge = typeof parsed.challenge === 'string' ? parsed.challenge : '';
      const nonce = typeof parsed.nonce === 'string' ? parsed.nonce : '';
      const proof = typeof parsed.proof === 'string' ? parsed.proof : '';
      const flightKey = JSON.stringify([
        deviceId,
        current.ridHex,
        normalizeRefreshB64(challenge),
        normalizeRefreshB64(nonce),
        normalizeRefreshB64(proof),
      ]);
      const existing = this.refreshFlights.get(flightKey);
      if (existing) return existing;
      const flight = this.handleDeviceProofRefreshCore(req, parsed, current, flightKey);
      this.refreshFlights.set(flightKey, flight);
      try {
        return await flight;
      } finally {
        if (this.refreshFlights.get(flightKey) === flight) this.refreshFlights.delete(flightKey);
      }
    }
    return this.handleDeviceProofRefreshCore(req, parsed, null, null);
  }

  private async handleDeviceProofRefreshCore(
    req: IncomingMessage,
    parsed: Record<string, unknown>,
    current: NonNullable<ReturnType<DeviceRegistry['lookupDevice']>> | null,
    _flightKey: string | null,
  ): Promise<LoginResponse> {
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
    // The outer flight is keyed by the device's rid at lookup time. Re-read and
    // compare the object/rid before consuming the one-shot challenge so a
    // concurrent rotation or replacement cannot verify against another record.
    if (!rec || (current !== null && (rec !== current || rec.ridHex !== current.ridHex))) {
      this.audit.audit('warn', 'refresh', { reason: 'consumed', deviceId, ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'consumed' } };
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
    if (entry.ridHex !== rec.ridHex) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'stale-rid', deviceId, ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'consumed' } };
    }
    const expected = core.encodeDeviceProofPlain({
      op: REFRESH_OP,
      version: core.PROTOCOL_VERSION,
      deviceId,
      ridHex: rec.ridHex,
      challenge,
      serverEphemeralPublicKey: core.b64(entry.serverEphemeralPub),
      devicePublicKey: rec.devicePubB64,
    });
    if (plain.length !== expected.length || !core.bytesEqual(plain, expected)) {
      this.limiter.recordFailure(rateKey);
      this.audit.audit('warn', 'refresh', { reason: 'bad-proof', ip: clientIp(req) });
      return { status: 401, json: { ok: false, error: 'bad-proof' } };
    }
    const responseKey = await core.deriveDeviceProofResponseKey(ss);
    return this.completeRefresh(
      req,
      rateKey,
      rec,
      Buffer.from(rec.ridHex, 'hex'),
      responseKey,
      challenge,
    );
  }

  /** Rotate and mint one device-proof refresh session. The registry rotation is
   * atomic: the old rid is retained as a consumed tombstone and the new rid is
   * installed with consumedAt=null before a response can expose it. */
  private async completeRefresh(
    req: IncomingMessage,
    rateKey: string,
    rec: NonNullable<ReturnType<DeviceRegistry['lookupDevice']>>,
    rid: Uint8Array,
    responseKey: Uint8Array,
    challenge: string,
  ): Promise<LoginResponse> {
    if (!this.crypto) return { status: 401, json: { ok: false, error: 'remember-requires-crypto' } };
    const newR = await issueRefresh(this.verifier, this.cfg.refresh);
    const newRidHex = Buffer.from(core.unb64(newR).subarray(0, 32)).toString('hex');
    const newFpHex = await this.verifier.verifyFileFingerprint();
    const expMs = refreshExpMs(this.cfg.refresh, Date.now());
    // Prepare the new session and its encrypted response before touching the
    // registry. If session/frame/envelope construction fails, the old rid stays
    // usable and there is no durable credential rotation without a response.
    const sessionId = core.randomSessionId();
    const cookieValue = core.b64(core.randomBytes(32));
    const serverRandom = core.randomBytes(32);
    const ks = await core.deriveRefreshKey(rid, serverRandom);
    let session;
    try {
      session = await this.sessions.create(sessionId, ks, { cookieValue });
      const frame = await this.sessions.sendFrame(session, DIR_S2C, {
        t: 'conf',
        v: 1,
        sessionId: core.b64(sessionId),
      });
      const envelopePlain = core.encodeDeviceProofResponsePlain({
        op: DEVICE_PROOF_RESPONSE_OP,
        version: core.PROTOCOL_VERSION,
        deviceId: rec.deviceId,
        challenge,
        sessionId: core.b64(sessionId),
        ridHex: newRidHex,
        refresh: newR,
      });
      const envelopeNonce = core.randomBytes(NONCE_LEN);
      const envelopeCiphertext = await core.aeadEncrypt(
        await core.aeadKeyFromBytes(responseKey),
        envelopeNonce,
        envelopePlain,
      );
      const envelope = new Uint8Array(envelopeNonce.length + envelopeCiphertext.length);
      envelope.set(envelopeNonce, 0);
      envelope.set(envelopeCiphertext, envelopeNonce.length);

      // rotateRid() durably consumes the old rid and installs a fresh
      // unconsumed current record. There is no second in-memory consumption
      // authority: the registry is the single source of truth for all policies.
      // If the atomic registry operation loses a race or persistence fails,
      // discard the prepared but undisclosed session and do not expose a new R.
      if (!this.devices.rotateRid({
        deviceId: rec.deviceId,
        devicePubB64: rec.devicePubB64,
        oldRidHex: rec.ridHex,
        ridHex: newRidHex,
        fpHex: newFpHex,
        expiresAt: expMs,
      })) {
        this.sessions.kill(session.idB64);
        return { status: 401, json: { ok: false, error: 'consumed' } };
      }
      this.limiter.reset(rateKey);
      this.audit.audit('info', 'refresh', { deviceId: rec.deviceId, sessionId: null, ip: clientIp(req), mode: 'device-proof' });
      this.audit.audit('info', 'session-create', { sessionId: core.b64(sessionId) });
      const setCookie = this.cookieHeader(cookieValue, this.cookieSecure(req));
      return {
        status: 200,
        json: {
          ok: true,
          cryptoOff: false,
          sessionId: core.b64(sessionId),
          salt: core.b64(serverRandom),
          ttlMs: session.expiresAt - Date.now(),
          frame: core.b64(frame),
          refreshEnvelope: core.b64(envelope),
          deviceId: rec.deviceId,
        },
        setCookie,
      };
    } catch (err) {
      // SessionManager may have installed the session before a later frame or
      // envelope operation failed. It has not been disclosed, so remove it;
      // the registry is untouched unless rotateRid already completed (which is
      // the only operation below that can throw after persistence).
      if (session) this.sessions.kill(session.idB64);
      throw err;
    }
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
   * `ridProof`: an AEAD proof under Kp = HKDF(rid, info=ridProof)
   * over the canonical `encodeRidProofPlain` plaintext (rid-proof ‖ version ‖
   * deviceId). The rid is the 32-byte device key inside the R blob and never
   * travels in the request — the server derives Kp from the registry record's
   * current ridHex, so only the rid holder can prove possession. The outer
   * AEAD frame (rpc-proxy, already key-authenticated + seq-replay-protected)
   * ensures the proof is submitted by the authenticated session that owns the
   * registration; a recorded outer frame cannot be replayed by a different
   * session due to its seq window. */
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
    // Kp = HKDF(rid, info=ridProof) over the CURRENT rid — the proof proves rid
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
      `remote_my_dsh_session=${value}`,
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
    if (i > 0 && part.slice(0, i).trim() === 'remote_my_dsh_session') {
      const value = part.slice(i + 1).trim();
      return value || null;
    }
  }
  return null;
}

function clientIp(req: IncomingMessage): string {
  return req.socket.remoteAddress ?? 'unknown';
}
