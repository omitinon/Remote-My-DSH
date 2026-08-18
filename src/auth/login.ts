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
import { DIR_S2C, NONCE_LEN } from '../protocol/core.js';
import type { GatewayConfig } from '../config.js';
import type { VerifierStore } from './verifier.js';
import { recoverK, issueRefresh, verifyRefresh } from './verifier.js';
import type { ChallengeTable } from './challenge.js';
import type { RateLimiter } from './ratelimit.js';
import { rateKeyFor } from './ratelimit.js';
import type { SessionManager } from '../session/manager.js';
import type { Audit } from './audit.js';

const MAX_CONCURRENT_LOGINS = 8;
const ECDH_PUB_LEN = 65; // P-256 raw uncompressed public key
const SESSION_SALT_LEN = 16;
/** dsh_remote_session cookie persistence (REMOTE_AUTH_REFRESH_PLAN §3.1):
 * 2h so a closed-and-reopened browser skips re-login without carrying the
 * data-plane identity past the R TTL. Applied uniformly to login/resume/refresh. */
const COOKIE_PERSIST_S = 2 * 60 * 60;
/** Cap for the 'once' consumed-rid set; the oldest entries are evicted first
 * so a refresh flood can never grow the in-memory set unboundedly. */
const CONSUMED_ONCE_MAX = 4096;

export interface LoginResponse {
  status: number;
  json: Record<string, unknown>;
  setCookie?: string;
}

export interface LoginHandlerOptions {
  verifier: VerifierStore;
  challenges: ChallengeTable;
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
  private limiter: RateLimiter;
  private sessions: SessionManager;
  private audit: Audit;
  private cfg: GatewayConfig;
  private crypto: boolean;
  private inFlight = 0;
  /** Consumed single-use refresh rids (ridHex -> ts), only consulted when
   * cfg.refresh === 'once'. Bounded; the oldest entries are dropped at the cap
   * (a restart clears it — the same trust boundary that clears sessions). */
  private consumedOnce = new Map<string, number>();

  constructor(opts: LoginHandlerOptions) {
    this.verifier = opts.verifier;
    this.challenges = opts.challenges;
    this.limiter = opts.limiter;
    this.sessions = opts.sessions;
    this.audit = opts.audit;
    this.cfg = opts.cfg;
    this.crypto = opts.crypto;
  }

  /** Mark a rid consumed (refresh 'once') with a bounded, oldest-first eviction. */
  private markConsumed(ridHex: string): void {
    this.consumedOnce.set(ridHex, Date.now());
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
      const r = remember ? await issueRefresh(this.verifier, this.cfg.refresh) : null;

      if (!this.crypto) {
        // crypto:off — the cookie is the data-plane identity; R still enables
        // cross-cookie-expiry auto-login.
        return { status: 200, json: { ok: true, cryptoOff: true, ...(r ? { r } : {}) }, setCookie };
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
          ...(r ? { r } : {}),
        },
        setCookie,
      };
    } finally {
      this.release();
    }
  }

  /** POST /remote/resume — derive a child session from a persistent main session.
   * Rate-limited (M3) like login, but keyed on the sessionId only rather than
   * the peer IP: a resume flood is bound to one session secret, and a
   * peer-IP key would let a stolen id fan out from many addresses. Failures
   * back off via the shared limiter (exp. doubling); a success resets the key,
   * so legitimate multi-tab opens are never throttled. */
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
      // Unknown session: throttle (the client's only "clear the session"
      // signal is a 401 body; the backoff keeps guessing/enumeration cheap).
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
    const serverRandom = core.randomBytes(32);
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
    this.audit.audit('info', 'resume', { sessionId: main.idB64, tabSessionId: core.b64(tabId) });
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

  /** POST /remote/refresh — exchange a refresh credential R for a brand-new
   * main session (REMOTE_AUTH_REFRESH_PLAN §3.2/§3.3). R is stateless (pepper
   * HMAC + verifier fingerprint + rid), so this works even after a gateway
   * restart / main-session expiry that wiped the in-memory session resume
   * depended on. Ks = HKDF(rid, 'refresh' ‖ serverRandom) — rid is a random
   * device key inside R, never the access token.
   *
   * Rate-limited like resume but keyed on the rid hex: a refresh flood is bound
   * to one credential. Failures back off (exp. doubling); a success resets the
   * key. cfg.refresh === 'once' additionally enforces single-use via the
   * in-memory consumed set (bound 4096, oldest-first eviction). */
  async handleRefresh(req: IncomingMessage, body: string): Promise<LoginResponse> {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(body) as Record<string, unknown>;
    } catch {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    const r = typeof parsed.r === 'string' ? parsed.r : '';
    if (!r) {
      return { status: 400, json: { ok: false, error: 'bad-request' } };
    }
    // The verifier (and its pepper) is the R authority; a missing verifier
    // means the token was disabled/rotated away — refuse rather than mint.
    if (!(await this.verifier.load())) {
      return { status: 401, json: { ok: false, error: 'no-verifier' } };
    }
    // Rate-limit key = refresh:<ridHex>, bound to one credential (mirrors
    // resume's sessionId key). The rid prefix is extracted from the blob up
    // front so a structurally valid-but-forged R still backs off; an
    // unparseable blob carries no rid and is dropped with 401 only.
    let key: string | null = null;
    try {
      const raw = core.unb64(r);
      if (raw.length >= 32) key = `refresh:${Buffer.from(raw.slice(0, 32)).toString('hex')}`;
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
    const rateKey = key ?? `refresh:${Buffer.from(rid).toString('hex')}`;
    const backoff = this.limiter.check(rateKey);
    if (backoff > 0) {
      this.audit.audit('warn', 'ratelimit', { reason: 'refresh', ip: clientIp(req), retryAfterMs: backoff });
      return { status: 429, json: { ok: false, error: 'rate-limited', retryAfterMs: backoff } };
    }
    // Single-use mode: a consumed rid is refused (and marked again — a replay
    // of a consumed rid stays consumed, never rolls the backoff backwards).
    if (this.cfg.refresh === 'once') {
      const ridHex = Buffer.from(rid).toString('hex');
      if (this.consumedOnce.has(ridHex)) {
        this.limiter.recordFailure(rateKey);
        this.audit.audit('warn', 'refresh', { reason: 'consumed', ip: clientIp(req) });
        return { status: 401, json: { ok: false, error: 'consumed' } };
      }
      this.markConsumed(ridHex);
    }

    // Mint a fresh main session exactly like a login (parentId=null): new
    // sessionId (anti fixation), new cookie, Ks = HKDF(rid, 'refresh' ‖ random).
    const sessionId = core.randomSessionId();
    const cookieValue = core.b64(core.randomBytes(32));
    const serverRandom = core.randomBytes(32);
    const ks = await core.deriveRefreshKey(rid, serverRandom);
    const session = await this.sessions.create(sessionId, this.crypto ? ks : null, { cookieValue });
    this.limiter.reset(rateKey);
    this.audit.audit('info', 'refresh', { sessionId: core.b64(sessionId), ip: clientIp(req) });
    this.audit.audit('info', 'session-create', { sessionId: core.b64(sessionId) });
    const setCookie = this.cookieHeader(cookieValue, this.cookieSecure(req));

    if (!this.crypto) {
      // crypto:off — the cookie is the data-plane identity.
      return { status: 200, json: { ok: true, cryptoOff: true }, setCookie };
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
      },
      setCookie,
    };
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
