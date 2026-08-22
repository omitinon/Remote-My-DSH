// DSH remote-my-dsh — Cordis plugin entry (PLAN.md §4.3/§4.6/§7/§8, v8).
//
// Responsibilities (thin shell since batch B2):
//   1. seam-probe (startup self-check) — assert the webServer service contract
//      and that the inner webServer is bound to 127.0.0.1 (the gateway is the
//      only network entry; /api trust fence depends on a loopback Host).
//   2. Config loading from <profile>/gateway.yml (with auto token + verifier +
//      pepper bootstrap on first run, §1 out-of-the-box).
//   3. Runtime assembly: GatewayListener (src/server/listener.ts) owns the
//      gateway's own node:http/https listener lifecycle incl. hot-reload
//      rollback; SettingsApi (src/server/settings-api.ts) serves the settings
//      panel API /api/remote-my-dsh/* on the inner webServer (§4.6 table).
//   4. Control plane served by the gateway itself (/login + /remote/*):
//      handleRequest / handleUpgrade plus the /remote/login-params per-IP
//      quota (paramsPullAllowed); everything else goes through the proxy seam
//      (decideAuth/proxyRequest/proxyUpgrade) to the inner webServer port
//      read at runtime.
//   5. Token rotation (unified CLI/API/`once`/auto-timer semantics) and the
//      optional read-only control endpoint on 127.0.0.1:<controlPort> for the
//      `remote-my-dsh status` CLI (token never leaves the process on that path).
//
// Verifier-fingerprint watching is provided by SessionManager (30s sweep) — a
// fingerprint change is audited only, never fatal. Token rotation (CLI / API /
// auto) revokes outstanding R refresh credentials and old-token logins; already
// established sessions are unaffected (§REMOTE_SESSION_TOKEN_POLICY_PLAN §1.2).
import type { Context } from '@deepseek-ai/cordis';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import { probeSeam } from './server/seam.js';
import {
  cryptoEnabled,
  defaultConfig,
  effectiveIterations,
  loadGatewayConfigFile,
  paddingBytes,
  parseSessionPolicy,
  parseTokenLifetimeExp,
  profileDir,
  saveGatewayConfigFile,
  type GatewayConfig,
} from './config.js';
import { resolveTlsOptions, serverFingerprint } from './server/tls.js';
import { VerifierStore, verifierNonce } from './auth/verifier.js';
import { DeviceRegistry } from './auth/device-registry.js';
import { DeviceChallengeTable } from './auth/device-challenge.js';
import * as core from './protocol/core.js';
import { Audit } from './auth/audit.js';
import { RateLimiter } from './auth/ratelimit.js';
import { ChallengeTable, RateLimitedError } from './auth/challenge.js';
import { ResumeChallengeTable } from './auth/resume-challenge.js';
import { SessionManager } from './session/manager.js';
import { LoginHandler } from './auth/login.js';
import { loadOrCreateSigningKey } from './server/signing-key.js';
import {
  decideAuth,
  proxyRequest,
  proxyUpgrade,
  secureResponseHeaders,
} from './server/proxy.js';
import type { ProxyContext } from './server/proxy-util.js';
import { wsIsUpgrade } from './server/wsutil.js';
import {
  allowIpAllowed,
  compileAllowIps,
  compiledAllowIps,
  normalizeIp,
} from './server/allowips.js';
import { GatewayListener } from './server/listener.js';
import { isLoopbackHost } from './server/loopback.js';
import {
  accessAddresses,
  activeSessionCount,
  auditTailLines,
  BODY_LIMIT,
  SettingsApi,
  type RuntimeState,
} from './server/settings-api.js';

export const name = 'remote-my-dsh';
export const inject = ['webServer'];

// m1: light per-IP quota for GET /remote/login-params — an anonymous client
// can otherwise burn CPU (one disposable P-256 key pair + HKDF per pull) and
// churn the challenge table at will. Deliberately separate from the login
// backoff limiter and from the challenge-table-full 429: this is a fixed
// sliding window with its own retry-after, not the exponential login backoff.
const PARAMS_QUOTA_WINDOW_MS = 60_000;
const PARAMS_QUOTA_MAX = 60;

export async function apply(ctx: Context): Promise<void> {
  const logger = ctx.logger('remote-my-dsh');
  // Fail-loud seam probe: incompatible DSH -> refuse to start (PLAN.md §4.4).
  probeSeam(ctx);

  const dir = profileDir();
  const signingKey = loadOrCreateSigningKey(dir);
  const verifier = new VerifierStore(dir);

  // --- config load / first-run bootstrap -----------------------------------
  let cfg: GatewayConfig;
  let firstEnable = false;
  const loaded = loadGatewayConfigFile();
  if (loaded) {
    cfg = loaded;
  } else {
    // No gateway.yml yet: out-of-the-box bootstrap — auto token (32B random),
    // write the file, verifier/pepper created below before the listener binds.
    cfg = defaultConfig();
    if (cfg.token === 'auto') cfg.token = core.b64(core.randomBytes(32));
    saveGatewayConfigFile(cfg);
    firstEnable = true;
    logger.info('remote-my-dsh: first run — generated access token and created gateway.yml');
  }

  // --- runtime components ---------------------------------------------------
  const audit = new Audit(dir, cfg.audit);
  const managerOpts = {
    policy: parseSessionPolicy(cfg.session),
    audit,
    verifier,
    padding: paddingBytes(cfg),
  };
  // SessionManager keeps the opts object reference, so mutating managerOpts
  // applies session-policy / padding changes to future sessions without
  // rebuilding the manager (i.e. without killing any session).
  const sessions = new SessionManager(managerOpts);
  const challenges = new ChallengeTable();
  const stopChallengeSweeper = challenges.startSweeper();
  // Resume challenges are a separate table from the login challenges
  // (REMOTE_PASSIVE_MITM_PLAN §6.3): consuming one must never consume the
  // other, and each has its own sweeper/TTL.
  const resumeChallenges = new ResumeChallengeTable();
  const stopResumeChallengeSweeper = resumeChallenges.startResumeSweeper();
  // Device challenges (REMOTE_PASSIVE_MITM_PLAN §5.3): one-shot challenge +
  // disposable server ephemeral ECDH pair for the device-proof refresh. A
  // third, fully independent table so a login/resume flood cannot eat a
  // pending device challenge or vice versa.
  const deviceChallenges = new DeviceChallengeTable();
  const stopDeviceChallengeSweeper = deviceChallenges.startSweeper();
  // Device + refresh-credential registry (REMOTE_PASSIVE_MITM_PLAN §5/§10.2):
  // persisted to <profile>/remote-refresh-registry.json so consumption,
  // revocation and binding survive a gateway restart.
  const devices = new DeviceRegistry(dir);
  const limiter = new RateLimiter({ maxBackoffMs: cfg.maxBackoffMs });

  // --- m1: per-IP fixed window for /remote/login-params (anonymous pulls) ----
  const paramsPulls = new Map<string, number[]>(); // peer IP -> pull timestamps

  /** Record a params pull; returns a retry-after seconds value (>=1) when the
   * IP is over quota and the pull must be rejected with 429. Stale buckets are
   * pruned on read; the map is bounded (an L4-reflection flood of many source
   * IPs still cannot grow it unboundedly). */
  function paramsPullAllowed(ip: string): number | null {
    const now = Date.now();
    const wall = PARAMS_QUOTA_WINDOW_MS;
    const recent = (paramsPulls.get(ip) ?? []).filter((t) => now - t < wall);
    if (recent.length >= PARAMS_QUOTA_MAX) {
      paramsPulls.set(ip, recent);
      return Math.max(1, Math.ceil((recent[0] + wall - now) / 1000));
    }
    recent.push(now);
    paramsPulls.set(ip, recent);
    if (paramsPulls.size > 8192) {
      // Prune expired buckets; if still over, drop the oldest-inserted ones.
      for (const [k, v] of paramsPulls) {
        if (v.length === 0 || now - v[v.length - 1] >= wall) paramsPulls.delete(k);
      }
      if (paramsPulls.size > 8192) {
        for (const k of [...paramsPulls.keys()].slice(0, paramsPulls.size - 8192)) paramsPulls.delete(k);
      }
    }
    return null;
  }

  const makeLogin = (c: GatewayConfig): LoginHandler =>
    new LoginHandler({
      verifier,
      challenges,
      resumeChallenges,
      deviceChallenges,
      devices,
      limiter,
      sessions,
      audit,
      cfg: c,
      crypto: cryptoEnabled(c),
      logger: (msg: string, ...args: unknown[]) => logger.info(msg, ...args),
      signingKey,
    });

  let state: RuntimeState = { cfg, enabled: cfg.enabled, login: makeLogin(cfg) };
  // Fail-loud: invalid allowIps entries (bad IP or CIDR) must not silently
  // allow/deny everything at runtime — refuse to start (config validation
  // style matches validateConfig). Also primes the compiled cache (m3).
  compiledAllowIps(cfg.allowIps);
  let controlServer: http.Server | null = null;
  let lastControlPort: number | null = null;

  /** Push non-listener config into the shared runtime objects (new sessions). */
  function syncManagerOpts(c: GatewayConfig): void {
    const p = parseSessionPolicy(c.session);
    managerOpts.policy.fixed = p.fixed;
    managerOpts.policy.durationMs = p.durationMs;
    managerOpts.padding = paddingBytes(c);
    audit.configure(c.audit);
  }

  /** Persist a token: V = AEAD(pepper, k), k = PBKDF2(token, salt). */
  async function writeVerifier(store: VerifierStore, token: string, iterations: number): Promise<void> {
    const salt = core.randomBytes(16);
    const k = await core.pbkdf2(new TextEncoder().encode(token), salt, iterations);
    const pepper = await store.getPepper();
    const key = await core.aeadKeyFromBytes(pepper);
    const nonce = await verifierNonce(salt); // deterministic (same as CLI)
    const v = await core.aeadEncrypt(key, nonce, k);
    await store.save(salt, v, iterations);
  }

  function removeVerifierFiles(): void {
    for (const file of ['remote-verifier.json', 'remote-pepper.key']) {
      try {
        fs.rmSync(path.join(dir, file), { force: true });
      } catch {
        // best effort
      }
    }
  }

  // --- token rotation (unified CLI/API/`once`/auto-timer semantics) ----------
  //
  // Every rotation path shares one primitive: new 32B random token -> verifier
  // rewritten at the TOKEN tier (100k, fresh salt/V) -> config persisted ->
  // runtime state synced. Sessions are NEVER killed on rotation: it revokes R
  // refresh credentials and old-token logins only; established sessions keep
  // working (token/disable and logout-all remain the explicit revocation doors).

  async function rotateTokenInternal(): Promise<GatewayConfig> {
    const prev = state;
    const next = { ...prev.cfg, token: core.b64(core.randomBytes(32)) };
    // Fresh random 32B token — no dictionary attack surface, so the TOKEN tier
    // (100k) applies regardless of cfg.iterations (same rule as enable/CLI).
    await writeVerifier(verifier, next.token, core.PBKDF2_ITERATIONS_TOKEN);
    saveGatewayConfigFile(next);
    syncManagerOpts(next);
    state = { cfg: next, enabled: prev.enabled, login: makeLogin(next) };
    listener.setActiveConfig(next);
    audit.audit('info', 'token-rotate', {});
    return next;
  }

  // tokenLifetime auto-rotation timer (duration tiers only; 'once'/'permanent'
  // schedule nothing). Re-armed after every state change so hot reloads and
  // enable/disable transitions keep the timer in line with the live config;
  // each fire re-arms from the latest state.cfg (config may have changed).
  let tokenTimer: NodeJS.Timeout | null = null;

  function scheduleTokenRotation(c: GatewayConfig): void {
    if (tokenTimer) {
      clearTimeout(tokenTimer);
      tokenTimer = null;
    }
    if (!c.enabled) return;
    const exp = parseTokenLifetimeExp(c.tokenLifetime, Date.now());
    if (exp === 0) return; // 'once' | 'permanent' -> no scheduled rotation
    const delay = Math.max(1000, exp - Date.now());
    tokenTimer = setTimeout(async () => {
      try {
        await rotateTokenInternal();
      } catch (err) {
        logger.warn('gateway: token rotation failed: %s', (err as Error).message);
      }
      scheduleTokenRotation(state.cfg);
    }, delay);
    if (typeof tokenTimer.unref === 'function') tokenTimer.unref();
  }

  /** Socket peer address, with the IPv4-mapped `::ffff:` prefix normalized away
   *  so dual-stack '::' listeners can be matched against dotted-quad allowIps. */
  function clientIp(req: IncomingMessage): string {
    return normalizeIp(req.socket.remoteAddress ?? 'unknown');
  }

  /** Build the shared proxy context from the current gateway configuration. */
  function buildProxyContext(c: GatewayConfig): ProxyContext {
    return {
      innerPort: ctx.webServer.port,
      crypto: cryptoEnabled(c),
      sessions,
      audit,
      // AEAD control-plane handler (REMOTE_PASSIVE_MITM_PLAN §5.2): the
      // rpc-proxy intercepts control paths inside /api/rpc frames and hands
      // them here instead of forwarding to the inner DSH webServer. Currently
      // only the device-public-key registration — the AEAD control-layer
      // refresh (CONTROL_PATH_REFRESH) was removed (审查修复 F2): a bare
      // recorded R must never mint a session without device-private-key proof.
      controlHandler: async (req: IncomingMessage, path: string, body: string) => {
        if (path === core.CONTROL_PATH_REGISTER_DEVICE) {
          return state.login.handleRegisterDeviceControl(req, body);
        }
        return { status: 404, json: { ok: false, error: 'not-found' } };
      },
    };
  }

  // --- runtime assembly (batch B2 split) ------------------------------------
  // GatewayListener owns the http(s) listener lifecycle (incl. hot-reload
  // rollback); SettingsApi owns /api/remote-my-dsh/* plus the shared http
  // helpers. Both receive their closures as explicit constructor deps.

  const listener = new GatewayListener(
    { resolveTlsOptions, logger },
    { validateBound: (c, bound) => assertCryptoAllowedForHost(c, bound) },
  );
  listener.setHandlers({
    request: (req, res) => {
      void handleRequest(req, res);
    },
    upgrade: (req, socket, head) => handleUpgrade(req, socket, head),
  });

  /** Hot reload listener-affecting fields. GatewayListener commits only after
   * the candidate has bound and passed the actual-address safety check. */
  function rebuildListener(
    nextCfg: GatewayConfig,
    nextEnabled: boolean,
    previousCfg: GatewayConfig = state.cfg,
  ): Promise<{ host: string; port: number }> {
    return listener.rebuild(nextCfg, nextEnabled, {
      onSwap: () => {
        state = { cfg: nextCfg, enabled: nextEnabled, login: makeLogin(nextCfg) };
        syncManagerOpts(nextCfg);
        limiter.setMaxBackoffMs(nextCfg.maxBackoffMs);
      },
      onRollback: (prevCfg, _bound) => {
        state = { cfg: prevCfg, enabled: prevCfg.enabled, login: makeLogin(prevCfg) };
        syncManagerOpts(prevCfg);
        limiter.setMaxBackoffMs(prevCfg.maxBackoffMs);
      },
    }, previousCfg);
  }

  function stopGateway(): Promise<void> {
    return listener.stop();
  }

  const settingsApi = new SettingsApi({
    stateRef: {
      read: () => state,
      write: (next) => {
        state = next;
      },
      listening: () => listener.isListening,
      listeningAddress: () => listener.listeningAddress,
    },
    verifier,
    sessions,
    audit,
    writeVerifier,
    removeVerifierFiles,
    syncManagerOpts,
    scheduleTokenRotation,
    rotateTokenInternal,
    refreshControl,
    saveGatewayConfigFile,
    applyConfig,
    makeLogin,
    stopGateway,
    syncListenerConfig: (c) => listener.setActiveConfig(c),
    logger,
    auditDir: dir,
  });

  // --- control plane handlers ------------------------------------------------
  async function handleLoginPost(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const body = await settingsApi.readBody(req, BODY_LIMIT);
    const out = await state.login.handleLogin(req, body);
    if (out.status === 200 && state.cfg.tokenLifetime === 'once') {
      // `once` mode: consume the token on first successful use — rotate before
      // the response is written so the client always sees a post-rotation world
      // (the R just minted with the old fp dies with the rotation, per §1.2).
      await rotateTokenInternal();
    }
    settingsApi.writeLoginResponse(res, out);
  }

  /** /login (GET page + POST auth) and /remote/* control plane. */
  function handleRequest(req: IncomingMessage, res: ServerResponse): void {
    void (async () => {
      const st = state;
      const c = st.cfg;
      let pathname = '/';
      try {
        pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
        if (!st.enabled) {
          res.writeHead(
            503,
            secureResponseHeaders({ 'content-type': 'text/plain' }),
          );
          res.end('gateway disabled');
          return;
        }
        if (!allowIpAllowed(c.allowIps, clientIp(req))) {
          res.writeHead(
            403,
            secureResponseHeaders({ 'content-type': 'text/plain' }),
          );
          res.end('forbidden');
          return;
        }
        if (pathname === '/login') {
          if (req.method === 'GET') {
            settingsApi.serveLoginPage(res);
            return;
          }
          if (req.method === 'POST') {
            await handleLoginPost(req, res);
            return;
          }
          res.writeHead(405, secureResponseHeaders());
          res.end();
          return;
        }
        if (pathname === '/remote/server-signing-key') {
          if (req.method !== 'GET') {
            res.writeHead(405, secureResponseHeaders({ allow: 'GET' }));
            res.end();
            return;
          }
          settingsApi.writeJson(res, 200, {
            sigAlg: 'ed25519',
            pubId: signingKey.pubId,
            publicKeyPem: signingKey.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
          });
          return;
        }
        if (pathname === '/remote/server-fingerprint') {
          if (req.method !== 'GET') {
            res.writeHead(405, secureResponseHeaders({ allow: 'GET' }));
            res.end();
            return;
          }
          // Dynamic endpoint: deliberately not included in WEB_FILES. Under
          // HTTP this value is reference-only because an on-path attacker can
          // modify the response.
          try {
            const fingerprint = serverFingerprint(c);
            settingsApi.writeJson(res, 200, fingerprint
              ? { ok: true, referenceOnly: false, tls: c.tls, ...fingerprint }
              : { ok: true, referenceOnly: true, tls: 'off', sha256: null, algorithm: 'sha256', san: [], notAfter: null });
          } catch (err) {
            audit.audit('error', 'control-error', { reason: 'tls-fingerprint', error: String((err as Error).message ?? err) });
            settingsApi.writeJson(res, 503, { ok: false, error: 'tls-fingerprint-unavailable' });
          }
          return;
        }
        if (pathname === '/remote/login-params') {
          if (req.method !== 'GET') {
            res.writeHead(405, secureResponseHeaders({ allow: 'GET' }));
            res.end();
            return;
          }
          const retryAfter = paramsPullAllowed(clientIp(req));
          if (retryAfter !== null) {
            // m1: per-IP quota hit — distinct 429 from the challenge-table-full
            // one (same status code, different reason/audit/retry-after).
            audit.audit('warn', 'ratelimit', { reason: 'login-params-quota', ip: clientIp(req), retryAfterSec: retryAfter });
            try {
              res.writeHead(
                429,
                secureResponseHeaders({
                  'content-type': 'application/json; charset=utf-8',
                  'retry-after': String(retryAfter),
                }),
              );
              res.end(JSON.stringify({ ok: false, error: 'rate-limited' }));
            } catch {
              // response already torn down
            }
            return;
          }
          const data = await st.login.handleLoginParams();
          settingsApi.writeJson(res, 200, data);
          return;
        }
        if (pathname === '/remote/resume' && req.method === 'POST') {
          const body = await settingsApi.readBody(req, BODY_LIMIT);
          settingsApi.writeLoginResponse(res, await st.login.handleResume(req, body));
          return;
        }
        if (pathname === '/remote/logout' && req.method === 'POST') {
          const body = await settingsApi.readBody(req, BODY_LIMIT);
          settingsApi.writeLoginResponse(res, await st.login.handleLogout(req, body));
          return;
        }
        if (pathname === '/remote/refresh' && req.method === 'POST') {
          const body = await settingsApi.readBody(req, BODY_LIMIT);
          settingsApi.writeLoginResponse(res, await st.login.handleRefresh(req, body));
          return;
        }
        if (pathname.startsWith('/remote/')) {
          settingsApi.serveRemoteAsset(res, pathname);
          return;
        }
        // Double-guard (REMOTE_AUTH_REFRESH_PLAN §3.1): on the REMOTE (gateway)
        // path the settings API is read-only. The client panel hides itself when
        // remote, but a forged remote request must not be able to mutate the
        // gateway config/token through the inner webServer. GET /state and
        // GET /config stay reachable (read-only); PUT /config and the POST
        // mutation endpoints are refused here before the proxy seam is hit.
        if (pathname.startsWith('/api/remote-my-dsh/') && req.method !== 'GET') {
          settingsApi.writeJson(res, 403, { ok: false, error: 'remote-mutations-disabled' });
          return;
        }
        // Everything else (data plane, /api/remote-my-dsh/* proxied to the
        // inner webServer, static reverse proxy, SPA) -> proxy seam.
        const proxyCtx = buildProxyContext(c);
        const decision = decideAuth(req, proxyCtx, pathname);
        if (decision === 'deny') {
          settingsApi.writeJson(res, 401, { ok: false, error: 'unauthorized' });
          return;
        }
        if (decision === 'redirect') {
          res.writeHead(302, secureResponseHeaders({ location: '/login' }));
          res.end();
          return;
        }
        await proxyRequest(proxyCtx, req, res, {
          onError: (scope, err) => logger.warn('gateway proxy %s error: %s', scope, (err as Error)?.message ?? String(err)),
        });
      } catch (err) {
        if (err instanceof RateLimitedError) {
          // Challenge table full (login-params): a client-side retryable
          // condition, not a gateway fault — 429 + Retry-After, not 502.
          audit.audit('warn', 'ratelimit', { reason: 'challenge-table-full' });
          try {
            if (!res.headersSent) {
              res.writeHead(
                429,
                secureResponseHeaders({
                  'content-type': 'application/json; charset=utf-8',
                  'retry-after': String(Math.ceil(core.CHALLENGE_TTL_MS / 1000)),
                }),
              );
              res.end(JSON.stringify({ ok: false, error: 'rate-limited' }));
            } else {
              res.end();
            }
          } catch {
            // response already torn down
          }
          return;
        }
        logger.warn('gateway request error: %s', (err as Error).message);
        try {
          if (!res.headersSent) {
            res.writeHead(
              502,
              secureResponseHeaders({ 'content-type': 'text/plain' }),
            );
            res.end('bad gateway');
          } else {
            res.end();
          }
        } catch {
          // response already torn down
        }
      }
    })();
  }

  function handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    const st = state;
    const c = st.cfg;
    let pathname = '/';
    try {
      pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
      if (!st.enabled || !wsIsUpgrade(req)) {
        socket.destroy();
        return;
      }
      if (!allowIpAllowed(c.allowIps, clientIp(req))) {
        socket.destroy();
        return;
      }
      const proxyCtx = buildProxyContext(c);
      if (decideAuth(req, proxyCtx, pathname) !== 'ok') {
        socket.destroy(); // unauthenticated upgrade: never touch the inner layer
        return;
      }
      proxyUpgrade(proxyCtx, req, socket, head, pathname);
    } catch (err) {
      logger.warn('gateway upgrade error: %s', (err as Error).message);
      socket.destroy();
    }
  }

  // --- full config apply (hot reload / enable / disable) ---------------------
  /**
   * Fail-loud runtime guard (REMOTE_PASSIVE_MITM_PLAN §2.1/§9 服务端):
   * a plaintext data plane (crypto:off, no TLS) is only acceptable on a
   * loopback bind address (dev/test) or when the user explicitly opted in via
   * `allowInsecureRemote: true`. Called with the ACTUAL bound address (after a
   * successful listener bind), because the configured `host` string is not the
   * address the OS actually bound ('::' may fall back to '0.0.0.0', etc.).
   * crypto:auto/on never triggers; validateConfig deliberately stays host-blind.
   */
  function assertCryptoAllowedForHost(c: GatewayConfig, bound: { host: string; port: number }): void {
    if (c.crypto !== 'off' || c.tls !== 'off' || isLoopbackHost(bound.host)) return;
    if (!c.allowInsecureRemote) {
      throw new Error(
        `remote-my-dsh: refusing to run a plaintext (crypto:off) data plane on non-loopback host ` +
          `"${bound.host}" (${bound.host}:${bound.port}); set crypto: auto/on, bind a loopback host, ` +
          `or explicitly allow it with allowInsecureRemote: true`,
      );
    }
    logger.warn(
      'remote-my-dsh: plaintext remote data plane explicitly allowed on %s:%d (allowInsecureRemote=true)',
      bound.host,
      bound.port,
    );
  }

  /**
   * Apply a full gateway config transaction: validate and apply reversible
   * runtime changes first, persist atomically, then commit control/session
   * side effects. Listener changes cover host/port/tls/crypto; everything else
   * applies without rebuilding. Any failure restores runtime and disk state.
   */
  async function applyConfig(next: GatewayConfig, forceReload = false): Promise<{ reloaded: boolean }> {
    const prev = state;
    const modeSwitch = next.crypto !== prev.cfg.crypto || next.tls !== prev.cfg.tls;
    const listenerChange = forceReload ||
      next.host !== prev.cfg.host ||
      next.port !== prev.cfg.port ||
      next.tls !== prev.cfg.tls ||
      next.crypto !== prev.cfg.crypto;
    // Fail-loud: reject invalid allowIps/CIDR entries before changing runtime or disk.
    compileAllowIps(next.allowIps);
    let listenerChanged = false;
    try {
      if (!next.enabled) {
        await stopGateway();
        listenerChanged = prev.enabled;
        syncManagerOpts(next);
        limiter.setMaxBackoffMs(next.maxBackoffMs);
        state = { cfg: next, enabled: false, login: makeLogin(next) };
      } else if (!prev.enabled) {
        // Re-enabling: bind and validate the candidate before state is committed.
        await rebuildListener(next, true);
        listenerChanged = true;
        syncManagerOpts(next);
        limiter.setMaxBackoffMs(next.maxBackoffMs);
      } else if (!listenerChange) {
        // Immediate apply. The current actual bound address must be checked when
        // allowInsecureRemote changes even though no socket rebuild is needed.
        const bound = listener.currentBound;
        if (!bound) throw new Error('remote-my-dsh: enabled gateway has no bound listener');
        assertCryptoAllowedForHost(next, bound);
        syncManagerOpts(next);
        limiter.setMaxBackoffMs(next.maxBackoffMs);
        state = { cfg: next, enabled: true, login: makeLogin(next) };
        listener.setActiveConfig(next);
      } else {
        // Hot reload of host/port/tls/crypto. Listener validates the actual
        // bound address before swapping and keeps rollback responsibility local.
        await rebuildListener(next, true);
        listenerChanged = true;
        syncManagerOpts(next);
        limiter.setMaxBackoffMs(next.maxBackoffMs);
      }

      // Persist only after all reversible runtime changes have succeeded. This
      // prevents a rejected candidate from ever becoming the durable config.
      saveGatewayConfigFile(next);
      scheduleTokenRotation(next);
      await refreshControl(next);
      // Session invalidation is deliberately last: if persistence or the
      // control endpoint fails, rollback can still preserve established sessions.
      if (modeSwitch) sessions.killAll('mode-switch');
      if (next.enabled && listener.currentBound) logAccess(next, listener.currentBound);
      return { reloaded: listenerChanged };
    } catch (err) {
      // Restore the complete runtime view, including listener, policy, limiter,
      // control endpoint and durable config. No caller-side YAML-only rollback.
      try {
        const needsListenerRestore = prev.enabled
          ? listenerChanged || !listener.currentBound
          : listener.currentBound !== null;
        if (needsListenerRestore) {
          if (prev.enabled) await rebuildListener(prev.cfg, true, prev.cfg);
          else await stopGateway();
        }
      } catch (restoreErr) {
        logger.error('gateway: config rollback listener failed: %s', (restoreErr as Error).message);
      }
      state = prev;
      listener.setActiveConfig(prev.cfg);
      syncManagerOpts(prev.cfg);
      limiter.setMaxBackoffMs(prev.cfg.maxBackoffMs);
      scheduleTokenRotation(prev.cfg);
      try {
        await refreshControl(prev.cfg);
      } catch (restoreErr) {
        logger.error('gateway: config rollback control endpoint failed: %s', (restoreErr as Error).message);
      }
      try {
        saveGatewayConfigFile(prev.cfg);
      } catch (restoreErr) {
        logger.error('gateway: config rollback persistence failed: %s', (restoreErr as Error).message);
      }
      throw err;
    }
  }

  async function refreshControl(c: GatewayConfig): Promise<void> {
    // null or 0 => control endpoint off (0 is a well-known "disabled" value).
    const port = c.controlPort != null && c.controlPort > 0 ? c.controlPort : null;
    if (port === lastControlPort && (!port || controlServer !== null)) return;
    const old = controlServer;
    const oldPort = lastControlPort;
    if (old && port !== null && oldPort === port) {
      // A same-port control refresh must release the old socket first; a
      // candidate-first bind would deterministically fail with EADDRINUSE.
      controlServer = null;
      lastControlPort = null;
      await listener.closeServer(old);
      try {
        const candidate = await startControl(port);
        controlServer = candidate;
        lastControlPort = port;
      } catch (err) {
        // The old endpoint was already released. Leave the pointers clear and
        // let applyConfig's outer rollback report the bind failure.
        throw err;
      }
      return;
    }
    // Bind a replacement on a different port before closing the old endpoint.
    // A failed bind therefore leaves the old CLI status channel intact.
    const candidate = port == null ? null : await startControl(port);
    try {
      if (old) await listener.closeServer(old);
    } catch (err) {
      if (candidate) await listener.closeServer(candidate);
      controlServer = old;
      lastControlPort = oldPort;
      throw err;
    }
    controlServer = candidate;
    lastControlPort = port;
  }

  function startControl(port: number): Promise<http.Server> {
    return new Promise((resolve, reject) => {
      const ctl = http.createServer((req, res) => {
        const pathname = (req.url ?? '/').split('?')[0];
        if (req.method === 'GET' && pathname === '/status') {
          settingsApi.writeJson(res, 200, controlStatus());
        } else {
          settingsApi.writeJson(res, 404, { ok: false });
        }
      });
      let settled = false;
      const fail = (err: Error): void => {
        if (settled) return;
        settled = true;
        void listener.closeServer(ctl).finally(() => reject(err));
      };
      ctl.once('error', fail);
      ctl.once('listening', () => {
        if (settled) return;
        settled = true;
        ctl.off('error', fail);
        resolve(ctl);
      });
      ctl.on('error', (e: Error) => {
        if (settled) logger.warn('control endpoint error: %s', e.message);
      });
      ctl.listen(port, '127.0.0.1');
    });
  }


  function controlStatus(): Record<string, unknown> {
    const st = state;
    const bound = listener.currentBound;
    return {
      listening: bound ? `${bound.host}:${bound.port}` : null,
      tls: st.cfg.tls,
      crypto: cryptoEnabled(st.cfg) ? '开启' : '关闭',
      session: st.cfg.session,
      activeSessions: activeSessionCount(sessions),
      auditTail: auditTailLines(dir, 10),
    };
  }

  function logAccess(c: GatewayConfig, bound: { host: string; port: number }): void {
    const scheme = c.tls !== 'off' ? 'https' : 'http';
    const hostLabel = bound.host === '::' ? '[::]' : bound.host;
    logger.info(`remote-my-dsh listening on ${scheme}://${hostLabel}:${bound.port}`);
    for (const addr of accessAddresses(c)) logger.info(`  ${addr}`);
    logger.info('Windows 防火墙: 首次监听局域网口会触发系统询问，请放行一次（D11）。');
    // P0 hint: plaintext HTTP is usable on LAN; TLS is optional when the user
    // wants to prevent page-level active MITM and obtain browser trust.
    if (c.tls === 'off' && cryptoEnabled(c)) {
      logger.info(
        `  提示：明文 LAN 可用；如需防范页面级主动 MITM 并获得浏览器信任，请配置 tls:path（或按项目支持方式启用 TLS）。`,
      );
    }
  }

  // --- registration & startup ------------------------------------------------
  const unregisterApi = ctx.webServer.register({
    kind: 'prefix',
    path: '/api/remote-my-dsh',
    handler: (req, res) => {
      void settingsApi.handleApi(req, res);
    },
  });

  ctx.effect(() => {
    return async () => {
      if (tokenTimer) {
        clearTimeout(tokenTimer);
        tokenTimer = null;
      }
      unregisterApi();
      await listener.stop();
      if (controlServer) {
        const ctl = controlServer;
        controlServer = null;
        lastControlPort = null;
        await listener.closeServer(ctl);
      }
      sessions.dispose();
      stopChallengeSweeper();
      stopResumeChallengeSweeper();
      stopDeviceChallengeSweeper();
      devices.dispose();
      paramsPulls.clear();
    };
  });

  if (state.enabled) {
    if (cfg.token === 'auto') {
      // Enabled without a real token (e.g. hand-written gateway.yml): bootstrap
      // a fresh one so the gateway never runs without credentials.
      const iterations = effectiveIterations(cfg); // token 'auto' → TOKEN tier (100k)
      const fresh = { ...cfg, token: core.b64(core.randomBytes(32)) };
      cfg = fresh;
      saveGatewayConfigFile(fresh);
      await writeVerifier(verifier, fresh.token, iterations);
      state = { cfg: fresh, enabled: true, login: makeLogin(fresh) };
      logger.info('remote-my-dsh: enabled with no token — generated a new one');
    } else {
      const rec = await verifier.load();
      if (!rec) {
        // Verifier/pepper missing (e.g. user deleted the files): regenerate
        // from the configured token so the gateway stays usable. effectiveIterations
        // recognises a materialised random b64 token, so the regenerated verifier
        // stays on the TOKEN tier for random-token configs.
        logger.warn('verifier file missing — regenerating from the configured token');
        await writeVerifier(verifier, cfg.token, effectiveIterations(cfg));
      }
    }
    await listener.start(state.cfg);
    if (firstEnable && listener.currentBound) logAccess(cfg, listener.currentBound);
  }
  scheduleTokenRotation(state.cfg);
  await refreshControl(state.cfg); // starts control endpoint when a valid port is set
}

export default { name, inject, apply };
