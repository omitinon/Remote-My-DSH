// DSH remote gateway — Cordis plugin entry (PLAN.md §4.3/§4.6/§7/§8, v8).
//
// Responsibilities:
//   1. seam-probe (startup self-check) — assert the webServer service contract
//      and that the inner webServer is bound to 127.0.0.1 (the gateway is the
//      only network entry; /api trust fence depends on a loopback Host).
//   2. Config loading from <profile>/gateway.yml (with auto token + verifier +
//      pepper bootstrap on first run, §1 out-of-the-box).
//   3. The gateway listener (own node:http/https) — /login + /remote/* control
//      plane served by the gateway itself; everything else goes through the
//      proxy seam (decideAuth/proxyRequest/proxyUpgrade) to the inner
//      webServer port read at runtime.
//   4. Settings API /api/remote-gateway/* registered on the inner webServer
//      (§4.6 table), with hot reload of the listener (bind-new → swap →
//      rollback-old on failure, never silent degradation).
//   5. Optional read-only control endpoint on 127.0.0.1:<controlPort> for the
//      `dsh-remote status` CLI (token never leaves the process on that path).
//
// Verifier-fingerprint watching is provided by SessionManager (30s sweep) — a
// fingerprint change is audited only, never fatal. Token rotation (CLI / API /
// auto) revokes outstanding R refresh credentials and old-token logins; already
// established sessions are unaffected (§REMOTE_SESSION_TOKEN_POLICY_PLAN §1.2).
import type { Context } from '@deepseek-ai/cordis';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import { probeSeam } from './server/seam.js';
import {
  cryptoEnabled,
  defaultConfig,
  effectiveIterations,
  isRandomToken,
  loadGatewayConfigFile,
  paddingBytes,
  parseConfig,
  parseSessionPolicy,
  parseTokenLifetimeExp,
  profileDir,
  saveGatewayConfigFile,
  type GatewayConfig,
} from './config.js';
import { resolveTlsOptions } from './server/tls.js';
import { VerifierStore, verifierNonce } from './auth/verifier.js';
import * as core from './protocol/core.js';
import { Audit } from './auth/audit.js';
import { RateLimiter } from './auth/ratelimit.js';
import { ChallengeTable, RateLimitedError } from './auth/challenge.js';
import { SessionManager } from './session/manager.js';
import { LoginHandler } from './auth/login.js';
import {
  decideAuth,
  proxyRequest,
  proxyUpgrade,
  secureResponseHeaders,
} from './server/proxy.js';
import { wsIsUpgrade } from './server/wsutil.js';

export const name = '@dsh1/dsh-remote-gateway';
export const inject = ['webServer'];

const BODY_LIMIT = 256 * 1024; // settings API / login POST body cap
// m1: light per-IP quota for GET /remote/login-params — an anonymous client
// can otherwise burn CPU (one disposable P-256 key pair + HKDF per pull) and
// churn the challenge table at will. Deliberately separate from the login
// backoff limiter and from the challenge-table-full 429: this is a fixed
// sliding window with its own retry-after, not the exponential login backoff.
const PARAMS_QUOTA_WINDOW_MS = 60_000;
const PARAMS_QUOTA_MAX = 60;
const WEB_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'web');

// Whitelisted browser assets served from lib/web (paths follow login.html's
// actual references). The login page bundle (inline protocol core + noble
// engine) and the login KDF worker are produced by the build scripts.
const WEB_FILES: Record<string, { file: string; type: string }> = {
  '/remote/login.html': { file: 'login.html', type: 'text/html; charset=utf-8' },
  '/remote/login.bundle.js': { file: 'login.bundle.js', type: 'text/javascript; charset=utf-8' },
  '/remote/login-worker.js': { file: 'login-worker.js', type: 'text/javascript; charset=utf-8' },
  '/remote/style.css': { file: 'style.css', type: 'text/css; charset=utf-8' },
  '/remote/tokens.css': { file: 'tokens.css', type: 'text/css; charset=utf-8' },
};

interface RuntimeState {
  cfg: GatewayConfig;
  enabled: boolean;
  login: LoginHandler;
}

// --- allowIps matching (v8 D-grade: exact IP + CIDR, IPv4-mapped aware) ----
//
// The listen host is '::' dual-stack, so an IPv4 peer's socket address arrives
// as `::ffff:x.x.x.x`. normalizeIp strips the mapped prefix so the configured
// dotted-quad / CIDR entries match. X-Forwarded-For is never consulted here:
// allowIps applies to the direct socket peer only (knownProxy is unrelated).

function normalizeIp(ip: string): string {
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

/** IPv4 dotted-quad -> 4 bytes; null on malformed input. */
function ipv4Bytes(ip: string): Uint8Array | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!/^\d{1,3}$/.test(parts[i]) || !Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

/** IPv6 text (with optional trailing embedded IPv4, no zone id) -> 16 bytes. */
function ipv6Bytes(ip: string): Uint8Array | null {
  const addr = ip.split('%')[0];
  if (addr.includes('.')) {
    // Last group may be embedded IPv4 (e.g. ::ffff:192.0.2.1); expand it to
    // two 16-bit groups only in the tail position.
    const dot = addr.lastIndexOf(':');
    const head = addr.slice(0, dot + 1);
    const v4 = ipv4Bytes(addr.slice(dot + 1));
    if (!v4) return null;
    const tail = ((v4[0] << 8) | v4[1]) + ':' + (((v4[2] << 8) | v4[3]).toString(16));
    return ipv6Bytes(head + tail);
  }
  const dbl = addr.indexOf('::');
  let head = dbl >= 0 ? addr.slice(0, dbl) : addr;
  let tail = dbl >= 0 ? addr.slice(dbl + 2) : '';
  const parse = (seg: string): number[] | null => {
    if (!seg) return [];
    const parts = seg.split(':');
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
      out.push(parseInt(p, 16));
    }
    return out;
  };
  const h = parse(head);
  const t = parse(tail);
  if (!h || !t) return null;
  if (dbl < 0) {
    if (h.length !== 8) return null;
  } else if (h.length + t.length > 8) {
    return null;
  }
  while (h.length + t.length < 8) h.push(0); // fill the :: gap with zeros
  const groups = [...h, ...t];
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[i * 2] = (groups[i] >> 8) & 0xff;
    out[i * 2 + 1] = groups[i] & 0xff;
  }
  return out;
}

function ipBytes(ip: string): Uint8Array | null {
  const fam = net.isIP(ip);
  if (fam === 4) return ipv4Bytes(ip);
  if (fam === 6) return ipv6Bytes(ip);
  return null;
}

interface AllowEntry {
  bytes: Uint8Array;
  prefix: number;
}

/** Parse the allowIps list once; throws (fail-loud) on any invalid entry. */
function compileAllowIps(entries: string[]): AllowEntry[] {
  const out: AllowEntry[] = [];
  for (const raw of entries) {
    const entry = raw.trim();
    if (!entry) continue;
    const slash = entry.lastIndexOf('/');
    if (slash < 0) {
      const ip = normalizeIp(entry);
      const bytes = ipBytes(ip);
      if (!bytes) throw new Error(`gateway: allowIps 含非 IP 条目 "${entry}"`);
      out.push({ bytes, prefix: bytes.length === 4 ? 32 : 128 });
      continue;
    }
    const addr = normalizeIp(entry.slice(0, slash).trim());
    const prefixStr = entry.slice(slash + 1).trim();
    const fam = net.isIP(addr);
    const bytes = ipBytes(addr);
    if (!bytes || fam === 0) {
      throw new Error(`gateway: allowIps CIDR "${entry}" 地址无效`);
    }
    const prefix = Number(prefixStr);
    const maxBits = fam === 4 ? 32 : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) {
      throw new Error(`gateway: allowIps CIDR "${entry}" 前缀长度无效（IPv${fam === 4 ? 4 : 6} 范围为 0..${maxBits}）`);
    }
    out.push({ bytes, prefix });
  }
  return out;
}

/** Compare a prefix-worth of mask bytes between network and candidate. */
function prefixMatch(net: Uint8Array, prefix: number, ip: Uint8Array): boolean {
  if (net.length !== ip.length) return false;
  const full = prefix >> 3;
  for (let i = 0; i < full; i++) if (net[i] !== ip[i]) return false;
  const rem = prefix & 7;
  if (rem === 0) return true;
  const mask = (0xff << (8 - rem)) & 0xff;
  return (net[full] & mask) === (ip[full] & mask);
}

/**
 * Compiled allowIps cache (m3): compileAllowIps is pure for a given entries
 * array, and every request/hot-reload path builds the config object anew —
 * compile once per config object instead of per request. The cache is keyed on
 * the array reference; any applyConfig/PUT replaces it with a fresh array, so
 * the cache can never serve a stale decision set after a config change.
 */
let allowCompileCache: { source: string[]; compiled: AllowEntry[] } | null = null;

function compiledAllowIps(entries: string[]): AllowEntry[] {
  if (!allowCompileCache || allowCompileCache.source !== entries) {
    allowCompileCache = { source: entries, compiled: compileAllowIps(entries) };
  }
  return allowCompileCache.compiled;
}

/** Does the (already raw-socket) IP satisfy the allowIps list? Empty list = allow all. */
function allowIpAllowed(entries: string[], ip: string): boolean {
  if (entries.length === 0) return true;
  // normalizeIp is idempotent; clientIp() already normalized, this keeps
  // direct callers (tests / future reuse) safe against the mapped form.
  const bytes = ipBytes(normalizeIp(ip));
  if (!bytes) return false; // unparseable peer (e.g. 'unknown') -> deny
  const compiled = compiledAllowIps(entries); // fail-loud on broken config
  for (const e of compiled) {
    if (prefixMatch(e.bytes, e.prefix, bytes)) return true;
  }
  return false;
}

export async function apply(ctx: Context): Promise<void> {
  const logger = ctx.logger('remote-gateway');
  // Fail-loud seam probe: incompatible DSH -> refuse to start (PLAN.md §4.4).
  probeSeam(ctx);

  const dir = profileDir();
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
    logger.info('remote-gateway: first run — generated access token and created gateway.yml');
  }

  // --- runtime components ---------------------------------------------------
  const audit = new Audit(dir, cfg.audit);
  const managerOpts = {
    policy: parseSessionPolicy(cfg.session),
    padding: paddingBytes(cfg),
  };
  // SessionManager keeps the opts object reference, so mutating managerOpts
  // applies session-policy / padding changes to future sessions without
  // rebuilding the manager (i.e. without killing any session).
  const sessions = new SessionManager({
    policy: managerOpts.policy,
    audit,
    verifier,
    padding: managerOpts.padding,
  });
  const challenges = new ChallengeTable();
  const stopChallengeSweeper = challenges.startSweeper();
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
      limiter,
      sessions,
      audit,
      cfg: c,
      crypto: cryptoEnabled(c),
      logger: (msg: string, ...args: unknown[]) => logger.info(msg, ...args),
    });

  let state: RuntimeState = { cfg, enabled: cfg.enabled, login: makeLogin(cfg) };
  // Fail-loud: invalid allowIps entries (bad IP or CIDR) must not silently
  // allow/deny everything at runtime — refuse to start (config validation
  // style matches validateConfig). Also primes the compiled cache (m3).
  compiledAllowIps(cfg.allowIps);
  let gatewayServer: http.Server | null = null;
  let controlServer: http.Server | null = null;
  let lastControlPort: number | null = null;
  let lastBound: { host: string; port: number } | null = null;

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

  // --- small http helpers ---------------------------------------------------
  /** Socket peer address, with the IPv4-mapped `::ffff:` prefix normalized away
   *  so dual-stack '::' listeners can be matched against dotted-quad allowIps. */
  function clientIp(req: IncomingMessage): string {
    return normalizeIp(req.socket.remoteAddress ?? 'unknown');
  }

  function writeJson(res: ServerResponse, status: number, data: unknown): void {
    const body = JSON.stringify(data);
    res.writeHead(
      status,
      secureResponseHeaders({ 'content-type': 'application/json; charset=utf-8' }),
    );
    res.end(body);
  }

  function writeLoginResponse(
    res: ServerResponse,
    out: { status: number; json: Record<string, unknown>; setCookie?: string },
  ): void {
    if (out.setCookie) res.setHeader('set-cookie', out.setCookie);
    if (out.status === 429 && typeof out.json?.retryAfterMs === 'number') {
      // M3: rate-limited login/resume responses carry an HTTP Retry-After so a
      // well-behaved client can pause instead of hammering the backoff key.
      res.setHeader('retry-after', String(Math.max(1, Math.ceil(out.json.retryAfterMs / 1000))));
    }
    writeJson(res, out.status, out.json);
  }

  function readBody(req: IncomingMessage, limit: number): Promise<string> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      req.on('data', (c: Buffer) => {
        size += c.length;
        if (size > limit) {
          req.destroy();
          reject(new Error('body too large'));
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  function serveFile(res: ServerResponse, filePath: string, contentType: string): void {
    try {
      const data = fs.readFileSync(filePath);
      res.writeHead(
        200,
        secureResponseHeaders({
          'content-type': contentType,
          'cache-control': 'no-store',
          'content-length': String(data.length),
        }),
      );
      res.end(data);
    } catch {
      writeJson(res, 404, { ok: false, error: 'not-found' });
    }
  }

  function serveRemoteAsset(res: ServerResponse, pathname: string): void {
    const entry = WEB_FILES[pathname];
    if (!entry) {
      writeJson(res, 404, { ok: false, error: 'not-found' });
      return;
    }
    const file = path.join(WEB_DIR, entry.file);
    serveFile(res, file, entry.type);
  }

  function serveLoginPage(res: ServerResponse): void {
    serveFile(res, path.join(WEB_DIR, 'login.html'), 'text/html; charset=utf-8');
  }

  function activeSessionCount(manager: SessionManager): number {
    return manager.activeCount;
  }

  function auditTailLines(maxLines: number): Array<{ ts: number; level: string; event: string }> {
    try {
      const text = fs.readFileSync(path.join(dir, 'remote-audit.log'), 'utf8');
      const out: Array<{ ts: number; level: string; event: string }> = [];
      for (const line of text.split('\n').slice(-maxLines)) {
        if (!line.trim()) continue;
        try {
          const j = JSON.parse(line) as { ts?: number; level?: string; event?: string };
          if (j.event) out.push({ ts: j.ts ?? 0, level: j.level ?? '', event: j.event });
        } catch {
          // skip non-JSON garbage
        }
      }
      return out;
    } catch {
      return [];
    }
  }

  function accessAddresses(c: GatewayConfig): string[] {
    const scheme = c.tls !== 'off' ? 'https' : 'http';
    const out: string[] = [];
    const ifaces = os.networkInterfaces();
    for (const list of Object.values(ifaces)) {
      for (const entry of list ?? []) {
        if (entry.internal) continue;
        const addr = entry.family === 'IPv6' ? `[${entry.address}]` : entry.address;
        out.push(`${scheme}://${addr}:${c.port}`);
      }
    }
    if (out.length === 0) out.push(`${scheme}://localhost:${c.port}`);
    return out;
  }

  function logAccess(c: GatewayConfig, bound: { host: string; port: number }): void {
    const scheme = c.tls !== 'off' ? 'https' : 'http';
    const hostLabel = bound.host === '::' ? '[::]' : bound.host;
    logger.info(`remote-gateway listening on ${scheme}://${hostLabel}:${bound.port}`);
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

  // --- gateway listener lifecycle -------------------------------------------
  /** Close a server: drop in-flight connections and wait for the listener to
   *  release its port. Resolves even when the server was never listening. */
  function closeServer(server: http.Server): Promise<void> {
    return new Promise((resolve) => {
      try {
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        server.close(() => resolve());
      } catch {
        resolve(); // ERR_SERVER_NOT_RUNNING etc.
      }
    });
  }

  /** Bind with '::' dual-stack and a 0.0.0.0 fallback on EADDRNOTAVAIL. */
  function bindServer(
    server: http.Server,
    host: string,
    port: number,
  ): Promise<{ host: string; port: number }> {
    return new Promise((resolve, reject) => {
      const tryListen = (h: string): void => {
        const onError = (e: NodeJS.ErrnoException): void => {
          server.off('error', onError);
          if (h === '::' && e.code === 'EADDRNOTAVAIL') {
            logger.warn('gateway: IPv6 unavailable (%s), falling back to 0.0.0.0', e.message);
            tryListen('0.0.0.0');
          } else {
            reject(e);
          }
        };
        server.once('error', onError);
        server.once('listening', () => {
          server.off('error', onError);
          const addr = server.address();
          resolve({ host: h, port: typeof addr === 'object' && addr ? addr.port : port });
        });
        server.listen(port, h);
      };
      tryListen(host);
    });
  }

  function buildGatewayServer(c: GatewayConfig): http.Server {
    const tls = resolveTlsOptions(c); // tls:auto self-signs (stage 3, SANs cover access IPs); failures remain fail-loud
    const handler = (req: IncomingMessage, res: ServerResponse): void => {
      void handleRequest(req, res);
    };
    const server = tls.https
      ? https.createServer(tls.options as https.ServerOptions, handler)
      : http.createServer(handler);
    server.on('upgrade', (req, socket, head) => handleUpgrade(req, socket, head));
    server.on('error', (e: Error) => logger.warn('gateway server error: %s', e.message));
    return server;
  }

  async function startGateway(): Promise<void> {
    if (gatewayServer || !state.enabled) return;
    const server = buildGatewayServer(state.cfg);
    const bound = await bindServer(server, state.cfg.host, state.cfg.port);
    gatewayServer = server;
    lastBound = bound;
  }

  function stopGateway(): void {
    if (gatewayServer) {
      void closeServer(gatewayServer);
      gatewayServer = null;
      lastBound = null;
    }
  }

  /**
   * Hot reload (v8 D23): rebuild the gateway listener for the new config.
   *
   * Different port: bind the new listener first, swap only on success, then
   * close the old one — a failed bind keeps the old listener serving (no
   * silent degradation).
   *
   * Same port: the OS allows only one listener per port, so the old listener
   * must be released before the new bind can succeed. The old listener is
   * closed first, and on a bind failure the previous listener is restored
   * (rollback). No runtime state is committed before a successful bind.
   */
  async function rebuildListener(nextCfg: GatewayConfig, nextEnabled: boolean): Promise<{ host: string; port: number }> {
    const prevCfg = state.cfg;
    const old = gatewayServer;
    const samePort = !!old && !!lastBound && lastBound.port === nextCfg.port;
    const server = buildGatewayServer(nextCfg);

    if (samePort && old) {
      await closeServer(old);
      gatewayServer = null;
      lastBound = null;
      try {
        const bound = await bindServer(server, nextCfg.host, nextCfg.port);
        gatewayServer = server;
        lastBound = bound;
        state = { cfg: nextCfg, enabled: nextEnabled, login: makeLogin(nextCfg) };
        syncManagerOpts(nextCfg);
        return bound;
      } catch (err) {
        void closeServer(server);
        try {
          // Rollback: restore the previous listener with the previous config.
          const restored = buildGatewayServer(prevCfg);
          const b = await bindServer(restored, prevCfg.host, prevCfg.port);
          gatewayServer = restored;
          lastBound = b;
          state = { cfg: prevCfg, enabled: state.enabled, login: makeLogin(prevCfg) };
        } catch (err2) {
          logger.error('gateway: rollback of the previous listener failed: %s', (err2 as Error).message);
          gatewayServer = null;
          lastBound = null;
        }
        throw err;
      }
    }

    const bound = await bindServer(server, nextCfg.host, nextCfg.port); // throws on failure
    gatewayServer = server;
    lastBound = bound;
    state = { cfg: nextCfg, enabled: nextEnabled, login: makeLogin(nextCfg) };
    syncManagerOpts(nextCfg);
    if (old) void closeServer(old);
    return bound;
  }

  /**
   * Apply a full gateway config: persist, then hot-reload the listener for
   * port/tls/crypto/padding changes, kill all sessions on crypto/tls mode
   * switches, and apply everything else immediately without rebuilding.
   * Throws on listener rebuild failure (caller rolls back the config file).
   */
  async function applyConfig(next: GatewayConfig): Promise<{ reloaded: boolean }> {
    const prev = state;
    const modeSwitch = next.crypto !== prev.cfg.crypto || next.tls !== prev.cfg.tls;
    const listenerChange =
      next.port !== prev.cfg.port ||
      next.tls !== prev.cfg.tls ||
      next.crypto !== prev.cfg.crypto;
    // Fail-loud: reject invalid allowIps/CIDR entries before persisting.
    compileAllowIps(next.allowIps);
    saveGatewayConfigFile(next);

    if (!next.enabled) {
      stopGateway();
      syncManagerOpts(next);
      state = { cfg: next, enabled: false, login: makeLogin(next) };
      scheduleTokenRotation(state.cfg);
      refreshControl(next);
      return { reloaded: prev.enabled };
    }
    if (!prev.enabled) {
      // Re-enabling: (re)start the listener.
      await rebuildListener(next, true);
      logAccess(next, lastBound!);
      scheduleTokenRotation(state.cfg);
      refreshControl(next);
      return { reloaded: true };
    }
    if (!listenerChange) {
      // Immediate apply, no rebuild (allowIps/knownProxy/iterations/session/
      // audit/maxBackoffMs).
      syncManagerOpts(next);
      limiter.setMaxBackoffMs(next.maxBackoffMs);
      state = { cfg: next, enabled: true, login: makeLogin(next) };
      scheduleTokenRotation(state.cfg);
      refreshControl(next);
      return { reloaded: false };
    }
    // Hot reload of listener-affecting fields.
    await rebuildListener(next, true);
    if (modeSwitch) sessions.killAll('mode-switch');
    scheduleTokenRotation(state.cfg);
    refreshControl(next);
    return { reloaded: true };
  }

  function refreshControl(c: GatewayConfig): void {
    // null or 0 => control endpoint off (0 is a well-known "disabled" value).
    const port = c.controlPort != null && c.controlPort > 0 ? c.controlPort : null;
    if (port === lastControlPort) return; // no change
    // Change (incl. 0/null -> off): close the old listener first, then bind
    // the new value. Control port edits now take effect at runtime.
    if (controlServer) {
      void closeServer(controlServer);
      controlServer = null;
    }
    lastControlPort = port;
    if (port != null) startControl(port);
  }

  function startControl(port: number): void {
    lastControlPort = port;
    const ctl = http.createServer((req, res) => {
      const pathname = (req.url ?? '/').split('?')[0];
      if (req.method === 'GET' && pathname === '/status') {
        writeJson(res, 200, controlStatus());
      } else {
        writeJson(res, 404, { ok: false });
      }
    });
    ctl.on('error', (e: Error) => logger.warn('control endpoint error: %s', e.message));
    ctl.listen(port, '127.0.0.1');
    controlServer = ctl;
  }

  // --- control plane handlers ------------------------------------------------
  async function handleLoginPost(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const body = await readBody(req, BODY_LIMIT);
    const out = await state.login.handleLogin(req, body);
    if (out.status === 200 && state.cfg.tokenLifetime === 'once') {
      // `once` mode: consume the token on first successful use — rotate before
      // the response is written so the client always sees a post-rotation world
      // (the R just minted with the old fp dies with the rotation, per §1.2).
      await rotateTokenInternal();
    }
    writeLoginResponse(res, out);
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
            serveLoginPage(res);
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
        if (pathname === '/remote/login-params') {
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
          writeJson(res, 200, data);
          return;
        }
        if (pathname === '/remote/resume' && req.method === 'POST') {
          const body = await readBody(req, BODY_LIMIT);
          writeLoginResponse(res, await st.login.handleResume(req, body));
          return;
        }
        if (pathname === '/remote/logout' && req.method === 'POST') {
          const body = await readBody(req, BODY_LIMIT);
          writeLoginResponse(res, await st.login.handleLogout(req, body));
          return;
        }
        if (pathname === '/remote/refresh' && req.method === 'POST') {
          const body = await readBody(req, BODY_LIMIT);
          writeLoginResponse(res, await st.login.handleRefresh(req, body));
          return;
        }
        if (pathname.startsWith('/remote/')) {
          serveRemoteAsset(res, pathname);
          return;
        }
        // Double-guard (REMOTE_AUTH_REFRESH_PLAN §3.1): on the REMOTE (gateway)
        // path the settings API is read-only. The client panel hides itself when
        // remote, but a forged remote request must not be able to mutate the
        // gateway config/token through the inner webServer. GET /state and
        // GET /config stay reachable (read-only); PUT /config and the POST
        // mutation endpoints are refused here before the proxy seam is hit.
        if (pathname.startsWith('/api/remote-gateway/') && req.method !== 'GET') {
          writeJson(res, 403, { ok: false, error: 'remote-mutations-disabled' });
          return;
        }
        // Everything else (data plane, /api/remote-gateway/* proxied to the
        // inner webServer, static reverse proxy, SPA) -> proxy seam.
        const proxyCtx = { innerPort: ctx.webServer.port, crypto: cryptoEnabled(c), sessions, audit };
        const decision = decideAuth(req, proxyCtx, pathname);
        if (decision === 'deny') {
          writeJson(res, 401, { ok: false, error: 'unauthorized' });
          return;
        }
        if (decision === 'redirect') {
          res.writeHead(302, secureResponseHeaders({ location: '/login' }));
          res.end();
          return;
        }
        await proxyRequest(proxyCtx, req, res);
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
      const proxyCtx = { innerPort: ctx.webServer.port, crypto: cryptoEnabled(c), sessions, audit };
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

  // --- settings API (/api/remote-gateway/*, PLAN.md §4.6) --------------------
  function handleApi(req: IncomingMessage, res: ServerResponse): void {
    void (async () => {
      try {
        const pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
        if (pathname === '/api/remote-gateway/state' && req.method === 'GET') {
          audit.audit('info', 'config-read', {});
          writeJson(res, 200, stateData());
          return;
        }
        if (pathname === '/api/remote-gateway/config' && req.method === 'GET') {
          audit.audit('info', 'config-read', {});
          writeJson(res, 200, { ok: true, config: state.cfg });
          return;
        }
        if (pathname === '/api/remote-gateway/config' && req.method === 'PUT') {
          await handlePutConfig(req, res);
          return;
        }
        if (pathname === '/api/remote-gateway/enable' && req.method === 'POST') {
          await handleEnable(req, res);
          return;
        }
        if (pathname === '/api/remote-gateway/token/rotate' && req.method === 'POST') {
          await handleTokenRotate(req, res);
          return;
        }
        if (pathname === '/api/remote-gateway/token/disable' && req.method === 'POST') {
          await handleTokenDisable(req, res);
          return;
        }
        if (pathname === '/api/remote-gateway/logout-all' && req.method === 'POST') {
          sessions.killAll('admin-logout');
          audit.audit('info', 'logout-all', {});
          writeJson(res, 200, { ok: true });
          return;
        }
        writeJson(res, 404, { ok: false, error: 'not-found' });
      } catch (err) {
        logger.warn('settings api error: %s', (err as Error).message);
        writeJson(res, 500, { ok: false, error: (err as Error).message });
      }
    })();
  }

  function stateData(): Record<string, unknown> {
    const st = state;
    return {
      ok: true,
      enabled: st.enabled,
      listening: !!gatewayServer,
      listeningAddress: lastBound ? `${lastBound.host}:${lastBound.port}` : null,
      tls: st.cfg.tls,
      crypto: st.cfg.crypto,
      cryptoEnabled: cryptoEnabled(st.cfg),
      session: st.cfg.session,
      refresh: st.cfg.refresh,
      tokenLifetime: st.cfg.tokenLifetime,
      activeSessions: activeSessionCount(sessions),
      auditTail: auditTailLines(10),
      // Token in the clear is allowed on this endpoint: the security boundary
      // is loopback or the encrypted data plane, same trust level as the CLI
      // `token` command (PLAN.md §4.6).
      token: st.cfg.token,
      addresses: accessAddresses(st.cfg),
      qrcodeData: st.cfg.token,
    };
  }

  function controlStatus(): Record<string, unknown> {
    const st = state;
    return {
      listening: lastBound ? `${lastBound.host}:${lastBound.port}` : null,
      tls: st.cfg.tls,
      crypto: cryptoEnabled(st.cfg) ? '开启' : '关闭',
      session: st.cfg.session,
      activeSessions: activeSessionCount(sessions),
      auditTail: auditTailLines(10),
    };
  }

  async function handlePutConfig(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let next: GatewayConfig;
    try {
      const body = await readBody(req, BODY_LIMIT);
      next = parseConfig(JSON.parse(body) as unknown);
    } catch (err) {
      writeJson(res, 400, { ok: false, error: (err as Error).message });
      return;
    }
    // Token changes go through the dedicated rotate/disable/enable endpoints;
    // the panel keeps the token read-only on this path.
    if (next.token !== state.cfg.token) {
      writeJson(res, 400, {
        ok: false,
        error: 'token changes must use the token/rotate or enable endpoint',
      });
      return;
    }
    const prevCfg = state.cfg;
    try {
      const r = await applyConfig(next);
      audit.audit('info', 'config-write', { reloaded: r.reloaded });
      writeJson(res, 200, { ok: true, reloaded: r.reloaded, needsRestart: [] });
    } catch (err) {
      // Rollback the persisted config; the old listener was never stopped.
      saveGatewayConfigFile(prevCfg);
      audit.audit('warn', 'config-write', {
        reason: 'reload-failed',
        error: (err as Error).message,
      });
      writeJson(res, 409, {
        ok: false,
        error: (err as Error).message,
        reloaded: false,
        needsRestart: [],
      });
    }
  }

  async function handleEnable(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const prev = state;
    const next = { ...prev.cfg };
    // Effective KDF tier (v9 D25): random-token mode — 'auto' placeholder or an
    // already-materialised 32B base64 random token (isRandomToken) — picks the
    // TOKEN tier (100k); a custom passphrase keeps the configured cfg.iterations.
    // Evaluating against the materialised shape keeps a re-enable after a panel
    // disable (which retains the random token on disk) on the TOKEN tier instead
    // of silently falling back to cfg.iterations (600k).
    const iterations = effectiveIterations(next);
    let token: string;
    if (next.token === 'auto') {
      token = core.b64(core.randomBytes(32));
      next.token = token;
    } else {
      token = next.token;
      // The iterations-floor guard applies to genuine custom passphrases only;
      // a retained random token keeps the TOKEN tier regardless of cfg.iterations.
      if (!isRandomToken(next.token) && next.iterations < core.PBKDF2_ITERATIONS_MIN) {
        writeJson(res, 400, {
          ok: false,
          error: `custom passphrase mode requires PBKDF2 iterations >= ${core.PBKDF2_ITERATIONS_MIN} (got ${next.iterations})`,
        });
        return;
      }
    }
    const freshToken = token !== prev.cfg.token;
    let wroteVerifier = false;
    let prevRecord: Awaited<ReturnType<typeof verifier.load>> = null;
    try {
      // Rewriting the verifier with a random salt changes the file fingerprint,
      // which revokes every outstanding R refresh credential (fp mismatch →
      // rotated) and old-token logins. Skip the rewrite when nothing about the
      // token or the EFFECTIVE iteration tier changed and a verifier already
      // exists. The
      // comparison must be against the tier that will actually be written
      // (iterations — the abbreviated form random-token mode lands on), not the
      // raw cfg.iterations, which never equals the TOKEN-档 stored in the
      // existing record (that mismatch used to defeat the guard on every
      // disable→enable cycle).
      const existing = await verifier.load();
      prevRecord = existing;
      if (freshToken || !existing || iterations !== existing.iterations) {
        await writeVerifier(verifier, token, iterations);
        wroteVerifier = true;
      }
      next.enabled = true;
      const r = await applyConfig(next);
      // Re-enabling over a running gateway with a fresh token no longer kills
      // sessions: the verifier rewrite revokes R and old-token logins, while
      // established sessions keep working (new rotation semantics §1.2).
      scheduleTokenRotation(state.cfg);
      audit.audit('info', 'enable', {});
      writeJson(res, 200, {
        ok: true,
        token,
        reloaded: r.reloaded,
        addresses: accessAddresses(next),
        qrcodeData: token,
      });
    } catch (err) {
      // Roll back the persisted config and restore the verifier to the previous
      // state — but only when this attempt actually rewrote it (a skipped
      // rewrite means the on-disk verifier already matches prev, and touching
      // it would change the salt and kill sessions for no reason). Restoring
      // uses the exact iteration tier the previous record was written with
      // (prevRecord.iterations), never a fresh effectiveIterations(!) on the
      // materialised random token, which would silently rewrite a 100k-TOKEN
      // verifier at cfg.iterations (600k).
      saveGatewayConfigFile(prev.cfg);
      if (wroteVerifier) {
        if (prevRecord) {
          try {
            await writeVerifier(verifier, prev.cfg.token, prevRecord.iterations);
          } catch {
            // ignore restore failure; the config rollback is authoritative
          }
        } else {
          removeVerifierFiles();
        }
      }
      writeJson(res, 409, { ok: false, error: (err as Error).message });
    }
  }

  async function handleTokenRotate(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const prev = state;
    try {
      const next = await rotateTokenInternal();
      scheduleTokenRotation(state.cfg);
      writeJson(res, 200, { ok: true, token: next.token });
    } catch (err) {
      saveGatewayConfigFile(prev.cfg);
      writeJson(res, 500, { ok: false, error: (err as Error).message });
    }
  }

  async function handleTokenDisable(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const prev = state;
    const next = { ...prev.cfg, token: 'auto', enabled: false };
    try {
      removeVerifierFiles();
      saveGatewayConfigFile(next);
      syncManagerOpts(next);
      state = { cfg: next, enabled: false, login: makeLogin(next) };
      scheduleTokenRotation(state.cfg); // disable stops the auto-rotation timer
      sessions.killAll('token-disabled');
      stopGateway();
      refreshControl(next);
      audit.audit('info', 'token-disable', {});
      writeJson(res, 200, { ok: true });
    } catch (err) {
      saveGatewayConfigFile(prev.cfg);
      writeJson(res, 500, { ok: false, error: (err as Error).message });
    }
  }

  // --- registration & startup ------------------------------------------------
  const unregisterApi = ctx.webServer.register({
    kind: 'prefix',
    path: '/api/remote-gateway',
    handler: (req, res) => {
      void handleApi(req, res);
    },
  });

  ctx.effect(() => {
    return () => {
      if (tokenTimer) {
        clearTimeout(tokenTimer);
        tokenTimer = null;
      }
      unregisterApi();
      stopGateway();
      if (controlServer) void closeServer(controlServer);
      sessions.dispose();
      stopChallengeSweeper();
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
      logger.info('remote-gateway: enabled with no token — generated a new one');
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
    await startGateway();
    if (firstEnable) logAccess(cfg, lastBound!);
  }
  scheduleTokenRotation(state.cfg);
  refreshControl(state.cfg); // starts control endpoint when a valid port is set
}

export default { name, inject, apply };
