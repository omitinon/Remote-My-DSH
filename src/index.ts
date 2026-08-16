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
// Verifier-fingerprint watching is provided by SessionManager (30s sweep) —
// any CLI-side token rotation re-encrypts the verifier file and the manager
// kills all sessions on the fingerprint change (§5.2/§6).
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
  loadGatewayConfigFile,
  paddingBytes,
  parseConfig,
  parseSessionPolicy,
  profileDir,
  saveGatewayConfigFile,
  type GatewayConfig,
} from './config.js';
import { resolveTlsOptions } from './server/tls.js';
import { VerifierStore, verifierNonce } from './auth/verifier.js';
import * as core from './protocol/core.js';
import { Audit } from './auth/audit.js';
import { RateLimiter } from './auth/ratelimit.js';
import { ChallengeTable } from './auth/challenge.js';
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
const PROTOCOL_CORE_SRC = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'protocol',
  'core.js',
);
const WEB_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'web');

// Whitelisted browser assets served from lib/web (paths follow login.html's
// actual references; lib/protocol/core.js is mapped onto /protocol/core.js so
// login.js's `import '../protocol/core.js'` resolves, plus an alias).
const WEB_FILES: Record<string, { file: string; type: string }> = {
  '/remote/login.html': { file: 'login.html', type: 'text/html; charset=utf-8' },
  '/remote/login.js': { file: 'login.js', type: 'text/javascript; charset=utf-8' },
  '/remote/style.css': { file: 'style.css', type: 'text/css; charset=utf-8' },
  '/remote/tokens.css': { file: 'tokens.css', type: 'text/css; charset=utf-8' },
  '/remote/protocol-core.js': { file: 'core.js', type: 'text/javascript; charset=utf-8' },
};

interface RuntimeState {
  cfg: GatewayConfig;
  enabled: boolean;
  login: LoginHandler;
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
  let gatewayServer: http.Server | null = null;
  let controlServer: http.Server | null = null;
  let lastBound: { host: string; port: number } | null = null;

  /** Push non-listener config into the shared runtime objects (new sessions). */
  function syncManagerOpts(c: GatewayConfig): void {
    const p = parseSessionPolicy(c.session);
    managerOpts.policy.fixed = p.fixed;
    managerOpts.policy.durationMs = p.durationMs;
    managerOpts.padding = paddingBytes(c);
    audit.configure(c.audit);
  }

  /** Persist a token: V = AES-GCM(pepper, k), k = PBKDF2(token, salt). */
  async function writeVerifier(store: VerifierStore, token: string, iterations: number): Promise<void> {
    const salt = core.randomBytes(16);
    const k = await core.pbkdf2(new TextEncoder().encode(token), salt, iterations);
    const pepper = await store.getPepper();
    const key = await core.aesKeyFromBytes(pepper);
    const nonce = await verifierNonce(salt); // deterministic (same as CLI)
    const v = await core.aesGcmEncrypt(key, nonce, k);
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

  // --- small http helpers ---------------------------------------------------
  function clientIp(req: IncomingMessage): string {
    return req.socket.remoteAddress ?? 'unknown';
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
    const file = entry.file === 'core.js' ? PROTOCOL_CORE_SRC : path.join(WEB_DIR, entry.file);
    serveFile(res, file, entry.type);
  }

  function serveLoginPage(res: ServerResponse): void {
    serveFile(res, path.join(WEB_DIR, 'login.html'), 'text/html; charset=utf-8');
  }

  function activeSessionCount(manager: SessionManager): number {
    try {
      const inner = (manager as unknown as { sessions: Map<string, unknown> }).sessions;
      return inner ? inner.size : 0;
    } catch {
      return 0;
    }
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
    const tls = resolveTlsOptions(c); // tls:auto throws -> fail-loud (stage 3)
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
      next.crypto !== prev.cfg.crypto ||
      next.padding !== prev.cfg.padding;
    saveGatewayConfigFile(next);

    if (!next.enabled) {
      stopGateway();
      syncManagerOpts(next);
      state = { cfg: next, enabled: false, login: makeLogin(next) };
      refreshControl(next);
      return { reloaded: prev.enabled };
    }
    if (!prev.enabled) {
      // Re-enabling: (re)start the listener.
      await rebuildListener(next, true);
      logAccess(next, lastBound!);
      refreshControl(next);
      return { reloaded: true };
    }
    if (!listenerChange) {
      // Immediate apply, no rebuild (allowIps/knownProxy/iterations/session/
      // audit/maxBackoffMs).
      syncManagerOpts(next);
      limiter.setMaxBackoffMs(next.maxBackoffMs);
      state = { cfg: next, enabled: true, login: makeLogin(next) };
      refreshControl(next);
      return { reloaded: false };
    }
    // Hot reload of listener-affecting fields.
    await rebuildListener(next, true);
    if (modeSwitch) sessions.killAll('mode-switch');
    refreshControl(next);
    return { reloaded: true };
  }

  function refreshControl(c: GatewayConfig): void {
    if (c.controlPort != null) {
      if (!controlServer) startControl(c.controlPort);
    } else if (controlServer) {
      void closeServer(controlServer);
      controlServer = null;
    }
  }

  function startControl(port: number): void {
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
        if (c.allowIps.length > 0 && !c.allowIps.includes(clientIp(req))) {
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
          const data = await st.login.handleLoginParams();
          writeJson(res, 200, data);
          return;
        }
        if (pathname === '/remote/resume' && req.method === 'POST') {
          const body = await readBody(req, BODY_LIMIT);
          writeLoginResponse(res, await st.login.handleResume(body));
          return;
        }
        if (pathname === '/remote/logout' && req.method === 'POST') {
          const body = await readBody(req, BODY_LIMIT);
          writeLoginResponse(res, await st.login.handleLogout(body));
          return;
        }
        if (pathname.startsWith('/remote/')) {
          serveRemoteAsset(res, pathname);
          return;
        }
        if (pathname === '/protocol/core.js') {
          serveFile(res, PROTOCOL_CORE_SRC, 'text/javascript; charset=utf-8');
          return;
        }
        // Everything else (data plane, /api/remote-gateway/* proxied to the
        // inner webServer, static reverse proxy, SPA) -> proxy seam.
        const proxyCtx = { innerPort: ctx.webServer.port, crypto: cryptoEnabled(c), sessions };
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
      if (c.allowIps.length > 0 && !c.allowIps.includes(clientIp(req))) {
        socket.destroy();
        return;
      }
      const proxyCtx = { innerPort: ctx.webServer.port, crypto: cryptoEnabled(c), sessions };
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
    let token: string;
    if (next.token === 'auto') {
      token = core.b64(core.randomBytes(32));
      next.token = token;
    } else {
      token = next.token;
      if (next.iterations < core.PBKDF2_ITERATIONS_MIN) {
        writeJson(res, 400, {
          ok: false,
          error: `custom passphrase mode requires PBKDF2 iterations >= ${core.PBKDF2_ITERATIONS_MIN} (got ${next.iterations})`,
        });
        return;
      }
    }
    const freshToken = token !== prev.cfg.token;
    try {
      // Rewriting the verifier with a random salt changes the file fingerprint,
      // which the SessionManager watchdog would treat as a rotation and kill all
      // sessions 30s later. Skip the rewrite when nothing about the token or the
      // iterations changed and a verifier already exists.
      const existing = await verifier.load();
      if (freshToken || !existing || next.iterations !== existing.iterations) {
        await writeVerifier(verifier, token, next.iterations);
      }
      next.enabled = true;
      const r = await applyConfig(next);
      if (freshToken && prev.enabled) {
        // Re-enabling over a running gateway with a fresh token: old sessions
        // die immediately (same semantics as token rotation).
        sessions.killAll('token-rotated');
      }
      audit.audit('info', 'enable', {});
      writeJson(res, 200, {
        ok: true,
        token,
        reloaded: r.reloaded,
        addresses: accessAddresses(next),
        qrcodeData: token,
      });
    } catch (err) {
      // Roll back the persisted config and restore the verifier to the
      // previous token so disk and runtime stay consistent.
      saveGatewayConfigFile(prev.cfg);
      if (prev.cfg.token !== 'auto') {
        try {
          await writeVerifier(verifier, prev.cfg.token, prev.cfg.iterations);
        } catch {
          // ignore restore failure; the config rollback is authoritative
        }
      } else {
        removeVerifierFiles();
      }
      writeJson(res, 409, { ok: false, error: (err as Error).message });
    }
  }

  async function handleTokenRotate(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const prev = state;
    const next = { ...prev.cfg, token: core.b64(core.randomBytes(32)) };
    try {
      await writeVerifier(verifier, next.token, next.iterations);
      saveGatewayConfigFile(next);
      syncManagerOpts(next);
      state = { cfg: next, enabled: prev.enabled, login: makeLogin(next) };
      sessions.killAll('token-rotated'); // immediate, per §4.6
      audit.audit('info', 'token-rotate', {});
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
    path: '/api/remote-gateway/',
    handler: (req, res) => {
      void handleApi(req, res);
    },
  });

  ctx.effect(() => {
    return () => {
      unregisterApi();
      stopGateway();
      if (controlServer) void closeServer(controlServer);
      sessions.dispose();
      stopChallengeSweeper();
    };
  });

  if (state.enabled) {
    if (cfg.token === 'auto') {
      // Enabled without a real token (e.g. hand-written gateway.yml): bootstrap
      // a fresh one so the gateway never runs without credentials.
      const fresh = { ...cfg, token: core.b64(core.randomBytes(32)) };
      cfg = fresh;
      saveGatewayConfigFile(fresh);
      await writeVerifier(verifier, fresh.token, fresh.iterations);
      state = { cfg: fresh, enabled: true, login: makeLogin(fresh) };
      logger.info('remote-gateway: enabled with no token — generated a new one');
    } else {
      const rec = await verifier.load();
      if (!rec) {
        // Verifier/pepper missing (e.g. user deleted the files): regenerate
        // from the configured token so the gateway stays usable.
        logger.warn('verifier file missing — regenerating from the configured token');
        await writeVerifier(verifier, cfg.token, cfg.iterations);
      }
    }
    await startGateway();
    if (firstEnable) logAccess(cfg, lastBound!);
  }
  if (state.cfg.controlPort != null) startControl(state.cfg.controlPort);
}

export default { name, inject, apply };
