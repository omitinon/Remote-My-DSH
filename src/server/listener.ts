// Gateway listener lifecycle (PLAN.md §4.3/§7/§8, v8 D23) — split out of
// src/index.ts (batch B2). Owns the gateway's own node:http/https server:
// /login + /remote/* control plane is served by the gateway itself; everything
// else goes through the proxy seam to the inner webServer port read at
// runtime. Hot reload rebuilds the listener for port/tls/crypto changes:
// a different port binds the new listener first (swap only on success, the old
// one keeps serving on a failed bind); the same port releases the old listener
// before the new bind and restores the previous listener on failure (rollback)
// — never silent degradation. No runtime state is committed before a
// successful bind.
//
// The control-plane handlers (handleRequest/handleUpgrade) live in the apply()
// assembly and are injected via setHandlers() before the listener starts; the
// state commits on swap/rollback are injected via the rebuild() sync hooks so
// this class stays free of any dependency on src/index.ts.
import http from 'node:http';
import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';
import type { GatewayConfig } from '../config.js';
import type { TlsResolution } from './tls.js';

/** Control-plane request handler injected by src/index.ts (apply assembly). */
export type GatewayRequestHandler = (req: IncomingMessage, res: ServerResponse) => void;
/** Control-plane upgrade (WebSocket) handler injected by src/index.ts. */
export type GatewayUpgradeHandler = (req: IncomingMessage, socket: Duplex, head: Buffer) => void;

/** Minimal logger shape (Cordis Logger is compatible). */
export interface GatewayLogger {
  info(msg: string, ...args: unknown[]): void;
  warn(msg: string, ...args: unknown[]): void;
  error(msg: string, ...args: unknown[]): void;
}

export interface GatewayListenerDeps {
  /** Resolve tls:'auto'/path/'off' into https options (fail-loud on error). */
  resolveTlsOptions: (cfg: GatewayConfig) => TlsResolution;
  logger: GatewayLogger;
}

/** Runtime-state commit hooks for rebuild() — owned by the apply() assembly. */
export interface GatewayListenerSyncHooks {
  /** The new listener bound successfully — commit state/session-policy. */
  onSwap: (bound: { host: string; port: number }) => void;
  /** Same-port bind failed and the previous listener was restored. */
  onRollback: (prevCfg: GatewayConfig, bound: { host: string; port: number }) => void;
}

/**
 * Gateway listener: build/bind/close lifecycle with hot-reload rollback.
 * Pure server mechanics only — config state (state/login/session opts) is
 * committed by the caller through the rebuild() sync hooks.
 */
export class GatewayListener {
  private server: http.Server | null = null;
  private lastBound: { host: string; port: number } | null = null;
  private activeCfg: GatewayConfig | null = null;
  private rebuilding = false;
  private requestHandler: GatewayRequestHandler = () => undefined;
  private upgradeHandler: GatewayUpgradeHandler = () => undefined;

  constructor(private deps: GatewayListenerDeps) {}

  /** Inject the control-plane handlers before start()/rebuild() (apply assembly). */
  setHandlers(handlers: {
    request: GatewayRequestHandler;
    upgrade: GatewayUpgradeHandler;
  }): void {
    this.requestHandler = handlers.request;
    this.upgradeHandler = handlers.upgrade;
  }

  get isListening(): boolean {
    return this.server !== null;
  }

  get listeningAddress(): string | null {
    return this.lastBound ? `${this.lastBound.host}:${this.lastBound.port}` : null;
  }

  get currentBound(): { host: string; port: number } | null {
    return this.lastBound;
  }

  /** Close a server: drop in-flight connections and wait for the listener to
   *  release its port. Resolves even when the server was never listening. */
  closeServer(server: http.Server): Promise<void> {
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
  private bindServer(
    server: http.Server,
    host: string,
    port: number,
  ): Promise<{ host: string; port: number }> {
    return new Promise((resolve, reject) => {
      const tryListen = (h: string): void => {
        const onError = (e: NodeJS.ErrnoException): void => {
          server.off('error', onError);
          if (h === '::' && e.code === 'EADDRNOTAVAIL') {
            this.deps.logger.warn('gateway: IPv6 unavailable (%s), falling back to 0.0.0.0', e.message);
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

  buildGatewayServer(c: GatewayConfig): http.Server {
    const tls = this.deps.resolveTlsOptions(c); // tls:auto self-signs (stage 3, SANs cover access IPs); failures remain fail-loud
    const handler = (req: IncomingMessage, res: ServerResponse): void => {
      void this.requestHandler(req, res);
    };
    const server = tls.https
      ? https.createServer(tls.options as https.ServerOptions, handler)
      : http.createServer(handler);
    server.on('upgrade', (req, socket, head) => this.upgradeHandler(req, socket, head));
    server.on('error', (e: Error) => this.deps.logger.warn('gateway server error: %s', e.message));
    return server;
  }

  /** Start listening for cfg (no-op when already listening or cfg disabled). */
  async start(cfg: GatewayConfig): Promise<void> {
    if (this.server || !cfg.enabled) return;
    const server = this.buildGatewayServer(cfg);
    try {
      const bound = await this.bindServer(server, cfg.host, cfg.port);
      this.server = server;
      this.lastBound = bound;
      this.activeCfg = cfg;
    } catch (err) {
      // A failed bind can leave a partially initialized server (notably after
      // the IPv6 fallback attempt). Always release it before propagating.
      await this.closeServer(server);
      throw err;
    }
  }

  stop(): void {
    if (this.server) {
      void this.closeServer(this.server);
      this.server = null;
      this.lastBound = null;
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
   * (rollback). No runtime state is committed before a successful bind — the
   * sync hooks are invoked only after this class' server state moved.
   */
  async rebuild(
    nextCfg: GatewayConfig,
    nextEnabled: boolean,
    sync: GatewayListenerSyncHooks,
  ): Promise<{ host: string; port: number }> {
    if (this.rebuilding) throw new Error('gateway: concurrent rebuild in progress');
    this.rebuilding = true;
    try {
    const prevCfg = this.activeCfg ?? nextCfg;
    const old = this.server;
    const samePort = !!old && !!this.lastBound && this.lastBound.port === nextCfg.port;
    const server = this.buildGatewayServer(nextCfg);

    if (samePort && old) {
      await this.closeServer(old);
      this.server = null;
      this.lastBound = null;
      try {
        const bound = await this.bindServer(server, nextCfg.host, nextCfg.port);
        this.server = server;
        this.lastBound = bound;
        this.activeCfg = nextCfg;
        sync.onSwap(bound);
        return bound;
      } catch (err) {
        await this.closeServer(server);
        try {
          // Rollback: restore the previous listener with the previous config.
          const restored = this.buildGatewayServer(prevCfg);
          try {
            const b = await this.bindServer(restored, prevCfg.host, prevCfg.port);
            this.server = restored;
            this.lastBound = b;
            this.activeCfg = prevCfg;
            sync.onRollback(prevCfg, b);
          } catch (err2) {
            // Rollback itself may fail after creating a server (for example if
            // another process claims the port); do not strand that instance.
            await this.closeServer(restored);
            throw err2;
          }
        } catch (err2) {
          this.deps.logger.error('gateway: rollback of the previous listener failed: %s', (err2 as Error).message);
          this.server = null;
          this.lastBound = null;
          this.activeCfg = null;
        }
        throw err;
      }
    }

    try {
      const bound = await this.bindServer(server, nextCfg.host, nextCfg.port); // throws on failure
      this.server = server;
      this.lastBound = bound;
      this.activeCfg = nextCfg;
      sync.onSwap(bound);
      if (old) void this.closeServer(old);
      return bound;
    } catch (err) {
      // A different-port bind failure must not strand the newly-created server;
      // the old listener remains authoritative and continues serving.
      await this.closeServer(server);
      throw err;
    }
    } finally {
      this.rebuilding = false;
    }
  }
}
