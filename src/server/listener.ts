// Gateway listener lifecycle (PLAN.md §4.3/§7/§8, v8 D23) — split out of
// src/index.ts (batch B2). Owns the gateway's own node:http/https server:
// /login + /remote/* control plane is served by the gateway itself; everything
// else goes through the proxy seam to the inner webServer port read at
// runtime. Hot reloads bind a candidate first where possible and only commit
// listener state after the candidate has passed validateBound().
//
// The control-plane handlers (handleRequest/handleUpgrade) live in the apply()
// assembly and are injected via setHandlers() before the listener starts; the
// state commits on swap/rollback are injected via rebuild() sync hooks so this
// class stays free of any dependency on src/index.ts.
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
  /** Optional bound-address safety check; constructor options can override it. */
  validateBound?: (cfg: GatewayConfig, bound: { host: string; port: number }) => void;
}

/** Runtime-state commit hooks for rebuild() — owned by the apply() assembly. */
export interface GatewayListenerSyncHooks {
  /** The new listener bound successfully and passed validateBound(). */
  onSwap: (bound: { host: string; port: number }) => void;
  /** Candidate failed after the old runtime was selected; bound is null when
   * there was no previous listener (for example disabled -> enabled). */
  onRollback: (prevCfg: GatewayConfig, bound: { host: string; port: number } | null) => void;
}

export interface GatewayListenerOptions {
  /** Validate the actual OS-bound address before listener state is committed. */
  validateBound?: (cfg: GatewayConfig, bound: { host: string; port: number }) => void;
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
  private operationTail: Promise<void> = Promise.resolve();
  private stopping: Promise<void> | null = null;
  private rebuilding = false;
  private requestHandler: GatewayRequestHandler = () => undefined;
  private upgradeHandler: GatewayUpgradeHandler = () => undefined;
  private validateBound: (cfg: GatewayConfig, bound: { host: string; port: number }) => void;

  constructor(private deps: GatewayListenerDeps, options: GatewayListenerOptions = {}) {
    this.validateBound = options.validateBound ?? deps.validateBound ?? (() => undefined);
  }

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
    if (!this.lastBound) return null;
    const host = this.lastBound.host.includes(':') ? `[${this.lastBound.host}]` : this.lastBound.host;
    return `${host}:${this.lastBound.port}`;
  }

  get currentBound(): { host: string; port: number } | null {
    return this.lastBound;
  }

  /** Update the config associated with the currently bound listener after an
   * immediate (no-rebuild) apply. A stopped listener never retains activeCfg. */
  setActiveConfig(cfg: GatewayConfig): void {
    if (this.server) this.activeCfg = cfg;
    else this.activeCfg = null;
  }

  /** Close a server and wait until its listening port is released. */
  closeServer(server: http.Server): Promise<void> {
    return new Promise((resolve) => {
      let settled = false;
      const done = (): void => {
        if (settled) return;
        settled = true;
        resolve();
      };
      try {
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        server.close(done);
      } catch {
        // ERR_SERVER_NOT_RUNNING and already-closed candidates are harmless.
        done();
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
      let settled = false;
      const tryListen = (h: string): void => {
        const onError = (e: NodeJS.ErrnoException): void => {
          server.off('error', onError);
          if (h === '::' && e.code === 'EADDRNOTAVAIL') {
            this.deps.logger.warn('gateway: IPv6 unavailable (%s), falling back to 0.0.0.0', e.message);
            tryListen('0.0.0.0');
          } else if (!settled) {
            settled = true;
            reject(e);
          }
        };
        server.once('error', onError);
        server.once('listening', () => {
          server.off('error', onError);
          if (settled) return;
          settled = true;
          const addr = server.address();
          if (typeof addr !== 'object' || addr === null) {
            settled = true;
            reject(new Error('gateway: listener bound without an address'));
            return;
          }
          // Return what the OS actually bound, not the requested host. This is
          // important for the :: -> 0.0.0.0 fallback and for hostnames which
          // resolve to a concrete address. validateBound() and the settings API
          // must observe the effective socket address.
          resolve({ host: addr.address, port: addr.port });
        });
        server.listen(port, h);
      };
      tryListen(host);
    });
  }

  buildGatewayServer(c: GatewayConfig): http.Server {
    const tls = this.deps.resolveTlsOptions(c); // tls:auto self-signs; failures remain fail-loud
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

  private commit(server: http.Server, cfg: GatewayConfig, bound: { host: string; port: number }): void {
    this.server = server;
    this.lastBound = bound;
    this.activeCfg = cfg;
  }

  private clear(): void {
    this.server = null;
    this.lastBound = null;
    this.activeCfg = null;
  }

  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.operationTail.then(fn, fn);
    this.operationTail = run.then(() => undefined, () => undefined);
    return run;
  }

  /** Start listening for cfg (no-op when already listening or cfg disabled). */
  start(cfg: GatewayConfig): Promise<void> {
    return this.serialize(async () => {
      if (this.server || !cfg.enabled) return;
      const server = this.buildGatewayServer(cfg);
      try {
        const bound = await this.bindServer(server, cfg.host, cfg.port);
        this.validateBound(cfg, bound);
        this.commit(server, cfg, bound);
      } catch (err) {
        // A failed bind or validation can leave a partially initialized server.
        await this.closeServer(server);
        throw err;
      }
    });
  }

  /** Stop and wait until the gateway port is truly released. */
  stop(): Promise<void> {
    return this.serialize(async () => {
      const server = this.server;
      if (!server) {
        this.clear();
        return;
      }
      // Clear all public pointers before awaiting close so a subsequent queued
      // start/rebuild cannot observe a half-stopped listener.
      this.clear();
      await this.closeServer(server);
    });
  }

  /**
   * Hot reload listener configuration with transactional candidate validation.
   * Different ports bind the candidate first, then validate and commit before
   * closing the old listener. Same ports release the old listener first and
   * restore it on any candidate bind/validation/hook failure.
   */
  rebuild(
    nextCfg: GatewayConfig,
    nextEnabled: boolean,
    sync: GatewayListenerSyncHooks,
    previousCfg?: GatewayConfig,
  ): Promise<{ host: string; port: number }> {
    return this.serialize(() => this.rebuildInternal(nextCfg, nextEnabled, sync, previousCfg));
  }

  private async rebuildInternal(
    nextCfg: GatewayConfig,
    nextEnabled: boolean,
    sync: GatewayListenerSyncHooks,
    previousCfg?: GatewayConfig,
  ): Promise<{ host: string; port: number }> {
    if (this.rebuilding) throw new Error('gateway: concurrent rebuild in progress');
    this.rebuilding = true;
    try {
      const prevCfg = previousCfg ?? this.activeCfg ?? nextCfg;
      const old = this.server;
      const oldBound = this.lastBound;
      const samePort = !!old && !!oldBound && oldBound.port === nextCfg.port;
      const server = this.buildGatewayServer(nextCfg);

      if (samePort && old && oldBound) {
        // Same-port replacement cannot bind until the old socket is gone.
        this.clear();
        await this.closeServer(old);
        try {
          const bound = await this.bindServer(server, nextCfg.host, nextCfg.port);
          this.validateBound(nextCfg, bound);
          this.commit(server, nextCfg, bound);
          try {
            sync.onSwap(bound);
          } catch (err) {
            // The caller did not commit its runtime state. Release the
            // candidate inline; calling public stop() here would queue behind
            // this rebuild and deadlock the lifecycle serializer.
            this.clear();
            await this.closeServer(server);
            throw err;
          }
          return bound;
        } catch (err) {
          await this.closeServer(server);
          try {
            const restored = this.buildGatewayServer(prevCfg);
            try {
              const restoredBound = await this.bindServer(restored, prevCfg.host, prevCfg.port);
              this.validateBound(prevCfg, restoredBound);
              this.commit(restored, prevCfg, restoredBound);
              try {
                sync.onRollback(prevCfg, restoredBound);
              } catch (rollbackHookErr) {
                this.deps.logger.error('gateway: rollback state sync failed: %s', (rollbackHookErr as Error).message);
              }
            } catch (restoreErr) {
              await this.closeServer(restored);
              throw restoreErr;
            }
          } catch (restoreErr) {
            this.deps.logger.error('gateway: rollback of the previous listener failed: %s', (restoreErr as Error).message);
            this.clear();
            try {
              // Keep caller-owned state aligned with the actual no-listener
              // outcome when even the previous socket cannot be restored.
              sync.onRollback(prevCfg, null);
            } catch (rollbackHookErr) {
              this.deps.logger.error('gateway: rollback state sync failed: %s', (rollbackHookErr as Error).message);
            }
          }
          throw err;
        }
      }

      // Different port (or disabled/no old listener): candidate first. The old
      // listener remains authoritative until bind, validation and state sync pass.
      try {
        const bound = await this.bindServer(server, nextCfg.host, nextCfg.port);
        this.validateBound(nextCfg, bound);
        this.commit(server, nextCfg, bound);
        try {
          sync.onSwap(bound);
        } catch (err) {
          // The old listener was never stopped on this branch, so restore its
          // pointer instead of leaving the closed candidate authoritative. The
          // caller hook may have committed part of its runtime state before
          // throwing; give it the same rollback notification as same-port.
          this.server = old;
          this.lastBound = oldBound;
          this.activeCfg = old ? prevCfg : null;
          try {
            sync.onRollback(prevCfg, oldBound);
          } catch (rollbackHookErr) {
            this.deps.logger.error('gateway: rollback state sync failed: %s', (rollbackHookErr as Error).message);
          }
          await this.closeServer(server);
          throw err;
        }
        if (old) await this.closeServer(old);
        return bound;
      } catch (err) {
        await this.closeServer(server);
        // If commit happened and a post-commit hook failed, old remains the
        // authoritative listener only when it was not already closed.
        if (this.server === server) this.clear();
        throw err;
      }
    } finally {
      this.rebuilding = false;
    }
  }
}
