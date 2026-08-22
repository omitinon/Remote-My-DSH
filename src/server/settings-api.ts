// Settings API (/api/remote-my-dsh/*, PLAN.md §4.6) — split out of
// src/index.ts (batch B2). Serves the DSH web UI settings panel: GET state /
// GET config / PUT config / enable / token rotate / token disable / logout-all,
// plus the shared http helpers (writeJson / readBody / serveFile /
// serveRemoteAsset / serveLoginPage / writeLoginResponse) used by the control
// plane and the read-only 127.0.0.1:<controlPort> endpoint. The class has no
// state of its own: every read/write goes through the injected deps (stateRef
// + verifier/sessions/audit + apply/rotation/control closures owned by the
// apply() assembly in src/index.ts).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  cryptoEnabled,
  effectiveIterations,
  isRandomToken,
  parseConfig,
  type GatewayConfig,
} from '../config.js';
import * as core from '../protocol/core.js';
import type { VerifierStore, VerifierRecord } from '../auth/verifier.js';
import type { SessionManager } from '../session/manager.js';
import type { Audit } from '../auth/audit.js';
import type { LoginHandler } from '../auth/login.js';
import { readReqBody, secureResponseHeaders } from './proxy-util.js';
import {
  ensureSelfSigned,
  serverFingerprint,
  tlsDir,
  validateTlsImport,
  writeCustomTlsFiles,
} from './tls.js';

const BODY_LIMIT = 256 * 1024; // settings API / login POST body cap

// lib/server/settings-api.js (built) — web assets live one level up at lib/web.
const WEB_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'web');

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

export interface RuntimeState {
  cfg: GatewayConfig;
  enabled: boolean;
  login: LoginHandler;
}

/** Minimal logger shape (Cordis Logger is compatible). */
export interface SettingsApiLogger {
  warn(msg: string, ...args: unknown[]): void;
}

/**
 * Live runtime state accessor — the apply() assembly owns the real `state`
 * object (plus the listener's listening state) and hands the API a read/write
 * view of it. Keeps this class free of any dependency on src/index.ts.
 */
export interface SettingsApiStateRef {
  read: () => RuntimeState;
  write: (next: RuntimeState) => void;
  /** Gateway listener currently bound? (stateData `listening` field) */
  listening: () => boolean;
  /** Gateway listener bound address, e.g. "0.0.0.0:8443" (or null). */
  listeningAddress: () => string | null;
}

export interface SettingsApiDeps {
  stateRef: SettingsApiStateRef;
  verifier: VerifierStore;
  sessions: SessionManager;
  audit: Audit;
  /** Persist a token: V = AEAD(pepper, k), k = PBKDF2(token, salt). */
  writeVerifier: (store: VerifierStore, token: string, iterations: number) => Promise<void>;
  /** Remove remote-verifier.json + remote-pepper.key (best effort). */
  removeVerifierFiles: () => void;
  /** Push non-listener config into the shared runtime objects (new sessions). */
  syncManagerOpts: (c: GatewayConfig) => void;
  /** Re-arm the tokenLifetime auto-rotation timer for a config. */
  scheduleTokenRotation: (c: GatewayConfig) => void;
  /** Rotate the token now (fresh 32B -> verifier -> config -> state sync). */
  rotateTokenInternal: () => Promise<GatewayConfig>;
  /** Re-sync the 127.0.0.1:<controlPort> endpoint for a config. */
  refreshControl: (c: GatewayConfig) => Promise<void>;
  /** Persist gateway.yml. */
  saveGatewayConfigFile: (c: GatewayConfig) => void;
  /** Full config apply (persist + listener hot reload + session policy sync). */
  applyConfig: (next: GatewayConfig, forceReload?: boolean) => Promise<{ reloaded: boolean }>;
  /** Rebuild a LoginHandler for a config (state writes). */
  makeLogin: (c: GatewayConfig) => LoginHandler;
  /** Stop the gateway listener (token-disable path). */
  stopGateway: () => Promise<void>;
  /** Keep GatewayListener.activeCfg aligned after non-listener mutations. */
  syncListenerConfig: (c: GatewayConfig) => void;
  logger: SettingsApiLogger;
  /** Profile dir (remote-audit.log tail for stateData). */
  auditDir: string;
}

/** Current active session count (stateData/controlStatus). */
export function activeSessionCount(manager: SessionManager): number {
  return manager.activeCount;
}

/** Last N JSON lines of remote-audit.log (non-JSON lines skipped). */
export function auditTailLines(
  dir: string,
  maxLines: number,
): Array<{ ts: number; level: string; event: string }> {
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

/** LAN reachable addresses for a config (stateData / enable / logAccess). */
export function accessAddresses(c: GatewayConfig): string[] {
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

/** Settings API + shared http helpers (see header). */
interface CredentialFileSnapshot {
  verifier: Buffer | null;
  pepper: Buffer | null;
}

export class SettingsApi {
  /** Serialize mutating API calls so concurrent PUT/enable/disable requests
   * cannot derive from the same stale runtime snapshot. */
  private mutationTail: Promise<void> = Promise.resolve();

  constructor(private deps: SettingsApiDeps) {}

  private serializeMutation<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.mutationTail.then(fn, fn);
    this.mutationTail = run.then(() => undefined, () => undefined);
    return run;
  }

  /**
   * Return a coherent tls:auto artifact set. ensureSelfSigned owns generation
   * and renewal; validateTlsImport is the existing chain/key validator, so the
   * settings API does not grow a second certificate policy. Keep an exact
   * snapshot until generation and validation have both succeeded: a damaged
   * cache must never become an irrecoverable missing cache when regeneration
   * fails.
   */
  private async ensureAutoTlsSnapshot(cfg: GatewayConfig): Promise<string> {
    const dir = tlsDir();
    const paths = ['root-ca.pem', 'server-cert.pem', 'server-key.pem'].map((name) => path.join(dir, name));
    const old = new Map<string, Buffer | null>();
    for (const file of paths) {
      try { old.set(file, fs.existsSync(file) ? fs.readFileSync(file) : null); }
      catch { old.set(file, null); }
    }
    const restore = (): void => {
      for (const file of paths) {
        const data = old.get(file) ?? null;
        try {
          if (data === null) fs.rmSync(file, { force: true });
          else fs.writeFileSync(file, data, { mode: 0o600 });
        } catch { /* preserve the original generation/validation error */ }
      }
    };
    const validate = (): void => {
      // This also exercises the public leaf/key resolution contract used by the
      // listener, while validateTlsImport verifies that the exported root signs
      // the leaf (and that the three PEM files form one usable chain).
      serverFingerprint(cfg);
      const keyPem = fs.readFileSync(paths[2], 'utf8');
      const certPem = fs.readFileSync(paths[1], 'utf8');
      const rootCaPem = fs.readFileSync(paths[0], 'utf8');
      validateTlsImport(undefined, undefined, `${keyPem}\n${certPem}\n${rootCaPem}`);
    };
    let generated;
    try {
      generated = ensureSelfSigned(dir);
      try {
        validate();
      } catch (firstError) {
        generated = ensureSelfSigned(dir);
        try { validate(); }
        catch { throw firstError; }
      }
    } catch (err) {
      restore();
      throw err;
    }
    if (generated.renewed) await this.deps.applyConfig(cfg, true);
    return generated.rootCaPem;
  }

  /** Snapshot the two credential files before a mutation which may rewrite or
   * remove them. Keeping this here (rather than teaching the verifier store
   * about API transactions) lets failed settings requests restore exact bytes,
   * including the verifier's salt and pepper pairing. */
  private snapshotCredentialFiles(): CredentialFileSnapshot {
    const read = (name: string): Buffer | null => {
      try {
        const p = path.join(this.deps.auditDir, name);
        return fs.existsSync(p) ? fs.readFileSync(p) : null;
      } catch {
        return null;
      }
    };
    return { verifier: read('remote-verifier.json'), pepper: read('remote-pepper.key') };
  }

  private restoreCredentialFiles(snapshot: CredentialFileSnapshot): void {
    const restore = (name: string, data: Buffer | null): void => {
      const p = path.join(this.deps.auditDir, name);
      if (data === null) {
        try {
          fs.rmSync(p, { force: true });
        } catch {
          // Preserve the original mutation error; rollback is best effort.
        }
        return;
      }
      fs.mkdirSync(this.deps.auditDir, { recursive: true });
      fs.writeFileSync(p, data, { mode: 0o600 });
      try {
        fs.chmodSync(p, 0o600);
      } catch {
        // Windows ACL/mode hardening is best effort, as in config.ts.
      }
    };
    restore('remote-verifier.json', snapshot.verifier);
    restore('remote-pepper.key', snapshot.pepper);
  }

  // --- shared http helpers (also used by the control plane) ------------------

  writeJson(res: ServerResponse, status: number, data: unknown): void {
    const body = JSON.stringify(data);
    res.writeHead(
      status,
      secureResponseHeaders({ 'content-type': 'application/json; charset=utf-8' }),
    );
    res.end(body);
  }

  writeLoginResponse(
    res: ServerResponse,
    out: { status: number; json: Record<string, unknown>; setCookie?: string },
  ): void {
    if (out.setCookie) res.setHeader('set-cookie', out.setCookie);
    if (out.status === 429 && typeof out.json?.retryAfterMs === 'number') {
      // M3: rate-limited login/resume responses carry an HTTP Retry-After so a
      // well-behaved client can pause instead of hammering the backoff key.
      res.setHeader('retry-after', String(Math.max(1, Math.ceil(out.json.retryAfterMs / 1000))));
    }
    this.writeJson(res, out.status, out.json);
  }

  readBody(req: IncomingMessage, limit: number): Promise<string> {
    return readReqBody(req, {
      limit,
      guardClose: true,
      destroyOnTooLarge: true,
      tooLargeMessage: 'body too large',
    }).then((chunks) => Buffer.concat(chunks).toString('utf8'));
  }

  serveFile(res: ServerResponse, filePath: string, contentType: string): void {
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
      this.writeJson(res, 404, { ok: false, error: 'not-found' });
    }
  }

  serveRemoteAsset(res: ServerResponse, pathname: string): void {
    const entry = WEB_FILES[pathname];
    if (!entry) {
      this.writeJson(res, 404, { ok: false, error: 'not-found' });
      return;
    }
    const file = path.join(WEB_DIR, entry.file);
    this.serveFile(res, file, entry.type);
  }

  serveLoginPage(res: ServerResponse): void {
    this.serveFile(res, path.join(WEB_DIR, 'login.html'), 'text/html; charset=utf-8');
  }

  // --- state -----------------------------------------------------------------

  stateData(): Record<string, unknown> {
    const st = this.deps.stateRef.read();
    return {
      ok: true,
      enabled: st.enabled,
      listening: this.deps.stateRef.listening(),
      listeningAddress: this.deps.stateRef.listeningAddress(),
      tls: st.cfg.tls,
      crypto: st.cfg.crypto,
      cryptoEnabled: cryptoEnabled(st.cfg),
      session: st.cfg.session,
      refresh: st.cfg.refresh,
      tokenLifetime: st.cfg.tokenLifetime,
      activeSessions: activeSessionCount(this.deps.sessions),
      auditTail: auditTailLines(this.deps.auditDir, 10),
      // Token in the clear is allowed on this endpoint: the security boundary
      // is loopback or the encrypted data plane, same trust level as the CLI
      // `token` command (PLAN.md §4.6).
      token: st.cfg.token,
      addresses: accessAddresses(st.cfg),
      qrcodeData: st.cfg.token,
    };
  }

  // --- endpoint dispatch ------------------------------------------------------

  handleApi(req: IncomingMessage, res: ServerResponse): void {
    void (async () => {
      try {
        const pathname = new URL(req.url ?? '/', 'http://localhost').pathname;
        if (pathname === '/api/remote-my-dsh/tls/ca' && req.method === 'GET') {
          // Treat download as a mutation: ensureSelfSigned may regenerate all
          // three files and applyConfig may rebuild the listener. Queue it with
          // import/config changes so the response can never straddle a swap.
          await this.serializeMutation(async () => {
            const cfg = this.deps.stateRef.read().cfg;
            if (cfg.tls !== 'auto') {
              this.writeJson(res, 409, { ok: false, error: 'CA download requires tls:auto' });
              return;
            }
            const ca = await this.ensureAutoTlsSnapshot(cfg);
            res.writeHead(200, secureResponseHeaders({
              'content-type': 'application/x-pem-file',
              'content-disposition': 'attachment; filename="remote-my-dsh-root-ca.pem"',
              'cache-control': 'no-store',
            }));
            res.end(ca);
          });
          return;
        }
        if (pathname === '/api/remote-my-dsh/tls/import' && req.method === 'POST') {
          await this.serializeMutation(() => this.handleTlsImport(req, res));
          return;
        }
        if (pathname === '/api/remote-my-dsh/state' && req.method === 'GET') {
          this.deps.audit.audit('info', 'config-read', {});
          this.writeJson(res, 200, this.stateData());
          return;
        }
        if (pathname === '/api/remote-my-dsh/config' && req.method === 'GET') {
          this.deps.audit.audit('info', 'config-read', {});
          this.writeJson(res, 200, { ok: true, config: this.deps.stateRef.read().cfg });
          return;
        }
        if (pathname === '/api/remote-my-dsh/config' && req.method === 'PUT') {
          await this.serializeMutation(() => this.handlePutConfig(req, res));
          return;
        }
        if (pathname === '/api/remote-my-dsh/enable' && req.method === 'POST') {
          await this.serializeMutation(() => this.handleEnable(req, res));
          return;
        }
        if (pathname === '/api/remote-my-dsh/token/rotate' && req.method === 'POST') {
          await this.serializeMutation(() => this.handleTokenRotate(req, res));
          return;
        }
        if (pathname === '/api/remote-my-dsh/token/disable' && req.method === 'POST') {
          await this.serializeMutation(() => this.handleTokenDisable(req, res));
          return;
        }
        if (pathname === '/api/remote-my-dsh/logout-all' && req.method === 'POST') {
          this.deps.sessions.killAll('admin-logout');
          this.deps.audit.audit('info', 'logout-all', {});
          this.writeJson(res, 200, { ok: true });
          return;
        }
        this.writeJson(res, 404, { ok: false, error: 'not-found' });
      } catch (err) {
        this.deps.logger.warn('settings api error: %s', (err as Error).message);
        this.writeJson(res, 500, { ok: false, error: (err as Error).message });
      }
    })();
  }

  private async handleTlsImport(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const prev = this.deps.stateRef.read();
    let parsed: { certPem?: unknown; keyPem?: unknown; bundlePem?: unknown };
    try {
      parsed = JSON.parse(await this.readBody(req, 256 * 1024)) as typeof parsed;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('certificate import body must be an object');
      const keys = Object.keys(parsed);
      if (keys.some((key) => key !== 'certPem' && key !== 'keyPem' && key !== 'bundlePem')) {
        throw new Error('certificate import body contains unknown fields');
      }
    }
    catch (err) { this.writeJson(res, 400, { ok: false, error: (err as Error).message }); return; }
    let imported;
    try { imported = validateTlsImport(parsed.certPem, parsed.keyPem, parsed.bundlePem); }
    catch (err) { this.writeJson(res, 400, { ok: false, error: (err as Error).message }); return; }
    const dir = tlsDir();
    const certPath = path.join(dir, 'custom-cert.pem'), keyPath = path.join(dir, 'custom-key.pem');
    const old = new Map<string, Buffer | null>();
    for (const p of [certPath, keyPath]) { try { old.set(p, fs.existsSync(p) ? fs.readFileSync(p) : null); } catch { old.set(p, null); } }
    try {
      writeCustomTlsFiles(dir, imported.certPem, imported.keyPem);
      const next = { ...prev.cfg, tls: dir, enabled: prev.cfg.enabled };
      const result = await this.deps.applyConfig(next);
      this.deps.audit.audit('info', 'config-write', { reason: 'tls-import', subject: imported.metadata.subject, validTo: imported.metadata.validTo });
      this.writeJson(res, 200, { ok: true, reloaded: result.reloaded, metadata: imported.metadata });
    } catch (err) {
      for (const p of [certPath, keyPath]) { const data = old.get(p); try { if (data === null) fs.rmSync(p, { force: true }); else if (data) fs.writeFileSync(p, data, { mode: 0o600 }); } catch { /* best effort */ } }
      try { await this.deps.applyConfig(prev.cfg); } catch { /* best effort */ }
      this.writeJson(res, 409, { ok: false, error: (err as Error).message });
    }
  }

  private async handlePutConfig(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let next: GatewayConfig;
    try {
      const body = await this.readBody(req, BODY_LIMIT);
      next = parseConfig(JSON.parse(body) as unknown);
    } catch (err) {
      this.writeJson(res, 400, { ok: false, error: (err as Error).message });
      return;
    }
    const state = this.deps.stateRef.read();
    // Token changes go through the dedicated rotate/disable/enable endpoints;
    // the panel keeps the token read-only on this path.
    if (next.token !== state.cfg.token) {
      this.writeJson(res, 400, {
        ok: false,
        error: 'token changes must use the token/rotate or enable endpoint',
      });
      return;
    }
    try {
      const r = await this.deps.applyConfig(next);
      this.deps.audit.audit('info', 'config-write', { reloaded: r.reloaded });
      this.writeJson(res, 200, { ok: true, reloaded: r.reloaded, needsRestart: [] });
    } catch (err) {
      // applyConfig owns the complete runtime + durable rollback transaction.
      this.deps.audit.audit('warn', 'config-write', {
        reason: 'reload-failed',
        error: (err as Error).message,
      });
      this.writeJson(res, 409, {
        ok: false,
        error: (err as Error).message,
        reloaded: false,
        needsRestart: [],
      });
    }
  }

  private async handleEnable(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const state = this.deps.stateRef.read();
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
        this.writeJson(res, 400, {
          ok: false,
          error: `custom passphrase mode requires PBKDF2 iterations >= ${core.PBKDF2_ITERATIONS_MIN} (got ${next.iterations})`,
        });
        return;
      }
    }
    const freshToken = token !== prev.cfg.token;
    const credentialsBefore = this.snapshotCredentialFiles();
    let applyCompleted = false;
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
      const existing = await this.deps.verifier.load();
      if (freshToken || !existing || iterations !== existing.iterations) {
        await this.deps.writeVerifier(this.deps.verifier, token, iterations);
      }
      next.enabled = true;
      const r = await this.deps.applyConfig(next);
      applyCompleted = true;
      // Re-enabling over a running gateway with a fresh token no longer kills
      // sessions: the verifier rewrite revokes R and old-token logins, while
      // established sessions keep working (new rotation semantics §1.2).
      this.deps.scheduleTokenRotation(this.deps.stateRef.read().cfg);
      this.deps.audit.audit('info', 'enable', {});
      this.writeJson(res, 200, {
        ok: true,
        token,
        reloaded: r.reloaded,
        addresses: accessAddresses(next),
        qrcodeData: token,
      });
    } catch (err) {
      // applyConfig performs the runtime/listener/control rollback for failures
      // after it starts. Restore exact credential bytes as well: re-deriving a
      // verifier would change its salt/fingerprint and could revoke sessions.
      try {
        this.restoreCredentialFiles(credentialsBefore);
      } catch (restoreErr) {
        this.deps.logger.warn('settings credential rollback failed: %s', (restoreErr as Error).message);
      }
      try {
        this.deps.saveGatewayConfigFile(prev.cfg);
      } catch (restoreErr) {
        this.deps.logger.warn('settings config rollback failed: %s', (restoreErr as Error).message);
      }
      if (applyCompleted) {
        try {
          await this.deps.applyConfig(prev.cfg);
        } catch (restoreErr) {
          this.deps.logger.warn('settings enable runtime rollback failed: %s', (restoreErr as Error).message);
        }
      }
      this.deps.stateRef.write(prev);
      this.deps.syncManagerOpts(prev.cfg);
      this.deps.syncListenerConfig(prev.cfg);
      this.deps.scheduleTokenRotation(prev.cfg);
      this.writeJson(res, 409, { ok: false, error: (err as Error).message });
    }
  }

  private async handleTokenRotate(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const prev = this.deps.stateRef.read();
    const credentialsBefore = this.snapshotCredentialFiles();
    try {
      const next = await this.deps.rotateTokenInternal();
      this.deps.scheduleTokenRotation(this.deps.stateRef.read().cfg);
      this.writeJson(res, 200, { ok: true, token: next.token });
    } catch (err) {
      try {
        this.restoreCredentialFiles(credentialsBefore);
        this.deps.stateRef.write(prev);
        this.deps.syncManagerOpts(prev.cfg);
        this.deps.syncListenerConfig(prev.cfg);
        this.deps.scheduleTokenRotation(prev.cfg);
        this.deps.saveGatewayConfigFile(prev.cfg);
      } catch (restoreErr) {
        this.deps.logger.warn('settings token rotation rollback failed: %s', (restoreErr as Error).message);
      }
      this.writeJson(res, 500, { ok: false, error: (err as Error).message });
    }
  }

  private async handleTokenDisable(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const prev = this.deps.stateRef.read();
    const next = { ...prev.cfg, token: 'auto', enabled: false };
    const credentialsBefore = this.snapshotCredentialFiles();
    let applied = false;
    try {
      // Use the same full transaction as PUT /config so listener, manager,
      // control endpoint and gateway.yml move together before credentials are
      // removed. The final killAll is deliberately last and cannot strand a
      // partially disabled runtime on a control-bind failure.
      await this.deps.applyConfig(next);
      applied = true;
      this.deps.removeVerifierFiles();
      this.deps.sessions.killAll('token-disabled');
      this.deps.audit.audit('info', 'token-disable', {});
      this.writeJson(res, 200, { ok: true });
    } catch (err) {
      try {
        this.restoreCredentialFiles(credentialsBefore);
        if (applied) await this.deps.applyConfig(prev.cfg);
        else {
          this.deps.stateRef.write(prev);
          this.deps.syncManagerOpts(prev.cfg);
          this.deps.scheduleTokenRotation(prev.cfg);
          this.deps.saveGatewayConfigFile(prev.cfg);
        }
      } catch (restoreErr) {
        this.deps.logger.warn('settings token disable rollback failed: %s', (restoreErr as Error).message);
      }
      this.writeJson(res, 500, { ok: false, error: (err as Error).message });
    }
  }
}

export { BODY_LIMIT };
