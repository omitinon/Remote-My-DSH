// Gateway configuration: schema (schemastery) + validation. Mirrors PLAN.md §3/§7.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import z from '@deepseek-ai/schemastery';
import yaml from 'js-yaml';
import { PBKDF2_ITERATIONS_DEFAULT, PBKDF2_ITERATIONS_MIN, PBKDF2_ITERATIONS_TOKEN } from './protocol/core.js';

export interface AuditOptions {
  /** Single audit log file cap in bytes before rotation (v8). */
  maxBytes: number;
  /** Number of rotated history files kept (audit.log.1 .. .N), 1..10. */
  keep: number;
}

export interface GatewayConfig {
  /**
   * Master switch (settings panel "enabled" toggle). false = the gateway
   * listener is not running; the rest of the config is retained on disk.
   */
  enabled: boolean;
  /** Audit rotation policy (v8). */
  audit: AuditOptions;
  /** Login backoff ceiling in ms (PLAN.md §5.1, D14), default 5 min. */
  maxBackoffMs: number;
  /** Listen address; '::' dual-stack with 0.0.0.0 fallback on EADDRNOTAVAIL. */
  host: string;
  /** Gateway listen port. */
  port: number;
  /** 'off' | 'auto' (self-signed) | path to a real certificate bundle. */
  tls: string;
  /** 'auto' (yield only to real tls:path) | 'on' | 'off' (explicit downgrade). */
  crypto: 'auto' | 'on' | 'off';
  /** 'auto' (random 32B on first start) | custom passphrase. */
  token: string;
  /** '60s' | '30m' | '1h' — browser-online session grace policy; legacy browser+/fixed: forms remain readable. */
  session: string;
  /** 'off' | '4k' | '16k' frame padding. */
  padding: 'off' | '4k' | '16k';
  /**
   * Remote mobile scaling (REMOTE_MOBILE_ADAPT_PLAN §3): 'off' disables it
   * entirely; 'auto' (default) enables it only while accessing remotely (a
   * gateway session exists); 'on' forces it on.
   */
  mobileAdapt: 'off' | 'auto' | 'on';
  /** Optional IP allow-list (applied on the gateway itself). */
  allowIps: string[];
  /** PBKDF2 iterations; custom-passphrase mode must stay >= 300_000 (hard check). */
  iterations: number;
  /** Known reverse proxies whose X-Forwarded-For is trusted for rate limiting. */
  knownProxy: string[];
  /**
   * Refresh-credential lifetime (REMOTE_AUTH_REFRESH_PLAN §3.2):
   * 'once'|'10m'|'30m'|'1h'|'3h'|'6h'|'12h'|'1d'|'permanent'. 'once' mints a
   * single-use R, 'permanent' an R with exp=0 (usable until token rotation).
   */
  refresh: string;
  /**
   * Token auto-rotation period: 'once'|'10m'|'30m'|'1h'|'3h'|'6h'|'12h'|'1d'|
   * 'permanent' (same value space as REFRESH_POLICIES). Defaults to 'permanent'
   * during the testing phase; switch to '12h' before release (plan §6).
   */
  tokenLifetime: string;
  /** Optional read-only control endpoint on 127.0.0.1 for `remote-my-dsh status`. */
  controlPort: number | null;
  /**
   * Explicit downgrade switch (REMOTE_PASSIVE_MITM_PLAN §2.1): when false
   * (default) the gateway refuses to run a plaintext (crypto:off) data plane
   * on a non-loopback bind address. Set true only for dev/LAN-overlay
   * scenarios that knowingly accept passive MITM on cleartext HTTP.
   */
  allowInsecureRemote: boolean;
}

export function defaultConfig(): GatewayConfig {
  return {
    enabled: true,
    audit: { maxBytes: 10 * 1024 * 1024, keep: 3 },
    maxBackoffMs: 300_000,
    host: '::',
    port: 3443,
    tls: 'off',
    crypto: 'auto',
    token: 'auto',
    session: 'browser+2h',
    padding: 'off',
    mobileAdapt: 'auto',
    allowIps: [],
    iterations: PBKDF2_ITERATIONS_DEFAULT,
    knownProxy: [],
    refresh: '12h',
    tokenLifetime: 'permanent',
    controlPort: null,
    allowInsecureRemote: false,
  };
}

export const GatewaySchema = z.object({
  enabled: z.boolean().default(true),
  audit: z
    .object({
      maxBytes: z.natural().default(10 * 1024 * 1024),
      keep: z.natural().default(3),
    })
    .default({ maxBytes: 10 * 1024 * 1024, keep: 3 }),
  maxBackoffMs: z.natural().default(300_000),
  host: z.string().default('::'),
  port: z.natural().max(65535).default(3443),
  tls: z.string().default('off'),
  crypto: z.union([z.const('auto'), z.const('on'), z.const('off')]).default('auto'),
  token: z.string().default('auto'),
  session: z.string().default('browser+2h'),
  padding: z.union([z.const('off'), z.const('4k'), z.const('16k')]).default('off'),
  mobileAdapt: z.union([z.const('off'), z.const('auto'), z.const('on')]).default('auto'),
  allowIps: z.array(z.string()).default([]),
  iterations: z.natural().default(PBKDF2_ITERATIONS_DEFAULT),
  knownProxy: z.array(z.string()).default([]),
  refresh: z.string().default('12h'),
  tokenLifetime: z.string().default('permanent'),
  // schemastery 3.18 has no .nullable(); .required(false) marks null/undefined
  // input as optional and .default(null) supplies the fallback value.
  controlPort: z.natural().max(65535).required(false).default(null as unknown as number),
  allowInsecureRemote: z.boolean().default(false),
});

/** Parse + validate user config. Throws with a clear message on misconfig. */
export function parseConfig(raw: unknown): GatewayConfig {
  const cfg = GatewaySchema(raw as never) as GatewayConfig;
  // schemastery 3.18 drops a missing key whose default is null; restore it so
  // the parsed config matches defaultConfig() (controlPort: null).
  if (cfg.controlPort === undefined) cfg.controlPort = null;
  validateConfig(cfg);
  return cfg;
}

export function validateConfig(cfg: GatewayConfig): void {
  if (cfg.tls !== 'off' && cfg.tls !== 'auto' && !cfg.tls.trim()) {
    throw new Error('gateway: tls must be "off", "auto", or a certificate file path');
  }
  // Session accepts the panel's concise duration (60s/30m/1h) and the two
  // legacy gateway.yml forms. parseSessionPolicy is the single source of truth
  // so validation and runtime cannot drift apart.
  parseSessionPolicy(cfg.session);
  if (!(REFRESH_POLICIES as readonly string[]).includes(cfg.refresh)) {
    throw new Error(
      'gateway: refresh must be one of ' +
        REFRESH_POLICIES.map((p) => `"${p}"`).join(', ') +
        ` (got "${cfg.refresh}")`,
    );
  }
  if (!(REFRESH_POLICIES as readonly string[]).includes(cfg.tokenLifetime)) {
    throw new Error(
      'gateway: tokenLifetime must be one of ' +
        REFRESH_POLICIES.map((p) => `"${p}"`).join(', ') +
        ` (got "${cfg.tokenLifetime}")`,
    );
  }
  // Iteration floor applies to genuine custom-passphrase mode only. A random
  // token — 'auto' placeholder or its materialised b64-32B form — has no
  // dictionary attack surface, so a low cfg.iterations that fell out of a
  // hand-written `token: auto` config stays legal after materialisation
  // (otherwise the gateway would refuse to re-start on a poison config).
  if (!isRandomToken(cfg.token) && cfg.iterations < PBKDF2_ITERATIONS_MIN) {
    throw new Error(
      `gateway: custom passphrase mode requires PBKDF2 iterations >= ${PBKDF2_ITERATIONS_MIN} ` +
        `(got ${cfg.iterations}); refusing to start with a weak stretch`,
    );
  }
  // Crypto decision (v7, D1): self-encryption yields only to a real TLS cert
  // terminating at the gateway itself (tls: <path>). tls:auto self-signed and
  // relay topologies keep crypto on.
  if (cfg.crypto === 'off' && cfg.tls !== 'off' && cfg.tls !== 'auto') {
    throw new Error('gateway: crypto: off with a real TLS cert is a redundant double-layer; set tls: off or crypto: auto');
  }
  if (cfg.padding !== 'off' && cfg.padding !== '4k' && cfg.padding !== '16k') {
    throw new Error('gateway: padding must be off | 4k | 16k');
  }
  if (cfg.mobileAdapt !== 'off' && cfg.mobileAdapt !== 'auto' && cfg.mobileAdapt !== 'on') {
    throw new Error('gateway: mobileAdapt must be off | auto | on');
  }
  // Audit rotation sanity (v8): a positive file cap and a sane history count.
  if (!cfg.audit || typeof cfg.audit !== 'object') {
    throw new Error('gateway: audit must be an object with maxBytes and keep');
  }
  if (!Number.isFinite(cfg.audit.maxBytes) || cfg.audit.maxBytes <= 0) {
    throw new Error('gateway: audit.maxBytes must be a positive number');
  }
  if (!Number.isInteger(cfg.audit.keep) || cfg.audit.keep < 1 || cfg.audit.keep > 10) {
    throw new Error('gateway: audit.keep must be an integer in 1..10');
  }
  if (!Number.isFinite(cfg.maxBackoffMs) || cfg.maxBackoffMs <= 0) {
    throw new Error('gateway: maxBackoffMs must be a positive number');
  }
}

/**
 * A random-token-mode base64 token: b64(randomBytes(32)) is always 43 base64
 * chars + one '=' padding (32 bytes = 10×3 + 2). This is the shape the gateway
 * materialises into gateway.yml on startup/enable/rotate, so once a random
 * token is written the config no longer literally reads 'auto'.
 *
 * Trade-off: a user passphrase that happens to be a 44-char string with exactly
 * 43 base64 chars followed by '=' is misclassified as random-token mode. The
 * collision probability is negligible (64^43 possible strings), and even a
 * misclassification only picks the TOKEN tier (100k) for the verifier rather
 * than cfg.iterations — every login still completes with the stretch the
 * verifier was actually written with, so safety is preserved.
 */
export function isRandomToken(token: string): boolean {
  // 'auto' is the pre-materialisation placeholder (also emits a 32B random
  // token); a b64-32B-shaped string is the materialised random form.
  return token === 'auto' || /^[A-Za-z0-9+/]{43}=$/.test(token);
}

/**
 * Effective PBKDF2 iteration count for a given config (v9, D25).
 * - Random-token mode (token is 'auto' or already materialised as a b64-32B
 *   random token; the 32B random secret has no dictionary attack surface):
 *   TOKEN tier (100k) — a sufficient stretch that keeps the pure-JS PBKDF2
 *   fast. Recognising the materialised shape keeps disable→enable cycles and
 *   CLI enable on the correct tier (the token survives on disk after a panel
 *   disable, so `token === 'auto'` alone would mis-fire).
 * - Custom-passphrase mode: the configured cfg.iterations (default 600k; the
 *   >= 300k floor is guaranteed by validateConfig for non-random shapes).
 */
export function effectiveIterations(cfg: GatewayConfig): number {
  return isRandomToken(cfg.token) ? PBKDF2_ITERATIONS_TOKEN : cfg.iterations;
}

/** Effective crypto decision for the data plane (v7, D1). */
export function cryptoEnabled(cfg: GatewayConfig): boolean {
  if (cfg.crypto === 'off') return false;
  if (cfg.crypto === 'on') return true;
  // auto: yield only when a real cert (tls: path) terminates at the gateway.
  return cfg.tls === 'off' || cfg.tls === 'auto';
}

/** padding: 'off' | '4k' | '16k' → block size in bytes (0 = off). */
export function paddingBytes(cfg: GatewayConfig): number {
  if (cfg.padding === '4k') return 4096;
  if (cfg.padding === '16k') return 16384;
  return 0;
}

/** Zero session duration (including `0s`) is normalised to a short 30s grace. */
export const SESSION_ZERO_DURATION_MS = 30_000;
/** Backward-compatible exported name for callers that used the old floor term. */
export const SESSION_MIN_DURATION_MS = SESSION_ZERO_DURATION_MS;
/** Units accepted by the settings panel's concise session value. */
export const SESSION_DURATION_UNITS = {
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
} as const;

export interface SessionPolicy {
  /**
   * Kept for callers that construct policies directly. Config values are
   * always normalised to the Browser online strategy, including legacy fixed:.
   */
  fixed: boolean;
  /** Browser disconnect grace in ms. A configured zero is normalised to 30s. */
  durationMs: number;
}

/** Parse the concise panel duration (`60s`, `30m`, `1h`). */
export function parseSessionDuration(s: string): number {
  if (s === '0') return SESSION_MIN_DURATION_MS;
  const m = /^(\d+)([smh])$/.exec(s);
  if (!m) throw new Error(`gateway: bad session duration "${s}" (use <number>s, <number>m, or <number>h)`);
  const amount = Number(m[1]);
  const durationMs = amount * SESSION_DURATION_UNITS[m[2] as keyof typeof SESSION_DURATION_UNITS];
  if (!Number.isSafeInteger(durationMs)) throw new Error(`gateway: session duration is too large "${s}"`);
  return durationMs === 0 ? SESSION_ZERO_DURATION_MS : durationMs;
}

/**
 * Parse the session value used by gateway.yml and the settings panel.
 * Concise values are Browser online policies; browser+ and fixed: are retained
 * for old files. Session units are intentionally limited to s/m/h, with h the
 * largest unit; `fixed:` is deliberately normalised to Browser online semantics.
 */
export function parseSessionPolicy(s: string): SessionPolicy {
  const legacyBrowser = s.startsWith('browser+');
  const legacyFixed = s.startsWith('fixed:');
  const body = legacyBrowser ? s.slice(8) : legacyFixed ? s.slice(6) : s;
  if ((legacyBrowser || legacyFixed) && /^\d+d$/.test(body)) {
    const amount = Number(body.slice(0, -1));
    const durationMs = amount * 86_400_000;
    if (!Number.isSafeInteger(durationMs)) throw new Error(`gateway: session duration is too large "${s}"`);
    return { fixed: false, durationMs: durationMs === 0 ? SESSION_ZERO_DURATION_MS : durationMs };
  }
  return { fixed: false, durationMs: parseSessionDuration(body) };
}

/** Refresh-credential lifetime policies (cfg.refresh, REMOTE_AUTH_REFRESH_PLAN §3.2). */
export const REFRESH_POLICIES = ['once', '10m', '30m', '1h', '3h', '6h', '12h', '1d', 'permanent'] as const;

/** Duration-tier -> ms, shared by the refresh/token-lifetime expiry parsers. */
const LIFETIME_MS: Record<string, number> = {
  '10m': 600_000,
  '30m': 1_800_000,
  '1h': 3_600_000,
  '3h': 10_800_000,
  '6h': 21_600_000,
  '12h': 43_200_000,
  '1d': 86_400_000,
};

/**
 * Absolute expiry (ms since epoch) for a refresh credential minted at `now`.
 * 'once'/'permanent' carry exp=0 (never time-expire; 'once' is enforced by the
 * single-use consumed set, 'permanent' by token-rotation fp matching only).
 */
export function parseRefreshExp(refresh: string, now: number): number {
  const ms = LIFETIME_MS[refresh];
  if (ms === undefined) return 0; // 'once' | 'permanent' (or an unknown value -> never time-expire)
  return now + ms;
}

/**
 * Absolute expiry (ms since epoch) for a token auto-rotation deadline anchored
 * at `now` (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.1). Duration tiers return
 * `now + ms`; 'once'/'permanent' (or an unknown value) return 0 — the token is
 * not auto-rotated on a schedule (it only changes on the /login-triggered
 * 'once' rotation or an explicit manual/API rotate).
 */
export function parseTokenLifetimeExp(lt: string, now: number): number {
  const ms = LIFETIME_MS[lt];
  if (ms === undefined) return 0; // 'once' | 'permanent' (or an unknown value -> never auto-rotate)
  return now + ms;
}

// --- gateway.yml file helpers (used by index.ts startup and the remote-my-dsh CLI) ----

/** `$DSH_HOME/profiles/web`, defaulting to `~/.dsh/profiles/web`. */
export function profileDir(): string {
  const env = process.env.DSH_HOME;
  if (env) return path.join(env, 'profiles', 'web');
  return path.join(os.homedir(), '.dsh', 'profiles', 'web');
}

/** Path of the profile-level `gateway.yml` file. */
export function gatewayConfigPath(): string {
  return path.join(profileDir(), 'gateway.yml');
}

/**
 * Read the `gateway:` section of `gateway.yml` and parse it against the schema.
 * Returns null when the file or section is absent; throws on invalid content.
 */
export function loadGatewayConfigFile(): GatewayConfig | null {
  const p = gatewayConfigPath();
  if (!fs.existsSync(p)) return null;
  const doc = yaml.load(fs.readFileSync(p, 'utf8')) as Record<string, unknown> | null;
  if (!doc || typeof doc !== 'object' || doc.gateway == null) return null;
  return parseConfig(doc.gateway);
}

/** Write `gateway.yml` with the gateway section (creates the profile dir).
 * The file holds the plaintext access token, so the mode is tightened to 0600
 * (best effort — on Windows chmod is a no-op and ignored). The temp-file +
 * rename keeps readers from observing a truncated config after a failed write. */
export function saveGatewayConfigFile(cfg: GatewayConfig): void {
  const p = gatewayConfigPath();
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const tmp = `${p}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
  try {
    fs.writeFileSync(tmp, yaml.dump({ gateway: cfg }), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, p);
  } catch (err) {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      // best effort cleanup; preserve the original write/rename error
    }
    throw err;
  }
  try {
    fs.chmodSync(p, 0o600);
  } catch {
    // Windows: the posix-style mode is not enforced; never fail a write over
    // a hardening step.
  }
}
