// Device + refresh-credential registry (REMOTE_PASSIVE_MITM_PLAN §5/§10.2).
//
// Each remember-this-device login binds the client's P-256 device public key to
// a deviceId and every refresh credential R (rid) it mints. The registry is
// PERSISTED to the profile dir (remote-refresh-registry.json), so consumption
// (single-use R), revocation (device revoked) and binding survive a gateway
// restart — the §12 "重启后消费/撤销状态仍有效" acceptance bar.
//
// File layout is the same pattern as verifier.ts: the file lives next to
// remote-verifier.json / remote-pepper.key, is written with fs.writeFileSync
// atomic replace (temp file + rename) and chmod 0600 (Windows best-effort).
// A missing file is an empty registry; a corrupt file fails loud (the gateway
// should not silently accept anonymous old-format refreshes after a disk
// glitch).
//
// Bounded: REGISTRY_MAX entries with the oldest created entries evicted first;
// expired / revoked entries are pruned at load and on a periodic sweep
// (setInterval().unref()), mirroring the sweeper discipline of the session
// manager and the challenge tables.
import fs from 'node:fs';
import path from 'node:path';
import * as core from '../protocol/core.js';

const REGISTRY_FILE = 'remote-refresh-registry.json';
/** Capacity cap, aligned with the old in-memory consumed-once set (4096). */
const REGISTRY_MAX = 4096;
/** Periodic prune of expired / revoked entries (ms). */
const SWEEP_INTERVAL_MS = 30_000;

export interface DeviceRecord {
  /** Random device id (32B, hex) minted at login and handed to the client. */
  deviceId: string;
  /** Device P-256 public key, raw uncompressed 65B, base64. */
  devicePubB64: string;
  /** The rid (32B, hex) of the CURRENT outstanding R bound to this device. */
  ridHex: string;
  /** Verifier-file fingerprint (hex) at the time the current R was minted.
   * Token rotation rewrites the verifier and therefore changes this — a
   * device whose current R predates the rotation is refused, preserving the
   * "rotation revokes outstanding R" invariant on every refresh path (the
   * device-proof path never sees the R blob, so it checks fp here). */
  fpHex: string;
  /** Absolute expiry (ms since epoch) of the current R; 0 = never expires. */
  expiresAt: number;
  /** True after refresh rotation consumed the previous R / after revoke. */
  revoked: boolean;
  /** Set when a refresh successfully rotated this rid away (single-use). */
  consumedAt: number | null;
  createdAt: number;
  lastUsedAt: number;
}

export interface RegisterDeviceInput {
  deviceId: string;
  devicePubB64: string;
  ridHex: string;
  fpHex: string;
  expiresAt: number;
}

export class DeviceRegistry {
  private dir: string;
  private byId = new Map<string, DeviceRecord>();
  private byRid = new Map<string, string>(); // ridHex -> deviceId
  private dirty = false;
  private sweeper: NodeJS.Timeout;
  private disposed = false;

  constructor(dir: string) {
    this.dir = dir;
    this.load();
    this.prune(Date.now());
    this.sweeper = setInterval(() => {
      if (this.prune(Date.now())) this.persist();
    }, SWEEP_INTERVAL_MS);
    if (typeof this.sweeper.unref === 'function') this.sweeper.unref();
  }

  // --- public API -----------------------------------------------------------

  /** Register (or re-register) a device + its current R. Used at login
   * (registerDevice of a fresh deviceId before the first R) and after every
   * successful refresh rotation (same deviceId/pub, new rid). Persists. */
  registerDevice(input: RegisterDeviceInput): void {
    this.pruneIfFull(Date.now());
    const now = Date.now();
    const existing = this.byId.get(input.deviceId);
    const prevRid = existing ? existing.ridHex : null;
    const rec: DeviceRecord = {
      deviceId: input.deviceId,
      devicePubB64: input.devicePubB64,
      ridHex: input.ridHex,
      fpHex: input.fpHex,
      expiresAt: input.expiresAt,
      revoked: false,
      consumedAt: null,
      createdAt: existing ? existing.createdAt : now,
      lastUsedAt: now,
    };
    if (existing) {
      // Preserve the previous consumedAt so a rotated-away rid stays known.
      if (existing.consumedAt !== null) rec.consumedAt = existing.consumedAt;
    }
    this.byId.set(input.deviceId, rec);
    if (prevRid !== null && prevRid !== input.ridHex) this.byRid.delete(prevRid);
    this.byRid.set(input.ridHex, input.deviceId);
    this.dirty = true;
    this.persist();
  }

  /** Look up a device by id (null when unknown / revoked). */
  lookupDevice(deviceId: string): DeviceRecord | null {
    const rec = this.byId.get(deviceId);
    if (!rec) return null;
    if (rec.revoked || (rec.expiresAt !== 0 && rec.expiresAt <= Date.now())) return null;
    return rec;
  }

  /** Look up the device bound to a rid (null when the rid is unknown). */
  lookupByRid(ridHex: string): DeviceRecord | null {
    const deviceId = this.byRid.get(ridHex);
    if (!deviceId) return null;
    return this.byId.get(deviceId) ?? null;
  }

  /** Whether a rid is already consumed/revoked (persisted across restarts). */
  isRidConsumed(ridHex: string): boolean {
    const rec = this.byRid.has(ridHex) ? this.byId.get(this.byRid.get(ridHex)!) : null;
    if (!rec) return false;
    return rec.revoked || rec.consumedAt !== null || (rec.expiresAt !== 0 && rec.expiresAt <= Date.now());
  }

  /** Mark a rid consumed (single-use refresh 'once' / rotation rollover) and
   * persist, so the consumption survives a gateway restart. */
  consumeRid(ridHex: string): void {
    const deviceId = this.byRid.get(ridHex);
    const rec = deviceId ? this.byId.get(deviceId) : null;
    if (!rec) return;
    rec.consumedAt = Date.now();
    rec.revoked = true;
    this.dirty = true;
    this.persist();
  }

  /** Touch the lastUsedAt of the device owning a rid (lazy — a refresh or a
   * device proof naturally re-registers the same rid with a fresh lastUsedAt). */
  markUsed(ridHex: string): void {
    const rec = this.lookupByRid(ridHex);
    if (!rec) return;
    rec.lastUsedAt = Date.now();
    this.dirty = true;
  }

  /** Revoke a device — every outstanding R of it stops working. Persists. */
  revokeDevice(deviceId: string): void {
    const rec = this.byId.get(deviceId);
    if (!rec) return;
    rec.revoked = true;
    if (rec.consumedAt === null) rec.consumedAt = Date.now();
    this.dirty = true;
    this.persist();
  }

  get size(): number {
    return this.byId.size;
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    clearInterval(this.sweeper);
    if (this.dirty) {
      try {
        this.persist();
      } catch {
        // best effort on shutdown
      }
    }
  }

  // --- persistence ----------------------------------------------------------

  private registryPath(): string {
    return path.join(this.dir, REGISTRY_FILE);
  }

  private load(): void {
    const p = this.registryPath();
    if (!fs.existsSync(p)) return;
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(p, 'utf8'));
    } catch (err) {
      throw new Error(
        `gateway: cannot read ${REGISTRY_FILE} (${(err as Error).message}); fix or remove the file — ` +
          `deleting it drops all device bindings (R credentials then require a fresh device re-bind)`,
      );
    }
    if (!Array.isArray(raw)) throw new Error(`gateway: ${REGISTRY_FILE} is malformed (expected an array); fix or remove the file`);
    for (const entry of raw) {
      if (!isDeviceRecord(entry)) continue;
      this.byId.set(entry.deviceId, entry);
      this.byRid.set(entry.ridHex, entry.deviceId);
    }
  }

  /** Atomic replace: write a temp file then rename over the target, so a crash
   * mid-write never leaves a truncated registry (the rename is atomic on the
   * same filesystem). chmod 0600, Windows best-effort (same as verifier.ts). */
  private persist(): void {
    const p = this.registryPath();
    fs.mkdirSync(this.dir, { recursive: true });
    const tmp = `${p}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
    fs.writeFileSync(tmp, JSON.stringify([...this.byId.values()]), { encoding: 'utf8', mode: 0o600 });
    try {
      fs.renameSync(tmp, p);
    } catch (err) {
      try {
        fs.rmSync(tmp, { force: true });
      } catch {
        // ignore
      }
      throw err;
    }
    try {
      fs.chmodSync(p, 0o600);
    } catch {
      // Windows best-effort
    }
    this.dirty = false;
  }

  /** Evict the oldest LIVE entries when the cap is reached (persist the
   * eviction so the file cannot grow unboundedly across restarts). Revoked /
   * consumed entries are deliberately preferred for retention: their "this rid
   * is dead" state is what stops a replayed R from working, so a revocation /
   * single-use record must outlive a merely-old device binding when the cap
   * forces a choice (审查修复 F5). Only when every entry is revoked/consumed do
   * we fall back to evicting the oldest created one. */
  private pruneIfFull(now: number): void {
    if (this.byId.size < REGISTRY_MAX) return;
    let oldestLiveId: string | null = null;
    let oldestLiveAt = Infinity;
    let oldestId: string | null = null;
    let oldestAt = Infinity;
    for (const [id, rec] of this.byId) {
      if (rec.createdAt < oldestAt) {
        oldestAt = rec.createdAt;
        oldestId = id;
      }
      const live = !rec.revoked && rec.consumedAt === null && (rec.expiresAt === 0 || rec.expiresAt > now);
      if (live && rec.createdAt < oldestLiveAt) {
        oldestLiveAt = rec.createdAt;
        oldestLiveId = id;
      }
    }
    const victim = oldestLiveId ?? oldestId;
    if (victim !== null) this.deleteDevice(victim);
  }

  /** Delete a device entry (used by pruning). The owning rid is dropped from
   * the rid index; a deleted rid becomes unknown — same as never issued. */
  private deleteDevice(deviceId: string): void {
    const rec = this.byId.get(deviceId);
    if (!rec) return;
    this.byId.delete(deviceId);
    if (this.byRid.get(rec.ridHex) === deviceId) this.byRid.delete(rec.ridHex);
    this.dirty = true;
  }

  /** Prune EXPIRED-AND-NOT-REVOKED entries. Revoked / consumed entries are
   * deliberately KEPT so consumption/revocation survives a gateway restart
   * (REMOTE_PASSIVE_MITM_PLAN §5.4/§11 — a replayed rid stays refused even
   * after the process restarts). They are only dropped at the capacity cap via
   * pruneIfFull (oldest first), the bounded-eviction discipline the old
   * in-memory consumed-once set used. Returns whether anything changed (so the
   * timer persists only on an actual change). */
  private prune(now: number): boolean {
    let changed = false;
    for (const [id, rec] of [...this.byId]) {
      const expired = rec.expiresAt !== 0 && rec.expiresAt <= now;
      if (expired && !rec.revoked && rec.consumedAt === null) {
        this.byId.delete(id);
        if (this.byRid.get(rec.ridHex) === id) this.byRid.delete(rec.ridHex);
        changed = true;
      }
    }
    if (changed) this.dirty = true;
    return changed;
  }
}

function isDeviceRecord(v: unknown): v is DeviceRecord {
  if (!v || typeof v !== 'object') return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.deviceId === 'string' &&
    typeof o.devicePubB64 === 'string' &&
    typeof o.ridHex === 'string' &&
    typeof o.fpHex === 'string' &&
    typeof o.expiresAt === 'number' &&
    typeof o.revoked === 'boolean' &&
    (o.consumedAt === null || typeof o.consumedAt === 'number') &&
    typeof o.createdAt === 'number' &&
    typeof o.lastUsedAt === 'number'
  );
}
