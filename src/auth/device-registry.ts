// Device + refresh-credential registry (REMOTE_PASSIVE_MITM_PLAN §5/§10.2).
//
// The registry is the durable authority for device bindings and refresh-rid
// lifecycle. A device has one current rid, while consumed/revoked old rids are
// retained as tombstones. This distinction is important: rotating a rid must
// never copy the old consumedAt into the new current record, and a replayed old
// rid must remain distinguishable after a restart.
import fs from 'node:fs';
import path from 'node:path';

const REGISTRY_FILE = 'remote-refresh-registry.json';
const REGISTRY_MAX = 4096;
const SWEEP_INTERVAL_MS = 30_000;

export interface DeviceRecord {
  deviceId: string;
  devicePubB64: string;
  /** The rid represented by this record. Current records are indexed by deviceId. */
  ridHex: string;
  fpHex: string;
  expiresAt: number;
  revoked: boolean;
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

export interface RotateRidInput extends RegisterDeviceInput {
  oldRidHex: string;
}

export class DeviceRegistry {
  private dir: string;
  /** Current record for each device. */
  private byId = new Map<string, DeviceRecord>();
  /** Current records and consumed/revoked rid tombstones. */
  private byRid = new Map<string, DeviceRecord>();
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

  /** Register a device or bind its public key to an existing current rid.
   * Registration of a different rid creates a tombstone for the old current
   * rid and a fresh, unconsumed current record. The operation persists once. */
  registerDevice(input: RegisterDeviceInput): void {
    if (!isRidHex(input.ridHex)) throw new Error('gateway: malformed rid');
    const existing = this.byId.get(input.deviceId);
    if (existing && existing.ridHex !== input.ridHex) {
      const rotated = this.rotateRid({ ...input, oldRidHex: existing.ridHex });
      if (!rotated) throw new Error('gateway: cannot register a device rid that is no longer current');
      return;
    }

    const ridRecord = this.byRid.get(input.ridHex);
    // A consumed/revoked rid is a durable tombstone, never a slot that can be
    // re-bound. In particular, do not copy consumedAt into a new record and
    // then expose it through byId: that would either resurrect old credentials
    // or make a newly rotated rid unusable.
    if (ridRecord && (ridRecord.revoked || ridRecord.consumedAt !== null)) {
      throw new Error('gateway: cannot register a consumed or revoked rid');
    }
    if (ridRecord && ridRecord.deviceId !== input.deviceId) {
      throw new Error('gateway: rid is already bound to another device');
    }

    const now = Date.now();
    const previous = existing && existing.ridHex === input.ridHex ? existing : ridRecord;
    if (previous?.devicePubB64 && input.devicePubB64 && previous.devicePubB64 !== input.devicePubB64) {
      throw new Error('gateway: device public key is already bound');
    }
    const byRidSnapshot = new Map(this.byRid);
    const byIdSnapshot = new Map(this.byId);
    const dirtySnapshot = this.dirty;
    try {
      if (!previous) this.pruneIfFull(now, input.ridHex);
      const devicePubB64 = previous?.devicePubB64 && !input.devicePubB64
        ? previous.devicePubB64
        : input.devicePubB64;
      const rec: DeviceRecord = {
        deviceId: input.deviceId,
        devicePubB64,
        ridHex: input.ridHex,
        fpHex: input.fpHex,
        expiresAt: input.expiresAt,
        revoked: false,
        // A live same-rid re-registration is always unconsumed. Tombstones were
        // rejected above, so this can never accidentally copy consumedAt.
        consumedAt: null,
        createdAt: previous ? previous.createdAt : now,
        lastUsedAt: now,
      };
      this.byRid.set(input.ridHex, rec);
      this.byId.set(input.deviceId, rec);
      this.dirty = true;
      this.persist();
    } catch (err) {
      this.byRid = byRidSnapshot;
      this.byId = byIdSnapshot;
      this.dirty = dirtySnapshot;
      throw err;
    }
  }

  /** Atomically consume oldRid and install a fresh current rid for the same
   * device. The in-memory maps are rolled back if persistence fails. */
  rotateRid(input: RotateRidInput): boolean {
    const current = this.byId.get(input.deviceId);
    const old = this.byRid.get(input.oldRidHex);
    if (!current || current.ridHex !== input.oldRidHex || old !== current) return false;
    if (current.revoked || current.consumedAt !== null) return false;
    if (!isRidHex(input.oldRidHex) || !isRidHex(input.ridHex) || input.ridHex === input.oldRidHex || this.byRid.has(input.ridHex)) return false;
    if (current.devicePubB64 !== input.devicePubB64) return false;

    const byRidSnapshot = new Map<string, DeviceRecord>();
    for (const [key, value] of this.byRid) byRidSnapshot.set(key, { ...value });
    const byIdSnapshot = new Map<string, DeviceRecord>();
    for (const [key, value] of this.byId) {
      byIdSnapshot.set(key, byRidSnapshot.get(value.ridHex) ?? { ...value });
    }
    const dirtySnapshot = this.dirty;
    const now = Date.now();
    try {
      // Rotation adds a registry entry, so enforce the cap without evicting
      // the old rid that must become a durable tombstone.
      this.pruneIfFull(now, input.oldRidHex);
      const next: DeviceRecord = {
        deviceId: input.deviceId,
        devicePubB64: input.devicePubB64,
        ridHex: input.ridHex,
        fpHex: input.fpHex,
        expiresAt: input.expiresAt,
        revoked: false,
        consumedAt: null,
        createdAt: now,
        lastUsedAt: now,
      };
      current.revoked = true;
      current.consumedAt = now;
      current.lastUsedAt = now;
      this.byRid.set(input.ridHex, next);
      this.byId.set(input.deviceId, next);
      this.dirty = true;
      this.persist();
      return true;
    } catch (err) {
      this.byId = byIdSnapshot;
      this.byRid = byRidSnapshot;
      this.dirty = dirtySnapshot;
      throw err;
    }
  }

  /** Look up the current live device by id. */
  lookupDevice(deviceId: string): DeviceRecord | null {
    const rec = this.byId.get(deviceId);
    if (!rec) return null;
    if (rec.revoked || rec.consumedAt !== null || (rec.expiresAt !== 0 && rec.expiresAt <= Date.now())) return null;
    return rec;
  }

  /** Look up a current rid or its durable tombstone. */
  lookupByRid(ridHex: string): DeviceRecord | null {
    return this.byRid.get(ridHex) ?? null;
  }

  /** Whether a rid is already consumed/revoked/expired. */
  isRidConsumed(ridHex: string): boolean {
    const rec = this.byRid.get(ridHex);
    if (!rec) return false;
    return rec.revoked || rec.consumedAt !== null || (rec.expiresAt !== 0 && rec.expiresAt <= Date.now());
  }

  /** Mark a rid consumed and retain it as a tombstone. Idempotent and atomic
   * with respect to the durable replace: a failed persist restores both maps. */
  consumeRid(ridHex: string): void {
    if (!isRidHex(ridHex)) return;
    const rec = this.byRid.get(ridHex);
    if (!rec) return;
    if (rec.revoked && rec.consumedAt !== null) return;
    const byRidSnapshot = new Map<string, DeviceRecord>();
    for (const [key, value] of this.byRid) byRidSnapshot.set(key, { ...value });
    const byIdSnapshot = new Map<string, DeviceRecord>();
    for (const [key, value] of this.byId) {
      byIdSnapshot.set(key, byRidSnapshot.get(value.ridHex) ?? { ...value });
    }
    const dirtySnapshot = this.dirty;
    try {
      if (rec.consumedAt === null) rec.consumedAt = Date.now();
      rec.revoked = true;
      if (this.byId.get(rec.deviceId) === rec) this.byId.delete(rec.deviceId);
      this.dirty = true;
      this.persist();
    } catch (err) {
      this.byId = byIdSnapshot;
      this.byRid = byRidSnapshot;
      this.dirty = dirtySnapshot;
      throw err;
    }
  }

  markUsed(ridHex: string): void {
    const rec = this.byRid.get(ridHex);
    if (!rec || rec.revoked || rec.consumedAt !== null) return;
    rec.lastUsedAt = Date.now();
    this.dirty = true;
  }

  revokeDevice(deviceId: string): void {
    const rec = this.byId.get(deviceId);
    if (!rec) return;
    rec.revoked = true;
    if (rec.consumedAt === null) rec.consumedAt = Date.now();
    this.byId.delete(deviceId);
    this.dirty = true;
    this.persist();
  }

  get size(): number {
    return this.byRid.size;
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
      this.byRid.set(entry.ridHex, entry);
      if (!entry.revoked && entry.consumedAt === null) {
        const previous = this.byId.get(entry.deviceId);
        if (!previous || previous.createdAt <= entry.createdAt) this.byId.set(entry.deviceId, entry);
      }
    }
  }

  private persist(): void {
    const p = this.registryPath();
    fs.mkdirSync(this.dir, { recursive: true });
    const tmp = `${p}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
    fs.writeFileSync(tmp, JSON.stringify([...this.byRid.values()]), { encoding: 'utf8', mode: 0o600 });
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

  private pruneIfFull(now: number, protectedRidHex?: string): void {
    if (this.byRid.size < REGISTRY_MAX) return;
    let oldestLive: DeviceRecord | null = null;
    let oldestAny: DeviceRecord | null = null;
    for (const rec of this.byRid.values()) {
      if (rec.ridHex !== protectedRidHex && (!oldestAny || rec.createdAt < oldestAny.createdAt)) {
        oldestAny = rec;
      }
      const live = !rec.revoked && rec.consumedAt === null && (rec.expiresAt === 0 || rec.expiresAt > now);
      if (rec.ridHex !== protectedRidHex && live && (!oldestLive || rec.createdAt < oldestLive.createdAt)) {
        oldestLive = rec;
      }
    }
    const victim = oldestLive ?? oldestAny;
    if (victim) this.deleteRid(victim.ridHex);
    else throw new Error('gateway: device registry is full');
  }

  private deleteRid(ridHex: string): void {
    const rec = this.byRid.get(ridHex);
    if (!rec) return;
    this.byRid.delete(ridHex);
    if (this.byId.get(rec.deviceId) === rec) this.byId.delete(rec.deviceId);
    this.dirty = true;
  }

  private prune(now: number): boolean {
    let changed = false;
    for (const [rid, rec] of [...this.byRid]) {
      const expired = rec.expiresAt !== 0 && rec.expiresAt <= now;
      if (expired && !rec.revoked && rec.consumedAt === null) {
        this.deleteRid(rid);
        changed = true;
      }
    }
    return changed;
  }
}

function isRidHex(value: string): boolean {
  return /^[0-9a-f]{64}$/.test(value);
}

function isDeviceRecord(v: unknown): v is DeviceRecord {
  if (!v || typeof v !== 'object') return false;
  const o = v as Record<string, unknown>;
  return (
    typeof o.deviceId === 'string' &&
    typeof o.devicePubB64 === 'string' &&
    typeof o.ridHex === 'string' &&
    isRidHex(o.ridHex) &&
    typeof o.fpHex === 'string' &&
    typeof o.expiresAt === 'number' &&
    typeof o.revoked === 'boolean' &&
    (o.consumedAt === null || typeof o.consumedAt === 'number') &&
    typeof o.createdAt === 'number' &&
    typeof o.lastUsedAt === 'number'
  );
}
