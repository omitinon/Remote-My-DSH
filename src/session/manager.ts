// SessionManager (PLAN.md §5.2/§6): in-memory Ks sessions. Keyed by a fresh
// >=128-bit sessionId per login (anti fixation). Each session owns independent
// direction subkeys (Ks_c2s / Ks_s2c, v7) and per-direction SeqState that
// survives WS reconnects. Server-initiated key rotation pushes a `rot` frame
// encrypted under the OLD key, then switches to Ks' = HKDF(Ks, server_random)
// (chained, never back to k — v6) and keeps the old id + old c2s key for a
// 5-minute grace for in-flight frames. A 30s sweeper expires sessions; a 30s
// verifier-fingerprint watcher only audits (warn) on token rotation and never
// kills sessions — post-rotation revocation is the R fp-check's job.
import * as core from '../protocol/core.js';
import { DIR_C2S, DIR_S2C, SeqState } from '../protocol/core.js';
import type { Audit } from '../auth/audit.js';
import type { VerifierStore } from '../auth/verifier.js';
import type { SessionPolicy } from '../config.js';

const SESSION_ZERO_DURATION_MS = 30_000;
const ROTATE_INTERVAL_MS = 24 * 60 * 60 * 1000; // server-initiated rotation every 24h
const KEY_GRACE_MS = 5 * 60 * 1000; // in-flight frames tolerated after rotation
const SWEEP_INTERVAL_MS = 30_000;
/**
 * Session-table cap (M3). Resume flooding (a valid sessionId holder creating
 * tab sessions at will) must never grow the table — and with it the cookie
 * index — unboundedly. At the cap the oldest session is evicted immediately
 * (evictOldest), which complements the TTL sweeper (expiry still handles idle
 * sessions). 1024 covers the realistic multi-device/multi-tab usage without
 * an operator-visible failure mode.
 */
const MAX_SESSIONS = 1024;

export interface Session {
  id: Uint8Array;
  idB64: string;
  /** Ks bytes; null in crypto:off sessions. */
  ksBytes: Uint8Array | null;
  dirKeys: { c2s: Uint8Array; s2c: Uint8Array } | null;
  c2sSeq: SeqState;
  s2cSeq: SeqState;
  /** remote_my_dsh_session cookie value; guidance marker in crypto:on, identity in crypto:off. */
  cookieValue: string | null;
  createdAt: number;
  /** Current disconnect grace deadline. Online sessions are protected by connections. */
  expiresAt: number;
  /** Number of currently attached outer WS connections (including child tabs). */
  connectionCount: number;
  /** Connection ids directly owned by this session (ancestors track the count only). */
  connectionIds: Set<string>;
  rotateAt: number;
  parentId: string | null;
  /** Old c2s key kept within the grace window after rotation. */
  oldC2s: { key: Uint8Array; until: number } | null;
  /** Stable parent object; survives parent session-id rotation and enables kill cascades. */
  parentSession: Session | null;
}

export interface SessionManagerOptions {
  policy: SessionPolicy;
  audit: Audit;
  verifier: VerifierStore;
  padding: number;
}

export interface CreateOptions {
  cookieValue?: string;
  parentId?: string;
}

export class SessionManager {
  private sessions = new Map<string, Session>();
  /** Old session ids kept during the rotation grace (in-flight frames). */
  private aliases = new Map<string, { session: Session; until: number }>();
  /** cookieValue -> idB64 (findByCookie index; crypto:off data-plane identity). */
  private cookieIndex = new Map<string, string>();
  /** Connection id -> owning session. The id is shared by all ancestors in the parent chain. */
  private connectionOwners = new Map<string, Session>();
  private opts: SessionManagerOptions;
  private sweeper: NodeJS.Timeout;
  private fpTimer: NodeJS.Timeout;
  // null = baseline not established yet. The manager is constructed before
  // writeVerifier on first run / verifier re-provision, so the first fuzzy
  // fingerprint read could be the empty-file digest; the first sweep cycle
  // must only establish the baseline, never compare (and kill) against it.
  private lastFingerprint: string | null = null;
  private disposed = false;
  /** Per-session rotation promise — serializes concurrent sendFrameParts that
   * both hit the 24h deadline at the same await point (single-threaded JS but
   * async interleaving at each await). Followers await the same rotation. */
  /** Rotation mutex keyed by stable Session object, not mutable session id. */
  private rotating = new Map<Session, Promise<Uint8Array>>();

  constructor(opts: SessionManagerOptions) {
    this.opts = opts;
    this.sweeper = setInterval(() => this.sweep(), SWEEP_INTERVAL_MS);
    this.fpTimer = setInterval(() => {
      void this.checkFingerprint().catch(() => {});
    }, SWEEP_INTERVAL_MS);
    if (typeof this.sweeper.unref === 'function') this.sweeper.unref();
    if (typeof this.fpTimer.unref === 'function') this.fpTimer.unref();
    // Baseline is established lazily on the first checkFingerprint cycle, so a
    // verifier file written after this constructor can never be mistaken for a
    // rotation (which would kill every session created in the first 30s).
  }

  /** Create a session. ksBytes null only for crypto:off (cookie identity). */
  async create(id: Uint8Array, ksBytes: Uint8Array | null, opts2: CreateOptions = {}): Promise<Session> {
    const idB64 = core.b64(id);
    let dirKeys: Session['dirKeys'] = null;
    if (ksBytes) {
      const d = await core.deriveDirectionKeys(ksBytes);
      dirKeys = {
        c2s: await core.aeadKeyFromBytes(d.c2s),
        s2c: await core.aeadKeyFromBytes(d.s2c),
      };
    }
    const now = Date.now();
    const parentSession = opts2.parentId ? this.get(opts2.parentId) ?? null : null;
    const session: Session = {
      id,
      idB64,
      ksBytes,
      dirKeys,
      c2sSeq: new SeqState(),
      s2cSeq: new SeqState(),
      cookieValue: opts2.cookieValue ?? null,
      createdAt: now,
      // A newly-created session gets the configured disconnect grace while the
      // login/resume HTTP handshake establishes its first Browser connection.
      // Once attached, the connection count—not this deadline—keeps it online.
      expiresAt: now + (this.opts.policy.fixed ? this.opts.policy.durationMs : this.sessionGraceMs()),
      connectionCount: 0,
      connectionIds: new Set(),
      rotateAt: now + ROTATE_INTERVAL_MS,
      parentId: parentSession?.idB64 ?? opts2.parentId ?? null,
      oldC2s: null,
      parentSession,
    };
    // Capacity bound (M3): evict the oldest session first so a resume/tab
    // flood can never grow the in-memory table (and cookie index) unboundedly.
    if (this.sessions.size >= MAX_SESSIONS) this.evictOldest();
    this.sessions.set(idB64, session);
    if (session.cookieValue) this.cookieIndex.set(session.cookieValue, idB64);
    return session;
  }

  /** Evict the session with the earliest createdAt (kill cascades to its
   * resume children). Complements the TTL sweeper: eviction is immediate at
   * the cap, the sweeper handles idle expiry. */
  private evictOldest(): void {
    let oldestId: string | null = null;
    let oldestAt = Infinity;
    for (const [id, s] of this.sessions) {
      if (s.createdAt < oldestAt) {
        oldestAt = s.createdAt;
        oldestId = id;
      }
    }
    if (oldestId !== null) {
      this.kill(oldestId);
      this.opts.audit.audit('warn', 'session-close', { sessionId: oldestId, reason: 'evicted' });
    }
  }

  /** Lookup by session id, also resolving old ids inside the rotation grace. */
  get(idB64: string): Session | undefined {
    const s = this.sessions.get(idB64);
    if (s) return this.isLive(s) ? s : undefined;
    const a = this.aliases.get(idB64);
    if (a && a.until > Date.now() && this.isLive(a.session)) return a.session;
    if (a) this.aliases.delete(idB64);
    return undefined;
  }

  private isLive(session: Session): boolean {
    return session.connectionCount > 0 || session.expiresAt > Date.now();
  }

  /** Locate a session by its cookie value (crypto:off data plane identity). */
  findByCookie(value: string): Session | undefined {
    const id = this.cookieIndex.get(value);
    if (!id) return undefined;
    return this.get(id);
  }

  // --- data-plane helpers (v8) --------------------------------------------

  /** Resolve the session owning a frame's header sessionId. Undefined means the
   * session is unknown to the gateway (caller answers 401 so the client
   * re-logs in; a gateway restart wipes all sessions, PLAN §5.2). */
  sessionForFrame(frame: Uint8Array): Session | undefined {
    if (!frame || frame.length < core.SESSION_ID_LEN) return undefined;
    return this.get(core.b64(frame.slice(0, core.SESSION_ID_LEN)));
  }

  /** Number of live sessions (settings/status display). */
  get activeCount(): number {
    return this.sessions.size;
  }

  /**
   * Register one outer WS connection after its AEAD connect frame is accepted.
   * The id is global to the manager, so one outer socket cannot be attached
   * twice. A missing id gets an opaque generated id and can be released by
   * calling detachConnection(sessionId) (which removes one attached id).
   *
   * Child sessions propagate the same online connection through every parent.
   * This prevents an active resumed tab from allowing its otherwise idle main
   * session to be swept and killed underneath it.
   */
  attachConnection(idB64: string, connectionId?: string): boolean {
    const session = this.get(idB64);
    const now = Date.now();
    if (!session || (session.connectionCount === 0 && session.expiresAt <= now)) return false;
    const id = connectionId ?? `${session.idB64}:${core.b64(core.randomBytes(16))}`;
    const owner = this.connectionOwners.get(id);
    if (owner) return owner === session && session.connectionIds.has(id);
    this.connectionOwners.set(id, session);
    for (let current: Session | null = session; current; current = current.parentSession) {
      current.connectionIds.add(id);
      current.connectionCount += 1;
    }
    return true;
  }

  /**
   * Release one attached connection. It is deliberately idempotent: duplicate
   * close/error/inner-end paths simply return false after the first release.
   * Omitting connectionId releases one connection belonging to the target (or
   * one of its child sessions), which keeps the optional API ergonomic in tests.
   */
  detachConnection(idB64: string, connectionId?: string): boolean {
    const target = this.get(idB64);
    if (!target) return false;
    let id = connectionId;
    if (id === undefined) id = target.connectionIds.values().next().value as string | undefined;
    if (!id || !target.connectionIds.has(id)) return false;
    const owner = this.connectionOwners.get(id);
    if (!owner) return false;
    const now = Date.now();
    this.connectionOwners.delete(id);
    for (let current: Session | null = owner; current; current = current.parentSession) {
      if (!current.connectionIds.delete(id)) continue;
      current.connectionCount = Math.max(0, current.connectionCount - 1);
      if (current.connectionCount === 0) current.expiresAt = now + this.sessionGraceMs();
    }
    return true;
  }

  /** Kill a session and every child (resume) session bound to it. */
  kill(idB64: string): boolean {
    const s = this.sessions.get(idB64);
    if (!s) return false;
    // Use the stable parent object rather than parentId: rotation changes the
    // id string, while child sessions must remain kill-cascaded.
    for (const child of [...this.sessions.values()]) {
      if (child.parentSession === s) this.kill(child.idB64);
    }
    // Drop all attached connections before nulling keys. This also removes the
    // ids from surviving ancestors when a child is killed independently.
    for (const connectionId of [...s.connectionIds]) {
      const owner = this.connectionOwners.get(connectionId);
      if (owner) {
        this.connectionOwners.delete(connectionId);
        for (let current: Session | null = owner; current; current = current.parentSession) {
          if (current.connectionIds.delete(connectionId)) {
            current.connectionCount = Math.max(0, current.connectionCount - 1);
          }
        }
      }
    }
    // m2: rotation aliases resolve by object reference — an old id inside its
    // 5-minute grace would otherwise still return this (now dead) session via
    // get(), and its frames would keep being processed. Drop every alias entry
    // pointing at it, and null its keys so even a racing lookup cannot decrypt.
    for (const [aliasId, a] of this.aliases) {
      if (a.session === s) this.aliases.delete(aliasId);
    }
    this.sessions.delete(idB64);
    this.aliases.delete(idB64);
    if (s.cookieValue) this.cookieIndex.delete(s.cookieValue);
    s.connectionIds.clear();
    s.connectionCount = 0;
    s.dirKeys = null;
    s.oldC2s = null;
    s.ksBytes = null;
    s.cookieValue = null;
    s.parentSession = null;
    return true;
  }

  killAll(reason = 'gateway'): void {
    for (const id of [...this.sessions.keys()]) {
      this.kill(id);
      this.opts.audit.audit('info', 'session-close', { sessionId: id, reason });
    }
  }

  private sessionGraceMs(): number {
    return this.opts.policy.durationMs === 0 ? SESSION_ZERO_DURATION_MS : this.opts.policy.durationMs;
  }

  /** Receiver-side seq gate; 'stale'|'dup'|'ahead' -> drop the connection (v6). */
  checkFrame(session: Session, seq: number): 'ok' | 'dup' | 'stale' | 'ahead' {
    return session.c2sSeq.check(seq);
  }

  /**
   * Sliding renewal (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.2): nudge a session's
   * expiry forward by policy.durationMs. Pure in-memory write, no IO; never
   * touches rotateAt (the 24h key-rotation timeline is independent).
   *
   * Design constraint: renewal MUST be driven by data-frame/resume activity
   * (callers: proxy acceptFrame and handleResume). Do NOT add a setTimeout
   * heartbeat frame — background-tab timers are throttled (Chrome 88 intensive
   * wake-up throttling, ~1/min after 5min hidden) and a timer-only heartbeat
   * would make the server misjudge an idle-but-open tab as dead (§5.2 note 1).
   *
   * Returns false when the session is unknown, when fixed mode is active
   * (fixed sessions never slide), or when the session has already expired but
   * not yet been swept — an expired session must NOT be resurrected, keeping
   * the "disconnect > 2h clears the session" semantics intact.
   */
  touch(idB64: string): boolean {
    const s = this.get(idB64);
    if (!s) return false;
    if (this.opts.policy.fixed === true) return false;
    // A connected session is protected by its connection count. Do not make
    // touch the mechanism that keeps it alive or reject it because the stale
    // disconnect deadline has passed while the socket remains open.
    if (s.connectionCount > 0) return true;
    if (s.expiresAt <= Date.now()) return false;
    s.expiresAt = Date.now() + this.sessionGraceMs();
    return true;
  }

  acceptFrame(session: Session, seq: number): void {
    session.c2sSeq.accept(seq);
  }

  /**
   * Decrypt one c2s frame. Tries the current key, then the rotation-grace key.
   * Returns null on MAC failure (caller disconnects the connection only, never
   * the session — v6).
   */
  async tryDecryptC2s(
    session: Session,
    frame: Uint8Array,
  ): Promise<{ seq: number; dir: number; payload: Uint8Array } | null> {
    if (!session.dirKeys) return null;
    try {
      return await core.decodeFrame(session.dirKeys.c2s, frame);
    } catch {
      const old = session.oldC2s;
      if (old && old.until > Date.now()) {
        try {
          return await core.decodeFrame(old.key, frame);
        } catch {
          return null;
        }
      }
      return null;
    }
  }

  /**
   * Data-plane framing: returns the wire frames to send in order for `dir` —
   * possibly a `rot` frame (old key, for s2c rotation) followed by the business
   * frame (new key). Streaming callers write each entry as its own wire frame
   * (each is u32 BE len ‖ AEAD frame on the carrier).
   */
  async sendFrameParts(session: Session, dir: number, payload: unknown): Promise<Uint8Array[]> {
    const parts: Uint8Array[] = [];
    let rotationOwner = false;
    if (dir === DIR_S2C && session.dirKeys) {
      // Serialize concurrent rotations by stable Session object. Check the
      // mutex before the deadline: a follower may arrive after rotate() has
      // switched the session to its new key, while the owner is still
      // encoding its business frame. It must still receive this round's rot.
      const existing = this.rotating.get(session);
      if (existing) {
        parts.push(await existing);
      } else if (Date.now() >= session.rotateAt) {
        // The promise is also a broadcast of this round's single rot carrier:
        // every follower that joined while rotation was in flight sends the
        // same rot bytes before its business frame. The rot sequence is
        // consumed only by rotate(), never by followers.
        rotationOwner = true;
        const p = this.rotate(session);
        this.rotating.set(session, p);
        parts.push(await p);
      }
    }
    try {
      const keys = session.dirKeys;
      if (!keys) throw new Error('gateway: cannot frame a crypto:off session');
      const key = dir === DIR_C2S ? keys.c2s : keys.s2c;
      const seqState = dir === DIR_C2S ? session.c2sSeq : session.s2cSeq;
      parts.push(
        await core.encodeFrame(key, session.id, dir, seqState.take(), core.jsonPayload(payload), this.opts.padding),
      );
      return parts;
    } finally {
      if (rotationOwner) this.rotating.delete(session);
    }
  }

  /**
   * Encode a payload frame for `dir`. For s2c, rotates the key first when the
   * rotation deadline passed: the returned bytes are the `rot` frame (old key)
   * concatenated with the business frame (new key), sent in order on the wire.
   */
  async sendFrame(session: Session, dir: number, payload: unknown): Promise<Uint8Array> {
    const parts = await this.sendFrameParts(session, dir, payload);
    if (parts.length === 1) return parts[0];
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }

  /** Server-initiated key rotation (see module doc). Returns the rot frame. */
  private async rotate(session: Session): Promise<Uint8Array> {
    const keys = session.dirKeys;
    if (!keys) throw new Error('gateway: cannot rotate a crypto:off session');
    const serverRandom = core.randomBytes(32);
    const newId = core.randomSessionId();
    const newIdB64 = core.b64(newId);
    const oldIdB64 = session.idB64;
    const rotFrame = await core.encodeFrame(
      keys.s2c,
      session.id,
      DIR_S2C,
      session.s2cSeq.take(),
      core.jsonPayload({ t: 'rot', v: 1, serverRandom: core.b64(serverRandom), newSessionId: newIdB64 }),
      this.opts.padding,
    );
    // Grace: old id stays resolvable, old c2s key stays decryptable.
    this.aliases.set(oldIdB64, { session, until: Date.now() + KEY_GRACE_MS });
    const oldC2sKey = keys.c2s;
    const newKs = await core.deriveRotatedKey(session.ksBytes as Uint8Array, serverRandom);
    const dirs = await core.deriveDirectionKeys(newKs);
    session.id = newId;
    session.idB64 = newIdB64;
    session.ksBytes = newKs;
    session.dirKeys = {
      c2s: await core.aeadKeyFromBytes(dirs.c2s),
      s2c: await core.aeadKeyFromBytes(dirs.s2c),
    };
    session.oldC2s = { key: oldC2sKey, until: Date.now() + KEY_GRACE_MS };
    session.rotateAt = Date.now() + ROTATE_INTERVAL_MS;
    this.sessions.delete(oldIdB64);
    this.sessions.set(newIdB64, session);
    if (session.cookieValue) this.cookieIndex.set(session.cookieValue, newIdB64);
    this.opts.audit.audit('info', 'rotate', { sessionId: newIdB64, from: oldIdB64 });
    return rotFrame;
  }

  private sweep(): void {
    const now = Date.now();
    for (const [id, s] of [...this.sessions]) {
      // An attached outer WS is the authoritative online signal. Its lifetime
      // is not extended by touch or a heartbeat; only the final detach starts
      // the grace deadline. Parent sessions inherit child connections, so this
      // also keeps a main session alive while a resumed tab is connected.
      if (s.connectionCount > 0) continue;
      if (s.expiresAt <= now) {
        this.kill(id);
        this.opts.audit.audit('info', 'session-close', { sessionId: id, reason: 'expired' });
      }
    }
    for (const [id, a] of [...this.aliases]) {
      if (a.until <= now) this.aliases.delete(id);
    }
    for (const s of this.sessions.values()) {
      if (s.oldC2s && s.oldC2s.until <= now) s.oldC2s = null;
    }
  }

  private async checkFingerprint(): Promise<void> {
    const fp = await this.opts.verifier.verifyFileFingerprint();
    if (this.lastFingerprint === null) {
      // First cycle after construction: establish the baseline only. The
      // manager may have been built before the verifier file was written
      // (first run / missing-file re-provision), and the first observed
      // digest (possibly the empty-file digest) must never kill sessions.
      this.lastFingerprint = fp;
      return;
    }
    if (fp !== this.lastFingerprint) {
      this.lastFingerprint = fp;
      // Token rotation rewrote the verifier. Sessions are deliberately NOT
      // killed here (REMOTE_SESSION_TOKEN_POLICY_PLAN §2.4/§7): rotation only
      // invalidates R (its fp no longer matches) and the old token login — an
      // established session's Ks is independent of the token/verifier. Use
      // /remote/logout-all or token/disable for an explicit mass revocation.
      this.opts.audit.audit('warn', 'rotate', { reason: 'verifier-changed' });
    }
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    clearInterval(this.sweeper);
    clearInterval(this.fpTimer);
    this.rotating.clear();
    this.sessions.clear();
    this.aliases.clear();
    this.cookieIndex.clear();
    this.connectionOwners.clear();
  }
}
