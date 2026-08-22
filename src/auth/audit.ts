// JSONL audit trail (PLAN.md §6): login outcome, session lifecycle, rotation,
// resume, frame errors and rejected upgrades. Never records token, proof bytes
// or ciphertext content.
//
// Rotation (v8): before each append, if the current file is at or above
// maxBytes, shift audit.log -> audit.log.1 -> .2 -> ... -> .keep and drop any
// file older than keep. Both knobs come from the gateway config (audit.*).
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import type { AuditOptions } from '../config.js';

export type AuditEvent =
  | 'login-ok'
  | 'login-fail'
  | 'ratelimit'
  | 'session-create'
  | 'session-close'
  | 'rotate'
  | 'resume'
  | 'refresh'
  | 'frame-error'
  | 'upgrade-reject'
  // v8 settings-panel events (PLAN.md §4.6)
  | 'config-read'
  | 'config-write'
  | 'enable'
  | 'token-rotate'
  | 'token-disable'
  | 'logout-all'
  // v10 passive-MITM control-plane events (REMOTE_PASSIVE_MITM_PLAN §5/§9)
  | 'device-register'
  | 'control-reject'
  | 'control-error';

export type AuditLevel = 'info' | 'warn' | 'error';

const DEFAULT_OPTS: AuditOptions = { maxBytes: 10 * 1024 * 1024, keep: 3 };

export class Audit {
  private file: string;
  private opts: AuditOptions;

  constructor(dir: string, opts?: Partial<AuditOptions>) {
    this.file = path.join(dir, 'remote-audit.log');
    this.opts = { ...DEFAULT_OPTS, ...(opts ?? {}) };
    fs.mkdirSync(dir, { recursive: true });
  }

  /** Update rotation parameters at runtime (settings-panel config writes). */
  configure(opts: Partial<AuditOptions>): void {
    this.opts = { ...this.opts, ...opts };
  }

  /** Append one JSONL record. Synchronous so the audit survives a crash. */
  audit(level: AuditLevel, event: AuditEvent, fields: Record<string, unknown> = {}): void {
    // R's rid is key material: never persist the 32-byte value in audit logs.
    // Replace legacy callers' ridHex field with a short one-way fingerprint so
    // events remain correlatable without recording anything usable as an R key.
    const safeFields = { ...fields };
    if (typeof safeFields.ridHex === 'string') {
      safeFields.ridFp = shortRidFingerprint(safeFields.ridHex);
      delete safeFields.ridHex;
    }
    const record = { ts: Date.now(), level, event, ...safeFields };
    try {
      this.rotateIfNeeded();
      fs.appendFileSync(this.file, JSON.stringify(record) + '\n', 'utf8');
    } catch {
      // Audit must never take the data path down.
    }
  }

  /** Shift .keep-1 -> .keep ... audit.log -> .1 once the file cap is hit. */
  private rotateIfNeeded(): void {
    let size = 0;
    try {
      size = fs.statSync(this.file).size;
    } catch {
      return; // no file yet
    }
    if (size < this.opts.maxBytes) return;
    const keep = this.opts.keep;
    for (let i = keep; i >= 1; i--) {
      const from = i === 1 ? this.file : `${this.file}.${i - 1}`;
      const to = `${this.file}.${i}`;
      try {
        if (fs.existsSync(from)) fs.renameSync(from, to);
      } catch {
        // best effort; a failed shift does not block appending
      }
    }
    // Drop anything older than keep (e.g. left over from a larger keep value).
    for (let i = keep + 1; i <= keep + 20; i++) {
      try {
        fs.rmSync(`${this.file}.${i}`, { force: true });
      } catch {
        // ignore
      }
    }
  }
}

/** Stable short correlation key; never reversible into the rid bytes. */
function shortRidFingerprint(ridHex: string): string {
  return createHash('sha256').update(ridHex, 'utf8').digest('hex').slice(0, 16);
}
