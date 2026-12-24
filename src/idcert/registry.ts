// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { X509Certificate } from "node:crypto";
import type { StatementSync } from "node:sqlite";
import type { Store } from "../storage/db.js";

/**
 * Persisted registries behind the core API (v0.7.1): the locally issued
 * actor ID-Certs (§6.7) and the §4.6 key-trial registry with its completions.
 *
 * Both used to live in in-memory Maps — a restart lost every issued
 * certificate and every recorded completion: GET /idcert/actor/{fid} 404ed,
 * and the §12.2.1 migration legs (local POST /session/auth completion,
 * POST /migration/redirect proof presentation) could not find certificates
 * or completions until the actor re-issued. Both now persist in cacophony.db
 * (CREATE TABLE IF NOT EXISTS — pre-0.7.1 databases pick the tables up
 * without a versioned migration step, mirroring the v0.7.0 `redirects`
 * pattern).
 */

export interface ActorCertRecord {
  pem: string;
  /** Certificate serial as issued (hex string). */
  serial: string;
  sessionId: string;
  /** Unix seconds; undefined while the certificate is live (not superseded). */
  invalidatedAt?: number;
}

interface ActorCertRow {
  pem: string;
  serial: string;
  session_id: string;
  invalidated_at: number | null;
}

/** A §4.6 key-trial completion recorded by the POST /session/auth route. */
export interface KeyTrialCompletion {
  fid: string;
  serialNumber: number;
  signature: string;
}

export interface KeyTrialEntry {
  trial: string;
  expires: number;
  completions: KeyTrialCompletion[];
}

/**
 * True when the certificate is within its notBefore/notAfter window right
 * now. "Not invalidated" (invalidatedAt === undefined) is a separate,
 * supersession-only concept — a renewal or expiry must BOTH hold before a
 * certificate may prove key possession.
 */
export function certIsCurrentlyValid(pem: string): boolean {
  try {
    const cert = new X509Certificate(pem);
    const now = Date.now();
    return new Date(cert.validFrom).getTime() <= now && new Date(cert.validTo).getTime() >= now;
  } catch {
    return false;
  }
}

export class ActorCertStore {
  private readonly insert: StatementSync;
  private readonly select: StatementSync;
  private readonly invalidateBySession: StatementSync;
  private readonly selectAll: StatementSync;
  private readonly removeForFid: StatementSync;
  private readonly invalidateOneBySerial: StatementSync;

  constructor(store: Store) {
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS actor_certs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fid TEXT NOT NULL,
        pem TEXT NOT NULL,
        serial TEXT NOT NULL,
        session_id TEXT NOT NULL,
        invalidated_at INTEGER,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS actor_certs_fid ON actor_certs (fid);
    `);
    this.insert = store.db.prepare(
      "INSERT INTO actor_certs (fid, pem, serial, session_id, invalidated_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)",
    );
    this.select = store.db.prepare(
      "SELECT pem, serial, session_id, invalidated_at FROM actor_certs WHERE fid = ? ORDER BY id",
    );
    this.selectAll = store.db.prepare("SELECT fid, pem, serial, session_id, invalidated_at FROM actor_certs ORDER BY fid, id");
    this.removeForFid = store.db.prepare("DELETE FROM actor_certs WHERE fid = ?");
    // v0.11.0 §9.2 early revocation: the one statement that flips a specific
    // certificate of the actor to invalidated. Guarded on invalidated_at IS
    // NULL so a repeat revocation is a clean no-op (idempotency) and a
    // racing second revocation loses cleanly. The serial is the stored hex
    // string; matching is exact (serials are unique server-wide).
    this.invalidateOneBySerial = store.db.prepare(
      "UPDATE actor_certs SET invalidated_at = ? WHERE fid = ? AND serial = ? AND invalidated_at IS NULL",
    );
    // §3.2: session id comparisons are case-insensitive — the CSR in a
    // renewal may present the bound session id in a different case than the
    // originally issued certificate (PUT /idcert accepts that via
    // sameSessionId), so the supersession match must be case-insensitive too.
    // The session id charset is ASCII-only (PrintableString minus space),
    // which is exactly what SQLite's LOWER() handles.
    this.invalidateBySession = store.db.prepare(
      "UPDATE actor_certs SET invalidated_at = ? WHERE fid = ? AND LOWER(session_id) = LOWER(?) AND invalidated_at IS NULL",
    );
  }

  list(fid: string): ActorCertRecord[] {
    return (this.select.all(fid) as unknown as ActorCertRow[]).map((row) => ({
      pem: row.pem,
      serial: row.serial,
      sessionId: row.session_id,
      ...(row.invalidated_at !== null ? { invalidatedAt: row.invalidated_at } : {}),
    }));
  }

  all(): Array<ActorCertRecord & { fid: string }> {
    return (this.selectAll.all() as unknown as Array<ActorCertRow & { fid: string }>).map((row) => ({
      fid: row.fid,
      pem: row.pem,
      serial: row.serial,
      sessionId: row.session_id,
      ...(row.invalidated_at !== null ? { invalidatedAt: row.invalidated_at } : {}),
    }));
  }

  add(fid: string, record: ActorCertRecord): void {
    this.insert.run(fid, record.pem, record.serial, record.sessionId, Math.floor(Date.now() / 1000));
  }

  /** §3.2/§9.1 supersession: no two live certificates for one session id may
   * exist concurrently. Returns the number of certificates invalidated. */
  invalidateLiveBySession(fid: string, sessionId: string): number {
    return Number(this.invalidateBySession.run(Math.floor(Date.now() / 1000), fid, sessionId).changes);
  }

  /** §9.2 early revocation (v0.11.0): invalidate exactly this certificate of
   * this actor — supersession, expiry and revocation all land in the same
   * `invalidated_at` column, and every proof path (key trials, §12.2.1
   * redirect proofs, §12.5 exports) treats an invalidated cert as dead.
   * Idempotent: an already-invalidated row is left untouched. Returns the
   * number of rows flipped (0 = was already invalidated, still a success). */
  invalidateBySerial(fid: string, serialHex: string): number {
    return Number(this.invalidateOneBySerial.run(Math.floor(Date.now() / 1000), fid, serialHex).changes);
  }

  /** Account deletion (§12.2, v0.8.0): the actor is gone, so every issued
   * certificate is removed with the account — GET /idcert/actor/{fid} falls
   * back to 404 (or a §12.2.1 308 when an active redirect survives deletion).
   * Returns the number of removed rows. */
  removeAllForFid(fid: string): number {
    return Number(this.removeForFid.run(fid).changes);
  }
}

export class KeyTrialStore {
  private readonly insertTrial: StatementSync;
  private readonly insertCompletion: StatementSync;
  private readonly selectOutstanding: StatementSync;
  private readonly selectCompletions: StatementSync;
  private readonly selectExpiredWithCompletions: StatementSync;
  private readonly selectRecorded: StatementSync;
  private readonly hasOutstanding: StatementSync;
  private readonly removeForFid: StatementSync;

  constructor(store: Store) {
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS key_trials (
        trial TEXT PRIMARY KEY,
        expires INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS key_trial_completions (
        trial TEXT NOT NULL,
        fid TEXT NOT NULL,
        serial_number INTEGER NOT NULL,
        signature TEXT NOT NULL,
        PRIMARY KEY (trial, signature)
      );
      CREATE INDEX IF NOT EXISTS key_trial_completions_fid ON key_trial_completions (fid);
    `);
    this.insertTrial = store.db.prepare(
      "INSERT OR IGNORE INTO key_trials (trial, expires, created_at) VALUES (?, ?, ?)",
    );
    this.insertCompletion = store.db.prepare(
      "INSERT OR IGNORE INTO key_trial_completions (trial, fid, serial_number, signature) VALUES (?, ?, ?, ?)",
    );
    // Outstanding = unexpired AND still unused (no completions recorded).
    this.selectOutstanding = store.db.prepare(
      `SELECT trial, expires FROM key_trials
       WHERE expires >= ? AND NOT EXISTS (SELECT 1 FROM key_trial_completions WHERE trial = key_trials.trial)
       ORDER BY created_at`,
    );
    this.selectCompletions = store.db.prepare(
      "SELECT fid, serial_number, signature FROM key_trial_completions WHERE trial = ?",
    );
    this.selectExpiredWithCompletions = store.db.prepare(
      `SELECT trial, expires FROM key_trials
       WHERE expires < ? AND EXISTS (SELECT 1 FROM key_trial_completions WHERE trial = key_trials.trial)
       ORDER BY expires`,
    );
    this.selectRecorded = store.db.prepare(
      `SELECT 1 FROM key_trial_completions c JOIN key_trials t ON t.trial = c.trial
       WHERE c.fid = ? AND c.serial_number = ? AND c.signature = ? AND t.expires >= ?
       LIMIT 1`,
    );
    this.hasOutstanding = store.db.prepare(
      `SELECT 1 FROM key_trials
       WHERE expires >= ? AND NOT EXISTS (SELECT 1 FROM key_trial_completions WHERE trial = key_trials.trial)
       LIMIT 1`,
    );
    this.removeForFid = store.db.prepare("DELETE FROM key_trial_completions WHERE fid = ?");
  }

  create(trial: string, expires: number): void {
    this.insertTrial.run(trial, expires, Math.floor(Date.now() / 1000));
  }

  /** Unexpired, still-unused trials — the only ones a completion can solve. */
  outstanding(now: number): KeyTrialEntry[] {
    return (this.selectOutstanding.all(now) as Array<{ trial: string; expires: number }>).map((row) => ({
      trial: row.trial,
      expires: row.expires,
      completions: [],
    }));
  }

  anyOutstanding(now: number): boolean {
    return this.hasOutstanding.get(now) !== undefined;
  }

  addCompletion(trial: string, completion: KeyTrialCompletion): void {
    this.insertCompletion.run(trial, completion.fid, completion.serialNumber, completion.signature);
  }

  /** A completion counts as recorded only while its trial is unexpired. */
  hasRecordedCompletion(presented: KeyTrialCompletion, now: number): boolean {
    return (
      this.selectRecorded.get(presented.fid, presented.serialNumber, presented.signature, now) !== undefined
    );
  }

  /** Account deletion (§12.2, v0.8.0): remove the actor's recorded completions.
   * A deleted FID may be re-registered by a new identity — stale completions
   * attributed to the same FID must not pollute the newcomer's transparency
   * registry or anchor proofs. The anonymous challenge rows themselves carry
   * no owner and simply expire. Returns the number of removed completions. */
  removeAllForFid(fid: string): number {
    return Number(this.removeForFid.run(fid).changes);
  }

  /** §4.6 transparency: completions become public once the trial expired,
   * scoped to the completing actor's FID. */
  completedByFid(fid: string, now: number): KeyTrialEntry[] {
    return (this.selectExpiredWithCompletions.all(now) as Array<{ trial: string; expires: number }>)
      .map((row) => ({
        trial: row.trial,
        expires: row.expires,
        completions: (this.selectCompletions.all(row.trial) as Array<{ fid: string; serial_number: number; signature: string }>)
          .filter((completion) => completion.fid === fid)
          .map((completion) => ({ fid: completion.fid, serialNumber: completion.serial_number, signature: completion.signature })),
      }))
      .filter((entry) => entry.completions.length > 0);
  }
}
