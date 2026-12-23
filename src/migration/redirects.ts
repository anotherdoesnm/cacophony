// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import type { StatementSync } from "node:sqlite";
import type { Store } from "../storage/db.js";

/**
 * Identity-migration redirects (spec §12.2.1, v0.7.0): the old actor's home
 * server stores one redirect record per redirection SOURCE — "The redirect is
 * only valid for one specific redirection target". A record becomes ACTIVE
 * (answering 307 for requests about the source actor) only once BOTH sides
 * have confirmed:
 *   - the source: POST /migration/redirect with X-P2-core-keytrial — a
 *     completed key trial over one of the source's live ID-Certs;
 *   - the target: POST /redirect/extern — the target actor proves identity at
 *     this server through a session (FSAT for a foreign target, HSAT for a
 *     local one), exactly the §6.8-style challenge leg the prose diagram
 *     describes.
 * The legs may arrive in either order; each side can withdraw (the DELETE
 * routes remove the record).
 *
 * Persisted in the `redirects` table of cacophony.db (one row per source).
 */
export interface RedirectRecord {
  sourceFid: string;
  targetFid: string;
  sourceConfirmed: boolean;
  targetConfirmed: boolean;
  createdAt: number;
  updatedAt: number;
}

interface RedirectRow {
  source_fid: string;
  target_fid: string;
  source_confirmed: number;
  target_confirmed: number;
  created_at: number;
  updated_at: number;
}

export class RedirectStore {
  private readonly upsert: StatementSync;
  private readonly select: StatementSync;
  private readonly removeStmt: StatementSync;
  private readonly removeByTarget: StatementSync;
  private readonly selectByTarget: StatementSync;

  constructor(store: Store) {
    // v0.7.0 schema addition: CREATE TABLE IF NOT EXISTS keeps pre-0.7.0
    // databases working without a versioned migration step.
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS redirects (
        source_fid TEXT PRIMARY KEY,
        target_fid TEXT NOT NULL,
        source_confirmed INTEGER NOT NULL DEFAULT 0,
        target_confirmed INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
    `);
    this.upsert = store.db.prepare(
      `INSERT INTO redirects (source_fid, target_fid, source_confirmed, target_confirmed, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(source_fid) DO UPDATE SET
         target_fid = excluded.target_fid,
         source_confirmed = excluded.source_confirmed,
         target_confirmed = excluded.target_confirmed,
         updated_at = excluded.updated_at`,
    );
    this.select = store.db.prepare("SELECT * FROM redirects WHERE source_fid = ?");
    this.removeStmt = store.db.prepare("DELETE FROM redirects WHERE source_fid = ?");
    this.removeByTarget = store.db.prepare("DELETE FROM redirects WHERE target_fid = ?");
    this.selectByTarget = store.db.prepare("SELECT source_fid FROM redirects WHERE target_fid = ?");
  }

  /** Insert or replace the record for a source actor (a new target resets the
   * confirmations — the redirect is only ever valid for ONE target). */
  set(sourceFid: string, targetFid: string, sourceConfirmed: boolean, targetConfirmed: boolean): void {
    const now = Math.floor(Date.now() / 1000);
    this.upsert.run(sourceFid, targetFid, sourceConfirmed ? 1 : 0, targetConfirmed ? 1 : 0, now, now);
  }

  /** Flip one confirmation flag on (never off; a withdrawal removes the record). */
  confirm(sourceFid: string, side: "source" | "target"): RedirectRecord | null {
    const record = this.get(sourceFid);
    if (!record) return null;
    const sourceConfirmed = side === "source" || record.sourceConfirmed;
    const targetConfirmed = side === "target" || record.targetConfirmed;
    this.upsert.run(
      sourceFid,
      record.targetFid,
      sourceConfirmed ? 1 : 0,
      targetConfirmed ? 1 : 0,
      record.createdAt,
      Math.floor(Date.now() / 1000),
    );
    return this.get(sourceFid);
  }

  get(sourceFid: string): RedirectRecord | null {
    const row = this.select.get(sourceFid) as RedirectRow | undefined;
    if (!row) return null;
    return {
      sourceFid: row.source_fid,
      targetFid: row.target_fid,
      sourceConfirmed: row.source_confirmed === 1,
      targetConfirmed: row.target_confirmed === 1,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  remove(sourceFid: string): boolean {
    return this.removeStmt.run(sourceFid).changes > 0;
  }

  /** Account deletion (§12.2, v0.8.0): a deleted actor can no longer be a
   * valid redirection target ("Redirection targets MUST be valid actors"), so
   * every redirect that POINTS AT the deleted FID is removed. Returns the
   * source FIDs of the dropped records (for event logging). */
  removeAllByTarget(targetFid: string): string[] {
    const rows = this.selectByTarget.all(targetFid) as Array<{ source_fid: string }>;
    if (rows.length === 0) return [];
    this.removeByTarget.run(targetFid);
    return rows.map((row) => row.source_fid);
  }
}
