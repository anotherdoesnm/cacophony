// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import type { StatementSync } from "node:sqlite";
import type { Store } from "../storage/db.js";

/**
 * Deleted-account markers (v0.8.0, spec §12.2): when an actor deletes their
 * account while a §12.2.1 identity-migration redirect is ACTIVE for them as
 * the redirection SOURCE, the prose allows the home server to choose between
 * answering 308 Permanent Redirect for requests about the source, or removing
 * the redirect entirely. Cacophony answers 308 — the smoother choice, it
 * keeps pointing strangers at the actor's new home — and this tiny table is
 * the switch: source-deleted records keep their redirect row, but the 307
 * becomes a 308.
 *
 * The marker is also what keeps a deleted FID's stale redirect from haunting
 * a NEW account that later re-registers the same localpart: account creation
 * (UserStore hook) and initial ID-Cert issuance (route-level guard) purge the
 * marker together with the redirect record, so a fresh identity starts clean.
 */
export class DeletedAccountStore {
  private readonly insert: StatementSync;
  private readonly select: StatementSync;
  private readonly deleteStmt: StatementSync;

  constructor(store: Store) {
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS deleted_accounts (
        fid TEXT PRIMARY KEY,
        deleted_at INTEGER NOT NULL
      );
    `);
    this.insert = store.db.prepare("INSERT OR IGNORE INTO deleted_accounts (fid, deleted_at) VALUES (?, ?)");
    this.select = store.db.prepare("SELECT 1 FROM deleted_accounts WHERE fid = ? LIMIT 1");
    this.deleteStmt = store.db.prepare("DELETE FROM deleted_accounts WHERE fid = ?");
  }

  mark(fid: string): void {
    this.insert.run(fid, Math.floor(Date.now() / 1000));
  }

  has(fid: string): boolean {
    return this.select.get(fid) !== undefined;
  }

  /** The FID identity is alive again (re-registered): drop the marker. */
  purge(fid: string): boolean {
    return this.deleteStmt.run(fid).changes > 0;
  }
}
