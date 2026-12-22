// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { randomBytes, createHash } from "node:crypto";
import type { SessionRecord } from "../types.js";
import type { EventBus } from "../events/bus.js";
import type { Store } from "../storage/db.js";

interface StoredForeignSession extends SessionRecord {
  fid: string;
  /** sha256 hex of the FSAT; the token itself is never stored (spec §6.8: "hash and store"). */
  tokenHash: string;
}

/**
 * Foreign server access tokens (FSATs) + foreign session records (spec §6.4,
 * §6.8): a foreign actor authenticates on this server by completing a key
 * trial against their (verified) home-server-issued ID-Cert; this server then
 * hands out an opaque FSAT identifying that session. Table
 * `foreign_sessions` in data/cacophony.db (v0.6.0).
 *
 * Only the SHA-256 hash of the token is persisted; the FSAT itself exists only
 * in the client's hands. Foreign sessions cannot issue ID-Certs here (that is
 * the home server's exclusive job) — the routes enforce that.
 */
export class ForeignSessionStore {
  private readonly db: Store;

  constructor(db: Store, private events: EventBus) {
    this.db = db;
  }

  private rowToSession(row: Record<string, unknown> | undefined): StoredForeignSession | null {
    if (row === undefined) return null;
    return {
      tokenHash: String(row["token_hash"]),
      fid: String(row["fid"]),
      sessionId: String(row["session_id"]),
      idCertSerial: Number(row["id_cert_serial"]),
      issuedAt: Number(row["issued_at"]),
      lastSeenAt: Number(row["last_seen_at"]),
      initialIdCertIssued: Number(row["initial_issued"]) === 1,
    };
  }

  /**
   * Mint an FSAT for a foreign actor that just completed a key trial with the
   * certificate identified by (sessionId, idCertSerial).
   *
   * spec §6.4: "Each ID-Cert—and thus session—can only have one active access
   * token at a time." A new key trial against the same certificate therefore
   * REPLACES the previous FSAT instead of accumulating parallel tokens.
   */
  createSession(fid: string, sessionId: string, idCertSerial: string): { token: string; record: SessionRecord } {
    const now = Math.floor(Date.now() / 1000);
    const token = randomBytes(32).toString("base64url");
    const tokenHash = createHash("sha256").update(token).digest("hex");
    // Session IDs compare case-insensitively (spec §3.2).
    this.db
      .prepare("DELETE FROM foreign_sessions WHERE fid = ? AND LOWER(session_id) = LOWER(?)")
      .run(fid, sessionId);
    const stored: StoredForeignSession = {
      tokenHash,
      fid,
      // The record mirrors §6.4.1: a foreign session is born with a certificate
      // already bound, so it is never "pending".
      sessionId,
      idCertSerial: Number(BigInt(idCertSerial)),
      issuedAt: now,
      lastSeenAt: now,
      initialIdCertIssued: true,
    };
    this.db
      .prepare(
        `INSERT INTO foreign_sessions (token_hash, fid, session_id, id_cert_serial, issued_at, last_seen_at, initial_issued)
         VALUES (?, ?, ?, ?, ?, ?, 1)`,
      )
      .run(tokenHash, fid, sessionId, stored.idCertSerial, now, now);
    this.events.publish({ kind: "session.created", fid, sessionId });
    return { token, record: this.toRecord(stored) };
  }

  /** Resolve an FSAT to its session; touches lastSeenAt. */
  authenticate(token: string): { fid: string; session: StoredForeignSession } | null {
    const tokenHash = createHash("sha256").update(token).digest("hex");
    const session = this.rowToSession(
      this.db.prepare("SELECT * FROM foreign_sessions WHERE token_hash = ?").get(tokenHash),
    );
    if (!session) return null;
    const now = Math.floor(Date.now() / 1000);
    this.db.prepare("UPDATE foreign_sessions SET last_seen_at = ? WHERE token_hash = ?").run(now, tokenHash);
    return { fid: session.fid, session };
  }

  listSessions(fid: string): SessionRecord[] {
    const rows = this.db.prepare("SELECT * FROM foreign_sessions WHERE fid = ?").all(fid) as Array<Record<string, unknown>>;
    return rows.map((row) => this.toRecord(this.rowToSession(row)!));
  }

  /** Revoke the session this FSAT identifies (DELETE /session). */
  revokeCurrent(token: string): boolean {
    const tokenHash = createHash("sha256").update(token).digest("hex");
    const session = this.rowToSession(
      this.db.prepare("SELECT * FROM foreign_sessions WHERE token_hash = ?").get(tokenHash),
    );
    if (!session) return false;
    this.db.prepare("DELETE FROM foreign_sessions WHERE token_hash = ?").run(tokenHash);
    this.events.publish({ kind: "session.revoked", fid: session.fid, sessionId: session.sessionId });
    return true;
  }

  /** Revoke a foreign session by (fid, sessionId) (DELETE /session/{sessionId}). */
  revokeById(fid: string, sessionId: string): boolean {
    // Session IDs compare case-insensitively (spec §3.2).
    const rows = this.db
      .prepare(
        "SELECT * FROM foreign_sessions WHERE fid = ? AND LOWER(session_id) = LOWER(?)",
      )
      .all(fid, sessionId) as Array<Record<string, unknown>>;
    const session = this.rowToSession(rows[0]);
    if (!session) return false;
    this.db.prepare("DELETE FROM foreign_sessions WHERE token_hash = ?").run(session.tokenHash);
    this.events.publish({ kind: "session.revoked", fid, sessionId });
    return true;
  }

  private toRecord(session: StoredForeignSession): SessionRecord {
    const { fid: _fid, tokenHash: _th, ...record } = session;
    return record;
  }
}
