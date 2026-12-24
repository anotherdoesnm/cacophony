// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { randomBytes } from "node:crypto";
import type { SessionRecord } from "../types.js";
import type { EventBus } from "../events/bus.js";
import type { Store } from "../storage/db.js";

interface StoredSession extends SessionRecord {
  fid: string;
  token: string;
  /** Hex serial of the certificate currently bound to this session. */
  currentCertSerial: string | null;
  /** PEM of the certificate currently bound to this session (for same-key renewal checks). */
  currentCertPem: string | null;
}

/**
 * Session records + bearer tokens (HSATs) — table `sessions` in
 * data/cacophony.db (v0.6.0; sessions.json is imported on first open).
 *
 * spec §6.4.1: sessions start "pending" (sessionId and idCertSerial are
 * null); the actor-chosen session ID from the first ID-CSR is bound to the
 * record atomically with the consumption of the one-time initial ID-Cert
 * allowance. Rejected ID-CSRs MUST NOT consume the allowance.
 *
 * HSATs are minted by the OIDC token endpoint after a witnessed code
 * exchange (spec §6.7); the dev login route is an optional testing backdoor.
 */
export class SessionStore {
  private readonly db: Store;

  constructor(db: Store, private events: EventBus) {
    this.db = db;
  }

  private rowToSession(row: Record<string, unknown> | undefined): StoredSession | null {
    if (row === undefined) return null;
    return {
      sessionId: (row["session_id"] as string | null) ?? null,
      fid: String(row["fid"]),
      token: String(row["token"]),
      idCertSerial: (row["id_cert_serial"] as number | null) ?? null,
      issuedAt: Number(row["issued_at"]),
      lastSeenAt: Number(row["last_seen_at"]),
      clientHint: (row["client_hint"] as string | null) ?? undefined,
      initialIdCertIssued: Number(row["initial_issued"]) === 1,
      currentCertSerial: (row["current_cert_serial"] as string | null) ?? null,
      currentCertPem: (row["current_cert_pem"] as string | null) ?? null,
    };
  }

  createSession(fid: string, clientHint?: string): { token: string; record: SessionRecord } {
    const now = Math.floor(Date.now() / 1000);
    const token = randomBytes(32).toString("base64url");
    const stored: StoredSession = {
      // Pending session: no session ID and no certificate serial until the
      // initial ID-Cert is issued (beta.15 §4.2.1). The actor chooses the
      // session ID in their ID-CSR; it is bound to the record atomically.
      sessionId: null,
      fid,
      token,
      idCertSerial: null,
      issuedAt: now,
      lastSeenAt: now,
      clientHint: clientHint !== undefined && clientHint.length > 128 ? clientHint.slice(0, 128) : clientHint,
      initialIdCertIssued: false,
      currentCertSerial: null,
      currentCertPem: null,
    };
    this.db
      .prepare(
        `INSERT INTO sessions (token, fid, session_id, id_cert_serial, current_cert_serial, current_cert_pem,
          issued_at, last_seen_at, client_hint, initial_issued)
         VALUES (?, ?, NULL, NULL, NULL, NULL, ?, ?, ?, 0)`,
      )
      .run(token, fid, now, now, stored.clientHint ?? null);
    this.events.publish({ kind: "session.created", fid, sessionId: "" });
    return { token, record: this.toRecord(stored) };
  }

  /** Resolve a bearer token to its session; touches lastSeenAt. */
  authenticate(token: string): { fid: string; session: StoredSession } | null {
    const row = this.db.prepare("SELECT * FROM sessions WHERE token = ?").get(token);
    const session = this.rowToSession(row);
    if (!session) return null;
    const now = Math.floor(Date.now() / 1000);
    this.db.prepare("UPDATE sessions SET last_seen_at = ? WHERE token = ?").run(now, token);
    return { fid: session.fid, session };
  }

  /**
   * Atomically consume the one-time initial ID-Cert allowance (beta.15 §4.2.1):
   * bind the actor-chosen session ID (from the ID-CSR uniqueIdentifier) and the
   * issued certificate to the record. Returns false if the allowance was
   * already consumed. Implemented as a guarded UPDATE so the check-and-set
   * is one statement (initial_issued = 0) — a racing caller loses cleanly.
   */
  bindInitialCert(token: string, sessionId: string, serialHex: string, certPem: string): boolean {
    const result = this.db
      .prepare(
        `UPDATE sessions SET session_id = ?, id_cert_serial = ?, current_cert_serial = ?, current_cert_pem = ?,
          initial_issued = 1
         WHERE token = ? AND initial_issued = 0`,
      )
      .run(
        sessionId,
        Number(BigInt(`0x${serialHex}`)),
        serialHex,
        certPem,
        token,
      );
    if (result.changes === 0) return false;
    const session = this.rowToSession(this.db.prepare("SELECT * FROM sessions WHERE token = ?").get(token));
    this.events.publish({
      kind: "session.idcert.bound",
      fid: session?.fid ?? "",
      sessionId,
      serial: serialHex,
    });
    return true;
  }

  /** Replace the currently bound certificate of this session (same-key renewal, beta.15 §6.1.3). */
  rebindCert(token: string, serialHex: string, certPem: string): void {
    this.db
      .prepare(
        `UPDATE sessions SET current_cert_serial = ?, current_cert_pem = ?, id_cert_serial = ? WHERE token = ?`,
      )
      .run(serialHex, certPem, Number(BigInt(`0x${serialHex}`)), token);
  }

  /** Internal session view for renewal checks. */
  getInternal(token: string): { fid: string; sessionId: string | null; currentCertSerial: string | null; currentCertPem: string | null; initialIdCertIssued: boolean } | null {
    const session = this.rowToSession(this.db.prepare("SELECT * FROM sessions WHERE token = ?").get(token));
    if (!session) return null;
    return {
      fid: session.fid,
      sessionId: session.sessionId,
      currentCertSerial: session.currentCertSerial,
      currentCertPem: session.currentCertPem,
      initialIdCertIssued: session.initialIdCertIssued,
    };
  }

  listSessions(fid: string): SessionRecord[] {
    const rows = this.db.prepare("SELECT * FROM sessions WHERE fid = ?").all(fid);
    return (rows as Array<Record<string, unknown>>).map((row) => this.toRecord(this.rowToSession(row)!));
  }

  revokeCurrent(token: string): boolean {
    const session = this.rowToSession(this.db.prepare("SELECT * FROM sessions WHERE token = ?").get(token));
    if (!session) return false;
    const result = this.db.prepare("DELETE FROM sessions WHERE token = ?").run(token);
    if (result.changes === 0) return false;
    this.events.publish({ kind: "session.revoked", fid: session.fid, sessionId: session.sessionId });
    return true;
  }

  /** Account deletion (§12.2, v0.8.0): drop every internal session of the
   * deleting actor. No per-session events — a single account.deleted event
   * covers the whole sweep. Returns the number of revoked sessions. */
  revokeAllForFid(fid: string): number {
    return Number(this.db.prepare("DELETE FROM sessions WHERE fid = ?").run(fid).changes);
  }

  revokeById(fid: string, sessionId: string): boolean {
    // Session IDs compare case-insensitively (spec §3.2).
    const rows = this.db
      .prepare(
        "SELECT * FROM sessions WHERE fid = ? AND session_id IS NOT NULL AND LOWER(session_id) = LOWER(?)",
      )
      .all(fid, sessionId) as Array<Record<string, unknown>>;
    const session = this.rowToSession(rows[0]);
    if (!session) return false;
    this.db.prepare("DELETE FROM sessions WHERE token = ?").run(session.token);
    this.events.publish({ kind: "session.revoked", fid, sessionId });
    return true;
  }

  /** §9.2 early revocation (v0.11.0): when an actor ID-Cert is revoked, the
   * server MUST revoke the session associated with the revoked ID-Cert.
   * "Associated" is precise: the sessions whose CURRENTLY bound certificate
   * is the revoked serial — the same comparison that decides whether the
   * requesting session may revoke without the sensitive flow. Renewals keep
   * the session id but rebind to the new serial, so revoking a superseded
   * cert leaves the renewed session alive; an "additional" certificate is
   * bound to no session at all, so revoking it kills none. Returns the number
   * of revoked sessions. */
  revokeByCertSerial(fid: string, serialHex: string): number {
    const rows = this.db
      .prepare(
        "SELECT token, session_id FROM sessions WHERE fid = ? AND current_cert_serial = ?",
      )
      .all(fid, serialHex) as Array<Record<string, unknown>>;
    for (const row of rows) {
      this.db.prepare("DELETE FROM sessions WHERE token = ?").run(String(row["token"]));
      this.events.publish({
        kind: "session.revoked",
        fid,
        sessionId: (row["session_id"] as string | null) ?? null,
      });
    }
    return rows.length;
  }

  private toRecord(session: StoredSession): SessionRecord {
    const { fid: _fid, token: _token, currentCertSerial: _cs, currentCertPem: _cp, ...record } = session;
    return record;
  }
}
