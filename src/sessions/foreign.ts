// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { readFileSync, writeFileSync, existsSync, renameSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import type { SessionRecord } from "../types.js";
import type { EventBus } from "../events/bus.js";

interface StoredForeignSession extends SessionRecord {
  fid: string;
  /** sha256 hex of the FSAT; the token itself is never stored (spec §6.8: "hash and store"). */
  tokenHash: string;
}

/**
 * Foreign server access tokens (FSATs) + foreign session records (spec §6.4,
 * §6.8): a foreign actor authenticates on this server by completing a key
 * trial against their (verified) home-server-issued ID-Cert; this server then
 * hands out an opaque FSAT identifying that session.
 *
 * Only the SHA-256 hash of the token is persisted; the FSAT itself exists only
 * in the client's hands. Foreign sessions cannot issue ID-Certs here (that is
 * the home server's exclusive job) — the routes enforce that.
 */
export class ForeignSessionStore {
  private sessions = new Map<string, StoredForeignSession>();
  private path: string;

  constructor(dataDir: string, private events: EventBus) {
    this.path = join(dataDir, "foreign_sessions.json");
    if (existsSync(this.path)) {
      try {
        const parsed = JSON.parse(readFileSync(this.path, "utf-8")) as StoredForeignSession[];
        for (const session of parsed) this.sessions.set(session.tokenHash, session);
      } catch (error) {
        console.error("[foreign-sessions] could not load foreign_sessions.json:", error);
      }
    }
  }

  private persist(): void {
    const tmp = `${this.path}.tmp`;
    // 0600 while the hashes are still semi-sensitive (online brute force of a
    // 32-byte token is hopeless, but no reason to hand out the table).
    writeFileSync(tmp, JSON.stringify(Array.from(this.sessions.values())), { mode: 0o600 });
    renameSync(tmp, this.path);
    chmodSync(this.path, 0o600);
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
    for (const [existingHash, existing] of this.sessions.entries()) {
      // Session IDs compare case-insensitively (spec §3.2).
      if (existing.fid === fid && existing.sessionId !== null &&
          existing.sessionId.toLowerCase() === sessionId.toLowerCase()) {
        this.sessions.delete(existingHash);
      }
    }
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
    this.sessions.set(tokenHash, stored);
    this.persist();
    this.events.publish({ kind: "session.created", fid, sessionId });
    return { token, record: this.toRecord(stored) };
  }

  /** Resolve an FSAT to its session; touches lastSeenAt. */
  authenticate(token: string): { fid: string; session: StoredForeignSession } | null {
    const tokenHash = createHash("sha256").update(token).digest("hex");
    const session = this.sessions.get(tokenHash);
    if (!session) return null;
    session.lastSeenAt = Math.floor(Date.now() / 1000);
    return { fid: session.fid, session };
  }

  listSessions(fid: string): SessionRecord[] {
    return Array.from(this.sessions.values())
      .filter((session) => session.fid === fid)
      .map((session) => this.toRecord(session));
  }

  /** Revoke the session this FSAT identifies (DELETE /session). */
  revokeCurrent(token: string): boolean {
    const tokenHash = createHash("sha256").update(token).digest("hex");
    const session = this.sessions.get(tokenHash);
    if (!session) return false;
    this.sessions.delete(tokenHash);
    this.persist();
    this.events.publish({ kind: "session.revoked", fid: session.fid, sessionId: session.sessionId });
    return true;
  }

  /** Revoke a foreign session by (fid, sessionId) (DELETE /session/{sessionId}). */
  revokeById(fid: string, sessionId: string): boolean {
    for (const [tokenHash, session] of this.sessions.entries()) {
      // Session IDs compare case-insensitively (spec §3.2).
      if (
        session.fid === fid &&
        session.sessionId !== null &&
        session.sessionId.toLowerCase() === sessionId.toLowerCase()
      ) {
        this.sessions.delete(tokenHash);
        this.persist();
        this.events.publish({ kind: "session.revoked", fid, sessionId });
        return true;
      }
    }
    return false;
  }

  private toRecord(session: StoredForeignSession): SessionRecord {
    const { fid: _fid, tokenHash: _th, ...record } = session;
    return record;
  }
}
