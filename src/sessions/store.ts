// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { readFileSync, writeFileSync, existsSync, renameSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import type { SessionRecord } from "../types.js";
import type { EventBus } from "../events/bus.js";

interface StoredSession extends SessionRecord {
  fid: string;
  token: string;
  /** Hex serial of the certificate currently bound to this session. */
  currentCertSerial: string | null;
  /** PEM of the certificate currently bound to this session (for same-key renewal checks). */
  currentCertPem: string | null;
}

/**
 * Session records + bearer tokens (HSATs).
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
  private sessions = new Map<string, StoredSession>();
  private path: string;

  constructor(dataDir: string, private events: EventBus) {
    this.path = join(dataDir, "sessions.json");
    if (existsSync(this.path)) {
      try {
        const parsed = JSON.parse(readFileSync(this.path, "utf-8")) as StoredSession[];
        for (const session of parsed) this.sessions.set(session.token, session);
      } catch (error) {
        console.error("[sessions] could not load sessions.json:", error);
      }
    }
  }

  private persist(): void {
    const tmp = `${this.path}.tmp`;
    // mode 0600 already while the data is in the tmp file: HSATs live in
    // here in the clear, so not even a brief world-readable window is fine.
    writeFileSync(tmp, JSON.stringify(Array.from(this.sessions.values())), { mode: 0o600 });
    renameSync(tmp, this.path);
    chmodSync(this.path, 0o600);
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
    this.sessions.set(token, stored);
    this.persist();
    this.events.publish({ kind: "session.created", fid, sessionId: "" });
    return { token, record: this.toRecord(stored) };
  }

  /** Resolve a bearer token to its session; touches lastSeenAt. */
  authenticate(token: string): { fid: string; session: StoredSession } | null {
    const session = this.sessions.get(token);
    if (!session) return null;
    session.lastSeenAt = Math.floor(Date.now() / 1000);
    return { fid: session.fid, session };
  }

  /**
   * Atomically consume the one-time initial ID-Cert allowance (beta.15 §4.2.1):
   * bind the actor-chosen session ID (from the ID-CSR uniqueIdentifier) and the
   * issued certificate to the record. Returns false if the allowance was
   * already consumed.
   */
  bindInitialCert(token: string, sessionId: string, serialHex: string, certPem: string): boolean {
    const session = this.sessions.get(token);
    if (!session || session.initialIdCertIssued) return false;
    session.initialIdCertIssued = true;
    session.sessionId = sessionId;
    session.currentCertSerial = serialHex;
    session.currentCertPem = certPem;
    session.idCertSerial = Number(BigInt(`0x${serialHex}`));
    this.persist();
    this.events.publish({ kind: "session.idcert.bound", fid: session.fid, sessionId, serial: serialHex });
    return true;
  }

  /** Replace the currently bound certificate of this session (same-key renewal, beta.15 §6.1.3). */
  rebindCert(token: string, serialHex: string, certPem: string): void {
    const session = this.sessions.get(token);
    if (!session) return;
    session.currentCertSerial = serialHex;
    session.currentCertPem = certPem;
    session.idCertSerial = Number(BigInt(`0x${serialHex}`));
    this.persist();
  }

  /** Internal session view for renewal checks. */
  getInternal(token: string): { fid: string; sessionId: string | null; currentCertSerial: string | null; currentCertPem: string | null; initialIdCertIssued: boolean } | null {
    const session = this.sessions.get(token);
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
    return Array.from(this.sessions.values())
      .filter((session) => session.fid === fid)
      .map((session) => this.toRecord(session));
  }

  revokeCurrent(token: string): boolean {
    const session = this.sessions.get(token);
    if (!session) return false;
    this.sessions.delete(token);
    this.persist();
    this.events.publish({ kind: "session.revoked", fid: session.fid, sessionId: session.sessionId });
    return true;
  }

  revokeById(fid: string, sessionId: string): boolean {
    for (const [token, session] of this.sessions.entries()) {
      // Session IDs compare case-insensitively (spec §3.2).
      if (
        session.fid === fid &&
        session.sessionId !== null &&
        session.sessionId.toLowerCase() === sessionId.toLowerCase()
      ) {
        this.sessions.delete(token);
        this.persist();
        this.events.publish({ kind: "session.revoked", fid, sessionId });
        return true;
      }
    }
    return false;
  }

  private toRecord(session: StoredSession): SessionRecord {
    const { fid: _fid, token: _token, currentCertSerial: _cs, currentCertPem: _cp, ...record } = session;
    return record;
  }
}
