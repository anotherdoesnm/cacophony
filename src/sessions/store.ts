// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { readFileSync, writeFileSync, existsSync, renameSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import type { SessionRecord } from "../types.js";
import type { EventBus } from "../events/bus.js";

interface StoredSession extends SessionRecord {
  fid: string;
  token: string;
}

/**
 * Session records + bearer tokens (HSAT stand-in).
 *
 * v0 ships a dev login (POST /.p2/dev/login) instead of a full OIDC issuer —
 * the real witnessed authorization code flow is milestone M1. Session records
 * already follow the spec's SessionRecord model, and sessions persist to JSON
 * between restarts.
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
    writeFileSync(tmp, JSON.stringify(Array.from(this.sessions.values())));
    renameSync(tmp, this.path);
  }

  createSession(fid: string, clientHint?: string): { token: string; record: SessionRecord } {
    const now = Math.floor(Date.now() / 1000);
    const sessionId = randomBytes(16).toString("hex");
    const token = randomBytes(32).toString("base64url");
    const stored: StoredSession = {
      sessionId,
      fid,
      token,
      // No ID-Cert has been issued for this session yet; issuing the initial
      // one-time ID-Cert flips initialIdCertIssued (spec §4.2.1).
      idCertSerial: 0,
      issuedAt: now,
      lastSeenAt: now,
      clientHint,
      initialIdCertIssued: false,
    };
    this.sessions.set(token, stored);
    this.persist();
    this.events.publish({ kind: "session.created", fid, sessionId });
    return { token, record: this.toRecord(stored) };
  }

  /** Resolve a bearer token to its session; touches lastSeenAt. */
  authenticate(token: string): { fid: string; session: StoredSession } | null {
    const session = this.sessions.get(token);
    if (!session) return null;
    session.lastSeenAt = Math.floor(Date.now() / 1000);
    return { fid: session.fid, session };
  }

  markInitialIdCertIssued(token: string, serial: string): void {
    const session = this.sessions.get(token);
    if (!session) return;
    session.initialIdCertIssued = true;
    session.idCertSerial = Number(BigInt(`0x${serial}`) % 9007199254740991n);
    this.persist();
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
      if (session.fid === fid && session.sessionId === sessionId) {
        this.sessions.delete(token);
        this.persist();
        this.events.publish({ kind: "session.revoked", fid, sessionId });
        return true;
      }
    }
    return false;
  }

  private toRecord(session: StoredSession): SessionRecord {
    const { fid: _fid, token: _token, ...record } = session;
    return record;
  }
}
