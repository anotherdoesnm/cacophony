// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import type { Store } from "../storage/db.js";

export const SESSION_COOKIE = "cacophony_web";

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

interface StoredWebSession {
  /** Session id (cookie value). Opaque 32-byte random, base64url. */
  sid: string;
  userId: string;
  fid: string;
  /** UNIX seconds of the login this session was established with (ID token auth_time). */
  authTime: number;
  createdAt: number;
  expiresAt: number;
  /** Secret for CSRF tokens bound to this session (double-checked per form). */
  csrfSecret: string;
}

/**
 * Server-side browser login sessions for the embedded OIDC provider:
 * HttpOnly cookie -> record, with auth_time, expiry and a session-bound CSRF
 * secret. Persists across restarts (table web_sessions in cacophony.db, M2)
 * so a server restart does not silently log every browser out.
 */
export class WebSessionStore {
  private readonly db: Store;

  constructor(db: Store, private ttlSeconds: number) {
    this.db = db;
    // Logins from a previous boot that have since expired do not resurrect.
    this.db.prepare("DELETE FROM web_sessions WHERE expires_at <= ?").run(nowSec());
  }

  create(userId: string, fid: string, options: { authTime?: number } = {}): { sid: string; csrfSecret: string; expiresAt: number } {
    const now = Math.floor(Date.now() / 1000);
    const sid = randomBytes(32).toString("base64url");
    const csrfSecret = randomBytes(32).toString("base64url");
    // Upstream-IdP logins carry the upstream auth_time (max_age freshness is
    // judged from the upstream authentication, not the local callback time).
    const authTime = options.authTime !== undefined && options.authTime <= now + 60 ? options.authTime : now;
    const stored: StoredWebSession = {
      sid,
      userId,
      fid,
      authTime,
      createdAt: now,
      expiresAt: now + this.ttlSeconds,
      csrfSecret,
    };
    this.db
      .prepare(
        `INSERT INTO web_sessions (sid, user_id, fid, auth_time, created_at, expires_at, csrf_secret)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(sid, userId, fid, stored.authTime, stored.createdAt, stored.expiresAt, csrfSecret);
    return { sid, csrfSecret, expiresAt: stored.expiresAt };
  }

  /** Record an interactive (re-)authentication for the session. `at` defaults
   * to now (embedded password login); the upstream-IdP callback passes the
   * OP's own auth_time so an OP-side SSO reuse does not mint local freshness
   * (v0.6.1) — the value may even move backwards, which is correct. */
  touchAuthTime(sid: string, at: number = Math.floor(Date.now() / 1000)): void {
    this.db
      .prepare("UPDATE web_sessions SET auth_time = ? WHERE sid = ?")
      .run(at, sid);
  }

  get(sid: string | undefined): { userId: string; fid: string; authTime: number; expiresAt: number; csrfSecret: string } | null {
    if (!sid) return null;
    const session = this.rowToSession(
      this.db.prepare("SELECT * FROM web_sessions WHERE sid = ?").get(sid),
    );
    if (!session) return null;
    if (session.expiresAt <= Math.floor(Date.now() / 1000)) {
      this.db.prepare("DELETE FROM web_sessions WHERE sid = ?").run(sid);
      return null;
    }
    return {
      userId: session.userId,
      fid: session.fid,
      authTime: session.authTime,
      expiresAt: session.expiresAt,
      csrfSecret: session.csrfSecret,
    };
  }

  /** Account deletion (§12.2, v0.8.0): log the deleting actor out of every
   * browser. Returns the number of destroyed web sessions. */
  deleteForFid(fid: string): number {
    return Number(this.db.prepare("DELETE FROM web_sessions WHERE fid = ?").run(fid).changes);
  }

  destroy(sid: string | undefined): boolean {
    if (!sid) return false;
    const result = this.db.prepare("DELETE FROM web_sessions WHERE sid = ?").run(sid);
    return result.changes > 0;
  }

  /** Session-bound CSRF token. */
  csrfToken(sid: string): string {
    const session = this.rowToSession(
      this.db.prepare("SELECT * FROM web_sessions WHERE sid = ?").get(sid),
    );
    if (!session) return "";
    return createHash("sha256")
      .update(`csrf:${session.sid}:${session.csrfSecret}`)
      .digest("base64url");
  }

  verifyCsrf(sid: string, token: string): boolean {
    // No session (or an expired one) -> no token to compare against: fail
    // closed. An empty presented token must never match anything either
    // (v0.3.1: two empty Buffers compared equal and returned true).
    const session = this.rowToSession(
      this.db.prepare("SELECT * FROM web_sessions WHERE sid = ?").get(sid),
    );
    if (!session || session.expiresAt <= Math.floor(Date.now() / 1000)) return false;
    if (typeof token !== "string" || token.length === 0) return false;
    const expected = Buffer.from(this.csrfToken(sid));
    const presented = Buffer.from(token);
    return expected.length === presented.length && timingSafeEqual(expected, presented);
  }

  private rowToSession(row: Record<string, unknown> | undefined): StoredWebSession | null {
    if (row === undefined) return null;
    return {
      sid: String(row["sid"]),
      userId: String(row["user_id"]),
      fid: String(row["fid"]),
      authTime: Number(row["auth_time"]),
      createdAt: Number(row["created_at"]),
      expiresAt: Number(row["expires_at"]),
      csrfSecret: String(row["csrf_secret"]),
    };
  }
}

/**
 * Pre-session CSRF (login form): double-submit cookie. The cookie value and
 * the hidden form field must match; both are random, neither is a secret.
 */
export function preSessionCsrfCookie(): string {
  return randomBytes(24).toString("base64url");
}

export function verifyPreSessionCsrf(cookieValue: string | undefined, formValue: string | undefined): boolean {
  if (!cookieValue || !formValue) return false;
  const a = Buffer.from(cookieValue);
  const b = Buffer.from(formValue);
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * In-memory login rate limiter: sliding window over failures per
 * (IP, username). Successful logins reset the counter for that key.
 */
export class LoginRateLimiter {
  private failures = new Map<string, number[]>();

  constructor(
    private max: number,
    private windowSeconds: number,
  ) {}

  private key(ip: string, username: string): string {
    return `${ip}|${username.toLowerCase()}`;
  }

  private prune(now: number): void {
    for (const [key, stamps] of this.failures.entries()) {
      const fresh = stamps.filter((t) => now - t < this.windowSeconds);
      if (fresh.length === 0) this.failures.delete(key);
      else this.failures.set(key, fresh);
    }
  }

  /** Milliseconds to wait before the next attempt is allowed, or 0. */
  retryAfterMs(ip: string, username: string): number {
    const now = Math.floor(Date.now() / 1000);
    this.prune(now);
    const stamps = this.failures.get(this.key(ip, username)) ?? [];
    if (stamps.length < this.max) return 0;
    const oldest = Math.min(...stamps);
    return Math.max(1, oldest + this.windowSeconds - now) * 1000;
  }

  recordFailure(ip: string, username: string): void {
    const now = Math.floor(Date.now() / 1000);
    const key = this.key(ip, username);
    const stamps = this.failures.get(key) ?? [];
    stamps.push(now);
    this.failures.set(key, stamps.filter((t) => now - t < this.windowSeconds));
  }

  reset(ip: string, username: string): void {
    this.failures.delete(this.key(ip, username));
  }
}
