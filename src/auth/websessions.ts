// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { existsSync, readFileSync, writeFileSync, renameSync, chmodSync } from "node:fs";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { join } from "node:path";

export const SESSION_COOKIE = "cacophony_web";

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
 * secret. Persists across restarts (data/web_sessions.json) so a server
 * restart does not silently log every browser out.
 */
export class WebSessionStore {
  private sessions = new Map<string, StoredWebSession>();
  private path: string;

  constructor(dataDir: string, private ttlSeconds: number) {
    this.path = join(dataDir, "web_sessions.json");
    if (existsSync(this.path)) {
      try {
        const parsed = JSON.parse(readFileSync(this.path, "utf-8")) as StoredWebSession[];
        const now = Math.floor(Date.now() / 1000);
        for (const session of parsed) {
          if (session.expiresAt > now) this.sessions.set(session.sid, session);
        }
      } catch (error) {
        console.error("[websessions] could not load web_sessions.json:", error);
      }
    }
  }

  private persist(): void {
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(Array.from(this.sessions.values())), { mode: 0o600 });
    renameSync(tmp, this.path);
    // Session ids live here: keep it private to the service user.
    chmodSync(this.path, 0o600);
  }

  create(userId: string, fid: string): { sid: string; csrfSecret: string; expiresAt: number } {
    const now = Math.floor(Date.now() / 1000);
    const sid = randomBytes(32).toString("base64url");
    const csrfSecret = randomBytes(32).toString("base64url");
    const stored: StoredWebSession = {
      sid,
      userId,
      fid,
      authTime: now,
      createdAt: now,
      expiresAt: now + this.ttlSeconds,
      csrfSecret,
    };
    this.sessions.set(sid, stored);
    this.persist();
    return { sid, csrfSecret, expiresAt: stored.expiresAt };
  }

  /** Refresh auth_time after a forced interactive re-authentication (prompt=login). */
  touchAuthTime(sid: string): void {
    const session = this.sessions.get(sid);
    if (!session) return;
    session.authTime = Math.floor(Date.now() / 1000);
    this.persist();
  }

  get(sid: string | undefined): { userId: string; fid: string; authTime: number; expiresAt: number; csrfSecret: string } | null {
    if (!sid) return null;
    const session = this.sessions.get(sid);
    if (!session) return null;
    if (session.expiresAt <= Math.floor(Date.now() / 1000)) {
      this.sessions.delete(sid);
      this.persist();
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

  destroy(sid: string | undefined): boolean {
    if (!sid) return false;
    const deleted = this.sessions.delete(sid);
    if (deleted) this.persist();
    return deleted;
  }

  /** Session-bound CSRF token. */
  csrfToken(sid: string): string {
    const session = this.sessions.get(sid);
    if (!session) return "";
    return createHash("sha256")
      .update(`csrf:${session.sid}:${session.csrfSecret}`)
      .digest("base64url");
  }

  verifyCsrf(sid: string, token: string): boolean {
    // No session (or an expired one) -> no token to compare against: fail
    // closed. An empty presented token must never match anything either
    // (v0.3.1: two empty Buffers compared equal and returned true).
    const session = this.sessions.get(sid);
    if (!session || session.expiresAt <= Math.floor(Date.now() / 1000)) return false;
    if (typeof token !== "string" || token.length === 0) return false;
    const expected = Buffer.from(this.csrfToken(sid));
    const presented = Buffer.from(token);
    return expected.length === presented.length && timingSafeEqual(expected, presented);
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
