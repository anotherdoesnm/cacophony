// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { randomBytes } from "node:crypto";

export interface AuthCodeRecord {
  code: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  nonce?: string;
  codeChallenge: string;
  /** FID of the authenticated user. */
  fid: string;
  userId: string;
  /** auth_time of the browser session that approved this code. */
  authTime: number;
  expiresAt: number;
  used: boolean;
}

/**
 * One-time authorization codes (in-memory; they live ~2 minutes and only
 * inside the process). Single-use is enforced by flagging + expiry sweep on
 * every lookup, per OAuth 2.1 / OIDC guidance.
 */
export class AuthCodeStore {
  private codes = new Map<string, AuthCodeRecord>();

  constructor(private ttlSeconds: number) {}

  issue(fields: Omit<AuthCodeRecord, "code" | "expiresAt" | "used">): AuthCodeRecord {
    const record: AuthCodeRecord = {
      ...fields,
      code: randomBytes(32).toString("base64url"),
      expiresAt: Math.floor(Date.now() / 1000) + this.ttlSeconds,
      used: false,
    };
    this.codes.set(record.code, record);
    return record;
  }

  /** Look up an unused, unexpired code. Does not consume it. */
  peek(code: string): AuthCodeRecord | null {
    const record = this.codes.get(code);
    if (!record || record.used) return null;
    if (record.expiresAt <= Math.floor(Date.now() / 1000)) {
      this.codes.delete(code);
      return null;
    }
    return record;
  }

  /** Consume the code (single use). */
  consume(code: string): boolean {
    const record = this.codes.get(code);
    if (!record || record.used) return false;
    record.used = true;
    this.codes.delete(code);
    return true;
  }
}

export type Scope = "openid" | "profile";

const KNOWN_SCOPES: Scope[] = ["openid", "profile"];

export function parseScope(raw: string | undefined): { ok: true; scopes: Scope[] } | { ok: false; error: string } {
  const parts = (raw ?? "openid").split(/\s+/).filter((part) => part.length > 0);
  const scopes: Scope[] = [];
  for (const part of parts) {
    if (part !== "openid" && part !== "profile") {
      return { ok: false, error: `unsupported scope "${part}" (supported: openid, profile)` };
    }
    if (!scopes.includes(part as Scope)) scopes.push(part as Scope);
  }
  if (parts.length === 0 || !scopes.includes("openid")) {
    // openid is required to get ID tokens at all; be explicit about it.
    return { ok: false, error: 'scope "openid" is required' };
  }
  return { ok: true, scopes };
}
