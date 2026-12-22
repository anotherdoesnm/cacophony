// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { createHash } from "node:crypto";
import type { CacophonyConfig } from "../config.js";
import type { OidcSigningKey } from "./keys.js";
import { parseJwt, verifyJwtSignature } from "./jwt.js";
import type { Store } from "../storage/db.js";

/**
 * Nonce of ASCII printable characters excluding space (0x21-0x7E), spec §4.3.1/§4.4/§6.6.1.
 */
export function asciiNonce(length: number): string {
  const alphabet =
    "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

interface StoredNonce {
  nonce: string;
  /** FID of the session the challenge was issued to. */
  fid: string;
  /** SHA-256 (base64url) of the HSAT the challenge was issued with. */
  tokenHash: string;
  issuedAt: number;
  expiresAt: number;
  consumedAt: number | null;
}

/**
 * Sensitive-action challenge nonces (spec §6.6):
 * 32-64 ASCII printable characters, unique forever (table `sensitive_nonces`
 * in data/cacophony.db, v0.6.0 — sensitive_nonces.json is imported on first
 * open), bound to the session (FID + HSAT hash) that requested them, expired
 * by [auth].challenge_ttl_s, single-use.
 */
export class SensitiveNonceStore {
  private readonly db: Store;

  constructor(db: Store, private ttlSeconds: number) {
    this.db = db;
  }

  /** Issue a fresh challenge nonce bound to (fid, hsat). */
  issue(fid: string, hsat: string, length = 48): string {
    let nonce = asciiNonce(length);
    // §6.6.1: stored server-side forever to assure uniqueness across all
    // encountered nonces — regenerate on the (cosmically unlikely) collision.
    while (this.db.prepare("SELECT nonce FROM sensitive_nonces WHERE nonce = ?").get(nonce) !== undefined) {
      nonce = asciiNonce(length);
    }
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO sensitive_nonces (nonce, fid, token_hash, issued_at, expires_at, consumed_at)
         VALUES (?, ?, ?, ?, ?, NULL)`,
      )
      .run(nonce, fid, hsatTokenHash(hsat), now, now + this.ttlSeconds);
    return nonce;
  }

  /** Look up an issued, unconsumed, unexpired nonce. */
  peek(nonce: string): StoredNonce | null {
    return this.rowToNonce(
      this.db.prepare("SELECT * FROM sensitive_nonces WHERE nonce = ?").get(nonce),
    );
  }

  /** Single-use consumption (must happen before performing the action). */
  consume(nonce: string): boolean {
    // Guarded UPDATE: only an unconsumed row flips — a racing second
    // consumption loses cleanly.
    const result = this.db
      .prepare("UPDATE sensitive_nonces SET consumed_at = ? WHERE nonce = ? AND consumed_at IS NULL")
      .run(Math.floor(Date.now() / 1000), nonce);
    return result.changes > 0;
  }

  private rowToNonce(row: Record<string, unknown> | undefined): StoredNonce | null {
    if (row === undefined) return null;
    const nonce: StoredNonce = {
      nonce: String(row["nonce"]),
      fid: String(row["fid"]),
      tokenHash: String(row["token_hash"]),
      issuedAt: Number(row["issued_at"]),
      expiresAt: Number(row["expires_at"]),
      consumedAt: (row["consumed_at"] as number | null) ?? null,
    };
    if (nonce.consumedAt !== null) return null;
    if (nonce.expiresAt <= Math.floor(Date.now() / 1000)) return null;
    return nonce;
  }
}

export function hsatTokenHash(hsat: string): string {
  return createHash("sha256").update(hsat).digest("base64url");
}

export type SensitiveValidation =
  | { ok: true; sub: string }
  | { ok: false; error: string };

/**
 * Validate an X-P2-Sensitive-Solution ID token (spec §6.6.3):
 *   signature under the IdP's JWKS, iss, aud (exactly the client id, no
 *   additional audiences), sub == the session's subject, nonce == the
 *   challenge (single-use, unexpired, issued to this very session),
 *   auth_time fresh within max_auth_age, exp not passed.
 * Any failure -> 403 at the route layer.
 */
export function makeSensitiveValidator(
  config: CacophonyConfig,
  key: OidcSigningKey,
  nonces: SensitiveNonceStore,
): (solution: string, expectedSub: string, hsat: string) => Promise<SensitiveValidation> {
  return async (solution, expectedSub, hsat): Promise<SensitiveValidation> => {
    const parsed = parseJwt(solution);
    if (!parsed) return { ok: false, error: "malformed JWT" };

    if (!(await verifyJwtSignature(key, parsed))) {
      return { ok: false, error: "invalid ID token signature" };
    }

    const now = Math.floor(Date.now() / 1000);
    const claims = parsed.claims;

    // iss: expected IdP issuer.
    if (claims["iss"] !== config.oidc.issuer) {
      return { ok: false, error: `unexpected iss "${String(claims["iss"])}"` };
    }

    // aud: exactly the client id — arrays (additional audiences) are rejected
    // (spec §6.6.3 table; OIDC Core §3.1.3.7 step 3).
    const aud = claims["aud"];
    if (Array.isArray(aud) || !config.oidc.client_ids.includes(String(aud))) {
      return { ok: false, error: `unexpected aud ${JSON.stringify(aud)}` };
    }

    // sub: must match the session the request was authenticated with.
    if (claims["sub"] !== expectedSub) {
      return { ok: false, error: `sub "${String(claims["sub"])}" does not match session subject` };
    }

    // nonce: single-use, unexpired, issued to this session, matching value.
    const nonce = claims["nonce"];
    if (typeof nonce !== "string") {
      return { ok: false, error: "nonce claim missing" };
    }
    const entry = nonces.peek(nonce);
    if (!entry) {
      return { ok: false, error: "challenge nonce is unknown, expired or already used" };
    }
    if (entry.fid !== expectedSub || entry.tokenHash !== hsatTokenHash(hsat)) {
      return { ok: false, error: "challenge nonce was issued to a different session" };
    }

    // auth_time: present and not older than max_auth_age.
    const authTime = claims["auth_time"];
    if (typeof authTime !== "number" || !Number.isFinite(authTime)) {
      return { ok: false, error: "auth_time claim missing or invalid" };
    }
    if (authTime > now + 60) {
      return { ok: false, error: "auth_time is in the future" };
    }
    if (now - authTime > config.auth.max_auth_age_s) {
      return { ok: false, error: `auth_time is older than max_auth_age (${config.auth.max_auth_age_s}s)` };
    }

    // exp: not expired.
    const exp = claims["exp"];
    if (typeof exp !== "number" || exp <= now) {
      return { ok: false, error: "ID token expired" };
    }

    // Consume the nonce before performing the action (single-use, spec §6.6.3).
    if (!nonces.consume(nonce)) {
      return { ok: false, error: "challenge nonce was consumed concurrently" };
    }

    return { ok: true, sub: String(claims["sub"]) };
  };
}
