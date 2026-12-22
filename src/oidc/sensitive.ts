// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { existsSync, readFileSync, writeFileSync, renameSync, chmodSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import type { CacophonyConfig } from "../config.js";
import type { OidcSigningKey } from "./keys.js";
import { parseJwt, verifyJwtSignature } from "./jwt.js";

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
 * 32-64 ASCII printable characters, unique forever (persisted at
 * data/sensitive_nonces.json), bound to the session (FID + HSAT hash) that
 * requested them, expired by [auth].challenge_ttl_s, single-use.
 */
export class SensitiveNonceStore {
  private nonces = new Map<string, StoredNonce>();
  private path: string;

  constructor(dataDir: string, private ttlSeconds: number) {
    this.path = join(dataDir, "sensitive_nonces.json");
    if (existsSync(this.path)) {
      try {
        const parsed = JSON.parse(readFileSync(this.path, "utf-8")) as StoredNonce[];
        for (const entry of parsed) this.nonces.set(entry.nonce, entry);
      } catch (error) {
        console.error("[sensitive] could not load sensitive_nonces.json:", error);
      }
    }
  }

  private persist(): void {
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify(Array.from(this.nonces.values())), { mode: 0o600 });
    renameSync(tmp, this.path);
    // Nonces are proof-of-work records for sensitive actions: private.
    chmodSync(this.path, 0o600);
  }

  /** Issue a fresh challenge nonce bound to (fid, hsat). */
  issue(fid: string, hsat: string, length = 48): string {
    let nonce = asciiNonce(length);
    // §6.6.1: stored server-side forever to assure uniqueness across all
    // encountered nonces — regenerate on the (cosmically unlikely) collision.
    while (this.nonces.has(nonce)) {
      nonce = asciiNonce(length);
    }
    const now = Math.floor(Date.now() / 1000);
    this.nonces.set(nonce, {
      nonce,
      fid,
      tokenHash: hsatTokenHash(hsat),
      issuedAt: now,
      expiresAt: now + this.ttlSeconds,
      consumedAt: null,
    });
    this.persist();
    return nonce;
  }

  /** Look up an issued, unconsumed, unexpired nonce. */
  peek(nonce: string): StoredNonce | null {
    const entry = this.nonces.get(nonce);
    if (!entry || entry.consumedAt !== null) return null;
    if (entry.expiresAt <= Math.floor(Date.now() / 1000)) return null;
    return entry;
  }

  /** Single-use consumption (must happen before performing the action). */
  consume(nonce: string): boolean {
    const entry = this.nonces.get(nonce);
    if (!entry || entry.consumedAt !== null) return false;
    entry.consumedAt = Math.floor(Date.now() / 1000);
    this.persist();
    return true;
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
