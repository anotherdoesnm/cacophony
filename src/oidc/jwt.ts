// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { createHash } from "node:crypto";
import type { OidcSigningKey } from "./keys.js";

export interface IdTokenClaims {
  iss: string;
  sub: string;
  aud: string;
  exp: number;
  iat: number;
  auth_time: number;
  nonce?: string;
  preferred_username?: string;
  /** polyproto extension: the full FID (the `sub` while no SCIM mapping exists). */
  fid?: string;
}

function b64urlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function jsonToB64url(value: unknown): string {
  return b64urlEncode(new TextEncoder().encode(JSON.stringify(value)));
}

/** Sign an EdDSA (Ed25519) JWT with the provider's signing key. */
export async function signIdToken(key: OidcSigningKey, claims: IdTokenClaims): Promise<string> {
  const header = { alg: "EdDSA", typ: "JWT", kid: key.kid };
  const signingInput = `${jsonToB64url(header)}.${jsonToB64url(claims)}`;
  const signature = new Uint8Array(
    await crypto.subtle.sign("Ed25519", key.privateKey, new TextEncoder().encode(signingInput)),
  );
  return `${signingInput}.${b64urlEncode(signature)}`;
}

export interface ParsedJwt {
  header: { alg?: string; kid?: string; typ?: string };
  claims: Record<string, unknown>;
  signature: Uint8Array;
  signingInput: string;
}

/** Plain (non-null, non-array) JSON object check — `typeof null === "object"`, so
 * a JSON-null header or claims payload must NOT slip through (v0.3.1: a null
 * header caused a TypeError outside the try/catch and a 500 instead of 403). */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Parse (not verify) a JWT; returns null when the shape is wrong. */
export function parseJwt(token: string): ParsedJwt | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8"));
    const claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8"));
    if (!isPlainObject(header) || !isPlainObject(claims)) return null;
    return { header, claims, signature: new Uint8Array(Buffer.from(parts[2]!, "base64url")), signingInput: `${parts[0]}.${parts[1]}` };
  } catch {
    return null;
  }
}

/** Verify an EdDSA JWT signature against the provider key. Never throws —
 * any malformed input verifies as false (proof failures are 403s, not 500s). */
export async function verifyJwtSignature(key: OidcSigningKey, parsed: ParsedJwt): Promise<boolean> {
  try {
    if (parsed.header.alg !== "EdDSA") return false;
    return await crypto.subtle.verify("Ed25519", key.publicKey, parsed.signature as unknown as ArrayBuffer, new TextEncoder().encode(parsed.signingInput));
  } catch {
    return false;
  }
}

/** PKCE S256: base64url(SHA-256(ascii(code_verifier))). */
export function pkceChallengeFromVerifier(verifier: string): string {
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

export function isPkceVerifierShape(verifier: string): boolean {
  // RFC 7636: 43-128 chars of [A-Za-z0-9-._~].
  return /^[A-Za-z0-9\-._~]{43,128}$/.test(verifier);
}
