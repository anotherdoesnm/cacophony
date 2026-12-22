// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

/**
 * Wire-format types, mirroring the polyproto-core OpenAPI models
 * (polyproto.core-v1.0-beta.13.yaml, https://codeberg.org/polyphony/typespec-openapi).
 */

/** models.ResourceAccessProperties */
export interface ResourceAccessProperties {
  private: boolean;
  public: boolean;
  allowlist?: string[];
  denylist?: string[];
}

/** models.ResourceInformation */
export interface ResourceInformation {
  resourceId: string;
  size: number;
  access: ResourceAccessProperties;
}

/** models.SessionRecord. `sessionId`/`idCertSerial` are null while the session is pending initial ID-Cert creation (spec §6.4.1). */
export interface SessionRecord {
  sessionId: string | null;
  idCertSerial: number | null;
  issuedAt: number;
  lastSeenAt: number;
  clientHint?: string;
  initialIdCertIssued: boolean;
}

/** models.CacheableIDCert. Timestamps are JSON strings of u64 per the beta.15 prose table and the SDK's u64_json_string serde helper. */
export interface CacheableIDCert {
  idCertPem: string;
  invalidatedAt?: string;
  cacheNotValidBefore: string;
  cacheNotValidAfter: string;
  /** 128 hex characters (64-byte Ed25519 signature, hex-encoded). */
  cacheSignature: string;
}

/** FID pattern from the OpenAPI FederationID schema (spec §5). */
export const FID_PATTERN =
  /^[a-z0-9._%+-]{1,160}@[a-z0-9-]+(\.[a-z0-9-]+)*(:[0-9]{1,5})?$/;

/**
 * Session ID (spec §3.2, beta.16): an ASN.1 PrintableString of 1–256 characters
 * chosen by the actor, without whitespace. Comparisons are case-insensitive;
 * the printable charset below is the strict X.680 PrintableString alphabet
 * minus space, so every decoder anywhere can parse the encoded value.
 *
 * (beta.15 required an IA5String of 1–32 chars; beta.16 relaxed the length and
 * switched the string type — and the polyproto-sdk has not caught up to that
 * yet, still enforcing IA5/1-32. We follow the prose, as always.)
 */
const SESSION_ID_CHARSET = /^[A-Za-z0-9'()+,\-./:=?]{1,256}$/;

export function isValidSessionId(sessionId: string): boolean {
  return SESSION_ID_CHARSET.test(sessionId);
}

/** Case-insensitive session id comparison (spec §3.2). */
export function sameSessionId(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

/** Parse an FID into its parts. Returns null if malformed. */
export function parseFid(fid: string): {
  localpart: string;
  domain: string;
  port?: string;
} | null {
  if (!FID_PATTERN.test(fid)) return null;
  const at = fid.indexOf("@");
  const localpart = fid.slice(0, at);
  const host = fid.slice(at + 1);
  const colon = host.lastIndexOf(":");
  if (colon === -1) return { localpart, domain: host };
  return {
    localpart,
    domain: host.slice(0, colon),
    port: host.slice(colon + 1),
  };
}
