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

/** models.SessionRecord. `sessionId`/`idCertSerial` are null while the session is pending initial ID-Cert creation (beta.15 §4.2.1). */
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
 * Session ID (spec §6.1.1.3): an ASN.1 IA5String of 1-32 characters chosen by
 * the actor. IA5String means every code point is ASCII (<= 0x7F).
 */
export function isValidSessionId(sessionId: string): boolean {
  return sessionId.length >= 1 && sessionId.length <= 32 && /^[\x00-\x7F]+$/.test(sessionId);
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
