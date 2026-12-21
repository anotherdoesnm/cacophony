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

/** models.SessionRecord */
export interface SessionRecord {
  sessionId: string;
  idCertSerial: number;
  issuedAt: number;
  lastSeenAt: number;
  clientHint?: string;
  initialIdCertIssued: boolean;
}

/** models.CacheableIDCert */
export interface CacheableIDCert {
  idCertPem: string;
  invalidatedAt?: number;
  cacheNotValidBefore: number;
  cacheNotValidAfter: number;
  /** 128 hex characters (64-byte Ed25519 signature, hex-encoded). */
  cacheSignature: string;
}

/** FID pattern from the OpenAPI FederationID schema. */
export const FID_PATTERN =
  /^[a-z0-9._%+-]{1,160}@[a-z0-9-]+(\.[a-z0-9-]+)*(:[0-9]{1,5})?$/;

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
