// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { isValidSessionId } from "../types.js";

/**
 * polyproto Distinguished Name (pDN) handling.
 *
 * Sources of truth (polyproto-sdk, crates/polyproto-rs/src):
 *   - src/lib.rs: RDN OID constants
 *   - src/types/pdn.rs: ActorDN/HomeServerDN <-> RdnSequence conversion
 *   - src/types/domain_name.rs: domain labels become one DC RDN each
 *
 * Actor DN RDN order when encoding: additional_fields, DC..., uid (FID),
 * commonName (local name), uniqueIdentifier (session id). For verification we
 * scan the sequence without assuming order, matching the SDK's TryFrom<RdnSequence>.
 */

export const OID_RDN_UID = "0.9.2342.19200300.100.1.1"; // federation ID
export const OID_RDN_COMMON_NAME = "2.5.4.3"; // actor local name
export const OID_RDN_DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25"; // domain labels
export const OID_RDN_UNIQUE_IDENTIFIER = "0.9.2342.19200300.100.1.44"; // session id

export const OID_KEY_USAGE = "2.5.29.15";
export const OID_BASIC_CONSTRAINTS = "2.5.29.19";

/** Build RDN JSON for a home server DN: only DC components (labels in order). */
export function homeServerDn(domain: string): Array<Record<string, string[]>> {
  return domain
    .split(".")
    .filter((label) => label.length > 0)
    .map((label) => ({ [OID_RDN_DOMAIN_COMPONENT]: [label] }));
}

/**
 * Build RDN JSON for an actor DN: DC..., uid (FID), commonName (localpart),
 * uniqueIdentifier (session id) — mirroring ActorDN -> RdnSequence in the SDK.
 */
export function actorDn(
  fid: string,
  domain: string,
  sessionId: string,
): Array<Record<string, string[]>> {
  const localpart = fid.slice(0, fid.indexOf("@"));
  return [
    ...homeServerDn(domain),
    { [OID_RDN_UID]: [fid] },
    { [OID_RDN_COMMON_NAME]: [localpart] },
    { [OID_RDN_UNIQUE_IDENTIFIER]: [sessionId] },
  ];
}

export interface ParsedActorDn {
  fid: string;
  localName: string;
  domainLabels: string[];
  sessionId: string;
}

/**
 * Validate an X.509 Name (as JSON: array of RDNs, each an OID->value record)
 * against the polyproto actor DN rules and return the parsed components.
 * Rules enforced (see polyproto-sdk pdn.rs):
 *   - exactly one uid, exactly one commonName, exactly one uniqueIdentifier
 *   - 1..125 DC components
 *   - CN == localpart of uid; DC labels == domain of uid
 */
export function parseActorDn(
  nameJson: Array<Record<string, string | string[]>>,
  expectedDomain: string,
): { ok: true; dn: ParsedActorDn } | { ok: false; error: string } {
  let fid: string | undefined;
  let localName: string | undefined;
  let sessionId: string | undefined;
  const domainLabels: string[] = [];

  for (const rdn of nameJson) {
    for (const [oid, raw] of Object.entries(rdn)) {
      const values = Array.isArray(raw) ? raw : [raw];
      for (const value of values) {
        switch (oid) {
          case OID_RDN_UID:
            if (fid !== undefined) return { ok: false, error: "duplicate uid RDN" };
            fid = value;
            break;
          case OID_RDN_COMMON_NAME:
            if (localName !== undefined) return { ok: false, error: "duplicate commonName RDN" };
            localName = value;
            break;
          case OID_RDN_UNIQUE_IDENTIFIER:
            if (sessionId !== undefined) {
              return { ok: false, error: "duplicate uniqueIdentifier RDN" };
            }
            sessionId = value;
            break;
          case OID_RDN_DOMAIN_COMPONENT:
            domainLabels.push(value);
            break;
          default:
            // additional fields are allowed and ignored for validation
            break;
        }
      }
    }
  }

  if (!fid) return { ok: false, error: "missing uid (federation ID) RDN" };
  if (!localName) return { ok: false, error: "missing commonName (local name) RDN" };
  if (!sessionId) return { ok: false, error: "missing uniqueIdentifier (session id) RDN" };
  // beta.16 §3.2: session IDs are PrintableStrings of 1–256 characters,
  // without whitespace, compared case-insensitively.
  if (!isValidSessionId(sessionId)) {
    return {
      ok: false,
      error: "session id must be a PrintableString of 1-256 characters without whitespace (spec §3.2)",
    };
  }
  if (domainLabels.length < 1 || domainLabels.length > 125) {
    return { ok: false, error: `expected 1..125 DC components, got ${domainLabels.length}` };
  }

  const domain = domainLabels.join(".");
  const at = fid.indexOf("@");
  if (at === -1) return { ok: false, error: `malformed FID: ${fid}` };
  const fidLocalpart = fid.slice(0, at);
  const fidDomain = fid.slice(at + 1).split(":")[0] ?? "";

  if (localName !== fidLocalpart) {
    return {
      ok: false,
      error: `commonName (${localName}) != FID localpart (${fidLocalpart})`,
    };
  }
  if (domain !== fidDomain) {
    return { ok: false, error: `DC components (${domain}) != FID domain (${fidDomain})` };
  }
  if (fidDomain !== expectedDomain) {
    return {
      ok: false,
      error: `FID domain (${fidDomain}) is not served by this server (${expectedDomain})`,
    };
  }

  return { ok: true, dn: { fid, localName, domainLabels, sessionId } };
}
