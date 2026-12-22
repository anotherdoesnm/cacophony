// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import * as asn1js from "asn1js";
import { CertificationRequest } from "pkijs";
import * as x509 from "@peculiar/x509";
import { parseActorDn, homeServerDn, OID_RDN_DOMAIN_COMPONENT, OID_RDN_UNIQUE_IDENTIFIER } from "./dn.js";
import type { ServerIdentity } from "./ca.js";
import type { ParsedActorDn } from "./dn.js";

export interface IssuedCert {
  pem: string;
  serial: string;
  dn: ParsedActorDn;
  /** DER-encoded SubjectPublicKeyInfo of the CSR key (for same-key renewal checks). */
  spkiDer: Uint8Array;
}

export class CsrError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CsrError";
  }
}

type RdnJson = Array<Record<string, string | string[]>>;

interface CsrContents {
  subject: RdnJson;
  spkiDer: Uint8Array;
  tbs: Uint8Array;
  signature: Uint8Array;
}

/** Normalize pkijs subject shapes into RDN -> AttributeTypeAndValue lists. */
function normalizeSubject(subject: unknown): Array<Array<{ oid: string; value: string }>> {
  const rdns: Array<Array<{ oid: string; value: string }>> = [];
  const visit = (node: unknown): void => {
    if (!node) return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    const candidate = node as {
      typesAndValues?: unknown[];
      types_and_values?: unknown[];
      type?: { toString(): string };
      value?: asn1js.BaseBlock;
    };
    // pkijs v3: RelativeDistinguishedNames.typesAndValues (legacy: types_and_values)
    const list = candidate.typesAndValues ?? candidate.types_and_values;
    if (list) {
      for (const item of list) visit(item);
      return;
    }
    if (candidate.type !== undefined && candidate.value !== undefined) {
      // AttributeTypeAndValue: { type, value }
      rdns.push([{ oid: candidate.type.toString(), value: decodeAttrValue(candidate.value) }]);
    }
  };
  visit(subject);
  return rdns;
}

function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN CERTIFICATE REQUEST-----/, "")
    .replace(/-----END CERTIFICATE REQUEST-----/, "")
    .replace(/\s+/g, "");
  let binary: string;
  try {
    binary = atob(body);
  } catch {
    // Invalid base64 in the PEM body must be a client error (400), never a
    // 500 — and a rejected ID-CSR must not consume the allowance (§6.4.1).
    throw new CsrError("CSR PEM body is not valid base64");
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function decodeAttrValue(value: asn1js.BaseBlock): string {
  const block = value.valueBlock as unknown as { valueHexView?: Uint8Array; valueHex?: Uint8Array };
  const view = block.valueHexView ?? block.valueHex;
  if (view) return new TextDecoder().decode(view);
  return String(value);
}

function extractCsr(der: Uint8Array): CsrContents {
  let parsed: CertificationRequest;
  try {
    const ber = asn1js.fromBER(der as unknown as Buffer);
    const schema = (ber as unknown as { result: asn1js.BaseBlock }).result ?? ber;
    parsed = new CertificationRequest({ schema: schema as asn1js.BaseBlock });
  } catch (error) {
    throw new CsrError(`could not parse PKCS#10 CSR: ${(error as Error).message}`);
  }

  const subject: RdnJson = [];
  for (const rdn of normalizeSubject(parsed.subject)) {
    for (const attr of rdn) {
      subject.push({ [attr.oid]: attr.value });
    }
  }

  const spkiDer = new Uint8Array(parsed.subjectPublicKeyInfo.toSchema().toBER(false));
  const tbsView = parsed.tbs as unknown as Uint8Array | ArrayBuffer;
  const tbs = new Uint8Array(tbsView instanceof Uint8Array ? tbsView : (tbsView.byteLength !== undefined ? tbsView : new ArrayBuffer(0)));
  const sigBlock = parsed.signatureValue.valueBlock as unknown as { valueHexView?: Uint8Array; valueHex?: Uint8Array };
  const signature = new Uint8Array(sigBlock.valueHexView ?? sigBlock.valueHex ?? new Uint8Array(0));

  return { subject, spkiDer, tbs, signature };
}

/**
 * Verify the CSR signature (proof of private key possession) manually:
 * Ed25519 over the DER-encoded tbs field, using the SPKI embedded in the CSR.
 */
export async function verifyCsrSignature(contents: CsrContents): Promise<boolean> {
  const publicKey = await crypto.subtle.importKey(
    "spki",
    contents.spkiDer as unknown as ArrayBuffer,
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify("Ed25519", publicKey, contents.signature as unknown as ArrayBuffer, contents.tbs as unknown as ArrayBuffer);
}

/**
 * Sign an actor ID-Cert from a PKCS#10 CSR (PEM).
 *
 * The CSR subject must be a valid polyproto actor DN for this server's domain
 * (uid == FID, commonName == localpart, DC components == domain labels,
 * uniqueIdentifier == session id). Capabilities are assigned by the server
 * (actor default: CA=false, digitalSignature) — mirroring IdCertTbsActor in
 * the polyproto SDK.
 */
export async function issueActorIdCert(
  identity: ServerIdentity,
  csrPem: string,
  domain: string,
  options: { validityDays: number },
): Promise<IssuedCert> {
  const contents = extractCsr(pemToDer(csrPem));

  const valid = await verifyCsrSignature(contents);
  if (!valid) {
    throw new CsrError("CSR signature verification failed (private key possession not proven)");
  }

  const dnResult = parseActorDn(contents.subject, domain);
  if (!dnResult.ok) {
    throw new CsrError(`CSR subject is not a valid polyproto actor DN: ${dnResult.error}`);
  }
  const dn = dnResult.dn;
  const spkiDer = contents.spkiDer;

  const now = new Date();
  const notBefore = new Date(now.getTime() - 5 * 60 * 1000);
  const notAfter = new Date(now.getTime() + options.validityDays * 24 * 3600 * 1000);
  const serial = identity.nextSerial();

  // Rebuild the subject Name from the CSR, keeping the CSR's RDN order.
  // DC values are re-encoded as IA5String (standard for domainComponent);
  // the session id (uniqueIdentifier) is re-encoded as PrintableString per
  // beta.16 §3.2; everything else uses the default UTF8String.
  const subjectName = new x509.Name(
    contents.subject.map((rdn) => {
      const out: Record<string, string[] | Array<{ ia5String: string } | { printableString: string }>> = {};
      for (const [oid, value] of Object.entries(rdn)) {
        if (oid === OID_RDN_DOMAIN_COMPONENT) {
          out[oid] = [{ ia5String: value as string }];
        } else if (oid === OID_RDN_UNIQUE_IDENTIFIER) {
          out[oid] = [{ printableString: value as string }];
        } else {
          out[oid] = [value as string];
        }
      }
      return out;
    }) as unknown as ConstructorParameters<typeof x509.Name>[0],
  );

  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serial,
    subject: subjectName,
    issuer: new x509.Name(homeServerDn(domain)),
    publicKey: await crypto.subtle.importKey("spki", contents.spkiDer as unknown as ArrayBuffer, { name: "Ed25519" }, true, []),
    signingKey: identity.privateKey,
    notBefore,
    notAfter,
    extensions: [
      new x509.BasicConstraintsExtension(false, undefined, true),
      new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
    ],
  });

  return { pem: cert.toString("pem"), serial, dn, spkiDer };
}
