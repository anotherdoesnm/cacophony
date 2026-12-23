// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { X509Certificate, verify as nodeVerify, type KeyObject } from "node:crypto";
import * as asn1js from "asn1js";
import { Certificate } from "pkijs";
import type { CacheableIDCert } from "../types.js";
import { parseFid } from "../types.js";
import { parseActorDn } from "../idcert/dn.js";
import { serialDecimal } from "../idcert/ca.js";
import { VERSION } from "../version.js";

/**
 * Outbound server-to-server federation client (spec §5.2, §6.8, §9.6/§9.7.1).
 *
 * Everything a cacophony instance needs from a FOREIGN home server:
 *   1. GET  https://{domain}/.well-known/polyproto-core   — discovery (§5.2)
 *   2. GET  {api}/v1/idcert/server                        — the foreign server
 *      ID-Cert as a CacheableIDCert; verified self-signed, CA, DC components
 *      equal to the (visible) domain, cacheSignature checked (§9.6)
 *   3. GET  {api}/v1/idcert/actor/{fid}                   — the actor's ID-Certs
 *      as CacheableIDCert[]; each verified against the server cert (issuer DN,
 *      signature, pDN rules incl. uid=FID/CN=localpart/DCs, validity window,
 *      invalidatedAt, cacheSignature) before it is handed to callers.
 *
 * Answers are cached per the origin-provided cache validity window
 * (§9.6: cacheNotValidBefore/cacheNotValidAfter are authoritative because
 * they are covered by the cacheSignature).
 *
 * Dev/testing knobs (off by default, see [s2s] in cacophony.toml):
 *   - allow_plain_http: permit http:// origins for outbound federation.
 *   - allow_loopback: permit literal loopback targets (plain http). Both are
 *     dev-only: on a public instance a FID with a loopback domain is an SSRF
 *     vector toward the server's own host — v0.6.0 defaults this to OFF
 *     (previously loopback was always allowed).
 *   - host_overrides: domain -> base URL map, e.g.
 *       [s2s.host_overrides]
 *       "homea.test" = "http://127.0.0.1:8478"
 *     so that two loopback instances can federate without DNS.
 */

export type S2sErrorKind = "unreachable" | "malformed" | "invalid";

export class S2sError extends Error {
  kind: S2sErrorKind;
  constructor(kind: S2sErrorKind, message: string) {
    super(message);
    this.name = "S2sError";
    this.kind = kind;
  }
}

export interface S2sOptions {
  allowPlainHttp: boolean;
  /** Loopback domains over plain http — dev/test only, default OFF (v0.6.0). */
  allowLoopback: boolean;
  hostOverrides: Map<string, string>;
  timeoutMs: number;
}

/** A foreign home server's verified ID-Cert + its discovery answer. */
export interface ForeignServerCert {
  certPem: string;
  /** node KeyObject (Ed25519) — the foreign server's public identity key. */
  publicKey: KeyObject;
  cert: X509Certificate;
  /** API base URL (from well-known `api`, trailing slash normalized). */
  apiBase: string;
  cacheNotValidAfter: number;
}

/** A foreign actor's verified ID-Cert. */
export interface ForeignActorCert {
  certPem: string;
  cert: X509Certificate;
  serialHex: string;
  serialDecimal: string;
  sessionId: string;
  cacheNotValidAfter: number;
}

const DISCOVERY_TTL_S = 3600;

function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN CERTIFICATE-----/, "")
    .replace(/-----END CERTIFICATE-----/, "")
    .replace(/\s+/g, "");
  const binary = atob(body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

type RdnJson = Array<Record<string, string | string[]>>;

/**
 * Walk a pkijs X.509 Name into the RDN JSON shape used by parseActorDn
 * (array of single-OID records, RDN order preserved).
 */
function subjectToRdnJson(subject: unknown): RdnJson {
  const out: RdnJson = [];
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
    const list = candidate.typesAndValues ?? candidate.types_and_values;
    if (list) {
      for (const item of list) visit(item);
      return;
    }
    if (candidate.type !== undefined && candidate.value !== undefined) {
      const block = candidate.value.valueBlock as unknown as {
        valueHexView?: Uint8Array;
        valueHex?: Uint8Array;
      };
      const view = block.valueHexView ?? block.valueHex;
      const value = view ? new TextDecoder().decode(view) : String(candidate.value);
      out.push({ [candidate.type.toString()]: value });
    }
  };
  visit(subject);
  return out;
}

/** Parse a certificate PEM with pkijs to reach subject/issuer by OID. */
function parseCertName(pem: string, which: "subject" | "issuer"): RdnJson {
  let parsed: Certificate;
  try {
    const ber = asn1js.fromBER(pemToDer(pem) as unknown as ArrayBuffer);
    const schema = (ber as unknown as { result?: asn1js.BaseBlock }).result;
    if (!schema) throw new Error("empty BER result");
    parsed = new Certificate({ schema });
  } catch (error) {
    throw new S2sError("malformed", `certificate is not parseable: ${(error as Error).message}`);
  }
  return subjectToRdnJson(which === "subject" ? parsed.subject : parsed.issuer);
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === "localhost" || h.startsWith("127.") || h === "[::1]" || h === "::1";
}

export class FederationClient {
  private readonly options: S2sOptions;
  private readonly discoveryCache = new Map<string, { apiBase: string; expiresAt: number }>();
  private readonly serverCerts = new Map<string, { entry: ForeignServerCert }>();
  private readonly actorCerts = new Map<string, { entries: ForeignActorCert[]; expiresAt: number }>();

  constructor(options: Partial<S2sOptions> = {}) {
    this.options = {
      allowPlainHttp: options.allowPlainHttp ?? false,
      allowLoopback: options.allowLoopback ?? false,
      hostOverrides: options.hostOverrides ?? new Map(),
      timeoutMs: options.timeoutMs ?? 8000,
    };
  }

  /** Cache key for domain-scoped entries: port is part of the identity —
   * homea.test and homea.test:8448 are different servers and must never
   * share discovery or server-cert cache entries. */
  private cacheKey(domain: string, port?: string): string {
    return port ? `${domain.toLowerCase()}:${port}` : domain.toLowerCase();
  }

  /** Base URL origin for a domain (host override, then scheme+domain[:port]). */
  private originFor(domain: string, port?: string): string {
    const override = this.options.hostOverrides.get(domain);
    if (override) return override.replace(/\/+$/, "");
    // Loopback hosts get plain http ONLY with the explicit dev knob
    // (s2s.allow_loopback, default OFF since v0.6.0) — otherwise a FID with
    // a literal loopback domain would SSRF the server's own host. Everything
    // else is https unless explicitly opted into plain http for testing.
    const plain = this.options.allowPlainHttp || (this.options.allowLoopback && isLoopbackHost(domain));
    const scheme = plain ? "http" : "https";
    return `${scheme}://${domain}${port ? `:${port}` : ""}`;
  }

  private async s2sFetch(url: string): Promise<Response> {
    let response: Response;
    try {
      response = await fetch(url, {
        headers: { Accept: "application/json", "User-Agent": `cacophony-s2s/${VERSION}` },
        signal: AbortSignal.timeout(this.options.timeoutMs),
        redirect: "error",
      });
    } catch (error) {
      throw new S2sError("unreachable", `could not reach foreign server at ${url}: ${(error as Error).message}`);
    }
    return response;
  }

  /**
   * GET /.well-known/polyproto-core (spec §5.2). The `oidc_discovery` field
   * is REQUIRED; `api` must be an absolute http(s) URL.
   *
   * The `api` URL is accepted ONLY when its origin equals the origin we just
   * fetched the discovery document from — i.e. scheme+host+port of the FID's
   * domain (or the explicit host override in dev setups). A well-known that
   * points `api` anywhere else is rejected: it would otherwise be both an
   * http-downgrade vector and an SSRF vector (an attacker-controlled
   * well-known could aim all subsequent cert fetches at arbitrary hosts).
   */
  private async discover(domain: string, port?: string): Promise<string> {
    const key = this.cacheKey(domain, port);
    const cached = this.discoveryCache.get(key);
    const now = Math.floor(Date.now() / 1000);
    if (cached && cached.expiresAt > now) return cached.apiBase;
    const origin = this.originFor(domain, port);
    const url = `${origin}/.well-known/polyproto-core`;
    const fetchedOrigin = new URL(url).origin;
    const response = await this.s2sFetch(url);
    if (response.status !== 200) {
      throw new S2sError(
        "invalid",
        `${url} answered ${response.status}; not a polyproto home server for ${domain}`,
      );
    }
    const doc = (await response.json().catch(() => null)) as
      | { api?: unknown; oidc_discovery?: unknown }
      | null;
    if (!doc || typeof doc.api !== "string" || typeof doc.oidc_discovery !== "string") {
      throw new S2sError("malformed", "well-known response must be {api, oidc_discovery} (spec §5.2)");
    }
    let api: URL;
    try {
      api = new URL(doc.api);
    } catch {
      throw new S2sError("malformed", `well-known api must be an absolute URL, got: ${doc.api}`);
    }
    if (api.username !== "" || api.password !== "") {
      throw new S2sError("malformed", "well-known api must not carry credentials");
    }
    if (api.origin !== fetchedOrigin) {
      throw new S2sError(
        "invalid",
        `well-known api origin (${api.origin}) does not match the origin it was served from (${fetchedOrigin}); refusing to follow`,
      );
    }
    const apiBase = doc.api.endsWith("/") ? doc.api : `${doc.api}/`;
    this.discoveryCache.set(key, { apiBase, expiresAt: now + DISCOVERY_TTL_S });
    return apiBase;
  }

  /**
   * Verify one CacheableIDCert envelope (spec §9.6/§9.7.1): the cacheSignature
   * MUST verify under the signer's key over
   * "{serial} {cacheNotValidBefore} {cacheNotValidAfter}[ {invalidatedAt}]".
   */
  private async verifyCacheEnvelope(
    envelope: CacheableIDCert,
    signerKey: KeyObject,
    certSerialHex: string,
  ): Promise<void> {
    const bad = (why: string): S2sError => new S2sError("invalid", `cache envelope invalid: ${why}`);
    if (!/^\d+$/.test(envelope.cacheNotValidBefore ?? "")) throw bad("cacheNotValidBefore not a u64 string");
    if (!/^\d+$/.test(envelope.cacheNotValidAfter ?? "")) throw bad("cacheNotValidAfter not a u64 string");
    if (envelope.invalidatedAt !== undefined && !/^\d+$/.test(envelope.invalidatedAt)) {
      throw bad("invalidatedAt not a u64 string");
    }
    if (!/^[0-9a-fA-F]{128}$/.test(envelope.cacheSignature ?? "")) {
      throw bad("cacheSignature must be 64 bytes of Ed25519 in hex");
    }
    const input =
      `${serialDecimal(certSerialHex)} ${envelope.cacheNotValidBefore} ${envelope.cacheNotValidAfter}` +
      (envelope.invalidatedAt !== undefined ? ` ${envelope.invalidatedAt}` : "");
    const ok = nodeVerify(
      null,
      Buffer.from(input, "utf8"),
      signerKey,
      Buffer.from(envelope.cacheSignature, "hex"),
    );
    if (!ok) throw bad("cacheSignature does not verify");
  }

  /** The verified api base URL for a foreign domain — the origin all §12.2.1
   * redirect Locations point at (v0.7.0). Discovery-cached like every other
   * consumer of the §5.2 document, so issuing a 307 does not hit the foreign
   * server per request. */
  async apiBaseFor(domain: string, port?: string): Promise<string> {
    return this.discover(domain, port);
  }

  /**
   * The foreign server ID-Cert (spec §5.2 condition 5, §9.6). The cert must
   * be self-signed, a CA, carry DC components equal to the visible domain,
   * be temporally valid, and its cache envelope must verify under its own key.
   */
  async getServerCert(domain: string, port?: string): Promise<ForeignServerCert> {
    const key = this.cacheKey(domain, port);
    const cached = this.serverCerts.get(key);
    const now = Math.floor(Date.now() / 1000);
    if (cached && cached.entry.cacheNotValidAfter > now) return cached.entry;

    const apiBase = await this.discover(domain, port);
    const url = `${apiBase}v1/idcert/server`;
    const response = await this.s2sFetch(url);
    if (response.status !== 200) {
      throw new S2sError("invalid", `GET ${url} answered ${response.status}`);
    }
    const envelope = (await response.json().catch(() => null)) as CacheableIDCert | null;
    if (!envelope || typeof envelope.idCertPem !== "string") {
      throw new S2sError("malformed", "idcert/server response must be a CacheableIDCert");
    }

    let cert: X509Certificate;
    try {
      cert = new X509Certificate(envelope.idCertPem);
    } catch (error) {
      throw new S2sError("malformed", `server ID-Cert PEM invalid: ${(error as Error).message}`);
    }

    // Self-signed: the certificate must verify under its own public key.
    if (!cert.verify(cert.publicKey)) {
      throw new S2sError("invalid", "server ID-Cert is not self-signed (spec §4.4)");
    }
    if (!cert.ca) {
      throw new S2sError("invalid", "server ID-Cert is not a CA (spec §4.4)");
    }
    const nowDate = new Date();
    if (new Date(cert.validFrom) > nowDate || new Date(cert.validTo) < nowDate) {
      throw new S2sError("invalid", "server ID-Cert is outside its validity period");
    }

    // §5.2 rule 5: the subject DC components MUST equal the visible domain;
    // otherwise the server must not be treated as serving that domain.
    const subjectJson = parseCertName(envelope.idCertPem, "subject");
    const dcLabels: string[] = [];
    const OID_DC = "0.9.2342.19200300.100.1.25";
    for (const rdn of subjectJson) {
      for (const [oid, raw] of Object.entries(rdn)) {
        if (oid === OID_DC) {
          const values = Array.isArray(raw) ? raw : [raw];
          dcLabels.push(...values.map((v) => String(v).toLowerCase()));
        }
      }
    }
    const expected = domain.split(".").map((l) => l.toLowerCase());
    if (dcLabels.length === 0 || dcLabels.join(".") !== expected.join(".")) {
      throw new S2sError(
        "invalid",
        `server ID-Cert DC components (${dcLabels.join(".")}) do not match the domain (${expected.join(".")})`,
      );
    }

    await this.verifyCacheEnvelope(envelope, cert.publicKey, cert.serialNumber);

    // The cache entry may be reused only while BOTH the envelope window and
    // the certificate itself are valid: clamp cacheNotValidAfter by the
    // cert's own notAfter, or an expired cert could be served from cache.
    const certValidTo = Math.floor(new Date(cert.validTo).getTime() / 1000);
    const entry: ForeignServerCert = {
      certPem: envelope.idCertPem,
      publicKey: cert.publicKey,
      cert,
      apiBase,
      cacheNotValidAfter: Math.min(Number(envelope.cacheNotValidAfter), certValidTo),
    };
    this.serverCerts.set(key, { entry });
    return entry;
  }

  /**
   * The foreign actor's ID-Certs (spec §6.8 steps 8-10, §9.7.1): fetched from
   * the actor's home server, each verified against the server ID-Cert before
   * being returned. Invalidated certificates and entries whose cache validity
   * window does not cover "now" are filtered out (fail closed).
   */
  async getActorCerts(fid: string): Promise<ForeignActorCert[]> {
    const cached = this.actorCerts.get(fid);
    const now = Math.floor(Date.now() / 1000);
    if (cached && cached.expiresAt > now) return cached.entries;

    const parsed = parseFid(fid);
    if (!parsed) throw new S2sError("malformed", `malformed FID: ${fid}`);
    const server = await this.getServerCert(parsed.domain, parsed.port);
    const url = `${server.apiBase}v1/idcert/actor/${encodeURIComponent(fid)}`;
    const response = await this.s2sFetch(url);
    if (response.status === 404) {
      return [];
    }
    if (response.status !== 200) {
      throw new S2sError("invalid", `GET ${url} answered ${response.status}`);
    }
    const envelopes = (await response.json().catch(() => null)) as CacheableIDCert[] | null;
    if (!Array.isArray(envelopes)) {
      throw new S2sError("malformed", "idcert/actor response must be a CacheableIDCert[]");
    }

    const issuerJson = parseCertName(server.certPem, "subject");
    const nowDate = new Date();
    const entries: ForeignActorCert[] = [];
    let earliestExpiry = Number.MAX_SAFE_INTEGER;

    for (const envelope of envelopes) {
      if (typeof envelope.idCertPem !== "string") continue;
      if (envelope.invalidatedAt !== undefined) continue; // revoked (§9.2)
      if (Number(envelope.cacheNotValidBefore) > now || Number(envelope.cacheNotValidAfter) <= now) {
        continue; // stale cache entry (§9.7.1): fail closed, do not trust it
      }
      let cert: X509Certificate;
      try {
        cert = new X509Certificate(envelope.idCertPem);
      } catch {
        continue;
      }
      if (cert.ca) continue; // actor certs must not be CAs (spec §4.4)
      if (new Date(cert.validFrom) > nowDate || new Date(cert.validTo) < nowDate) continue;

      // Chain: the actor cert must be signed by the foreign server's key and
      // carry exactly the server's DN in its issuer field.
      if (!cert.verify(server.publicKey)) continue;
      const certIssuerJson = parseCertName(envelope.idCertPem, "issuer");
      if (JSON.stringify(certIssuerJson) !== JSON.stringify(issuerJson)) continue;

      // pDN rules: uid = FID, CN = localpart, DCs = domain, session id valid.
      const subjectJson = parseCertName(envelope.idCertPem, "subject");
      const dnResult = parseActorDn(subjectJson, parsed.domain);
      if (!dnResult.ok) continue;
      if (dnResult.dn.fid !== fid) continue; // uid must be exactly this FID

      await this.verifyCacheEnvelope(envelope, server.publicKey, cert.serialNumber);
      const certValidTo = Math.floor(new Date(cert.validTo).getTime() / 1000);
      entries.push({
        certPem: envelope.idCertPem,
        cert,
        serialHex: cert.serialNumber.replace(/^0+(?=.)/, ""),
        serialDecimal: serialDecimal(cert.serialNumber),
        sessionId: dnResult.dn.sessionId,
        cacheNotValidAfter: Math.min(Number(envelope.cacheNotValidAfter), certValidTo),
      });
      // The whole actor-cert cache entry dies with its soonest expiry —
      // envelope window OR certificate notAfter, whichever comes first.
      earliestExpiry = Math.min(earliestExpiry, Number(envelope.cacheNotValidAfter), certValidTo);
    }

    if (entries.length > 0 && earliestExpiry < Number.MAX_SAFE_INTEGER) {
      this.actorCerts.set(fid, { entries, expiresAt: earliestExpiry });
    }
    return entries;
  }
}
