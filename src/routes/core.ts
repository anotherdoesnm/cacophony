// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import { X509Certificate, verify as nodeVerify } from "node:crypto";
import type { CacophonyConfig } from "../config.js";
import type { ServerIdentity } from "../idcert/ca.js";
import { serialDecimal, signBytes, toHex } from "../idcert/ca.js";
import { issueActorIdCert, CsrError } from "../idcert/issue.js";
import type { SessionStore } from "../sessions/store.js";
import type { ForeignSessionStore } from "../sessions/foreign.js";
import { requireAuth } from "../sessions/auth.js";
import type { EventBus } from "../events/bus.js";
import { parseFid, sameSessionId, type CacheableIDCert } from "../types.js";
import type { SensitiveValidation } from "../oidc/sensitive.js";
import { FederationClient, S2sError, type ForeignActorCert } from "../s2s/federation.js";
import type { RedirectStore } from "../migration/redirects.js";
import type { DeletedAccountStore } from "../migration/deleted.js";
import { ActorCertStore, KeyTrialStore, certIsCurrentlyValid, type ActorCertRecord, type KeyTrialEntry } from "../idcert/registry.js";

const CORE_BASE = "/.p2/core/v1";

/** §4.6: challenge strings are JCS-encoded JSON with this context. */
const KEYTRIAL_CONTEXT = "polyproto.core.v1.keytrial";

/**
 * Minimal RFC 8785 (JSON Canonicalization Scheme) serializer for the subset of
 * JSON used by challenge strings: flat objects with string and integer values.
 * Keys are sorted by their UTF-16 code unit order, separators are exactly as
 * JCS defines (no whitespace).
 */
function jcsSerialize(value: Record<string, string | number>): string {
  const keys = Object.keys(value).sort();
  const parts = keys.map((key) => `${JSON.stringify(key)}:${JSON.stringify(value[key])}`);
  return `{${parts.join(",")}}`;
}

/** Nonce of ASCII printable characters excluding space (0x21-0x7E), spec §4.6/§6.6.1. */
function asciiNonce(length: number): string {
  const alphabet =
    "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

/**
 * Build a CacheableIDCert (spec §9.6): the cacheSignature is Ed25519 (hex)
 * over "{decimalSerial} {cacheNotValidBefore} {cacheNotValidAfter}", plus
 * " {invalidatedAt}" when present — byte-for-byte the concatenation
 * polyproto-sdk's CacheableIdCert::verify computes. Timestamps are JSON
 * strings of u64 (prose + SDK u64_json_string; the stale beta.13 OpenAPI
 * snapshot says integer — the prose wins).
 */
async function cacheableIdCert(
  identity: ServerIdentity,
  cert: { pem: string; serial: string; invalidatedAt?: number },
): Promise<CacheableIDCert> {
  const now = Math.floor(Date.now() / 1000);
  const cacheNotValidBefore = now;
  const cacheNotValidAfter = now + 6 * 3600; // recommended TTL range: 1-12 h
  const input =
    `${serialDecimal(cert.serial)} ${cacheNotValidBefore} ${cacheNotValidAfter}` +
    (cert.invalidatedAt !== undefined ? ` ${cert.invalidatedAt}` : "");
  const signature = await signBytes(identity.privateKey, new TextEncoder().encode(input));
  return {
    idCertPem: cert.pem,
    ...(cert.invalidatedAt !== undefined ? { invalidatedAt: String(cert.invalidatedAt) } : {}),
    cacheNotValidBefore: String(cacheNotValidBefore),
    cacheNotValidAfter: String(cacheNotValidAfter),
    cacheSignature: toHex(signature),
  };
}

/** Local registry entry for the §4.6 transparency route (shared shape with
 * migration.ts — re-exported from the persisted v0.7.1 store). */
export type { KeyTrialEntry } from "../idcert/registry.js";

/** The sensitive-action seam (spec §6.6): issue challenges and validate
 * X-P2-Sensitive-Solution ID tokens. Implemented in src/oidc/sensitive.ts. */
export interface SensitiveGate {
  issueChallenge(fid: string, hsat: string): { nonce: string; max_auth_age: number };
  validate(solution: string, expectedSub: string, hsat: string): Promise<SensitiveValidation>;
}

/**
 * Core API routes implemented in v0 (paths per the beta.13-era OpenAPI plus
 * the prose flow, spec §6.7):
 *   GET  /capabilities                  — extension advertisement (§5.7)
 *   GET  /contact                       — operator contact
 *   POST /idcert, POST /idcert/generate — initial ID-Cert issuance (§6.7);
 *                                         second issuance on the same HSAT is a
 *                                         sensitive action (§6.6)
 *   PUT  /idcert                        — same-key renewal (§9.1)
 *   DELETE /idcert/:serialNumber        — §9.2 early revocation (v0.11.0):
 *                                         CACOPHONY-DEFINED ROUTE — the spec
 *                                         fixes the semantics (sensitive
 *                                         action; the current session's
 *                                         certificate exempt; the linked
 *                                         session MUST be revoked) but no
 *                                         route, so this path is ours and
 *                                         flagged in conformance.md
 *   GET  /idcert/server                 — server ID-Cert as CacheableIDCert
 *   GET  /idcert/actor/:fid             — actor certificates as CacheableIDCert[]
 *   GET  /session/auth                  — key trial challenge string (§6.8, §4.6)
 *   POST /session/auth                  — key trial completion: foreign actor
 *                                         proves key possession; we fetch +
 *                                         verify their ID-Cert chain from the
 *                                         foreign home server (outbound s2s,
 *                                         §6.8 steps 8-10) and mint an FSAT
 *   POST /device/authorize, /device/token — input-constrained device flow
 *                                         (§6.10, see src/routes/device.ts)
 *   GET  /keytrial/:fid                 — transparency registry of completed trials (§4.6)
 *   GET  /sessions                      — session records of the authenticated actor
 *   DELETE /session                     — revoke the current session
 *   DELETE /session/:sessionId          — revoke another session
 */
export function coreRoute(
  config: CacophonyConfig,
  identity: ServerIdentity,
  sessions: SessionStore,
  foreignSessions: ForeignSessionStore,
  federation: FederationClient,
  events: EventBus,
  actorCerts: ActorCertStore,
  keyTrials: KeyTrialStore,
  sensitive: SensitiveGate,
  redirects: RedirectStore,
  deletedAccounts: DeletedAccountStore,
): Hono {
  const route = new Hono();

  route.get(`${CORE_BASE}/capabilities`, (c) => {
    return c.json([
      {
        extension: { id: "core", version: "1.0.0" },
        capabilities: [
          "/contact",
          "/capabilities",
          "/idcert",
          "/idcert/generate",
          "/idcert/server",
          "/idcert/actor/{fid}",
          "/idcert/{serialNumber}",
          "/session/auth",
          "/keytrial/{fid}",
          "/device/authorize",
          "/device/token",
          "/session",
          "/sessions",
          "/session/{sessionId}",
        ],
      },
    ]);
  });

  route.get(`${CORE_BASE}/contact`, (c) => {
    return c.json({
      mail: config.server.mail,
      ...(config.server.admin_fid ? { adminAccount: config.server.admin_fid } : {}),
    });
  });

  const readCsrPem = async (c: { req: { header(name: string): string | undefined; text(): Promise<string> } }): Promise<string | null> => {
    const bodyText = (await c.req.text()).trim();
    if (bodyText.startsWith("-----BEGIN CERTIFICATE REQUEST-----")) {
      return bodyText;
    }
    if (bodyText.startsWith("-----BEGIN")) {
      return null;
    }
    // Convenience: accept raw base64 DER (the OpenAPI body is text/plain PEM).
    try {
      const der = Buffer.from(bodyText, "base64");
      if (der.length === 0) return null;
      return ["-----BEGIN CERTIFICATE REQUEST-----", bodyText, "-----END CERTIFICATE REQUEST-----"].join("\n");
    } catch {
      return null;
    }
  };

  const initialIssuanceHandler = async (c: any) => {
    const auth = c.get("auth");
    // A foreign server MUST NOT issue ID-Certs for another server's actor
    // (spec §6.8/§12: the home server's job, exclusively).
    if (auth.origin === "foreign") {
      return c.json(
        { error: "foreign actors receive ID-Certs from their home server, not from this server (spec §6.8)" },
        403,
      );
    }
    const internal = sessions.getInternal(auth.token);
    if (!internal) return c.json({ error: "invalid or revoked session token" }, 401);

    // spec §6.7: each HSAT authorizes exactly one initial ID-Cert. Once the
    // allowance is consumed, additional issuance is a sensitive action (§6.6):
    // answer 401 with a challenge nonce, then validate the ID token proof.
    let additional = false;
    if (internal.initialIdCertIssued) {
      const solution = c.req.header("X-P2-Sensitive-Solution");
      if (solution !== undefined) {
        const verdict = await sensitive.validate(solution, auth.fid, auth.token);
        if (!verdict.ok) {
          // A failed validation MUST be rejected with 403 (spec §6.6.3).
          return c.json({ error: `sensitive action proof rejected: ${verdict.error}` }, 403);
        }
        // Proof valid, nonce consumed: issue an ADDITIONAL certificate; the
        // session record keeps its initial binding untouched.
        additional = true;
      } else {
        const challenge = sensitive.issueChallenge(auth.fid, auth.token);
        return c.json(
          {
            type: "sensitive_action_required",
            nonce: challenge.nonce,
            max_auth_age: challenge.max_auth_age,
          },
          401,
        );
      }
    }

    const csrPem = await readCsrPem(c);
    if (!csrPem) return c.json({ error: "ID-CSR must be a PKCS#10 PEM (text/plain)" }, 400);
    try {
      const issued = await issueActorIdCert(identity, csrPem, config.server.domain, {
        validityDays: config.identity.cert_validity_days,
      });
      // Session IDs MUST be unique per actor while in use (spec §3.2), compared
      // case-insensitively.
      const liveCollision = actorCerts.list(issued.dn.fid).some(
        (cert) => sameSessionId(cert.sessionId, issued.dn.sessionId) && cert.invalidatedAt === undefined,
      );
      if (liveCollision) {
        return c.json(
          { error: "session id is already in use by a live certificate of this actor" },
          400,
        );
      }
      if (!additional) {
        const bound = sessions.bindInitialCert(auth.token, issued.dn.sessionId, issued.serial, issued.pem);
        if (!bound) {
          return c.json({ error: "initial ID-Cert allowance already consumed" }, 401);
        }
      }
      actorCerts.add(issued.dn.fid, {
        pem: issued.pem,
        serial: issued.serial,
        sessionId: issued.dn.sessionId,
      });
      // v0.8.0 §12.2: this FID identity is alive again — if the localpart was
      // deleted (and re-registered) since, purge the deleted-account marker
      // together with the stale §12.2.1 redirect so the newcomer does not
      // inherit the predecessor's 308 toward some third actor.
      if (deletedAccounts.has(issued.dn.fid)) {
        deletedAccounts.purge(issued.dn.fid);
        redirects.remove(issued.dn.fid);
      }
      events.publish({
        kind: "idcert.issued",
        fid: auth.fid,
        serial: issued.serial,
        sessionId: issued.dn.sessionId,
      });
      return c.json({ idCert: issued.pem }, 201);
    } catch (error) {
      // A rejected ID-CSR MUST NOT consume the allowance (spec §6.4.1).
      if (error instanceof CsrError) {
        return c.json({ error: error.message }, 400);
      }
      throw error;
    }
  };

  // The prose (§6.7 diagram) uses POST /idcert/generate; the beta.13-era
  // OpenAPI snapshot uses POST /idcert. Serve both spellings.
  route.post(`${CORE_BASE}/idcert`, requireAuth(sessions, foreignSessions), initialIssuanceHandler);
  route.post(`${CORE_BASE}/idcert/generate`, requireAuth(sessions, foreignSessions), initialIssuanceHandler);

  route.put(`${CORE_BASE}/idcert`, requireAuth(sessions, foreignSessions), async (c) => {
    const auth = c.get("auth");
    if (auth.origin === "foreign") {
      return c.json(
        { error: "foreign actors receive ID-Certs from their home server, not from this server (spec §6.8)" },
        403,
      );
    }
    const internal = sessions.getInternal(auth.token);
    if (!internal) return c.json({ error: "invalid or revoked session token" }, 401);

    // spec §9.1: renewal = new ID-Cert with the SAME session ID and the
    // SAME keying material, for the session identified by the HSAT. It is not
    // a sensitive action and does not consume the initial allowance.
    if (!internal.initialIdCertIssued || internal.sessionId === null) {
      return c.json(
        { error: "no ID-Cert bound to this session yet; use POST /idcert/generate for the initial issuance" },
        400,
      );
    }
    const csrPem = await readCsrPem(c);
    if (!csrPem) return c.json({ error: "ID-CSR must be a PKCS#10 PEM (text/plain)" }, 400);
    try {
      const issued = await issueActorIdCert(identity, csrPem, config.server.domain, {
        validityDays: config.identity.cert_validity_days,
      });
      if (!sameSessionId(issued.dn.sessionId, internal.sessionId)) {
        return c.json(
          { error: "renewal requires the CSR session id to match the session's bound session id (case-insensitive, spec §3.2)" },
          400,
        );
      }
      const currentSpki = new X509Certificate(internal.currentCertPem!).publicKey.export({
        type: "spki",
        format: "der",
      }) as Buffer;
      if (!Buffer.from(issued.spkiDer).equals(currentSpki)) {
        return c.json(
          { error: "renewal requires the same keying material as the current ID-Cert (spec §9.1)" },
          400,
        );
      }
      // Supersede the session's previous certificates: no two valid certs for
      // one session id may exist concurrently (spec §3.2).
      actorCerts.invalidateLiveBySession(issued.dn.fid, issued.dn.sessionId);
      actorCerts.add(issued.dn.fid, {
        pem: issued.pem,
        serial: issued.serial,
        sessionId: issued.dn.sessionId,
      });
      sessions.rebindCert(auth.token, issued.serial, issued.pem);
      events.publish({
        kind: "idcert.renewed",
        fid: auth.fid,
        serial: issued.serial,
        sessionId: issued.dn.sessionId,
      });
      return c.json({ idCert: issued.pem }, 200);
    } catch (error) {
      if (error instanceof CsrError) {
        return c.json({ error: error.message }, 400);
      }
      throw error;
    }
  });

  route.get(`${CORE_BASE}/idcert/server`, async (c) => {
    return c.json(await cacheableIdCert(identity, { pem: identity.certPem, serial: identity.certSerial }));
  });

  route.get(`${CORE_BASE}/idcert/actor/:fid`, async (c) => {
    const fid = c.req.param("fid")!.toLowerCase();
    // §12.2.1 (v0.7.0): while a CONFIRMED (source + target) identity
    // redirect exists, requests for information about the redirection
    // source answer 307 toward the target's route on the target's home
    // server — "Use HTTP 307 to redirect all requests for Alice Old to
    // Alice New". Checked before the local cert lookup: the redirect is
    // authoritative for where information about this actor lives now.
    const redirect = redirects.get(fid);
    if (redirect?.sourceConfirmed && redirect.targetConfirmed) {
      // §12.2.1 (v0.8.0): while the source actor is alive the prose mandates
      // 307; after the source DELETED their account the server MAY choose
      // 308 Permanent Redirect — Cacophony does (kept pointing at the new
      // home beats a 404). The deleted-account marker is the switch.
      const redirectStatus = deletedAccounts.has(fid) ? 308 : 307;
      const parsedTarget = parseFid(redirect.targetFid);
      if (parsedTarget) {
        // v0.7.1: discovery of the target's home server can FAIL (unreachable,
        // malformed well-known). Without the guard this surfaced as a 500 —
        // it is a target-side failure and answers 502 like every other s2s
        // outage (spec §6.8 semantics: unreachable upstream != our error).
        let apiBase: string;
        try {
          apiBase =
            parsedTarget.domain === config.server.domain
              ? `${config.server.public_base_url.replace(/\/+$/, "")}/.p2/core/`
              : await federation.apiBaseFor(parsedTarget.domain, parsedTarget.port);
        } catch (error) {
          if (error instanceof S2sError) {
            return c.json(
              { error: `could not resolve the redirect target's home server ${parsedTarget.domain}: ${error.message}` },
              502,
            );
          }
          throw error;
        }
        const location = `${apiBase}v1/idcert/actor/${encodeURIComponent(redirect.targetFid)}`;
        events.publish({ kind: "migration.redirect.followed", fid, targetFid: redirect.targetFid });
        return c.redirect(location, redirectStatus);
      }
    }
    const certs = actorCerts.list(fid);
    if (!certs || certs.length === 0) {
      return c.json({ error: "no certificates known for this actor" }, 404);
    }
    const result: CacheableIDCert[] = [];
    for (const cert of certs) {
      result.push(await cacheableIdCert(identity, cert));
    }
    return c.json(result);
  });

  // ——— §9.2 early revocation (v0.11.0) ——————————————————————————————
  // DELETE /idcert/:serialNumber — Cacophony-defined route (the spec mandates
  // the semantics but fixes no path; flagged in conformance.md). The serial is
  // the certificate's serial in DECIMAL — the same encoding the §4.6
  // completions and SessionRecord.idCertSerial use.
  //
  // Semantics, straight from §9.2:
  //   * revoking an ID-Cert is a sensitive action (§6.6: 401 challenge →
  //     X-P2-Sensitive-Solution → 403 on a rejected proof), EXCEPT
  //   * the actor MAY revoke the ID-Cert that currently authenticates the
  //     request (the current session's certificate) without the sensitive
  //     flow — terminating one's own session is a sign-out analog,
  //   * the server MUST revoke the session associated with the revoked
  //     ID-Cert — synchronously, so its HSAT answers 401 from now on,
  //   * the certificate is dead everywhere an invalidatedAt already matters:
  //     key-trial completions (POST /session/auth), X-P2-core-keytrial proofs
  //     (§12.2.1 redirects, §12.5 exports) all require a LIVE certificate,
  //   * GET /idcert/actor/{fid} serves it with invalidatedAt, and the
  //     cacheSignature covers that value (§9.6) — a foreign server that
  //     cached the envelope keeps it only until its cacheNotValidAfter;
  //     the next fetch sees the revocation,
  //   * no CRL/OCSP — the spec explicitly does not require them.
  //
  // Local actors only (the certificates this server issued); a foreign actor
  // revokes at their home server. The server ID-Cert is out of reach of this
  // route (403 — rotating it is §9.3 operator key management, not an actor
  // action). Revoking someone ELSE'S certificate is indistinguishable from an
  // unknown serial (404 — no information leak about other actors' serials).
  // Repeating a revocation is idempotent (204 again).
  route.delete(`${CORE_BASE}/idcert/:serialNumber`, requireAuth(sessions, foreignSessions), async (c) => {
    const auth = c.get("auth");
    if (auth.origin === "foreign") {
      return c.json(
        { error: "ID-Certificates are revoked at the home server that issued them (spec §9.2)" },
        403,
      );
    }
    const serialParam = c.req.param("serialNumber")!.trim();
    if (!/^[0-9]+$/.test(serialParam)) {
      return c.json({ error: "the certificate serial must be its decimal serial number" }, 400);
    }
    let wanted: bigint;
    try {
      wanted = BigInt(serialParam);
    } catch {
      return c.json({ error: "the certificate serial must be its decimal serial number" }, 400);
    }

    // The server's own ID-Cert is public knowledge — answer precisely.
    if (BigInt(`0x${identity.certSerial}`) === wanted) {
      return c.json(
        { error: "the server ID-Cert cannot be revoked via this route — rotate the server key instead (spec §9.3)" },
        403,
      );
    }

    // Only the authenticated actor's own certificates are addressable; a
    // serial belonging to any other actor is the same 404 as an unknown one.
    const cert = actorCerts.list(auth.fid).find((entry) => BigInt(`0x${entry.serial}`) === wanted);
    if (!cert) {
      return c.json({ error: "no certificate with this serial exists for your actor" }, 404);
    }

    const internal = sessions.getInternal(auth.token);
    if (!internal) return c.json({ error: "invalid or revoked session token" }, 401);
    // The sign-out analog: revoking the certificate that authenticates THIS
    // request needs no sensitive proof (§9.2 exception). Exact hex compare —
    // the session's bound serial and the registry serial are both stored hex.
    const isCurrentSessionCert = internal.currentCertSerial === cert.serial;

    if (!isCurrentSessionCert) {
      // Any OTHER certificate of the actor: full §6.6 sensitive-action gate.
      const solution = c.req.header("X-P2-Sensitive-Solution");
      if (solution === undefined) {
        const challenge = sensitive.issueChallenge(auth.fid, auth.token);
        return c.json(
          {
            type: "sensitive_action_required",
            nonce: challenge.nonce,
            max_auth_age: challenge.max_auth_age,
          },
          401,
        );
      }
      const verdict = await sensitive.validate(solution, auth.fid, auth.token);
      if (!verdict.ok) {
        return c.json({ error: `sensitive action proof rejected: ${verdict.error}` }, 403);
      }
    }

    // The revocation itself: idempotent flip, then the synchronous revocation
    // of every session this certificate authenticates (§9.2 MUST).
    actorCerts.invalidateBySerial(auth.fid, cert.serial);
    const revokedSessions = sessions.revokeByCertSerial(auth.fid, cert.serial);
    events.publish({
      kind: "idcert.revoked",
      fid: auth.fid,
      serial: cert.serial,
      sessionId: cert.sessionId,
      revokedSessions,
    });
    return c.body(null, 204);
  });

  // --- Key trials (spec §4.6 + §6.8) ----------------------------------------
  // GET /session/auth issues a challenge string; the actor validates it
  // (context + requesting_server == this server's FQDN) and signs the entire
  // JCS string with their private identity key. POST /session/auth completes
  // the trial: we fetch + verify the actor's ID-Cert chain from their home
  // server (outbound s2s, §6.8 steps 8-10) and mint an FSAT. Local actors
  // use the witnessed OIDC flow instead (§6.7) — 400 for them here.
  route.get(`${CORE_BASE}/session/auth`, (c) => {
    const expires = Math.floor(Date.now() / 1000) + config.auth.keytrial_ttl_s;
    const challenge: Record<string, string | number> = {
      context: KEYTRIAL_CONTEXT,
      requesting_server: config.server.domain,
      nonce: asciiNonce(48),
      expires,
    };
    const trial = jcsSerialize(challenge);
    keyTrials.create(trial, expires);
    return c.json({ trial, expires: String(expires) });
  });

  route.post(`${CORE_BASE}/session/auth`, async (c) => {
    const body = (await c.req.json().catch(() => null)) as
      | { signature?: unknown; fid?: unknown; serialNumber?: unknown }
      | null;
    // Type-validate every field BEFORE touching it (a non-string fid used to
    // be a 500 TypeError) and before any other work happens.
    if (
      !body ||
      typeof body.signature !== "string" ||
      body.signature.length === 0 ||
      typeof body.fid !== "string" ||
      body.fid.length === 0 ||
      (typeof body.serialNumber !== "number" && typeof body.serialNumber !== "string") ||
      Number.isNaN(Number(body.serialNumber))
    ) {
      return c.json(
        { error: "body must be { signature: string, fid: string, serialNumber: number|string }" },
        400,
      );
    }
    const fid = body.fid.toLowerCase();
    const parsedFid = parseFid(fid);
    if (!parsedFid) return c.json({ error: "malformed federation ID" }, 400);

    // The signature is 64 raw Ed25519 bytes: hex (128 chars) or base64.
    let signature: Buffer;
    if (/^[0-9a-fA-F]{128}$/.test(body.signature)) {
      signature = Buffer.from(body.signature, "hex");
    } else {
      try {
        signature = Buffer.from(body.signature, "base64");
      } catch {
        signature = Buffer.alloc(0);
      }
    }
    if (signature.length !== 64) {
      return c.json({ error: "signature must be 64 bytes of Ed25519, hex or base64 encoded" }, 400);
    }
    let wantedSerial: bigint;
    try {
      wantedSerial = BigInt(String(body.serialNumber));
    } catch {
      return c.json({ error: "serialNumber must be an integer (decimal)" }, 400);
    }

    // v0.7.0 (spec §12.2.1): LOCAL actors complete key trials here too —
    // the migration flows (POST /migration/redirect, and later GET /data)
    // authenticate the actor's control of their identity KEYS, which an
    // HSAT alone does not prove. The verification target is the ID-Cert this
    // server itself issued; the completion is recorded in the §4.6
    // transparency registry exactly like a foreign one, and NO session token
    // is minted — the recorded completion is the artifact the actor
    // re-presents via the X-P2-core-keytrial header.
    if (parsedFid.domain === config.server.domain) {
      // v0.7.1: the certificate must not only be non-invalidated but also
      // INSIDE its validity window — an expired cert proves nothing.
      const localCert = actorCerts.list(fid).find(
        (cert) =>
          cert.invalidatedAt === undefined &&
          certIsCurrentlyValid(cert.pem) &&
          BigInt(`0x${cert.serial}`) === wantedSerial,
      );
      if (!localCert) {
        return c.json(
          { error: "no valid, non-invalidated, unexpired ID-Cert with this serial exists for this local actor" },
          403,
        );
      }
      const localNow = Math.floor(Date.now() / 1000);
      let localMatched: KeyTrialEntry | null = null;
      for (const entry of keyTrials.outstanding(localNow)) {
        const solved = nodeVerify(null, Buffer.from(entry.trial, "utf8"), new X509Certificate(localCert.pem).publicKey, signature);
        if (solved) {
          localMatched = entry;
          break;
        }
      }
      if (!localMatched) {
        return c.json(
          { error: "signature does not solve any outstanding, unexpired, still-unused challenge string" },
          403,
        );
      }
      keyTrials.addCompletion(localMatched.trial, { fid, serialNumber: Number(wantedSerial), signature: toHex(signature) });
      events.publish({ kind: "keytrial.completed.local", fid, serialNumber: Number(wantedSerial) });
      return c.json({ trial: localMatched.trial, expires: String(localMatched.expires) }, 200);
    }

    // Gate the outbound s2s work on a locally-checkable precondition FIRST:
    // unless at least one unexpired, still-unused key trial is outstanding,
    // no completion can possibly succeed — so no network request is made.
    // Without this, any caller could point discovery + cert fetches at
    // arbitrary hosts (SSRF amplifier) with a single unauthenticated POST.
    const nowBeforeFetch = Math.floor(Date.now() / 1000);
    const hasOutstandingTrial = keyTrials.anyOutstanding(nowBeforeFetch);
    if (!hasOutstandingTrial) {
      return c.json(
        { error: "signature does not solve any outstanding, unexpired, still-unused challenge string" },
        403,
      );
    }

    // §6.8 steps 8-10: fetch the actor's ID-Cert from their home server and
    // verify it fully (chain, pDN, validity, cache envelope, §9.7.1).
    // (Named `foreignCerts` — the route-level `actorCerts` map of locally
    // issued certs stays reachable for the §12.2.1 local branch above.)
    let foreignCerts: ForeignActorCert[];
    try {
      foreignCerts = await federation.getActorCerts(fid);
    } catch (error) {
      if (error instanceof S2sError) {
        // Unreachable foreign server: not the actor's fault, and not a
        // decision about their identity — 502. Verification failures
        // (wrong DCs, bad chain, forged cache envelope): 403.
        const status = error.kind === "unreachable" ? 502 : 403;
        return c.json({ error: `foreign home server for ${parsedFid.domain}: ${error.message}` }, status);
      }
      throw error;
    }
    const cert = foreignCerts.find((candidate) => BigInt(candidate.serialDecimal) === wantedSerial);
    if (!cert) {
      return c.json(
        { error: "no valid, non-invalidated ID-Cert with this serial exists on the actor's home server" },
        403,
      );
    }

    // Identify which outstanding challenge string this signature solves:
    // verify it against every unexpired, still-unused trial we issued (§4.6).
    // The trial strings are unique, so exactly one can match — replaying a
    // completed trial is impossible because completed trials are skipped.
    const now = Math.floor(Date.now() / 1000);
    let matched: KeyTrialEntry | null = null;
    for (const entry of keyTrials.outstanding(now)) {
      const solved = nodeVerify(null, Buffer.from(entry.trial, "utf8"), cert.cert.publicKey, signature);
      if (solved) {
        matched = entry;
        break;
      }
    }
    if (!matched) {
      return c.json(
        { error: "signature does not solve any outstanding, unexpired, still-unused challenge string" },
        403,
      );
    }

    // Mint the FSAT (spec §6.8: generate token, hash and store it). The
    // session.created event is published by ForeignSessionStore.createSession
    // itself — publishing it here as well duplicated the event.
    const minted = foreignSessions.createSession(fid, cert.sessionId, cert.serialDecimal);
    keyTrials.addCompletion(matched.trial, { fid, serialNumber: Number(wantedSerial), signature: toHex(signature) });
    return c.json({ fsat: minted.token, session: minted.record }, 200);
  });

  // Transparency registry (spec §4.6): completed trials become public once
  // their expiry has passed, scoped to the completing actor's FID.
  route.get(`${CORE_BASE}/keytrial/:fid`, (c) => {
    const fid = c.req.param("fid")!.toLowerCase();
    if (!parseFid(fid)) return c.json({ error: "malformed federation ID" }, 400);
    const now = Math.floor(Date.now() / 1000);
    const result = keyTrials.completedByFid(fid, now).map((entry) => ({
      keyTrial: { trial: entry.trial, expires: String(entry.expires) },
      keyTrialCompletion: entry.completions,
    }));
    if (result.length === 0) return c.body(null, 204);
    return c.json(result);
  });

  // --- Session management ----------------------------------------------------
  // HSAT sessions for home actors (§6.7); FSAT sessions for foreign actors
  // (§6.8). Both are opaque bearer tokens; the actor's domain decides which
  // store owns the session.
  route.get(`${CORE_BASE}/sessions`, requireAuth(sessions, foreignSessions), (c) => {
    const auth = c.get("auth");
    return c.json(
      auth.origin === "foreign"
        ? foreignSessions.listSessions(auth.fid)
        : sessions.listSessions(auth.fid),
    );
  });

  route.delete(`${CORE_BASE}/session`, requireAuth(sessions, foreignSessions), (c) => {
    const auth = c.get("auth");
    const ok =
      auth.origin === "foreign"
        ? foreignSessions.revokeCurrent(auth.token)
        : sessions.revokeCurrent(auth.token);
    return ok ? c.body(null, 204) : c.json({ error: "session not found" }, 404);
  });

  route.delete(`${CORE_BASE}/session/:sessionId`, requireAuth(sessions, foreignSessions), (c) => {
    const auth = c.get("auth");
    const sessionId = c.req.param("sessionId")!;
    const ok =
      sessions.revokeById(auth!.fid, sessionId) || foreignSessions.revokeById(auth!.fid, sessionId);
    return ok ? c.body(null, 204) : c.json({ error: "session not found" }, 404);
  });

  return route;
}
