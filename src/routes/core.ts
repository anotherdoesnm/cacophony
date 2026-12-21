// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import { X509Certificate } from "node:crypto";
import type { CacophonyConfig } from "../config.js";
import type { ServerIdentity } from "../idcert/ca.js";
import { serialDecimal, signBytes, toHex } from "../idcert/ca.js";
import { issueActorIdCert, CsrError } from "../idcert/issue.js";
import type { SessionStore } from "../sessions/store.js";
import { requireAuth } from "../sessions/auth.js";
import type { EventBus } from "../events/bus.js";
import { parseFid, type CacheableIDCert } from "../types.js";

const CORE_BASE = "/.p2/core/v1";

/** beta.15 §4.4: challenge strings are JCS-encoded JSON with this context. */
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

/** Nonce of ASCII printable characters excluding space (0x21-0x7E), beta.15 §4.3.1/§4.4. */
function asciiNonce(length: number): string {
  const alphabet =
    "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

interface ActorCertRecord {
  pem: string;
  serial: string;
  sessionId: string;
  invalidatedAt?: number;
}

/**
 * Build a CacheableIDCert per beta.15 §6.1.4: the cacheSignature is Ed25519
 * (hex) over "{decimalSerial} {cacheNotValidBefore} {cacheNotValidAfter}"
 * (plus " {invalidatedAt}" when present) — byte-for-byte the concatenation
 * polyproto-sdk's CacheableIdCert::verify computes. Timestamps are serialized
 * as JSON strings, matching the spec's "JSON type: String" table and the
 * SDK's u64_json_string serde helper (the beta.13 OpenAPI snapshot still says
 * integer; the prose and the reference implementation win).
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

/** Local registry entry for the §4.4 transparency route. */
interface KeyTrialEntry {
  trial: string;
  expires: number;
  completions: unknown[];
}

function pushCert(actorCerts: Map<string, ActorCertRecord[]>, fid: string, rec: ActorCertRecord): void {
  const list = actorCerts.get(fid);
  if (list) list.push(rec);
  else actorCerts.set(fid, [rec]);
}

/**
 * Core API routes implemented in v0 (paths per the beta.15-era OpenAPI plus
 * the beta.15 prose flow §4.2.2.2):
 *   GET  /capabilities                  — extension advertisement (§3.6)
 *   GET  /contact                       — operator contact
 *   POST /idcert, POST /idcert/generate — initial ID-Cert issuance (§4.2.2.2);
 *                                         second issuance on the same HSAT is a
 *                                         sensitive action (§4.3.1)
 *   PUT  /idcert                        — same-key renewal (§6.1.3)
 *   GET  /idcert/server                 — server ID-Cert as CacheableIDCert
 *   GET  /idcert/actor/:fid             — actor certificates as CacheableIDCert[]
 *   GET  /session/auth                  — key trial challenge string (§4.2.2.1, §4.4)
 *   POST /session/auth                  — key trial completion (foreign actors; s2s in M2)
 *   GET  /keytrial/:fid                 — transparency registry of completed trials (§4.4)
 *   GET  /sessions                      — session records of the authenticated actor
 *   DELETE /session                     — revoke the current session
 *   DELETE /session/:sessionId          — revoke another session
 *   POST /.p2/dev/login                 — v0 dev-only session minting (not in spec)
 */
export function coreRoute(
  config: CacophonyConfig,
  identity: ServerIdentity,
  sessions: SessionStore,
  events: EventBus,
  actorCerts: Map<string, ActorCertRecord[]>,
  keyTrials: Map<string, KeyTrialEntry>,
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
          "/session/auth",
          "/keytrial/{fid}",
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
    const internal = sessions.getInternal(auth.token);
    if (!internal) return c.json({ error: "invalid or revoked session token" }, 401);

    // beta.15 §4.2.2.2: each HSAT authorizes exactly one initial ID-Cert.
    // Once the allowance is consumed, additional issuance is a sensitive
    // action (§4.3.1): answer 401 with a challenge nonce.
    if (internal.initialIdCertIssued) {
      const solution = c.req.header("X-P2-Sensitive-Solution");
      if (solution !== undefined) {
        // v0 has no upstream IdP yet, so the OIDC ID token proof cannot be
        // validated; per §4.3.3 a failed validation MUST be rejected with 403.
        return c.json(
          { error: "sensitive action proof rejected: no upstream IdP configured in v0 (M1)" },
          403,
        );
      }
      return c.json(
        {
          type: "sensitive_action_required",
          nonce: asciiNonce(48),
          max_auth_age: 120,
        },
        401,
      );
    }

    const csrPem = await readCsrPem(c);
    if (!csrPem) return c.json({ error: "ID-CSR must be a PKCS#10 PEM (text/plain)" }, 400);
    try {
      const issued = await issueActorIdCert(identity, csrPem, config.server.domain, {
        validityDays: config.identity.cert_validity_days,
      });
      // Session IDs MUST be unique per actor while in use (beta.15 §6.1.1).
      const liveCollision = (actorCerts.get(issued.dn.fid) ?? []).some(
        (cert) => cert.sessionId === issued.dn.sessionId && cert.invalidatedAt === undefined,
      );
      if (liveCollision) {
        return c.json(
          { error: "session id is already in use by a live certificate of this actor" },
          400,
        );
      }
      const bound = sessions.bindInitialCert(auth.token, issued.dn.sessionId, issued.serial, issued.pem);
      if (!bound) {
        return c.json({ error: "initial ID-Cert allowance already consumed" }, 401);
      }
      pushCert(actorCerts, issued.dn.fid, {
        pem: issued.pem,
        serial: issued.serial,
        sessionId: issued.dn.sessionId,
      });
      events.publish({
        kind: "idcert.issued",
        fid: auth.fid,
        serial: issued.serial,
        sessionId: issued.dn.sessionId,
      });
      return c.json({ idCert: issued.pem }, 201);
    } catch (error) {
      // A rejected ID-CSR MUST NOT consume the allowance (beta.15 §4.2.1).
      if (error instanceof CsrError) {
        return c.json({ error: error.message }, 400);
      }
      throw error;
    }
  };

  // beta.15 prose (§4.2.2.2 diagram) uses POST /idcert/generate; the
  // beta.13-era OpenAPI snapshot uses POST /idcert. Serve both spellings.
  route.post(`${CORE_BASE}/idcert`, requireAuth(sessions), initialIssuanceHandler);
  route.post(`${CORE_BASE}/idcert/generate`, requireAuth(sessions), initialIssuanceHandler);

  route.put(`${CORE_BASE}/idcert`, requireAuth(sessions), async (c) => {
    const auth = c.get("auth");
    const internal = sessions.getInternal(auth.token);
    if (!internal) return c.json({ error: "invalid or revoked session token" }, 401);

    // beta.15 §6.1.3: renewal = new ID-Cert with the SAME session ID and the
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
      if (issued.dn.sessionId !== internal.sessionId) {
        return c.json(
          { error: "renewal requires the CSR session id to match the session's bound session id" },
          400,
        );
      }
      const currentSpki = new X509Certificate(internal.currentCertPem!).publicKey.export({
        type: "spki",
        format: "der",
      }) as Buffer;
      if (!Buffer.from(issued.spkiDer).equals(currentSpki)) {
        return c.json(
          { error: "renewal requires the same keying material as the current ID-Cert (beta.15 §6.1.3)" },
          400,
        );
      }
      // Supersede the session's previous certificates: no two valid certs for
      // one session id may exist concurrently (beta.15 §6.1.1).
      for (const cert of actorCerts.get(issued.dn.fid) ?? []) {
        if (cert.sessionId === issued.dn.sessionId && cert.invalidatedAt === undefined) {
          cert.invalidatedAt = Math.floor(Date.now() / 1000);
        }
      }
      pushCert(actorCerts, issued.dn.fid, {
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
    const certs = actorCerts.get(fid);
    if (!certs || certs.length === 0) {
      return c.json({ error: "no certificates known for this actor" }, 404);
    }
    const result: CacheableIDCert[] = [];
    for (const cert of certs) {
      result.push(await cacheableIdCert(identity, cert));
    }
    return c.json(result);
  });

  // --- Key trials (beta.15 §4.2.2.1 + §4.4) ---------------------------------
  // GET /session/auth issues a challenge string; the actor signs the entire
  // JCS string with their private identity key and would POST the completion
  // to POST /session/auth. Completing a trial against a FOREIGN actor
  // requires fetching + validating their ID-Cert chain from their home server
  // (outbound s2s, milestone M2) — v0 rejects foreign completions with 501 and
  // local completions with 400 (local actors authenticate via witnessed OIDC,
  // not the foreign-server flow).
  route.get(`${CORE_BASE}/session/auth`, (c) => {
    const expires = Math.floor(Date.now() / 1000) + 300;
    const challenge: Record<string, string | number> = {
      context: KEYTRIAL_CONTEXT,
      requesting_server: config.server.domain,
      nonce: asciiNonce(48),
      expires,
    };
    const trial = jcsSerialize(challenge);
    keyTrials.set(trial, { trial, expires, completions: [] });
    return c.json({ trial, expires: String(expires) });
  });

  route.post(`${CORE_BASE}/session/auth`, async (c) => {
    const body = (await c.req.json().catch(() => null)) as
      | { signature?: string; fid?: string; serialNumber?: number | string }
      | null;
    if (!body?.signature || !body.fid || body.serialNumber === undefined) {
      return c.json({ error: "body must be { signature, fid, serialNumber }" }, 400);
    }
    const parsedFid = parseFid(body.fid.toLowerCase());
    if (!parsedFid) return c.json({ error: "malformed federation ID" }, 400);
    if (parsedFid.domain === config.server.domain) {
      return c.json(
        { error: "local actors authenticate through the witnessed OIDC flow (beta.15 §4.2.2.2), not the foreign-server key trial" },
        400,
      );
    }
    return c.json(
      { error: "verifying foreign ID-Certs requires outbound s2s fetching (planned milestone)" },
      501,
    );
  });

  // Transparency registry (beta.15 §4.4): only completed trials whose
  // expiration has passed are fetchable.
  route.get(`${CORE_BASE}/keytrial/:fid`, (c) => {
    const fid = c.req.param("fid")!.toLowerCase();
    if (!parseFid(fid)) return c.json({ error: "malformed federation ID" }, 400);
    const now = Math.floor(Date.now() / 1000);
    const result = [];
    for (const entry of keyTrials.values()) {
      if (entry.expires >= now || entry.completions.length === 0) continue;
      result.push({ keyTrial: { trial: entry.trial, expires: String(entry.expires) }, keyTrialCompletion: entry.completions });
    }
    if (result.length === 0) return c.body(null, 204);
    return c.json(result);
  });

  // --- Session management ----------------------------------------------------
  route.get(`${CORE_BASE}/sessions`, requireAuth(sessions), (c) => {
    const auth = c.get("auth");
    return c.json(sessions.listSessions(auth.fid));
  });

  route.delete(`${CORE_BASE}/session`, requireAuth(sessions), (c) => {
    const auth = c.get("auth");
    sessions.revokeCurrent(auth.token);
    return c.body(null, 204);
  });

  route.delete(`${CORE_BASE}/session/:sessionId`, requireAuth(sessions), (c) => {
    const auth = c.get("auth");
    const sessionId = c.req.param("sessionId")!;
    const ok = sessions.revokeById(auth!.fid, sessionId);
    return ok ? c.body(null, 204) : c.json({ error: "session not found" }, 404);
  });

  // --- v0 dev-only login (replaced by the OIDC witnessed flow in M1) ----------
  route.post("/.p2/dev/login", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      fid?: string;
      clientHint?: string;
    };
    const fid = (body.fid ?? "").toLowerCase();
    if (!fid.endsWith(`@${config.server.domain}`)) {
      return c.json(
        { error: `dev login only serves local actors (@${config.server.domain})` },
        403,
      );
    }
    const { token, record } = sessions.createSession(fid, body.clientHint);
    return c.json({
      hsat: token,
      session: record,
      note: "dev-only token; the witnessed OIDC flow (beta.15 §4.2.2.2) lands in M1",
    });
  });

  return route;
}
