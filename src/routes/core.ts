// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { CacophonyConfig } from "../config.js";
import type { ServerIdentity } from "../idcert/ca.js";
import { signBytes, toHex } from "../idcert/ca.js";
import { issueActorIdCert, CsrError } from "../idcert/issue.js";
import type { SessionStore } from "../sessions/store.js";
import { requireAuth } from "../sessions/auth.js";
import type { EventBus } from "../events/bus.js";
import { createHash } from "node:crypto";

const CORE_BASE = "/.p2/core/v1";

/**
 * Core API routes implemented in v0 (paths per polyproto.core-v1.0-beta.13.yaml):
 *   GET  /capabilities                  — extension advertisement (core entry only)
 *   GET  /contact                       — operator contact
 *   POST /idcert                        — issue actor ID-Cert from PKCS#10 CSR
 *   PUT  /idcert                        — renewal (v0: same as issue, TODO: same-key check)
 *   GET  /idcert/server                 — server ID-Cert as CacheableIDCert
 *   GET  /idcert/actor/:fid             — actor certificates as CacheableIDCert[]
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
  actorCerts: Map<string, Array<{ pem: string; serial: string; invalidatedAt?: number }>>,
): Hono {
  const route = new Hono();

  route.get(`${CORE_BASE}/capabilities`, (c) => {
    return c.json([
      {
        extension: { id: "core", version: "v1" },
        capabilities: [
          "/contact",
          "/capabilities",
          "/idcert",
          "/idcert/server",
          "/idcert/actor/{fid}",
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

  route.post(`${CORE_BASE}/idcert`, requireAuth(sessions), async (c) => {
    const auth = c.get("auth");
    const contentType = c.req.header("Content-Type") ?? "";
    const bodyText = await c.req.text();
    let csrPem = bodyText.trim();
    if (!csrPem.startsWith("-----BEGIN")) {
      // Accept raw base64 DER as a convenience; the spec says text/plain.
      try {
        const der = Buffer.from(csrPem, "base64");
        csrPem = ["-----BEGIN CERTIFICATE REQUEST-----", der.toString("base64"), "-----END CERTIFICATE REQUEST-----"].join("\n");
      } catch {
        return c.json({ error: "CSR must be PEM (text/plain) or base64 DER" }, 400);
      }
    }
    try {
      const issued = await issueActorIdCert(identity, csrPem, config.server.domain, {
        validityDays: config.identity.cert_validity_days,
      });
      const serialNum = issued.dn.fid;
      const list = actorCerts.get(serialNum) ?? [];
      list.push({ pem: issued.pem, serial: issued.serial });
      actorCerts.set(serialNum, list);
      sessions.markInitialIdCertIssued(auth.token, issued.serial);
      events.publish({
        kind: "idcert.issued",
        fid: auth.fid,
        serial: issued.serial,
        sessionId: auth.sessionId,
      });
      // 201 Created with { idCert } per the OpenAPI response schema.
      return c.json({ idCert: issued.pem }, 201);
    } catch (error) {
      if (error instanceof CsrError) {
        return c.json({ error: error.message }, 400);
      }
      throw error;
    }
  });

  route.put(`${CORE_BASE}/idcert`, requireAuth(sessions), async (c) => {
    // Renewal (spec §6.1.3): v0 re-issues with the same rules as initial
    // issuance. TODO: verify that the CSR key equals the current session key.
    const contentType = c.req.header("Content-Type") ?? "";
    void contentType;
    const bodyText = await c.req.text();
    let csrPem = bodyText.trim();
    if (!csrPem.startsWith("-----BEGIN")) {
      const der = Buffer.from(csrPem, "base64");
      csrPem = ["-----BEGIN CERTIFICATE REQUEST-----", der.toString("base64"), "-----END CERTIFICATE REQUEST-----"].join("\n");
    }
    const issued = await issueActorIdCert(identity, csrPem, config.server.domain, {
      validityDays: config.identity.cert_validity_days,
    });
    const list = actorCerts.get(issued.dn.fid) ?? [];
    list.push({ pem: issued.pem, serial: issued.serial });
    actorCerts.set(issued.dn.fid, list);
    return c.json({ idCert: issued.pem }, 200);
  });

  route.get(`${CORE_BASE}/idcert/server`, async (c) => {
    const now = Math.floor(Date.now() / 1000);
    const cacheNotValidBefore = now;
    const cacheNotValidAfter = now + 6 * 3600;
    // v0 cache evidence: Ed25519 over a canonical string of the cache entry
    // fields. TODO: align the exact canonicalization with spec §6.4.1.
    const canonical = `cacophony-cache-v1|${createHash("sha256").update(identity.certPem).digest("hex")}|${cacheNotValidBefore}|${cacheNotValidAfter}`;
    const signature = await signBytes(identity.privateKey, new TextEncoder().encode(canonical));
    return c.json({
      idCertPem: identity.certPem,
      cacheNotValidBefore,
      cacheNotValidAfter,
      cacheSignature: toHex(signature),
    });
  });

  route.get(`${CORE_BASE}/idcert/actor/:fid`, async (c) => {
    const fid = c.req.param("fid")!.toLowerCase();
    const list = actorCerts.get(fid) ?? [];
    const now = Math.floor(Date.now() / 1000);
    const cacheNotValidBefore = now;
    const cacheNotValidAfter = now + 6 * 3600;
    const result = [];
    for (const cert of list) {
      const canonical = `cacophony-cache-v1|${createHash("sha256").update(cert.pem).digest("hex")}|${cacheNotValidBefore}|${cacheNotValidAfter}`;
      const signature = await signBytes(identity.privateKey, new TextEncoder().encode(canonical));
      result.push({
        idCertPem: cert.pem,
        ...(cert.invalidatedAt !== undefined ? { invalidatedAt: cert.invalidatedAt } : {}),
        cacheNotValidBefore,
        cacheNotValidAfter,
        cacheSignature: toHex(signature),
      });
    }
    if (result.length === 0) {
      return c.json({ error: "no certificates known for this actor" }, 404);
    }
    return c.json(result);
  });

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

  // --- v0 dev-only login (replaced by the OIDC witnessed flow in M1) ---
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
      note: "dev-only token; OIDC witnessed authorization code flow lands in M1",
    });
  });

  return route;
}
