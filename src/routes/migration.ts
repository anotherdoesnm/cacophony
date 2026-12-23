// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { CacophonyConfig } from "../config.js";
import type { SessionStore } from "../sessions/store.js";
import type { ForeignSessionStore } from "../sessions/foreign.js";
import { requireAuth } from "../sessions/auth.js";
import type { EventBus } from "../events/bus.js";
import { parseFid } from "../types.js";
import { RedirectStore } from "../migration/redirects.js";
import { FederationClient, S2sError } from "../s2s/federation.js";

const CORE_BASE = "/.p2/core/v1";

/** Local registry entry for the §4.6 transparency route (shared shape with
 * core.ts — the key-trial map the completion route records into). */
interface KeyTrialEntry {
  trial: string;
  expires: number;
  completions: Array<{ fid: string; serialNumber: number; signature: string }>;
}

interface ActorCertRecord {
  pem: string;
  serial: string;
  sessionId: string;
  invalidatedAt?: number;
}

/** Normalized X-P2-core-keytrial entry (OpenAPI models.KeyTrialCompleted). */
interface PresentedTrial {
  signature: string; // hex, normalized from hex or base64
  fid: string;
  serialNumber: number;
}

/**
 * Identity-migration redirect routes (spec §12.2.1, v0.7.0):
 *   POST   /migration/redirect — the redirection SOURCE (a local actor, HSAT)
 *          asks this home server to redirect them to a target actor; the
 *          request must carry X-P2-core-keytrial completions proving control
 *          of the source's identity keys. 202 while the target still needs to
 *          confirm, 200 once both sides have (§12.2.1: "If both redirection
 *          source and target have confirmed the redirect" the server starts
 *          answering 307 for requests about the source).
 *   DELETE /migration/redirect?removeActorFid= — the source stops an
 *          in-progress or existing redirection toward that target.
 *   POST   /redirect/extern?redirectSourceFid= — the redirection TARGET
 *          confirms at the source's home server. Foreign targets authenticate
 *          with an FSAT (the §6.8 flow IS the "challenge string / completed
 *          challenge" leg of the prose sequence); local targets use their
 *          HSAT. Either leg may arrive first; the record is created by
 *          whichever side arrives first.
 *   DELETE /redirect/extern?redirectSourceFid= — the target withdraws its
 *          confirmation; the pending redirect is removed.
 *
 * Account migration is NOT a sensitive action (§12.1) — the key-trial proof
 * replaces the sensitive-action proof here.
 */
export function migrationRoute(
  config: CacophonyConfig,
  sessions: SessionStore,
  foreignSessions: ForeignSessionStore,
  redirects: RedirectStore,
  federation: FederationClient,
  events: EventBus,
  actorCerts: Map<string, ActorCertRecord[]>,
  keyTrials: Map<string, KeyTrialEntry>,
): Hono {
  const route = new Hono();

  /** Normalize a presented X-P2-core-keytrial array: every entry must be a
   * {signature, fid, serialNumber} object with the signature in hex or
   * base64 (64 raw Ed25519 bytes). */
  const parseKeyTrialHeader = (raw: string | undefined): PresentedTrial[] | null => {
    if (raw === undefined || raw.trim() === "") return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return null;
    }
    if (!Array.isArray(parsed) || parsed.length === 0) return null;
    const result: PresentedTrial[] = [];
    for (const entry of parsed) {
      if (typeof entry !== "object" || entry === null) return null;
      const { signature, fid, serialNumber } = entry as Record<string, unknown>;
      if (typeof signature !== "string" || typeof fid !== "string") return null;
      if (typeof serialNumber !== "number" && typeof serialNumber !== "string") return null;
      const serial = Number(serialNumber);
      if (!Number.isInteger(serial) || serial <= 0) return null;
      let hex: string;
      if (/^[0-9a-fA-F]{128}$/.test(signature)) {
        hex = signature.toLowerCase();
      } else {
        const bytes = Buffer.from(signature, "base64");
        if (bytes.length !== 64) return null;
        hex = bytes.toString("hex");
      }
      result.push({ signature: hex, fid: fid.toLowerCase(), serialNumber: serial });
    }
    return result;
  };

  /** A presented completion counts only if this server RECORDED it (the
   * completion route verified the signature against a live ID-Cert) and the
   * underlying trial has not expired (§12.4.2: "If this point in time is
   * after the expiry timestamp of the completed key trial, another key trial
   * needs to be performed"). */
  const recordedCompletion = (presented: PresentedTrial): boolean => {
    const now = Math.floor(Date.now() / 1000);
    for (const entry of keyTrials.values()) {
      if (entry.expires < now) continue;
      if (
        entry.completions.some(
          (completion) =>
            completion.fid === presented.fid &&
            completion.serialNumber === presented.serialNumber &&
            completion.signature === presented.signature,
        )
      ) {
        return true;
      }
    }
    return false;
  };

  /** §12.2.1: the actor requesting the redirect proves control of their
   * identity keys with a passed key trial over a CURRENTLY VALID ID-Cert.
   * Prose asks for "all keys with which the actor has sent messages with on
   * this server"; we store no messages, so the exact set is unknowable —
   * require a trial over at least one live ID-Cert of the actor (flagged in
   * the conformance audit). */
  const hasValidLocalCert = (fid: string): boolean =>
    (actorCerts.get(fid) ?? []).some((cert) => cert.invalidatedAt === undefined);

  route.post(`${CORE_BASE}/migration/redirect`, requireAuth(sessions, foreignSessions), async (c) => {
    const auth = c.get("auth");
    if (auth.origin === "foreign") {
      return c.json(
        { error: "the redirection source is a local actor of this home server (spec §12.2.1)" },
        403,
      );
    }
    const targetFid = (await c.req.text().catch(() => "")).trim().toLowerCase();
    const parsedTarget = parseFid(targetFid);
    if (!parsedTarget || targetFid === auth.fid) {
      return c.json({ error: "body must be the target actor's FID (text/plain), and not your own" }, 400);
    }

    // Key-trial gate: presented completions must be recorded + unexpired, and
    // belong to THIS actor. Without at least one, a stolen HSAT alone would
    // be enough to move the identity.
    const presented = parseKeyTrialHeader(c.req.header("X-P2-core-keytrial"));
    const valid = presented !== null && presented.every((entry) => entry.fid === auth.fid && recordedCompletion(entry));
    if (!valid) {
      return c.json(
        { error: "X-P2-core-keytrial must present server-recorded, unexpired key trial completions for your actor" },
        403,
      );
    }
    if (!hasValidLocalCert(auth.fid)) {
      return c.json({ error: "no valid ID-Cert on record for this actor — issue one before migrating" }, 400);
    }

    // §12.2.1: "Redirection targets MUST be valid actors, and their home
    // servers MUST be reachable when the redirect is being set up."
    const targetLocal = parsedTarget.domain === config.server.domain;
    if (targetLocal) {
      if (!hasValidLocalCert(targetFid)) {
        return c.json({ error: `the target actor ${targetFid} has no valid ID-Cert on this server` }, 400);
      }
    } else {
      try {
        const certs = await federation.getActorCerts(targetFid);
        if (certs.length === 0) {
          return c.json({ error: `the target actor ${targetFid} has no valid ID-Cert on their home server` }, 403);
        }
      } catch (error) {
        if (error instanceof S2sError) {
          const status = error.kind === "unreachable" ? 502 : 403;
          return c.json(
            { error: `could not verify the target actor ${targetFid} at their home server: ${error.message}` },
            status,
          );
        }
        throw error;
      }
    }

    // A new request (re)points the source at a target — one redirect per
    // source, valid for exactly one target; the target confirmation resets.
    const existing = redirects.get(auth.fid);
    const targetWasConfirmed = existing?.targetFid === targetFid && existing.targetConfirmed;
    redirects.set(auth.fid, targetFid, true, targetWasConfirmed);
    const record = redirects.get(auth.fid)!;
    events.publish({ kind: "migration.redirect.requested", fid: auth.fid, targetFid });
    return c.json(
      {
        redirect: {
          sourceFid: record.sourceFid,
          targetFid: record.targetFid,
          sourceConfirmed: record.sourceConfirmed,
          targetConfirmed: record.targetConfirmed,
        },
        active: record.sourceConfirmed && record.targetConfirmed,
      },
      record.sourceConfirmed && record.targetConfirmed ? 200 : 202,
    );
  });

  route.delete(`${CORE_BASE}/migration/redirect`, requireAuth(sessions, foreignSessions), (c) => {
    const auth = c.get("auth");
    if (auth.origin === "foreign") {
      return c.json({ error: "the redirection source is a local actor of this home server (spec §12.2.1)" }, 403);
    }
    const targetFid = (c.req.query("removeActorFid") ?? "").trim().toLowerCase();
    if (!parseFid(targetFid)) {
      return c.json({ error: "removeActorFid must be the target actor's FID" }, 400);
    }
    const existing = redirects.get(auth.fid);
    if (!existing || existing.targetFid !== targetFid) {
      return c.json({ error: `no redirect from ${auth.fid} to ${targetFid} exists` }, 404);
    }
    redirects.remove(auth.fid);
    events.publish({ kind: "migration.redirect.removed", fid: auth.fid, targetFid });
    return c.body(null, 204);
  });

  route.post(`${CORE_BASE}/redirect/extern`, requireAuth(sessions, foreignSessions), (c) => {
    const auth = c.get("auth");
    const sourceFid = (c.req.query("redirectSourceFid") ?? "").trim().toLowerCase();
    const parsedSource = parseFid(sourceFid);
    if (!parsedSource) {
      return c.json({ error: "redirectSourceFid must be the redirection source actor's FID" }, 400);
    }
    if (parsedSource.domain !== config.server.domain) {
      return c.json({ error: "the redirection source must be an actor of THIS home server (spec §12.2.1)" }, 400);
    }
    if (sourceFid === auth.fid) {
      return c.json({ error: "a redirect needs a source and a target — the target cannot be the source" }, 400);
    }
    const existing = redirects.get(sourceFid);
    if (existing && existing.targetFid !== auth.fid) {
      return c.json(
        {
          error: `a redirect for ${sourceFid} is already pending toward ${existing.targetFid} — the source must remove it first (one target per redirect)`,
        },
        403,
      );
    }
    // Either leg may arrive first (prose sequence: "These steps may be done
    // in any order"). The target is whoever authenticates here — a foreign
    // actor with an FSAT (the §6.8 challenge leg) or a local actor with an
    // HSAT.
    redirects.set(sourceFid, auth.fid, existing?.sourceConfirmed ?? false, true);
    const record = redirects.get(sourceFid)!;
    events.publish({ kind: "migration.redirect.extern.confirmed", fid: auth.fid, sourceFid });
    return c.json(
      {
        redirect: {
          sourceFid: record.sourceFid,
          targetFid: record.targetFid,
          sourceConfirmed: record.sourceConfirmed,
          targetConfirmed: record.targetConfirmed,
        },
        active: record.sourceConfirmed && record.targetConfirmed,
      },
      record.sourceConfirmed && record.targetConfirmed ? 200 : 202,
    );
  });

  route.delete(`${CORE_BASE}/redirect/extern`, requireAuth(sessions, foreignSessions), (c) => {
    const auth = c.get("auth");
    const sourceFid = (c.req.query("redirectSourceFid") ?? "").trim().toLowerCase();
    if (!parseFid(sourceFid)) {
      return c.json({ error: "redirectSourceFid must be the redirection source actor's FID" }, 400);
    }
    const existing = redirects.get(sourceFid);
    if (!existing || existing.targetFid !== auth.fid) {
      return c.json({ error: `no redirect from ${sourceFid} to ${auth.fid} exists` }, 404);
    }
    redirects.remove(sourceFid);
    events.publish({ kind: "migration.redirect.extern.withdrawn", fid: auth.fid, sourceFid });
    return c.json({ removed: true }, 200);
  });

  return route;
}
