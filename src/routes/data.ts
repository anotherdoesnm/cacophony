// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import { createHash } from "node:crypto";
import type { CacophonyConfig } from "../config.js";
import type { SessionStore } from "../sessions/store.js";
import type { ForeignSessionStore } from "../sessions/foreign.js";
import { requireAuth } from "../sessions/auth.js";
import type { EventBus } from "../events/bus.js";
import type { Store } from "../storage/db.js";
import type { ActorCertStore, KeyTrialStore } from "../idcert/registry.js";
import { certIsCurrentlyValid } from "../idcert/registry.js";
import type { RawrStore } from "../rawr/store.js";
import type { SensitiveGate } from "./core.js";
import {
  buildExportArchive,
  parseImportArchive,
  P2ImportError,
  stripKnownExtension,
  type ImportedResource,
} from "../migration/p2export.js";

const CORE_BASE = "/.p2/core/v1";

// Reuses the migration route's normalized X-P2-core-keytrial entry shape.
interface PresentedTrial {
  signature: string;
  fid: string;
  serialNumber: number;
}

/**
 * Data export/import routes (spec §12.5 + §12.7, v0.9.0).
 *
 *   GET  /.p2/core/v1/data          — export the actor's data as a §12.7
 *                                     tar.gz. Bearer HSAT + X-P2-core-keytrial
 *                                     (server-RECORDED, unexpired completion
 *                                     bound to the actor's live ID-Cert — the
 *                                     same gate as POST /migration/redirect).
 *                                     Missing header -> 401; an invalid
 *                                     completion (not recorded, expired,
 *                                     someone else's, superseded/expired
 *                                     certificate) -> 403.
 *   POST /.p2/core/v1/migration/data — import a P2Export archive for the
 *                                     CURRENT local actor. A sensitive action
 *                                     (§6.6): 401 challenge, proof in
 *                                     X-P2-Sensitive-Solution, 403 on
 *                                     rejection. 202 on success.
 *
 * Export is synchronous — the 204 + Retry-After variant of the OpenAPI never
 * happens; the archive is assembled in-memory and returned in one response.
 *
 * Import is all-or-nothing: every validation (structure, conflicts, quota)
 * happens BEFORE the first write; the row inserts run in one SQLite
 * transaction, so a failure anywhere leaves no partial import behind.
 * Re-importing the same archive is idempotent: RIDs the importer already owns
 * with identical content are skipped; a same-RID with different content is a
 * 409; a RID owned by another actor is the ambiguous 404 of §7.3.1.
 *
 * v0.9.1 hardening: the conflict comparison hashes the candidate content
 * WITHOUT writing the blob first (a 409 must not leave an orphan file), a
 * rolled-back transaction unlinks the blobs this import created, RID length
 * follows config.rawr.max_rid_chars, the archive is bounded by
 * config.migration.* (body bytes, file count, unpacked bytes) and the export
 * response is no-store.
 */
export function dataRoute(options: {
  config: CacophonyConfig;
  store: Store;
  sessions: SessionStore;
  foreignSessions: ForeignSessionStore;
  actorCerts: ActorCertStore;
  keyTrials: KeyTrialStore;
  rawr: RawrStore;
  events: EventBus;
  sensitive: SensitiveGate;
}): Hono {
  const route = new Hono();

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

  const recordedCompletion = (presented: PresentedTrial): boolean =>
    options.keyTrials.hasRecordedCompletion(presented, Math.floor(Date.now() / 1000));

  const liveCertWithSerial = (fid: string, serialNumber: number): boolean =>
    options.actorCerts.list(fid).some(
      (cert) =>
        cert.invalidatedAt === undefined &&
        certIsCurrentlyValid(cert.pem) &&
        BigInt(`0x${cert.serial}`) === BigInt(serialNumber),
    );

  // ——— GET /data: the §12.7 export ————————————————————————————
  route.get(`${CORE_BASE}/data`, requireAuth(options.sessions, options.foreignSessions), (c) => {
    const auth = c.get("auth");
    // The completion must bind to a certificate THIS server issued and holds
    // (a local actor's export); a foreign actor exports at their home server.
    if (auth.origin === "foreign") {
      return c.json({ error: "export your data at your home server (spec §12.5)" }, 403);
    }
    const presented = parseKeyTrialHeader(c.req.header("X-P2-core-keytrial"));
    // A missing/empty header is "key possession not attempted" -> 401; a
    // present-but-rejected completion is a failed proof -> 403.
    if (presented === null) {
      return c.json({ error: "X-P2-core-keytrial with a completed key trial is required (spec §12.5)" }, 401);
    }
    const valid = presented.every(
      (entry) => entry.fid === auth.fid && recordedCompletion(entry) && liveCertWithSerial(entry.fid, entry.serialNumber),
    );
    if (!valid) {
      return c.json(
        {
          error:
            "X-P2-core-keytrial must present server-recorded, unexpired key trial completions over your live ID-Cert",
        },
        403,
      );
    }

    const resources = options.rawr
      .listMetaForExport(auth.fid)
      .map((meta) => ({ rid: meta.rid, bytes: options.rawr.blobBytes(meta.sha256), access: meta.access, contentType: meta.contentType }));
    const certsPem = options.actorCerts.list(auth.fid).map((cert) => cert.pem);
    const archive = buildExportArchive({ fid: auth.fid, resources, certsPem });
    options.events.publish({ kind: "migration.export.delivered", fid: auth.fid, resources: resources.length });
    return c.body(new Uint8Array(archive.body), 200, {
      "Content-Type": "application/gzip",
      "Content-Disposition": `attachment; filename="${archive.fileName}"`,
      // v0.9.1: a personal data export must never sit in a shared cache.
      "Cache-Control": "no-store, private",
    });
  });

  // ——— POST /migration/data: the §12.7 import ———————————————————
  route.post(`${CORE_BASE}/migration/data`, requireAuth(options.sessions, options.foreignSessions), async (c) => {
    const auth = c.get("auth");
    // Importing happens at the actor's NEW home server for their NEW local
    // account (§12.5 step 3) — a foreign session has nothing to import into.
    if (auth.origin === "foreign") {
      return c.json({ error: "import your data at your new home server's account (spec §12.5)" }, 403);
    }

    // §6.6: importing data into the actor's account is a sensitive action —
    // 401 challenge first, then the proof in X-P2-Sensitive-Solution.
    const solution = c.req.header("X-P2-Sensitive-Solution");
    if (solution === undefined) {
      const challenge = options.sensitive.issueChallenge(auth.fid, auth.token);
      return c.json(
        {
          type: "sensitive_action_required",
          nonce: challenge.nonce,
          max_auth_age: challenge.max_auth_age,
        },
        401,
      );
    }
    const verdict = await options.sensitive.validate(solution, auth.fid, auth.token);
    if (!verdict.ok) {
      return c.json({ error: `sensitive action proof rejected: ${verdict.error}` }, 403);
    }

    // Parse + validate the archive BEFORE any write. The import ceilings of
    // config.migration bound the gzip bomb surface (v0.9.1); since v0.10.1 the
    // body cap is enforced BEFORE the body is buffered: an honest
    // Content-Length over the cap answers 413 without reading a byte, and a
    // lying or absent Content-Length is capped while streaming, so the full
    // body never lands in memory.
    const bodyLimit = options.config.migration.import_max_body_bytes;
    const declaredLength = c.req.header("Content-Length");
    if (declaredLength !== undefined) {
      const declared = Number(declaredLength);
      if (Number.isFinite(declared) && declared > bodyLimit) {
        return c.json(
          { error: "the P2Export body exceeds the import size limit", reason: "TOO_LARGE" },
          413,
        );
      }
    }
    let body = Buffer.alloc(0);
    const rawBody = c.req.raw.body;
    if (rawBody !== null) {
      const reader = (rawBody as ReadableStream<Uint8Array>).getReader();
      const chunks: Buffer[] = [];
      let received = 0;
      let oversize = false;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value === undefined || value.byteLength === 0) continue;
          received += value.byteLength;
          if (received > bodyLimit) {
            oversize = true;
            break;
          }
          chunks.push(Buffer.from(value));
        }
      } finally {
        reader.releaseLock();
      }
      if (oversize) {
        // The answer is already decided — cancel the rest of the request
        // body instead of draining it.
        await rawBody.cancel().catch(() => undefined);
        return c.json(
          { error: "the P2Export body exceeds the import size limit", reason: "TOO_LARGE" },
          413,
        );
      }
      body = Buffer.concat(chunks);
    }
    let parsed;
    try {
      parsed = parseImportArchive(body, {
        maxFiles: options.config.migration.import_max_files,
        maxUnpackedBytes: options.config.migration.import_max_unpacked_bytes,
      });
    } catch (error) {
      if (error instanceof P2ImportError) {
        return c.json({ error: error.message }, error.status as 400 | 413);
      }
      throw error;
    }

    // Conflict resolution + quota, still before any write.
    const skipped: string[] = [];
    const toInsert: ImportedResource[] = [];
    let quotaNeeded = 0;
    for (const resource of parsed.resources) {
      // RID length follows config.rawr.max_rid_chars (default 128, v0.9.1);
      // the charset stays the conservative set the upload route enforces.
      if (resource.rid.length > options.config.rawr.max_rid_chars) {
        // A max-length RID exported with a known Content-Type got ".<ext>"
        // appended, pushing the file name past the cap; stripping it back is
        // the exact inverse and makes the export -> import roundtrip work
        // (v0.9.1). Names within the cap keep their extension as the RID —
        // the file name IS the resource ID (§12.7's example).
        const stripped = stripKnownExtension(resource.rid);
        if (stripped !== null && stripped.length <= options.config.rawr.max_rid_chars) {
          resource.rid = stripped;
        }
      }
      if (resource.rid.length > options.config.rawr.max_rid_chars || !/^[A-Za-z0-9._~@:+-]+$/.test(resource.rid)) {
        return c.json({ error: `rawr file name "${resource.rid}" is not a valid resource ID` }, 400);
      }
      const existing = options.rawr.peekResource(resource.rid);
      if (existing !== null) {
        if (existing.ownerFid !== auth.fid) {
          // Ambiguous on purpose (§7.3.1): never reveal who owns the RID.
          return c.json({ error: "RESOURCE_NOT_FOUND_OR_FORBIDDEN" }, 404);
        }
        // Hash-only comparison (v0.9.1): the 409 path must not have written
        // the blob file — a rejected import leaves no orphan behind.
        const sha = createHash("sha256").update(resource.bytes).digest("hex");
        if (sha === existing.sha256) {
          skipped.push(resource.rid); // idempotent re-import: row already exact
          continue;
        }
        return c.json({ error: "DUPLICATE_RID" }, 409);
      }
      toInsert.push(resource);
      quotaNeeded += resource.bytes.length;
    }
    const used = options.rawr.usedBytes(auth.fid);
    if (used + quotaNeeded > options.rawr.usage(auth.fid).limit) {
      return c.json(
        {
          reason: "TOO_LARGE",
          remainingStorageBytes: Math.max(0, options.rawr.usage(auth.fid).limit - used),
        },
        413,
      );
    }

    // Blobs first (content-addressed), then rows in ONE transaction — a
    // failure anywhere leaves no partial import. The blobs THIS import created
    // are tracked so a ROLLBACK can unlink its own orphans (v0.9.1).
    const createdBlobs: string[] = [];
    for (const resource of toInsert) {
      const { sha256, created } = options.rawr.ensureBlobTracked(resource.bytes);
      if (created) createdBlobs.push(sha256);
    }
    options.store.db.exec("BEGIN");
    try {
      for (const resource of toInsert) {
        const sha = options.rawr.ensureBlob(resource.bytes);
        options.rawr.importResourceRow(
          resource.rid,
          sha,
          resource.bytes.length,
          resource.access,
          auth.fid,
          resource.contentType,
        );
      }
      options.store.db.exec("COMMIT");
    } catch (error) {
      options.store.db.exec("ROLLBACK");
      // Unlink the blobs this import created IF the rollback left nothing
      // referencing them (content shared with a pre-existing row survives).
      options.rawr.releaseBlobs(createdBlobs);
      throw error;
    }

    for (const resource of toInsert) {
      options.events.publish({ kind: "resource.created", fid: auth.fid, rid: resource.rid, size: resource.bytes.length });
    }
    options.events.publish({
      kind: "migration.import.completed",
      fid: auth.fid,
      resources: toInsert.length,
      skipped: skipped.length,
    });
    console.log(
      `[migration] imported ${toInsert.length} resource(s) for ${auth.fid}` +
        (skipped.length > 0 ? `, skipped ${skipped.length} identical re-import(s)` : ""),
    );
    return c.body(null, 202, { "Content-Length": "0" });
  });

  return route;
}
