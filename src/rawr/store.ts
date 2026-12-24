// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import type { EventBus } from "../events/bus.js";
import type { Store } from "../storage/db.js";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  renameSync,
  unlinkSync,
  chmodSync,
} from "node:fs";
import { join } from "node:path";
import type { ResourceAccessProperties, ResourceInformation } from "../types.js";
import { parseFid } from "../types.js";

interface ResourceMeta {
  rid: string;
  sha256: string;
  size: number;
  ownerFid: string;
  createdAt: number;
  access: ResourceAccessProperties;
  /** Content-Type of the upload body, echoed on download. */
  contentType?: string;
}

export class RawrError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly payload: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "RawrError";
  }
}

/**
 * RawR store: content-addressed blob storage with client-chosen RIDs,
 * per-resource ACLs and per-actor quotas (polyproto-core §7.3.1).
 *
 * Blob files live under <data>/blobs/<sha256>; metadata in table `resources`
 * in data/cacophony.db (v0.6.0; resources.json is imported on first open).
 * Multiple RIDs referencing identical content share one blob file (content
 * addressing for free). Delete removes the blob when its last RID reference
 * disappears.
 */
export class RawrStore {
  private readonly db: Store;
  private blobsDir: string;

  constructor(
    db: Store,
    dataDir: string,
    private config: { quotaBytes: number; maxRidChars: number },
    private events: EventBus,
  ) {
    this.db = db;
    this.blobsDir = join(dataDir, "blobs");
    mkdirSync(this.blobsDir, { recursive: true, mode: 0o700 });
    chmodSync(this.blobsDir, 0o700);
  }

  private rowToMeta(row: Record<string, unknown>): ResourceMeta {
    const meta: ResourceMeta = {
      rid: String(row["rid"]),
      sha256: String(row["sha256"]),
      size: Number(row["size"]),
      ownerFid: String(row["owner_fid"]),
      createdAt: Number(row["created_at"]),
      access: JSON.parse(String(row["access"])) as ResourceAccessProperties,
    };
    const contentType = row["content_type"] as string | null;
    if (contentType !== null) meta.contentType = contentType;
    return meta;
  }

  usedBytes(fid: string): number {
    const row = this.db
      .prepare("SELECT COALESCE(SUM(size), 0) AS total FROM resources WHERE owner_fid = ?")
      .get(fid) as Record<string, unknown>;
    return Number(row["total"]);
  }

  usage(fid: string): { limit: number; used: number } {
    return { limit: this.config.quotaBytes, used: this.usedBytes(fid) };
  }

  private validateRid(rid: string): void {
    if (rid.length > this.config.maxRidChars) {
      throw new RawrError("RID_TOO_LONG", 414, {
        reason: "RID_TOO_LONG",
        charLimit: this.config.maxRidChars,
      });
    }
    // Conservative charset for v0; the spec leaves RID shape mostly open.
    if (!/^[A-Za-z0-9._~@:+-]+$/.test(rid)) {
      throw new RawrError("RID contains characters outside the allowed set", 400);
    }
  }

  upload(
    rid: string,
    body: Uint8Array,
    contentLength: string | undefined,
    access: ResourceAccessProperties,
    fid: string,
    contentType?: string,
  ): void {
    this.validateRid(rid);
    const existingRow = this.db.prepare("SELECT * FROM resources WHERE rid = ?").get(rid) as
      | Record<string, unknown>
      | undefined;
    const existing = existingRow !== undefined ? this.rowToMeta(existingRow) : null;
    if (existing) {
      if (existing.ownerFid !== fid) {
        // Ambiguous on purpose: never reveal other actors' resource IDs.
        throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
      }
      throw new RawrError("DUPLICATE_RID", 409);
    }
    if (contentLength === undefined || contentLength === "") {
      throw new RawrError("LENGTH_REQUIRED", 411);
    }
    const declared = Number(contentLength);
    if (!Number.isFinite(declared) || declared !== body.length) {
      // Honest length declaration is part of the RawR upload contract.
      throw new RawrError("declared Content-Length does not match the request body", 400);
    }
    const used = this.usedBytes(fid);
    if (used + body.length > this.config.quotaBytes) {
      throw new RawrError("TOO_LARGE", 413, {
        reason: "TOO_LARGE",
        remainingStorageBytes: Math.max(0, this.config.quotaBytes - used),
      });
    }

    const sha256 = createHash("sha256").update(body).digest("hex");
    const blobPath = join(this.blobsDir, sha256);
    if (!existsSync(blobPath)) {
      const tmp = `${blobPath}.tmp-${process.pid}-${Date.now()}`;
      writeFileSync(tmp, body, { mode: 0o600 });
      renameSync(tmp, blobPath);
      chmodSync(blobPath, 0o600);
    }

    this.db
      .prepare(
        `INSERT INTO resources (rid, sha256, size, owner_fid, created_at, access, content_type)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        rid,
        sha256,
        body.length,
        fid,
        Math.floor(Date.now() / 1000),
        JSON.stringify(access),
        contentType ?? null,
      );
    this.events.publish({ kind: "resource.created", fid, rid, size: body.length });
  }

  private isAllowed(meta: ResourceMeta, fid: string | null): boolean {
    if (meta.access.public) return true;
    if (!fid) return false;
    if (meta.ownerFid === fid) return true;

    const requesterDomain = parseFid(fid)?.domain;
    const deny = meta.access.denylist ?? [];
    for (const entry of deny) {
      if (entry === fid) return false;
      if (!entry.includes("@") && entry === requesterDomain) return false;
    }
    if (meta.access.private) {
      const allow = meta.access.allowlist ?? [];
      for (const entry of allow) {
        if (entry === fid) return true;
        // Bare domains in the allowlist grant access to whole instances.
        if (!entry.includes("@") && entry === requesterDomain) return true;
      }
      return false;
    }
    // Neither public nor private: treated as private (fail closed).
    return false;
  }

  /** Returns blob bytes, or throws a RawrError with the ambiguous 404. */
  read(rid: string, fid: string | null): { body: Buffer; meta: ResourceMeta } {
    const row = this.db.prepare("SELECT * FROM resources WHERE rid = ?").get(rid) as
      | Record<string, unknown>
      | undefined;
    const meta = row !== undefined ? this.rowToMeta(row) : null;
    // Ambiguous errors on purpose: 404 means "missing OR forbidden" so that
    // private resource existence does not leak (spec §7.3.1).
    if (!meta || !this.isAllowed(meta, fid)) {
      throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
    }
    const blobPath = join(this.blobsDir, meta.sha256);
    if (!existsSync(blobPath)) {
      throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
    }
    return { body: readFileSync(blobPath), meta };
  }

  info(rid: string, fid: string | null): ResourceInformation {
    const row = this.db.prepare("SELECT * FROM resources WHERE rid = ?").get(rid) as
      | Record<string, unknown>
      | undefined;
    const meta = row !== undefined ? this.rowToMeta(row) : null;
    if (!meta || !this.isAllowed(meta, fid)) {
      throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
    }
    return { resourceId: meta.rid, size: meta.size, access: meta.access };
  }

  list(
    fid: string,
    limit: number,
    sort?: "SizeAsc" | "SizeDesc" | "NewestFirst" | "OldestFirst",
  ): ResourceInformation[] {
    const order =
      sort === "SizeAsc" ? "size ASC" :
      sort === "SizeDesc" ? "size DESC" :
      sort === "NewestFirst" ? "created_at DESC" :
      sort === "OldestFirst" ? "created_at ASC" :
      "rid ASC";
    const rows = this.db
      .prepare(`SELECT * FROM resources WHERE owner_fid = ? ORDER BY ${order} LIMIT ?`)
      .all(fid, Math.max(0, limit)) as Array<Record<string, unknown>>;
    return rows.map((row) => {
      const meta = this.rowToMeta(row);
      return { resourceId: meta.rid, size: meta.size, access: meta.access };
    });
  }

  modify(rid: string, fid: string, access: ResourceAccessProperties): void {
    const row = this.db.prepare("SELECT * FROM resources WHERE rid = ? AND owner_fid = ?").get(rid, fid) as
      | Record<string, unknown>
      | undefined;
    if (row === undefined) {
      throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
    }
    this.db.prepare("UPDATE resources SET access = ? WHERE rid = ?").run(JSON.stringify(access), rid);
    this.events.publish({ kind: "resource.modified", fid, rid });
  }

  /** Account deletion (§12.2, v0.8.0): remove every resource ROW owned by the
   * deleting actor. Pure SQL — blob FILES are NOT unlinked here, because the
   * account route runs this inside a SQLite transaction and calls
   * releaseBlobs() after COMMIT (a rollback must never lose referenced
   * content). Publishes no events — the route owns the orchestration. */
  deleteAllForFid(fid: string): { rids: string[]; blobs: string[] } {
    const rows = this.db
      .prepare("SELECT * FROM resources WHERE owner_fid = ?")
      .all(fid) as Array<Record<string, unknown>>;
    const removedRids: string[] = [];
    const blobs = new Set<string>();
    for (const row of rows) {
      const meta = this.rowToMeta(row);
      this.db.prepare("DELETE FROM resources WHERE rid = ?").run(meta.rid);
      blobs.add(meta.sha256);
      removedRids.push(meta.rid);
    }
    return { rids: removedRids, blobs: [...blobs] };
  }

  /** Post-commit companion of deleteAllForFid: unlink blobs whose last RID
   * reference is gone (content shared with other owners survives). */
  releaseBlobs(shas: string[]): void {
    for (const sha256 of shas) {
      const remaining = this.db.prepare("SELECT rid FROM resources WHERE sha256 = ? LIMIT 1").get(sha256);
      if (remaining === undefined) {
        const blobPath = join(this.blobsDir, sha256);
        if (existsSync(blobPath)) unlinkSync(blobPath);
      }
    }
  }

  /** §12.5 export (v0.9.0): full metadata of every resource the actor owns —
   * RID, content hash, size, access properties and Content-Type — exactly
   * what the archive builder needs. Read-only. */
  listMetaForExport(fid: string): Array<{
    rid: string;
    sha256: string;
    size: number;
    access: ResourceAccessProperties;
    contentType?: string;
  }> {
    const rows = this.db.prepare("SELECT * FROM resources WHERE owner_fid = ? ORDER BY rid").all(fid) as Array<Record<string, unknown>>;
    return rows.map((row) => {
      const meta = this.rowToMeta(row);
      const result: { rid: string; sha256: string; size: number; access: ResourceAccessProperties; contentType?: string } = {
        rid: meta.rid,
        sha256: meta.sha256,
        size: meta.size,
        access: meta.access,
      };
      if (meta.contentType !== undefined) result.contentType = meta.contentType;
      return result;
    });
  }

  /** Read a raw blob by content hash — export streams the stored bytes. */
  blobBytes(sha256: string): Buffer {
    const blobPath = join(this.blobsDir, sha256);
    if (!existsSync(blobPath)) {
      throw new RawrError("blob file missing for a referenced resource", 500);
    }
    return readFileSync(blobPath);
  }

  /** §12.7 import (v0.9.0): existing row for a RID (any owner) — conflict
   * resolution is the route's job; this is a pure read. */
  peekResource(rid: string): { ownerFid: string; sha256: string; size: number } | null {
    const row = this.db.prepare("SELECT owner_fid, sha256, size FROM resources WHERE rid = ?").get(rid) as
      | Record<string, unknown>
      | undefined;
    if (row === undefined) return null;
    return { ownerFid: String(row["owner_fid"]), sha256: String(row["sha256"]), size: Number(row["size"]) };
  }

  /** §12.7 import: ensure the blob file exists (content-addressed, idempotent)
   * and return its sha256. Written BEFORE the import transaction — an orphan
   * blob on rollback is harmless because nothing references it. */
  ensureBlob(body: Uint8Array): string {
    return this.ensureBlobTracked(body).sha256;
  }

  /** §12.7 import (v0.9.1): like ensureBlob, but reports whether THIS call
   * created the blob file — a rolled-back import unlinks its own orphans via
   * releaseBlobs(), so a failed import leaves no stray files behind. */
  ensureBlobTracked(body: Uint8Array): { sha256: string; created: boolean } {
    const sha256 = createHash("sha256").update(body).digest("hex");
    const blobPath = join(this.blobsDir, sha256);
    if (existsSync(blobPath)) return { sha256, created: false };
    const tmp = `${blobPath}.tmp-${process.pid}-${Date.now()}`;
    writeFileSync(tmp, body, { mode: 0o600 });
    renameSync(tmp, blobPath);
    chmodSync(blobPath, 0o600);
    return { sha256, created: true };
  }

  /** §12.7 import: insert the resource row (no quota check, no event — the
   * import route validates upfront and owns the transaction + events). */
  importResourceRow(
    rid: string,
    sha256: string,
    size: number,
    access: ResourceAccessProperties,
    fid: string,
    contentType?: string,
  ): void {
    this.db
      .prepare(
        `INSERT INTO resources (rid, sha256, size, owner_fid, created_at, access, content_type)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(rid, sha256, size, fid, Math.floor(Date.now() / 1000), JSON.stringify(access), contentType ?? null);
  }

  delete(rid: string, fid: string): void {
    const row = this.db.prepare("SELECT * FROM resources WHERE rid = ? AND owner_fid = ?").get(rid, fid) as
      | Record<string, unknown>
      | undefined;
    if (row === undefined) {
      throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
    }
    const meta = this.rowToMeta(row);
    this.db.prepare("DELETE FROM resources WHERE rid = ?").run(rid);
    const remaining = this.db
      .prepare("SELECT rid FROM resources WHERE sha256 = ? LIMIT 1")
      .get(meta.sha256);
    if (remaining === undefined) {
      const blobPath = join(this.blobsDir, meta.sha256);
      if (existsSync(blobPath)) unlinkSync(blobPath);
    }
    this.events.publish({ kind: "resource.deleted", fid, rid });
  }
}

/** Parse the resourceAccessProperties query parameter (URL-encoded JSON). */
export function parseAccessProperties(raw: string | undefined): ResourceAccessProperties | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(decodeURIComponent(raw)) as Partial<ResourceAccessProperties>;
    if (typeof parsed.private !== "boolean" || typeof parsed.public !== "boolean") return null;
    return {
      private: parsed.private,
      public: parsed.public,
      allowlist: Array.isArray(parsed.allowlist) ? parsed.allowlist.map(String) : undefined,
      denylist: Array.isArray(parsed.denylist) ? parsed.denylist.map(String) : undefined,
    };
  } catch {
    return null;
  }
}
