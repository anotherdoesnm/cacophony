// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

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
import type { EventBus } from "../events/bus.js";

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
 * Blob files live under <data>/blobs/<sha256>; metadata under
 * <data>/resources.json. Multiple RIDs referencing identical content share
 * one blob file (content addressing for free). Delete removes the blob when
 * its last RID reference disappears.
 */
export class RawrStore {
  private resources = new Map<string, ResourceMeta>();
  private metaPath: string;
  private blobsDir: string;

  constructor(
    dataDir: string,
    private config: { quotaBytes: number; maxRidChars: number },
    private events: EventBus,
  ) {
    this.blobsDir = join(dataDir, "blobs");
    this.metaPath = join(dataDir, "resources.json");
    mkdirSync(this.blobsDir, { recursive: true, mode: 0o700 });
    chmodSync(this.blobsDir, 0o700);
    if (existsSync(this.metaPath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.metaPath, "utf-8")) as ResourceMeta[];
        for (const meta of parsed) this.resources.set(meta.rid, meta);
      } catch (error) {
        console.error("[rawr] could not load resources.json:", error);
      }
    }
  }

  private persist(): void {
    const tmp = `${this.metaPath}.tmp`;
    writeFileSync(tmp, JSON.stringify(Array.from(this.resources.values())), { mode: 0o600 });
    renameSync(tmp, this.path());
    chmodSync(this.path(), 0o600);
  }

  private path(): string {
    return this.metaPath;
  }

  usedBytes(fid: string): number {
    let total = 0;
    for (const meta of this.resources.values()) {
      if (meta.ownerFid === fid) total += meta.size;
    }
    return total;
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
    const existing = this.resources.get(rid);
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

    const meta: ResourceMeta = {
      rid,
      sha256,
      size: body.length,
      ownerFid: fid,
      createdAt: Math.floor(Date.now() / 1000),
      access,
      ...(contentType ? { contentType } : {}),
    };
    this.resources.set(rid, meta);
    this.persist();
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
    const meta = this.resources.get(rid);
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
    const meta = this.resources.get(rid);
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
    const items: Array<{ info: ResourceInformation; size: number; createdAt: number }> = [];
    for (const meta of this.resources.values()) {
      if (meta.ownerFid !== fid) continue;
      items.push({ info: { resourceId: meta.rid, size: meta.size, access: meta.access }, size: meta.size, createdAt: meta.createdAt });
    }
    switch (sort) {
      case "SizeAsc":
        items.sort((a, b) => a.size - b.size);
        break;
      case "SizeDesc":
        items.sort((a, b) => b.size - a.size);
        break;
      case "NewestFirst":
        items.sort((a, b) => b.createdAt - a.createdAt);
        break;
      case "OldestFirst":
        items.sort((a, b) => a.createdAt - b.createdAt);
        break;
      default:
        break;
    }
    return items.slice(0, Math.max(0, limit)).map((entry) => entry.info);
  }

  modify(rid: string, fid: string, access: ResourceAccessProperties): void {
    const meta = this.resources.get(rid);
    if (!meta || meta.ownerFid !== fid) {
      throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
    }
    meta.access = access;
    this.persist();
    this.events.publish({ kind: "resource.modified", fid, rid });
  }

  delete(rid: string, fid: string): void {
    const meta = this.resources.get(rid);
    if (!meta || meta.ownerFid !== fid) {
      throw new RawrError("RESOURCE_NOT_FOUND_OR_FORBIDDEN", 404);
    }
    this.resources.delete(rid);
    this.persist();
    if (!Array.from(this.resources.values()).some((m) => m.sha256 === meta.sha256)) {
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
