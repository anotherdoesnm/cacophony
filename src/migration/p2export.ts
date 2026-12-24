// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { gzipSync, gunzipSync } from "node:zlib";
import { randomInt } from "node:crypto";

/**
 * polyproto export/import archive (spec §12.5 + §12.7, v0.9.0).
 *
 * The P2Export format is a gzipped tarball named `export<20 random digits>-
 * <fid>` containing:
 *
 *   messages.p2mb              — JSON file with message batches (we have no
 *                                 message layer: always "[]")
 *   rawr/<rid>[.ext]            — every RawR resource owned by the actor
 *   rawr/access_properties.p2al — JSON array of {<file name>: access props}
 *   certs/<serial>.pem          — every stored actor ID-Cert (home server only)
 *   crypt_certs.p2epk           — JSON file with encrypted private key
 *                                 material (we store none: always "[]")
 *
 * Prose vs API-doc choices (fixated in docs/conformance.md):
 *  - Paths per the audited OpenAPI beta.13: GET /.p2/core/v1/data (export),
 *    POST /.p2/core/v1/migration/data (import). The current typespec composes
 *    BOTH under /migration/data — prose says only "documented in the API
 *    documentation"; we follow beta.13, which the audit already treats as the
 *    route authority.
 *  - P2Export is an empty/placeholder schema in the OpenAPI (served as
 *    application/json); the actual body is the tar.gz binary per prose — we
 *    serve/accept it with Content-Type application/gzip.
 *  - The file name in rawr/ IS the resource identifier on the target server
 *    (§12.7's example URI includes the .jxl extension). A known extension is
 *    appended to the RID on export only when the RID does not already end in
 *    one and the Content-Type maps to it; import never strips extensions.
 *  - access_properties.p2al keys are the full file names (as in the spec
 *    example), each entry carrying private/public/allowlist/denylist.
 */

/** Known Content-Type → file extension (§12.7: "extensions are only added if
 * they were known to the server"). Unknown types get no extension. */
const EXTENSION_BY_TYPE: Record<string, string> = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/gif": "gif",
  "image/webp": "webp",
  "image/jxl": "jxl",
  "image/avif": "avif",
  "image/svg+xml": "svg",
  "text/plain": "txt",
  "text/csv": "csv",
  "text/html": "html",
  "text/css": "css",
  "text/markdown": "md",
  "application/json": "json",
  "application/xml": "xml",
  "application/pdf": "pdf",
  "application/zip": "zip",
  "audio/mpeg": "mp3",
  "audio/ogg": "ogg",
  "video/mp4": "mp4",
  "video/webm": "webm",
};

/** Reverse map: a trailing extension in an imported file name reveals the
 * Content-Type for the imported resource (echoed on download + re-export). */
const TYPE_BY_EXTENSION: Record<string, string> = Object.fromEntries(
  Object.entries(EXTENSION_BY_TYPE).map(([type, ext]) => [ext, type]),
);

export function knownExtensions(): string[] {
  return Object.keys(TYPE_BY_EXTENSION);
}

/** rid → file name inside rawr/: append a known extension only when the RID
 * has no extension of its own and the stored Content-Type maps to one. */
export function rawrFileName(rid: string, contentType: string | undefined): string {
  if (contentType === undefined) return rid;
  const ext = EXTENSION_BY_TYPE[contentType.toLowerCase()];
  if (ext === undefined) return rid;
  if (knownExtensions().some((known) => rid.toLowerCase().endsWith(`.${known}`))) return rid;
  return `${rid}.${ext}`;
}

/** Content-Type of an imported rawr file, derived from its trailing known
 * extension (none if the extension is unknown). */
export function contentTypeForFileName(fileName: string): string | undefined {
  const match = /\.([a-z0-9]+)$/i.exec(fileName);
  if (!match) return undefined;
  return TYPE_BY_EXTENSION[match[1]!.toLowerCase()];
}

// ——— tar (USTAR) ————————————————————————————————————————————————

interface TarEntry {
  name: string;
  /** File data; undefined for directory entries. */
  data?: Buffer;
}

function octal(value: number, length: number): string {
  return value.toString(8).padStart(length - 1, "0");
}

function tarHeader(entry: TarEntry): Buffer {
  const header = Buffer.alloc(512, 0);
  const isDir = entry.data === undefined;
  header.write(entry.name.slice(0, 99), 0, 100, "utf8");
  header.write(octal(isDir ? 0o755 : 0o644, 8), 100, 8, "utf8"); // mode
  header.write(octal(0, 8), 108, 8, "utf8"); // uid
  header.write(octal(0, 8), 116, 8, "utf8"); // gid
  header.write(octal(entry.data?.length ?? 0, 12), 124, 12, "utf8"); // size
  header.write(octal(Math.floor(Date.now() / 1000), 12), 136, 12, "utf8"); // mtime
  header.write("        ", 148, 8, "utf8"); // checksum placeholder: spaces
  header.writeUInt8(isDir ? 0x35 : 0x30, 156); // typeflag: '5' dir, '0' file
  header.write("ustar", 257, 6, "utf8"); // magic + version
  header.write("00", 263, 2, "utf8");
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${octal(sum, 7)}\0`, 148, 8, "utf8"); // checksum, NUL-terminated
  return header;
}

/** Build a USTAR tarball from file/dir entries (name ≤ 99 bytes each). */
export function buildTar(entries: TarEntry[]): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    chunks.push(tarHeader(entry));
    if (entry.data !== undefined) {
      chunks.push(entry.data);
      const padding = (512 - (entry.data.length % 512)) % 512;
      if (padding > 0) chunks.push(Buffer.alloc(padding, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0)); // two zero blocks end the archive
  return Buffer.concat(chunks);
}

export interface ParsedTarEntry {
  name: string;
  type: "file" | "dir" | "other";
  data: Buffer;
}

/** Parse a USTAR tarball. Rejects GNU long-name ('L') and pax ('x') headers —
 * §12.7 archives are small, USTAR names suffice. */
export function parseTar(buf: Buffer): ParsedTarEntry[] {
  const entries: ParsedTarEntry[] = [];
  let offset = 0;
  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break; // end-of-archive block
    const name = header.toString("utf8", 0, 100).replace(/\0.*$/, "");
    const magic = header.toString("ascii", 257, 262);
    if (magic !== "ustar") throw new Error("not a USTAR tar archive (GNU/pax layouts are rejected)");
    const sizeField = header.toString("ascii", 124, 136).replace(/\0.*$/, "").trim();
    const size = parseInt(sizeField, 8);
    if (!Number.isFinite(size) || size < 0) throw new Error("malformed tar size field");
    const typeflag = String.fromCharCode(header[156]!);
    offset += 512;
    const data = Buffer.from(buf.subarray(offset, offset + size));
    if (data.length !== size) throw new Error("truncated tar entry data");
    offset += size + ((512 - (size % 512)) % 512);
    if (typeflag === "L" || typeflag === "x" || typeflag === "K") {
      throw new Error(`unsupported tar extension entry (typeflag ${typeflag})`);
    }
    if (name === "" || name === "." || name === "./") continue;
    entries.push({
      name,
      type: typeflag === "5" ? "dir" : typeflag === "0" || typeflag === "\0" ? "file" : "other",
      data,
    });
  }
  if (entries.length === 0) throw new Error("empty tar archive");
  return entries;
}

// ——— export ————————————————————————————————————————————————

export interface ExportResource {
  rid: string;
  bytes: Buffer;
  access: unknown;
  contentType?: string;
}

export interface ExportArchiveInput {
  fid: string;
  resources: ExportResource[];
  certsPem: string[];
}

/** Assemble the §12.7 archive: returns the file name and the tar.gz bytes. */
export function buildExportArchive(input: ExportArchiveInput): { fileName: string; body: Buffer } {
  const digits = Array.from({ length: 20 }, () => randomInt(0, 10)).join("");
  const fileName = `export${digits}-${input.fid}.tar.gz`;
  const entries: TarEntry[] = [
    { name: "messages.p2mb", data: Buffer.from("[]", "utf8") }, // no message layer yet
    { name: "rawr/", data: undefined },
  ];
  for (const resource of input.resources) {
    entries.push({ name: `rawr/${rawrFileName(resource.rid, resource.contentType)}`, data: resource.bytes });
  }
  // access_properties.p2al: array of single-key objects, keyed by FILE NAME.
  const accessProperties = input.resources.map((resource) => ({
    [rawrFileName(resource.rid, resource.contentType)]: resource.access,
  }));
  entries.push({ name: "rawr/access_properties.p2al", data: Buffer.from(JSON.stringify(accessProperties), "utf8") });
  entries.push({ name: "certs/", data: undefined });
  input.certsPem.forEach((pem, index) => {
    entries.push({ name: `certs/${index + 1}.pem`, data: Buffer.from(pem, "utf8") });
  });
  entries.push({ name: "crypt_certs.p2epk", data: Buffer.from("[]", "utf8") }); // no encrypted key material
  return { fileName, body: gzipSync(buildTar(entries)) };
}

// ——— import ————————————————————————————————————————————————

export class P2ImportError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly payload: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "P2ImportError";
  }
}

export interface ImportedResource {
  rid: string;
  bytes: Buffer;
  access: { private: boolean; public: boolean; allowlist?: string[]; denylist?: string[] };
  contentType?: string;
}

export interface ParsedImportArchive {
  /** messages.p2mb parsed — must be an array (we only accept empty ones). */
  messageBatches: unknown[];
  resources: ImportedResource[];
  /** Validated PEM certificates (not registered as issued — see conformance). */
  certsPem: string[];
}

function parseAccessProperties(raw: string): ImportedResource["access"] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== "object" || parsed === null) return null;
  const { private: isPrivate, public: isPublic, allowlist, denylist } = parsed as Record<string, unknown>;
  if (typeof isPrivate !== "boolean" || typeof isPublic !== "boolean") return null;
  const listOk = (value: unknown) => value === undefined || (Array.isArray(value) && value.every((e) => typeof e === "string"));
  if (!listOk(allowlist) || !listOk(denylist)) return null;
  return {
    private: isPrivate,
    public: isPublic,
    ...(Array.isArray(allowlist) ? { allowlist } : {}),
    ...(Array.isArray(denylist) ? { denylist } : {}),
  };
}

/** Parse + validate a §12.7 import archive. Throws P2ImportError (400/409/413
 * semantics decided by the route) on any contract violation. */
export function parseImportArchive(body: Buffer): ParsedImportArchive {
  if (body.length === 0) throw new P2ImportError("request body must be the P2Export tar.gz archive", 400);
  if (body[0] !== 0x1f || body[1] !== 0x8b) throw new P2ImportError("the P2Export body is not a gzip archive", 400);
  let tar: Buffer;
  try {
    tar = gunzipSync(body);
  } catch {
    throw new P2ImportError("the P2Export body is not a valid gzip stream", 400);
  }
  let entries: ParsedTarEntry[];
  try {
    entries = parseTar(tar);
  } catch (error) {
    throw new P2ImportError(`the P2Export body is not a valid tar archive: ${(error as Error).message}`, 400);
  }

  const files = new Map(entries.filter((e) => e.type === "file").map((e) => [e.name, e.data] as const));
  const file = (name: string): Buffer | undefined => files.get(name) ?? files.get(`./${name}`);

  // messages.p2mb: mandatory, JSON array. We have no message layer — only an
  // EMPTY batch list can be imported (§12.5: messages migrate via re-signing).
  const messagesBuf = file("messages.p2mb");
  if (messagesBuf === undefined) throw new P2ImportError("archive is missing messages.p2mb", 400);
  let messageBatches: unknown;
  try {
    messageBatches = JSON.parse(messagesBuf.toString("utf8"));
  } catch {
    throw new P2ImportError("messages.p2mb is not valid JSON", 400);
  }
  if (!Array.isArray(messageBatches)) throw new P2ImportError("messages.p2mb must be a JSON array", 400);
  if (messageBatches.length > 0) {
    throw new P2ImportError(
      "this server has no message layer and cannot import message batches (migrate them via §12.3 re-signing)",
      400,
    );
  }

  // crypt_certs.p2epk: optional (home-server export); must be JSON; we have
  // no encrypted-private-key storage, so a non-empty file is refused rather
  // than silently dropped.
  const p2epk = file("crypt_certs.p2epk");
  if (p2epk !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(p2epk.toString("utf8"));
    } catch {
      throw new P2ImportError("crypt_certs.p2epk is not valid JSON", 400);
    }
    if (!Array.isArray(parsed)) throw new P2ImportError("crypt_certs.p2epk must be a JSON array", 400);
    if (parsed.length > 0) {
      throw new P2ImportError("this server cannot import encrypted private key material (§9.8 storage)", 400);
    }
  }

  // certs/: every file must be a parsable PEM certificate. They are NOT
  // registered as issued certs — the new home server issues its own (see the
  // conformance audit); validating them keeps malformed archives out.
  const certsPem: string[] = [];
  for (const [name, data] of files) {
    if (!name.startsWith("certs/") || name === "certs/access_properties.p2al") continue;
    certsPem.push(data.toString("utf8"));
  }
  for (const pem of certsPem) {
    if (!/-----BEGIN CERTIFICATE-----/.test(pem)) {
      throw new P2ImportError("certs/ contains a file that is not a PEM certificate", 400);
    }
  }

  // rawr/: file name = resource ID on this server (extensions preserved).
  // Every content file needs an access_properties.p2al entry.
  const accessBuf = file("rawr/access_properties.p2al");
  let accessEntries: Array<Record<string, ImportedResource["access"]>> = [];
  if (accessBuf !== undefined) {
    try {
      accessEntries = JSON.parse(accessBuf.toString("utf8"));
    } catch {
      throw new P2ImportError("rawr/access_properties.p2al is not valid JSON", 400);
    }
    if (!Array.isArray(accessEntries)) {
      throw new P2ImportError("rawr/access_properties.p2al must be a JSON array", 400);
    }
  }
  const accessByFile = new Map<string, ImportedResource["access"]>();
  for (const entry of accessEntries) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new P2ImportError("access_properties.p2al entries must be objects", 400);
    }
    const keys = Object.keys(entry);
    if (keys.length !== 1) throw new P2ImportError("each access_properties.p2al entry must have exactly one key", 400);
    const access = parseAccessProperties(JSON.stringify(entry[keys[0]!]));
    if (access === null) {
      throw new P2ImportError(`access properties for ${keys[0]} are malformed`, 400);
    }
    if (accessByFile.has(keys[0]!)) {
      throw new P2ImportError(`access_properties.p2al has a duplicate entry for ${keys[0]}`, 400);
    }
    accessByFile.set(keys[0]!, access);
  }
  const resources: ImportedResource[] = [];
  for (const [name, data] of files) {
    if (!name.startsWith("rawr/") || name === "rawr/access_properties.p2al") continue;
    const fileName = name.slice("rawr/".length);
    if (fileName === "" || fileName.endsWith("/")) continue;
    const access = accessByFile.get(fileName);
    if (access === undefined) {
      throw new P2ImportError(`rawr/${fileName} has no entry in access_properties.p2al`, 400);
    }
    resources.push({ rid: fileName, bytes: data, access, contentType: contentTypeForFileName(fileName) });
  }
  return { messageBatches, resources, certsPem };
}
