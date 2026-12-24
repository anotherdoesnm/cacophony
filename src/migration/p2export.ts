// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { gzipSync, gunzipSync } from "node:zlib";
import { randomInt } from "node:crypto";
import { X509Certificate } from "node:crypto";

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

/** v0.9.1: strip ONE known trailing extension (".jxl" etc) from an imported
 * file name — the exact inverse of the export-side append. Returns null when
 * the name ends in no known extension. Used ONLY when the full file name
 * exceeds the RID length cap (otherwise the file name IS the RID, per the
 * §12.7 example): a max-length RID with a known Content-Type must roundtrip. */
export function stripKnownExtension(fileName: string): string | null {
  for (const ext of knownExtensions()) {
    if (fileName.toLowerCase().endsWith(`.${ext}`)) {
      const stripped = fileName.slice(0, -(ext.length + 1));
      return stripped === "" ? null : stripped;
    }
  }
  return null;
}

// ——— tar (USTAR + long names) ———————————————————————————————————

interface TarEntry {
  name: string;
  /** File data; undefined for directory entries. */
  data?: Buffer;
}

function octal(value: number, length: number): string {
  return value.toString(8).padStart(length - 1, "0");
}

/** v0.9.1: a USTAR header's name field holds at most 100 bytes; RIDs may run
 * to config.rawr.max_rid_chars (default 128), so `rawr/<rid>.<ext>` can
 * reach ~133 bytes. Two escape hatches exist in the tar family:
 *  - USTAR prefix: split the path at a '/' into prefix (≤155) + name (≤100);
 *  - PAX extended header ('x' typeflag) carrying a `path` record, which
 *    every tar since ~1999 understands — used when no '/' split can carry
 *    the name (RID charsets have no inner '/').
 * We write prefix-split USTAR when possible and PAX otherwise; the reader
 * accepts BOTH plus GNU long-name ('L') headers, so archives made by the
 * system tar (gnu/pax/ustar formats) import cleanly. */

/** Longest usable '/' split for the USTAR prefix field, or null when the
 * tail after every split still exceeds 100 bytes (PAX needed). */
function ustarSplit(name: string): { prefix: string; name: string } | null {
  for (let i = name.length - 1; i > 0; i--) {
    if (name[i] !== "/") continue;
    const prefix = name.slice(0, i);
    const rest = name.slice(i + 1);
    if (rest === "") continue;
    if (Buffer.byteLength(prefix) > 155 || Buffer.byteLength(rest) > 100) continue;
    // First hit scanning from the end = longest valid prefix + shortest tail.
    return { prefix, name: rest };
  }
  return null;
}

/** One PAX record: "<len> <key>=<value>\n" where <len> counts every byte of
 * the record including the digits, the space and the newline. */
function paxRecord(key: string, value: string): string {
  const body = `${key}=${value}\n`;
  let len = body.length + 2;
  for (;;) {
    // <len> counts the digits, the space, and every byte of the body.
    const total = String(len).length + 1 + body.length;
    if (total === len) return `${len} ${body}`;
    len = total;
  }
}

type TarType = "file" | "dir" | "pax";

function tarHeader(name: string, size: number, type: TarType, prefix?: string): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name.slice(0, 100), 0, 100, "utf8"); // NUL padded by the zeroed buffer
  header.write(octal(type === "dir" ? 0o755 : 0o644, 8), 100, 8, "utf8"); // mode
  header.write(octal(0, 8), 108, 8, "utf8"); // uid
  header.write(octal(0, 8), 116, 8, "utf8"); // gid
  header.write(octal(size, 12), 124, 12, "utf8"); // size
  header.write(octal(Math.floor(Date.now() / 1000), 12), 136, 12, "utf8"); // mtime
  header.write("        ", 148, 8, "utf8"); // checksum placeholder: spaces
  header.writeUInt8(type === "dir" ? 0x35 : type === "pax" ? 0x78 : 0x30, 156); // typeflag
  header.write("ustar", 257, 6, "utf8"); // magic + version
  header.write("00", 263, 2, "utf8");
  if (prefix !== undefined && prefix !== "") header.write(prefix.slice(0, 155), 345, 155, "utf8");
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${octal(sum, 7)}\0`, 148, 8, "utf8"); // checksum, NUL-terminated
  return header;
}

const PAX_HEADER_NAME = "pax-header"; // name of the 'x' entries themselves

function paddedData(chunks: Buffer[], data: Buffer): void {
  chunks.push(data);
  const padding = (512 - (data.length % 512)) % 512;
  if (padding > 0) chunks.push(Buffer.alloc(padding, 0));
}

/** Build a USTAR/PAX tarball from file/dir entries of ANY name length. */
export function buildTar(entries: TarEntry[]): Buffer {
  const chunks: Buffer[] = [];
  for (const entry of entries) {
    const isDir = entry.data === undefined;
    const size = entry.data?.length ?? 0;
    if (Buffer.byteLength(entry.name) > 100) {
      const split = ustarSplit(entry.name);
      if (split !== null) {
        // USTAR prefix field carries the head of the path.
        chunks.push(tarHeader(split.name, size, isDir ? "dir" : "file", split.prefix));
      } else {
        // No '/' split can carry it: a PAX 'x' header with a `path` record
        // precedes the entry; the header's own name field is a stand-in
        // (readers replace it with the pax path).
        const record = paxRecord("path", entry.name);
        chunks.push(tarHeader(PAX_HEADER_NAME, Buffer.byteLength(record), "pax"));
        paddedData(chunks, Buffer.from(record, "utf8"));
        chunks.push(tarHeader(entry.name.slice(0, 100), size, isDir ? "dir" : "file"));
      }
    } else {
      chunks.push(tarHeader(entry.name, size, isDir ? "dir" : "file"));
    }
    if (entry.data !== undefined) paddedData(chunks, entry.data);
  }
  chunks.push(Buffer.alloc(1024, 0)); // two zero blocks end the archive
  return Buffer.concat(chunks);
}

export interface ParsedTarEntry {
  name: string;
  type: "file" | "dir" | "other";
  data: Buffer;
}

/** Parse a PAX record payload: repeated "<len> key=value\n" records. */
function parsePaxRecords(data: Buffer): Map<string, string> {
  const records = new Map<string, string>();
  let pos = 0;
  while (pos < data.length) {
    const space = data.indexOf(0x20, pos);
    if (space === -1) break;
    const len = parseInt(data.toString("ascii", pos, space), 10);
    if (!Number.isInteger(len) || len <= space - pos + 1 || pos + len > data.length) break;
    const record = data.toString("utf8", space + 1, pos + len);
    pos += len;
    const eq = record.indexOf("=");
    if (eq === -1) continue;
    records.set(record.slice(0, eq), record.slice(eq + 1).replace(/\n$/, ""));
  }
  return records;
}

/** Parse a USTAR-family tarball: plain names, the USTAR prefix field, GNU
 * long-name ('L') entries and PAX ('x') extended headers are all accepted —
 * v0.9.1, so archives written by the system tar (gnu/pax/ustar formats)
 * import too. */
export function parseTar(buf: Buffer): ParsedTarEntry[] {
  const entries: ParsedTarEntry[] = [];
  let offset = 0;
  let pendingPath: string | null = null; // from GNU 'L' or PAX 'path'
  let pendingSize: number | null = null; // from a PAX 'size' record
  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break; // end-of-archive block
    const rawName = header.toString("utf8", 0, 100).replace(/\0.*$/, "");
    const magic = header.toString("ascii", 257, 262);
    if (!magic.startsWith("ustar")) throw new Error("not a USTAR tar archive (v7 layout is rejected)");
    const sizeField = header.toString("ascii", 124, 136).replace(/\0.*$/, "").trim();
    const size = parseInt(sizeField, 8);
    if (!Number.isFinite(size) || size < 0) throw new Error("malformed tar size field");
    const typeflag = String.fromCharCode(header[156]!);
    const prefix = header.toString("utf8", 345, 500).replace(/\0.*$/, "");
    offset += 512;
    const data = Buffer.from(buf.subarray(offset, offset + size));
    if (data.length !== size) throw new Error("truncated tar entry data");
    offset += size + ((512 - (size % 512)) % 512);
    if (typeflag === "L") {
      // GNU long name: the payload IS the next entry's path.
      pendingPath = data.toString("utf8").replace(/\0.*$/, "");
      continue;
    }
    if (typeflag === "K") continue; // GNU long link name — irrelevant here
    if (typeflag === "x" || typeflag === "X") {
      // PAX extended header: describes the NEXT entry ('path', 'size', …).
      const records = parsePaxRecords(data);
      if (records.has("path")) pendingPath = records.get("path")!;
      if (records.has("size") && Number.isFinite(Number(records.get("size")))) {
        pendingSize = Number(records.get("size"));
      }
      continue;
    }
    if (typeflag === "g") continue; // PAX global header — ignored
    // The name of the entry that follows: long-name override > prefix+name > name.
    const name = pendingPath ?? (prefix !== "" ? `${prefix}/${rawName}` : rawName);
    const entrySize = pendingSize ?? size;
    // A PAX 'size' record replaces the payload length: re-slice the data.
    let entryData = data;
    if (entrySize !== size) {
      if (entrySize > data.length) throw new Error("pax size record exceeds the stored entry data");
      entryData = Buffer.from(buf.subarray(offset - size - ((512 - (size % 512)) % 512), offset - size - ((512 - (size % 512)) % 512) + entrySize));
    }
    pendingPath = null;
    pendingSize = null;
    if (name === "" || name === "." || name === "./") continue;
    entries.push({
      name,
      type: typeflag === "5" ? "dir" : typeflag === "0" || typeflag === "\0" ? "file" : "other",
      data: entryData,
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

/** v0.9.1: import ceilings — the gzip bomb / huge-archive guards. Enforced
 * by parseImportArchive on behalf of the route (config.migration.*). */
export interface ImportLimits {
  /** Max FILE entries in the unpacked archive. */
  maxFiles: number;
  /** Max total unpacked bytes across all entries. */
  maxUnpackedBytes: number;
}

/** Parse + validate a §12.7 import archive. Throws P2ImportError (400/413/409
 * semantics decided by the route) on any contract violation. */
export function parseImportArchive(body: Buffer, limits?: ImportLimits): ParsedImportArchive {
  if (body.length === 0) throw new P2ImportError("request body must be the P2Export tar.gz archive", 400);
  if (body[0] !== 0x1f || body[1] !== 0x8b) throw new P2ImportError("the P2Export body is not a gzip archive", 400);
  let tar: Buffer;
  try {
    // maxOutputLength bounds the decompression BEFORE the tar is parsed —
    // a small gzip stream cannot balloon the process (v0.9.1).
    tar = gunzipSync(body, limits === undefined ? undefined : { maxOutputLength: limits.maxUnpackedBytes });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ERR_BUFFER_TOO_LARGE") {
      throw new P2ImportError("the P2Export archive unpacks beyond the import size limit", 413);
    }
    throw new P2ImportError("the P2Export body is not a valid gzip stream", 400);
  }
  let entries: ParsedTarEntry[];
  try {
    entries = parseTar(tar);
  } catch (error) {
    throw new P2ImportError(`the P2Export body is not a valid tar archive: ${(error as Error).message}`, 400);
  }
  // File count + unpacked size ceilings (the decompressed size is checked in
  // full here even when maxOutputLength already bounded it).
  if (limits !== undefined) {
    const fileCount = entries.filter((e) => e.type === "file").length;
    const totalBytes = entries.reduce((sum, e) => sum + e.data.length, 0);
    if (fileCount > limits.maxFiles) {
      throw new P2ImportError(`the P2Export archive contains more than ${limits.maxFiles} files`, 413);
    }
    if (totalBytes > limits.maxUnpackedBytes) {
      throw new P2ImportError("the P2Export archive unpacks beyond the import size limit", 413);
    }
  }

  // System tar writes "./rawr/x"-style names — normalize once, up front.
  const files = new Map(
    entries
      .filter((e) => e.type === "file")
      .map((e) => [e.name.replace(/^\.\//, ""), e.data] as const),
  );
  const file = (name: string): Buffer | undefined => files.get(name);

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
    // v0.9.1: a real X.509 parse, not a BEGIN-marker regex — a file that
    // merely LOOKS like a PEM must not pass validation.
    try {
      new X509Certificate(pem);
    } catch {
      throw new P2ImportError("certs/ contains a file that is not a valid PEM certificate", 400);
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
