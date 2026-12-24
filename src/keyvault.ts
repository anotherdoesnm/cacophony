// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { chmodSync, existsSync, openSync, closeSync, readFileSync, renameSync, statSync, writeSync, fsyncSync } from "node:fs";
import { dirname } from "node:path";
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";

/**
 * Encrypted-at-rest private key material (v0.10.0).
 *
 * `data/identity.json` (CA private key + server ID-Cert) and
 * `data/oidc_key.json` (OIDC provider signing key) used to sit on disk as
 * plaintext JWK JSON behind 0600 permissions. Since v0.10.0 they are stored in
 * a versioned envelope: AES-256-GCM over the JSON payload, key derived with
 * scrypt (salt + params in the envelope), AAD bound to the envelope format
 * version AND the file name, so a ciphertext swapped between files fails
 * authentication. Each file gets its own random salt and nonce.
 *
 * Envelope (the whole file is this JSON object):
 * {
 *   "format": "cacophony.keyvault.v1",
 *   "file":   "identity.json",            // AAD binding
 *   "kdf":    { "name": "scrypt", "n": 16384, "r": 8, "p": 1, "salt": "<hex>" },
 *   "cipher": { "name": "aes-256-gcm", "iv": "<hex>" },
 *   "ciphertext": "<hex, GCM tag appended>"
 * }
 *
 * The recorded scrypt parameters are VALIDATED and APPLIED on every decrypt
 * (v0.10.1): Node's crypto.scryptSync only recognises `N` (or `cost`), `r`
 * and `p` — a lowercase `n` is silently ignored and the default cost used,
 * so v0.10.0 accidentally worked only because its recorded n (16384) equals
 * Node's default. Since v0.10.1 the envelope params are the source of
 * truth: n must be a power of two in [1024, 2^22], r/p integers in
 * [1, 255], and 128*n*r must stay under a 32 MiB memory cap (Node's
 * documented scrypt maxmemory) — anything else is rejected as malformed,
 * and a param rewrite (valid but different) changes the derived key, so GCM
 * authentication fails.
 *
 * Passphrase resolution order (README documents this for operators):
 *   1. CACOPHONY_KEY_PASSPHRASE (set and non-empty — an EMPTY value is a
 *      hard error, not a silent fallback);
 *   2. CACOPHONY_KEY_PASSPHRASE_FILE — a regular file, mode 0600 (group/other
 *      bits set → hard error), one trailing newline tolerated, empty → error.
 * Neither present → null (the caller decides: fail closed, or the documented
 * development opt-out). Passphrases are never accepted on the command line
 * (argv leaks into `ps`); nothing passphrase-related is logged.
 */

export const ENVELOPE_FORMAT = "cacophony.keyvault.v1";

/** scrypt cost parameters — recorded in every envelope so future formats can change them. */
const SCRYPT = { n: 16384, r: 8, p: 1 } as const;
const SCRYPT_N_MIN = 1024; // 2^10
const SCRYPT_N_MAX = 1 << 22; // 2^22 (the 32 MiB memory cap below binds tighter)
const SCRYPT_MAX_MEMORY = 32 * 1024 * 1024; // the validated 128*n*r cap (Node's documented scrypt maxmemory)
// Explicit maxmem with headroom: OpenSSL's own accounting needs ~1.25x of
// 128*n*r (V-blocks on top), and Node's option is `maxmem` — `maxmemory`
// is silently IGNORED (same bug class as the lowercase `n`). Without the
// headroom, scryptSync throws a raw RangeError (not a KeyVaultError) for
// params the validation accepted. The cap above, not this option, is what
// bounds a crafted envelope: it runs before the KDF.
const SCRYPT_HEADROOM = 64 * 1024 * 1024;
const KEY_BYTES = 32; // AES-256
const SALT_BYTES = 32;
const IV_BYTES = 12; // GCM standard

export class KeyVaultError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeyVaultError";
  }
}

/** AAD for a file: binds the ciphertext to (format, file name). */
function aadFor(fileName: string): Buffer {
  return Buffer.from(`${ENVELOPE_FORMAT}:${fileName}`, "utf8");
}

/** Read + validate the operator passphrase from the environment. */
export function readPassphrase(env: NodeJS.ProcessEnv = process.env): string | null {
  const literal = env["CACOPHONY_KEY_PASSPHRASE"];
  if (literal !== undefined) {
    if (literal.length === 0) {
      throw new KeyVaultError("CACOPHONY_KEY_PASSPHRASE is set but empty — pass a real passphrase or unset it");
    }
    return literal;
  }
  const fileVar = env["CACOPHONY_KEY_PASSPHRASE_FILE"];
  if (fileVar !== undefined) {
    if (fileVar.length === 0) {
      throw new KeyVaultError("CACOPHONY_KEY_PASSPHRASE_FILE is set but empty — pass a real file path or unset it");
    }
    let mode: number;
    try {
      mode = statSync(fileVar).mode & 0o777;
    } catch {
      throw new KeyVaultError(`passphrase file ${fileVar} does not exist or is unreadable`);
    }
    if ((mode & 0o077) !== 0) {
      throw new KeyVaultError(`passphrase file ${fileVar} must be mode 0600 (found ${mode.toString(8)}) — refusing world/group-readable key material`);
    }
    const content = readFileSync(fileVar, "utf8");
    const passphrase = content.replace(/\r?\n$/, "");
    if (passphrase.length === 0) {
      throw new KeyVaultError(`passphrase file ${fileVar} is empty`);
    }
    return passphrase;
  }
  return null;
}

/** Atomic durable write: tmp file + fsync + rename + parent-dir fsync, 0600. */
function writeFileAtomic(path: string, data: string): void {
  const tmp = `${path}.tmp-${process.pid}-${Date.now()}`;
  const fd = openSync(tmp, "w", 0o600);
  try {
    writeSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, path);
  chmodSync(path, 0o600);
  const dirFd = openSync(dirname(path), "r");
  try {
    fsyncSync(dirFd);
  } finally {
    closeSync(dirFd);
  }
}

interface Envelope {
  format: string;
  file: string;
  kdf: { name: string; n: number; r: number; p: number; salt: string };
  cipher: { name: string; iv: string };
  ciphertext: string;
}

/** Encrypt a JSON-serializable payload into a v1 envelope (fresh salt + iv). */
export function encryptJson(payload: unknown, fileName: string, passphrase: string): string {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  // `N` (capital) is what Node's crypto.scrypt recognises — a lowercase `n`
  // is silently ignored (v0.10.1).
  const key = scryptSync(passphrase, salt, KEY_BYTES, { N: SCRYPT.n, r: SCRYPT.r, p: SCRYPT.p });
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aadFor(fileName));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(payload), "utf8")), cipher.final(), cipher.getAuthTag()]);
  const envelope: Envelope = {
    format: ENVELOPE_FORMAT,
    file: fileName,
    kdf: { name: "scrypt", ...SCRYPT, salt: salt.toString("hex") },
    cipher: { name: "aes-256-gcm", iv: iv.toString("hex") },
    ciphertext: ciphertext.toString("hex"),
  };
  return JSON.stringify(envelope, null, 2);
}

/**
 * Validate the envelope's recorded scrypt parameters and turn them into
 * Node option names (v0.10.1). A parameter that is missing, non-integer, out
 * of range, not a power of two (n), or whose 128*n*r allocation exceeds the
 * 32 MiB memory cap is rejected as malformed — never silently swapped for
 * the Node defaults.
 */
function scryptOptionsOf(fileName: string, kdf: Envelope["kdf"]): { N: number; r: number; p: number; maxmem: number } {
  const { n, r, p } = kdf;
  const invalid = () =>
    new KeyVaultError(`${fileName} envelope scrypt parameters are invalid (n=${String(n)}, r=${String(r)}, p=${String(p)})`);
  if (typeof n !== "number" || typeof r !== "number" || typeof p !== "number") {
    throw invalid();
  }
  if (!Number.isSafeInteger(n) || !Number.isSafeInteger(r) || !Number.isSafeInteger(p)) {
    throw invalid();
  }
  if (n < SCRYPT_N_MIN || n > SCRYPT_N_MAX || (n & (n - 1)) !== 0) {
    throw invalid();
  }
  if (r < 1 || r > 255 || p < 1 || p > 255) {
    throw invalid();
  }
  if (128 * n * r > SCRYPT_MAX_MEMORY) {
    throw invalid();
  }
  return { N: n, r, p, maxmem: SCRYPT_HEADROOM };
}

/** Decrypt a v1 envelope file back into its parsed payload. */
export function decryptJson(envelopeText: string, fileName: string, passphrase: string): unknown {
  let envelope: Envelope;
  try {
    envelope = JSON.parse(envelopeText) as Envelope;
  } catch {
    throw new KeyVaultError(`${fileName} is not valid JSON`);
  }
  if (
    envelope.format !== ENVELOPE_FORMAT ||
    envelope.file !== fileName ||
    envelope.kdf?.name !== "scrypt" ||
    envelope.cipher?.name !== "aes-256-gcm"
  ) {
    throw new KeyVaultError(`${fileName} is not a ${ENVELOPE_FORMAT} envelope for ${fileName}`);
  }
  const salt = Buffer.from(envelope.kdf.salt, "hex");
  const iv = Buffer.from(envelope.cipher.iv, "hex");
  const data = Buffer.from(envelope.ciphertext, "hex");
  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || data.length <= 16) {
    throw new KeyVaultError(`${fileName} envelope parameters are malformed`);
  }
  // The recorded KDF params decide the derived key (v0.10.1): applied, not
  // assumed — an envelope written with non-default params decrypts with
  // exactly those, and anything out of range is rejected up front.
  const kdfOptions = scryptOptionsOf(fileName, envelope.kdf);
  const key = scryptSync(passphrase, salt, KEY_BYTES, kdfOptions);
  const tag = data.subarray(data.length - 16);
  const body = data.subarray(0, data.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aadFor(fileName));
  decipher.setAuthTag(tag);
  let plain: Buffer;
  try {
    plain = Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    // GCM failure: wrong passphrase OR tampered envelope (ciphertext, salt,
    // iv, kdf params, or the AAD/file binding) — indistinguishable on purpose.
    throw new KeyVaultError(`${fileName} could not be decrypted — wrong passphrase or corrupted/tampered envelope`);
  }
  try {
    return JSON.parse(plain.toString("utf8"));
  } catch {
    throw new KeyVaultError(`${fileName} decrypted payload is not valid JSON — corrupted envelope`);
  }
}

/** Encrypted write of a secret JSON payload (atomic, 0600). */
export function writeEncryptedJson(path: string, fileName: string, payload: unknown, passphrase: string): void {
  writeFileAtomic(path, encryptJson(payload, fileName, passphrase));
}

/** Legacy plaintext write — only reached in the documented dev opt-out mode. */
export function writePlainJson(path: string, payload: unknown): void {
  writeFileAtomic(path, JSON.stringify(payload, null, 2));
}

export interface LoadedSecret<T> {
  value: T;
  /** The file previously held an unencrypted payload and was just migrated. */
  migrated: boolean;
  created: boolean;
}

/**
 * Read a secret file as one of: v1 encrypted envelope (decrypt with the
 * passphrase), legacy plaintext (migrate in place when a passphrase exists —
 * atomic replace, plaintext gone), or create it (fresh boot: encrypted when a
 * passphrase exists, plaintext in the dev opt-out mode).
 */
export async function loadOrCreateSecret<T>(options: {
  path: string;
  fileName: string;
  passphrase: string | null;
  create: () => Promise<T>;
}): Promise<LoadedSecret<T>> {
  const { path, fileName, passphrase, create } = options;
  if (existsSync(path)) {
    const text = readFileSync(path, "utf8");
    const looksEncrypted = text.includes(`"${ENVELOPE_FORMAT}"`);
    if (looksEncrypted) {
      if (passphrase === null) {
        throw new KeyVaultError(
          `${fileName} is encrypted at rest but no passphrase was provided — set CACOPHONY_KEY_PASSPHRASE / _FILE (this is not the dev opt-out mode)`,
        );
      }
      return { value: decryptJson(text, fileName, passphrase) as T, migrated: false, created: false };
    }
    // Legacy plaintext: needs a passphrase to migrate, or fail closed.
    if (passphrase === null) {
      throw new KeyVaultError(
        `${fileName} holds an UNENCRYPTED private key and no passphrase was provided — set CACOPHONY_KEY_PASSPHRASE / _FILE to migrate it to an encrypted envelope (or set CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED=1 for the documented development opt-out)`,
      );
    }
    let payload: T;
    try {
      payload = JSON.parse(text) as T;
    } catch {
      throw new KeyVaultError(`${fileName} is neither a ${ENVELOPE_FORMAT} envelope nor valid plaintext JSON`);
    }
    writeEncryptedJson(path, fileName, payload, passphrase);
    return { value: payload, migrated: true, created: false };
  }
  const payload = await create();
  if (passphrase !== null) {
    writeEncryptedJson(path, fileName, payload, passphrase);
  } else {
    writePlainJson(path, payload);
  }
  return { value: payload, migrated: false, created: true };
}

/** Decrypt a secret file in place (smoke/backup tooling path). */
export function readEncryptedJson(path: string, fileName: string, passphrase: string): unknown {
  return decryptJson(readFileSync(path, "utf8"), fileName, passphrase);
}

/** File name re-export so callers do not hardcode paths twice. */
export const KEY_FILES = { identity: "identity.json", oidc: "oidc_key.json" } as const;
