// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { existsSync, readFileSync, writeFileSync, renameSync, chmodSync } from "node:fs";
import { randomBytes, randomUUID, timingSafeEqual, scrypt as scryptCallback } from "node:crypto";
import { join } from "node:path";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback) as (
  password: string | Buffer,
  salt: string | Buffer,
  keylen: number,
  options: { N: number; r: number; p: number; maxmem: number },
) => Promise<Buffer>;

/** scrypt parameters: N=2^14, r=8, p=1, 64-byte digest (OWASP guidance). */
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 } as const;
const SCRYPT_KEYLEN = 64;

/** Localpart rules for account usernames (= FID localpart, spec §3.1). */
const USERNAME_PATTERN = /^[a-z0-9._%+-]{1,64}$/;

export interface PasswordRecord {
  algo: "scrypt";
  /** Hex salt. */
  salt: string;
  /** Hex derived key. */
  hash: string;
  N: number;
  r: number;
  p: number;
}

export interface UserRecord {
  /** Immutable internal account id (candidate for the OIDC `sub` once SCIM lands). */
  id: string;
  /** FID localpart; lowercased. The FID is `<username>@<domain>`. */
  username: string;
  displayName?: string;
  password: PasswordRecord;
  createdAt: number;
  /** Granted scopes per client_id (consent memory). */
  grants: Record<string, string[]>;
}

interface UserStoreFile {
  version: 1;
  users: UserRecord[];
}

export class AuthenticationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthenticationError";
  }
}

export async function hashPassword(password: string): Promise<PasswordRecord> {
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, SCRYPT_KEYLEN, SCRYPT_PARAMS);
  return {
    algo: "scrypt",
    salt: salt.toString("hex"),
    hash: derived.toString("hex"),
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
  };
}

async function verifyPassword(password: string, record: PasswordRecord): Promise<boolean> {
  const salt = Buffer.from(record.salt, "hex");
  const expected = Buffer.from(record.hash, "hex");
  try {
    const derived = await scrypt(password, salt, expected.length, {
      N: record.N,
      r: record.r,
      p: record.p,
      maxmem: 64 * 1024 * 1024,
    });
    return derived.length === expected.length && timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

/**
 * Local account store: data/users.json.
 *
 * polyproto-core §6.2 makes SCIM the canonical account lifecycle; until SCIM
 * lands (M2), cacophony keeps accounts in a local JSON store with a bootstrap
 * admin and interactive login. `sub` in OIDC tokens is the FID for now — the
 * stable internal `id` takes over when SCIM identity mapping arrives.
 */
export class UserStore {
  private users: UserRecord[] = [];
  private path: string;

  constructor(dataDir: string) {
    this.path = join(dataDir, "users.json");
    if (existsSync(this.path)) {
      try {
        const parsed = JSON.parse(readFileSync(this.path, "utf-8")) as UserStoreFile;
        this.users = Array.isArray(parsed.users) ? parsed.users : [];
      } catch (error) {
        console.error("[accounts] could not load users.json:", error);
      }
    }
  }

  private persist(): void {
    const tmp = `${this.path}.tmp`;
    writeFileSync(tmp, JSON.stringify({ version: 1, users: this.users }, null, 2), { mode: 0o600 });
    renameSync(tmp, this.path);
    // Password hashes live here: keep it private to the service user.
    chmodSync(this.path, 0o600);
  }

  get isEmpty(): boolean {
    return this.users.length === 0;
  }

  findByUsername(username: string): UserRecord | undefined {
    return this.users.find((user) => user.username === username.toLowerCase());
  }

  findById(id: string): UserRecord | undefined {
    return this.users.find((user) => user.id === id);
  }

  /** Verify username+password. Returns the user record or null. */
  async login(username: string, password: string): Promise<UserRecord | null> {
    const user = this.findByUsername(username);
    if (!user) {
      // Burn comparable time so missing users are not distinguishable by timing.
      await verifyPassword(password, DECOY_PASSWORD);
      return null;
    }
    const ok = await verifyPassword(password, user.password);
    return ok ? user : null;
  }

  async createUser(
    username: string,
    password: string,
    options: { displayName?: string } = {},
  ): Promise<UserRecord> {
    const normalized = username.toLowerCase();
    if (!USERNAME_PATTERN.test(normalized)) {
      throw new AuthenticationError(
        `username must match ${USERNAME_PATTERN.source} (FID localpart rules, spec §3.1)`,
      );
    }
    if (this.findByUsername(normalized)) {
      throw new AuthenticationError("username is already taken");
    }
    const record: UserRecord = {
      id: randomUUID(),
      username: normalized,
      password: await hashPassword(password),
      createdAt: Math.floor(Date.now() / 1000),
      grants: {},
      ...(options.displayName ? { displayName: options.displayName } : {}),
    };
    this.users.push(record);
    this.persist();
    return record;
  }

  fid(user: UserRecord, domain: string): string {
    return `${user.username}@${domain}`;
  }

  rememberGrant(user: UserRecord, clientId: string, scopes: string[]): void {
    user.grants[clientId] = scopes.slice();
    this.persist();
  }

  hasGrant(user: UserRecord, clientId: string, scopes: string[]): boolean {
    const granted = user.grants[clientId];
    if (!granted) return false;
    return scopes.every((scope) => granted.includes(scope));
  }
}

const DECOY_PASSWORD = hashPasswordShim();

function hashPasswordShim(): PasswordRecord {
  // Fixed dummy hash for constant-ish time on unknown users.
  return {
    algo: "scrypt",
    salt: "00".repeat(16),
    hash: "00".repeat(64),
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
  };
}

/** Create the first admin on an empty store, if credentials are configured. */
export async function bootstrapAdmin(
  store: UserStore,
  username: string | undefined,
  password: string | undefined,
  domain: string,
): Promise<boolean> {
  if (!store.isEmpty) return false;
  if (!username || !password) {
    console.warn(
      "[accounts] no users and no bootstrap credentials configured — set [auth].bootstrap_admin_username/password or CACOPHONY_ADMIN_USERNAME/CACOPHONY_ADMIN_PASSWORD before first boot",
    );
    return false;
  }
  await store.createUser(username, password);
  console.log(
    `[accounts] bootstrapped admin ${username.toLowerCase()}@${domain} (data/users.json, scrypt-hashed)`,
  );
  return true;
}
