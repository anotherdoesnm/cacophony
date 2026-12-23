// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { randomBytes, randomUUID, timingSafeEqual, scrypt as scryptCallback } from "node:crypto";
import { promisify } from "node:util";
import type { Store } from "../storage/db.js";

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
  /** Null for upstream-IdP-provisioned accounts (no local password). */
  password: PasswordRecord | null;
  createdAt: number;
  /** Granted scopes per client_id (consent memory). */
  grants: Record<string, string[]>;
  /** Upstream external IdP binding (iss + sub) when the account was
   * provisioned/bound by the upstream-IdP login (M2). */
  upstreamIss?: string;
  upstreamSub?: string;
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
 * Local account store (v0.6.0: table `users` in data/cacophony.db; a
 * pre-0.6.0 users.json is imported automatically on first open).
 *
 * polyproto-core §6.2 makes SCIM the canonical account lifecycle; until SCIM
 * lands (M2), cacophony keeps accounts in a local store with a bootstrap
 * admin and interactive login. `sub` in OIDC tokens is the FID for now — the
 * stable internal `id` takes over when SCIM identity mapping arrives.
 * Upstream-IdP accounts carry (upstream_iss, upstream_sub) instead of a
 * password — the binding SCIM's externalId (`percent(iss)|percent(sub)`,
 * §6.2.1) formalizes.
 */
export class UserStore {
  private readonly db: Store;

  /**
   * `onUserCreated` fires after a user row is committed (password bootstrap
   * AND upstream auto-provision). v0.8.0 wiring uses it to purge a stale
   * §12.2.1 redirect + deleted-account marker for a FID that was deleted and
   * is now re-registered — a fresh identity must not inherit the deleted
   * predecessor's 308 redirect toward some third actor.
   */
  constructor(db: Store, private onUserCreated?: (username: string) => void) {
    this.db = db;
  }

  private rowToUser(row: Record<string, unknown> | undefined): UserRecord | undefined {
    if (row === undefined) return undefined;
    const password = row["password"] as string | null;
    const parsedPassword = password !== null ? (JSON.parse(password) as PasswordRecord) : null;
    const user: UserRecord = {
      id: String(row["id"]),
      username: String(row["username"]),
      password: parsedPassword,
      createdAt: Number(row["created_at"]),
      grants: JSON.parse(String(row["grants"] ?? "{}")) as Record<string, string[]>,
    };
    const displayName = row["display_name"] as string | null;
    if (displayName !== null) user.displayName = displayName;
    const iss = row["upstream_iss"] as string | null;
    const sub = row["upstream_sub"] as string | null;
    if (iss !== null && sub !== null) {
      user.upstreamIss = iss;
      user.upstreamSub = sub;
    }
    return user;
  }

  get isEmpty(): boolean {
    return this.db.prepare("SELECT id FROM users LIMIT 1").get() === undefined;
  }

  findByUsername(username: string): UserRecord | undefined {
    return this.rowToUser(
      this.db.prepare("SELECT * FROM users WHERE username = ?").get(username.toLowerCase()),
    );
  }

  findById(id: string): UserRecord | undefined {
    return this.rowToUser(this.db.prepare("SELECT * FROM users WHERE id = ?").get(id));
  }

  /** Account bound to an upstream IdP identity (iss + sub), or undefined. */
  findByUpstream(iss: string, sub: string): UserRecord | undefined {
    return this.rowToUser(
      this.db.prepare("SELECT * FROM users WHERE upstream_iss = ? AND upstream_sub = ?").get(iss, sub),
    );
  }

  /** Verify username+password. Returns the user record or null. */
  async login(username: string, password: string): Promise<UserRecord | null> {
    const user = this.findByUsername(username);
    if (!user || user.password === null) {
      // Burn comparable time so missing / password-less accounts are not
      // distinguishable by timing.
      await verifyPassword(password, DECOY_PASSWORD);
      return null;
    }
    const ok = await verifyPassword(password, user.password);
    return ok ? user : null;
  }

  /** Account deletion (§12.2, v0.8.0): remove the user row. The rest of the
   * deletion sweep (sessions, certificates, resources, redirect handling) is
   * orchestrated by the DELETE /account route. Returns true when a row was
   * removed. */
  deleteByUsername(username: string): boolean {
    return Number(this.db.prepare("DELETE FROM users WHERE username = ?").run(username.toLowerCase()).changes) > 0;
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
    this.insertUser(record);
    this.onUserCreated?.(record.username);
    return record;
  }

  /** Provision an account for an upstream external IdP identity — no local
   * password: the upstream OP is the authentication authority. The username
   * must be free; binding never steals an existing account. */
  createUpstreamUser(
    username: string,
    upstreamIss: string,
    upstreamSub: string,
    options: { displayName?: string } = {},
  ): UserRecord {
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
      password: null,
      createdAt: Math.floor(Date.now() / 1000),
      grants: {},
      upstreamIss,
      upstreamSub,
      ...(options.displayName ? { displayName: options.displayName } : {}),
    };
    this.insertUser(record);
    this.onUserCreated?.(record.username);
    return record;
  }

  /** Bind an account to an upstream identity — the CLI path (v0.6.1) that
   * makes `provision = "existing"` operable: the named account either exists
   * locally (gets the binding, keeping its password) or is created
   * password-less. Refuses to re-bind an already-bound account or to duplicate
   * an (iss, sub) another account already holds. */
  bindUpstream(username: string, upstreamIss: string, upstreamSub: string): UserRecord {
    const normalized = username.toLowerCase();
    if (!USERNAME_PATTERN.test(normalized)) {
      throw new AuthenticationError(
        `username must match ${USERNAME_PATTERN.source} (FID localpart rules, spec §3.1)`,
      );
    }
    const holder = this.findByUpstream(upstreamIss, upstreamSub);
    if (holder) {
      throw new AuthenticationError(
        `the identity (${upstreamIss}, ${upstreamSub}) is already bound to "${holder.username}"`,
      );
    }
    const existing = this.findByUsername(normalized);
    if (existing) {
      if (existing.upstreamIss !== undefined || existing.upstreamSub !== undefined) {
        throw new AuthenticationError(
          `account "${normalized}" is already bound to (${existing.upstreamIss}, ${existing.upstreamSub})`,
        );
      }
      this.db
        .prepare("UPDATE users SET upstream_iss = ?, upstream_sub = ? WHERE id = ?")
        .run(upstreamIss, upstreamSub, existing.id);
      return { ...existing, upstreamIss, upstreamSub };
    }
    return this.createUpstreamUser(normalized, upstreamIss, upstreamSub);
  }

  private insertUser(record: UserRecord): void {
    this.db
      .prepare(
        `INSERT INTO users (id, username, display_name, password, created_at, grants, upstream_iss, upstream_sub)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.id,
        record.username,
        record.displayName ?? null,
        record.password !== null ? JSON.stringify(record.password) : null,
        record.createdAt,
        JSON.stringify(record.grants),
        record.upstreamIss ?? null,
        record.upstreamSub ?? null,
      );
  }

  fid(user: UserRecord, domain: string): string {
    return `${user.username}@${domain}`;
  }

  rememberGrant(user: UserRecord, clientId: string, scopes: string[]): void {
    user.grants[clientId] = scopes.slice();
    this.db
      .prepare("UPDATE users SET grants = ? WHERE id = ?")
      .run(JSON.stringify(user.grants), user.id);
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
    `[accounts] bootstrapped admin ${username.toLowerCase()}@${domain} (table users, scrypt-hashed)`,
  );
  return true;
}
