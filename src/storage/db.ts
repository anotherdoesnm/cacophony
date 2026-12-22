// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { DatabaseSync, type StatementSync } from "node:sqlite";
import { chmodSync, existsSync, renameSync, readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * The metadata database (M2, v0.6.0): one SQLite file at data/cacophony.db
 * replaces the seven per-store JSON files (users, web_sessions, sessions,
 * foreign_sessions, device_grants, sensitive_nonces, resources). Key material
 * (identity.json, oidc_key.json) deliberately stays in dedicated files, and
 * RawR blobs stay content-addressed under blobs/ — SQLite is metadata only.
 *
 * Uses the Node built-in `node:sqlite` driver: no native addon, no extra
 * dependency. WAL journaling + synchronous=NORMAL for durability with fast
 * per-request writes. The db file and its sidecar files live inside the 0700
 * data dir (password hashes, HSATs and raw pre-handout device tokens are in
 * the clear inside the db — same threat model as the JSON files they replace).
 */
export class Store {
  readonly db: DatabaseSync;
  readonly path: string;

  constructor(dataDir: string) {
    this.path = join(dataDir, "cacophony.db");
    this.db = new DatabaseSync(this.path);
    // WAL: readers (auth lookups) never block behind the writer; NORMAL sync
    // is the recommended pairing for WAL outside of extreme durability needs.
    this.db.exec("PRAGMA journal_mode=WAL");
    this.db.exec("PRAGMA synchronous=NORMAL");
    this.db.exec("PRAGMA foreign_keys=ON");
    // 0600 in case a umask created it group/world readable; sidecar
    // -wal/-shm files are protected by the 0700 data dir itself.
    chmodSync(this.path, 0o600);
    this.migrateLegacyJson(dataDir);
    this.createSchema();
  }

  prepare(sql: string): StatementSync {
    return this.db.prepare(sql);
  }

  /** Table exists? (schema_version bookkeeping) */
  private tableExists(name: string): boolean {
    const row = this.db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name = ?").get(name);
    return row !== undefined;
  }

  private createSchema(): void {
    if (this.tableExists("meta")) return; // schema already applied
    this.db.exec(`
      CREATE TABLE meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT,
        password TEXT,
        created_at INTEGER NOT NULL,
        grants TEXT NOT NULL DEFAULT '{}',
        upstream_iss TEXT,
        upstream_sub TEXT
      );

      CREATE TABLE web_sessions (
        sid TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        fid TEXT NOT NULL,
        auth_time INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        csrf_secret TEXT NOT NULL
      );

      CREATE TABLE sessions (
        token TEXT PRIMARY KEY,
        fid TEXT NOT NULL,
        session_id TEXT,
        id_cert_serial INTEGER,
        current_cert_serial TEXT,
        current_cert_pem TEXT,
        issued_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        client_hint TEXT,
        initial_issued INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE foreign_sessions (
        token_hash TEXT PRIMARY KEY,
        fid TEXT NOT NULL,
        session_id TEXT NOT NULL,
        id_cert_serial INTEGER NOT NULL,
        issued_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        initial_issued INTEGER NOT NULL DEFAULT 1
      );

      CREATE TABLE device_grants (
        device_code_hash TEXT PRIMARY KEY,
        user_code TEXT NOT NULL,
        state TEXT NOT NULL,
        user_id TEXT NOT NULL DEFAULT '',
        fid TEXT NOT NULL DEFAULT '',
        hsat TEXT,
        session TEXT,
        client_hint TEXT,
        interval INTEGER NOT NULL,
        next_poll_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE TABLE sensitive_nonces (
        nonce TEXT PRIMARY KEY,
        fid TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
      );

      CREATE TABLE resources (
        rid TEXT PRIMARY KEY,
        sha256 TEXT NOT NULL,
        size INTEGER NOT NULL,
        owner_fid TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        access TEXT NOT NULL,
        content_type TEXT
      );
    `);
    this.db.prepare("INSERT INTO meta (key, value) VALUES ('schema_version', ?)").run("1");
  }

  /**
   * One-shot import of the pre-0.6.0 JSON files. Runs only when the db has no
   * record of a completed import AND a legacy file exists. Imported files are
   * renamed to <name>.json.imported so the import is idempotent and operators
   * keep the pre-migration copy for forensics.
   *
   * v0.6.1: each file imports inside its own transaction — a failing file
   * rolls back every row it had inserted, is NOT renamed and does NOT set the
   * json_import_done flag, so the next boot retries it (successfully imported
   * files are already renamed away and are not re-imported).
   */
  private migrateLegacyJson(dataDir: string): void {
    const importedFlag =
      this.tableExists("meta") &&
      this.db.prepare("SELECT value FROM meta WHERE key = 'json_import_done'").get() !== undefined;
    if (importedFlag) return;
    if (!this.tableExists("meta")) {
      // Schema not applied yet (first open): apply it so the import can write.
      this.createSchema();
    }

    const importers: Array<{
      file: string;
      import: (payload: unknown) => void;
    }> = [
      {
        file: "users.json",
        import: (payload) => {
          const parsed = payload as { users?: unknown[] };
          const users = Array.isArray(parsed?.users) ? parsed.users : [];
          const stmt = this.db.prepare(
            `INSERT OR REPLACE INTO users (id, username, display_name, password, created_at, grants, upstream_iss, upstream_sub)
             VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)`,
          );
          for (const raw of users) {
            const user = raw as {
              id?: string; username?: string; displayName?: string; password?: unknown;
              createdAt?: number; grants?: Record<string, string[]>;
            };
            if (typeof user.id !== "string" || typeof user.username !== "string") continue;
            stmt.run(
              user.id,
              user.username,
              user.displayName ?? null,
              user.password !== undefined ? JSON.stringify(user.password) : null,
              user.createdAt ?? Math.floor(Date.now() / 1000),
              JSON.stringify(user.grants ?? {}),
            );
          }
        },
      },
      {
        file: "web_sessions.json",
        import: (payload) => {
          const stmt = this.db.prepare(
            `INSERT OR REPLACE INTO web_sessions (sid, user_id, fid, auth_time, created_at, expires_at, csrf_secret)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          );
          for (const raw of (Array.isArray(payload) ? payload : []) as Array<Record<string, unknown>>) {
            if (typeof raw["sid"] !== "string") continue;
            stmt.run(
              raw["sid"],
              String(raw["userId"] ?? ""),
              String(raw["fid"] ?? ""),
              Number(raw["authTime"] ?? 0),
              Number(raw["createdAt"] ?? 0),
              Number(raw["expiresAt"] ?? 0),
              String(raw["csrfSecret"] ?? ""),
            );
          }
        },
      },
      {
        file: "sessions.json",
        import: (payload) => {
          const stmt = this.db.prepare(
            `INSERT OR REPLACE INTO sessions (token, fid, session_id, id_cert_serial, current_cert_serial, current_cert_pem,
              issued_at, last_seen_at, client_hint, initial_issued)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          );
          for (const raw of (Array.isArray(payload) ? payload : []) as Array<Record<string, unknown>>) {
            if (typeof raw["token"] !== "string") continue;
            stmt.run(
              raw["token"],
              String(raw["fid"] ?? ""),
              (raw["sessionId"] as string | null) ?? null,
              (raw["idCertSerial"] as number | null) ?? null,
              (raw["currentCertSerial"] as string | null) ?? null,
              (raw["currentCertPem"] as string | null) ?? null,
              Number(raw["issuedAt"] ?? 0),
              Number(raw["lastSeenAt"] ?? 0),
              (raw["clientHint"] as string | null) ?? null,
              raw["initialIdCertIssued"] === true ? 1 : 0,
            );
          }
        },
      },
      {
        file: "foreign_sessions.json",
        import: (payload) => {
          const stmt = this.db.prepare(
            `INSERT OR REPLACE INTO foreign_sessions (token_hash, fid, session_id, id_cert_serial, issued_at, last_seen_at, initial_issued)
             VALUES (?, ?, ?, ?, ?, ?, 1)`,
          );
          for (const raw of (Array.isArray(payload) ? payload : []) as Array<Record<string, unknown>>) {
            if (typeof raw["tokenHash"] !== "string") continue;
            stmt.run(
              raw["tokenHash"],
              String(raw["fid"] ?? ""),
              String(raw["sessionId"] ?? ""),
              Number(raw["idCertSerial"] ?? 0),
              Number(raw["issuedAt"] ?? 0),
              Number(raw["lastSeenAt"] ?? 0),
            );
          }
        },
      },
      {
        file: "device_grants.json",
        import: (payload) => {
          const stmt = this.db.prepare(
            `INSERT OR REPLACE INTO device_grants (device_code_hash, user_code, state, user_id, fid, hsat, session,
              client_hint, interval, next_poll_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          );
          for (const raw of (Array.isArray(payload) ? payload : []) as Array<Record<string, unknown>>) {
            if (typeof raw["deviceCodeHash"] !== "string") continue;
            // Do not resurrect already-handed-out (consumed) grants on restart.
            if (raw["state"] === "approved" && raw["hsat"] === null) continue;
            stmt.run(
              raw["deviceCodeHash"],
              String(raw["userCode"] ?? ""),
              String(raw["state"] ?? "pending"),
              String(raw["userId"] ?? ""),
              String(raw["fid"] ?? ""),
              (raw["hsat"] as string | null) ?? null,
              raw["session"] !== undefined && raw["session"] !== null ? JSON.stringify(raw["session"]) : null,
              (raw["clientHint"] as string | null) ?? null,
              Number(raw["interval"] ?? 5),
              Number(raw["nextPollAt"] ?? 0),
              Number(raw["expiresAt"] ?? 0),
            );
          }
        },
      },
      {
        file: "sensitive_nonces.json",
        import: (payload) => {
          const stmt = this.db.prepare(
            `INSERT OR REPLACE INTO sensitive_nonces (nonce, fid, token_hash, issued_at, expires_at, consumed_at)
             VALUES (?, ?, ?, ?, ?, ?)`,
          );
          for (const raw of (Array.isArray(payload) ? payload : []) as Array<Record<string, unknown>>) {
            if (typeof raw["nonce"] !== "string") continue;
            stmt.run(
              raw["nonce"],
              String(raw["fid"] ?? ""),
              String(raw["tokenHash"] ?? ""),
              Number(raw["issuedAt"] ?? 0),
              Number(raw["expiresAt"] ?? 0),
              (raw["consumedAt"] as number | null) ?? null,
            );
          }
        },
      },
      {
        file: "resources.json",
        import: (payload) => {
          const stmt = this.db.prepare(
            `INSERT OR REPLACE INTO resources (rid, sha256, size, owner_fid, created_at, access, content_type)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          );
          for (const raw of (Array.isArray(payload) ? payload : []) as Array<Record<string, unknown>>) {
            if (typeof raw["rid"] !== "string" || typeof raw["sha256"] !== "string") continue;
            stmt.run(
              raw["rid"],
              raw["sha256"],
              Number(raw["size"] ?? 0),
              String(raw["ownerFid"] ?? ""),
              Number(raw["createdAt"] ?? 0),
              JSON.stringify(raw["access"] ?? {}),
              (raw["contentType"] as string | null) ?? null,
            );
          }
        },
      },
    ];

    let imported = 0;
    let failed = 0;
    for (const { file, import: runImport } of importers) {
      const path = join(dataDir, file);
      if (!existsSync(path)) continue;
      try {
        const payload = JSON.parse(readFileSync(path, "utf-8") as string) as unknown;
        // Per-file transaction (v0.6.1): a failure must not leave half of the
        // file's rows behind while the done flag blocks the retry.
        this.db.exec("BEGIN");
        try {
          runImport(payload);
          this.db.exec("COMMIT");
        } catch (error) {
          this.db.exec("ROLLBACK");
          throw error;
        }
        renameSync(path, `${path}.imported`);
        imported += 1;
        console.log(`[storage] imported ${file} into cacophony.db (renamed to ${file}.imported)`);
      } catch (error) {
        failed += 1;
        console.error(`[storage] could not import ${file} (rows rolled back, will retry next boot):`, error);
      }
    }
    if (failed > 0) {
      // No done flag while any legacy file failed: the next boot retries just
      // the failed file(s); the succeeded ones are renamed and gone.
      console.error(
        `[storage] ${failed} legacy JSON file(s) failed to import — json_import_done NOT set`,
      );
      return;
    }
    this.db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES ('json_import_done', ?)").run(
      String(imported),
    );
    if (imported > 0) {
      console.log(
        `[storage] legacy JSON import complete (${imported} file(s)) — data/cacophony.db is now authoritative`,
      );
    }
  }
}
