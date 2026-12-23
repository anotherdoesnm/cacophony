// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { loadConfig } from "./config.js";
import { Store } from "./storage/db.js";
import { UserStore, AuthenticationError } from "./auth/accounts.js";
import { onUserCreatedPurge } from "./migration/purge.js";
import { resolve } from "node:path";
import { mkdirSync } from "node:fs";

/**
 * Operator CLI (v0.6.1): `npm start -- account bind-upstream <username> <iss> <sub>`.
 *
 * `provision = "existing"` upstream-IdP mode has no way to create a bound
 * account from the login flow itself (by design — no auto-provisioning), so
 * the binding is made offline: the account either exists locally (gets the
 * (iss, sub) binding, keeping its password) or is created password-less.
 * The 403 "No matching account" page shows the (iss, sub) to use.
 *
 * Exit codes: 0 = ok, 1 = usage/validation error, 2 = unhandled failure.
 */

const USAGE = `usage: account bind-upstream <username> <issuer> <sub>

Binds a local account to an upstream identity (provision="existing" mode):
- account exists   -> records the (iss, sub) binding (password kept)
- account missing  -> creates it password-less, bound to (iss, sub)
The (iss, sub) pair must not be bound to another account already.`;

export async function runAccountCli(argv: string[]): Promise<number> {
  const [group, command] = argv;
  if (group !== "account" || command !== "bind-upstream") {
    console.error(USAGE);
    return 1;
  }
  const [username, iss, sub] = argv.slice(2);
  if (!username || !iss || !sub || argv.length > 5) {
    console.error(USAGE);
    return 1;
  }
  const config = loadConfig();
  const dataDir = resolve(config.server.data_dir);
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const store = new Store(dataDir);
  try {
    // v0.8.1: same onUserCreated wiring as the server (index.ts) — an account
    // created HERE must purge a stale §12.2.1 redirect + deleted marker just
    // like a web-flow re-registration does, not wait for first ID-Cert.
    const users = new UserStore(store, onUserCreatedPurge(store, config.server.domain));
    const user = users.bindUpstream(username, iss, sub);
    console.log(
      `[account] "${user.username}" is now bound to iss=${iss} sub=${sub}` +
        (user.password === null ? " (password-less upstream account)" : ""),
    );
    return 0;
  } catch (error) {
    if (error instanceof AuthenticationError) {
      console.error(`[account] ${error.message}`);
      return 1;
    }
    console.error("fatal:", error);
    return 2;
  } finally {
    store.db.close();
  }
}
