// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import type { Store } from "../storage/db.js";
import { DeletedAccountStore } from "./deleted.js";
import { RedirectStore } from "./redirects.js";

/**
 * The `onUserCreated` hook shared by the server (index.ts) and the
 * `account bind-upstream` CLI (cli.ts), v0.8.1.
 *
 * A (re-)created account purges a stale §12.2.1 redirect + deleted-account
 * marker for its FID immediately at creation — not only at first ID-Cert
 * issuance (the issuance route keeps its own route-level guard as defense in
 * depth). Both entry points construct their UserStore with this callback so
 * an account created offline via the CLI behaves exactly like one created
 * through the web login flow; v0.8.0 shipped the callback only in index.ts,
 * which let a CLI-provisioned re-registration keep the deleted
 * predecessor's 308 alive until the first certificate was issued.
 */
export function onUserCreatedPurge(store: Store, domain: string): (username: string) => void {
  const redirects = new RedirectStore(store);
  const deletedAccounts = new DeletedAccountStore(store);
  return (username: string) => {
    const fid = `${username}@${domain}`;
    if (deletedAccounts.purge(fid)) {
      redirects.remove(fid);
      console.log(`[account] re-registered ${fid}: stale redirect + deleted marker purged`);
    }
  };
}
