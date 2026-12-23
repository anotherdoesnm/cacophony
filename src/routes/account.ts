// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { CacophonyConfig } from "../config.js";
import type { SessionStore } from "../sessions/store.js";
import type { ForeignSessionStore } from "../sessions/foreign.js";
import { requireAuth } from "../sessions/auth.js";
import type { EventBus } from "../events/bus.js";
import type { UserStore } from "../auth/accounts.js";
import type { WebSessionStore } from "../auth/websessions.js";
import type { DeviceGrantStore } from "./device.js";
import type { ActorCertStore, KeyTrialStore } from "../idcert/registry.js";
import type { RedirectStore } from "../migration/redirects.js";
import type { DeletedAccountStore } from "../migration/deleted.js";
import type { RawrStore } from "../rawr/store.js";
import type { Store } from "../storage/db.js";
import type { SensitiveGate } from "./core.js";

const CORE_BASE = "/.p2/core/v1";

/**
 * Account deletion (spec §12.2, v0.8.0).
 *
 * The prose does not define a deletion API — it only defines the CONSEQUENCE
 * for identity-migration redirects: "Until a redirection source actor deletes
 * their account, the home server of that actor MUST respond with 307 Temporary
 * Redirect ... After the redirection source deletes their account, Server A
 * MAY select to either respond with 308 Permanent Redirect, or to remove the
 * redirect entirely." Cacophony implements deletion as a first-class core
 * route and answers 308 (the choice that keeps pointing clients at the
 * migrated identity instead of dropping them into a 404).
 *
 * Semantics:
 *  - DELETE /.p2/core/v1/account is ALWAYS a sensitive action (§6.6): first
 *    call answers 401 {type, nonce, max_auth_age}, the actor re-authenticates
 *    with prompt=login&max_age=0 and presents the ID token in
 *    X-P2-Sensitive-Solution; a rejected proof is 403 (§6.6.3).
 *  - What is removed with the account: the user row (the FID localpart is
 *    freed), every internal session (HSATs), every browser web session, every
 *    device grant the actor approved but a device has not redeemed, every
 *    issued actor ID-Cert, every recorded §4.6 key-trial completion, and all
 *    RawR resources the actor owns (blob refcounts honored — content shared
 *    with other owners survives).
 *  - What survives: §12.2.1 redirect records where the deleted actor is the
 *    SOURCE — they keep existing, but now answer 308. Redirect records where
 *    the deleted actor is the TARGET are removed: "Redirection targets MUST be
 *    valid actors", and a deleted actor is not one.
 *  - The whole database sweep runs in ONE SQLite transaction (v0.6.1
 *    pattern); blob files are unlinked only after COMMIT, so a crash mid-way
 *    can never lose referenced content.
 *  - A re-registered FID starts clean: the user-creation hook and the initial
 *    issuance route purge the deleted-account marker together with the stale
 *    redirect, so the newcomer does not inherit the predecessor's 308.
 */
export function accountRoute(options: {
  config: CacophonyConfig;
  store: Store;
  sessions: SessionStore;
  foreignSessions: ForeignSessionStore;
  users: UserStore;
  webSessions: WebSessionStore;
  deviceGrants: DeviceGrantStore;
  actorCerts: ActorCertStore;
  keyTrials: KeyTrialStore;
  redirects: RedirectStore;
  deletedAccounts: DeletedAccountStore;
  rawr: RawrStore;
  events: EventBus;
  sensitive: SensitiveGate;
}): Hono {
  const route = new Hono();

  route.delete(`${CORE_BASE}/account`, requireAuth(options.sessions, options.foreignSessions), async (c) => {
    const auth = c.get("auth");
    if (auth.origin === "foreign") {
      return c.json(
        { error: "foreign actors delete their account at their home server, not here (spec §6.8)" },
        403,
      );
    }
    const internal = options.sessions.getInternal(auth.token);
    if (!internal) return c.json({ error: "invalid or revoked session token" }, 401);

    const fid = auth.fid;

    // §6.6: account deletion is always sensitive — 401 challenge first, then
    // the re-authentication proof in X-P2-Sensitive-Solution.
    const solution = c.req.header("X-P2-Sensitive-Solution");
    if (solution === undefined) {
      const challenge = options.sensitive.issueChallenge(fid, auth.token);
      return c.json(
        {
          type: "sensitive_action_required",
          nonce: challenge.nonce,
          max_auth_age: challenge.max_auth_age,
        },
        401,
      );
    }
    const verdict = await options.sensitive.validate(solution, fid, auth.token);
    if (!verdict.ok) {
      return c.json({ error: `sensitive action proof rejected: ${verdict.error}` }, 403);
    }

    const localpart = fid.slice(0, fid.indexOf("@"));
    // Redirect decisions are made BEFORE the sweep: a record where the actor
    // is the SOURCE survives deletion (307 -> 308), records pointing AT the
    // actor are dropped inside the transaction.
    const ownRedirect = options.redirects.get(fid);

    const stats = {
      sessions: 0,
      webSessions: 0,
      deviceGrants: 0,
      certificates: 0,
      completions: 0,
      resources: 0,
    };
    const blobsToRelease: string[] = [];
    let removedTargetSources: string[] = [];

    options.store.db.exec("BEGIN");
    try {
      // A deleted actor is no longer a valid redirection target (§12.2.1).
      removedTargetSources = options.redirects.removeAllByTarget(fid);
      stats.sessions = options.sessions.revokeAllForFid(fid);
      stats.webSessions = options.webSessions.deleteForFid(fid);
      stats.deviceGrants = options.deviceGrants.deleteForFid(fid);
      stats.certificates = options.actorCerts.removeAllForFid(fid);
      stats.completions = options.keyTrials.removeAllForFid(fid);
      const rawrResult = options.rawr.deleteAllForFid(fid);
      stats.resources = rawrResult.rids.length;
      blobsToRelease.push(...rawrResult.blobs);
      options.users.deleteByUsername(localpart);
      // The 307 -> 308 switch, written LAST inside the transaction: from this
      // instant the surviving redirect answers 308 for the deleted source.
      if (ownRedirect !== null) {
        options.deletedAccounts.mark(fid);
      }
      options.store.db.exec("COMMIT");
    } catch (error) {
      options.store.db.exec("ROLLBACK");
      throw error;
    }

    // Post-commit side effects: blob files are unlinked only once the rows
    // are durably gone (a rollback must never lose referenced content).
    options.rawr.releaseBlobs(blobsToRelease);
    for (const source of removedTargetSources) {
      options.events.publish({ kind: "migration.redirect.removed", fid: source, targetFid: fid });
    }
    options.events.publish({ kind: "account.deleted", fid });
    console.log(
      `[account] deleted ${fid} (sessions=${stats.sessions}, webSessions=${stats.webSessions}, ` +
        `deviceGrants=${stats.deviceGrants}, certs=${stats.certificates}, completions=${stats.completions}, ` +
        `resources=${stats.resources}, redirectSurvives=${ownRedirect !== null})`,
    );
    return c.body(null, 204);
  });

  return route;
}
