// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import "reflect-metadata";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { loadConfig } from "./config.js";
import { ensureServerIdentity } from "./idcert/ca.js";
import { ActorCertStore, KeyTrialStore } from "./idcert/registry.js";
import { SessionStore } from "./sessions/store.js";
import { ForeignSessionStore } from "./sessions/foreign.js";
import { FederationClient } from "./s2s/federation.js";
import { RawrStore } from "./rawr/store.js";
import { EventBus } from "./events/bus.js";
import { wellKnownRoute } from "./routes/wellknown.js";
import { coreRoute } from "./routes/core.js";
import { migrationRoute } from "./routes/migration.js";
import { accountRoute } from "./routes/account.js";
import { DeletedAccountStore } from "./migration/deleted.js";
import { RedirectStore } from "./migration/redirects.js";
import { onUserCreatedPurge } from "./migration/purge.js";
import { rawrRoute } from "./routes/rawr.js";
import { devLoginRoute } from "./routes/devlogin.js";
import { deviceRoute, DeviceGrantStore } from "./routes/device.js";
import { UserStore, bootstrapAdmin } from "./auth/accounts.js";
import { WebSessionStore, LoginRateLimiter } from "./auth/websessions.js";
import { ensureOidcKey } from "./oidc/keys.js";
import { readPassphrase, KeyVaultError } from "./keyvault.js";
import { oidcProvider } from "./oidc/provider.js";
import { SensitiveNonceStore, makeSensitiveValidator } from "./oidc/sensitive.js";
import { UpstreamIdp } from "./oidc/upstream.js";
import { Store } from "./storage/db.js";
import { runAccountCli } from "./cli.js";
import { dataRoute } from "./routes/data.js";
import { VERSION } from "./version.js";
import { resolve } from "node:path";
import { mkdirSync, chmodSync } from "node:fs";

async function main(): Promise<void> {
  // Operator CLI (v0.6.1): `npm start -- account bind-upstream ...` runs
  // offline against the same data dir/config and exits — no server starts.
  if (process.argv.length > 2 && process.argv[2] === "account") {
    process.exit(await runAccountCli(process.argv.slice(2)));
  }
  const config = loadConfig();
  const dataDir = resolve(config.server.data_dir);
  // v0.10.0: private keys (identity.json, oidc_key.json) are encrypted at
  // rest. The passphrase comes from CACOPHONY_KEY_PASSPHRASE or
  // CACOPHONY_KEY_PASSPHRASE_FILE (0600) — never from argv, never logged.
  // No passphrase and no explicit dev opt-out = fail closed at startup.
  let keyPassphrase: string | null;
  try {
    keyPassphrase = readPassphrase();
  } catch (error) {
    console.error(`[keyvault] ${(error as KeyVaultError).message}`);
    process.exit(1);
  }
  if (keyPassphrase === null) {
    if (process.env["CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED"] !== "1") {
      console.error(
        "[keyvault] no passphrase provided: server private keys are encrypted at rest since v0.10.0.\n" +
          "  Set CACOPHONY_KEY_PASSPHRASE or CACOPHONY_KEY_PASSPHRASE_FILE (a 0600 file) to encrypt keys —\n" +
          "  existing plaintext identity.json/oidc_key.json are migrated automatically on boot.\n" +
          "  Development-only opt-out (plaintext keys, NOT for anything exposed): CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED=1",
      );
      process.exit(1);
    }
    console.warn(
      "[keyvault] CACOPHONY_KEY_PASSPHRASE_UNENCRYPTED=1: server private keys are stored UNENCRYPTED (development opt-out)",
    );
  }
  // The data dir holds private key material, HSATs and password hashes:
  // 0700, created with it and healed for pre-0.3.1 installs.
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  chmodSync(dataDir, 0o700);
  const events = new EventBus();

  // The metadata database (M2): users, web sessions, HSAT/FSAT sessions,
  // device grants, sensitive nonces and RawR resources live in one SQLite
  // file; the pre-0.6.0 per-store JSON files are imported on first open.
  // Key material (identity.json, oidc_key.json) and blobs/ stay files.
  const store = new Store(dataDir);

  const identity = await ensureServerIdentity(dataDir, config.server.domain, keyPassphrase);
  const sessions = new SessionStore(store, events);
  const foreignSessions = new ForeignSessionStore(store, events);
  // Outbound s2s federation client (spec §5.2/§6.8/§9.6): fetches + verifies
  // foreign well-known discovery, server ID-Certs and actor ID-Certs, with
  // §9.6 cache-window honoring. allow_plain_http / allow_loopback / host
  // overrides are dev knobs — all default OFF.
  const federation = new FederationClient({
    allowPlainHttp: config.s2s.allow_plain_http,
    allowLoopback: config.s2s.allow_loopback,
    timeoutMs: config.s2s.timeout_ms,
    hostOverrides: new Map(Object.entries(config.s2s.host_overrides)),
  });
  // Locally issued actor ID-Certs (§6.7) and the §4.6 key-trial registry:
  // persisted in cacophony.db since v0.7.1 — a restart used to lose both,
  // which broke GET /idcert/actor/{fid} and the §12.2.1 migration legs until
  // the actor re-issued.
  const actorCerts = new ActorCertStore(store);
  const keyTrials = new KeyTrialStore(store);
  const rawr = new RawrStore(
    store,
    dataDir,
    { quotaBytes: config.rawr.quota_bytes, maxRidChars: config.rawr.max_rid_chars },
    events,
  );
  // §6.10 input-constrained device flow: device grants (hashed device codes,
  // short-lived user codes, HSAT handed out once at the next poll).
  const deviceGrants = new DeviceGrantStore(store, config.auth.device_redeem_grace_s);
  // §12.2.1 identity-migration redirects (v0.7.0): one redirect record per
  // source actor, dual-confirmation, 307 once active — 308 once the source
  // deletes their account (§12.2, v0.8.0; deleted-account marker = switch).
  const redirects = new RedirectStore(store);
  const deletedAccounts = new DeletedAccountStore(store);

  // --- M1: embedded OIDC provider + accounts + browser sessions -----------
  // v0.8.0/0.8.1: a (re-)created account purges a stale §12.2.1 redirect +
  // deleted marker for its FID — a fresh identity must not inherit the deleted
  // predecessor's 308 toward some third actor. The hook lives in
  // migration/purge.ts so the `account bind-upstream` CLI wires the exact
  // same behavior.
  const users = new UserStore(store, onUserCreatedPurge(store, config.server.domain));
  await bootstrapAdmin(
    users,
    config.auth.bootstrap_admin_username,
    config.auth.bootstrap_admin_password,
    config.server.domain,
  );
  const webSessions = new WebSessionStore(store, config.auth.web_session_ttl_s);
  const limiter = new LoginRateLimiter(config.auth.login_rate_limit_max, config.auth.login_rate_limit_window_s);
  const oidcKey = await ensureOidcKey(dataDir, keyPassphrase);
  const sensitiveNonces = new SensitiveNonceStore(store, config.auth.challenge_ttl_s);
  const sensitive = {
    issueChallenge: (fid: string, hsat: string) => ({
      nonce: sensitiveNonces.issue(fid, hsat),
      max_auth_age: config.auth.max_auth_age_s,
    }),
    validate: makeSensitiveValidator(config, oidcKey, sensitiveNonces),
  };

  // Upstream external IdP mode (M2): when configured, browser login is
  // delegated to the third-party OP (confidential OIDC client) and the
  // embedded password login is disabled.
  let upstream: UpstreamIdp | null = null;
  if (config.auth.upstream_idp) {
    upstream = new UpstreamIdp(config, { users, webSessions, events });
    console.log(
      `[auth] upstream external IdP mode: issuer=${config.auth.upstream_idp.issuer} client_id=${config.auth.upstream_idp.client_id} provision=${config.auth.upstream_idp.provision}`,
    );
  }

  const app = new Hono({ strict: false });

  app.get("/", (c) =>
    c.json({
      name: "cacophony",
      version: VERSION,
      well_known: "/.well-known/polyproto-core",
      core_api: `${config.server.public_base_url}/.p2/core/`,
      oidc_discovery: "/.well-known/openid-configuration",
    }),
  );

  // The embedded OIDC provider: /.well-known/openid-configuration, /jwks.json,
  // /authorize, /login, /authorize/consent, /token, /userinfo, /logout — and,
  // in upstream-IdP mode, /callback/upstream (the OP-facing client route).
  app.route("/", oidcProvider({ config, users, webSessions, sessions, events, key: oidcKey, limiter, upstream }));

  app.route("/", wellKnownRoute(config));
  app.route("/", coreRoute(config, identity, sessions, foreignSessions, federation, events, actorCerts, keyTrials, sensitive, redirects, deletedAccounts));
  // §12.2.1 identity migration: redirect establishment/removal routes.
  app.route("/", migrationRoute(config, sessions, foreignSessions, redirects, federation, events, actorCerts, keyTrials));
  // §12.5/§12.7 data export/import (v0.9.0): GET /data (key-trial gate) and
  // POST /migration/data (sensitive-action gate, atomic import).
  app.route("/", dataRoute({ config, store, sessions, foreignSessions, actorCerts, keyTrials, rawr, events, sensitive }));
  // §12.2 account deletion (v0.8.0): DELETE /account — sensitive action,
  // transactional sweep, surviving source-redirects answer 308 afterwards.
  app.route("/", accountRoute({
    config,
    store,
    sessions,
    foreignSessions,
    users,
    webSessions,
    deviceGrants,
    actorCerts,
    keyTrials,
    redirects,
    deletedAccounts,
    rawr,
    events,
    sensitive,
  }));
  // The §6.10 device flow: core API endpoints + the human verification page.
  app.route("/", deviceRoute({ config, users, webSessions, sessions, events, grants: deviceGrants }));
  if (config.rawr.enabled) {
    app.route("/", rawrRoute(rawr, sessions, foreignSessions, events, config.server.domain));
  }
  // Dev login is a testing backdoor — mounted only when explicitly enabled.
  if (config.auth.dev_login) {
    console.warn("[auth] dev login is ENABLED (CACOPHONY_DEV_LOGIN) — never expose this to the internet");
    app.route("/", devLoginRoute(config, sessions));
  }

  // §6.10 device-grant sweeper on a timer (v0.6.0): an approved grant whose
  // device never polls must not keep a raw HSAT on disk until unrelated
  // /device/authorize traffic happens to run the piggyback sweep.
  if (config.auth.device_sweep_interval_s > 0) {
    const timer = setInterval(() => {
      const dropped = deviceGrants.sweepExpired();
      if (dropped > 0) {
        console.log(`[device] periodic sweeper dropped ${dropped} expired grant(s)`);
      }
    }, config.auth.device_sweep_interval_s * 1000);
    // Do not keep the process alive just for the sweeper.
    timer.unref?.();
  }

  app.notFound((c) => c.json({ error: "not found" }, 404));
  app.onError((error, c) => {
    console.error("[error]", error);
    return c.json({ error: "internal server error" }, 500);
  });

  const server = serve({
    fetch: app.fetch,
    port: config.server.port,
    // Bind address from config/env (CACOPHONY_HOST); containers need 0.0.0.0.
    hostname: config.server.host,
  });
  await new Promise<void>((resolvePromise) => {
    if (server.listening) resolvePromise();
    else server.on("listening", () => resolvePromise());
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : config.server.port;
  console.log(
    `CACOPHONY_READY port=${port} host=${config.server.host} domain=${config.server.domain} issuer=${config.oidc.issuer}`,
  );
}
main().catch((error) => {
  // Key material errors (wrong passphrase, tampered envelope) fail closed
  // with a clean, operator-readable message — no stack trace.
  if (error instanceof KeyVaultError) {
    console.error(`[keyvault] ${error.message}`);
    process.exit(1);
  }
  console.error("fatal:", error);
  process.exit(1);
});
