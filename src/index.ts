// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import "reflect-metadata";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { loadConfig } from "./config.js";
import { ensureServerIdentity } from "./idcert/ca.js";
import { SessionStore } from "./sessions/store.js";
import { ForeignSessionStore } from "./sessions/foreign.js";
import { FederationClient } from "./s2s/federation.js";
import { RawrStore } from "./rawr/store.js";
import { EventBus } from "./events/bus.js";
import { wellKnownRoute } from "./routes/wellknown.js";
import { coreRoute } from "./routes/core.js";
import { rawrRoute } from "./routes/rawr.js";
import { devLoginRoute } from "./routes/devlogin.js";
import { deviceRoute, DeviceGrantStore } from "./routes/device.js";
import { UserStore, bootstrapAdmin } from "./auth/accounts.js";
import { WebSessionStore, LoginRateLimiter } from "./auth/websessions.js";
import { ensureOidcKey } from "./oidc/keys.js";
import { oidcProvider } from "./oidc/provider.js";
import { SensitiveNonceStore, makeSensitiveValidator } from "./oidc/sensitive.js";
import { resolve } from "node:path";
import { mkdirSync, chmodSync } from "node:fs";

async function main(): Promise<void> {
  const config = loadConfig();
  const dataDir = resolve(config.server.data_dir);
  // The data dir holds private key material, HSATs and password hashes:
  // 0700, created with it and healed for pre-0.3.1 installs.
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  chmodSync(dataDir, 0o700);
  const events = new EventBus();

  const identity = await ensureServerIdentity(dataDir, config.server.domain);
  const sessions = new SessionStore(dataDir, events);
  const foreignSessions = new ForeignSessionStore(dataDir, events);
  // Outbound s2s federation client (spec §5.2/§6.8/§9.6): fetches + verifies
  // foreign well-known discovery, server ID-Certs and actor ID-Certs, with
  // §9.6 cache-window honoring. Host overrides + plain-http are dev knobs.
  const federation = new FederationClient({
    allowPlainHttp: config.s2s.allow_plain_http,
    timeoutMs: config.s2s.timeout_ms,
    hostOverrides: new Map(Object.entries(config.s2s.host_overrides)),
  });
  const actorCerts = new Map<
    string,
    Array<{ pem: string; serial: string; sessionId: string; invalidatedAt?: number }>
  >();
  const keyTrials = new Map<
    string,
    { trial: string; expires: number; completions: Array<{ fid: string; serialNumber: number; signature: string }> }
  >();
  const rawr = new RawrStore(
    dataDir,
    { quotaBytes: config.rawr.quota_bytes, maxRidChars: config.rawr.max_rid_chars },
    events,
  );
  // §6.10 input-constrained device flow: device grants (hashed device codes,
  // short-lived user codes, HSAT handed out once at the next poll).
  const deviceGrants = new DeviceGrantStore(dataDir);

  // --- M1: embedded OIDC provider + accounts + browser sessions -----------
  const users = new UserStore(dataDir);
  await bootstrapAdmin(
    users,
    config.auth.bootstrap_admin_username,
    config.auth.bootstrap_admin_password,
    config.server.domain,
  );
  const webSessions = new WebSessionStore(dataDir, config.auth.web_session_ttl_s);
  const limiter = new LoginRateLimiter(config.auth.login_rate_limit_max, config.auth.login_rate_limit_window_s);
  const oidcKey = await ensureOidcKey(dataDir);
  const sensitiveNonces = new SensitiveNonceStore(dataDir, config.auth.challenge_ttl_s);
  const sensitive = {
    issueChallenge: (fid: string, hsat: string) => ({
      nonce: sensitiveNonces.issue(fid, hsat),
      max_auth_age: config.auth.max_auth_age_s,
    }),
    validate: makeSensitiveValidator(config, oidcKey, sensitiveNonces),
  };

  const app = new Hono({ strict: false });

  app.get("/", (c) =>
    c.json({
      name: "cacophony",
      version: "0.5.1",
      well_known: "/.well-known/polyproto-core",
      core_api: `${config.server.public_base_url}/.p2/core/`,
      oidc_discovery: "/.well-known/openid-configuration",
    }),
  );

  // The embedded OIDC provider: /.well-known/openid-configuration, /jwks.json,
  // /authorize, /login, /authorize/consent, /token, /userinfo, /logout.
  app.route("/", oidcProvider({ config, users, webSessions, sessions, events, key: oidcKey, limiter }));

  app.route("/", wellKnownRoute(config));
  app.route("/", coreRoute(config, identity, sessions, foreignSessions, federation, events, actorCerts, keyTrials, sensitive));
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
  console.error("fatal:", error);
  process.exit(1);
});
