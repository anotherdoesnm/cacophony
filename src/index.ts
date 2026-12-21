// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import "reflect-metadata";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { loadConfig } from "./config.js";
import { ensureServerIdentity } from "./idcert/ca.js";
import { SessionStore } from "./sessions/store.js";
import { RawrStore } from "./rawr/store.js";
import { EventBus } from "./events/bus.js";
import { wellKnownRoute } from "./routes/wellknown.js";
import { coreRoute } from "./routes/core.js";
import { rawrRoute } from "./routes/rawr.js";
import { resolve } from "node:path";

async function main(): Promise<void> {
  const config = loadConfig();
  const dataDir = resolve(config.server.data_dir);
  const events = new EventBus();

  const identity = await ensureServerIdentity(dataDir, config.server.domain);
  const sessions = new SessionStore(dataDir, events);
  const actorCerts = new Map<
    string,
    Array<{ pem: string; serial: string; sessionId: string; invalidatedAt?: number }>
  >();
  const keyTrials = new Map<string, { trial: string; expires: number; completions: unknown[] }>();
  const rawr = new RawrStore(
    dataDir,
    { quotaBytes: config.rawr.quota_bytes, maxRidChars: config.rawr.max_rid_chars },
    events,
  );

  const app = new Hono({ strict: false });

  app.get("/", (c) =>
    c.json({
      name: "cacophony",
      version: "0.2.0",
      well_known: "/.well-known/polyproto-core",
      core_api: `${config.server.public_base_url}/.p2/core/`,
    }),
  );

  app.route("/", wellKnownRoute(config));
  app.route("/", coreRoute(config, identity, sessions, events, actorCerts, keyTrials));
  if (config.rawr.enabled) {
    app.route("/", rawrRoute(rawr, sessions, events, config.server.domain));
  }

  app.notFound((c) => c.json({ error: "not found" }, 404));
  app.onError((error, c) => {
    console.error("[error]", error);
    return c.json({ error: "internal server error" }, 500);
  });

  const server = serve({ fetch: app.fetch, port: config.server.port, hostname: "127.0.0.1" });
  await new Promise<void>((resolvePromise) => {
    if (server.listening) resolvePromise();
    else server.on("listening", () => resolvePromise());
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : config.server.port;
  console.log(`CACOPHONY_READY port=${port} domain=${config.server.domain}`);
}
main().catch((error) => {
  console.error("fatal:", error);
  process.exit(1);
});
