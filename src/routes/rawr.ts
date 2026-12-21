// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import { requireAuth } from "../sessions/auth.js";
import type { SessionStore } from "../sessions/store.js";
import { RawrError, RawrStore, parseAccessProperties } from "../rawr/store.js";
import type { EventBus } from "../events/bus.js";

const CORE_BASE = "/.p2/core/v1";

/**
 * RawR routes (paths per polyproto.core-v1.0-beta.13.yaml):
 *   GET    /resource/resources       — list the caller's resources (limit, sort, previews)
 *   GET    /resource/usage           — storage quota usage
 *   POST   /resource/:rid            — upload (RID chosen by client, Content-Length required)
 *   GET    /resource/:rid            — download (public, or private with access)
 *   PUT    /resource/:rid            — modify access properties
 *   DELETE /resource/:rid            — delete
 *   GET    /resource/:rid/info/      — resource information
 */
export function rawrRoute(rawr: RawrStore, sessions: SessionStore, events: EventBus): Hono {
  const route = new Hono();
  void events; // wired into RawrStore; kept here for future per-route auditing

  route.use(`${CORE_BASE}/resource/*`, async (c, next) => {
    // RawR reads can be anonymous when the resource is public; uploads and
    // modifications always need a session. We resolve auth when a token is
    // present but only enforce it per-route.
    const header = c.req.header("Authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (match) {
      const result = sessions.authenticate(match[1]!);
      if (result) {
        c.set("auth", { fid: result.fid, sessionId: result.session.sessionId, token: match[1]! });
      }
    }
    await next();
  });

  // Static paths first — Hono matches in registration order, and
  // /resource/:rid would otherwise swallow /resource/resources and /usage.
  route.get(`${CORE_BASE}/resource/resources`, requireAuth(sessions), (c) => {
    const auth = c.get("auth");
    const limit = Number(c.req.query("limit") ?? "100");
    const items = rawr.list(auth.fid, Number.isFinite(limit) ? limit : 100);
    if (items.length === 0) {
      return c.body(null, 204);
    }
    // `previews` are not generated in v0; `sort` not yet implemented (TODO).
    return c.json(items.map((resourceInformation) => ({ resourceInformation })));
  });

  route.get(`${CORE_BASE}/resource/usage`, (c) => {
    const auth = c.get("auth");
    if (!auth) return c.json({ error: "missing bearer token" }, 401);
    return c.json(rawr.usage(auth.fid));
  });

  route.post(`${CORE_BASE}/resource/:rid`, requireAuth(sessions), async (c) => {
    const auth = c.get("auth");
    const rid = c.req.param("rid")!;
    const access = parseAccessProperties(c.req.query("resourceAccessProperties"));
    if (!access) {
      return c.json(
        { error: "resourceAccessProperties query parameter must be URL-encoded JSON" },
        400,
      );
    }
    const contentLength = c.req.header("Content-Length");
    const body = new Uint8Array(await c.req.arrayBuffer());
    try {
      rawr.upload(rid, body, contentLength, access, auth!.fid);
      return c.body(null, 204);
    } catch (error) {
      if (error instanceof RawrError) {
        return c.json(error.payload.reason ? error.payload : { error: error.message, ...error.payload }, error.status as 400 | 401 | 403 | 404 | 409 | 411 | 413 | 414);
      }
      throw error;
    }
  });

  route.get(`${CORE_BASE}/resource/:rid`, (c) => {
    const auth = c.get("auth");
    const rid = c.req.param("rid")!;
    try {
      const { body, meta } = rawr.read(rid, auth?.fid ?? null);
      const etag = `"${meta.sha256}"`;
      if (c.req.header("If-None-Match") === etag) {
        return c.body(null, 304);
      }
      c.header("Content-Type", "application/octet-stream");
      c.header("Content-Length", String(meta.size));
      c.header("ETag", etag);
      return c.body(new Uint8Array(body), 200);
    } catch (error) {
      if (error instanceof RawrError) {
        return c.json({ error: error.message }, error.status as 404);
      }
      throw error;
    }
  });

  route.put(`${CORE_BASE}/resource/:rid`, requireAuth(sessions), async (c) => {
    const auth = c.get("auth");
    const rid = c.req.param("rid")!;
    const access = parseAccessProperties(undefined) ?? (await c.req.json().catch(() => null));
    if (!access || typeof access.private !== "boolean" || typeof access.public !== "boolean") {
      return c.json({ error: "body must be a ResourceAccessProperties JSON object" }, 400);
    }
    try {
      rawr.modify(rid, auth!.fid, access);
      return c.body(null, 204);
    } catch (error) {
      if (error instanceof RawrError) {
        return c.json({ error: error.message }, error.status as 404);
      }
      throw error;
    }
  });

  route.delete(`${CORE_BASE}/resource/:rid`, requireAuth(sessions), (c) => {
    const auth = c.get("auth");
    const rid = c.req.param("rid")!;
    try {
      rawr.delete(rid, auth!.fid);
      return c.body(null, 204);
    } catch (error) {
      if (error instanceof RawrError) {
        return c.json({ error: error.message }, error.status as 404);
      }
      throw error;
    }
  });

  route.get(`${CORE_BASE}/resource/:rid/info/`, (c) => {
    const auth = c.get("auth");
    const rid = c.req.param("rid")!;
    try {
      return c.json([rawr.info(rid, auth?.fid ?? null)]);
    } catch (error) {
      if (error instanceof RawrError) {
        return c.json({ error: error.message }, error.status as 404);
      }
      throw error;
    }
  });

  route.get(`${CORE_BASE}/resource/:rid/info`, (c) => {
    const auth = c.get("auth");
    const rid = c.req.param("rid")!;
    try {
      return c.json([rawr.info(rid, auth?.fid ?? null)]);
    } catch (error) {
      if (error instanceof RawrError) {
        return c.json({ error: error.message }, error.status as 404);
      }
      throw error;
    }
  });

  return route;
}
