// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { Context, Next } from "hono";
import { requireAuth } from "../sessions/auth.js";
import type { SessionStore } from "../sessions/store.js";
import type { ForeignSessionStore } from "../sessions/foreign.js";
import { RawrError, RawrStore, parseAccessProperties } from "../rawr/store.js";
import type { EventBus } from "../events/bus.js";
import { parseFid } from "../types.js";

const CORE_BASE = "/.p2/core/v1";

/**
 * RawR routes. Paths per the beta.15-era OpenAPI (`/.p2/core/v1/resource/...`);
 * the beta.15 prose (§7.3.1) addresses resources at
 * `/.p2/core/resource/<rid>` (no version segment), so the same handlers are
 * also mounted at the unversioned path for compatibility with prose-shaped
 * resource URIs.
 *
 *   GET    /resource/resources       — list the caller's resources (limit, sort, previews)
 *   GET    /resource/usage           — storage quota usage
 *   POST   /resource/:rid            — upload (RID chosen by client, Content-Length required)
 *   GET    /resource/:rid            — download (public, or private with access)
 *   PUT    /resource/:rid            — modify access properties
 *   DELETE /resource/:rid            — delete
 *   GET    /resource/:rid/info/      — resource information
 *
 * Error shapes per the OpenAPI upload contract:
 *   403 text/plain UPLOAD_FORBIDDEN · 409 text/plain DUPLICATE_RID
 *   411 text/plain LENGTH_REQUIRED · 413 JSON {reason: TOO_LARGE, remainingStorageBytes}
 *   414 JSON {reason: RID_TOO_LONG, charLimit}
 *
 * Private resources are never distinguished from missing ones: every
 * "not found or forbidden" answer is the identical ambiguous 404 (§7.3.1).
 */
export function rawrRoute(
  rawr: RawrStore,
  sessions: SessionStore,
  foreignSessions: ForeignSessionStore,
  events: EventBus,
  domain: string,
): Hono {
  const route = new Hono();
  void events; // wired into RawrStore; kept here for future per-route auditing

  const resolveAuth = async (c: Context, next: Next) => {
    // RawR reads can be anonymous when the resource is public; uploads and
    // modifications always need a session (HSAT for home actors, FSAT for
    // foreign actors — §6.8). We resolve auth when a token is present but
    // only enforce it per-route.
    const header = c.req.header("Authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (match) {
      const result = sessions.authenticate(match[1]!);
      if (result) {
        c.set("auth", { fid: result.fid, sessionId: result.session.sessionId, token: match[1]!, origin: "home" });
      } else {
        const foreignResult = foreignSessions.authenticate(match[1]!);
        if (foreignResult) {
          c.set("auth", {
            fid: foreignResult.fid,
            sessionId: foreignResult.session.sessionId,
            token: match[1]!,
            origin: "foreign",
          });
        }
      }
    }
    await next();
  };

  const mount = (base: string) => {
    // Static paths first — /resource/:rid would otherwise swallow
    // /resource/resources and /resource/usage.
    route.get(`${base}/resource/resources`, requireAuth(sessions, foreignSessions), (c) => {
      const auth = c.get("auth");
      const limitRaw = c.req.query("limit");
      const limit = limitRaw !== undefined && limitRaw !== "" ? Number(limitRaw) : 50;
      const sortRaw = c.req.query("sort");
      const sort =
        sortRaw === "SizeAsc" || sortRaw === "SizeDesc" || sortRaw === "NewestFirst" || sortRaw === "OldestFirst"
          ? sortRaw
          : undefined;
      void c.req.query("previews"); // previews are not generated in v0
      const items = rawr.list(auth.fid, Number.isFinite(limit) ? Math.max(0, limit) : 50, sort);
      if (items.length === 0) {
        return c.body(null, 204);
      }
      return c.json(items.map((resourceInformation) => ({ resourceInformation })));
    });

    route.get(`${base}/resource/usage`, requireAuth(sessions, foreignSessions), (c) => {
      const auth = c.get("auth");
      return c.json(rawr.usage(auth.fid));
    });

    route.post(`${base}/resource/:rid`, requireAuth(sessions, foreignSessions), async (c) => {
      const auth = c.get("auth");
      const rid = c.req.param("rid")!;
      // beta.15 §7.3.1: uploads belong to actors of this instance; foreign
      // actors must use their own home server's RawR.
      if (parseFid(auth.fid)?.domain !== domain) {
        return c.text("UPLOAD_FORBIDDEN", 403);
      }
      const access = parseAccessProperties(c.req.query("resourceAccessProperties"));
      if (!access) {
        return c.json(
          { error: "resourceAccessProperties query parameter must be URL-encoded JSON" },
          400,
        );
      }
      const contentLength = c.req.header("Content-Length");
      const body = new Uint8Array(await c.req.arrayBuffer());
      const contentType = c.req.header("Content-Type");
      try {
        rawr.upload(rid, body, contentLength, access, auth!.fid, contentType);
        return c.body(null, 204);
      } catch (error) {
        if (error instanceof RawrError) {
          return rawrErrorResponse(c, error);
        }
        throw error;
      }
    });

    route.get(`${base}/resource/:rid`, (c) => {
      const auth = c.get("auth");
      const rid = c.req.param("rid")!;
      try {
        const { body, meta } = rawr.read(rid, auth?.fid ?? null);
        const etag = `"${meta.sha256}"`;
        if (c.req.header("If-None-Match") === etag) {
          return c.body(null, 304);
        }
        c.header("Content-Type", meta.contentType ?? "application/octet-stream");
        c.header("Content-Length", String(meta.size));
        c.header("ETag", etag);
        return c.body(new Uint8Array(body), 200);
      } catch (error) {
        if (error instanceof RawrError) {
          return c.json({ error: error.message }, 404);
        }
        throw error;
      }
    });

    route.put(`${base}/resource/:rid`, requireAuth(sessions, foreignSessions), async (c) => {
      const auth = c.get("auth");
      const rid = c.req.param("rid")!;
      const access = (await c.req.json().catch(() => null)) as never;
      if (
        !access ||
        typeof (access as Record<string, unknown>)["private"] !== "boolean" ||
        typeof (access as Record<string, unknown>)["public"] !== "boolean"
      ) {
        return c.json({ error: "body must be a ResourceAccessProperties JSON object" }, 400);
      }
      try {
        rawr.modify(rid, auth!.fid, access);
        return c.body(null, 204);
      } catch (error) {
        if (error instanceof RawrError) {
          return c.json({ error: error.message }, 404);
        }
        throw error;
      }
    });

    route.delete(`${base}/resource/:rid`, requireAuth(sessions, foreignSessions), (c) => {
      const auth = c.get("auth");
      const rid = c.req.param("rid")!;
      try {
        rawr.delete(rid, auth!.fid);
        return c.body(null, 204);
      } catch (error) {
        if (error instanceof RawrError) {
          return c.json({ error: error.message }, 404);
        }
        throw error;
      }
    });

    route.get(`${base}/resource/:rid/info/`, (c) => {
      const auth = c.get("auth");
      const rid = c.req.param("rid")!;
      try {
        return c.json([rawr.info(rid, auth?.fid ?? null)]);
      } catch (error) {
        if (error instanceof RawrError) {
          return c.json({ error: error.message }, 404);
        }
        throw error;
      }
    });
    // Trailing-slash-less info variant (the OpenAPI path ends in a slash).
    route.get(`${base}/resource/:rid/info`, (c) => {
      const auth = c.get("auth");
      const rid = c.req.param("rid")!;
      try {
        return c.json([rawr.info(rid, auth?.fid ?? null)]);
      } catch (error) {
        if (error instanceof RawrError) {
          return c.json({ error: error.message }, 404);
        }
        throw error;
      }
    });
  };

  route.use(`${CORE_BASE}/resource/*`, resolveAuth);
  mount(CORE_BASE);
  // beta.15 §7.3.1 prose URI: /.p2/core/resource/<rid> (no version segment).
  route.use("/.p2/core/resource/*", resolveAuth);
  mount("/.p2/core");

  return route;
}

/** Map RawrError status/payload to the OpenAPI-defined error response shapes. */
function rawrErrorResponse(c: Context, error: RawrError) {
  switch (error.status) {
    case 403:
      return c.text("UPLOAD_FORBIDDEN", 403);
    case 409:
      return c.text("DUPLICATE_RID", 409);
    case 411:
      return c.text("LENGTH_REQUIRED", 411);
    case 413:
      return c.json(error.payload.reason ? error.payload : { reason: "TOO_LARGE" }, 413);
    case 414:
      return c.json(error.payload.reason ? error.payload : { reason: "RID_TOO_LONG" }, 414);
    default:
      return c.json({ error: error.message }, error.status as 400);
  }
}
