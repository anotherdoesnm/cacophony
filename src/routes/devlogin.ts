// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { CacophonyConfig } from "../config.js";
import type { SessionStore } from "../sessions/store.js";

/**
 * POST /.p2/dev/login — v0 session minting, OFF BY DEFAULT.
 *
 * This is not authentication: it hands out a bearer HSAT stand-in without
 * checking anything, purely so the rest of the slice is testable in
 * environments without a browser. Enable with CACOPHONY_DEV_LOGIN=1 (or
 * [auth].dev_login = true). The route is not mounted at all when disabled,
 * so it answers 404 like every other unimplemented route.
 */
export function devLoginRoute(
  config: CacophonyConfig,
  sessions: SessionStore,
): Hono {
  const route = new Hono();

  route.post("/.p2/dev/login", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      fid?: string;
      clientHint?: string;
    };
    const fid = (body.fid ?? "").toLowerCase();
    if (!fid.endsWith(`@${config.server.domain}`)) {
      return c.json(
        { error: `dev login only serves local actors (@${config.server.domain})` },
        403,
      );
    }
    const { token, record } = sessions.createSession(fid, body.clientHint);
    return c.json({
      hsat: token,
      session: record,
      note: "dev-only token; the witnessed OIDC flow (spec §6.7) is the production path",
    });
  });

  return route;
}
