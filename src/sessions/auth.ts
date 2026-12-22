// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import type { Context, Next } from "hono";
import type { SessionStore } from "./store.js";
import type { ForeignSessionStore } from "./foreign.js";

export interface AuthContext {
  fid: string;
  sessionId: string | null;
  token: string;
  /** "home": HSAT from the witnessed OIDC flow; "foreign": FSAT from a completed key trial (§6.8). */
  origin: "home" | "foreign";
}

declare module "hono" {
  interface ContextVariableMap {
    auth: AuthContext;
  }
}

/**
 * Bearer-token middleware. Home actors authenticate with HSATs minted by the
 * OIDC token endpoint (§6.7); foreign actors authenticate with FSATs minted by
 * the key-trial completion endpoint (§6.8). Both are opaque tokens with the
 * same Authorization: Bearer shape — routes that must stay home-only check
 * the actor's domain (or the session's HSAT binding) themselves.
 */
export function requireAuth(store: SessionStore, foreign?: ForeignSessionStore) {
  return async (c: Context, next: Next) => {
    const header = c.req.header("Authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) {
      return c.json({ error: "missing bearer token" }, 401);
    }
    const result = store.authenticate(match[1]!);
    if (result) {
      c.set("auth", { fid: result.fid, sessionId: result.session.sessionId, token: match[1]!, origin: "home" });
      await next();
      return;
    }
    if (foreign) {
      const foreignResult = foreign.authenticate(match[1]!);
      if (foreignResult) {
        c.set("auth", {
          fid: foreignResult.fid,
          sessionId: foreignResult.session.sessionId,
          token: match[1]!,
          origin: "foreign",
        });
        await next();
        return;
      }
    }
    return c.json({ error: "invalid or revoked session token" }, 401);
  };
}
