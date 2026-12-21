// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import type { Context, Next } from "hono";
import type { SessionStore } from "./store.js";

export interface AuthContext {
  fid: string;
  sessionId: string | null;
  token: string;
}

declare module "hono" {
  interface ContextVariableMap {
    auth: AuthContext;
  }
}

/**
 * Bearer-token middleware. Production polyproto clients authenticate via
 * OIDC-issued session tokens and prove key possession through key trials;
 * v0 accepts the HSAT stand-ins minted by the dev login route.
 */
export function requireAuth(store: SessionStore) {
  return async (c: Context, next: Next) => {
    const header = c.req.header("Authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) {
      return c.json({ error: "missing bearer token" }, 401);
    }
    const result = store.authenticate(match[1]!);
    if (!result) {
      return c.json({ error: "invalid or revoked session token" }, 401);
    }
    c.set("auth", { fid: result.fid, sessionId: result.session.sessionId, token: match[1]! });
    await next();
  };
}
