// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { CacophonyConfig } from "../config.js";

/**
 * GET /.well-known/polyproto-core
 * Shape per polyproto.well_known-v1.0.yaml: { api, oidc_issuer }.
 */
export function wellKnownRoute(config: CacophonyConfig): Hono {
  const route = new Hono();
  route.get("/.well-known/polyproto-core", (c) => {
    return c.json({
      api: `http://127.0.0.1:${config.server.port}/.p2/core/`,
      oidc_issuer: config.server.oidc_issuer,
    });
  });
  return route;
}
