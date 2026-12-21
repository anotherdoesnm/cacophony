// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { CacophonyConfig } from "../config.js";

/**
 * GET /.well-known/polyproto-core
 *
 * Shape per the beta.15 prose (§3.1):
 *   { "api": "[actual domain]/.p2/core/", "oidc_discovery": "[OP config doc URL]" }
 *
 * Note: the beta.13-era OpenAPI well_known snapshot calls the second field
 * `oidc_issuer`; the beta.15 prose renamed it to `oidc_discovery` and defines
 * it as the URL of the IdP's OpenID Provider configuration document. We follow
 * the prose.
 */
export function wellKnownRoute(config: CacophonyConfig): Hono {
  const route = new Hono();
  route.get("/.well-known/polyproto-core", (c) => {
    return c.json({
      api: `${config.server.public_base_url}/.p2/core/`,
      oidc_discovery: config.server.oidc_discovery,
    });
  });
  return route;
}
