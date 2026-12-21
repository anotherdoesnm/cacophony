// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse } from "smol-toml";

export interface CacophonyConfig {
  server: {
    domain: string;
    port: number;
    data_dir: string;
    mail: string;
    admin_fid?: string;
    oidc_issuer: string;
  };
  identity: {
    cert_validity_days: number;
  };
  rawr: {
    enabled: boolean;
    quota_bytes: number;
    max_rid_chars: number;
  };
}

const DEFAULTS: CacophonyConfig = {
  server: {
    domain: "cacophony.test",
    port: 8477,
    data_dir: "./data",
    mail: "admin@cacophony.test",
    admin_fid: undefined,
    oidc_issuer: "",
  },
  identity: {
    cert_validity_days: 365,
  },
  rawr: {
    enabled: true,
    quota_bytes: 1024 * 1024 * 1024,
    max_rid_chars: 64,
  },
};

function deepMerge<T>(base: T, patch: Record<string, unknown>): T {
  const out = { ...(base as Record<string, unknown>) };
  for (const [key, value] of Object.entries(patch)) {
    const current = out[key];
    if (
      value !== null &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      current !== null &&
      typeof current === "object" &&
      !Array.isArray(current)
    ) {
      out[key] = deepMerge(current, value as Record<string, unknown>);
    } else if (value !== undefined) {
      out[key] = value;
    }
  }
  return out as T;
}

/**
 * Load config from a TOML file, then apply CACOPHONY_* environment overrides.
 * Resolution order: defaults < cacophony.toml < environment variables.
 */
export function loadConfig(configPath?: string): CacophonyConfig {
  let fileConfig: Partial<CacophonyConfig> = {};
  const candidates = [
    configPath,
    process.env["CACOPHONY_CONFIG"],
    resolve(process.cwd(), "cacophony.toml"),
  ].filter((p): p is string => Boolean(p));

  for (const path of candidates) {
    try {
      const text = readFileSync(path, "utf-8");
      fileConfig = parse(text) as Partial<CacophonyConfig>;
      break;
    } catch {
      // Missing or unreadable file: try the next candidate silently.
    }
  }

  let config = deepMerge(DEFAULTS, fileConfig as Record<string, unknown>);

  if (process.env["CACOPHONY_PORT"]) {
    config.server.port = Number(process.env["CACOPHONY_PORT"]);
  }
  if (process.env["CACOPHONY_DATA"]) {
    config.server.data_dir = process.env["CACOPHONY_DATA"];
  }
  if (process.env["CACOPHONY_DOMAIN"]) {
    config.server.domain = process.env["CACOPHONY_DOMAIN"];
  }

  if (!config.server.oidc_issuer) {
    // v0: no built-in IdP yet; point the advertised issuer at the dev login page.
    config.server.oidc_issuer = `http://127.0.0.1:${config.server.port}/dev`;
  }

  return config;
}
