// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse } from "smol-toml";

export interface UpstreamIdpConfig {
  /** Upstream OP issuer identifier (the `iss` the ID token must carry). */
  issuer: string;
  /** Confidential client registration at the upstream OP. */
  client_id: string;
  /** Omitted for a public ("none") client auth method. */
  client_secret?: string;
  /** Requested scopes; `openid` is always included. Default: "openid". */
  scopes: string;
  /** Token endpoint auth: client_secret_basic | client_secret_post | none. */
  auth_method: "client_secret_basic" | "client_secret_post" | "none";
  /** Allow an http:// upstream issuer — dev/test only (loopback is always allowed). */
  allow_plain_http: boolean;
  /** `auto`: create the local account on first login; `existing`: only
   * pre-existing (upstream-bound) accounts may log in. Default: `auto`. */
  provision: "auto" | "existing";
}

export interface CacophonyConfig {
  server: {
    domain: string;
    /** Bind address. Use 0.0.0.0 to listen on all interfaces (containers!). */
    host: string;
    port: number;
    data_dir: string;
    mail: string;
    admin_fid?: string;
    /** Public origin clients use to reach this server ("actual domain name", spec §5.2). */
    public_base_url: string;
    /** URL of the OIDC Provider configuration document (well-known `oidc_discovery`, spec §5.2). */
    oidc_discovery: string;
  };
  identity: {
    /** beta.15 §6.1.3: actor ID-Cert lifetime SHOULD be max 60 days. */
    cert_validity_days: number;
  };
  auth: {
    /** Dev login route (POST /.p2/dev/login), v0 stand-in — default OFF. */
    dev_login: boolean;
    /** Created on first boot when the user store is empty. */
    bootstrap_admin_username?: string;
    bootstrap_admin_password?: string;
    /** Failed logins per IP+username before 429. */
    login_rate_limit_max: number;
    login_rate_limit_window_s: number;
    /** Lifetime of the browser login session cookie. */
    web_session_ttl_s: number;
    /** Sensitive-action challenge nonce lifetime (§6.6.2 "challenge TTL"). */
    challenge_ttl_s: number;
    /** max_auth_age advertised in sensitive-action challenges (§6.6.1: use 120). */
    max_auth_age_s: number;
    /** Key-trial challenge string lifetime (§4.6 "expires"). */
    keytrial_ttl_s: number;
    /** Input-constrained device flow (§6.10): user_code / device_code lifetime
     *  — the spec recommends at most 10 minutes. */
    device_user_code_ttl_s: number;
    /** §6.10 polling interval in seconds; slow_down adds 5 s each time. */
    device_poll_interval_s: number;
    /** Periodic device-grant sweeper interval in seconds (0 disables the timer;
     * the sweeper also piggybacks on every /device/authorize). Default 60. */
    device_sweep_interval_s: number;
    /** Retention past expiry for device grants before the sweeper drops them
     * (bounded raw-HSAT / stale-grant life; late polls still answer the
     * spec-defined expired_token inside this window). Default 300. */
    device_redeem_grace_s: number;
    /** `auto` derives from public_base_url scheme; `true`/`false` force. */
    secure_cookies: "auto" | boolean;
    /** Upstream external IdP mode: when set, browser login is delegated to this
     * OP and the embedded password login is disabled (spec §6.1 "upstream IdP
     * deployment", M2). Null/absent = embedded-IdP login. */
    upstream_idp?: UpstreamIdpConfig;
  };
  oidc: {
    /** Issuer identifier. Defaults to server.public_base_url. */
    issuer: string;
    /** Accepted public client ids (PKCE only, token_endpoint_auth_methods_supported: ["none"]). */
    client_ids: string[];
    /** Accepted redirect_uri allowlist for the public clients. */
    redirect_uris: string[];
    /** Authorization code lifetime (one-time codes). */
    code_ttl_s: number;
    access_token_ttl_s: number;
    id_token_ttl_s: number;
  };
  rawr: {
    enabled: boolean;
    quota_bytes: number;
    /** Reported as `charLimit` in RID_TOO_LONG responses (uint8). */
    max_rid_chars: number;
  };
  migration: {
    /** §12.7 import: cap on the gzip request body (default 256 MiB). */
    import_max_body_bytes: number;
    /** §12.7 import: cap on the number of FILE entries in the archive. */
    import_max_files: number;
    /** §12.7 import: cap on total unpacked bytes (tar bomb guard). */
    import_max_unpacked_bytes: number;
  };
  s2s: {
    /** Allow plain http:// for outbound federation requests (dev/test only). */
    allow_plain_http: boolean;
    /** Allow loopback targets over plain http for outbound federation
     * (dev/test only — a FID with a literal loopback domain is an SSRF
     * vector on public instances; default off since v0.6.0). */
    allow_loopback: boolean;
    /** Per-request timeout for outbound federation fetches. */
    timeout_ms: number;
    /** Dev/test: domain -> base URL map so loopback instances can federate without DNS. */
    host_overrides: Record<string, string>;
  };
}

const DEFAULTS: CacophonyConfig = {
  server: {
    domain: "cacophony.test",
    host: "127.0.0.1",
    port: 8477,
    data_dir: "./data",
    mail: "admin@cacophony.test",
    admin_fid: undefined,
    public_base_url: "",
    oidc_discovery: "",
  },
  identity: {
    cert_validity_days: 60,
  },
  auth: {
    dev_login: false,
    bootstrap_admin_username: undefined,
    bootstrap_admin_password: undefined,
    login_rate_limit_max: 5,
    login_rate_limit_window_s: 900,
    web_session_ttl_s: 7 * 24 * 3600,
    challenge_ttl_s: 600,
    max_auth_age_s: 120,
    keytrial_ttl_s: 300,
    device_user_code_ttl_s: 600,
    device_poll_interval_s: 5,
    device_sweep_interval_s: 60,
    device_redeem_grace_s: 300,
    secure_cookies: "auto",
    upstream_idp: undefined,
  },
  oidc: {
    issuer: "",
    client_ids: ["cacophony-web"],
    redirect_uris: [],
    code_ttl_s: 120,
    access_token_ttl_s: 3600,
    id_token_ttl_s: 300,
  },
  rawr: {
    enabled: true,
    quota_bytes: 1024 * 1024 * 1024,
    max_rid_chars: 128,
  },
  migration: {
    import_max_body_bytes: 256 * 1024 * 1024,
    import_max_files: 4096,
    import_max_unpacked_bytes: 512 * 1024 * 1024,
  },
  s2s: {
    allow_plain_http: false,
    allow_loopback: false,
    timeout_ms: 8000,
    host_overrides: {},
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

const boolEnv = (raw: string): boolean | null => {
  if (raw === "1" || raw.toLowerCase() === "true") return true;
  if (raw === "0" || raw.toLowerCase() === "false") return false;
  return null;
};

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

  const config = deepMerge(DEFAULTS, fileConfig as Record<string, unknown>);

  // --- [server] -------------------------------------------------------------
  if (process.env["CACOPHONY_PORT"]) {
    config.server.port = Number(process.env["CACOPHONY_PORT"]);
  }
  if (process.env["CACOPHONY_HOST"]) {
    config.server.host = process.env["CACOPHONY_HOST"];
  }
  if (process.env["CACOPHONY_DATA"]) {
    config.server.data_dir = process.env["CACOPHONY_DATA"];
  }
  if (process.env["CACOPHONY_DOMAIN"]) {
    config.server.domain = process.env["CACOPHONY_DOMAIN"];
  }
  if (process.env["CACOPHONY_PUBLIC_BASE_URL"]) {
    config.server.public_base_url = process.env["CACOPHONY_PUBLIC_BASE_URL"];
  }

  // --- [auth] ----------------------------------------------------------------
  const devLogin = process.env["CACOPHONY_DEV_LOGIN"] !== undefined
    ? boolEnv(process.env["CACOPHONY_DEV_LOGIN"])
    : null;
  if (devLogin !== null) {
    config.auth.dev_login = devLogin;
  }
  if (process.env["CACOPHONY_ADMIN_USERNAME"]) {
    config.auth.bootstrap_admin_username = process.env["CACOPHONY_ADMIN_USERNAME"];
  }
  if (process.env["CACOPHONY_ADMIN_PASSWORD"]) {
    config.auth.bootstrap_admin_password = process.env["CACOPHONY_ADMIN_PASSWORD"];
  }
  if (process.env["CACOPHONY_KEYTRIAL_TTL_S"]) {
    config.auth.keytrial_ttl_s = Number(process.env["CACOPHONY_KEYTRIAL_TTL_S"]);
  }
  if (process.env["CACOPHONY_DEVICE_USER_CODE_TTL_S"]) {
    config.auth.device_user_code_ttl_s = Number(process.env["CACOPHONY_DEVICE_USER_CODE_TTL_S"]);
  }
  if (process.env["CACOPHONY_DEVICE_POLL_INTERVAL_S"]) {
    config.auth.device_poll_interval_s = Number(process.env["CACOPHONY_DEVICE_POLL_INTERVAL_S"]);
  }
  if (process.env["CACOPHONY_DEVICE_SWEEP_INTERVAL_S"]) {
    config.auth.device_sweep_interval_s = Number(process.env["CACOPHONY_DEVICE_SWEEP_INTERVAL_S"]);
  }
  if (process.env["CACOPHONY_DEVICE_GRACE_S"]) {
    config.auth.device_redeem_grace_s = Number(process.env["CACOPHONY_DEVICE_GRACE_S"]);
  }

  // --- [auth.upstream_idp] -----------------------------------------------------
  const envIssuer = process.env["CACOPHONY_UPSTREAM_IDP_ISSUER"];
  const envClientId = process.env["CACOPHONY_UPSTREAM_IDP_CLIENT_ID"];
  if (envIssuer && envClientId) {
    const fileUpstream = (config.auth.upstream_idp ?? {}) as Partial<UpstreamIdpConfig>;
    config.auth.upstream_idp = {
      issuer: envIssuer,
      client_id: envClientId,
      client_secret: process.env["CACOPHONY_UPSTREAM_IDP_CLIENT_SECRET"] ?? fileUpstream.client_secret,
      scopes: fileUpstream.scopes ?? "openid",
      auth_method: fileUpstream.auth_method ?? "client_secret_basic",
      allow_plain_http: fileUpstream.allow_plain_http ?? false,
      provision: fileUpstream.provision ?? "auto",
    };
  }
  if (config.auth.upstream_idp) {
    const upstream = config.auth.upstream_idp;
    if (!upstream.scopes.split(/\s+/).includes("openid")) {
      upstream.scopes = `openid ${upstream.scopes}`.trim();
    }
    if (upstream.auth_method !== "none" && !upstream.client_secret) {
      throw new Error(
        "[config] auth.upstream_idp requires client_secret unless auth_method = \"none\" (CACOPHONY_UPSTREAM_IDP_CLIENT_SECRET)",
      );
    }
  }

  // --- [migration] (§12.7 import ceilings, v0.9.1) ---------------------------
  if (process.env["CACOPHONY_IMPORT_MAX_BODY_BYTES"]) {
    config.migration.import_max_body_bytes = Number(process.env["CACOPHONY_IMPORT_MAX_BODY_BYTES"]);
  }
  if (process.env["CACOPHONY_IMPORT_MAX_FILES"]) {
    config.migration.import_max_files = Number(process.env["CACOPHONY_IMPORT_MAX_FILES"]);
  }
  if (process.env["CACOPHONY_IMPORT_MAX_UNPACKED_BYTES"]) {
    config.migration.import_max_unpacked_bytes = Number(process.env["CACOPHONY_IMPORT_MAX_UNPACKED_BYTES"]);
  }

  // --- [s2s] -----------------------------------------------------------------
  const s2sAllowHttp = process.env["CACOPHONY_S2S_ALLOW_HTTP"]
    ? boolEnv(process.env["CACOPHONY_S2S_ALLOW_HTTP"])
    : null;
  if (s2sAllowHttp !== null) {
    config.s2s.allow_plain_http = s2sAllowHttp;
  }
  const s2sAllowLoopback = process.env["CACOPHONY_S2S_ALLOW_LOOPBACK"]
    ? boolEnv(process.env["CACOPHONY_S2S_ALLOW_LOOPBACK"])
    : null;
  if (s2sAllowLoopback !== null) {
    config.s2s.allow_loopback = s2sAllowLoopback;
  }
  if (process.env["CACOPHONY_S2S_TIMEOUT_MS"]) {
    config.s2s.timeout_ms = Number(process.env["CACOPHONY_S2S_TIMEOUT_MS"]);
  }
  if (process.env["CACOPHONY_S2S_HOST_OVERRIDES"]) {
    try {
      config.s2s.host_overrides = JSON.parse(process.env["CACOPHONY_S2S_HOST_OVERRIDES"]) as Record<
        string,
        string
      >;
    } catch {
      console.error("[config] CACOPHONY_S2S_HOST_OVERRIDES is not valid JSON; ignoring");
    }
  }

  // --- [oidc] ----------------------------------------------------------------
  if (process.env["CACOPHONY_ISSUER"]) {
    config.oidc.issuer = process.env["CACOPHONY_ISSUER"];
  }

  if (!config.server.public_base_url) {
    // Dev default: the "actual domain name" is localhost.
    config.server.public_base_url = `http://127.0.0.1:${config.server.port}`;
  }
  if (!config.oidc.issuer) {
    config.oidc.issuer = config.server.public_base_url;
  }
  // Default redirect allowlist: the public origin's callback plus localhost
  // development callbacks. Override via [oidc].redirect_uris for production.
  if (config.oidc.redirect_uris.length === 0) {
    config.oidc.redirect_uris = [
      `${config.server.public_base_url}/callback`,
      "http://127.0.0.1/callback",
      "http://localhost/callback",
    ];
  }
  // v0.3.0: the built-in OIDC provider is live — advertise its discovery doc.
  if (!config.server.oidc_discovery) {
    config.server.oidc_discovery = `${config.server.public_base_url}/.well-known/openid-configuration`;
  }

  return config;
}
