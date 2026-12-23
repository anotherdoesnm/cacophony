// SPDX-FileCopyrightText: 2026 Cacophony contributors
//
// SPDX-License-Identifier: MPL-2.0

import { Hono } from "hono";
import type { Context } from "hono";
import { getConnInfo } from "@hono/node-server/conninfo";
import type { CacophonyConfig } from "../config.js";
import type { UserStore, UserRecord } from "../auth/accounts.js";
import {
  WebSessionStore,
  LoginRateLimiter,
  SESSION_COOKIE,
  preSessionCsrfCookie,
  verifyPreSessionCsrf,
} from "../auth/websessions.js";
import type { SessionStore } from "../sessions/store.js";
import type { EventBus } from "../events/bus.js";
import type { OidcSigningKey } from "./keys.js";
import { exportPublicJwk, jwksDocument } from "./keys.js";
import { AuthCodeStore, parseScope } from "./codes.js";
import { signIdToken, pkceChallengeFromVerifier, isPkceVerifierShape, MAX_AGE_LEEWAY_S } from "./jwt.js";
import type { UpstreamIdp } from "./upstream.js";
import { UpstreamError } from "./upstream.js";
import { randomBytes } from "node:crypto";

const PRELOGIN_CSRF_COOKIE = "cacophony_csrf";
/** One-time marker that an interactive (re-)login just completed; consumed
 * by GET /authorize when it satisfies prompt=login. */
const REAUTH_COOKIE = "cacophony_xauth_ok";

interface OidcDependencies {
  config: CacophonyConfig;
  users: UserStore;
  webSessions: WebSessionStore;
  sessions: SessionStore;
  events: EventBus;
  key: OidcSigningKey;
  limiter: LoginRateLimiter;
  /** Upstream external IdP mode (M2): non-null when [auth.upstream_idp] is
   * configured — browser login delegates to the upstream OP and the embedded
   * password login is disabled. */
  upstream: UpstreamIdp | null;
}

/** The authorize request parameters, validated. */
interface AuthorizeParams {
  clientId: string;
  redirectUri: string;
  scopes: string[];
  scope: string;
  state?: string;
  nonce?: string;
  codeChallenge: string;
  prompt?: string;
  maxAge?: number;
}

type ValidationOutcome =
  | { kind: "params"; params: AuthorizeParams }
  | { kind: "page"; message: string }
  | { kind: "redirect"; error: string; description: string; redirectUri: string; state?: string };

interface AccessTokenRecord {
  token: string;
  fid: string;
  userId: string;
  scope: string;
  expiresAt: number;
}

// --- small helpers ------------------------------------------------------------

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (name) out[name] = value;
  }
  return out;
}

function setCookie(
  c: Context,
  name: string,
  value: string,
  attrs: { maxAge?: number; httpOnly?: boolean; secure: boolean },
): void {
  const parts = [`${name}=${value}`, "Path=/", "SameSite=Lax"];
  if (attrs.httpOnly !== false) parts.push("HttpOnly");
  if (attrs.secure) parts.push("Secure");
  if (attrs.maxAge !== undefined) parts.push(`Max-Age=${attrs.maxAge}`);
  c.header("Set-Cookie", parts.join("; "), { append: true });
}

/**
 * Validate the `next` parameter of login pages: relative, server-generated
 * continuation URLs only — the interactive OIDC authorize page (`/authorize`,
 * possibly with query) and the §6.10 device verification page (`/device`,
 * possibly with our own `?error=` feedback). The value arrives already
 * URL-decoded from query/form parsing — do NOT decode again, or nonce values
 * containing '%' escapes get corrupted. Anything else (open redirect,
 * protocol-relative `//host`, foreign path) falls back to `/authorize`.
 */
const NEXT_PATHS = ["/authorize", "/device"] as const;

function safeNext(rawNext: string | undefined): string {
  if (rawNext && !rawNext.startsWith("//") && NEXT_PATHS.some((p) => rawNext.startsWith(p))) {
    return rawNext;
  }
  return "/authorize";
}

function clientIp(c: Context): string {
  try {
    return getConnInfo(c).remote.address ?? "local";
  } catch {
    return "local";
  }
}

// --- HTML shells ----------------------------------------------------------------

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — cacophony</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, sans-serif; margin: 0; min-height: 100vh; display: flex;
         align-items: center; justify-content: center; background: #f6f6f8; color: #1c1c22; }
  @media (prefers-color-scheme: dark) { body { background: #16161c; color: #e8e8ee; } }
  .card { background: #fff; border-radius: 10px; box-shadow: 0 4px 24px rgba(0,0,0,.08);
          padding: 2rem; width: min(26rem, 92vw); }
  @media (prefers-color-scheme: dark) { .card { background: #20202a; } }
  h1 { font-size: 1.1rem; margin: 0 0 1rem; }
  p { font-size: .9rem; line-height: 1.5; }
  label { display: block; font-size: .8rem; margin: .8rem 0 .2rem; opacity: .8; }
  input[type=text], input[type=password] { width: 100%; box-sizing: border-box; padding: .5rem;
        border: 1px solid #ccc; border-radius: 6px; font-size: .95rem; background: transparent; }
  button { margin-top: 1rem; padding: .55rem 1.1rem; border: 0; border-radius: 6px; cursor: pointer;
           font-size: .95rem; background: #6c5ce7; color: #fff; }
  button.secondary { background: transparent; border: 1px solid #ccc; color: inherit; }
  .error { color: #b00020; font-size: .85rem; margin-top: .8rem; }
  ul { padding-left: 1.2rem; font-size: .85rem; }
  code { font-size: .8rem; opacity: .75; word-break: break-all; }
</style>
</head>
<body><div class="card">${body}</div></body>
</html>`;
}

function loginForm(nextParam: string, error: string, username: string, csrf: string): string {
  return page(
    "Sign in",
    `<h1>Sign in to cacophony</h1>
    ${error ? `<p class="error">${escapeHtml(error)}</p>` : ""}
    <form method="post" action="/login">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <input type="hidden" name="next" value="${escapeHtml(nextParam)}">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" autocomplete="username" required value="${escapeHtml(username)}">
      <label for="password">Password</label>
      <input type="password" id="password" name="password" autocomplete="current-password" required>
      <button type="submit">Sign in</button>
    </form>`,
  );
}

// --- the provider -----------------------------------------------------------------

/**
 * The embedded OIDC provider (Authorization Code + PKCE S256, public clients,
 * EdDSA ID tokens) — the "IdP leg" of the Witnessed Authorization Code Flow
 * (spec §6.1/§6.7). Cacophony hosts both roles in one process, so the
 * "witnessing" happens at its own token endpoint: the HSAT is minted only
 * after a successful code exchange.
 *
 *   GET  /.well-known/openid-configuration   — provider metadata
 *   GET  /.well-known/jwks.json              — Ed25519 public key
 *   GET  /authorize                          — validates the request, login + consent
 *   GET  /login · POST /login                — browser login (accounts, scrypt)
 *   POST /authorize/consent                  — consent decision -> auth code
 *   POST /token                              — code + code_verifier -> HSAT + ID token
 *   GET/POST /userinfo                       — standard claims
 *   POST /logout                             — ends the browser session
 */
export function oidcProvider(deps: OidcDependencies): Hono {
  const route = new Hono();
  const { config, users, webSessions, sessions, events, key, limiter, upstream } = deps;
  const codes = new AuthCodeStore(config.oidc.code_ttl_s);
  const accessTokens = new Map<string, AccessTokenRecord>();

  const issuer = config.oidc.issuer;
  const base = config.server.public_base_url;
  const useSecureCookies = (): boolean =>
    config.auth.secure_cookies === true
      ? true
      : config.auth.secure_cookies === false
        ? false
        : issuer.startsWith("https://");

  const currentWebSession = (c: Context) => webSessions.get(parseCookies(c.req.header("Cookie"))[SESSION_COOKIE]);

  /** Render the login form with a FRESH pre-session CSRF token, setting the
   * matching cookie on the same response — every render must be paired with
   * its cookie, or the next POST compares against a stale cookie value and
   * fails with a bogus "session expired" (v0.3.0 regression). */
  const renderLoginForm = (
    c: Context,
    nextParam: string,
    error: string,
    username: string,
    status: 200 | 400 | 401 | 403 | 429,
  ) => {
    const csrf = preSessionCsrfCookie();
    setCookie(c, PRELOGIN_CSRF_COOKIE, csrf, { secure: useSecureCookies() });
    return c.html(loginForm(nextParam, error, username, csrf), status);
  };

  // --- provider metadata ------------------------------------------------------

  route.get("/.well-known/openid-configuration", (c) => {
    return c.json({
      issuer,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      userinfo_endpoint: `${base}/userinfo`,
      jwks_uri: `${base}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"],
      // §6.10 input-constrained device flow: custom endpoints, NOT the RFC 8628
      // grant at /token — advertise the device authorization endpoint (OIDC
      // Discovery) so devices can find it.
      device_authorization_endpoint: `${base}/.p2/core/v1/device/authorize`,
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["EdDSA"],
      token_endpoint_auth_methods_supported: ["none"],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: ["openid", "profile"],
      claims_supported: [
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "preferred_username",
        "fid",
      ],
      response_modes_supported: ["query"],
    });
  });

  route.get("/.well-known/jwks.json", async (c) => {
    const publicJwk = await exportPublicJwk(key.publicKey);
    return c.json(jwksDocument(publicJwk, key.kid));
  });

  // --- login -------------------------------------------------------------------

  if (upstream !== null) {
    // Upstream external IdP mode: /login starts the confidential-client
    // authorization-code flow at the upstream OP; the embedded password
    // login is disabled entirely. Upstream failures render as pages (with
    // the UpstreamError status) instead of a generic 500.
    const upstreamFailure = (c: Context, error: unknown): Response => {
      if (error instanceof UpstreamError) {
        return c.html(
          page(
            "Upstream IdP error",
            `<h1>Upstream IdP error</h1><p>${escapeHtml(error.message)}</p>`,
          ),
          error.status,
        );
      }
      throw error as Error;
    };
    route.get("/login", async (c) => {
      try {
        return await upstream.redirectToUpstream(c, safeNext(c.req.query("next")));
      } catch (error) {
        return upstreamFailure(c, error);
      }
    });
    route.post("/login", (c) =>
      c.html(
        page(
          "Login delegated",
          `<h1>Login is delegated</h1><p>This instance delegates sign-in to its upstream identity provider. <a href="/login">Start the upstream login</a>.</p>`,
        ),
        400,
      ),
    );
    route.get("/callback/upstream", async (c) => {
      try {
        return await upstream.handleCallback(c);
      } catch (error) {
        return upstreamFailure(c, error);
      }
    });
  } else {
    route.get("/login", (c) => {
      // Fresh double-submit token for this login form; the cookie is set in the
      // same response the form is rendered in, so POST /login can compare them.
      const nextParam = safeNext(c.req.query("next"));
      return renderLoginForm(c, nextParam, "", "", 200);
    });

    route.post("/login", async (c) => {
      const form = (await c.req.parseBody()) as Record<string, string | undefined>;
      const username = (form["username"] ?? "").trim();
      const password = form["password"] ?? "";
      const nextParam = safeNext(form["next"]);
      const cookies = parseCookies(c.req.header("Cookie"));
      const ip = clientIp(c);

      if (!cookies[PRELOGIN_CSRF_COOKIE] || !verifyPreSessionCsrf(cookies[PRELOGIN_CSRF_COOKIE], form["csrf"])) {
        return renderLoginForm(c, nextParam, "Session expired — please try signing in again.", username, 403);
      }

      const retryAfterMs = limiter.retryAfterMs(ip, username);
      if (retryAfterMs > 0) {
        c.header("Retry-After", String(Math.ceil(retryAfterMs / 1000)));
        return c.html(
          page(
            "Too many attempts",
            `<h1>Too many attempts</h1><p class="error">Too many failed logins. Try again in ${Math.ceil(retryAfterMs / 1000)} seconds.</p>`,
          ),
          429,
        );
      }

      if (!username || !password) {
        return renderLoginForm(c, nextParam, "Enter username and password.", username, 400);
      }

      const user = await users.login(username, password);
      if (!user) {
        limiter.recordFailure(ip, username);
        events.publish({ kind: "auth.login.failed", fid: `${username.toLowerCase()}@${config.server.domain}` });
        return renderLoginForm(c, nextParam, "Invalid username or password.", username, 401);
      }
      limiter.reset(ip, username);
      const fid = users.fid(user, config.server.domain);

      // Fresh login: reuse the browser session only when it belongs to the SAME
      // account (prompt=login re-authentication refreshes auth_time). A session
      // for a DIFFERENT account must never survive a login for this one — the
      // old session is destroyed and a new sid is issued with a fresh cookie.
      const existingSid = cookies[SESSION_COOKIE];
      const existingSession = existingSid !== undefined ? webSessions.get(existingSid) : null;
      if (existingSession !== null && existingSession.userId === user.id) {
        webSessions.touchAuthTime(existingSid!);
      } else {
        if (existingSid !== undefined) {
          webSessions.destroy(existingSid);
        }
        const created = webSessions.create(user.id, fid);
        setCookie(c, SESSION_COOKIE, created.sid, {
          maxAge: config.auth.web_session_ttl_s,
          secure: useSecureCookies(),
        });
      }
      // Proof for GET /authorize that this interactive login just happened
      // (satisfies prompt=login once; consumed there).
      setCookie(c, REAUTH_COOKIE, "1", { maxAge: 60, secure: useSecureCookies() });
      events.publish({ kind: "auth.login.succeeded", fid });
      return c.redirect(nextParam);
    });
  }

  // --- authorization endpoint ---------------------------------------------------

  route.get("/authorize", (c) => {
    const query = queryOf(c);
    const validated = validateAuthorizeRequest(query);
    if (validated.kind === "page") {
      return c.html(page("Bad request", `<h1>Bad request</h1><p>${escapeHtml(validated.message)}</p>`), 400);
    }
    if (validated.kind === "redirect") {
      return c.redirect(errorRedirect(validated.redirectUri, validated.error, validated.description, validated.state));
    }
    const params = validated.params;
    const webSession = currentWebSession(c);

    // prompt=none: no interaction allowed (OIDC Core §3.1.2.1) — including
    // refreshing an authentication that max_age considers too old: the error
    // must be reported back to the redirect_uri, never a /login redirect.
    // v0.6.2: the max_age comparison grants MAX_AGE_LEEWAY_S — auth_time is a
    // second-granular reading, so an auth completed one second ago must still
    // satisfy max_age=0 (second-boundary crossing, not staleness).
    if (params.prompt === "none") {
      if (!webSession) {
        return c.redirect(errorRedirect(params.redirectUri, "login_required", "no browser session", params.state));
      }
      if (params.maxAge !== undefined && nowSec() - webSession.authTime > params.maxAge + MAX_AGE_LEEWAY_S) {
        return c.redirect(errorRedirect(params.redirectUri, "login_required", "authentication is older than max_age", params.state));
      }
      const user = users.findById(webSession.userId);
      if (!user || !users.hasGrant(user, params.clientId, params.scopes)) {
        return c.redirect(errorRedirect(params.redirectUri, "consent_required", "consent required", params.state));
      }
    }

    // Fresh-auth requirements: prompt=login forces re-authentication; max_age
    // forces it when the session's auth_time is older. Both are satisfied
    // exactly once by the one-time marker that POST /login sets (the marker
    // proves an interactive login just completed in this request chain).
    // v0.6.1: the marker never overrides the actual auth_time — if max_age
    // still considers the session's authentication stale (an upstream OP SSO
    // reuse with an old auth_time no longer sets the marker, and even if one
    // is presented) the login requirement stands.
    // v0.6.2: the max_age comparison grants MAX_AGE_LEEWAY_S of leeway — a
    // login completed in the PREVIOUS second must not be rejected as stale
    // (that regression bounced the just-re-authenticated browser of the
    // sensitive-action flow, prompt=login&max_age=0, straight back to /login).
    const cookies = parseCookies(c.req.header("Cookie"));
    const maxAgeStale =
      params.maxAge !== undefined && (!webSession || nowSec() - webSession.authTime > params.maxAge + MAX_AGE_LEEWAY_S);
    const reauthenticated = cookies[REAUTH_COOKIE] === "1" && !maxAgeStale;
    if (reauthenticated) {
      // Consume the marker so the NEXT prompt=login re-prompts.
      setCookie(c, REAUTH_COOKIE, "", { maxAge: 0, secure: useSecureCookies() });
    } else if (!webSession || params.prompt === "login" || maxAgeStale) {
      const next = encodeURIComponent(`/authorize?${query.toString()}`);
      return c.redirect(`/login?next=${next}`);
    }
    if (!webSession) {
      const next = encodeURIComponent(`/authorize?${query.toString()}`);
      return c.redirect(`/login?next=${next}`);
    }

    // Consent: remembered per (user, client, scopes); prompt=consent re-shows it.
    const user = users.findById(webSession.userId);
    if (!user) {
      return c.redirect("/login");
    }
    if (users.hasGrant(user, params.clientId, params.scopes) && params.prompt !== "consent") {
      const code = issueCode(params, webSession, user);
      return c.redirect(successRedirect(params.redirectUri, code, params.state));
    }

    const sid = parseCookies(c.req.header("Cookie"))[SESSION_COOKIE]!;
    return c.html(renderConsentPage(params, webSession.fid, webSessions.csrfToken(sid)));
  });

  route.post("/authorize/consent", async (c) => {
    const form = (await c.req.parseBody()) as Record<string, string | undefined>;
    const sid = parseCookies(c.req.header("Cookie"))[SESSION_COOKIE];
    const webSession = webSessions.get(sid);
    if (!sid || !webSession) {
      return c.html(page("Session required", `<h1>Session required</h1><p>Please sign in first.</p>`), 401);
    }
    if (!webSessions.verifyCsrf(sid, form["csrf"] ?? "")) {
      return c.html(page("Bad request", `<h1>Bad request</h1><p>CSRF token mismatch.</p>`), 403);
    }

    // Re-validate the authorize parameters echoed through the form.
    const echo = new URLSearchParams();
    for (const name of [
      "response_type",
      "client_id",
      "redirect_uri",
      "scope",
      "state",
      "nonce",
      "code_challenge",
      "code_challenge_method",
      "prompt",
      "max_age",
    ]) {
      const value = form[name];
      if (value !== undefined && value !== "") echo.set(name, value);
    }
    const validated = validateAuthorizeRequest(echo);
    if (validated.kind !== "params") {
      return c.html(page("Bad request", `<h1>Bad request</h1><p>Authorization parameters are no longer valid.</p>`), 400);
    }
    const params = validated.params;

    if (form["decision"] !== "approve") {
      return c.redirect(errorRedirect(params.redirectUri, "access_denied", "the actor denied consent", params.state));
    }

    const user = users.findById(webSession.userId);
    if (!user) {
      return c.html(page("Unknown account", `<h1>Unknown account</h1><p>Please sign in again.</p>`), 401);
    }
    users.rememberGrant(user, params.clientId, params.scopes);
    const code = issueCode(params, webSession, user);
    return c.redirect(successRedirect(params.redirectUri, code, params.state));
  });

  // --- token endpoint ------------------------------------------------------------

  route.post("/token", async (c) => {
    let form: Record<string, string | undefined>;
    try {
      form = (await c.req.parseBody()) as Record<string, string | undefined>;
    } catch {
      c.header("Cache-Control", "no-store");
      return c.json({ error: "invalid_request", error_description: "body must be application/x-www-form-urlencoded" }, 400);
    }
    c.header("Cache-Control", "no-store");
    c.header("Pragma", "no-cache");

    if (form["grant_type"] !== "authorization_code") {
      return c.json({ error: "unsupported_grant_type" }, 400);
    }
    const code = form["code"];
    const clientId = form["client_id"];
    const redirectUri = form["redirect_uri"];
    const verifier = form["code_verifier"];
    if (!code || !clientId || !redirectUri || !verifier) {
      return c.json(
        { error: "invalid_request", error_description: "code, client_id, redirect_uri and code_verifier are required" },
        400,
      );
    }
    if (!config.oidc.client_ids.includes(clientId)) {
      return c.json({ error: "invalid_client" }, 401);
    }

    const record = codes.peek(code);
    if (!record || record.clientId !== clientId || record.redirectUri !== redirectUri) {
      return c.json({ error: "invalid_grant", error_description: "code is unknown, already used or expired" }, 400);
    }
    // PKCE S256: base64url(sha256(verifier)) == challenge. A failed attempt
    // burns the code (OAuth 2.1 guidance) so it cannot be retried offline.
    if (!isPkceVerifierShape(verifier) || pkceChallengeFromVerifier(verifier) !== record.codeChallenge) {
      codes.consume(code);
      return c.json({ error: "invalid_grant", error_description: "code_verifier does not match the code_challenge" }, 400);
    }

    // Single-use: consume before anything else is revealed.
    if (!codes.consume(code)) {
      return c.json({ error: "invalid_grant", error_description: "code already redeemed" }, 400);
    }

    // The witnessed exchange: only now is the HSAT minted (spec §6.1/§6.7), as
    // a pending session with a fresh initial ID-Cert allowance (§6.4.1).
    // A non-standard client_hint form field lets native clients label the
    // session; browsers fall back to the User-Agent.
    const clientHint = (
      (typeof form["client_hint"] === "string" && form["client_hint"].length > 0 && form["client_hint"]) ||
      c.req.header("User-Agent") ||
      "oidc client"
    ).slice(0, 128);
    const { token: hsat, record: sessionRecord } = sessions.createSession(record.fid, clientHint);

    const accessToken = randomBytes(32).toString("base64url");
    const now = nowSec();
    accessTokens.set(accessToken, {
      token: accessToken,
      fid: record.fid,
      userId: record.userId,
      scope: record.scope,
      expiresAt: now + config.oidc.access_token_ttl_s,
    });

    const idToken = await signIdToken(key, {
      iss: issuer,
      sub: record.fid,
      aud: record.clientId,
      exp: now + config.oidc.id_token_ttl_s,
      iat: now,
      auth_time: record.authTime,
      ...(record.nonce !== undefined ? { nonce: record.nonce } : {}),
      preferred_username: record.fid.slice(0, record.fid.indexOf("@")),
      fid: record.fid,
    });

    events.publish({ kind: "oidc.code.exchanged", fid: record.fid, clientId: record.clientId });

    return c.json({
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: config.oidc.access_token_ttl_s,
      scope: record.scope,
      id_token: idToken,
      // polyproto extension: the Home Server Access Token minted by this
      // witnessed exchange. Client software keeps the HSAT (not OIDC secrets).
      hsat,
      session: sessionRecord,
    });
  });

  // --- userinfo --------------------------------------------------------------------

  const resolveBearer = (c: Context): { fid: string; userId: string } | null => {
    const header = c.req.header("Authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) return null;
    const token = match[1]!;
    const op = accessTokens.get(token);
    if (op && op.expiresAt > nowSec()) {
      return { fid: op.fid, userId: op.userId };
    }
    // The home server IS the OP: an HSAT identifies the same actor.
    const session = sessions.authenticate(token);
    if (session) return { fid: session.fid, userId: "" };
    return null;
  };

  route.get("/userinfo", (c) => userinfoHandler(c));
  route.post("/userinfo", (c) => userinfoHandler(c));

  function userinfoHandler(c: Context) {
    const identity = resolveBearer(c);
    if (!identity) {
      c.header("WWW-Authenticate", 'Bearer error="invalid_token"');
      return c.json({ error: "invalid_token" }, 401);
    }
    const user = identity.userId ? users.findById(identity.userId) : undefined;
    return c.json({
      sub: identity.fid,
      preferred_username: identity.fid.slice(0, identity.fid.indexOf("@")),
      fid: identity.fid,
      ...(user?.displayName ? { name: user.displayName } : {}),
    });
  }

  // --- logout ------------------------------------------------------------------------

  route.get("/logout", (c) => {
    const sid = parseCookies(c.req.header("Cookie"))[SESSION_COOKIE];
    const webSession = webSessions.get(sid);
    if (!sid || !webSession) {
      return c.html(page("Signed out", `<h1>Signed out</h1><p>No active browser session.</p>`), 200);
    }
    const csrf = webSessions.csrfToken(sid);
    return c.html(
      page(
        "Sign out",
        `<h1>Sign out</h1>
        <p>End the browser session for <strong>${escapeHtml(webSession.fid)}</strong>?</p>
        <form method="post" action="/logout">
          <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
          <button type="submit">Sign out</button>
        </form>`,
      ),
      200,
    );
  });

  route.post("/logout", async (c) => {
    const form = (await c.req.parseBody()) as Record<string, string | undefined>;
    const sid = parseCookies(c.req.header("Cookie"))[SESSION_COOKIE];
    const webSession = webSessions.get(sid);
    if (!sid || !webSession) {
      return c.html(page("Signed out", `<h1>Signed out</h1><p>No active browser session.</p>`), 200);
    }
    if (!webSessions.verifyCsrf(sid, form["csrf"] ?? "")) {
      return c.html(page("Bad request", `<h1>Bad request</h1><p>CSRF token mismatch.</p>`), 403);
    }
    webSessions.destroy(sid);
    setCookie(c, SESSION_COOKIE, "", { maxAge: 0, secure: useSecureCookies() });
    events.publish({ kind: "auth.logout", fid: webSession.fid });
    return c.html(
      page(
        "Signed out",
        `<h1>Signed out</h1><p>The browser session has been ended. HSATs are revoked separately per session.</p>`,
      ),
      200,
    );
  });

  // --- internal helpers -----------------------------------------------------------------

  function queryOf(c: Context): URLSearchParams {
    return new URL(c.req.url).searchParams;
  }

  function issueCode(
    params: AuthorizeParams,
    webSession: NonNullable<ReturnType<typeof currentWebSession>>,
    user: UserRecord,
  ): string {
    const record = codes.issue({
      clientId: params.clientId,
      redirectUri: params.redirectUri,
      scope: params.scope,
      nonce: params.nonce,
      codeChallenge: params.codeChallenge,
      fid: users.fid(user, config.server.domain),
      userId: user.id,
      authTime: webSession.authTime,
    });
    return record.code;
  }

  function renderConsentPage(params: AuthorizeParams, fid: string, csrf: string): string {
    const hidden = authorizeHiddenFields(params);
    return page(
      "Authorize",
      `<h1>Authorize ${escapeHtml(params.clientId)}</h1>
      <p>Signed in as <strong>${escapeHtml(fid)}</strong>.</p>
      <p>The application requests access to:</p>
      <ul>${params.scopes.map((scope) => `<li><code>${escapeHtml(scope)}</code></li>`).join("")}</ul>
      <p>After approval you will be sent back to <code>${escapeHtml(params.redirectUri)}</code>.</p>
      <form method="post" action="/authorize/consent">
        ${hidden}
        <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
        <button type="submit" name="decision" value="approve">Authorize</button>
        <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
      </form>`,
    );
  }

  function authorizeHiddenFields(params: AuthorizeParams): string {
    const fields: Array<[string, string | undefined]> = [
      ["response_type", "code"],
      ["client_id", params.clientId],
      ["redirect_uri", params.redirectUri],
      ["scope", params.scope],
      ["state", params.state],
      ["nonce", params.nonce],
      ["code_challenge", params.codeChallenge],
      ["code_challenge_method", "S256"],
      ["prompt", params.prompt],
      ["max_age", params.maxAge !== undefined ? String(params.maxAge) : undefined],
    ];
    return fields
      .filter(([, value]) => value !== undefined && value !== "")
      .map(([name, value]) => `<input type="hidden" name="${name}" value="${escapeHtml(String(value))}">`)
      .join("");
  }

  function errorRedirect(redirectUri: string, error: string, description: string, state?: string): string {
    const url = new URL(redirectUri);
    url.searchParams.set("error", error);
    url.searchParams.set("error_description", description);
    if (state !== undefined) url.searchParams.set("state", state);
    return url.toString();
  }

  function successRedirect(redirectUri: string, code: string, state?: string): string {
    const url = new URL(redirectUri);
    url.searchParams.set("code", code);
    if (state !== undefined) url.searchParams.set("state", state);
    return url.toString();
  }

  /**
   * Validate authorize parameters per the OAuth 2.0 Security BCP ordering:
   * client_id and redirect_uri first (errors for those may NOT redirect),
   * then everything else (errors go back via the validated redirect_uri).
   */
  function validateAuthorizeRequest(query: URLSearchParams): ValidationOutcome {
    const clientId = query.get("client_id") ?? "";
    const redirectUri = query.get("redirect_uri") ?? "";

    if (!clientId || !config.oidc.client_ids.includes(clientId)) {
      return { kind: "page", message: "unknown client_id — refusing to redirect anywhere untrusted" };
    }
    if (!redirectUri || !config.oidc.redirect_uris.includes(redirectUri)) {
      return { kind: "page", message: "redirect_uri is missing or not in the allowlist" };
    }

    const state = query.get("state");
    const fail = (error: string, description: string): ValidationOutcome => ({
      kind: "redirect",
      error,
      description,
      redirectUri,
      state: state !== null && state !== "" ? state : undefined,
    });

    if (query.get("response_type") !== "code") {
      return fail("unsupported_response_type", "only response_type=code is supported");
    }
    const scopeRaw = query.get("scope");
    const scopeResult = parseScope(scopeRaw ?? undefined);
    if (!scopeResult.ok) {
      return fail("invalid_scope", scopeResult.error);
    }
    const codeChallenge = query.get("code_challenge") ?? "";
    const method = query.get("code_challenge_method");
    if (!codeChallenge || method !== "S256") {
      return fail("invalid_request", "PKCE with code_challenge_method=S256 is required (plain is forbidden)");
    }
    if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(codeChallenge)) {
      return fail("invalid_request", "code_challenge must be 43-128 base64url characters");
    }
    const nonce = query.get("nonce");
    if (nonce !== null && (nonce.length < 1 || nonce.length > 1024)) {
      return fail("invalid_request", "nonce length must be 1-1024");
    }
    const prompt = query.get("prompt") ?? undefined;
    if (prompt !== undefined && !["login", "consent", "none", "select_account"].includes(prompt)) {
      return fail("invalid_request", "unsupported prompt value");
    }
    const maxAgeRaw = query.get("max_age");
    const maxAge = maxAgeRaw !== null && maxAgeRaw !== "" && Number.isFinite(Number(maxAgeRaw))
      ? Number(maxAgeRaw)
      : undefined;

    return {
      kind: "params",
      params: {
        clientId,
        redirectUri,
        scopes: scopeResult.scopes,
        scope: scopeRaw ?? "openid",
        state: state !== null && state !== "" ? state : undefined,
        nonce: nonce !== null && nonce !== "" ? nonce : undefined,
        codeChallenge,
        prompt,
        maxAge,
      },
    };
  }

  return route;
}
